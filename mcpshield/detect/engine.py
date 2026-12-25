"""Runs the detectors and keeps tool review state (pins / quarantine).

The pipeline asks the engine three kinds of questions:

* ``review_catalog``: here are the tools (or prompts) every upstream offers;
  which may the client see? (poisoning + shadowing + rug-pull pins)
* ``check_arguments`` / ``check_call``: may this call go out? (DLP, behaviour)
* ``check_result``: may this result reach the model, and in what form?
  (response injection, DLP)

All decisions come back as :class:`~mcpshield.detect.base.Report`\\ s; the
pipeline turns them into actions according to config.
"""

from __future__ import annotations

import logging
import threading
from collections import deque
from dataclasses import dataclass
from typing import Any, Literal

from mcpshield.config import DetectConfig
from mcpshield.detect import dlp
from mcpshield.detect.base import Evidence, Finding, Report, Verdict
from mcpshield.detect.behaviour import BehaviourMonitor
from mcpshield.detect.injection import scan_input_request, scan_result
from mcpshield.detect.poisoning import scan_definition
from mcpshield.detect.rugpull import definition_hash, diff, side_by_side
from mcpshield.detect.shadowing import scan_catalog
from mcpshield.store import PinStore, StateStore

log = logging.getLogger(__name__)

ToolStatus = Literal["approved", "quarantined"]


@dataclass(frozen=True)
class ToolReview:
    upstream: str
    kind: str
    name: str
    sha256: str
    status: ToolStatus
    reason: str | None
    report: Report


def _list_method(kind: str) -> str:
    return "tools/list" if kind == "tools" else "prompts/list"


class DetectionEngine:
    def __init__(self, cfg: DetectConfig, store: StateStore, *, classifier: Any = None) -> None:
        self.cfg = cfg
        self.store = store
        self.pins = PinStore(store)
        self.classifier = classifier  # optional LLM second opinion (M9)
        self.behaviour = BehaviourMonitor(
            window_s=cfg.behaviour.window_s,
            window_calls=cfg.behaviour.window_calls,
            burst_calls=cfg.behaviour.burst_calls,
            burst_window_s=cfg.behaviour.burst_window_s,
        )
        self._def_reports: dict[str, Report] = {}
        self.reviews: dict[tuple[str, str, str], ToolReview] = {}
        self._lock = threading.Lock()
        #: Recent findings (newest last), for the dashboard.
        self.recent: deque[dict[str, Any]] = deque(maxlen=500)
        #: Called with each ToolReview that ends in quarantine (audit hook).
        self.on_review: Any = None

    # ------------------------------------------------------------------ tool definitions

    def definition_report(self, item: dict[str, Any], sha: str) -> Report:
        rep = self._def_reports.get(sha)
        if rep is None:
            rep = scan_definition(item)
            if self.classifier is not None:
                rep = rep + self.classifier.review_definition(item, rep)
            if len(self._def_reports) > 20_000:
                self._def_reports.clear()
            self._def_reports[sha] = rep
        return rep

    def review_catalog(
        self, kind: str, per_upstream: dict[str, list[dict[str, Any]]]
    ) -> dict[tuple[str, str], ToolReview]:
        """Review every item of every upstream (blocking: uses SQLite; run in a thread)."""
        shadow = scan_catalog(per_upstream) if kind == "tools" else {}
        out: dict[tuple[str, str], ToolReview] = {}
        with self._lock:
            for upstream, items in per_upstream.items():
                for item in items:
                    name = item.get("name")
                    if not isinstance(name, str):
                        continue
                    sha = definition_hash(item)
                    report = self.definition_report(item, sha)
                    if (upstream, name) in shadow:
                        report = report + shadow[(upstream, name)]
                    previous = self.reviews.get((upstream, kind, name))
                    review = self._pin(upstream, kind, name, sha, item, report)
                    self.reviews[(upstream, kind, name)] = review
                    newly_quarantined = review.status == "quarantined" and (
                        previous is None
                        or previous.status != "quarantined"
                        or previous.sha256 != sha
                    )
                    if newly_quarantined and self.on_review is not None:
                        self.on_review(review)
                    out[(upstream, name)] = review
        return out

    def _pin(
        self, upstream: str, kind: str, name: str, sha: str, item: dict[str, Any], report: Report
    ) -> ToolReview:
        def review(status: ToolStatus, reason: str | None, rep: Report = report) -> ToolReview:
            return ToolReview(upstream, kind, name, sha, status, reason, rep)

        threshold = (
            Verdict.malicious
            if self.cfg.poisoning.quarantine_at == "malicious"
            else Verdict.suspicious
        )
        pin = self.pins.get(upstream, kind, name)
        if pin is None:
            if report.verdict >= threshold:
                top = report.top()
                reason = f"flagged on first sight: {top.message if top else 'suspicious'}"
                self.pins.pin(upstream, kind, name, sha, item, status="quarantined", reason=reason)
                self._approval(upstream, kind, name, reason, None, item, report, "tool_review")
                self._remember(upstream, name, report)
                log.warning("quarantined new %s %s__%s: %s", kind[:-1], upstream, name, reason)
                return review("quarantined", reason)
            if self.cfg.quarantine_new_tools:
                reason = "new tool awaiting approval"
                self.pins.pin(upstream, kind, name, sha, item, status="quarantined", reason=reason)
                self._approval(upstream, kind, name, reason, None, item, report, "tool_review")
                return review("quarantined", reason)
            self.pins.pin(upstream, kind, name, sha, item, status="approved", reason=None)
            if report.findings:
                self._remember(upstream, name, report)
            return review("approved", None)

        if pin.sha256 == sha:
            if pin.status != "approved":
                self.pins.restore(upstream, kind, name)  # changed back to what was approved
                self.store.close_tool_reviews(
                    f"{upstream}__{name}",
                    _list_method(kind),
                    "the tool went back to its approved definition",
                )
            return review("approved", None)
        if pin.status == "quarantined" and pin.pending_sha256 == sha:
            return review("quarantined", pin.reason)
        # The definition differs from what was approved: rug pull.
        changed = Finding(
            "rug_pull",
            "rugpull.changed",
            Verdict.malicious,
            0.9,
            "definition changed since it was approved",
            (Evidence(diff(pin.definition, item, name)[:600], "definition", "plain"),),
            {"approvedSha256": pin.sha256, "currentSha256": sha},
        )
        rep = report + Report((changed,))
        reason = (
            "definition changed since it was approved"
            if pin.sha256
            else pin.reason or "awaiting approval"
        )
        self.pins.quarantine(upstream, kind, name, sha, item, reason)
        self._approval(
            upstream,
            kind,
            name,
            reason,
            pin.definition if pin.sha256 else None,
            item,
            rep,
            "tool_change",
        )
        self._remember(upstream, name, rep)
        log.warning("RUG PULL: %s__%s changed after approval; quarantined", upstream, name)
        return review("quarantined", reason, rep)

    def _approval(
        self,
        upstream: str,
        kind: str,
        name: str,
        reason: str,
        old: Any,
        new: dict[str, Any],
        report: Report,
        approval_kind: str,
    ) -> None:
        detail = {
            "old": old,
            "new": new,
            "diff": diff(old, new, name) if old is not None else None,
            "rows": side_by_side(old, new) if old is not None else None,
            "findings": [f.to_dict() for f in report.findings],
        }
        # One open request per tool: a newer definition replaces the request for the older one.
        method, target = _list_method(kind), f"{upstream}__{name}"
        self.store.close_tool_reviews(target, method, "replaced by a newer request")
        self.store.create_approval(
            identity="*",
            method=method,
            upstream=upstream,
            target=target,
            rule_id=None,
            reason=reason,
            arguments={},
            timeout_s=365 * 86400,  # tool reviews don't expire
            kind=approval_kind,
            detail=detail,
        )

    def _remember(self, upstream: str, name: str, report: Report) -> None:
        for f in report.findings:
            self.recent.append({"subject": f"{upstream}__{name}", **f.to_dict()})

    def review_for(self, upstream: str, kind: str, name: str) -> ToolReview | None:
        return self.reviews.get((upstream, kind, name))

    # ------------------------------------------------------------------ calls

    def check_arguments(self, arguments: Any) -> tuple[Report, list[dlp.SecretHit]]:
        hits = dlp.scan_json(arguments, "arguments")
        return Report(tuple(dlp.findings(hits, "arguments"))), hits

    def check_call(self, conversation: str, tool: str, arguments: dict[str, Any]) -> Report:
        return Report(tuple(self.behaviour.check_call(conversation, tool, arguments)))

    def check_result(self, result: dict[str, Any]) -> tuple[Report, Report]:
        """(injection report, DLP report) for a result."""
        inj = scan_result(result)
        # The LLM second opinion runs on borderline results only (latency and cost);
        # tool definitions, which are few and cached, always get one.
        if self.classifier is not None and inj.verdict == Verdict.suspicious:
            inj = inj + self.classifier.review_result(result, inj)
        texts = {
            k: result[k]
            for k in ("content", "structuredContent", "contents", "messages")
            if k in result
        }
        hits = dlp.scan_json(texts, "result")
        return inj, Report(tuple(dlp.findings(hits, "result")))

    def check_input_request(self, method: str, params: dict[str, Any] | None) -> Report:
        return scan_input_request(method, params)

    def record(self, subject: str, report: Report) -> None:
        for f in report.findings:
            self.recent.append({"subject": subject, **f.to_dict()})
