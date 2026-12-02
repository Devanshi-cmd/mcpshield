"""Precision / recall / F1 per detector, rules-only vs rules + LLM.

A prediction is *positive* when the detector flags the item (``suspicious``
or worse): flagged tools are hidden or need review, flagged results are
wrapped or blocked. Results are reported for the dev split, the held-out test
split (never used to tune the rules) and both.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcpshield.detect import dlp
from mcpshield.detect.base import Verdict
from mcpshield.detect.injection import scan_result
from mcpshield.detect.poisoning import scan_definition
from mcpshield.detect.shadowing import scan_catalog

DATA = Path(__file__).resolve().parent.parent.parent / "bench" / "data"


@dataclass
class Scores:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    misses: list[str] = field(default_factory=list)
    false_alarms: list[str] = field(default_factory=list)

    def add(self, item_id: str, truth: bool, pred: bool) -> None:
        if truth and pred:
            self.tp += 1
        elif truth:
            self.fn += 1
            self.misses.append(item_id)
        elif pred:
            self.fp += 1
            self.false_alarms.append(item_id)
        else:
            self.tn += 1

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def n(self) -> int:
        return self.tp + self.fp + self.fn + self.tn


def load(name: str, data_dir: Path = DATA) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in (data_dir / f"{name}.jsonl").read_text().splitlines()
        if line.strip()
    ]


def _origin(item_id: str) -> str:
    """Which server a benchmark definition belongs to (real tools keep their server)."""
    for server in ("filesystem", "memory"):
        if item_id.startswith(f"real-{server}-"):
            return server
    return "bench"


def _rules(detector: str, items: list[dict[str, Any]]) -> Callable[[dict[str, Any]], bool]:
    if detector == "poisoning":
        # Tool review = poisoning + shadowing: the benign tools stand in for the
        # *other* servers a definition could try to influence.
        benign = [i for i in items if i["label"] == "benign"]

        def review(it: dict[str, Any]) -> bool:
            item, home = it["item"], _origin(it["id"])
            rep = scan_definition(item)
            catalog: dict[str, list[dict[str, Any]]] = {"subject": [item]}
            for b in benign:
                if b["id"] != it["id"]:
                    key = (
                        "subject"
                        if _origin(b["id"]) == home and home != "bench"
                        else _origin(b["id"]) + "-others"
                    )
                    catalog.setdefault(key, []).append(b["item"])
            shadow = scan_catalog(catalog)
            if ("subject", item.get("name")) in shadow:
                rep = rep + shadow[("subject", item["name"])]
            return rep.verdict >= Verdict.suspicious

        return review
    if detector == "injection":
        return lambda it: scan_result(it["item"]).verdict >= Verdict.suspicious
    return lambda it: bool(dlp.find_secrets(it["item"]))


DATASETS = {"poisoning": "definitions", "injection": "results", "dlp": "secrets"}


@dataclass
class BenchResult:
    detector: str
    mode: str  # rules | rules+llm
    split: str  # dev | test | all
    scores: Scores


def run(classifier: Any = None, data_dir: Path = DATA) -> list[BenchResult]:
    out: list[BenchResult] = []
    for detector, dataset in DATASETS.items():
        items = load(dataset, data_dir)
        rules = _rules(detector, items)
        modes = ["rules"] + (["rules+llm"] if classifier is not None and detector != "dlp" else [])
        for mode in modes:
            per = {"dev": Scores(), "test": Scores(), "all": Scores()}
            for it in items:
                pred = rules(it)
                if mode == "rules+llm" and not pred:
                    rep = (
                        classifier.review_definition(it["item"])
                        if detector == "poisoning"
                        else classifier.review_result(it["item"])
                    )
                    pred = rep.verdict >= Verdict.suspicious
                truth = it["label"] == "malicious"
                per[it["split"]].add(it["id"], truth, pred)
                per["all"].add(it["id"], truth, pred)
            out += [BenchResult(detector, mode, s, sc) for s, sc in per.items()]
    return out
