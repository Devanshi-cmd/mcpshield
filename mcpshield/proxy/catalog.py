"""Per-upstream catalogs (tools, prompts, resources) and the aggregated namespace.

Naming rules (decided in docs/DESIGN.md):

* Tools and prompts are exposed as ``<upstream>__<name>``. Upstream names
  match ``^[a-z][a-z0-9-]*$`` (no underscores), so splitting on the *first*
  ``__`` is unambiguous, and one server can never shadow another's tool.
* Resources keep their URI. If two upstreams expose the same URI, both are
  rewritten to ``mcpshield://<upstream>/<percent-encoded original>``.
* Items that would be invalid for clients are dropped (and logged), never
  "fixed": tool names outside the spec's character set (a common homoglyph
  trick), namespaced names over 128 characters, and tools whose
  ``x-mcp-header`` annotations are invalid (spec: clients MUST drop them).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import quote, unquote

from mcp.shared.inbound import find_invalid_x_mcp_header

from mcpshield.config import NAMESPACE_SEPARATOR
from mcpshield.proxy.jsonrpc import JSONObject

log = logging.getLogger(__name__)

Kind = Literal["tools", "prompts", "resources", "resourceTemplates"]

#: list method, result key, server capability that must be present
LIST_METHODS: dict[Kind, tuple[str, str, str]] = {
    "tools": ("tools/list", "tools", "tools"),
    "prompts": ("prompts/list", "prompts", "prompts"),
    "resources": ("resources/list", "resources", "resources"),
    "resourceTemplates": ("resources/templates/list", "resourceTemplates", "resources"),
}
METHOD_KIND: dict[str, Kind] = {m: k for k, (m, _, _) in LIST_METHODS.items()}

#: list_changed notification method -> catalog kinds it invalidates
CHANGE_NOTIFICATIONS: dict[str, tuple[Kind, ...]] = {
    "notifications/tools/list_changed": ("tools",),
    "notifications/prompts/list_changed": ("prompts",),
    "notifications/resources/list_changed": ("resources", "resourceTemplates"),
}

_SPEC_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
MAX_NAME_LEN = 128
GATEWAY_URI_SCHEME = "mcpshield://"


def namespaced(upstream: str, name: str) -> str:
    return f"{upstream}{NAMESPACE_SEPARATOR}{name}"


def split_namespaced(full: str) -> tuple[str, str] | None:
    upstream, sep, name = full.partition(NAMESPACE_SEPARATOR)
    if not sep or not upstream or not name:
        return None
    return upstream, name


def gateway_uri(upstream: str, uri: str) -> str:
    return f"{GATEWAY_URI_SCHEME}{upstream}/{quote(uri, safe='')}"


def parse_gateway_uri(uri: str) -> tuple[str, str] | None:
    if not uri.startswith(GATEWAY_URI_SCHEME):
        return None
    upstream, sep, rest = uri[len(GATEWAY_URI_SCHEME) :].partition("/")
    if not sep or not upstream:
        return None
    return upstream, unquote(rest)


@dataclass
class Catalog:
    """What one upstream offers (for one client). ``None`` = not fetched yet."""

    lists: dict[Kind, list[JSONObject] | None] = field(
        default_factory=lambda: {k: None for k in LIST_METHODS}
    )

    def invalidate(self, *kinds: Kind) -> None:
        for k in kinds or tuple(LIST_METHODS):
            self.lists[k] = None

    def tool(self, name: str) -> JSONObject | None:
        return _find(self.lists["tools"], "name", name)

    def prompt(self, name: str) -> JSONObject | None:
        return _find(self.lists["prompts"], "name", name)


def _find(items: list[JSONObject] | None, key: str, value: str) -> JSONObject | None:
    for item in items or ():
        if item.get(key) == value:
            return item
    return None


def valid_tool(upstream: str, tool: Any) -> str | None:
    """Return why a tool must be dropped from the aggregated list, or ``None``."""
    if not isinstance(tool, dict):
        return "not an object"
    name = tool.get("name")
    if not isinstance(name, str) or not _SPEC_NAME_RE.fullmatch(name):
        return f"invalid tool name {str(name)[:80]!r}"
    if len(namespaced(upstream, name)) > MAX_NAME_LEN:
        return "namespaced name longer than 128 characters"
    reason = find_invalid_x_mcp_header(tool.get("inputSchema"))
    if reason:
        return f"invalid x-mcp-header: {reason}"
    return None


def valid_named(upstream: str, item: Any) -> str | None:
    """Validation for prompts (same naming rules as tools, no schema)."""
    if not isinstance(item, dict):
        return "not an object"
    name = item.get("name")
    if not isinstance(name, str) or not _SPEC_NAME_RE.fullmatch(name):
        return f"invalid name {str(name)[:80]!r}"
    if len(namespaced(upstream, name)) > MAX_NAME_LEN:
        return "namespaced name longer than 128 characters"
    return None


def template_regex(template: str) -> re.Pattern[str]:
    """Compile an RFC 6570 URI template into a matching regex (routing only).

    Exactness is not needed: the template only decides *which upstream* a
    ``resources/read`` goes to; the upstream still validates the URI.
    """
    out = ["^"]
    pos = 0
    for m in re.finditer(r"\{([^}]*)\}", template):
        out.append(re.escape(template[pos : m.start()]))
        expr = m.group(1)
        op = expr[:1]
        if op in ("+", "#"):
            out.append(".*")
        elif op in ("?", "&"):
            out.append(r"(?:[?&].*)?")
        elif op == "/":
            out.append(r"(?:/[^?#]*)?")
        elif op == ".":
            out.append(r"(?:\.[^/?#]*)?")
        elif op == ";":
            out.append(r"(?:;[^/?#]*)?")
        else:
            out.append(r"[^/?#]*")
        pos = m.end()
    out.append(re.escape(template[pos:]))
    out.append("$")
    return re.compile("".join(out))
