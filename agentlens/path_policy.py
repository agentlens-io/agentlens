"""Policies on paths (Layer B, step 3).

v0.11 enforced authority at the *tool* granularity (``AuthorityPolicy``: a tool
name requires a set of scopes). Real risk, though, often lives in *which call*
of a tool it is — not ``bash`` as a whole, but ``rm -rf``; not the ``refund``
tool, but a refund over a threshold. ``PathPolicy`` moves the unit of control
from the tool to the **path** = tool name + argument/resource + context.

Each tool call is treated as an authorization request, resolved deterministically
to *allow* / *deny* / *require(scopes)* at the pre-execution gate. A ``deny`` or
an unmet ``require`` produces a critical :class:`~agentlens.rules.Violation`,
blocked by the same ``block_on_critical`` gate as the danger rules and
``AuthorityPolicy``.

Design notes (consistent with the rest of agentlens):

* **Opt-in.** No ``path_policy`` → behaviour is byte-for-byte identical to v0.11.
* **No LLM in the evaluator.** Matching is glob / regex / numeric comparison —
  deterministic, so "why it was blocked" is always a single named rule.
* **First match wins** (ordered, firewall-style): put ``deny`` rules first.
* **Generalization.** ``PathPolicy`` subsumes ``Whitelist`` (suppression on
  paths) and ``AuthorityPolicy`` (scopes on tools) into one policies-on-paths
  layer, reusing the same ``Violation`` type, gate, hash chain and callbacks.
"""

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List

from .models import ToolUseEvent
from .rules import Violation

PATH_POLICY_RULE_ID = "PATH_POLICY_BLOCKED"


def _get(data: dict, dotted: str) -> Any:
    """Fetch a nested argument by dotted path ('a.b.c'); None if absent."""
    cur: Any = data
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _match_value(pattern: Any, value: Any) -> bool:
    """Match one argument value.

    Default is a case-sensitive glob. Prefixes extend it:
      * ``re:<regex>``  — regex search over ``str(value)``
      * ``<n`` ``<=n`` ``>n`` ``>=n`` ``==n`` ``!=n`` — numeric comparison
    """
    if value is None:
        return False
    if isinstance(pattern, str):
        m = re.match(r"^(<=|>=|==|!=|<|>)\s*(-?\d+(?:\.\d+)?)$", pattern.strip())
        if m:
            try:
                num = float(value)
            except (TypeError, ValueError):
                return False
            op, rhs = m.group(1), float(m.group(2))
            return {
                "<": num < rhs, "<=": num <= rhs,
                ">": num > rhs, ">=": num >= rhs,
                "==": num == rhs, "!=": num != rhs,
            }[op]
        if pattern.startswith("re:"):
            return re.search(pattern[3:], str(value)) is not None
        return fnmatch.fnmatchcase(str(value), pattern)
    return str(value) == str(pattern)


@dataclass
class PathRule:
    """One policy on a path.

    Attributes:
        tool:    tool name to match (glob, e.g. ``"bash"``, ``"web_*"``, ``"*"``)
        where:   ``arg_field (dotted) -> pattern``; all must match for a hit
        action:  ``"allow"`` | ``"deny"`` | ``""`` (empty → evaluate ``require``)
        require: scopes that must all be present in the granted authority (AND)
                 when ``action`` is empty
        id:      stable id for the audit log (optional)
    """

    tool: str
    where: Dict[str, Any] = field(default_factory=dict)
    action: str = ""
    require: List[str] = field(default_factory=list)
    id: str = ""

    def matches(self, tool_name: str, tool_input: dict) -> bool:
        if not fnmatch.fnmatchcase(tool_name, self.tool):
            return False
        for key, pat in (self.where or {}).items():
            if not _match_value(pat, _get(tool_input or {}, key)):
                return False
        return True


@dataclass
class PathPolicy:
    """Ordered path rules; first match wins. Put ``deny`` rules first.

    Attributes:
        rules:    ordered list of :class:`PathRule`
        default:  ``"allow"`` (opt-in; unmatched paths pass) or ``"deny"``
                  (deny-by-default once your path map is complete)
        severity: severity of a blocked path; defaults to ``"critical"`` so it
                  trips ``block_on_critical`` like the danger rules.
    """

    rules: List[PathRule] = field(default_factory=list)
    default: str = "allow"
    severity: str = "critical"

    def _violation(self, rule_id: str, description: str, matched: str) -> Violation:
        return Violation(
            rule_id=f"{PATH_POLICY_RULE_ID}:{rule_id}",
            severity=self.severity,
            description=description,
            matched_value=matched,
        )

    def check(self, event: ToolUseEvent) -> List[Violation]:
        """Return a (possibly empty) list of path-policy violations for one event."""
        granted = set((event.provenance or {}).get("authority", []) or [])
        tool_name = event.tool_name
        tool_input = event.tool_input or {}

        for rule in self.rules:
            if not rule.matches(tool_name, tool_input):
                continue
            rid = rule.id or f"{rule.tool}:{rule.action or 'require'}"

            if rule.action == "deny":
                return [self._violation(
                    rid, f"Path policy denied '{tool_name}' by rule {rid}", rid)]
            if rule.action == "allow":
                return []

            # require: AND over granted authority ("*" granted = super-scope)
            if "*" in granted:
                return []
            missing = [s for s in rule.require if s not in granted]
            if missing:
                return [self._violation(
                    rid,
                    f"Tool '{tool_name}' path requires {list(rule.require)}; "
                    f"granted={sorted(granted) or '[]'}; missing {missing}",
                    ",".join(missing),
                )]
            return []

        if self.default == "deny":
            return [self._violation(
                "(default)",
                f"Path policy deny-by-default: '{tool_name}' matched no rule",
                tool_name,
            )]
        return []


__all__ = ["PathPolicy", "PathRule"]
