"""Layer C — out-of-process enforcement (the broker), phase 1.

A separate process that answers one question — *may this tool call proceed?* —
using the **same** `PathPolicy` / `AuthorityPolicy` as in-process Layer B, but at
a boundary the agent cannot bypass. The agent asks; it cannot take.

Phase 1 is the decision point: allow / deny only (credential minting and the
tool-call gateway are later phases; see docs/layer-c-broker.md).

Key inversion vs. the in-process logger: the logger is deliberately **fail-open**
(it must never break the agent loop). The broker is the enforcement boundary, so
it **fails CLOSED** — if policy cannot be evaluated, or the tamper-evident write
fails, the answer is *deny*. No answer ⇒ no capability.

Library use:

    from agentlens import Broker, PathPolicy, PathRule
    from agentlens.broker import serve_unix

    broker = Broker(
        path_policy=PathPolicy(rules=[
            PathRule(tool="bash", where={"command": "re:rm\\s+-rf"}, action="deny"),
        ]),
        log_path="./broker_audit.jsonl",   # decisions are hash-chained
    )
    serve_unix(broker, "/tmp/agentlens.sock")   # blocks, serving JSON-line requests

Wire protocol (phase 1, intentionally tiny): one JSON object per connection
`{"tool": str, "input": dict, "provenance": dict}` → one JSON line
`{"decision": "allow"|"deny", "reason": str, "audit_id": str, "violations": [...]}`.
"""
from __future__ import annotations

import json
import os
import socket
import threading
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from .models import ToolUseEvent, normalize_provenance
from .rules import Violation
from .authority import AuthorityPolicy
from .path_policy import PathPolicy
from .writers.base import BaseWriter
from .writers.file import FileWriter


@dataclass
class BrokerDecision:
    allow: bool
    reason: str
    audit_id: str = ""
    violations: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "decision": "allow" if self.allow else "deny",
            "reason": self.reason,
            "audit_id": self.audit_id,
            "violations": self.violations,
        }


class Broker:
    """Out-of-process policy decision point. Fails closed.

    Args:
        path_policy / authority_policy: the same objects used in Layer B.
        writer: optional :class:`BaseWriter`; when set, every decision is written
            tamper-evidently (hash chain) before the answer is returned. Prefer
            passing ``log_path`` to get a :class:`FileWriter` for free.
        log_path: convenience — if given and ``writer`` is None, a FileWriter is
            created at this path.
    """

    def __init__(
        self,
        path_policy: Optional[PathPolicy] = None,
        authority_policy: Optional[AuthorityPolicy] = None,
        writer: Optional[BaseWriter] = None,
        log_path: Optional[str] = None,
    ):
        self.path_policy = path_policy
        self.authority_policy = authority_policy
        self.writer = writer or (FileWriter(log_path) if log_path else None)

    def authorize(self, tool: str, tool_input: Optional[dict] = None,
                  provenance=None) -> BrokerDecision:
        event = ToolUseEvent(
            tool_name=tool or "",
            tool_input=tool_input or {},
            provenance=normalize_provenance(provenance),
        )
        # 1) evaluate policy — fail CLOSED on any error
        try:
            violations: List[Violation] = []
            if self.authority_policy is not None:
                violations += self.authority_policy.check(event)
            if self.path_policy is not None:
                violations += self.path_policy.check(event)
        except Exception as e:  # pragma: no cover - defensive
            return BrokerDecision(False, f"policy_error_fail_closed:{type(e).__name__}")

        blocked = any(getattr(v, "severity", "") == "critical" for v in violations)
        event.violations = [asdict(v) for v in violations]

        # 2) record the decision (hash-chained) BEFORE answering — fail CLOSED
        audit_id = ""
        if self.writer is not None:
            try:
                self.writer.write(event)
                audit_id = getattr(event, "entry_hash", "")
            except Exception:
                return BrokerDecision(False, "audit_write_failed_fail_closed")

        if blocked:
            rids = ",".join(
                getattr(v, "rule_id", "") for v in violations
                if getattr(v, "severity", "") == "critical"
            )
            return BrokerDecision(False, f"deny:{rids}", audit_id, event.violations)
        return BrokerDecision(True, "allow", audit_id, event.violations)


def handle_request(broker: Broker, raw: bytes) -> bytes:
    """Decode one JSON request, authorize, encode one JSON response line.

    Malformed input fails closed (deny). Pure function — unit-testable without a
    socket.
    """
    try:
        req = json.loads(raw.decode("utf-8"))
        dec = broker.authorize(req.get("tool"), req.get("input"), req.get("provenance"))
        resp = dec.to_dict()
    except Exception as e:
        resp = {"decision": "deny", "reason": f"bad_request_fail_closed:{type(e).__name__}",
                "audit_id": "", "violations": []}
    return (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")


def serve_unix(broker: Broker, socket_path: str, _ready: Optional[threading.Event] = None) -> None:
    """Serve authorization requests over a Unix stream socket (blocks).

    One JSON object per connection in, one JSON line out. The socket file is
    replaced if it already exists. ``_ready`` is set once the socket is listening
    (used by tests).
    """
    try:
        os.unlink(socket_path)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(socket_path)
    srv.listen(16)
    if _ready is not None:
        _ready.set()
    try:
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=_serve_conn, args=(broker, conn), daemon=True).start()
    finally:
        srv.close()
        try:
            os.unlink(socket_path)
        except FileNotFoundError:
            pass


def _serve_conn(broker: Broker, conn: socket.socket) -> None:
    with conn:
        conn.settimeout(5)
        try:
            data = conn.recv(65536)
        except Exception:
            conn.sendall(handle_request(broker, b""))
            return
        conn.sendall(handle_request(broker, data))


__all__ = ["Broker", "BrokerDecision", "serve_unix", "handle_request"]
