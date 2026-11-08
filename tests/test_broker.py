"""Tests for Layer C, phase 1 — the out-of-process broker (fail-closed)."""
import json
import socket
import tempfile
import threading
from pathlib import Path

from agentlens import Broker, PathPolicy, PathRule, AuthorityPolicy, Provenance
from agentlens.broker import handle_request, serve_unix
from agentlens.writers.base import BaseWriter


class MemoryWriter(BaseWriter):
    def __init__(self):
        self.events = []

    def write(self, event) -> None:
        event.entry_hash = f"sha256:test{len(self.events)}"
        self.events.append(event)


class BoomWriter(BaseWriter):
    def write(self, event) -> None:
        raise IOError("disk full")


# ── Broker.authorize (unit) ─────────────────────────────────────────────────

def test_deny_on_path_rule():
    b = Broker(path_policy=PathPolicy(rules=[
        PathRule(tool="bash", where={"command": "re:rm\\s+-rf"}, action="deny"),
    ]))
    d = b.authorize("bash", {"command": "rm -rf /"})
    assert not d.allow and d.reason.startswith("deny:")


def test_allow_when_no_rule_matches():
    b = Broker(path_policy=PathPolicy(rules=[
        PathRule(tool="bash", where={"command": "re:rm\\s+-rf"}, action="deny"),
    ]))
    assert b.authorize("bash", {"command": "ls"}).allow


def test_authority_require_enforced():
    b = Broker(authority_policy=AuthorityPolicy(requirements={"bash": ["shell:exec"]}))
    denied = b.authorize("bash", {"command": "ls"},
                         Provenance(agent_id="x", authority=["repo:read"]))
    assert not denied.allow
    allowed = b.authorize("bash", {"command": "ls"},
                          Provenance(agent_id="x", authority=["shell:exec"]))
    assert allowed.allow


def test_no_policy_allows():
    # nothing configured to enforce → allow (fail-closed is about *errors*)
    assert Broker().authorize("bash", {"command": "rm -rf /"}).allow


def test_decision_is_hash_chained_when_writer_set():
    w = MemoryWriter()
    b = Broker(path_policy=PathPolicy(rules=[PathRule(tool="bash", action="allow")]), writer=w)
    d = b.authorize("bash", {"command": "ls"})
    assert len(w.events) == 1
    assert d.audit_id == "sha256:test0"


def test_fail_closed_when_audit_write_fails():
    b = Broker(path_policy=PathPolicy(rules=[PathRule(tool="bash", action="allow")]),
               writer=BoomWriter())
    d = b.authorize("bash", {"command": "ls"})
    assert not d.allow and d.reason == "audit_write_failed_fail_closed"


# ── wire protocol ───────────────────────────────────────────────────────────

def test_handle_request_roundtrip():
    b = Broker(path_policy=PathPolicy(rules=[
        PathRule(tool="refund", where={"amount": ">=500"}, action="deny"),
    ]))
    resp = json.loads(handle_request(b, json.dumps(
        {"tool": "refund", "input": {"amount": 500}}).encode()))
    assert resp["decision"] == "deny"
    ok = json.loads(handle_request(b, json.dumps(
        {"tool": "refund", "input": {"amount": 100}}).encode()))
    assert ok["decision"] == "allow"


def test_handle_request_malformed_fails_closed():
    resp = json.loads(handle_request(Broker(), b"not json"))
    assert resp["decision"] == "deny" and "fail_closed" in resp["reason"]


# ── Unix socket integration (in-process) ────────────────────────────────────

def test_serve_unix_roundtrip():
    b = Broker(path_policy=PathPolicy(rules=[
        PathRule(tool="bash", where={"command": "re:rm\\s+-rf"}, action="deny"),
    ]))
    with tempfile.TemporaryDirectory() as d:
        sock_path = str(Path(d) / "agentlens.sock")
        ready = threading.Event()
        t = threading.Thread(target=serve_unix, args=(b, sock_path, ready), daemon=True)
        t.start()
        assert ready.wait(timeout=5)

        def ask(payload):
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.connect(sock_path)
            c.sendall(json.dumps(payload).encode())
            data = c.recv(65536)
            c.close()
            return json.loads(data)

        assert ask({"tool": "bash", "input": {"command": "rm -rf /"}})["decision"] == "deny"
        assert ask({"tool": "bash", "input": {"command": "ls"}})["decision"] == "allow"
