"""Tests for Layer B, step 3 — policies on paths (tool + arguments)."""
from unittest.mock import MagicMock, patch

import pytest

from agentlens import AuditedAnthropic, PathPolicy, PathRule, Provenance
from agentlens.path_policy import PATH_POLICY_RULE_ID
from agentlens.models import ToolUseEvent, PreExecutionBlockedError
from agentlens.writers.base import BaseWriter


class MemoryWriter(BaseWriter):
    def __init__(self):
        self.events = []

    def write(self, event) -> None:
        self.events.append(event)


def make_tool_use_block(name="bash", input=None, id="toolu_test01"):
    block = MagicMock()
    block.type = "tool_use"
    block.id = id
    block.name = name
    block.input = input or {"command": "echo hi"}
    return block


def make_response(blocks, model="claude-opus-4-6"):
    resp = MagicMock()
    resp.content = blocks
    resp.model = model
    return resp


def _event(tool_name, tool_input, authority=None):
    return ToolUseEvent(
        tool_name=tool_name,
        tool_input=tool_input,
        provenance={"authority": authority or []},
    )


def _blocked(viols):
    return viols and all(v.rule_id.startswith(PATH_POLICY_RULE_ID) for v in viols)


# ── PathPolicy.check (unit) ─────────────────────────────────────────────────

def test_deny_on_argument_regex():
    pol = PathPolicy(rules=[PathRule(tool="bash", where={"command": "re:rm\\s+-rf"}, action="deny")])
    assert _blocked(pol.check(_event("bash", {"command": "rm -rf /"})))
    assert pol.check(_event("bash", {"command": "ls -la"})) == []  # default allow


def test_require_scope_met_and_missing():
    pol = PathPolicy(rules=[PathRule(tool="write_file", where={"path": "/etc/*"}, require=["infra:write"])])
    assert pol.check(_event("write_file", {"path": "/etc/passwd"}, ["infra:write"])) == []
    assert _blocked(pol.check(_event("write_file", {"path": "/etc/passwd"}, ["repo:read"])))


def test_numeric_comparison_deny_even_with_wildcard_grant():
    pol = PathPolicy(rules=[PathRule(tool="refund", where={"amount": ">=500"}, action="deny")])
    assert _blocked(pol.check(_event("refund", {"amount": 500}, ["*"])))  # deny is absolute
    assert pol.check(_event("refund", {"amount": 200})) == []


def test_allow_rule_short_circuits():
    pol = PathPolicy(rules=[PathRule(tool="web_*", where={"url": "https://docs.*"}, action="allow")])
    assert pol.check(_event("web_fetch", {"url": "https://docs.example.com"})) == []


def test_first_match_wins():
    # deny ordered first beats a later allow for the same path
    pol = PathPolicy(rules=[
        PathRule(tool="bash", where={"command": "re:rm"}, action="deny", id="no-rm"),
        PathRule(tool="bash", action="allow", id="bash-ok"),
    ])
    assert _blocked(pol.check(_event("bash", {"command": "rm x"})))
    assert pol.check(_event("bash", {"command": "echo x"})) == []  # matches allow


def test_default_deny_blocks_unmatched():
    pol = PathPolicy(rules=[PathRule(tool="web_*", action="allow")], default="deny")
    assert pol.check(_event("web_fetch", {"url": "x"})) == []
    assert _blocked(pol.check(_event("bash", {"command": "ls"})))


def test_wildcard_grant_satisfies_require():
    pol = PathPolicy(rules=[PathRule(tool="deploy", require=["prod:write"])])
    assert pol.check(_event("deploy", {}, ["*"])) == []


# ── Integration through AuditedAnthropic ────────────────────────────────────

@patch("agentlens.client.anthropic.Anthropic")
def test_denied_path_is_blocked(mock_cls):
    writer = MemoryWriter()
    mock_client = MagicMock()
    mock_cls.return_value = mock_client
    mock_client.messages.create.return_value = make_response([
        make_tool_use_block(name="bash", input={"command": "rm -rf /"})
    ])

    client = AuditedAnthropic(
        writer=writer,
        block_on_critical=True,
        path_policy=PathPolicy(rules=[
            PathRule(tool="bash", where={"command": "re:rm\\s+-rf"}, action="deny"),
        ]),
    )
    with pytest.raises(PreExecutionBlockedError) as exc:
        client.messages.create(model="claude-opus-4-6", max_tokens=10,
                               messages=[{"role": "user", "content": "hi"}])
    assert len(writer.events) == 1
    assert any(v.rule_id.startswith(PATH_POLICY_RULE_ID) for v in exc.value.violations)


@patch("agentlens.client.anthropic.Anthropic")
def test_allowed_path_passes(mock_cls):
    writer = MemoryWriter()
    mock_client = MagicMock()
    mock_cls.return_value = mock_client
    mock_client.messages.create.return_value = make_response([
        make_tool_use_block(name="bash", input={"command": "ls -la"})
    ])

    client = AuditedAnthropic(
        writer=writer,
        block_on_critical=True,
        path_policy=PathPolicy(rules=[
            PathRule(tool="bash", where={"command": "re:rm\\s+-rf"}, action="deny"),
        ]),
    )
    client.messages.create(model="claude-opus-4-6", max_tokens=10,
                           messages=[{"role": "user", "content": "hi"}])
    ev = writer.events[0]
    assert not any(v["rule_id"].startswith(PATH_POLICY_RULE_ID) for v in ev.violations)


@patch("agentlens.client.anthropic.Anthropic")
def test_no_path_policy_is_backward_compatible(mock_cls):
    writer = MemoryWriter()
    mock_client = MagicMock()
    mock_cls.return_value = mock_client
    mock_client.messages.create.return_value = make_response([
        make_tool_use_block(name="bash", input={"command": "rm -rf /"})
    ])
    # No path_policy → no PreExecutionBlockedError from path layer
    client = AuditedAnthropic(writer=writer, block_on_critical=False)
    client.messages.create(model="claude-opus-4-6", max_tokens=10,
                           messages=[{"role": "user", "content": "hi"}])
    ev = writer.events[0]
    assert not any(v["rule_id"].startswith(PATH_POLICY_RULE_ID) for v in ev.violations)
