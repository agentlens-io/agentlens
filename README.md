# agentlens

Tamper-evident audit logging for Claude agents — **Claude Code hooks** and Anthropic SDK. Local-first, append-only, OSS.

## Why

Anthropic logs API calls for their own safety monitoring — but that log is not yours.
When your Claude-powered agent takes an action, you need your own tamper-evident record:
for compliance (EU AI Act Art. 12, ISO/IEC 42001 A.6.2.8), incident response, and accountability.

**agentlens** captures every `tool_use` / `tool_result` event into a SHA-256 hash-chained JSONL file on your own machine — via **Claude Code hooks** (recommended) or as a drop-in Anthropic SDK wrapper. It can also **block dangerous tool calls before they execute** (deterministic rules, no LLM in the loop).

## Quickstart: Claude Code / Claude Agent SDK (v0.6.0+)

```bash
pip install agentlens-io
agentlens hook install   # prints the settings.json snippet
```

`.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "*", "hooks": [
        {"type": "command", "command": "agentlens hook pre --log ~/.agentlens/audit.jsonl --block critical"}
      ]}
    ],
    "PostToolUse": [
      {"matcher": "*", "hooks": [
        {"type": "command", "command": "agentlens hook post --log ~/.agentlens/audit.jsonl"}
      ]}
    ]
  }
}
```

Now every tool call in Claude Code is audit-logged, and `rm -rf /`-class commands are denied before execution:

```bash
agentlens view   ~/.agentlens/audit.jsonl        # colorized event viewer
agentlens summary ~/.agentlens/audit.jsonl       # per-session stats
agentlens verify ~/.agentlens/audit.jsonl        # ✅ hash-chain integrity / ❌ tamper detected
agentlens feedback ~/.agentlens/audit.jsonl --emit-code   # suggest whitelist rules from suppressed violations (v0.8.0+)
```

`feedback` reads the accumulated log — including the `suppressed_violations` that the whitelist keeps instead of deleting — and proposes narrowly-scoped `WhitelistRule`s for rules with a high false-positive rate. It is **suggestion-only**: it never rewrites your ruleset. A ruleset that auto-tunes from its own logs can be poisoned, so a human stays in the loop. Flags: `--min-occurrences N` (default 3), `--threshold F` (default 0.9), `--emit-code`.

Options: `--block critical|high|off` (default `critical`), `--whitelist rules.json` (false-positive suppression — suppressed violations stay in the log), `--standalone` (post-hook logs tool_use+result when no pre-hook is registered). Hooks are **fail-open**: the logger can never break your agent loop.

## Design principles

- **Read-only interception** — requests and responses are never altered
- **Append-only writes** — log entries cannot be edited after creation
- **No AI in the logger** — capture logic is deterministic code, not an LLM
- **Your data stays local** — FileWriter (default) writes to your own machine; no data leaves your environment

## Usage: SDK wrapper

```python
from agentlens import AuditedAnthropic

# Drop-in replacement for anthropic.Anthropic()
client = AuditedAnthropic(log_path="./audit.jsonl")

response = client.messages.create(
    model="claude-opus-4-6",
    max_tokens=1024,
    tools=[...],
    messages=[{"role": "user", "content": "..."}],
)
# Every tool_use and tool_result is now in audit.jsonl
```

### Async (v0.7.0+)

`AsyncAuditedAnthropic` is the drop-in for `anthropic.AsyncAnthropic` — same
audit logging and pre-execution blocking, awaited:

```python
from agentlens import AsyncAuditedAnthropic

client = AsyncAuditedAnthropic(log_path="./audit.jsonl", block_on_critical=True)

response = await client.messages.create(
    model="claude-opus-4-6",
    max_tokens=1024,
    tools=[...],
    messages=[{"role": "user", "content": "..."}],
)
# Raises PreExecutionBlockedError before a critical tool call reaches you.
```

### Streaming (v0.9.0+)

`messages.stream()` is wrapped too. Text passes through untouched; the audit
and the pre-execution gate fire when the message completes — before your code
reads the finished `tool_use` and acts on it. Works on the sync and async
clients:

```python
with client.messages.stream(
    model="claude-opus-4-6",
    max_tokens=1024,
    tools=[...],
    messages=[{"role": "user", "content": "..."}],
) as stream:
    for text in stream.text_stream:
        print(text, end="")
    message = stream.get_final_message()  # tool_use audited + gated here
# block_on_critical raises PreExecutionBlockedError before you touch tool_use.
```

### Provenance — who ran the agent (v0.10.0+)

The log answers *what* happened. Provenance adds *who* caused it and *under what
authority* — stamped onto every event so a reader can prove attribution later.

```python
from agentlens import AuditedAnthropic, Provenance

client = AuditedAnthropic(
    log_path="./audit.jsonl",
    provenance=Provenance(
        agent_id="deploy-bot",            # which agent
        principal="alice@corp",           # on whose behalf
        authority=["repo:read", "ci:run"],# scopes it was granted
        # run_id auto-generated; pass parent_run_id to record lineage
    ),
)
```

Hosted/CI agents usually get their identity from the platform via env, so
`Provenance.from_env()` reads `AGENTLENS_AGENT_ID`, `AGENTLENS_PRINCIPAL`,
`AGENTLENS_AUTHORITY` (comma/space separated), `AGENTLENS_RUN_ID`,
`AGENTLENS_PARENT_RUN_ID`. Provenance is covered by the hash chain, so tampering
with *who did it* breaks `verify` too. `agentlens view` shows a `by:` line per
call; `summary` breaks Tool Use down by agent. In v0.10 authority is *recorded*;
`AuthorityPolicy` (below) turns it into *enforcement*.

### Authority enforcement — stay inside the granted scope (v0.11.0+)

v0.10 recorded the `authority` an agent was granted. `AuthorityPolicy` enforces
it: a tool whose required scopes aren't all present in the agent's granted
authority raises a **critical** violation, blocked by the same
`block_on_critical` gate as the danger rules. Record → enforce.

```python
from agentlens import AuditedAnthropic, AuthorityPolicy, Provenance

client = AuditedAnthropic(
    log_path="./audit.jsonl",
    block_on_critical=True,
    provenance=Provenance(agent_id="deploy-bot", authority=["repo:read"]),
    authority_policy=AuthorityPolicy(
        requirements={"bash": ["shell:exec"], "web_search": ["web:fetch"]},
        # default_required=["*"] for deny-by-default once your scope map is complete
    ),
)
# deploy-bot was granted only repo:read → a bash tool_use is blocked before it runs.
```

Enforcement is **opt-in** (no policy → identical to v0.10, pure recording). A
tool is allowed iff *every* scope it requires is granted (AND semantics);
unmapped tools are allowed unless you set `default_required`. `"*"` in the
granted authority is a super-scope that allows everything.

### Policies on paths — stop *this call*, not the whole tool (v0.12.0+)

`AuthorityPolicy` draws the line at the *tool*. The real risk is often *which
call*: not `bash`, but `rm -rf`; not `refund`, but a refund over a limit.
`PathPolicy` moves the unit of control to the **path** = tool + arguments. Each
call is an authorization request resolved deterministically to allow / deny /
require(scopes), blocked by the same `block_on_critical` gate.

```python
from agentlens import AuditedAnthropic, PathPolicy, PathRule, Provenance

client = AuditedAnthropic(
    log_path="./audit.jsonl",
    block_on_critical=True,
    provenance=Provenance(agent_id="deploy-bot", authority=["repo:read"]),
    path_policy=PathPolicy(rules=[
        PathRule(tool="bash",       where={"command": "re:rm\\s+-rf"}, action="deny"),
        PathRule(tool="write_file", where={"path": "/etc/*"},          require=["infra:write"]),
        PathRule(tool="refund",     where={"amount": ">=500"},         action="deny"),
        PathRule(tool="web_*",      where={"url": "https://docs.*"},   action="allow"),
    ], default="allow"),
)
# rm -rf is denied; a /etc write needs infra:write; a refund >= 500 is denied.
```

Each `where` field matches an argument by glob (default), `re:` regex, or a
numeric comparison (`>=500`). Rules are ordered and **first-match-wins** (put
`deny` first); `default="deny"` turns the whole policy deny-by-default. The
decision is an ordinary `Violation`, so it is hash-chained and shown by
`agentlens view`. Opt-in: no `path_policy` → identical to v0.11. No LLM in the
evaluator. `PathPolicy` generalizes `Whitelist` and `AuthorityPolicy` into one
policies-on-paths layer.

### Out-of-process enforcement — the broker (v0.13.0+, phase 1)

Layers B above run *inside* the agent, so they are a seatbelt for a cooperative
agent — an adversarial or hijacked agent can simply not wire them in. To enforce
at a boundary the agent cannot bypass, run the **same** policy in a separate
process: the `Broker`. The agent asks "may this call proceed?"; it cannot take.

```python
from agentlens import Broker, PathPolicy, PathRule
from agentlens.broker import serve_unix

broker = Broker(
    path_policy=PathPolicy(rules=[
        PathRule(tool="bash", where={"command": "re:rm\\s+-rf"}, action="deny"),
    ]),
    log_path="./broker_audit.jsonl",   # decisions are hash-chained
)
serve_unix(broker, "/tmp/agentlens.sock")
```

Unlike the in-process logger (fail-open), the broker **fails closed**: if policy
can't be evaluated — or the tamper-evident write fails — the answer is *deny*.
Phase 1 is the decision point (allow/deny); credential minting and a tool-call
gateway are on the roadmap in [`docs/layer-c-broker.md`](docs/layer-c-broker.md),
which is also honest about what a broker can and cannot stop.

## Log format (JSONL)

```json
{"event_type": "tool_use", "tool_use_id": "toolu_01xxx", "tool_name": "bash", "tool_input": {"command": "ls -la"}, "model": "claude-opus-4-6", "timestamp": "2026-04-05T10:00:00+00:00", "session_id": "...", "provenance": {"agent_id": "deploy-bot", "principal": "alice@corp", "authority": ["repo:read"], "run_id": "..."}}
{"event_type": "tool_result", "tool_use_id": "toolu_01xxx", "result_content": "file1.txt\nfile2.txt", "is_error": false, "timestamp": "2026-04-05T10:00:01+00:00", "session_id": "...", "provenance": {"agent_id": "deploy-bot", "run_id": "..."}}
```

## Custom writer

```python
from agentlens.writers import BaseWriter

class MyWriter(BaseWriter):
    def write(self, event) -> None:
        # send to your own DB, S3, SIEM, etc.
        my_db.insert(event.to_json())

client = AuditedAnthropic(writer=MyWriter())
```

## Run tests

```bash
pip install -e ".[dev]"
pytest tests/
```

## License

MIT
