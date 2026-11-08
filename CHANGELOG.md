# Changelog

All notable changes to `agentlens-io` are documented here.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/).

## [0.13.0] — Layer C broker (out-of-process enforcement, phase 1)

- `Broker`: an out-of-process decision point that answers "may this tool call
  proceed?" using the **same** `PathPolicy` / `AuthorityPolicy` as in-process
  Layer B, but at a boundary the agent cannot bypass (the agent asks; it cannot
  take). Phase 1 returns allow/deny only — credential minting and the tool-call
  gateway are later phases (see `docs/layer-c-broker.md`).
- **Fails CLOSED** — the inverse of the fail-open in-process logger. If policy
  cannot be evaluated, or the hash-chained decision write fails, the answer is
  *deny*. Decisions are written (hash chain) before the answer is returned.
- `serve_unix(broker, socket_path)` serves a tiny JSON-line protocol over a Unix
  stream socket; `handle_request()` is the pure, socket-free core.
- Reuses `ToolUseEvent`, `Violation`, the writers and the hash chain unchanged —
  Layer C is a *relocation* of the Layer B evaluator to a boundary, not a rewrite.

## [0.12.0] — policies-on-paths

- `PathPolicy` / `PathRule`: per-tool-call policy on the *path*
  (tool name + argument/resource patterns), evaluated deterministically at the
  pre-execution gate. Rules match on glob / regex / numeric-comparison over tool
  arguments and resolve to allow / deny / require(scopes).
- First-match-wins (ordered, firewall-style). `default="allow"` (opt-in) or
  `default="deny"` (deny-by-default once your path map is complete).
- A `deny` or an unmet `require` raises a **critical** `Violation`, blocked by
  the same `block_on_critical` gate as the danger rules and `AuthorityPolicy`.
- The decision is a normal `Violation`, so it flows through the existing
  whitelist, pre-execution gate, hash chain and callbacks unchanged.
- Opt-in: no `path_policy` → behaviour identical to v0.11. `PathPolicy`
  generalizes `Whitelist` (suppression on paths) and `AuthorityPolicy`
  (scopes on tools) into one policies-on-paths layer. No LLM in the evaluator.

## [0.11.0] — authority enforcement

- `AuthorityPolicy`: a tool whose required scopes are not all present in the
  event's `provenance.authority` raises a critical `Violation`, blocked by the
  same `block_on_critical` gate. Record (v0.10) → enforce (v0.11).
- Opt-in (no policy → identical to v0.10). AND semantics over granted scopes;
  `"*"` in granted authority is a super-scope; `default_required` enables
  deny-by-default for unmapped tools.

## [0.10.0] — provenance

- `Provenance` (`agent_id` / `principal` / `authority` / `run_id` /
  `parent_run_id`) stamped onto every event and covered by the hash chain, so a
  reader can prove *who* caused an action and *under what authority*.
- `Provenance.from_env()` reads identity from `AGENTLENS_*` env vars for
  hosted/CI agents. Recording only — enforcement arrives in v0.11.

## [0.9.0] — streaming support

- `messages.stream()` is now wrapped on both the sync (`AuditedAnthropic`) and
  async (`AsyncAuditedAnthropic`) clients.
- Text/event iteration passes through read-only — the byte stream the caller
  sees is identical to the unwrapped SDK.
- The audit write and the pre-execution gate run exactly once, when the message
  completes (`get_final_message()`) or when the `with` block exits if the caller
  only consumed text — so streaming callers cannot silently skip the log.
- `block_on_critical` / custom `on_pre_execution` hooks fire in streaming too,
  raising `PreExecutionBlockedError` before the caller can act on tool_use.

## [0.8.0] — feedback loop

- Suggestion-only whitelist proposals: aggregate suppressed violations from the
  audit log and propose (never auto-apply) whitelist rules.

## [0.7.0] — async client

- `AsyncAuditedAnthropic`, a drop-in for `anthropic.AsyncAnthropic`, with the
  same audit logging and pre-execution blocking.

## [0.6.0] — Claude Code hooks integration

- PreToolUse blocking + PostToolUse audit outside the SDK wrapper.

## [0.5.0] — whitelist

- Whitelist-based false-positive suppression (`Whitelist`, `WhitelistRule`).

## [0.4.0] — tamper detection

- SHA-256 hash chain over log entries for tamper detection.

## [0.3.0] — pre-execution hook & CLI

- Pre-execution hook, `PreExecutionBlockedError`, `block_on_critical`.
- CLI viewer (`python -m agentlens view audit.jsonl`).
- GitHub Actions auto-publish to PyPI on tag.

## [0.2.0]

- `PostgresWriter` for Neon/PostgreSQL.
- Rule-based danger detection + GitHub Actions CI.
- Renamed package to `agentlens-io` for PyPI.

## [0.1.0]

- Initial release: `AuditedAnthropic`, `FileWriter` (append-only JSONL),
  basic tool_use / tool_result capture.
