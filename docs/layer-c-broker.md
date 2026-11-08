# Layer C — out-of-process enforcement (the broker)

**Status:** Phase 1 shipped in v0.13.0 (`Broker`, decision point, fail-closed);
phases 2–4 are RFC · **Extends Layer B**

One line: move the gate from *inside* the agent (cooperative, bypassable) to a
*separate process the agent cannot bypass*, by controlling something the agent
needs and does not itself hold — credentials and egress.

---

## 1. Why — the honest gap in Layers A/B

Layers A (record) and B (in-process enforcement: `AuthorityPolicy`, `PathPolicy`)
share one trust assumption: **the agent cooperates**. Everything runs in the
agent's own process, reached through `AuditedAnthropic`. A well-meaning deployer
who wires agentlens in gets accountability and least-privilege. But an agent that
is adversarial, prompt-hijacked, or shipped with a compromised dependency can:

- never import agentlens, or call the tool/credential directly;
- disable or monkeypatch the gate;
- act, then not write the log.

So Layer B is a **seatbelt**, not a **jail**. It is honest to say agentlens today
makes *your* agents provably well-behaved and accountable — it does **not** stop a
rogue agent. "Containment" in the strict sense needs the enforcement point to live
somewhere the agent cannot reach.

## 2. The principle

There are only three places a gate is un-bypassable by in-process code, because
they are **outside** the agent:

1. the **OS/kernel** (seccomp, containers, gVisor, microVM) — narrows the syscall
   and filesystem horizon;
2. the **network egress** chokepoint — all traffic must pass a point the agent
   does not control;
3. **credential issuance** — the agent holds no standing secret; a broker mints
   short-lived, scoped capabilities per request.

agentlens does not try to be the kernel or the firewall. Layer C claims (3) and a
slice of (2): **a broker that holds the secrets and runs the policy, and a gateway
that mediates tool calls.** The agent is reduced to *asking*; it cannot *take*.

## 3. Architecture

```
┌──────────────────────┐        ask (tool, args, provenance)        ┌───────────────────────────┐
│  agent process        │ ───────────────────────────────────────▶ │  agentlens broker (daemon) │
│  (sandboxed, NO creds │                                            │  • holds real creds (vault)│
│   NO direct egress)   │ ◀─────────────────────────────────────── │  • runs PathPolicy /        │
│                        │   scoped short-lived token  OR  denial    │    AuthorityPolicy          │
└──────────┬───────────┘                                            │  • hash-chained audit       │
           │ mediated tool call (for networked tools)               │  • fail-CLOSED              │
           ▼                                                         └───────────────────────────┘
  ┌────────────────────┐   enforce + log every call   ┌───────────────┐
  │ agentlens gateway   │ ───────────────────────────▶│ MCP / HTTP tool│
  │ (egress chokepoint) │                             └───────────────┘
  └────────────────────┘
```

Two mechanisms, usable separately or together:

**(A) Credential broker — the strong lever.** The agent is started with *no*
ambient secrets. To perform an authenticated action it calls the broker:
`authorize(tool, input, provenance)`. The broker evaluates the *same* policy
objects as Layer B and either mints a **short-lived, narrowly-scoped** credential
(e.g. a 60-second token good for exactly `refund<=500` on account X) or denies.
A rogue agent cannot exceed scope because it never possessed a broader key.

**(B) Tool-call gateway — the egress chokepoint.** For networked tools (MCP
servers, HTTP APIs), route calls through an agentlens gateway that applies
`PathPolicy` per call out-of-process, can deny/transform, and logs
tamper-evidently. Combined with an OS/infra rule that the agent may only reach the
gateway, this closes the "call the tool directly" bypass.

## 4. API sketch

A single authorization endpoint, local Unix socket by default (sub-ms), reusing
today's policy code unchanged:

```
POST /authorize
{ "tool": "refund", "input": {"amount": 480, "account": "acct_123"},
  "provenance": {"agent_id": "billing-bot", "principal": "alice@corp",
                 "authority": ["refund:write"], "run_id": "..."} }

→ 200 { "decision": "allow",
        "capability": {"token": "…", "scope": "refund:write:acct_123",
                       "expires_in": 60},
        "audit_id": "sha256:…" }
→ 403 { "decision": "deny", "rule_id": "PATH_POLICY_BLOCKED:refund-cap",
        "reason": "amount >= 500", "audit_id": "sha256:…" }
```

Internally this is just:

```python
violations = path_policy.check(event) + authority_policy.check(event)
if any(v.severity == "critical" for v in violations):
    deny(...)          # fail-closed
else:
    mint_scoped_capability(...)
```

The policy you already wrote for Layer B runs **verbatim** in the broker. Only the
*placement* changed — in-process → out-of-process. That is the whole trick.

## 5. One inversion: Layer C fails CLOSED

The in-process logger is deliberately **fail-open** (it must never break the agent
loop). The broker is the opposite: it is the enforcement boundary, so if policy
can't be evaluated, the credential is **not** minted. No answer = no capability.
This asymmetry is intentional and must be documented loudly.

## 6. Threat model — honest scope

**Stops (even for a non-cooperative in-process agent):**

- exceeding granted scope — the agent never holds broad creds; the broker is the
  only path to a secret, and it enforces `PathPolicy`/`AuthorityPolicy`;
- silent action — every mint/deny is hash-chained before the capability is handed
  out, so there is tamper-evident evidence of intent, not just of completion;
- arbitrary exfiltration over mediated tools — the gateway + egress rule force
  traffic through a logged chokepoint.

**Does NOT stop (be explicit):**

- a full host compromise that escapes the sandbox or steals the broker's keys —
  that is kernel/infra territory, not an OSS SDK's;
- an agent legitimately granted broad authority (GIGO);
- side doors you leave open — a tool the agent can reach *without* the broker, or
  egress the firewall doesn't constrain;
- a truly autonomous rogue on a machine you don't operate — out of scope, and we
  should never imply otherwise.

The achievable goal is not "evil becomes impossible." It is **shrink the blast
radius, raise the cost of bypass, and guarantee evidence.** That is what "善性"
honestly means here.

## 7. Relationship to Layers A/B

| Layer | What | Placement | Trust model | Fails |
|---|---|---|---|---|
| A | record (tamper-evident) | in-process | cooperative | open |
| B | enforce (Authority/Path) | in-process | cooperative | open |
| **C** | **enforce via broker/gateway** | **out-of-process** | **adversarial-resistant** | **closed** |

Same `Provenance`, `AuthorityPolicy`, `PathPolicy`, `Violation`, hash chain. Layer
C is not a rewrite; it is a **relocation** of the Layer B evaluator to a boundary,
plus credential minting and a gateway.

## 8. Phased plan

1. **MVP broker** — `agentlens broker` serves `/authorize` over a Unix socket,
   reuses `PathPolicy`/`AuthorityPolicy`, logs decisions via `FileWriter`
   (hash-chained), fail-closed. No secrets yet: returns allow/deny only. Ships the
   relocation + the fail-closed inversion; immediately useful as an out-of-process
   decision point.
2. **Capability minting** — pluggable `CapabilityIssuer` (static map → Vault/STS)
   that turns an allow into a short-lived scoped token. The agent-side thin client
   swaps direct cred use for `broker.authorize(...)`.
3. **MCP / HTTP gateway** — proxy mode applying `PathPolicy` per call; reference
   wiring for "agent may only reach the gateway."
4. **Intersection rule** — scope every capability to `agent-role ∩ principal's
   current permissions`, using provenance lineage (`parent_run_id`) to avoid stale
   authority.

## 9. Non-goals

- Becoming an identity provider, a firewall, or a sandbox — agentlens is the
  **policy brain and the evidence**, composed with OS/infra muscle.
- Preventing wrongdoing by agents on infrastructure we do not control.
- Any LLM in the decision path — the evaluator stays deterministic.
