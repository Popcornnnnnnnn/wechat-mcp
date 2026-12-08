# Auto-reply pipeline

A deterministic, idempotent reply loop layered on the existing read API. It reads
inbound messages, matches configurable rules, durably queues replies, and delivers
them through a pluggable **send transport**. The real WeChat send primitive plugs
into that transport; until then the default transport is a no-op that keeps replies
`unwired` in the ledger.

This lives outside the 40 MCP tools, so the tool contract is unchanged.

## Flow

```
HistoryReader / EventJournal  ->  RuleSet.match  ->  OutboundLedger (SQLite)
                                                        |
                                                  ReplyEngine.flush
                                                        |
                                                  SendTransport.send
```

Package: `src/wechat_mcp/reply/`

| Module | Role |
|---|---|
| `models.py` | `IncomingMessage`, `OutboundRequest`, `SendResult`, `DeliveryState` |
| `ledger.py` | Durable idempotent outbound queue (`pending`/`sending`/`staged`/`unwired`/`sent`/`failed`/`awaiting_approval`/`rejected`) |
| `rules.py` | Declarative match + body templating |
| `sources.py` | `ListSource`, `ReaderPollSource` (polls `HistoryReader`) |
| `transport.py` | `NoopTransport` (default), `CommandTransport`, and `HttpSendTransport` |
| `engine.py` | `ReplyEngine`: ingest -> match -> enqueue -> guarded flush with jitter |
| `../send_policy.py` | `SendSafetyPolicy`: allowlist, group block, rate/quota limits, dedupe, quiet hours, breaker, approvals |

## CLI

```
wechat-mcp reply --rules reply-rules.example.json --once --db-dir <decrypted_dir>
wechat-mcp reply --rules rules.json --interval 10 --transport-cmd "/path/to/send-helper"
```

- `--once` runs a single poll + ingest + flush and prints a JSON summary.
- Without `--transport-cmd` the transport is `NoopTransport`: replies are queued and
  marked `unwired` (proving the whole pipeline) but not sent.
- The ledger defaults to `<runtime_dir>/reply-queue.sqlite`; override with `--ledger`.
- Sessions come from the rules; a catch-all rule (no `session`) polls recent chats.

## Rules JSON

```json
{
  "rules": [
    {
      "name": "greet",
      "session": "wxid_example",
      "match": "contains",
      "pattern": "hello",
      "body": "Hi {sender}! (auto-reply)",
      "priority": 10
    }
  ]
}
```

Fields: `name`, `body`, `session` (omit for any), `match` (`any`|`contains`|`exact`|`regex`),
`pattern`, `reply_quote`, `allow_group`, `enabled`, `priority`. Highest priority wins;
first match per inbound message. Body placeholders: `{body}`/`{text}`, `{sender}`,
`{sender_wxid}`, `{session}`, `{msg_id}`.

## Wiring the real send primitive

Implement a small helper that satisfies this contract and point `--transport-cmd` at it:

- **stdin**: one JSON object `{"idempotency_key", "target", "body", "source_msg_id", "reply_to", "metadata"}`
- **stdout**: one JSON object `{"state": "sent"|"failed"|"unwired", "detail": "..."}`
- **non-zero exit** -> treated as `failed`.

That helper is the place to call the reverse-engineered send path (the instrumented
client driver). The ledger guarantees a given inbound message is delivered at most
once, so retries are safe.

## CGEvent send transport (`wxsend`)

An optional injection-free send helper — maintained in the companion open-source
repository [Popcornnnnnnnn/wechat-send-bridge](https://github.com/Popcornnnnnnnn/wechat-send-bridge) — drives the official WeChat UI with synthetic events (open chat by search, verify recipient header with Apple Vision OCR, paste body, click Send).

```
wechat-mcp reply --rules rules.json \
  --transport-cmd "<SEND_HELPER_DIR>/wxsend json"
```

It reads the standard transport JSON on stdin. For the search step it uses
`display_name` (top-level, or `metadata.display_name`). The pipeline fills that in
automatically: a rule's optional `target_name` wins; otherwise it resolves the session
with `HistoryReader.sender.resolve_display_name` (this returns the localized name, e.g.
`文件传输助手`, so set `target_name` when your WeChat UI is in another language);
otherwise it falls back to the raw session id.

Rules example with an explicit display name:

```json
{ "name": "greet", "session": "filehelper", "target_name": "File Transfer",
  "match": "any", "body": "auto-reply: {body}" }
```

Requirements / caveats:

- The helper needs **Accessibility** permission (it posts `CGEvent`).
- It uses window-relative coordinates; retune with `wxsend bounds` + `WS_*` env if the
  window is resized.
- WeChat's login panel is Secure-Input protected, so log in manually; `wxsend` drives
  the logged-in window only.
- **Draft-only staging (`draft_only=True` / `wechat-mcp send --stage`):** When pairing with `wechat-send-bridge` (`POST /send`), passing `draft_only=True` in `wechat_core_send_text` or `--stage` in `wechat-mcp send` pastes the draft into the WeChat composer without pressing Send, fails closed unless the adapter confirms `state="staged"` (or `draft_only=true` when `state` is omitted), records `state="staged"` in `wechat-mcp`'s local `OutboundLedger` without consuming local send-rate/daily quotas (note: `wechat-send-bridge`'s own `SendGuard` still tracks staged requests in its guard/dedupe windows), handles bridge HTTP `202` `approval_required` responses as `awaiting_approval` without triggering retries, and blocks reusing the same `idempotency_key` across draft and non-draft sends.

## Safety & Outbound Guardrails

> [!IMPORTANT]
> Outbound guardrails reduce accidental bursts, unwanted recipients, XML/appmsg leaks, and retry storms, but **no client-side guardrail can guarantee zero platform enforcement or zero account risk**. Keep outbound disabled unless needed, start with `filehelper` only, and use conservative limits.

By default (`SendSafetyPolicy`), both `wechat-mcp send` / `wechat_core_send_text` and `wechat-mcp reply` enforce atomic SQLite-backed guardrails (`BEGIN IMMEDIATE`) before claiming any outbound message:

- **Allowlist-first (`require_allowlist=True`)**: Only `filehelper` and explicitly listed `WECHAT_SEND_ALLOWED_TARGETS` are permitted unless you opt out (`WECHAT_SEND_REQUIRE_ALLOWLIST=0`). `WECHAT_SEND_BLOCKED_TARGETS` always wins (including against `filehelper`).
- **Group chats disabled by default (`allow_groups=False`)**: `*@chatroom` and `*@im.chatroom` targets are blocked unless `WECHAT_SEND_ALLOW_GROUPS=1` is set.
- **Content checks**: Plain text is capped at `max_body_length=500` (`WECHAT_SEND_MAX_BODY_LENGTH`), and XML / `appmsg` / `sysmsg` envelopes are blocked (`WECHAT_SEND_BLOCK_XML=1`).
- **Rate limits & sliding-window quotas**:
  - Minimum `10s` per target (`WECHAT_SEND_MIN_TARGET_INTERVAL`) and `3s` global spacing (`WECHAT_SEND_MIN_GLOBAL_INTERVAL`)
  - `3/min` (`WECHAT_SEND_MAX_PER_MINUTE`), `25/hour` (`WECHAT_SEND_MAX_PER_HOUR`), `120/day` since local midnight (`WECHAT_SEND_MAX_PER_DAY`)
  - Normalized duplicate/broadcast dedupe within `300s` (`WECHAT_SEND_DEDUPE_WINDOW_SECONDS`, max `2` other distinct targets via `WECHAT_SEND_MAX_IDENTICAL_TARGETS`)
- **Quiet hours & jitter**: Optional `WECHAT_SEND_QUIET_HOURS="HH:MM-HH:MM"` (supports overnight spans such as `"23:30-07:30"`, with `filehelper` exempt when `WECHAT_SEND_QUIET_HOURS_EXEMPT_SELF=1`). `ReplyEngine` also applies bounded human-like spacing (`WECHAT_REPLY_JITTER_MIN_SECONDS=2.0` to `WECHAT_REPLY_JITTER_MAX_SECONDS=6.0`) between deliveries and defers remaining `pending` rows cleanly without failing them if a rate/quota/quiet-hours/pause gate hits.
- **Circuit breaker**: `2` consecutive delivery failures (`WECHAT_SEND_CIRCUIT_BREAKER_THRESHOLD=2`) automatically pause the queue (`paused=1`, `paused_reason="circuit_breaker: ..."`). Inspect and clear with `wechat-mcp send-queue resume` or `wechat_core_queue_control(paused=False)`.
- **Optional human approval queue (`WECHAT_SEND_APPROVAL_MODE`) & bridge control**: `"off"` (default), `"non_allowlist"`, or `"all"`. Note: for **macOS WeChat 4.2+** (`NSWindowSharingNone`), prefer `BRIDGE_TRANSPORT=ilink` (`wechat-mcp setup --outbound --outbound-mode ilink`) instead of GUI `wxsend`. Local and loopback bridge approvals/iLink senders are managed via CLI:
  ```bash
  wechat-mcp send-queue status
  wechat-mcp send-queue list
  wechat-mcp send-queue approve <idempotency_key>
  wechat-mcp send-queue reject <idempotency_key> --reason "..."
  wechat-mcp send-queue pause --reason "maintenance"
  wechat-mcp send-queue resume

  # Loopback bridge & official iLink Bot approval UX:
  wechat-mcp send-queue bridge-status
  wechat-mcp send-queue bridge-approvals
  wechat-mcp send-queue bridge-approve <approval_id>   # reconciles local OutboundLedger too
  wechat-mcp send-queue bridge-reject <approval_id> --reason "..."
  wechat-mcp send-queue ilink-senders --status pending
  wechat-mcp send-queue ilink-approve <sender_id> --name "Display Name"
  wechat-mcp send-queue ilink-reject <sender_id>
  wechat-mcp send-queue review                         # interactive loop across all pending queues
  ```
- Rules in `ReplyEngine` remain deterministic — no LLM, no unbounded chatter, and replies are deduped by `reply:<session>:<msg_id>`.
