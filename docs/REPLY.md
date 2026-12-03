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
| `ledger.py` | Durable idempotent outbound queue (states `pending`/`unwired`/`sent`/`failed`) |
| `rules.py` | Declarative match + body templating |
| `sources.py` | `ListSource`, `ReaderPollSource` (polls `HistoryReader`) |
| `transport.py` | `NoopTransport` (default) and `CommandTransport` (external helper) |
| `engine.py` | `ReplyEngine`: ingest -> match -> enqueue -> flush |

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

`wxrev/harness/wxsend` is a working, injection-free transport: it drives the official
WeChat UI with synthetic events (open chat by search, paste body, click Send).

```
wechat-mcp reply --rules rules.json \
  --transport-cmd "<WXREV_DIR>/harness/wxsend json"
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

## Safety

- Rules are deterministic — no LLM, no unbounded chatter.
- Replies are deduped by `reply:<session>:<msg_id>` (idempotency key).
- `OutboundLedger.set_paused(True)` stops delivery while still accepting new requests.
- During testing, target a self chat (文件传输助手) and whitelist the session in the
  rules; do not point `--transport-cmd` at a real transport until validated.
