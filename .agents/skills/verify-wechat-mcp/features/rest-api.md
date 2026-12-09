# REST API (:8300)

The loopback FastAPI REST service exposes Bearer-authenticated endpoints for local scripts, unread triage, open loops, recalls, dossiers, Favorites, multimodal hybrid search, and on-demand sync while enforcing canonical `privacy_scope` (`PrivacyPolicy`) hide-lists and fail-closed metadata checks.

## Sub-features

- `rest-auth-guard` rejects missing or invalid Bearer tokens with HTTP `401` and `WWW-Authenticate: Bearer`.
- `rest-core-reads` serves `/api/stats`, `/api/chats`, `/api/sessions/resolve`, `/api/chats/{username}/messages`, `/api/chats/{username}/context`, `/api/contacts`, and `/api/search`.
- `rest-intelligence` serves `/api/unread`, `/api/open-loops`, `/api/recalls`, `/api/favorites`, `/api/dossier/{contact}`, `/api/index/stats`, and `/api/index/search`.
- `rest-sync` triggers an on-demand incremental sync refresh via `POST /api/sync` (exercised end-to-end in [`realtime-sync.md`](./realtime-sync.md)).
- `rest-validation` returns HTTP `422` when `/api/chats/{username}/context` is called without `server_id` or `around_time`.
- `rest-privacy-scope` enforces canonical `privacy_scope` hide-lists across chats, messages, context, contacts, search, dossier (`found: false, excluded: true`), favorites, recalls, open loops, unread, and index search (with accurate `has_more` pagination), and fails closed with HTTP `503` on `PrivacyMetadataError` (for example, a symlinked `contact.db`).
- `rest-live-probe` performs read-only `GET` verification against an already running host `:8300` instance using `~/.local/share/wechat-mcp/runtime/api-token` without mutating state.

## How to get to it (user POV)

- Start the standalone REST server with `wechat-mcp api --host 127.0.0.1 --port 8300` (or `wechat-mcp serve --mode all --port 8300 --mcp-port 8301`).
- Read the `0600` Bearer token from `<runtime_dir>/api-token`.
- Send HTTP requests with `-H "Authorization: Bearer $(cat <runtime_dir>/api-token)"` to `http://127.0.0.1:<port>/api/...`.

## Driving it with verify_wechat_mcp.py

Preconditions:

- Isolated stack is launched via `verify_wechat_mcp.py launch --run-id "$RUN_ID"` (bound to an ephemeral port so any host `:8300` instance is untouched).
- `verify_wechat_mcp.py doctor --run-id "$RUN_ID"` returns exit code `0`.

- **Full sandbox REST sweep.** Exercise 401 auth rejection, all 14 GET endpoints, 422 context validation, and an ephemeral isolated privacy probe (`WECHAT_EXCLUDED_CONTACTS=wxid_alice` hiding Alice from `/api/dossier/Alice` with `found: false, excluded: true` and `/api/chats`, followed by symlinked `contact.db` failing closed with HTTP `503`). Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature rest-api`. Exit code `0` and `/tmp/verify-wechat-mcp-evidence/$RUN_ID/rest-api.json` report `"passed": true`, `auth_guard == {"no_token": 401, "bad_token": 401}`, `context_missing_anchor.status == 422`, `privacy_scope_excluded == true`, `privacy_fail_closed_503 == true`, and HTTP `200` on every standard read endpoint.
- **Direct curl spot-check (sandbox).** Verify auth enforcement from a shell without echoing the token:
  ```bash
  API_URL=$(.venv/bin/python -c "import json; print(json.load(open('/tmp/verify-wechat-mcp-run-$RUN_ID/state.json'))['api_url'])")
  curl -s -o /dev/null -w "%{http_code}\n" "$API_URL/api/stats"
  ```
  Prints `401`.
- **Read-only live `:8300` check.** Probe an active host `:8300` server read-only (GET only, never `POST /api/sync`). Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py live-audit --run-id "live-$RUN_ID" --api-port 8300`. `/tmp/verify-wechat-mcp-evidence/live-$RUN_ID/live-audit.json` reports `checks.live_rest.passed == true` and `unauth_status == 401` (or `reachable: false` with the unmet precondition if `:8300` is stopped).

## Gotchas

- Never start a sandbox server on port `8300` when the user already has a live `wechat-mcp api` listening on `127.0.0.1:8300`; `verify_wechat_mcp.py launch` refuses to bind an occupied port.
- Never print or log the contents of `api-token` in stdout, artifacts, or chat replies.
- `api/server.py` enforces unified `privacy_scope` (`PrivacyPolicy`) filtering across `/api/chats`, `/api/sessions/resolve`, `/api/chats/{username}/messages`, `/api/chats/{username}/context`, `/api/contacts`, `/api/search`, `/api/dossier/{contact}`, `/api/favorites`, `/api/index/search`, `/api/open-loops`, `/api/unread`, and `/api/recalls`, returning `excluded: true` on directly queried hidden targets and accurate `has_more` flags after post-filtering.
- When a non-empty `PrivacyPolicy` is active and privacy metadata cannot be loaded safely (for example, `contact.db` is a symlink or unreadable), `SessionMetaIndex.build()` raises `PrivacyMetadataError` and `api/server.py` returns HTTP `503` fail-closed rather than leaking unfiltered rows.
- `/api/recalls` returns `available: false` cleanly without auto-creating `recall-archive.sqlite` if no recall archive exists yet.
