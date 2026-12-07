## Summary

<!-- Describe what this PR changes and why. Link any related issue (`Fixes #...`). -->

## Verification Checklist

- [ ] `pytest -q` passes locally (including `tests/test_sanitization.py` and `tests/test_clean_env_e2e.py`)
- [ ] `ruff check src tests` passes with zero errors
- [ ] Every new `.py` file under `src/` and `tests/` starts with the standard GPL-3.0-or-later header
- [ ] Zero real `wxid`, `uin`, `keys.json`, `api-token`, decryption keys, Bearer tokens, chat contents, or hardcoded `/Users/<name>` paths appear in the diff
- [ ] Relevant documentation (`docs/TOOLS.md`, `docs/CONFIG.md`) is updated if CLI flags, MCP tools, REST endpoints, or config keys changed

## Redacted `wechat-mcp doctor --json` Summary (Optional)

<!-- Only include if relevant to environment/packaging changes. NEVER paste `keys.json`, `api-token`, real `wxid`, `uin`, or tokens! -->
