# Contributing to `wechat-mcp`

Thank you for helping improve `wechat-mcp`. All contributions are licensed under **GNU GPL-3.0-or-later**.

## Development Setup

Requirements: macOS (CI targets `macos-15`), Python `>=3.10` (pull requests test `3.10` and `3.13`; `3.11` and `3.12` run daily), and `uv` or `pip`.

```bash
git clone https://github.com/Popcornnnnnnnn/wechat-mcp.git
cd wechat-mcp
uv venv && source .venv/bin/activate
uv pip install -e ".[dev,media]"
```

If you prefer standard `venv` + `pip`:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install --upgrade pip && pip install -e ".[dev,media]"
```

## Running Tests & Quality Gates

Run these checks before opening a pull request:

```bash
# Full test suite (includes blank-HOME E2E and sanitization tests)
pytest -q

# Ruff lint gate (configured in pyproject.toml)
uvx ruff check src tests

# Repository sanitization & GPL-3.0 header verification
pytest -q tests/test_sanitization.py

# Wheel & sdist packaging smoke check
python -m build
```

## Testing Without Live WeChat Data

You do **not** need a live WeChat database, Full Disk Access, or SIP debugging changes to develop or test CLI, MCP, media, dossier, or index features:

```bash
TMPDEMO="$(mktemp -d)"
wechat-mcp demo --dir "$TMPDEMO" --json
wechat-mcp dossier wxid_alice --db-dir "$TMPDEMO/decrypted"
wechat-mcp mcp --demo --demo-dir "$TMPDEMO" --core-only
```

The end-to-end blank-`HOME` test in `tests/test_clean_env_e2e.py` also exercises `doctor`, `setup`, `demo`, `dossier`, `find`, and live stdio FastMCP JSON-RPC calls in an isolated temporary directory.

## Repository Rules & Coding Standards

1. **GPL-3.0-or-later License Header:** Every `.py` file under `src/` and `tests/` must begin with the standard GPL-3.0 notice header (see existing source files). This is enforced automatically by `tests/test_sanitization.py`.
2. **Strict Privacy & Sanitization:** Never commit real `wxid`s, numeric `@chatroom` IDs (`8+` digits), SQLCipher/AES/XOR keys, Bearer tokens, private reverse-DNS bundle IDs, real contact names/chat contents, or hardcoded `/Users/<name>` paths. Use synthetic allowlisted identifiers (`wxid_test_*`, `wxid_alice`, `wxid_bob`, `robot_test@chatroom`, `USERNAME`, or pytest `tmp_path`).
3. **Documentation Sync:** Keep [docs/TOOLS.md](docs/TOOLS.md) and [docs/CONFIG.md](docs/CONFIG.md) aligned whenever changing CLI flags, FastMCP tool signatures, REST query parameters, or configuration options.
4. **Pull Requests:** Fill out `.github/PULL_REQUEST_TEMPLATE.md` and keep changes focused and minimal.
