# Contributing to `ChatVault MCP`

Thank you for helping improve `ChatVault MCP` (`chatvault-mcp`). All contributions are licensed under **GNU GPL-3.0-or-later**.

## What to Expect

This is a one-person project. New issues and pull requests usually get a first reply within 48 hours; a full review can take longer.

- The first CI run from a new contributor waits for manual approval, so pending checks are normal.
- A pull request is merged once all CI checks pass and the review is done.
- If a week goes by without an answer, leave a comment. A reminder is welcome.

## Development Setup

Requirements: macOS (CI targets `macos-15`), Python `>=3.10` (pull requests test `3.10` and `3.13`; `3.11` and `3.12` run daily), and `uv` or `pip`.

```bash
git clone https://github.com/Popcornnnnnnnn/chatvault-mcp.git
cd chatvault-mcp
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

## Client update checks

For each new desktop client version **or build**, record the OS, client version and build, and ChatVault version. Start each result as **unverified**.

1. **Fresh setup first.** Can a new, isolated ChatVault profile open an authorized local database for the first time without reusing an existing profile, saved credentials or a cached snapshot? Leave the daily profile untouched. If this check fails or cannot run, keep the limitation visible in both READMEs.
2. **Existing setup.** Record whether a previously configured profile still works after the update. Report this result separately.
3. **Search and sync.** For each working setup, check a known message, a newly received test message and persistence after restart. Label synthetic tests and archive imports separately.

Report pass, fail or unverified for each check. Share only versions, outcomes and sanitized error codes. Keep private data, logs and credentials off GitHub.

## Testing Without Live Weixin Data

You do **not** need a live Weixin database, Full Disk Access, or SIP debugging changes to develop or test CLI, MCP, media, dossier, or index features:

```bash
TMPDEMO="$(mktemp -d)"
chatvault-mcp demo --dir "$TMPDEMO" --json
chatvault-mcp dossier wxid_alice --db-dir "$TMPDEMO/decrypted"
chatvault-mcp mcp --demo --demo-dir "$TMPDEMO" --core-only
```

The end-to-end blank-`HOME` test in `tests/test_clean_env_e2e.py` also exercises `doctor`, `setup`, `demo`, `dossier`, `find`, and live stdio FastMCP JSON-RPC calls in an isolated temporary directory.

## Repository Rules & Coding Standards

1. **GPL-3.0-or-later License Header:** Every `.py` file under `src/` and `tests/` must begin with the standard GPL-3.0 notice header (see existing source files). This is enforced automatically by `tests/test_sanitization.py`.
2. **Strict Privacy & Sanitization:** Never commit real `wxid`s, numeric `@chatroom` IDs (`8+` digits), SQLCipher/AES/XOR keys, Bearer tokens, private reverse-DNS bundle IDs, real contact names/chat contents, or hardcoded `/Users/<name>` paths. Use synthetic allowlisted identifiers (`wxid_test_*`, `wxid_alice`, `wxid_bob`, `robot_test@chatroom`, `USERNAME`, or pytest `tmp_path`).
3. **Documentation Sync:** Keep [docs/TOOLS.md](docs/TOOLS.md) and [docs/CONFIG.md](docs/CONFIG.md) aligned whenever changing CLI flags, FastMCP tool signatures, REST query parameters, or configuration options.
4. **Pull Requests:** Fill out `.github/PULL_REQUEST_TEMPLATE.md` and keep changes focused and minimal.
