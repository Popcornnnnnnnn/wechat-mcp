#!/usr/bin/env python3
"""Live & isolated verification harness for wechat-mcp on macOS.

Supports two strictly separated modes:
1. Isolated sandbox lifecycle (`launch` -> `doctor` -> `drive` -> `cleanup`):
   Creates a disposable synthetic WeChat 4.x workspace under /tmp with real
   SQLCipher 4 encrypted DBs, V2 .dat image, SILK v3 voice, .txt/.docx files,
   open-loop conversations, loopback embedding server, loopback webhook receiver,
   and an isolated FastAPI REST server on an ephemeral port (never colliding
   with a user's running :8300 instance).
2. Read-only live host audit (`live-audit`):
   Inspects the real macOS WeChat 4.x installation read-only (doctor including
   `media_decoders` readiness flags, daemon status, existing :8300 GET endpoints
   if active, MCP stdio with auto-sync disabled, open-loops, triggers --dry-run,
   and index search) while scrubbing all wxids, names, chat text, tokens, and
   keys from saved proof artifacts.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[4]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

TMP_ROOT = Path("/tmp").resolve()
RUN_PREFIX = "verify-wechat-mcp-run-"
EVIDENCE_ROOT = TMP_ROOT / "verify-wechat-mcp-evidence"
_DEMO_ACCT_WXID = "wxid_test_self_de30"
_SCRUBBED_SANDBOX_ENV_KEYS: Tuple[str, ...] = (
    "WECHAT_MCP_CORE_ONLY",
    "WECHAT_SEND_API",
    "WECHAT_SEND_BLOCKED_TARGETS",
    "WECHAT_EXCLUDED_CONTACTS",
    "WECHAT_EXCLUDED_GROUPS",
    "WECHAT_EXCLUDED_TAGS",
)
_WXID_RE = re.compile(r"\bwxid_[A-Za-z0-9_-]+\b", re.IGNORECASE)
_CHATROOM_RE = re.compile(r"\b[0-9A-Za-z_.-]+@(?:im\.)?chatroom\b", re.IGNORECASE)
_HEX_SECRET_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9_.-]{16,}", re.IGNORECASE)


def _find_python_and_cli() -> Tuple[str, str]:
    venv_py = REPO_ROOT / ".venv" / "bin" / "python"
    venv_cli = REPO_ROOT / ".venv" / "bin" / "wechat-mcp"
    if venv_py.is_file() and venv_cli.is_file():
        return str(venv_py), str(venv_cli)
    sibling_cli = Path(sys.executable).parent / "wechat-mcp"
    if sibling_cli.is_file():
        return sys.executable, str(sibling_cli)
    cli = shutil.which("wechat-mcp")
    if not cli:
        raise RuntimeError("wechat-mcp CLI not found in .venv/bin or PATH")
    return sys.executable, cli


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _run_dir_for(run_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run_id):
        raise ValueError(f"Invalid run_id: {run_id!r}")
    return TMP_ROOT / f"{RUN_PREFIX}{run_id}"


def _evidence_dir_for(run_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run_id):
        raise ValueError(f"Invalid run_id: {run_id!r}")
    return EVIDENCE_ROOT / run_id


def _sandbox_env(
    run_dir: Path,
    extra: Optional[Mapping[str, str]] = None,
    *,
    isolate_home: bool = False,
) -> Dict[str, str]:
    """Return a deterministic subprocess env for isolated sandbox verification calls."""
    env = dict(os.environ)
    for key in _SCRUBBED_SANDBOX_ENV_KEYS:
        env.pop(key, None)
    env["WECHAT_MCP_NO_UPDATE_CHECK"] = "1"
    if isolate_home:
        sandbox_home = run_dir / "home"
        sandbox_home.mkdir(parents=True, exist_ok=True)
        sandbox_home.chmod(0o700)
        env["HOME"] = str(sandbox_home)
    if extra:
        env.update(extra)
    return env


def _write_json_atomic(path: Path, payload: Mapping[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    raw = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(raw)
    os.replace(tmp, path)


def _load_state(run_id: str) -> Dict[str, Any]:
    state_path = _run_dir_for(run_id) / "state.json"
    if not state_path.is_file():
        raise FileNotFoundError(f"Run state not found: {state_path}")
    return json.loads(state_path.read_text(encoding="utf-8"))


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _pid_command(pid: int) -> str:
    res = subprocess.run(
        ["ps", "-p", str(pid), "-o", "command="],
        capture_output=True,
        text=True,
        check=False,
    )
    return (res.stdout or "").strip()


def _pid_owns_port(pid: int, port: int) -> bool:
    res = subprocess.run(
        ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return False
    pids = {line.strip() for line in res.stdout.splitlines() if line.strip().isdigit()}
    return str(pid) in pids


def _http_json(
    url: str,
    *,
    method: str = "GET",
    token: Optional[str] = None,
    body: Optional[Mapping[str, Any]] = None,
    timeout: float = 10.0,
) -> Tuple[int, Any]:
    headers = {"Accept": "application/json"}
    data = None
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(dict(body), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw else None
            except ValueError:
                parsed = raw
            return int(resp.status), parsed
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else None
        except ValueError:
            parsed = raw
        return int(exc.code), parsed


def _scrub_str(text: str) -> str:
    text = _BEARER_RE.sub(r"\1<REDACTED_TOKEN>", text)
    text = _WXID_RE.sub("wxid_<REDACTED>", text)
    text = _CHATROOM_RE.sub("<REDACTED_GROUP>", text)
    text = _HEX_SECRET_RE.sub("<HEX_REDACTED>", text)
    home = str(Path.home())
    if home and home in text:
        text = text.replace(home, "~")
    return text


def scrub_sensitive_tree(obj: Any) -> Any:
    """Recursively scrub wxids, group IDs, hex keys, tokens, and home paths."""
    if isinstance(obj, dict):
        return {str(k): scrub_sensitive_tree(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub_sensitive_tree(v) for v in obj]
    if isinstance(obj, str):
        return _scrub_str(obj)
    return obj


def _make_minimal_docx(path: Path, paragraphs: Sequence[str]) -> None:
    """Create a valid minimal OOXML .docx document for extract_document_text proof."""
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        "</Relationships>"
    )
    body_xml = "".join(
        f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs
    )
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body_xml}</w:body></w:document>"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
    path.chmod(0o600)


def _create_empty_sqlite_with_reserve(path: Path, page_size: int = 4096, reserve: int = 80) -> None:
    """Create a valid 1-page SQLite DB with 80 reserved tail bytes per page (SQLCipher 4 layout)."""
    usable_size = page_size - reserve
    header = bytearray(page_size)
    header[0:16] = b"SQLite format 3\x00"
    header[16:18] = page_size.to_bytes(2, "big")
    header[18] = 1
    header[19] = 1
    header[20] = reserve
    header[21] = 64
    header[22] = 32
    header[23] = 32
    header[24:28] = (1).to_bytes(4, "big")
    header[28:32] = (1).to_bytes(4, "big")
    header[44:48] = (4).to_bytes(4, "big")
    header[56:60] = (1).to_bytes(4, "big")
    header[92:96] = (1).to_bytes(4, "big")
    header[100] = 0x0D
    header[105:107] = usable_size.to_bytes(2, "big")
    path.write_bytes(header)


def _encrypt_sqlite_to_sqlcipher4(src_db: Path, dst_db: Path, enc_key: bytes) -> None:
    """Rebuild src_db onto 80-byte-reserved SQLite pages and encrypt to genuine SQLCipher 4."""
    from wechat_mcp.crypto.decrypt import PAGE_SZ, RESERVE_SZ, derive_mac_key, encrypt_page

    with tempfile.TemporaryDirectory(prefix="wechat-verify-rsv-") as td:
        rsv_db = Path(td) / "reserved.db"
        _create_empty_sqlite_with_reserve(rsv_db, page_size=PAGE_SZ, reserve=RESERVE_SZ)
        with sqlite3.connect(src_db) as src_conn:
            sql_dump = "\n".join(src_conn.iterdump())
        with sqlite3.connect(rsv_db) as dst_conn:
            dst_conn.executescript(sql_dump)
            dst_conn.commit()
        raw = rsv_db.read_bytes()

    if len(raw) % PAGE_SZ != 0:
        raise ValueError(f"Expected multiple of {PAGE_SZ} bytes for {src_db}, got {len(raw)}")
    salt = hashlib.sha256(src_db.name.encode("utf-8") + enc_key).digest()[:16]
    mac_key = derive_mac_key(enc_key, salt)
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst_db.with_suffix(".db.tmp")
    pages = len(raw) // PAGE_SZ
    out = bytearray()
    for idx in range(pages):
        pg = raw[idx * PAGE_SZ : (idx + 1) * PAGE_SZ]
        out.extend(encrypt_page(enc_key, mac_key, pg, idx + 1, salt=salt if idx == 0 else None))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(out)
    os.replace(tmp, dst_db)


def _md5_table(username: str) -> str:
    return "Msg_" + hashlib.md5(username.encode("utf-8")).hexdigest()


def _seed_verification_extensions(sandbox: Path, embed_port: int) -> Dict[str, Any]:
    """Layer synthetic open-loops, file attachments, and SQLCipher 4 source DBs onto demo sandbox."""
    dec_dir = sandbox / "decrypted"
    acct_dir = sandbox / "Documents" / "xwechat_files" / _DEMO_ACCT_WXID
    db_storage = acct_dir / "db_storage"
    now = int(time.time())

    # 1. Create synthetic .txt and .docx attachments in msg/file/2026-12/
    ym = "2026-12"
    file_dir = acct_dir / "msg" / "file" / ym
    file_dir.mkdir(parents=True, exist_ok=True)
    file_dir.chmod(0o700)

    txt_path = file_dir / "release-notes-demo.txt"
    txt_body = (
        "WeChat MCP v0.6.0 Verification Release Notes\n"
        "Reimbursement policy and quarterly travel budget checklist.\n"
        "Verified offline document extraction and hybrid RRF search.\n"
    )
    txt_bytes = txt_body.encode("utf-8")
    txt_path.write_bytes(txt_bytes)
    txt_path.chmod(0o600)
    txt_md5 = hashlib.md5(txt_bytes).hexdigest()

    docx_path = file_dir / "q4-plan-demo.docx"
    _make_minimal_docx(
        docx_path,
        [
            "Q4 Verification Plan",
            "Budget approval and vendor invoice reimbursement milestones.",
        ],
    )
    docx_bytes = docx_path.read_bytes()
    docx_md5 = hashlib.md5(docx_bytes).hexdigest()

    # Register dir1='2026-12' in hardlink.db and insert both file_hardlink_info_v4 rows
    with sqlite3.connect(dec_dir / "hardlink" / "hardlink.db") as hdb:
        row = hdb.execute("SELECT rowid FROM dir2id WHERE username = ?;", (ym,)).fetchone()
        if row:
            ym_id = int(row[0])
        else:
            cur = hdb.execute("INSERT INTO dir2id(username) VALUES(?);", (ym,))
            ym_id = int(cur.lastrowid)
        hdb.execute(
            "INSERT INTO file_hardlink_info_v4 VALUES(?, ?, ?, ?, 0, 1);",
            (txt_md5, txt_path.name, len(txt_bytes), ym_id),
        )
        hdb.execute(
            "INSERT INTO file_hardlink_info_v4 VALUES(?, ?, ?, ?, 0, 1);",
            (docx_md5, docx_path.name, len(docx_bytes), ym_id),
        )
        hdb.commit()

    # 2. Add synthetic open loops (unanswered DM question, group @mention, open & closed commitments)
    #    plus file attachment messages into decrypted/message/message_0.db.
    alice_tbl = _md5_table("wxid_alice")
    bob_tbl = _md5_table("wxid_bob")
    grp_tbl = _md5_table("demo_team@chatroom")

    txt_xml = (
        f"<msg><appmsg><title>{txt_path.name}</title><type>6</type>"
        f"<appattach><totallen>{len(txt_bytes)}</totallen><fileext>txt</fileext>"
        f"<md5>{txt_md5}</md5></appattach></appmsg></msg>"
    )
    docx_xml = (
        f"<msg><appmsg><title>{docx_path.name}</title><type>6</type>"
        f"<appattach><totallen>{len(docx_bytes)}</totallen><fileext>docx</fileext>"
        f"<md5>{docx_md5}</md5></appattach></appmsg></msg>"
    )

    with sqlite3.connect(dec_dir / "message" / "message_0.db") as mdb:
        # Ensure self_wxid exists in message_0.db Name2Id so self messages resolve as owner (my_commitment)
        row = mdb.execute("SELECT rowid FROM Name2Id WHERE user_name = ?;", (_DEMO_ACCT_WXID,)).fetchone()
        if row:
            self_sender_id = int(row[0])
        else:
            cur = mdb.execute("INSERT INTO Name2Id(user_name, is_session) VALUES(?, 0);", (_DEMO_ACCT_WXID,))
            self_sender_id = int(cur.lastrowid)

        # File attachments + open/closed commitments in Alice DM
        mdb.executemany(
            f'INSERT INTO "{alice_tbl}" VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);',
            [
                (5, 5005, 49, 5, 1, now - 2100, 2, "", txt_xml, None, 0, 0),
                (6, 5006, 49, 6, 1, now - 2000, 2, "", docx_xml, None, 0, 0),
                # Closed commitment from Alice: commitment then closure cue
                (7, 5007, 1, 7, 1, now - 1900, 2, "", "我明天把合同草稿发你", None, 0, 0),
                (8, 5008, 1, 8, 1, now - 1850, 2, "", "合同草稿已发，请查收", None, 0, 0),
                # Open self commitment (no later closure cue from self)
                (9, 5009, 1, 9, self_sender_id, now - 1200, 2, "", "我今晚把验证报告发你", None, 0, 0),
            ],
        )
        # Unanswered DM question from Bob (no later self reply)
        mdb.execute(
            f'INSERT INTO "{bob_tbl}" VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);',
            (
                2,
                5202,
                1,
                2,
                3,
                now - 600,
                2,
                "",
                "Can you confirm the v0.6.0 verification sign-off?",
                None,
                0,
                0,
            ),
        )
        # Unaddressed group @mention via <atuserlist> + @Demo User
        mdb.execute(
            f'INSERT INTO "{grp_tbl}" VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);',
            (
                4,
                5104,
                1,
                4,
                2,
                now - 500,
                2,
                f"<msgsource><atuserlist>{_DEMO_ACCT_WXID}</atuserlist></msgsource>",
                "@Demo User please review the release checklist before 5pm",
                None,
                0,
                0,
            ),
        )
        mdb.commit()

    # Keep session.db timestamps fresh for all 3 sessions
    with sqlite3.connect(dec_dir / "session" / "session.db") as sdb:
        sdb.execute(
            "UPDATE SessionTable SET last_timestamp = ?, unread_count = 1 WHERE username = ?;",
            (now - 600, "wxid_bob"),
        )
        sdb.execute(
            "UPDATE SessionTable SET last_timestamp = ? WHERE username = ?;",
            (now - 500, "demo_team@chatroom"),
        )
        sdb.commit()

    # 3. Create genuine SQLCipher 4 encrypted source DBs under db_storage/ + keys.json (0600)
    core_dbs = (
        ("session/session.db", hashlib.sha256(b"verify-demo-session-key").digest()),
        ("contact/contact.db", hashlib.sha256(b"verify-demo-contact-key").digest()),
        ("message/message_0.db", hashlib.sha256(b"verify-demo-message-key").digest()),
    )
    keys_payload: Dict[str, Any] = {}
    for rel, key_bytes in core_dbs:
        _encrypt_sqlite_to_sqlcipher4(dec_dir / rel, db_storage / rel, key_bytes)
        keys_payload[rel] = {"enc_key": key_bytes.hex()}

    keys_file = sandbox / "keys.json"
    _write_json_atomic(keys_file, keys_payload, mode=0o600)

    # 4. Write isolated config.json (0600) pointing exclusively at sandbox & loopback embed server
    config_payload = {
        "wxid": _DEMO_ACCT_WXID,
        "db_dir": str(db_storage),
        "wechat_base_dir": str(acct_dir),
        "decrypted_dir": str(dec_dir),
        "keys_file": str(keys_file),
        "decoded_image_dir": str(sandbox / "decoded_images"),
        "audio_export_dir": str(sandbox / "decoded_audio"),
        "media_export_dir": str(sandbox / "media_export"),
        "runtime_dir": str(sandbox / "runtime"),
        "recall_archive_path": str(dec_dir / "recall-archive.sqlite"),
        "embed_url": f"http://127.0.0.1:{embed_port}",
        "embed_model": "verify-embed",
        "embed_provider": "ollama",
    }
    config_file = sandbox / "config.json"
    _write_json_atomic(config_file, config_payload, mode=0o600)

    return {
        "txt_server_id": "5005",
        "txt_md5": txt_md5,
        "txt_name": txt_path.name,
        "docx_server_id": "5006",
        "docx_md5": docx_md5,
        "docx_name": docx_path.name,
        "config_file": str(config_file),
        "keys_file": str(keys_file),
        "db_storage": str(db_storage),
    }


def _append_encrypted_message_to_source(
    sandbox: Path,
    *,
    session: str,
    server_id: int,
    local_id: int,
    sender_id: int,
    content: str,
) -> None:
    """Decrypt/update a staged copy of message_0.db and re-encrypt it into db_storage/message/message_0.db."""
    from wechat_mcp.crypto.decrypt import decrypt_database

    keys = json.loads((sandbox / "keys.json").read_text(encoding="utf-8"))
    key_hex = keys["message/message_0.db"]["enc_key"]
    key_bytes = bytes.fromhex(key_hex)
    src_enc = sandbox / "Documents" / "xwechat_files" / _DEMO_ACCT_WXID / "db_storage" / "message" / "message_0.db"

    with tempfile.TemporaryDirectory(prefix="wechat-verify-reenc-") as td:
        plain = Path(td) / "message_0.db"
        ok = decrypt_database(src_enc, plain, key_bytes)
        if not ok:
            raise RuntimeError("Failed to decrypt synthetic source message_0.db before mutation")
        tbl = _md5_table(session)
        now = int(time.time())
        with sqlite3.connect(plain) as mdb:
            mdb.execute(
                f'INSERT INTO "{tbl}" VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);',
                (local_id, server_id, 1, local_id, sender_id, now, 2, "", content, None, 0, 0),
            )
            mdb.commit()
        _encrypt_sqlite_to_sqlcipher4(plain, src_enc, key_bytes)
        # Bump mtime slightly to guarantee strict mtime_ns > dst_mtime_ns across APFS coarse ticks
        st = src_enc.stat()
        os.utime(src_enc, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))


# ---- Background loopback helpers (run as child processes so they stay alive across CLI invocations) ----

_SEMANTIC_CONCEPTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("reimbursement_budget", ("reimbursement", "budget", "invoice", "travel", "报销", "预算", "发票", "费用")),
    ("release_launch", ("release", "launch", "checklist", "milestone", "qa", "发布", "清单", "验收")),
    ("coffee_meeting", ("coffee", "lab", "plaza", "afternoon", "咖啡", "见面", "三点")),
    ("homebrew_build", ("homebrew", "bottle", "doctor", "green", "benchmark", "regression")),
    ("verification_report", ("verification", "sign-off", "report", "验证", "报告")),
)


def _deterministic_embed(text: str, dims: int = 64) -> List[float]:
    low = (text or "").casefold()
    vec = [0.0] * dims
    # Concept dimensions (first 16 dims) give high cosine similarity for semantically related queries
    for idx, (_label, terms) in enumerate(_SEMANTIC_CONCEPTS):
        hits = sum(1 for t in terms if t in low)
        if hits:
            vec[idx] += 3.0 * hits
    # Character 3-gram hashing into remaining dimensions for fine-grained lexical-semantic alignment
    clean = re.sub(r"\s+", " ", low).strip()
    if len(clean) >= 3:
        for i in range(len(clean) - 2):
            gram = clean[i : i + 3].encode("utf-8")
            h = int.from_bytes(hashlib.blake2b(gram, digest_size=4).digest(), "little")
            slot = 16 + (h % (dims - 16))
            vec[slot] += 1.0
    else:
        vec[16] = 1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def _serve_mock_embed(port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Mapping[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/api/tags", "/v1/models", "/models"):
                self._send_json(200, {"models": [{"name": "verify-embed"}], "data": [{"id": "verify-embed"}]})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if self.path == "/api/embed":
                inp = body.get("input")
                texts = [inp] if isinstance(inp, str) else list(inp or [])
                self._send_json(200, {"embeddings": [_deterministic_embed(str(t)) for t in texts]})
                return
            if self.path == "/api/embeddings":
                self._send_json(200, {"embedding": _deterministic_embed(str(body.get("prompt") or ""))})
                return
            if self.path in ("/v1/embeddings", "/embeddings"):
                inp = body.get("input")
                texts = [inp] if isinstance(inp, str) else list(inp or [])
                rows = [
                    {"index": i, "embedding": _deterministic_embed(str(t))}
                    for i, t in enumerate(texts)
                ]
                self._send_json(200, {"data": rows})
                return
            self._send_json(404, {"error": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown, daemon=True).start())
    srv.serve_forever()


def _serve_mock_webhook(port: int, log_path: Path) -> None:
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = {"raw": raw}
            record = {"received_at": int(time.time()), "path": self.path, "payload": parsed}
            with lock:
                with open(log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            resp = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def do_GET(self) -> None:  # noqa: N802
            resp = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown, daemon=True).start())
    srv.serve_forever()


# ---- MCP stdio client helper ----

@asynccontextmanager
async def _open_mcp_stdio(cli_path: str, args: Sequence[str], env: Mapping[str, str]):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(command=cli_path, args=list(args), env=dict(env))
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            yield session


def _parse_tool_result(res: Any) -> Any:
    """Parse FastMCP CallToolResult into structured JSON or multipart list."""
    content = list(getattr(res, "content", []) or [])
    if len(content) == 1 and getattr(content[0], "type", None) == "text":
        text = getattr(content[0], "text", "")
        try:
            return json.loads(text)
        except ValueError:
            return text
    parts = []
    for item in content:
        itype = getattr(item, "type", "")
        if itype == "text":
            txt = getattr(item, "text", "")
            try:
                parts.append({"type": "text", "json": json.loads(txt)})
            except ValueError:
                parts.append({"type": "text", "text": txt})
        elif itype == "image":
            b64 = getattr(item, "data", "")
            parts.append(
                {
                    "type": "image",
                    "mimeType": getattr(item, "mimeType", ""),
                    "b64_len": len(b64),
                    "decoded_head_hex": base64.b64decode(b64)[:8].hex() if b64 else "",
                }
            )
        else:
            parts.append({"type": itype})
    return parts


# ---- Subcommand: launch ----

def cmd_launch(args: argparse.Namespace) -> int:
    run_id = args.run_id or time.strftime("%Y%m%d-%H%M%S")
    run_dir = _run_dir_for(run_id)
    evidence_dir = _evidence_dir_for(run_id)
    sandbox = run_dir / "sandbox"
    logs_dir = run_dir / "logs"

    # Idempotent clean start if re-launched with same run_id after a crash
    if (run_dir / "state.json").is_file():
        cmd_cleanup(argparse.Namespace(run_id=run_id, quiet=True))

    for d in (run_dir, logs_dir, evidence_dir):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)

    py_bin, cli_bin = _find_python_and_cli()

    # 1. Seed base demo sandbox using the real CLI (do not pre-create sandbox dir; demo refuses --reset without .demo-ready.json)
    demo_env = _sandbox_env(run_dir)
    demo_cmd = [cli_bin, "demo", "--dir", str(sandbox), "--json"]
    if (sandbox / ".demo-ready.json").is_file():
        demo_cmd.insert(-1, "--reset")
    demo_proc = subprocess.run(
        demo_cmd,
        capture_output=True,
        text=True,
        env=demo_env,
        check=False,
    )
    if demo_proc.returncode != 0:
        raise RuntimeError(f"wechat-mcp demo failed: {demo_proc.stderr.strip()}")
    demo_meta = json.loads(demo_proc.stdout)

    api_port = args.api_port or _pick_free_port()
    embed_port = args.embed_port or _pick_free_port()
    webhook_port = args.webhook_port or _pick_free_port()

    # Never collide with an already-bound port (e.g. user's live :8300)
    for label, port in (("api", api_port), ("embed", embed_port), ("webhook", webhook_port)):
        if _port_open("127.0.0.1", port):
            raise RuntimeError(
                f"Refusing to launch: {label} port 127.0.0.1:{port} is already in use. "
                "Leave port unset for an ephemeral port or pick a free port."
            )

    ext_meta = _seed_verification_extensions(sandbox, embed_port)
    webhook_log = run_dir / "webhook_events.jsonl"
    webhook_log.write_text("", encoding="utf-8")
    webhook_log.chmod(0o600)

    script_self = str(Path(__file__).resolve())
    pids: Dict[str, int] = {}

    # 2. Start loopback mock embedding server
    embed_log = open(logs_dir / "embed.log", "w", encoding="utf-8")
    p_embed = subprocess.Popen(
        [py_bin, script_self, "_serve-embed", "--port", str(embed_port)],
        stdout=embed_log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    pids["embed"] = p_embed.pid

    # 3. Start loopback webhook receiver
    wh_log = open(logs_dir / "webhook.log", "w", encoding="utf-8")
    p_wh = subprocess.Popen(
        [py_bin, script_self, "_serve-webhook", "--port", str(webhook_port), "--log", str(webhook_log)],
        stdout=wh_log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    pids["webhook"] = p_wh.pid

    # 4. Start isolated wechat-mcp REST API server
    api_env = _sandbox_env(
        run_dir,
        {
            "WECHAT_CONFIG_FILE": ext_meta["config_file"],
            "WECHAT_RUNTIME_DIR": str(sandbox / "runtime"),
            "WECHAT_DECRYPTED_DIR": str(sandbox / "decrypted"),
            "WECHAT_EMBED_URL": f"http://127.0.0.1:{embed_port}",
            "WECHAT_EMBED_MODEL": "verify-embed",
            "WECHAT_EMBED_PROVIDER": "ollama",
        },
    )
    api_log = open(logs_dir / "api.log", "w", encoding="utf-8")
    p_api = subprocess.Popen(
        [
            cli_bin,
            "api",
            "--host",
            "127.0.0.1",
            "--port",
            str(api_port),
            "--config",
            ext_meta["config_file"],
        ],
        stdout=api_log,
        stderr=subprocess.STDOUT,
        env=api_env,
        start_new_session=True,
    )
    pids["api"] = p_api.pid

    state = {
        "run_id": run_id,
        "created_at": int(time.time()),
        "run_dir": str(run_dir),
        "sandbox_dir": str(sandbox),
        "evidence_dir": str(evidence_dir),
        "config_file": ext_meta["config_file"],
        "api_url": f"http://127.0.0.1:{api_port}",
        "api_port": api_port,
        "embed_url": f"http://127.0.0.1:{embed_port}",
        "embed_port": embed_port,
        "webhook_url": f"http://127.0.0.1:{webhook_port}/trigger",
        "webhook_port": webhook_port,
        "webhook_log": str(webhook_log),
        "token_file": str(sandbox / "runtime" / "api-token"),
        "pids": pids,
        "fixtures": {
            "sample_ids": demo_meta.get("sample_ids", {}),
            "txt_server_id": ext_meta["txt_server_id"],
            "txt_name": ext_meta["txt_name"],
            "docx_server_id": ext_meta["docx_server_id"],
            "docx_name": ext_meta["docx_name"],
        },
    }
    _write_json_atomic(run_dir / "state.json", state, mode=0o600)

    # 5. Wait until usable (token file present, /api/stats 200, embed /api/tags 200)
    deadline = time.monotonic() + 15.0
    token_path = Path(state["token_file"])
    ready = False
    last_err = ""
    while time.monotonic() < deadline:
        if p_api.poll() is not None:
            last_err = (logs_dir / "api.log").read_text(encoding="utf-8", errors="replace")[-400:]
            break
        if token_path.is_file():
            tok = token_path.read_text(encoding="utf-8").strip()
            try:
                st_api, body_api = _http_json(f"{state['api_url']}/api/stats", token=tok, timeout=1.5)
                st_emb, _ = _http_json(f"{state['embed_url']}/api/tags", timeout=1.5)
                st_wh, _ = _http_json(f"http://127.0.0.1:{webhook_port}/health", timeout=1.5)
                if st_api == 200 and isinstance(body_api, dict) and body_api.get("chats", 0) >= 3 and st_emb == 200 and st_wh == 200:
                    ready = True
                    break
            except Exception as exc:
                last_err = str(exc)
        time.sleep(0.15)

    if not ready:
        cmd_cleanup(argparse.Namespace(run_id=run_id, quiet=True))
        raise RuntimeError(f"Isolated verification stack failed to become ready: {last_err}")

    print(
        json.dumps(
            {
                "status": "ready",
                "run_id": run_id,
                "run_dir": str(run_dir),
                "evidence_dir": str(evidence_dir),
                "api_url": state["api_url"],
                "embed_url": state["embed_url"],
                "webhook_url": state["webhook_url"],
                "pids": pids,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


# ---- Subcommand: doctor ----

def cmd_doctor(args: argparse.Namespace) -> int:
    state = _load_state(args.run_id)
    _py, cli_bin = _find_python_and_cli()
    token = Path(state["token_file"]).read_text(encoding="utf-8").strip()

    checks: Dict[str, Any] = {}
    ok = True

    # 1. Version
    ver = subprocess.run([cli_bin, "--version"], capture_output=True, text=True, check=False)
    checks["cli_version"] = {"returncode": ver.returncode, "output": ver.stdout.strip()}
    ok = ok and ver.returncode == 0

    # 2. Owned PIDs alive and owning expected ports
    pid_report = {}
    for name, pid in state["pids"].items():
        port_key = f"{name}_port"
        alive = _pid_alive(int(pid))
        owns_port = _pid_owns_port(int(pid), int(state[port_key])) if port_key in state else True
        pid_report[name] = {"pid": int(pid), "alive": alive, "owns_port": owns_port}
        ok = ok and alive and owns_port
    checks["processes"] = pid_report

    # 3. REST auth gate (401 without token, 200 with token)
    unauth_code, _ = _http_json(f"{state['api_url']}/api/stats")
    auth_code, stats_body = _http_json(f"{state['api_url']}/api/stats", token=token)
    checks["rest_auth"] = {
        "unauth_status": unauth_code,
        "auth_status": auth_code,
        "chats": stats_body.get("chats") if isinstance(stats_body, dict) else None,
        "messages": stats_body.get("messages") if isinstance(stats_body, dict) else None,
    }
    ok = ok and unauth_code == 401 and auth_code == 200 and (stats_body.get("chats", 0) >= 3)

    # 4. Sandbox wechat-mcp doctor --json & HMAC check
    doc_env = _sandbox_env(Path(state["run_dir"]), isolate_home=True)
    doc_proc = subprocess.run(
        [cli_bin, "doctor", "--config", state["config_file"], "--json"],
        capture_output=True,
        text=True,
        env=doc_env,
        check=False,
    )
    doc_json = json.loads(doc_proc.stdout) if doc_proc.returncode == 0 and doc_proc.stdout.strip() else {}
    keys_chk = next((c for c in doc_json.get("checks", []) if c.get("id") == "keys_file"), {})
    checks["sandbox_doctor"] = {
        "returncode": doc_proc.returncode,
        "overall": doc_json.get("overall"),
        "keys_verified": keys_chk.get("details", {}).get("verified_db_count"),
        "keys_checked": keys_chk.get("details", {}).get("checked_db_count"),
        "mismatched_dbs": keys_chk.get("details", {}).get("mismatched_dbs"),
    }
    ok = ok and doc_proc.returncode == 0 and keys_chk.get("details", {}).get("verified_db_count") == 3

    # 5. Loopback embedding endpoint
    emb_code, _ = _http_json(f"{state['embed_url']}/api/tags")
    checks["embed_server"] = {"status": emb_code}
    ok = ok and emb_code == 200

    result = {
        "run_id": args.run_id,
        "surface": "sandbox_doctor",
        "ok": ok,
        "checks": checks,
    }
    out_path = _evidence_dir_for(args.run_id) / "doctor-gate.json"
    _write_json_atomic(out_path, result)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if ok else 1


# ---- Feature drivers (sandbox) ----

def _drive_doctor(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    env = _sandbox_env(Path(state["run_dir"]), isolate_home=True)
    p_json = subprocess.run(
        [cli_bin, "doctor", "--config", state["config_file"], "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    p_strict = subprocess.run(
        [cli_bin, "doctor", "--config", state["config_file"], "--strict"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    doc = json.loads(p_json.stdout)
    by_id = {c["id"]: c for c in doc.get("checks", [])}
    keys_d = by_id.get("keys_file", {}).get("details", {})
    dec_d = by_id.get("decrypted_snapshots", {}).get("details", {})
    media_d = by_id.get("media_decoders", {}).get("details", {})
    has_byok_sources = "external_byok_sources" in by_id
    byok_chk = by_id.get("external_byok_sources", {})
    passphrase_saved = keys_d.get("passphrase_saved")
    passed = (
        p_json.returncode == 0
        and p_strict.returncode == 0
        and doc.get("schema") == "wechat.core.doctor.v1"
        and has_byok_sources
        and passphrase_saved is False
        and keys_d.get("verified_db_count") == 3
        and keys_d.get("mismatched_dbs") == []
        and keys_d.get("permissions_ok") is True
        and dec_d.get("message_shards", 0) >= 1
        and media_d.get("ocr_available") is True
    )
    return {
        "feature": "doctor",
        "passed": passed,
        "json_exit": p_json.returncode,
        "strict_exit": p_strict.returncode,
        "overall": doc.get("overall"),
        "counts": doc.get("counts"),
        "external_byok_sources": {
            "present": has_byok_sources,
            "status": byok_chk.get("status"),
        },
        "keys_hmac": {
            "checked": keys_d.get("checked_db_count"),
            "verified": keys_d.get("verified_db_count"),
            "mismatched": keys_d.get("mismatched_dbs"),
            "passphrase_saved": passphrase_saved,
            "image_key_source": keys_d.get("image_key_source"),
        },
        "media_decoders": {
            "pilk": media_d.get("pilk_available"),
            "libopus": media_d.get("libopus_available"),
            "ocr_backend": media_d.get("ocr_backend"),
        },
    }


def _drive_realtime_sync(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    sandbox = Path(state["sandbox_dir"])
    run_dir = Path(state["run_dir"])
    status_file = run_dir / "sync-watch.status"
    sandbox_plist_dir = run_dir / "LaunchAgents"
    sandbox_plist_dir.mkdir(parents=True, exist_ok=True)
    sandbox_plist_dir.chmod(0o700)
    token = Path(state["token_file"]).read_text(encoding="utf-8").strip()
    env = _sandbox_env(run_dir)

    watch_log = run_dir / "logs" / "sync-watch.log"
    wf = open(watch_log, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            cli_bin,
            "sync",
            "--watch",
            "--core-only",
            "--debounce-ms",
            "100",
            "--fallback-interval",
            "10.0",
            "--status-file",
            str(status_file),
            "--config",
            state["config_file"],
        ],
        stdout=wf,
        stderr=subprocess.STDOUT,
        env=env,
        start_new_session=True,
    )
    marker_text = f"KQUEUE_LIVE_SYNC_MARKER_{state['run_id']}"
    synced_visible = False
    initial_status = ""
    status_text = ""
    try:
        # Wait for initial cycle to write status file
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not status_file.is_file():
            time.sleep(0.1)
        initial_status = status_file.read_text(encoding="utf-8") if status_file.is_file() else ""

        # Mutate encrypted source DB in db_storage and wait for kqueue incremental sync
        _append_encrypted_message_to_source(
            sandbox,
            session="wxid_bob",
            server_id=5290,
            local_id=90,
            sender_id=3,
            content=marker_text,
        )

        # Observe through a second user-facing surface (wechat-mcp find CLI)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            probe = subprocess.run(
                [cli_bin, "find", marker_text, "--config", state["config_file"], "--json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            if probe.returncode == 0 and probe.stdout.strip():
                pdata = json.loads(probe.stdout)
                if any(marker_text in str(m.get("content", "")) for m in pdata.get("chats", [])):
                    synced_visible = True
                    break
            time.sleep(0.25)

        status_text = status_file.read_text(encoding="utf-8") if status_file.is_file() else ""
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        wf.close()

    # Also verify REST /api/sync refresh exposes the new message cleanly
    post_code, post_body = _http_json(f"{state['api_url']}/api/sync", method="POST", token=token)
    msg_code, msg_body = _http_json(
        f"{state['api_url']}/api/chats/wxid_bob/messages?latest=true&limit=5", token=token
    )
    rest_has_marker = any(
        marker_text in str(m.get("content", "")) for m in (msg_body.get("messages", []) if isinstance(msg_body, dict) else [])
    )

    # Read-only daemon CLI verification against sandbox paths (never touches ~/Library/LaunchAgents)
    d_print = subprocess.run(
        [cli_bin, "daemon", "install", "--print-only", "--core-only"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    d_stat = subprocess.run(
        [
            cli_bin,
            "daemon",
            "status",
            "--status-file",
            str(status_file),
            "--plist-dir",
            str(sandbox_plist_dir),
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    d_stat_json = json.loads(d_stat.stdout) if d_stat.returncode == 0 and d_stat.stdout.strip() else {}
    watch_log_text = watch_log.read_text(encoding="utf-8", errors="replace")
    log_tail = watch_log_text.splitlines()[-8:]
    kqueue_incremental_logged = "incremental:" in watch_log_text
    initial_status_ok = "ok (CLI exit 0)" in initial_status
    daemon_print_only_ok = (
        d_print.returncode == 0
        and "<plist" in d_print.stdout
        and "sync" in d_print.stdout
        and "--watch" in d_print.stdout
    )

    passed = (
        initial_status_ok
        and synced_visible
        and kqueue_incremental_logged
        and rest_has_marker
        and post_code == 200
        and msg_code == 200
        and "ok (CLI exit 0)" in status_text
        and daemon_print_only_ok
        and d_stat.returncode == 0
        and d_stat_json.get("schema") == "wechat.core.daemon-status.v1"
    )
    return {
        "feature": "realtime-sync",
        "passed": passed,
        "initial_status_ok": initial_status_ok,
        "incremental_cli_find_visible": synced_visible,
        "kqueue_incremental_logged": kqueue_incremental_logged,
        "rest_post_sync_status": post_code,
        "rest_messages_visible": rest_has_marker,
        "status_file_excerpt": status_text.strip(),
        "watch_log_tail": log_tail,
        "daemon_print_only_ok": daemon_print_only_ok,
        "daemon_status_schema": d_stat_json.get("schema"),
        "post_sync_log": post_body.get("log") if isinstance(post_body, dict) else None,
    }


def _drive_rest_api(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    base = state["api_url"]
    run_dir = Path(state["run_dir"])
    sandbox = Path(state["sandbox_dir"])
    token = Path(state["token_file"]).read_text(encoding="utf-8").strip()
    checks: Dict[str, Any] = {}

    code_noauth, _ = _http_json(f"{base}/api/stats")
    code_bad, _ = _http_json(f"{base}/api/stats", token="invalid-token-0000")
    checks["auth_guard"] = {"no_token": code_noauth, "bad_token": code_bad}

    endpoints = [
        ("stats", "/api/stats"),
        ("chats", "/api/chats?limit=10"),
        ("resolve", "/api/sessions/resolve?q=Alice"),
        ("messages", "/api/chats/wxid_alice/messages?limit=10&compact=true"),
        ("context", "/api/chats/wxid_alice/context?server_id=5001&before=2&after=2"),
        ("contacts", "/api/contacts?q=Bob"),
        ("search", "/api/search?q=Coffee"),
        ("dossier", "/api/dossier/Alice?days=90"),
        ("favorites", "/api/favorites?q=Launch"),
        ("unread", "/api/unread?limit=10&preview_messages=2"),
        ("open_loops", "/api/open-loops?days=14&limit=20"),
        ("recalls", "/api/recalls?limit=10"),
        ("index_stats", "/api/index/stats"),
        ("index_search_lexical", "/api/index/search?q=Launch&mode=lexical"),
    ]
    all_200 = code_noauth == 401 and code_bad == 401
    for name, path in endpoints:
        code, body = _http_json(f"{base}{path}", token=token)
        summary: Dict[str, Any] = {"status": code}
        if isinstance(body, dict):
            summary["keys"] = sorted(list(body.keys()))[:10]
            if "found" in body:
                summary["found"] = body["found"]
            if "total" in body:
                summary["total"] = body["total"]
            if "unread_session_count" in body:
                summary["unread_session_count"] = body["unread_session_count"]
            if "summary" in body and isinstance(body["summary"], dict):
                summary["summary"] = body["summary"]
        elif isinstance(body, list):
            summary["count"] = len(body)
        checks[name] = summary
        if code != 200:
            all_200 = False

    # Verify 422 validation when context lacks anchor
    code_ctx422, _ = _http_json(f"{base}/api/chats/wxid_alice/context", token=token)
    checks["context_missing_anchor"] = {"status": code_ctx422}

    # Isolated privacy_scope exclusion + fail-closed HTTP 503 verification on an ephemeral copy
    probe_dir = run_dir / "rest_privacy_probe"
    if probe_dir.exists():
        shutil.rmtree(probe_dir)
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_dir.chmod(0o700)
    probe_dec = probe_dir / "decrypted"
    probe_runtime = probe_dir / "runtime"
    probe_runtime.mkdir(parents=True, exist_ok=True)
    probe_runtime.chmod(0o700)
    shutil.copytree(sandbox / "decrypted", probe_dec)

    probe_cfg = json.loads(Path(state["config_file"]).read_text(encoding="utf-8"))
    probe_cfg.update(
        {
            "decrypted_dir": str(probe_dec),
            "runtime_dir": str(probe_runtime),
            "recall_archive_path": str(probe_dec / "recall-archive.sqlite"),
        }
    )
    probe_cfg_path = probe_dir / "config.json"
    _write_json_atomic(probe_cfg_path, probe_cfg, mode=0o600)
    probe_port = _pick_free_port()
    probe_url = f"http://127.0.0.1:{probe_port}"
    probe_env = _sandbox_env(
        run_dir,
        {
            "WECHAT_CONFIG_FILE": str(probe_cfg_path),
            "WECHAT_RUNTIME_DIR": str(probe_runtime),
            "WECHAT_DECRYPTED_DIR": str(probe_dec),
            "WECHAT_EXCLUDED_CONTACTS": "wxid_alice",
        },
    )
    probe_log_path = run_dir / "logs" / "rest-privacy-probe.log"
    probe_log = open(probe_log_path, "w", encoding="utf-8")
    p_probe = subprocess.Popen(
        [
            cli_bin,
            "api",
            "--host",
            "127.0.0.1",
            "--port",
            str(probe_port),
            "--config",
            str(probe_cfg_path),
        ],
        stdout=probe_log,
        stderr=subprocess.STDOUT,
        env=probe_env,
        start_new_session=True,
    )
    privacy_scope_excluded = False
    privacy_fail_closed_503 = False
    privacy_details: Dict[str, Any] = {}
    fail_closed_details: Dict[str, Any] = {}
    try:
        probe_tok_path = probe_runtime / "api-token"
        probe_tok = ""
        deadline = time.monotonic() + 12.0
        ready = False
        while time.monotonic() < deadline:
            if p_probe.poll() is not None:
                break
            if probe_tok_path.is_file():
                probe_tok = probe_tok_path.read_text(encoding="utf-8").strip()
                try:
                    st_code, _ = _http_json(f"{probe_url}/api/stats", token=probe_tok, timeout=1.5)
                    if st_code == 200:
                        ready = True
                        break
                except Exception:
                    pass
            time.sleep(0.1)

        if ready:
            # (a) Excluded contact hidden from dossier and /api/chats
            dos_code, dos_body = _http_json(f"{probe_url}/api/dossier/Alice?days=90", token=probe_tok)
            chats_code, chats_body = _http_json(f"{probe_url}/api/chats?limit=20", token=probe_tok)
            chat_usernames = (
                [c.get("username") for c in chats_body if isinstance(c, dict)]
                if isinstance(chats_body, list)
                else []
            )
            privacy_scope_excluded = (
                dos_code == 200
                and isinstance(dos_body, dict)
                and dos_body.get("found") is False
                and dos_body.get("excluded") is True
                and chats_code == 200
                and isinstance(chats_body, list)
                and "wxid_bob" in chat_usernames
                and "wxid_alice" not in chat_usernames
            )
            privacy_details = {
                "passed": privacy_scope_excluded,
                "dossier_status": dos_code,
                "dossier_found": dos_body.get("found") if isinstance(dos_body, dict) else None,
                "dossier_excluded": dos_body.get("excluded") if isinstance(dos_body, dict) else None,
                "chats_status": chats_code,
                "visible_chat_count": len(chat_usernames),
                "alice_omitted": "wxid_alice" not in chat_usernames,
            }

            # (b) Symlinked contact.db triggers fail-closed PrivacyMetadataError -> HTTP 503
            contact_db = probe_dec / "contact" / "contact.db"
            dummy_target = probe_dir / "dummy-contact.db"
            dummy_target.write_bytes(b"")
            dummy_target.chmod(0o600)
            if contact_db.exists() or contact_db.is_symlink():
                contact_db.unlink()
            contact_db.symlink_to(dummy_target)

            fc_code, fc_body = _http_json(f"{probe_url}/api/chats?limit=20", token=probe_tok)
            fc_detail = fc_body.get("detail") if isinstance(fc_body, dict) else None
            privacy_fail_closed_503 = fc_code == 503 and "fail-closed" in str(fc_detail or "").lower()
            fail_closed_details = {
                "passed": privacy_fail_closed_503,
                "status": fc_code,
                "detail": fc_detail,
            }
        else:
            privacy_details = {"passed": False, "reason": "Ephemeral privacy probe API failed to become ready"}
            fail_closed_details = {"passed": False, "reason": "Ephemeral privacy probe API failed to become ready"}
    finally:
        if p_probe.poll() is None:
            p_probe.terminate()
            try:
                p_probe.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p_probe.kill()
        probe_log.close()
        shutil.rmtree(probe_dir, ignore_errors=True)

    checks["privacy_scope_excluded"] = privacy_details
    checks["privacy_fail_closed_503"] = fail_closed_details

    passed = (
        all_200
        and code_ctx422 == 422
        and checks["resolve"].get("found") is True
        and checks["dossier"].get("found") is True
        and checks["unread"].get("unread_session_count", 0) >= 1
        and (checks["open_loops"].get("summary") or {}).get("total", 0) >= 2
        and checks["recalls"].get("total", 0) >= 1
        and privacy_scope_excluded
        and privacy_fail_closed_503
    )
    return {
        "feature": "rest-api",
        "passed": passed,
        "privacy_scope_excluded": privacy_scope_excluded,
        "privacy_fail_closed_503": privacy_fail_closed_503,
        "checks": checks,
    }


async def _drive_mcp_tools_async(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    base_env = _sandbox_env(
        Path(state["run_dir"]),
        {
            "WECHAT_MCP_AUTO_SYNC": "0",
            "WECHAT_CONFIG_FILE": state["config_file"],
        },
    )

    # 1. Default server (48 tools)
    async with _open_mcp_stdio(
        cli_bin, ["mcp", "--transport", "stdio", "--config", state["config_file"]], base_env
    ) as sess:
        tools_res = await sess.list_tools()
        full_tool_names = [t.name for t in tools_res.tools]

        res_list = await sess.list_resources()
        tmpl_list = await sess.list_resource_templates()
        prompts_list = await sess.list_prompts()

        health = _parse_tool_result(await sess.call_tool("wechat_core_health", {}))
        stats = _parse_tool_result(await sess.call_tool("wechat_core_stats", {}))
        sessions = _parse_tool_result(await sess.call_tool("wechat_core_sessions", {"limit": 10}))
        resolved = _parse_tool_result(await sess.call_tool("wechat_core_resolve_session", {"query": "Alice"}))
        msgs = _parse_tool_result(
            await sess.call_tool("wechat_core_messages", {"session": "wxid_alice", "limit": 10, "compact": True})
        )
        ctx = _parse_tool_result(
            await sess.call_tool("wechat_core_context", {"session": "wxid_alice", "server_id": 5001, "before": 1, "after": 1})
        )
        unread = _parse_tool_result(await sess.call_tool("wechat_core_unread", {"limit": 10}))
        dossier = _parse_tool_result(await sess.call_tool("wechat_core_dossier", {"contact": "Alice", "days": 90}))
        favs = _parse_tool_result(await sess.call_tool("wechat_core_favorites", {"query": "Launch"}))
        timeline = _parse_tool_result(await sess.call_tool("wechat_core_timeline", {"limit": 10, "redact": True}))
        recalls = _parse_tool_result(await sess.call_tool("wechat_core_recalls", {"limit": 10}))
        search_one = _parse_tool_result(
            await sess.call_tool("wechat_core_search", {"query": "Coffee", "session": "wxid_alice", "compact": True})
        )
        search_all = _parse_tool_result(
            await sess.call_tool("wechat_core_search_all", {"query": "Launch", "include_index": True})
        )
        # Outbound send must fail safely when adapter is unconfigured
        send_blocked = _parse_tool_result(
            await sess.call_tool(
                "wechat_core_send_text",
                {"body": "verify-dry-guard", "idempotency_key": "verify-key-1", "target": "filehelper"},
            )
        )

        # Native resources (5 static + 3 templates = 8 total)
        r_health = await sess.read_resource("wechat-core://health")
        r_loops = await sess.read_resource("wechat-core://open-loops")
        r_loops7 = await sess.read_resource("wechat-core://open-loops/7")
        r_favs = await sess.read_resource("wechat-core://favorites")
        r_favs_search = await sess.read_resource("wechat-core://favorites/search/deploy")
        r_dossier = await sess.read_resource("wechat-core://dossier/Alice")
        r_idx = await sess.read_resource("wechat-core://index/stats")
        r_events = await sess.read_resource("wechat-core://events/robot_test%40chatroom")

        # Native prompts
        p_triage = await sess.get_prompt("open_loops_triage", {"days": "14"})
        p_brief = await sess.get_prompt("pre_meeting_brief", {"contact": "Alice", "days": "90"})
        p_recall = await sess.get_prompt("search_multimodal_recall", {"query": "Launch"})
        p_digest = await sess.get_prompt("group_digest", {"group": "demo_team@chatroom", "limit": "10"})

    # 2. Core-only profile (38 tools)
    async with _open_mcp_stdio(
        cli_bin,
        ["mcp", "--transport", "stdio", "--core-only", "--config", state["config_file"]],
        base_env,
    ) as sess_core:
        core_tool_names = [t.name for t in (await sess_core.list_tools()).tools]

    # 3. Built-in --demo flag outbound send block check
    async with _open_mcp_stdio(
        cli_bin,
        ["mcp", "--transport", "stdio", "--demo", "--demo-dir", state["sandbox_dir"], "--core-only"],
        base_env,
    ) as sess_demo:
        demo_send = _parse_tool_result(
            await sess_demo.call_tool(
                "wechat_core_send_text",
                {"body": "demo-guard", "idempotency_key": "demo-key-1", "target": "filehelper"},
            )
        )

    health_policy_fields_ok = (
        isinstance(health, dict)
        and isinstance(health.get("blocked_targets"), list)
        and isinstance(health.get("blocked_targets_count"), int)
        and isinstance(health.get("privacy"), dict)
        and isinstance(health.get("send_policy"), dict)
    )
    passed = (
        len(full_tool_names) == 48
        and len(core_tool_names) == 38
        and all(t.startswith("wechat_core_") for t in core_tool_names)
        and len(res_list.resources) == 5
        and len(tmpl_list.resourceTemplates) == 3
        and health.get("schema") == "wechat.core.v1"
        and health_policy_fields_ok
        and stats.get("chats", 0) >= 3
        and len(sessions.get("sessions", [])) >= 3
        and resolved.get("found") is True
        and msgs.get("count", 0) >= 4
        and ctx.get("found") is True
        and unread.get("total_unread_sessions", 0) >= 1
        and dossier.get("found") is True
        and favs.get("total", 0) >= 1
        and timeline.get("count", 0) >= 4
        and recalls.get("total", 0) >= 1
        and search_one.get("matches", 0) >= 1
        and search_all.get("matches", 0) >= 1
        and send_blocked.get("schema") == "wechat.core.error.v1"
        and send_blocked.get("error_type") == "SendAdapterNotConfiguredError"
        and demo_send.get("error_type") == "DemoModeSendDisabled"
        and len(r_health.contents) >= 1
        and len(r_loops.contents) >= 1
        and len(r_loops7.contents) >= 1
        and len(r_favs.contents) >= 1
        and len(r_favs_search.contents) >= 1
        and len(r_dossier.contents) >= 1
        and len(r_idx.contents) >= 1
        and len(r_events.contents) >= 1
        and len(p_triage.messages) >= 1
        and len(p_brief.messages) >= 1
        and len(p_recall.messages) >= 1
        and len(p_digest.messages) >= 1
    )
    return {
        "feature": "mcp-tools",
        "passed": passed,
        "full_tool_count": len(full_tool_names),
        "core_only_tool_count": len(core_tool_names),
        "static_resource_count": len(res_list.resources),
        "resource_template_count": len(tmpl_list.resourceTemplates),
        "static_resources": [str(r.uri) for r in res_list.resources],
        "resource_templates": [str(r.uriTemplate) for r in tmpl_list.resourceTemplates],
        "prompts": [p.name for p in prompts_list.prompts],
        "health_policy_fields_ok": health_policy_fields_ok,
        "stats": {"chats": stats.get("chats"), "messages": stats.get("messages")},
        "send_unconfigured_error_type": send_blocked.get("error_type"),
        "demo_send_error_type": demo_send.get("error_type"),
    }


def _drive_mcp_tools(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    return asyncio.run(_drive_mcp_tools_async(state, cli_bin))


async def _mcp_hybrid_search_call(state: Dict[str, Any], cli_bin: str, query: str) -> Dict[str, Any]:
    env = _sandbox_env(
        Path(state["run_dir"]),
        {
            "WECHAT_MCP_AUTO_SYNC": "0",
            "WECHAT_CONFIG_FILE": state["config_file"],
            "WECHAT_EMBED_URL": state["embed_url"],
            "WECHAT_EMBED_MODEL": "verify-embed",
            "WECHAT_EMBED_PROVIDER": "ollama",
        },
    )
    async with _open_mcp_stdio(
        cli_bin, ["mcp", "--transport", "stdio", "--core-only", "--config", state["config_file"]], env
    ) as sess:
        return _parse_tool_result(
            await sess.call_tool(
                "wechat_core_search_all",
                {"query": query, "include_index": True, "semantic": True, "limit": 10},
            )
        )


def _drive_hybrid_search(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    env = _sandbox_env(
        Path(state["run_dir"]),
        {
            "WECHAT_EMBED_URL": state["embed_url"],
            "WECHAT_EMBED_MODEL": "verify-embed",
            "WECHAT_EMBED_PROVIDER": "ollama",
        },
    )
    token = Path(state["token_file"]).read_text(encoding="utf-8").strip()

    # 1. Build FTS5 + file extraction + loopback float32 embeddings (pass global -c so wechat_base_dir is preserved)
    p_idx = subprocess.run(
        [
            cli_bin,
            "-c",
            state["config_file"],
            "index",
            "--favorites",
            "--chats",
            "--files",
            "--embed",
            "--embed-url",
            state["embed_url"],
            "--embed-model",
            "verify-embed",
            "--embed-provider",
            "ollama",
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    idx_report = json.loads(p_idx.stdout) if p_idx.returncode == 0 else {"stderr": p_idx.stderr}

    # 1b. Second incremental --chats run must be idempotent (0 newly indexed rows)
    p_idx2 = subprocess.run(
        [
            cli_bin,
            "-c",
            state["config_file"],
            "index",
            "--chats",
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    idx2_report = json.loads(p_idx2.stdout) if p_idx2.returncode == 0 else {"stderr": p_idx2.stderr}

    # 2. CLI find in lexical, hybrid (--semantic), and pure semantic modes
    #    Query "报销预算" shares concept vector with English "reimbursement / travel budget"
    #    in release-notes-demo.txt & q4-plan-demo.docx even though lexical Chinese tokens don't match!
    p_lex = subprocess.run(
        [cli_bin, "find", "reimbursement", "--index-only", "--mode", "lexical", "--config", state["config_file"], "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    p_hyb = subprocess.run(
        [cli_bin, "find", "报销预算", "--index-only", "--semantic", "--config", state["config_file"], "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    p_sem = subprocess.run(
        [cli_bin, "find", "报销预算", "--index-only", "--mode", "semantic", "--config", state["config_file"], "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    # 3. Graceful fallback when loopback embedding port is unreachable
    closed_port = _pick_free_port()
    p_fb = subprocess.run(
        [
            cli_bin,
            "find",
            "reimbursement",
            "--index-only",
            "--semantic",
            "--embed-url",
            f"http://127.0.0.1:{closed_port}",
            "--config",
            state["config_file"],
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    lex_j = json.loads(p_lex.stdout) if p_lex.returncode == 0 else {}
    hyb_j = json.loads(p_hyb.stdout) if p_hyb.returncode == 0 else {}
    sem_j = json.loads(p_sem.stdout) if p_sem.returncode == 0 else {}
    fb_j = json.loads(p_fb.stdout) if p_fb.returncode == 0 else {}

    # 4. REST /api/index/search?mode=hybrid and mode=semantic
    q_enc = urllib.parse.quote("报销预算")
    r_hyb_code, r_hyb_body = _http_json(
        f"{state['api_url']}/api/index/search?q={q_enc}&mode=hybrid&limit=10", token=token
    )
    r_sem_code, r_sem_body = _http_json(
        f"{state['api_url']}/api/index/search?q={q_enc}&mode=semantic&limit=10", token=token
    )

    # 5. MCP wechat_core_search_all(include_index=True, semantic=True)
    mcp_res = asyncio.run(_mcp_hybrid_search_call(state, cli_bin, "报销预算"))

    stats = idx_report.get("stats", {})
    chats_stats = idx_report.get("chats", {})
    chats_idem_stats = idx2_report.get("chats", {})
    emb_stats = idx_report.get("embeddings", {})
    files_stats = idx_report.get("files", {})
    lex_hits = lex_j.get("index", [])
    hyb_hits = hyb_j.get("index", [])
    sem_hits = sem_j.get("index", [])
    fb_hits = fb_j.get("index", [])
    fb_reason = fb_j.get("index_fallback_reason")
    mcp_idx_hits = mcp_res.get("index_results", [])

    passed = (
        p_idx.returncode == 0
        and chats_stats.get("indexed", 0) > 0
        and p_idx2.returncode == 0
        and chats_idem_stats.get("indexed") == 0
        and files_stats.get("indexed", 0) >= 2
        and emb_stats.get("embedded", 0) >= 2
        and len(lex_hits) >= 1
        and len(hyb_hits) >= 1
        and any("rrf_score" in h for h in hyb_hits)
        and len(sem_hits) >= 1
        and any("semantic_score" in h for h in sem_hits)
        and len(fb_hits) >= 1
        and bool(fb_reason)
        and r_hyb_code == 200
        and isinstance(r_hyb_body, dict)
        and r_hyb_body.get("mode") == "hybrid"
        and len(r_hyb_body.get("results", [])) >= 1
        and r_sem_code == 200
        and isinstance(r_sem_body, dict)
        and r_sem_body.get("mode") == "semantic"
        and len(r_sem_body.get("results", [])) >= 1
        and len(mcp_idx_hits) >= 1
        and mcp_res.get("index_mode") == "hybrid"
    )
    return {
        "feature": "hybrid-search",
        "passed": passed,
        "index_stats": stats,
        "chats_indexed": chats_stats,
        "chats_idempotent_second_run": chats_idem_stats,
        "files_indexed": files_stats,
        "embeddings": emb_stats,
        "cli_lexical_hits": len(lex_hits),
        "cli_hybrid_hits": len(hyb_hits),
        "cli_hybrid_has_rrf": any("rrf_score" in h for h in hyb_hits),
        "cli_semantic_hits": len(sem_hits),
        "cli_fallback_mode": fb_j.get("index_mode"),
        "cli_fallback_reason": fb_reason,
        "cli_fallback_hits": len(fb_hits),
        "rest_hybrid": {"status": r_hyb_code, "mode": r_hyb_body.get("mode") if isinstance(r_hyb_body, dict) else None, "hits": len(r_hyb_body.get("results", [])) if isinstance(r_hyb_body, dict) else 0},
        "rest_semantic": {"status": r_sem_code, "mode": r_sem_body.get("mode") if isinstance(r_sem_body, dict) else None, "hits": len(r_sem_body.get("results", [])) if isinstance(r_sem_body, dict) else 0},
        "mcp_semantic_index_hits": len(mcp_idx_hits),
        "mcp_index_mode": mcp_res.get("index_mode"),
    }


async def _mcp_open_loops_probe(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    env = _sandbox_env(
        Path(state["run_dir"]),
        {
            "WECHAT_MCP_AUTO_SYNC": "0",
            "WECHAT_CONFIG_FILE": state["config_file"],
        },
    )
    async with _open_mcp_stdio(
        cli_bin, ["mcp", "--transport", "stdio", "--core-only", "--config", state["config_file"]], env
    ) as sess:
        r14 = await sess.read_resource("wechat-core://open-loops")
        r7 = await sess.read_resource("wechat-core://open-loops/7")
        prompt = await sess.get_prompt("open_loops_triage", {"days": "14"})
        return {
            "resource_14_text": getattr(r14.contents[0], "text", "") if r14.contents else "",
            "resource_7_text": getattr(r7.contents[0], "text", "") if r7.contents else "",
            "prompt_text": getattr(prompt.messages[0].content, "text", "") if prompt.messages else "",
        }


def _drive_open_loops(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    env = _sandbox_env(Path(state["run_dir"]))
    token = Path(state["token_file"]).read_text(encoding="utf-8").strip()

    p_cli = subprocess.run(
        [cli_bin, "open-loops", "--days", "14", "--config", state["config_file"], "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    cli_j = json.loads(p_cli.stdout) if p_cli.returncode == 0 else {}
    p_no_groups = subprocess.run(
        [cli_bin, "open-loops", "--days", "14", "--no-groups", "--config", state["config_file"], "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    no_groups_j = json.loads(p_no_groups.stdout) if p_no_groups.returncode == 0 else {}
    rest_code, rest_j = _http_json(f"{state['api_url']}/api/open-loops?days=14&limit=30", token=token)
    mcp_j = asyncio.run(_mcp_open_loops_probe(state, cli_bin))

    items = cli_j.get("items", [])
    kinds = {it.get("kind") for it in items}
    texts = [str(it.get("text", "")) for it in items]
    closed_excluded = not any("合同草稿" in t for t in texts)
    no_groups_items = no_groups_j.get("items", [])
    no_groups_ok = (
        p_no_groups.returncode == 0
        and no_groups_j.get("schema") == "wechat.core.open-loops.v1"
        and not any(it.get("kind") == "group_mention" for it in no_groups_items)
    )

    passed = (
        p_cli.returncode == 0
        and cli_j.get("schema") == "wechat.core.open-loops.v1"
        and "unanswered_question" in kinds
        and "group_mention" in kinds
        and "my_commitment" in kinds
        and "their_commitment" in kinds
        and closed_excluded
        and no_groups_ok
        and rest_code == 200
        and isinstance(rest_j, dict)
        and rest_j.get("summary") == cli_j.get("summary")
        and "sign-off" in mcp_j["resource_14_text"]
        and "release checklist" in mcp_j["resource_7_text"]
        and "do NOT send anything automatically" in mcp_j["prompt_text"]
    )
    return {
        "feature": "open-loops",
        "passed": passed,
        "cli_summary": cli_j.get("summary"),
        "kinds_found": sorted(kinds),
        "closed_commitment_filtered": closed_excluded,
        "no_groups_excludes_group_mentions": no_groups_ok,
        "rest_status": rest_code,
        "rest_matches_cli": isinstance(rest_j, dict) and rest_j.get("summary") == cli_j.get("summary"),
        "mcp_resource_len": len(mcp_j["resource_14_text"]),
        "mcp_prompt_has_no_autosend_guard": "do NOT send anything automatically" in mcp_j["prompt_text"],
    }


def _drive_triggers(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    run_dir = Path(state["run_dir"])
    sandbox = Path(state["sandbox_dir"])
    env = _sandbox_env(run_dir)

    archive_file = run_dir / "trigger-archive.jsonl"
    dry_state = run_dir / "dry-run-must-not-exist.json"
    dry_state_dot_lock = dry_state.parent / f".{dry_state.name}.lock"
    dry_state_lock = Path(f"{dry_state}.lock")
    webhook_log = Path(state["webhook_log"])
    wh_lines_before = len([ln for ln in webhook_log.read_text(encoding="utf-8").splitlines() if ln.strip()])

    # 1. Dry-run with backfill: must match, report dry_run, and NOT create state/lock/archive or call webhook
    dry_rules_path = run_dir / "triggers-dry.json"
    _write_json_atomic(
        dry_rules_path,
        {
            "triggers": [
                {
                    "name": "verify-dry-signoff",
                    "keywords": ["sign-off"],
                    "action": "webhook",
                    "webhook_url": state["webhook_url"],
                    "cooldown_seconds": 60,
                }
            ]
        },
    )
    p_dry = subprocess.run(
        [
            cli_bin,
            "triggers",
            "check",
            "--rules",
            str(dry_rules_path),
            "--dry-run",
            "--backfill-seconds",
            "7200",
            "--state-file",
            str(dry_state),
            "--config",
            state["config_file"],
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    dry_j = json.loads(p_dry.stdout) if p_dry.returncode == 0 else {}
    wh_lines_after_dry = len([ln for ln in webhook_log.read_text(encoding="utf-8").splitlines() if ln.strip()])
    dry_lock_absent = (not dry_state_dot_lock.exists()) and (not dry_state_lock.exists())
    dry_side_effects_clean = (
        (not dry_state.exists()) and dry_lock_absent and (wh_lines_after_dry == wh_lines_before)
    )

    # 2. SSRF guard: non-loopback webhook URL must fail validation
    bad_rules_path = run_dir / "triggers-bad-ssrf.json"
    _write_json_atomic(
        bad_rules_path,
        {
            "triggers": [
                {
                    "name": "reject-remote",
                    "keywords": ["test"],
                    "action": "webhook",
                    "webhook_url": "https://example.com/hook",
                }
            ]
        },
    )
    p_ssrf = subprocess.run(
        [
            cli_bin,
            "triggers",
            "check",
            "--rules",
            str(bad_rules_path),
            "--dry-run",
            "--config",
            state["config_file"],
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    # 3. Live `sync --watch --triggers` with both archive_file and loopback webhook rules
    live_rules_path = run_dir / "triggers-live.json"
    _write_json_atomic(
        live_rules_path,
        {
            "triggers": [
                {
                    "name": "verify-archive",
                    "keywords": ["TRIGGER_ALERT_TOKEN"],
                    "action": "archive_file",
                    "archive_path": str(archive_file),
                    "cooldown_seconds": 300,
                },
                {
                    "name": "verify-webhook",
                    "keywords": ["TRIGGER_ALERT_TOKEN"],
                    "action": "webhook",
                    "webhook_url": state["webhook_url"],
                    "cooldown_seconds": 300,
                },
            ]
        },
    )
    trig_status_file = run_dir / "trigger-watch.status"
    trig_log = run_dir / "logs" / "trigger-watch.log"
    tf = open(trig_log, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            cli_bin,
            "sync",
            "--watch",
            "--core-only",
            "--debounce-ms",
            "100",
            "--fallback-interval",
            "1.0",
            "--triggers",
            "--triggers-file",
            str(live_rules_path),
            "--status-file",
            str(trig_status_file),
            "--config",
            state["config_file"],
        ],
        stdout=tf,
        stderr=subprocess.STDOUT,
        env=env,
        start_new_session=True,
    )
    trigger_state_path = sandbox / "decrypted" / "trigger-state.json"
    archive_fired = False
    webhook_fired = False
    archive_mode_octal = None
    try:
        # Wait for cold-start seeding (trigger-state.json written, zero alerts fired yet)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not trigger_state_path.is_file():
            time.sleep(0.1)
        cold_start_clean = trigger_state_path.is_file() and (not archive_file.exists())

        # Append an encrypted matching message into source DB
        _append_encrypted_message_to_source(
            sandbox,
            session="wxid_bob",
            server_id=5295,
            local_id=95,
            sender_id=3,
            content=f"TRIGGER_ALERT_TOKEN_{state['run_id']}",
        )

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if archive_file.is_file() and archive_file.stat().st_size > 0:
                archive_fired = True
                archive_mode_octal = oct(archive_file.stat().st_mode & 0o777)
            wh_now = [ln for ln in webhook_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if len(wh_now) > wh_lines_after_dry:
                webhook_fired = True
            if archive_fired and webhook_fired:
                break
            time.sleep(0.2)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        tf.close()

    # Validate JSONL integrity of O_APPEND archive_file and persistent 0600 cross-process lock sidecar
    archive_jsonl_valid = False
    archive_line_count = 0
    if archive_file.is_file():
        raw_lines = [ln for ln in archive_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        archive_line_count = len(raw_lines)
        if raw_lines:
            try:
                parsed_records = [json.loads(ln) for ln in raw_lines]
                archive_jsonl_valid = all(
                    isinstance(rec, dict)
                    and rec.get("rule") == "verify-archive"
                    and rec.get("action") == "archive_file"
                    and bool(rec.get("session"))
                    for rec in parsed_records
                )
            except ValueError:
                archive_jsonl_valid = False

    trigger_lock_path = trigger_state_path.parent / f".{trigger_state_path.name}.lock"
    state_lock_mode = oct(trigger_lock_path.stat().st_mode & 0o777) if trigger_lock_path.is_file() else None

    # Re-run triggers check on same state: dedupe/cooldown must prevent re-firing
    p_dedupe = subprocess.run(
        [
            cli_bin,
            "triggers",
            "check",
            "--rules",
            str(live_rules_path),
            "--state-file",
            str(trigger_state_path),
            "--config",
            state["config_file"],
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    dedupe_j = json.loads(p_dedupe.stdout) if p_dedupe.returncode == 0 else {}

    passed = (
        p_dry.returncode == 0
        and dry_j.get("matched", 0) >= 1
        and all(ev.get("outcome") == "dry_run" for ev in dry_j.get("events", []))
        and dry_side_effects_clean
        and p_ssrf.returncode != 0
        and "loopback" in (p_ssrf.stderr + p_ssrf.stdout).lower()
        and cold_start_clean
        and archive_fired
        and archive_mode_octal == "0o600"
        and archive_jsonl_valid
        and state_lock_mode == "0o600"
        and webhook_fired
        and p_dedupe.returncode == 0
        and dedupe_j.get("fired") == 0
    )
    return {
        "feature": "triggers",
        "passed": passed,
        "dry_run": {
            "exit": p_dry.returncode,
            "matched": dry_j.get("matched"),
            "fired": dry_j.get("fired"),
            "lock_absent": dry_lock_absent,
            "side_effects_clean": dry_side_effects_clean,
        },
        "ssrf_rejected": p_ssrf.returncode != 0,
        "live_watch": {
            "cold_start_clean": cold_start_clean,
            "archive_fired": archive_fired,
            "archive_mode": archive_mode_octal,
            "archive_jsonl_valid": archive_jsonl_valid,
            "archive_line_count": archive_line_count,
            "state_lock_mode": state_lock_mode,
            "webhook_fired": webhook_fired,
            "dedupe_refire_count": dedupe_j.get("fired"),
        },
    }


async def _drive_media_extraction_async(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    env = _sandbox_env(
        Path(state["run_dir"]),
        {
            "WECHAT_MCP_AUTO_SYNC": "0",
            "WECHAT_CONFIG_FILE": state["config_file"],
        },
    )
    fx = state["fixtures"]
    img_sid = fx["sample_ids"]["image_server_id"]
    voice_sid = fx["sample_ids"]["voice_server_id"]
    txt_sid = fx["txt_server_id"]
    docx_sid = fx["docx_server_id"]

    async with _open_mcp_stdio(
        cli_bin, ["mcp", "--transport", "stdio", "--core-only", "--config", state["config_file"]], env
    ) as sess:
        # 1. Image status + V2 DAT decode + OCR + native ImageContent
        img_status = _parse_tool_result(
            await sess.call_tool("wechat_core_media_status", {"group": "wxid_alice", "source_server_id": img_sid})
        )
        img_res_id = img_status["resources"][0]["resource_id"]
        img_parts = _parse_tool_result(
            await sess.call_tool(
                "wechat_core_image_derive",
                {
                    "resource_id": img_res_id,
                    "session": "wxid_alice",
                    "source_server_id": img_sid,
                    "ocr": True,
                    "return_image": True,
                    "max_dimension": 512,
                },
            )
        )

        # 2. SILK v3 voice status + WAV derivation
        voice_status = _parse_tool_result(
            await sess.call_tool("wechat_core_media_status", {"group": "wxid_alice", "source_server_id": voice_sid})
        )
        voice_res_id = voice_status["resources"][0]["resource_id"]
        audio_res = _parse_tool_result(
            await sess.call_tool(
                "wechat_core_audio_derive",
                {"resource_id": voice_res_id, "session": "wxid_alice", "source_server_id": voice_sid},
            )
        )

        # 3. Document attachment (.txt & .docx) export + bounded extract_text=True
        txt_status = _parse_tool_result(
            await sess.call_tool("wechat_core_media_status", {"group": "wxid_alice", "source_server_id": txt_sid})
        )
        txt_res_id = txt_status["resources"][0]["resource_id"]
        txt_export = _parse_tool_result(
            await sess.call_tool(
                "wechat_core_media_export",
                {
                    "resource_id": txt_res_id,
                    "session": "wxid_alice",
                    "source_server_id": txt_sid,
                    "extract_text": True,
                },
            )
        )

        docx_status = _parse_tool_result(
            await sess.call_tool("wechat_core_media_status", {"group": "wxid_alice", "source_server_id": docx_sid})
        )
        docx_res_id = docx_status["resources"][0]["resource_id"]
        docx_export = _parse_tool_result(
            await sess.call_tool(
                "wechat_core_media_export",
                {
                    "resource_id": docx_res_id,
                    "session": "wxid_alice",
                    "source_server_id": docx_sid,
                    "extract_text": True,
                },
            )
        )

    img_meta = img_parts[0]["json"] if isinstance(img_parts, list) and img_parts else {}
    img_inline = img_parts[1] if isinstance(img_parts, list) and len(img_parts) > 1 else {}
    img_path = Path(img_meta.get("image_path", "")) if img_meta.get("image_path") else None
    wav_path = Path(audio_res.get("wav_path", "")) if audio_res.get("wav_path") else None
    txt_exp_path = Path(txt_export.get("exported_path", "")) if txt_export.get("exported_path") else None
    docx_exp_path = Path(docx_export.get("exported_path", "")) if docx_export.get("exported_path") else None

    png_magic_ok = bool(img_path and img_path.is_file() and img_path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n")
    wav_bytes = wav_path.read_bytes() if wav_path and wav_path.is_file() else b""
    wav_magic_ok = wav_bytes[:4] == b"RIFF" and wav_bytes[8:12] == b"WAVE"
    wav_sample_rate_ok = audio_res.get("sample_rate") == 16000
    ocr_backend_ok = (
        img_meta.get("ocr_backend") == "apple_vision"
        if (sys.platform == "darwin" and img_meta.get("ocr_available") is True)
        else True
    )
    img_mode = oct(img_path.stat().st_mode & 0o777) if img_path and img_path.is_file() else None
    wav_mode = oct(wav_path.stat().st_mode & 0o777) if wav_path and wav_path.is_file() else None
    txt_mode = oct(txt_exp_path.stat().st_mode & 0o777) if txt_exp_path and txt_exp_path.is_file() else None
    docx_mode = oct(docx_exp_path.stat().st_mode & 0o777) if docx_exp_path and docx_exp_path.is_file() else None

    txt_doc = txt_export.get("document_text", {})
    docx_doc = docx_export.get("document_text", {})

    passed = (
        img_status.get("encrypted_container") == "dat_v2"
        and png_magic_ok
        and img_mode == "0o600"
        and img_inline.get("type") == "image"
        and img_inline.get("decoded_head_hex") == "89504e470d0a1a0a"
        and img_meta.get("ocr_available") is True
        and ocr_backend_ok
        and wav_magic_ok
        and wav_sample_rate_ok
        and wav_mode == "0o600"
        and txt_mode == "0o600"
        and docx_mode == "0o600"
        and "Reimbursement policy" in str(txt_doc.get("text", ""))
        and "Q4 Verification Plan" in str(docx_doc.get("text", ""))
    )
    return {
        "feature": "media-extraction",
        "passed": passed,
        "image": {
            "container": img_status.get("encrypted_container"),
            "format": img_meta.get("format"),
            "width": img_meta.get("width"),
            "height": img_meta.get("height"),
            "png_magic_ok": png_magic_ok,
            "mode": img_mode,
            "ocr_backend": img_meta.get("ocr_backend"),
            "ocr_available": img_meta.get("ocr_available"),
            "inline_image_type": img_inline.get("type"),
            "inline_mime": img_inline.get("mimeType"),
            "inline_head_hex": img_inline.get("decoded_head_hex"),
        },
        "audio": {
            "codec": audio_res.get("codec"),
            "duration_ms": audio_res.get("duration_ms"),
            "sample_rate": audio_res.get("sample_rate"),
            "wav_magic_ok": wav_magic_ok,
            "mode": wav_mode,
        },
        "documents": {
            "txt_status": txt_doc.get("status"),
            "txt_format": txt_doc.get("format"),
            "txt_mode": txt_mode,
            "docx_status": docx_doc.get("status"),
            "docx_format": docx_doc.get("format"),
            "docx_mode": docx_mode,
        },
    }


def _drive_media_extraction(state: Dict[str, Any], cli_bin: str) -> Dict[str, Any]:
    return asyncio.run(_drive_media_extraction_async(state, cli_bin))


FEATURE_DRIVERS = {
    "doctor": _drive_doctor,
    "realtime-sync": _drive_realtime_sync,
    "rest-api": _drive_rest_api,
    "mcp-tools": _drive_mcp_tools,
    "hybrid-search": _drive_hybrid_search,
    "open-loops": _drive_open_loops,
    "triggers": _drive_triggers,
    "media-extraction": _drive_media_extraction,
}


def cmd_drive(args: argparse.Namespace) -> int:
    state = _load_state(args.run_id)
    _py, cli_bin = _find_python_and_cli()
    ev_dir = _evidence_dir_for(args.run_id)
    ev_dir.mkdir(parents=True, exist_ok=True)

    selected = list(FEATURE_DRIVERS.keys()) if args.feature == "all" else [args.feature]
    results: Dict[str, Any] = {}
    all_ok = True
    for feat in selected:
        t0 = time.monotonic()
        res = FEATURE_DRIVERS[feat](state, cli_bin)
        res["run_id"] = args.run_id
        res["duration_ms"] = round((time.monotonic() - t0) * 1000.0, 1)
        _write_json_atomic(ev_dir / f"{feat}.json", res)
        results[feat] = {"passed": res["passed"], "duration_ms": res["duration_ms"], "evidence": str(ev_dir / f"{feat}.json")}
        if not res["passed"]:
            all_ok = False

    summary = {"run_id": args.run_id, "all_passed": all_ok, "features": results}
    _write_json_atomic(ev_dir / "summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if all_ok else 1


# ---- Subcommand: live-audit (strictly read-only against real macOS host) ----

async def _live_mcp_readonly_probe(cli_bin: str) -> Dict[str, Any]:
    env = {
        **os.environ,
        "WECHAT_MCP_NO_UPDATE_CHECK": "1",
        "WECHAT_MCP_AUTO_SYNC": "0",
    }
    async with _open_mcp_stdio(cli_bin, ["mcp", "--transport", "stdio", "--core-only"], env) as sess:
        tools = [t.name for t in (await sess.list_tools()).tools]
        health = _parse_tool_result(await sess.call_tool("wechat_core_health", {}))
        stats = _parse_tool_result(await sess.call_tool("wechat_core_stats", {}))
        r_health = await sess.read_resource("wechat-core://health")
        r_idx = await sess.read_resource("wechat-core://index/stats")
        return {
            "core_only_tool_count": len(tools),
            "health_schema": health.get("schema") if isinstance(health, dict) else None,
            "health_status": health.get("status") if isinstance(health, dict) else None,
            "stats_counts": {
                "chats": stats.get("chats"),
                "messages": stats.get("messages"),
                "contacts": stats.get("contacts"),
                "shard_count": stats.get("shard_count"),
            }
            if isinstance(stats, dict)
            else {},
            "resource_health_ok": bool(r_health.contents),
            "resource_index_stats_ok": bool(r_idx.contents),
        }


def cmd_live_audit(args: argparse.Namespace) -> int:
    run_id = args.run_id or f"live-{time.strftime('%Y%m%d-%H%M%S')}"
    ev_dir = _evidence_dir_for(run_id)
    ev_dir.mkdir(parents=True, exist_ok=True)
    ev_dir.chmod(0o700)

    _py, cli_bin = _find_python_and_cli()
    env = {**os.environ, "WECHAT_MCP_NO_UPDATE_CHECK": "1"}
    report: Dict[str, Any] = {"run_id": run_id, "mode": "live-readonly", "checks": {}}

    # 1. Real doctor --json & --strict (read-only)
    p_doc = subprocess.run([cli_bin, "doctor", "--json"], capture_output=True, text=True, env=env, check=False)
    p_strict = subprocess.run([cli_bin, "doctor", "--strict"], capture_output=True, text=True, env=env, check=False)
    doc_raw = json.loads(p_doc.stdout) if p_doc.returncode == 0 and p_doc.stdout.strip() else {}
    by_id = {c["id"]: c for c in doc_raw.get("checks", [])}
    report["checks"]["doctor"] = {
        "passed": p_doc.returncode == 0 and p_strict.returncode == 0 and doc_raw.get("overall") != "fail",
        "overall": doc_raw.get("overall"),
        "counts": doc_raw.get("counts"),
        "wechat_version": by_id.get("wechat_app", {}).get("details", {}).get("version"),
        "wechat_running": by_id.get("wechat_app", {}).get("details", {}).get("running"),
        "fda_readable": by_id.get("full_disk_access", {}).get("details", {}).get("readable"),
        "keys_verified": by_id.get("keys_file", {}).get("details", {}).get("verified_db_count"),
        "keys_checked": by_id.get("keys_file", {}).get("details", {}).get("checked_db_count"),
        "keys_mismatched_count": len(by_id.get("keys_file", {}).get("details", {}).get("mismatched_dbs") or []),
        "message_shards": by_id.get("decrypted_snapshots", {}).get("details", {}).get("message_shards"),
        "media_decoders": {
            "pilk": by_id.get("media_decoders", {}).get("details", {}).get("pilk_available"),
            "libopus": by_id.get("media_decoders", {}).get("details", {}).get("libopus_available"),
            "ocr_backend": by_id.get("media_decoders", {}).get("details", {}).get("ocr_backend"),
        },
    }

    # 2. Daemon status (read-only)
    p_daemon = subprocess.run([cli_bin, "daemon", "status", "--json"], capture_output=True, text=True, env=env, check=False)
    d_raw = json.loads(p_daemon.stdout) if p_daemon.returncode == 0 and p_daemon.stdout.strip() else {}
    report["checks"]["daemon_status"] = {
        "passed": p_daemon.returncode == 0 and d_raw.get("schema") == "wechat.core.daemon-status.v1",
        "loaded": d_raw.get("loaded"),
        "plist_exists": d_raw.get("plist_exists"),
        "last_sync_state": (d_raw.get("last_sync") or {}).get("state") if isinstance(d_raw.get("last_sync"), dict) else None,
    }

    # 3. Existing live REST :8300 read-only GET probe (never POST /api/sync, never start/stop user's daemon)
    api_port = int(args.api_port)
    token_path = Path.home() / ".local/share/wechat-mcp/runtime/api-token"
    if _port_open("127.0.0.1", api_port) and token_path.is_file():
        tok = token_path.read_text(encoding="utf-8").strip()
        c_unauth, _ = _http_json(f"http://127.0.0.1:{api_port}/api/stats")
        c_stats, b_stats = _http_json(f"http://127.0.0.1:{api_port}/api/stats", token=tok)
        c_unread, b_unread = _http_json(
            f"http://127.0.0.1:{api_port}/api/unread?limit=1&preview_messages=0", token=tok
        )
        c_loops, b_loops = _http_json(
            f"http://127.0.0.1:{api_port}/api/open-loops?days=7&limit=5", token=tok
        )
        c_recalls, b_recalls = _http_json(
            f"http://127.0.0.1:{api_port}/api/recalls?limit=1", token=tok
        )
        c_istats, b_istats = _http_json(f"http://127.0.0.1:{api_port}/api/index/stats", token=tok)
        c_ihybrid, b_ihybrid = _http_json(
            f"http://127.0.0.1:{api_port}/api/index/search?q=test&mode=hybrid&limit=1", token=tok
        )
        report["checks"]["live_rest"] = {
            "reachable": True,
            "port": api_port,
            "passed": (
                c_unauth == 401
                and c_stats == 200
                and c_unread == 200
                and c_loops == 200
                and c_recalls == 200
                and c_istats == 200
                and c_ihybrid == 200
            ),
            "unauth_status": c_unauth,
            "stats_counts": {
                "chats": b_stats.get("chats"),
                "messages": b_stats.get("messages"),
                "shard_count": b_stats.get("shard_count"),
            }
            if isinstance(b_stats, dict)
            else {},
            "unread_session_count": b_unread.get("unread_session_count") if isinstance(b_unread, dict) else None,
            "open_loops_summary": b_loops.get("summary") if isinstance(b_loops, dict) else None,
            "recalls_available": b_recalls.get("available") if isinstance(b_recalls, dict) else None,
            "index_exists": b_istats.get("exists") if isinstance(b_istats, dict) else None,
            "hybrid_endpoint_status": c_ihybrid,
            "hybrid_fallback_reason": b_ihybrid.get("fallback_reason") if isinstance(b_ihybrid, dict) else None,
        }
    else:
        report["checks"]["live_rest"] = {
            "reachable": False,
            "port": api_port,
            "passed": False,
            "reason": "Port not listening or runtime api-token missing",
        }

    # 4. Read-only MCP stdio (WECHAT_MCP_AUTO_SYNC=0) — counts & schema only
    mcp_live = asyncio.run(_live_mcp_readonly_probe(cli_bin))
    report["checks"]["live_mcp"] = {
        "passed": (
            mcp_live["core_only_tool_count"] == 38
            and mcp_live["health_schema"] == "wechat.core.v1"
            and mcp_live["resource_health_ok"]
            and mcp_live["resource_index_stats_ok"]
        ),
        **mcp_live,
    }

    # 5. Read-only open-loops CLI (counts only, zero message text recorded)
    p_ol = subprocess.run([cli_bin, "open-loops", "--days", "7", "--limit", "5", "--json"], capture_output=True, text=True, env=env, check=False)
    ol_raw = json.loads(p_ol.stdout) if p_ol.returncode == 0 and p_ol.stdout.strip() else {}
    report["checks"]["live_open_loops"] = {
        "passed": p_ol.returncode == 0 and ol_raw.get("schema") == "wechat.core.open-loops.v1",
        "scanned_sessions": ol_raw.get("scanned_sessions"),
        "summary": ol_raw.get("summary"),
    }

    # 6. Read-only triggers --dry-run (uses temp rules + temp nonexistent state file)
    with tempfile.TemporaryDirectory(prefix="wechat-live-trig-") as td:
        tmp_rules = Path(td) / "rules.json"
        tmp_state = Path(td) / "never-written-state.json"
        _write_json_atomic(
            tmp_rules,
            {"triggers": [{"name": "readonly-probe", "keywords": ["__verify_nonexistent_token_9f2a__"], "action": "log"}]},
        )
        p_tr = subprocess.run(
            [
                cli_bin,
                "triggers",
                "check",
                "--rules",
                str(tmp_rules),
                "--dry-run",
                "--state-file",
                str(tmp_state),
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        tr_raw = json.loads(p_tr.stdout) if p_tr.returncode == 0 and p_tr.stdout.strip() else {}
        tmp_lock_absent = (
            not (tmp_state.parent / f".{tmp_state.name}.lock").exists()
            and not Path(f"{tmp_state}.lock").exists()
        )
        report["checks"]["live_triggers_dry_run"] = {
            "passed": (
                p_tr.returncode == 0
                and tr_raw.get("schema") == "wechat.core.triggers.v1"
                and not tmp_state.exists()
                and tmp_lock_absent
            ),
            "seeded": tr_raw.get("seeded"),
            "scanned_sessions": tr_raw.get("scanned_sessions"),
            "state_file_untouched": not tmp_state.exists(),
            "lock_file_absent": tmp_lock_absent,
        }

    # 7. Read-only find --index-only --mode hybrid (structural check only)
    p_find = subprocess.run(
        [cli_bin, "find", "__verify_probe__", "--index-only", "--mode", "hybrid", "--limit", "1", "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    f_raw = json.loads(p_find.stdout) if p_find.returncode == 0 and p_find.stdout.strip() else {}
    report["checks"]["live_hybrid_find"] = {
        "passed": p_find.returncode == 0 and isinstance(f_raw, dict),
        "index_mode": f_raw.get("index_mode"),
        "fallback_reason": f_raw.get("index_fallback_reason"),
    }

    scrubbed = scrub_sensitive_tree(report)
    all_passed = all(bool(v.get("passed")) for v in scrubbed["checks"].values())
    scrubbed["all_passed"] = all_passed
    out_path = ev_dir / "live-audit.json"
    _write_json_atomic(out_path, scrubbed)
    print(json.dumps({"evidence": str(out_path), **scrubbed}, ensure_ascii=False, indent=2))
    return 0 if all_passed else 1


# ---- Subcommand: cleanup ----

def cmd_cleanup(args: argparse.Namespace) -> int:
    run_dir = _run_dir_for(args.run_id)
    ev_dir = _evidence_dir_for(args.run_id)
    state_path = run_dir / "state.json"

    killed: Dict[str, Any] = {}
    if state_path.is_file():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        for name, raw_pid in (state.get("pids") or {}).items():
            pid = int(raw_pid)
            if not _pid_alive(pid):
                killed[name] = {"pid": pid, "status": "already_stopped"}
                continue
            cmd_line = _pid_command(pid)
            # Safety guard: only terminate processes we actually launched
            if "wechat-mcp" not in cmd_line and "verify_wechat_mcp.py" not in cmd_line:
                killed[name] = {"pid": pid, "status": "skipped_pid_reused"}
                continue
            try:
                os.killpg(os.getpgid(pid), signal.SIGTERM)
            except OSError:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and _pid_alive(pid):
                time.sleep(0.1)
            if _pid_alive(pid):
                try:
                    os.killpg(os.getpgid(pid), signal.SIGKILL)
                except OSError:
                    pass
            killed[name] = {"pid": pid, "status": "stopped" if not _pid_alive(pid) else "still_alive"}

    if run_dir.exists():
        shutil.rmtree(run_dir)

    summary = {
        "run_id": args.run_id,
        "run_dir_removed": not run_dir.exists(),
        "evidence_dir_preserved": ev_dir.is_dir(),
        "evidence_dir": str(ev_dir),
        "processes": killed,
    }
    if not getattr(args, "quiet", False):
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="wechat-mcp macOS live & sandbox verification harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_launch = sub.add_parser("launch", help="Create isolated sandbox & start verification stack")
    p_launch.add_argument("--run-id", default=None, help="Explicit run identifier (alphanumeric/._-)")
    p_launch.add_argument("--api-port", type=int, default=0, help="Explicit REST port (0 = ephemeral)")
    p_launch.add_argument("--embed-port", type=int, default=0, help="Explicit mock embed port (0 = ephemeral)")
    p_launch.add_argument("--webhook-port", type=int, default=0, help="Explicit mock webhook port (0 = ephemeral)")
    p_launch.set_defaults(func=cmd_launch)

    p_doc = sub.add_parser("doctor", help="Check whether the launched verification stack is worth driving")
    p_doc.add_argument("--run-id", required=True)
    p_doc.set_defaults(func=cmd_doctor)

    p_drive = sub.add_parser("drive", help="Drive one or all mapped features against the launched stack")
    p_drive.add_argument("--run-id", required=True)
    p_drive.add_argument("--feature", required=True, choices=["all", *FEATURE_DRIVERS.keys()])
    p_drive.set_defaults(func=cmd_drive)

    p_live = sub.add_parser("live-audit", help="Run strictly read-only redacted verification against the real macOS host")
    p_live.add_argument("--run-id", default=None)
    p_live.add_argument("--api-port", type=int, default=8300, help="Existing host REST API port to probe read-only")
    p_live.set_defaults(func=cmd_live_audit)

    p_clean = sub.add_parser("cleanup", help="Stop only owned PIDs and remove run scratch dir (preserves evidence)")
    p_clean.add_argument("--run-id", required=True)
    p_clean.set_defaults(func=cmd_cleanup)

    # Internal background servers (launched by `launch`)
    p_se = sub.add_parser("_serve-embed", help=argparse.SUPPRESS)
    p_se.add_argument("--port", type=int, required=True)
    p_se.set_defaults(func=lambda a: (_serve_mock_embed(a.port), 0)[1])

    p_sw = sub.add_parser("_serve-webhook", help=argparse.SUPPRESS)
    p_sw.add_argument("--port", type=int, required=True)
    p_sw.add_argument("--log", required=True)
    p_sw.set_defaults(func=lambda a: (_serve_mock_webhook(a.port, Path(a.log)), 0)[1])

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
