# Copyright (C) 2026 wechat-mcp contributors
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Bounded, symlink-safe document text extractor (.txt, .docx, .xlsx, .pptx, .pdf)."""
from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from typing import Any, BinaryIO, Dict, List, Optional, Tuple
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
import zipfile

MAX_DOC_BYTES = 50 * 1024 * 1024  # 50 MiB hard file-size cap
MAX_ZIP_FILES = 2000
MAX_ZIP_UNCOMPRESSED = 100 * 1024 * 1024  # 100 MiB OOXML uncompressed cap
MAX_COMPRESSION_RATIO = 100

TEXT_EXTENSIONS = frozenset({"txt", "md", "csv", "json", "log"})
OOXML_EXTENSIONS = frozenset({"docx", "xlsx", "pptx"})

_NATURAL_NUM_RE = re.compile(r"(\d+)")
_ZIP_CHUNK_SIZE = 65536

_PDFKIT_SWIFT_SCRIPT = r"""
import Foundation
import PDFKit

guard CommandLine.arguments.count >= 2 else {
    print("{\"error\":\"missing_path\"}")
    exit(1)
}
let url = URL(fileURLWithPath: CommandLine.arguments[1])
guard let doc = PDFDocument(url: url) else {
    print("{\"error\":\"open_failed\"}")
    exit(2)
}
let count = doc.pageCount
var pages: [String] = []
pages.reserveCapacity(count)
for idx in 0..<count {
    pages.append(doc.page(at: idx)?.string ?? "")
}
let payload: [String: Any] = ["total_pages": count, "pages": pages]
if let data = try? JSONSerialization.data(withJSONObject: payload, options: []),
   let text = String(data: data, encoding: .utf8) {
    print(text)
} else {
    print("{\"error\":\"encode_failed\"}")
    exit(3)
}
"""


class ZipSafetyError(ValueError):
    """Raised when a ZIP container violates symlink, traversal, or bomb guards."""


class DocumentParseError(ValueError):
    """Raised when a document cannot be safely parsed."""


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _natural_sort_key(text: str) -> Tuple[Any, ...]:
    parts = _NATURAL_NUM_RE.split(text)
    return tuple(int(p) if p.isdigit() else p.lower() for p in parts)


def safe_xml_fromstring(data: bytes | str) -> ET.Element:
    """Parse XML safely while forbidding DTD, ENTITY, and external entity expansion."""
    if isinstance(data, str):
        raw = data.encode("utf-8")
        parser = expat.ParserCreate("utf-8", " ")
    else:
        raw = bytes(data)
        parser = expat.ParserCreate(namespace_separator=" ")

    def _reject_dtd(*_args: Any, **_kwargs: Any) -> None:
        raise ValueError("DTD and ENTITY declarations are forbidden in untrusted XML")

    def _reject_ext(*_args: Any, **_kwargs: Any) -> int:
        raise ValueError("External entity references are forbidden in untrusted XML")

    builder = ET.TreeBuilder()
    parser.StartDoctypeDeclHandler = _reject_dtd
    parser.EntityDeclHandler = _reject_dtd
    parser.UnparsedEntityDeclHandler = _reject_dtd
    parser.ExternalEntityRefHandler = _reject_ext

    def _norm_qname(qname: str) -> str:
        if " " in qname:
            uri, local = qname.rsplit(" ", 1)
            return f"{{{uri}}}{local}"
        return qname

    def _start(tag: str, attrs: Dict[str, str]) -> None:
        norm_attrs = {_norm_qname(k): v for k, v in attrs.items()}
        builder.start(_norm_qname(tag), norm_attrs)

    def _end(tag: str) -> None:
        builder.end(_norm_qname(tag))

    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    parser.CharacterDataHandler = builder.data
    parser.Parse(raw, True)
    return builder.close()


def validate_zip_entry_name(name: str) -> str:
    """Validate an archive member path against traversal, absolute paths, drives, and dot-only paths."""
    if not name or "\x00" in name:
        raise ZipSafetyError("Invalid empty or NUL-containing archive entry name")
    if name.startswith(("/", "\\")):
        raise ZipSafetyError(f"Absolute path forbidden in archive entry: {name}")
    if len(name) >= 2 and name[0].isalpha() and name[1] == ":":
        raise ZipSafetyError(f"Drive-prefixed path forbidden in archive entry: {name}")
    raw_parts = [p for p in re.split(r"[/\\]+", name) if p]
    if ".." in raw_parts:
        raise ZipSafetyError(f"Path traversal forbidden in archive entry: {name}")
    parts = [p for p in raw_parts if p != "."]
    if not parts:
        raise ZipSafetyError(f"Empty or dot-only archive entry path forbidden: {name}")
    return "/".join(parts)


def is_zip_entry_dir(info: zipfile.ZipInfo) -> bool:
    """Return True if ZipInfo represents a POSIX or Windows directory entry."""
    return info.is_dir() or info.filename.endswith("\\")


def is_zip_entry_symlink(info: zipfile.ZipInfo) -> bool:
    """Return True if ZipInfo carries a Unix symlink mode (0o120000)."""
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == stat.S_IFLNK


def validate_zip_archive(
    zf: zipfile.ZipFile,
    *,
    max_files: int = MAX_ZIP_FILES,
    max_total_uncompressed: int = MAX_ZIP_UNCOMPRESSED,
    max_compression_ratio: int = MAX_COMPRESSION_RATIO,
) -> List[zipfile.ZipInfo]:
    """Validate all ZIP directory headers before reading or extracting any bytes."""
    infos = zf.infolist()
    if len(infos) > max_files:
        raise ZipSafetyError(
            f"Archive exceeds maximum entry count ({len(infos)} > {max_files})"
        )

    total_uncompressed = 0
    file_paths: set[str] = set()
    dir_paths: set[str] = set()

    for info in infos:
        norm_name = validate_zip_entry_name(info.filename)
        if is_zip_entry_symlink(info):
            raise ZipSafetyError(f"Symlink entry forbidden in archive: {info.filename}")
        if info.file_size < 0:
            raise ZipSafetyError(f"Invalid negative file size in archive: {info.filename}")

        is_dir = is_zip_entry_dir(info)
        if is_dir and info.file_size > 0:
            raise ZipSafetyError(
                f"Directory entry has non-zero file size: {info.filename}"
            )

        # Detect file/directory collisions inside the ZIP before extracting anything.
        parts = norm_name.split("/")
        ancestors = ["/".join(parts[:i]) for i in range(1, len(parts))]
        for anc in ancestors:
            if anc in file_paths:
                raise ZipSafetyError(
                    f"Archive path collision between file and directory: {norm_name}"
                )
            dir_paths.add(anc)

        if is_dir:
            if norm_name in file_paths:
                raise ZipSafetyError(
                    f"Archive path collision between file and directory: {norm_name}"
                )
            dir_paths.add(norm_name)
        else:
            if norm_name in dir_paths:
                raise ZipSafetyError(
                    f"Archive path collision between file and directory: {norm_name}"
                )
            file_paths.add(norm_name)

        total_uncompressed += info.file_size
        if total_uncompressed > max_total_uncompressed:
            raise ZipSafetyError(
                f"Archive uncompressed size exceeds limit ({total_uncompressed} > {max_total_uncompressed})"
            )
        if info.file_size > 0:
            if info.compress_size <= 0:
                raise ZipSafetyError(
                    f"Suspicious zero compressed size for non-empty entry: {info.filename}"
                )
            ratio = info.file_size / info.compress_size
            if ratio > max_compression_ratio:
                raise ZipSafetyError(
                    f"Compression ratio {ratio:.1f}x exceeds limit ({max_compression_ratio}x) for {info.filename}"
                )
    return infos


def read_zip_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_bytes: int = MAX_ZIP_UNCOMPRESSED,
    max_compression_ratio: int = MAX_COMPRESSION_RATIO,
) -> bytes:
    """Read one ZIP member in bounded chunks while verifying runtime decompression size."""
    chunks: List[bytes] = []
    total_read = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(_ZIP_CHUNK_SIZE)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_bytes:
                raise ZipSafetyError(
                    f"Archive member exceeds uncompressed cap ({total_read} > {max_bytes}): {info.filename}"
                )
            if total_read > 1024:
                if info.compress_size <= 0 or (total_read / info.compress_size) > max_compression_ratio:
                    raise ZipSafetyError(
                        f"Runtime compression ratio exceeds limit ({max_compression_ratio}x): {info.filename}"
                    )
            chunks.append(chunk)
    return b"".join(chunks)


def _open_regular_nofollow(path: Path, max_bytes: int = MAX_DOC_BYTES) -> Tuple[BinaryIO, int]:
    """Safely open a regular non-symlink file within max_bytes without TOCTOU races."""
    try:
        st_link = os.lstat(path)
    except FileNotFoundError as exc:
        raise DocumentParseError(f"File not found: {path.name}") from exc
    except OSError as exc:
        raise DocumentParseError(f"Cannot stat file: {exc}") from exc

    if stat.S_ISLNK(st_link.st_mode):
        raise DocumentParseError(f"Refusing symlink path: {path.name}")
    if not stat.S_ISREG(st_link.st_mode):
        raise DocumentParseError(f"Refusing non-regular file: {path.name}")
    if st_link.st_size > max_bytes:
        raise DocumentParseError(
            f"Document exceeds maximum allowed size ({st_link.st_size} > {max_bytes} bytes)"
        )

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise DocumentParseError(f"Refusing or unable to open file safely: {exc}") from exc

    try:
        fh = os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise

    try:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise DocumentParseError(f"Refusing non-regular file: {path.name}")
        if info.st_size > max_bytes:
            raise DocumentParseError(
                f"Document exceeds maximum allowed size ({info.st_size} > {max_bytes} bytes)"
            )
        return fh, int(info.st_size)
    except Exception:
        fh.close()
        raise


def _decode_text_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _extract_docx_pages(zf: zipfile.ZipFile, member_map: Dict[str, zipfile.ZipInfo]) -> List[str]:
    doc_info = member_map.get("word/document.xml")
    if doc_info is None:
        raise DocumentParseError("Missing word/document.xml in .docx archive")
    raw_xml = read_zip_member_bounded(zf, doc_info)
    root = safe_xml_fromstring(raw_xml)

    paragraphs: List[str] = []
    for p_el in root.iter():
        if _local_name(p_el.tag) != "p":
            continue
        parts: List[str] = []
        for node in p_el.iter():
            lname = _local_name(node.tag)
            if lname == "t" and node.text:
                parts.append(node.text)
            elif lname == "tab":
                parts.append("\t")
            elif lname in ("br", "cr"):
                parts.append("\n")
        line = "".join(parts).strip()
        if line:
            paragraphs.append(line)
    return ["\n".join(paragraphs)]


def _extract_xlsx_pages(zf: zipfile.ZipFile, member_map: Dict[str, zipfile.ZipInfo]) -> List[str]:
    remaining_budget = MAX_ZIP_UNCOMPRESSED
    shared_strings: List[str] = []
    ss_info = member_map.get("xl/sharedStrings.xml")
    if ss_info is not None:
        raw_ss = read_zip_member_bounded(zf, ss_info, max_bytes=remaining_budget)
        remaining_budget -= len(raw_ss)
        ss_root = safe_xml_fromstring(raw_ss)
        for si in ss_root.iter():
            if _local_name(si.tag) != "si":
                continue
            pieces = [
                n.text
                for n in si.iter()
                if _local_name(n.tag) == "t" and n.text is not None
            ]
            shared_strings.append("".join(pieces))

    sheet_names = sorted(
        (
            name
            for name in member_map
            if name.startswith("xl/worksheets/") and name.endswith(".xml")
        ),
        key=_natural_sort_key,
    )
    if not sheet_names:
        raise DocumentParseError("No worksheets found in .xlsx archive")

    pages: List[str] = []
    for s_name in sheet_names:
        if remaining_budget <= 0:
            raise ZipSafetyError(
                f"Archive uncompressed size exceeds limit ({MAX_ZIP_UNCOMPRESSED} bytes)"
            )
        raw_sheet = read_zip_member_bounded(zf, member_map[s_name], max_bytes=remaining_budget)
        remaining_budget -= len(raw_sheet)
        s_root = safe_xml_fromstring(raw_sheet)
        rows_out: List[str] = []
        for row_el in s_root.iter():
            if _local_name(row_el.tag) != "row":
                continue
            cell_vals: List[str] = []
            for cell in row_el:
                if _local_name(cell.tag) != "c":
                    continue
                ctype = (cell.get("t") or "").strip()
                val_text = ""
                if ctype == "inlineStr":
                    val_text = "".join(
                        n.text
                        for n in cell.iter()
                        if _local_name(n.tag) == "t" and n.text is not None
                    )
                else:
                    v_el = next((c for c in cell if _local_name(c.tag) == "v"), None)
                    raw_val = v_el.text if v_el is not None and v_el.text is not None else ""
                    if ctype == "s" and raw_val.isdigit():
                        idx = int(raw_val)
                        val_text = shared_strings[idx] if 0 <= idx < len(shared_strings) else raw_val
                    else:
                        val_text = raw_val
                val_text = val_text.strip()
                if val_text:
                    cell_vals.append(val_text)
            if cell_vals:
                rows_out.append("\t".join(cell_vals))
        pages.append("\n".join(rows_out))
    return pages


def _extract_pptx_pages(zf: zipfile.ZipFile, member_map: Dict[str, zipfile.ZipInfo]) -> List[str]:
    slide_names = sorted(
        (
            name
            for name in member_map
            if name.startswith("ppt/slides/slide") and name.endswith(".xml")
        ),
        key=_natural_sort_key,
    )
    if not slide_names:
        raise DocumentParseError("No slides found in .pptx archive")

    pages: List[str] = []
    remaining_budget = MAX_ZIP_UNCOMPRESSED
    for s_name in slide_names:
        if remaining_budget <= 0:
            raise ZipSafetyError(
                f"Archive uncompressed size exceeds limit ({MAX_ZIP_UNCOMPRESSED} bytes)"
            )
        raw_slide = read_zip_member_bounded(zf, member_map[s_name], max_bytes=remaining_budget)
        remaining_budget -= len(raw_slide)
        root = safe_xml_fromstring(raw_slide)
        lines: List[str] = []
        for p_el in root.iter():
            if _local_name(p_el.tag) != "p":
                continue
            runs = [
                n.text
                for n in p_el.iter()
                if _local_name(n.tag) == "t" and n.text is not None
            ]
            line = "".join(runs).strip()
            if line:
                lines.append(line)
        pages.append("\n".join(lines))
    return pages


def _extract_ooxml_pages(fh: BinaryIO, fmt: str) -> List[str]:
    try:
        with zipfile.ZipFile(fh, "r") as zf:
            infos = validate_zip_archive(
                zf,
                max_files=MAX_ZIP_FILES,
                max_total_uncompressed=MAX_ZIP_UNCOMPRESSED,
                max_compression_ratio=MAX_COMPRESSION_RATIO,
            )
            member_map = {
                validate_zip_entry_name(i.filename): i
                for i in infos
                if not is_zip_entry_dir(i)
            }
            if fmt == "docx":
                return _extract_docx_pages(zf, member_map)
            if fmt == "xlsx":
                return _extract_xlsx_pages(zf, member_map)
            if fmt == "pptx":
                return _extract_pptx_pages(zf, member_map)
    except (zipfile.BadZipFile, ET.ParseError, expat.ExpatError, ZipSafetyError, DocumentParseError):
        raise
    except Exception as exc:
        raise DocumentParseError(f"Failed parsing .{fmt} archive: {exc}") from exc
    return []


def _extract_pdf_via_pypdf(path: Path) -> Optional[Tuple[str, List[str]]]:
    for mod_name in ("pypdf", "PyPDF2"):
        try:
            mod = importlib.import_module(mod_name)
        except ImportError:
            continue
        reader_cls = getattr(mod, "PdfReader", None)
        if reader_cls is None:
            continue
        fh, _ = _open_regular_nofollow(path)
        try:
            reader = reader_cls(fh)
            pages = [(page.extract_text() or "").strip() for page in reader.pages]
            return mod_name.lower(), pages
        except Exception as exc:
            raise DocumentParseError(f"{mod_name} failed to extract PDF: {exc}") from exc
        finally:
            fh.close()
    return None


def _extract_pdf_via_pdftotext(path: Path) -> Optional[Tuple[str, List[str]]]:
    pdftotext_bin = shutil.which("pdftotext")
    if not pdftotext_bin:
        return None
    try:
        proc = subprocess.run(
            [pdftotext_bin, "-enc", "UTF-8", "--", str(path), "-"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DocumentParseError(f"pdftotext execution failed: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or "").strip()[:200] or f"exit code {proc.returncode}"
        raise DocumentParseError(f"pdftotext failed: {err}")

    raw_pages = proc.stdout.split("\x0c")
    if len(raw_pages) > 1 and raw_pages[-1] == "":
        raw_pages.pop()
    return "pdftotext", [p.strip() for p in raw_pages]


def _extract_pdf_via_swift(path: Path) -> Optional[Tuple[str, List[str]]]:
    if sys.platform != "darwin":
        return None
    swift_bin = "/usr/bin/swift" if Path("/usr/bin/swift").is_file() else shutil.which("swift")
    if not swift_bin:
        return None
    try:
        proc = subprocess.run(
            [swift_bin, "-", str(path)],
            input=_PDFKIT_SWIFT_SCRIPT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DocumentParseError(f"macOS PDFKit extraction failed: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[:200]
        raise DocumentParseError(f"macOS PDFKit failed: {err or proc.returncode}")

    for line in reversed(proc.stdout.splitlines()):
        s = line.strip()
        if s.startswith("{"):
            try:
                payload = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict) and "pages" in payload:
                raw_pages = payload.get("pages") or []
                return "apple_pdfkit", [str(p or "").strip() for p in raw_pages]
    raise DocumentParseError("macOS PDFKit returned unreadable output")


def _extract_pdf_pages(path: Path) -> Optional[Tuple[str, List[str]]]:
    for extractor in (_extract_pdf_via_pypdf, _extract_pdf_via_pdftotext, _extract_pdf_via_swift):
        res = extractor(path)
        if res is not None:
            return res
    return None


def _paginate_and_truncate(
    all_pages: List[str],
    *,
    fmt: str,
    page_start: int,
    page_limit: int,
    max_chars: int,
    backend: str,
) -> Dict[str, Any]:
    total_pages = len(all_pages)
    start_idx = max(0, page_start - 1)
    selected_slice = all_pages[start_idx : start_idx + page_limit]

    pages_out: List[Dict[str, Any]] = []
    text_parts: List[str] = []
    char_count = 0
    truncated = False

    for offset, page_text in enumerate(selected_slice):
        page_num = start_idx + offset + 1
        sep_len = 2 if text_parts else 0
        if char_count + sep_len >= max_chars:
            truncated = True
            break
        remaining = max_chars - char_count - sep_len
        if len(page_text) > remaining:
            clipped = page_text[:remaining]
            pages_out.append({"page": page_num, "text": clipped})
            text_parts.append(clipped)
            truncated = True
            break
        pages_out.append({"page": page_num, "text": page_text})
        text_parts.append(page_text)
        char_count += sep_len + len(page_text)

    return {
        "status": "ok",
        "format": fmt,
        "backend": backend,
        "pages": pages_out,
        "total_pages": total_pages,
        "page_start": page_start,
        "page_limit": page_limit,
        "has_more": (start_idx + len(selected_slice)) < total_pages,
        "truncated": truncated,
        "text": "\n\n".join(text_parts),
    }


def extract_document_text(
    path: Path | str,
    *,
    max_chars: int = 50000,
    page_start: int = 1,
    page_limit: int = 20,
) -> Dict[str, Any]:
    """Safely extract bounded, paginated text from local document attachments."""
    p = Path(path)
    ext = p.suffix.lower().lstrip(".")
    fmt = ext or "unknown"
    max_chars = max(1, int(max_chars))
    page_start = max(1, int(page_start))
    page_limit = max(1, int(page_limit))

    def _fail(status: str, error: str) -> Dict[str, Any]:
        return {
            "status": status,
            "format": fmt,
            "pages": [],
            "total_pages": 0,
            "truncated": False,
            "text": "",
            "error": error,
        }

    try:
        fh, _ = _open_regular_nofollow(p, max_bytes=MAX_DOC_BYTES)
    except DocumentParseError as exc:
        return _fail("error", str(exc))

    try:
        if ext in TEXT_EXTENSIONS:
            raw = fh.read(MAX_DOC_BYTES + 1)
            if len(raw) > MAX_DOC_BYTES:
                return _fail("error", "Document exceeds 50 MiB limit")
            text = _decode_text_bytes(raw)
            return _paginate_and_truncate(
                [text],
                fmt=fmt,
                page_start=page_start,
                page_limit=page_limit,
                max_chars=max_chars,
                backend="stdlib_text",
            )

        if ext in OOXML_EXTENSIONS:
            try:
                pages = _extract_ooxml_pages(fh, ext)
            except (ZipSafetyError, DocumentParseError, zipfile.BadZipFile, ET.ParseError, expat.ExpatError, ValueError) as exc:
                return _fail("error", str(exc))
            return _paginate_and_truncate(
                pages,
                fmt=fmt,
                page_start=page_start,
                page_limit=page_limit,
                max_chars=max_chars,
                backend="stdlib_ooxml",
            )
    finally:
        fh.close()

    if ext == "pdf":
        try:
            pdf_res = _extract_pdf_pages(p)
        except DocumentParseError as exc:
            return _fail("error", str(exc))
        if pdf_res is None:
            return _fail(
                "unavailable",
                "No PDF extractor available (install pypdf or pdftotext, or run on macOS with PDFKit)",
            )
        backend, pages = pdf_res
        return _paginate_and_truncate(
            pages,
            fmt="pdf",
            page_start=page_start,
            page_limit=page_limit,
            max_chars=max_chars,
            backend=backend,
        )

    return _fail("unsupported", f"Unsupported document format: .{fmt}")
