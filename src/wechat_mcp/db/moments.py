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

"""Read Moments (朋友圈) from the decrypted ``sns/sns.db`` snapshot."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import sqlite3
import stat
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import sns_crypto
from ..private_files import private_output

_MEDIA_TYPES = {"1": "image", "2": "image", "6": "video"}
MAX_MOMENTS_BYTES = 100 * 1024 * 1024  # 100 MiB safety limit for Moments media fetch


def _coerce_text(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _check_global_ip(addr_str: str) -> None:
    ip = ipaddress.ip_address(addr_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        (not ip.is_global)
        or ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise ValueError("Blocked non-global Moments media IP address")


def _validate_http_url(url: str) -> str:
    parsed = urllib.parse.urlsplit((url or "").strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported Moments media URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL userinfo is not permitted in Moments media URL")
    host = (parsed.hostname or "").strip().rstrip(".")
    if not host:
        raise ValueError("Missing hostname in Moments media URL")
    port = parsed.port

    low_host = host.lower()
    if low_host in ("localhost", "localhost.localdomain") or low_host.endswith(".localhost"):
        raise ValueError("Blocked local Moments media hostname")

    try:
        _check_global_ip(host)
    except ValueError as exc:
        if "Blocked non-global" in str(exc):
            raise
        # Host is a DNS name rather than a literal IP; resolve if available
        try:
            infos = socket.getaddrinfo(
                host,
                port or (443 if scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror:
            infos = []
        for _fam, _stype, _proto, _canon, sockaddr in infos:
            ip_part = str(sockaddr[0]).split("%", 1)[0]
            _check_global_ip(ip_part)

    return urllib.parse.urlunsplit(
        (scheme, parsed.netloc, parsed.path, parsed.query, parsed.fragment)
    )


def _read_regular_bounded(path: Path, max_bytes: int) -> bytes:
    if path.is_symlink():
        raise OSError("Symlink not permitted for Moments media cache")
    fd = os.open(
        path,
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0),
    )
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("Expected a regular file in Moments media cache")
        if info.st_size > max_bytes:
            raise ValueError("Moments cached media exceeds maximum size limit")
        data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("Moments cached media exceeds maximum size limit")
        return data


def _text(element: Optional[ET.Element], tag: str) -> str:
    if element is None:
        return ""
    child = element.find(tag)
    return child.text if child is not None and child.text is not None else ""


class MomentsReader:
    """Query the decrypted SnsTimeLine table."""

    def __init__(self, decrypted_dir: Optional[Path | str], container_dir: Optional[Path | str] = None) -> None:
        base = Path(decrypted_dir) if decrypted_dir else Path("decrypted")
        self.db_path = base / "sns" / "sns.db"
        self.container_dir = Path(container_dir) if container_dir is not None else None

    def _connect(self) -> Optional[sqlite3.Connection]:
        if self.db_path.is_symlink() or self.db_path.parent.is_symlink() or not self.db_path.is_file():
            return None
        try:
            return sqlite3.connect(f"{self.db_path.resolve().as_uri()}?mode=ro", uri=True)
        except sqlite3.Error:
            return None

    @staticmethod
    def _parse(tid: int, user_name: Any, content: Any) -> Optional[Dict[str, Any]]:
        user_str = _coerce_text(user_name)
        content_str = _coerce_text(content)
        try:
            root = ET.fromstring(content_str)
        except (ET.ParseError, TypeError, ValueError, RecursionError):
            return None
        obj = root.find("TimelineObject")
        if obj is None:
            return None
        local = root.find("LocalExtraInfo")
        try:
            create_time = int(_text(obj, "createTime") or 0)
        except ValueError:
            return None
        media: List[Dict[str, Any]] = []
        for item in obj.findall(".//mediaList/media"):
            url_el = item.find("url")
            thumb_el = item.find("thumb")
            url = url_el.text if url_el is not None and url_el.text else ""
            thumb = thumb_el.text if thumb_el is not None and thumb_el.text else ""
            if not url and not thumb:
                continue
            media_type = _text(item, "type")
            media.append(
                {
                    "id": _text(item, "id"),
                    "type": _MEDIA_TYPES.get(media_type, media_type or "unknown"),
                    "url": url,
                    "thumb": thumb,
                    "token": url_el.get("token") if url_el is not None else None,
                    "thumb_token": thumb_el.get("token") if thumb_el is not None else None,
                    "key": url_el.get("key") if url_el is not None else None,
                    "enc_idx": url_el.get("enc_idx") if url_el is not None else None,
                    "md5": url_el.get("md5") if url_el is not None else None,
                }
            )
        location = None
        loc = obj.find("location")
        if loc is not None:
            lat, lon = loc.get("latitude"), loc.get("longitude")
            if lat not in (None, "0") or lon not in (None, "0"):
                location = {"latitude": lat, "longitude": lon}
        enc_el = obj.find(".//enc")
        enc_key = enc_el.get("key") if enc_el is not None else None
        time_str = ""
        if create_time:
            try:
                time_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(create_time))
            except (OverflowError, OSError, ValueError):
                time_str = ""
        return {
            "tid": tid,
            "id": _text(obj, "id"),
            "user_name": _text(obj, "username") or user_str or "",
            "nickname": _text(local, "nickname") if local is not None else "",
            "text": _text(obj, "contentDesc"),
            "create_time": create_time,
            "time": time_str,
            "media": media,
            "location": location,
            "enc_key": enc_key,
        }

    def _all(self) -> List[Dict[str, Any]]:
        connection = self._connect()
        if connection is None:
            return []
        posts: List[Dict[str, Any]] = []
        try:
            cursor = connection.execute("SELECT tid, user_name, content FROM SnsTimeLine")
            for tid, user_name, content in cursor:
                try:
                    parsed = self._parse(int(tid), user_name or "", content or "")
                except (TypeError, ValueError):
                    continue
                if parsed is not None:
                    posts.append(parsed)
        except sqlite3.Error:
            return []
        finally:
            connection.close()
        posts.sort(key=lambda post: (post["create_time"], post["tid"]), reverse=True)
        return posts

    @staticmethod
    def _public_post(post: Dict[str, Any]) -> Dict[str, Any]:
        """Strip internal decryption seeds and signed CDN tokens from read responses."""
        clean = {k: v for k, v in post.items() if k != "enc_key"}
        clean["media"] = [
            {k: v for k, v in item.items() if k not in ("key", "token", "thumb_token")}
            for item in post.get("media", [])
        ]
        return clean

    def posts(
        self,
        limit: int = 20,
        offset: int = 0,
        user: Optional[str] = None,
        since: int = 0,
        until: Optional[int] = None,
    ) -> Dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        filtered = []
        for post in self._all():
            if user and user not in (post["user_name"], post["nickname"]):
                continue
            if post["create_time"] < since:
                continue
            if until is not None and post["create_time"] > until:
                continue
            filtered.append(self._public_post(post))
        page = filtered[offset : offset + limit]
        return {
            "schema": "wechat.core.v1",
            "posts": page,
            "total": len(filtered),
            "offset": offset,
            "limit": limit,
            "has_more": offset + limit < len(filtered),
            "freshness": int(time.time()),
        }

    def search(self, query: str, limit: int = 20, offset: int = 0, user: Optional[str] = None) -> Dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        needle = (query or "").lower()
        matches = []
        if needle:
            for post in self._all():
                if user and user not in (post["user_name"], post["nickname"]):
                    continue
                haystack = " ".join(
                    [post.get("text", ""), post.get("nickname", ""), post.get("user_name", "")]
                ).lower()
                if needle in haystack:
                    matches.append(self._public_post(post))
        page = matches[offset : offset + limit]
        return {
            "schema": "wechat.core.v1",
            "query": query,
            "posts": page,
            "matches": len(matches),
            "offset": offset,
            "limit": limit,
            "has_more": offset + limit < len(matches),
        }

    # ------------------------------------------------------------------
    # Media export
    # ------------------------------------------------------------------
    def _container_root(self) -> Optional[Path]:
        if self.container_dir is not None:
            if self.container_dir.is_symlink() or not self.container_dir.is_dir():
                return None
            return self.container_dir
        base = Path.home() / "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"
        try:
            for candidate in base.iterdir():
                if candidate.is_symlink():
                    continue
                if (candidate / "business" / "sns").is_dir() and not (candidate / "business" / "sns").is_symlink():
                    return candidate
        except OSError:
            return None
        return None

    def cache_media(self) -> List[Dict[str, Any]]:
        """Plain (already decoded) media the client cached locally."""
        root = self._container_root()
        items: List[Dict[str, Any]] = []
        if root is None or root.is_symlink() or not root.is_dir():
            return items
        root_resolved = root.resolve()

        bus_dir = root / "business"
        sns_dir = bus_dir / "sns"
        bkg = sns_dir / "bkg"
        if (
            not bus_dir.is_symlink()
            and not sns_dir.is_symlink()
            and not bkg.is_symlink()
            and bkg.is_dir()
        ):
            for dirpath, dirs, files in os.walk(bkg, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not (Path(dirpath) / d).is_symlink())
                for name in sorted(files):
                    path = Path(dirpath) / name
                    if path.is_symlink() or not path.is_file():
                        continue
                    try:
                        if not path.resolve().is_relative_to(root_resolved):
                            continue
                        fd = os.open(
                            path,
                            os.O_RDONLY
                            | getattr(os, "O_NOFOLLOW", 0)
                            | getattr(os, "O_NONBLOCK", 0)
                            | getattr(os, "O_BINARY", 0),
                        )
                        try:
                            fh = os.fdopen(fd, "rb")
                        except BaseException:
                            os.close(fd)
                            continue
                        with fh:
                            st = os.fstat(fh.fileno())
                            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_MOMENTS_BYTES:
                                continue
                            if fh.read(3) != b"\xff\xd8\xff":
                                continue
                        items.append({"kind": "image", "path": str(path), "bytes": st.st_size})
                    except OSError:
                        continue

        cache_dir = root / "cache"
        if not cache_dir.is_symlink() and cache_dir.is_dir():
            for dirpath, dirs, files in os.walk(cache_dir, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not (Path(dirpath) / d).is_symlink())
                for name in sorted(files):
                    if not (name.endswith(".mp4") or name.endswith(".jpg")):
                        continue
                    path = Path(dirpath) / name
                    if "Sns/Video" not in path.as_posix():
                        continue
                    if path.is_symlink() or not path.is_file():
                        continue
                    try:
                        if not path.resolve().is_relative_to(root_resolved):
                            continue
                        st = os.lstat(path)
                        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_MOMENTS_BYTES:
                            continue
                        kind = "video" if name.endswith(".mp4") else "video_cover"
                        items.append({"kind": kind, "path": str(path), "bytes": st.st_size})
                    except OSError:
                        continue
        return items

    def export_cache(
        self,
        output_dir: Path | str,
        limit: int = 20,
        *,
        item_filter: Optional[Callable[[Dict[str, Any]], bool]] = None,
    ) -> Dict[str, Any]:
        out_raw = Path(output_dir)
        if out_raw.is_symlink():
            raise ValueError("Symlink output directory not permitted")
        out = out_raw.resolve()
        eff_limit = max(1, int(limit))
        exported: List[Dict[str, Any]] = []
        for item in self.cache_media():
            if len(exported) >= eff_limit:
                break
            if item_filter is not None and not item_filter(item):
                continue
            source = Path(item["path"])
            if source.is_symlink() or not source.is_file():
                continue
            safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", source.name).lstrip(".")
            if not safe_name:
                continue
            destination = (out / safe_name).resolve()
            if destination.parent != out or destination.is_symlink():
                continue
            try:
                if not destination.exists():
                    payload = _read_regular_bounded(source, MAX_MOMENTS_BYTES)
                    with private_output(destination, "wb") as sink:
                        sink.write(payload)
                exported.append(
                    {"kind": item["kind"], "path": str(destination), "bytes": destination.stat().st_size}
                )
            except (OSError, ValueError):
                continue
        return {"schema": "wechat.core.v1", "exported": exported, "count": len(exported)}

    @staticmethod
    def _strip_url_query(url: str) -> str:
        parts = urllib.parse.urlsplit(url)
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))

    @staticmethod
    def _fetch(url: str, token: Optional[str] = None, timeout: float = 30) -> bytes:
        import urllib.request

        normalized_url = _validate_http_url(url)

        class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                joined = urllib.parse.urljoin(req.full_url, newurl)
                validated = _validate_http_url(joined)
                old_host = (urllib.parse.urlsplit(req.full_url).hostname or "").lower()
                new_parts = urllib.parse.urlsplit(validated)
                new_host = (new_parts.hostname or "").lower()
                if new_host != old_host and new_parts.query:
                    safe_q = [
                        (k, v)
                        for k, v in urllib.parse.parse_qsl(new_parts.query, keep_blank_values=True)
                        if k.lower() != "token"
                    ]
                    validated = urllib.parse.urlunsplit((
                        new_parts.scheme,
                        new_parts.netloc,
                        new_parts.path,
                        urllib.parse.urlencode(safe_q),
                        new_parts.fragment,
                    ))
                new_req = super().redirect_request(req, fp, code, msg, headers, validated)
                if new_req is not None and new_host != old_host:
                    for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                        for hkey in list(hdr_dict.keys()):
                            if hkey.lower() in ("authorization", "cookie", "proxy-authorization"):
                                hdr_dict.pop(hkey, None)
                return new_req

        opener = urllib.request.build_opener(_SafeRedirectHandler())
        candidates = [normalized_url]
        if normalized_url.startswith("http://"):
            candidates.insert(0, "https://" + normalized_url[len("http://"):])
        last_error: Optional[Exception] = None
        for base in candidates:
            target = base
            if token:
                b_parts = urllib.parse.urlsplit(base)
                tok_q = f"token={urllib.parse.quote(str(token), safe='')}&idx=1"
                new_q = f"{b_parts.query}&{tok_q}" if b_parts.query else tok_q
                target = urllib.parse.urlunsplit(
                    (b_parts.scheme, b_parts.netloc, b_parts.path, new_q, b_parts.fragment)
                )
            request = urllib.request.Request(
                target,
                headers={
                    "User-Agent": "MicroMessenger Client",
                    "Accept": "*/*",
                    "Accept-Encoding": "gzip",
                },
            )
            try:
                with opener.open(request, timeout=timeout) as response:
                    data = response.read(MAX_MOMENTS_BYTES + 1)
                if len(data) > MAX_MOMENTS_BYTES:
                    raise ValueError("Moments media payload exceeds maximum size limit")
            except ValueError:
                raise
            except Exception as error:
                last_error = error
                continue
            if data[:2] == b"\x1f\x8b":
                dobj = zlib.decompressobj(16 + zlib.MAX_WBITS)
                decomp = dobj.decompress(data, MAX_MOMENTS_BYTES + 1)
                if len(decomp) <= MAX_MOMENTS_BYTES:
                    decomp += dobj.flush(MAX_MOMENTS_BYTES + 1 - len(decomp))
                if len(decomp) > MAX_MOMENTS_BYTES:
                    raise ValueError("Moments media payload exceeds maximum size limit")
                if not dobj.eof:
                    raise ValueError("Corrupted or truncated gzip Moments media payload")
                data = decomp
            return data
        raise last_error or RuntimeError("fetch failed")

    def export_image(
        self,
        tid: int,
        media_id: Optional[str] = None,
        output_dir: Optional[Path | str] = None,
        prefer_thumb: bool = False,
    ) -> Dict[str, Any]:
        post = next((item for item in self._all() if item["tid"] == tid), None)
        if post is None:
            return {"schema": "wechat.core.v1", "status": "not_found", "tid": tid}
        candidates = [m for m in post["media"] if m["type"] in ("image", "video")]
        if media_id:
            candidates = [m for m in candidates if m.get("id") == media_id] or candidates
        if not candidates:
            return {"schema": "wechat.core.v1", "status": "no_media", "tid": tid}
        media = candidates[0]
        if prefer_thumb and media.get("thumb"):
            base = media["thumb"]
            token = media.get("thumb_token") or media.get("token")
        else:
            base = media.get("url") or media.get("thumb")
            token = media.get("token") or media.get("thumb_token")
        if not base:
            return {"schema": "wechat.core.v1", "status": "no_url", "tid": tid}
        safe_url = self._strip_url_query(base)
        try:
            data = self._fetch(base, token)
        except Exception as error:
            from ..mcp.errors import redact_sensitive

            return {
                "schema": "wechat.core.v1",
                "status": "fetch_failed",
                "tid": tid,
                "url": safe_url,
                "error": redact_sensitive(repr(error)),
            }
        key = media.get("key")
        if (not key or str(key) == "0") and post.get("enc_key"):
            key = post["enc_key"]
        decrypted = False
        fmt = sns_crypto.sniff_image(data)
        if fmt is None and key and str(key) != "0":
            try:
                data = sns_crypto.decrypt(data, key, video=(media["type"] == "video"))
                decrypted = True
                fmt = sns_crypto.sniff_image(data)
            except (ValueError, TypeError):
                decrypted = False
        if fmt is None:
            return {
                "schema": "wechat.core.v1",
                "status": "encrypted",
                "tid": tid,
                "url": safe_url,
                "bytes": len(data),
                "note": "Payload is not a recognised image and could not be decrypted.",
            }
        suffix = ".jpg" if fmt == "jpg" else f".{fmt}"
        raw_out = Path(output_dir or (Path.home() / ".local/share/wechat-mcp/moments_export"))
        if raw_out.is_symlink():
            raise ValueError("Symlink Moments media export directory not permitted")
        out = raw_out.resolve()
        raw_ident = str(media.get("id") or "0")
        ident = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw_ident).strip("._") or "0"
        destination = (out / f"moment_{int(tid)}_{ident}{suffix}").resolve()
        if destination.parent != out:
            raise ValueError("Invalid Moments media export destination")
        with private_output(destination, "wb") as sink:
            sink.write(data)
        return {
            "schema": "wechat.core.v1",
            "status": "exported",
            "tid": tid,
            "path": str(destination),
            "bytes": len(data),
            "format": fmt,
            "decrypted": decrypted,
        }
