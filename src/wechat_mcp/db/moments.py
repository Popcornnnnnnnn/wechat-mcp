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

import re
import sqlite3
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import sns_crypto
from ..private_files import private_output

_MEDIA_TYPES = {"1": "image", "2": "image", "6": "video"}
MAX_MOMENTS_BYTES = 100 * 1024 * 1024  # 100 MiB safety limit for Moments media fetch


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
        if not self.db_path.is_file():
            return None
        try:
            return sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        except sqlite3.Error:
            return None

    @staticmethod
    def _parse(tid: int, user_name: str, content: str) -> Optional[Dict[str, Any]]:
        try:
            root = ET.fromstring(content)
        except (ET.ParseError, TypeError):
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
        return {
            "tid": tid,
            "id": _text(obj, "id"),
            "user_name": _text(obj, "username") or user_name or "",
            "nickname": _text(local, "nickname") if local is not None else "",
            "text": _text(obj, "contentDesc"),
            "create_time": create_time,
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(create_time)) if create_time else "",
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
            return self.container_dir
        base = Path.home() / "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"
        try:
            for candidate in base.iterdir():
                if (candidate / "business" / "sns").is_dir():
                    return candidate
        except OSError:
            return None
        return None

    def cache_media(self) -> List[Dict[str, Any]]:
        """Plain (already decoded) media the client cached locally."""
        root = self._container_root()
        items: List[Dict[str, Any]] = []
        if root is None:
            return items
        bkg = root / "business" / "sns" / "bkg"
        if bkg.is_dir():
            for path in bkg.rglob("*"):
                if not path.is_file():
                    continue
                try:
                    with path.open("rb") as fh:
                        if fh.read(3) != b"\xff\xd8\xff":
                            continue
                    items.append({"kind": "image", "path": str(path), "bytes": path.stat().st_size})
                except OSError:
                    continue
        for path in (root / "cache").rglob("*.mp4"):
            if "Sns/Video" in str(path):
                items.append({"kind": "video", "path": str(path), "bytes": path.stat().st_size})
        for path in (root / "cache").rglob("*.jpg"):
            if "Sns/Video" in str(path):
                items.append({"kind": "video_cover", "path": str(path), "bytes": path.stat().st_size})
        return items

    def export_cache(self, output_dir: Path | str, limit: int = 20) -> Dict[str, Any]:
        out = Path(output_dir)
        exported: List[Dict[str, Any]] = []
        for item in self.cache_media()[: max(1, int(limit))]:
            source = Path(item["path"])
            destination = out / source.name
            try:
                if not destination.exists():
                    with private_output(destination, "wb") as sink:
                        sink.write(source.read_bytes())
                exported.append(
                    {"kind": item["kind"], "path": str(destination), "bytes": destination.stat().st_size}
                )
            except OSError:
                continue
        return {"schema": "wechat.core.v1", "exported": exported, "count": len(exported)}

    @staticmethod
    def _strip_url_query(url: str) -> str:
        parts = urllib.parse.urlsplit(url)
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))

    @staticmethod
    def _fetch(url: str, token: Optional[str] = None, timeout: float = 30) -> bytes:
        import gzip
        import urllib.request

        parsed_initial = urllib.parse.urlsplit(url)
        if parsed_initial.scheme not in ("http", "https") or not parsed_initial.netloc:
            raise ValueError(f"Unsupported Moments media URL scheme: {parsed_initial.scheme!r}")

        class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                scheme = urllib.parse.urlsplit(newurl).scheme.lower()
                if scheme not in ("http", "https"):
                    raise ValueError(f"Blocked non-HTTP redirect scheme: {scheme!r}")
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        opener = urllib.request.build_opener(_SafeRedirectHandler())
        candidates = [url]
        if url.startswith("http://"):
            candidates.insert(0, url.replace("http://", "https://", 1))
        last_error: Optional[Exception] = None
        for base in candidates:
            target = base
            if token:
                target += ("&" if "?" in base else "?") + f"token={urllib.parse.quote(str(token), safe='')}&idx=1"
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
                data = gzip.decompress(data)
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
            data = sns_crypto.decrypt(data, key, video=(media["type"] == "video"))
            decrypted = True
            fmt = sns_crypto.sniff_image(data)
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
        out = Path(output_dir or (Path.home() / ".local/share/wechat-mcp/moments_export")).resolve()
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
