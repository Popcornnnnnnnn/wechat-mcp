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

"""Canonical privacy policy provider, session metadata index, and filtering helpers."""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from wechat_mcp.db.shards import md5_table
from wechat_mcp.privacy import PrivacyPolicy

logger = logging.getLogger("wechat_mcp.privacy_scope")

_GROUP_SUFFIXES = ("@chatroom", "@im.chatroom")
_ENV_POLICY_KEYS = (
    "WECHAT_EXCLUDED_CONTACTS",
    "WECHAT_EXCLUDED_GROUPS",
    "WECHAT_EXCLUDED_TAGS",
)
_CFG_POLICY_KEYS = (
    "excluded_contacts",
    "excluded_groups",
    "excluded_tags",
)
_MAX_METADATA_BATCHES = 500
_METADATA_BATCH_SIZE = 1000


class PrivacyMetadataError(RuntimeError):
    """Raised when privacy metadata cannot be loaded reliably (fail-closed)."""


def _freeze_policy_value(value: Any) -> Any:
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, Iterable):
        frozen: List[Any] = []
        for item in value:
            if item is None or isinstance(item, (str, int, float, bool)):
                frozen.append(item)
            else:
                frozen.append(str(item))
        return tuple(frozen)
    return value


def _extract_config_field(config: Any, key: str) -> Any:
    if config is None:
        return None
    if isinstance(config, Mapping):
        if key in config and config[key] is not None:
            return config[key]
        nested = config.get("privacy")
        if isinstance(nested, Mapping) and key in nested:
            return nested[key]
        return None
    return getattr(config, key, None)


class PolicyProvider:
    """Thread-safe cached PrivacyPolicy provider reading env + config atomically."""

    def __init__(
        self,
        config: Optional[Any] = None,
        *,
        env: Optional[Mapping[str, str]] = None,
    ) -> None:
        self._config = config
        self._env = env
        self._lock = threading.Lock()
        self._cache_key: Optional[Tuple[Tuple[Optional[str], ...], Tuple[Any, ...]]] = None
        self._policy: PrivacyPolicy = PrivacyPolicy()

    def get(self) -> PrivacyPolicy:
        """Return a PrivacyPolicy consistent with an atomic snapshot of env + config."""
        with self._lock:
            env_map: Mapping[str, str] = os.environ if self._env is None else self._env
            env_snap = tuple(env_map.get(k) for k in _ENV_POLICY_KEYS)
            cfg_snap = tuple(
                _freeze_policy_value(_extract_config_field(self._config, k))
                for k in _CFG_POLICY_KEYS
            )
            cache_key = (env_snap, cfg_snap)
            if self._cache_key != cache_key:
                snap_env: Dict[str, str] = {}
                for env_key, env_val in zip(_ENV_POLICY_KEYS, env_snap):
                    if env_val is not None:
                        snap_env[env_key] = env_val
                snap_cfg = {
                    cfg_key: cfg_val
                    for cfg_key, cfg_val in zip(_CFG_POLICY_KEYS, cfg_snap)
                }
                self._policy = PrivacyPolicy.from_env_and_config(snap_cfg, env=snap_env)
                self._cache_key = cache_key
            return self._policy

    def invalidate(self) -> None:
        """Clear cached policy so the next get() recomputes from env + config."""
        with self._lock:
            self._cache_key = None

    def __call__(self) -> PrivacyPolicy:
        return self.get()


def _first_nonempty(*vals: Any) -> str:
    for val in vals:
        text = str(val or "").strip()
        if text:
            return text
    return ""


def _merge_tags(*tag_sources: Any) -> List[str]:
    merged: List[str] = []
    for src in tag_sources:
        if isinstance(src, str):
            items: Iterable[Any] = src.split(",")
        elif isinstance(src, (list, tuple, set)):
            items = src
        else:
            continue
        for item in items:
            tag = str(item or "").strip()
            if tag and tag not in merged:
                merged.append(tag)
    return merged


def _merge_meta_entry(
    existing: Mapping[str, Any], incoming: Mapping[str, Any]
) -> Dict[str, Any]:
    """Merge metadata entries without overwriting populated fields with blanks or Msg_ hashes."""
    out = dict(existing)
    ex_uname = str(out.get("username") or "").strip()
    in_uname = str(incoming.get("username") or "").strip()
    if (
        (not ex_uname or ex_uname.startswith("Msg_"))
        and in_uname
        and not in_uname.startswith("Msg_")
    ):
        out["username"] = in_uname
    for field in ("remark", "nick_name", "alias", "display_name"):
        ex_val = str(out.get(field) or "").strip()
        in_val = str(incoming.get(field) or "").strip()
        if (
            (not ex_val or ex_val.startswith("Msg_"))
            and in_val
            and not in_val.startswith("Msg_")
        ):
            out[field] = in_val
    out["tags"] = _merge_tags(out.get("tags"), incoming.get("tags"))
    out["is_group"] = bool(out.get("is_group")) or bool(incoming.get("is_group"))
    return out


def _load_contact_tags_strict(contact_db: Any) -> Dict[str, List[str]]:
    """Load contact tags from contact.db, failing closed on symlink or SQLite read error."""
    if not isinstance(contact_db, Path):
        return {}
    if contact_db.is_symlink():
        raise PrivacyMetadataError("Refusing symlink contact.db during privacy evaluation")
    if not contact_db.is_file():
        return {}

    tags_by_user: Dict[str, List[str]] = {}
    try:
        with contextlib.closing(
            sqlite3.connect(
                f"{contact_db.resolve().as_uri()}?mode=ro",
                uri=True,
                timeout=15.0,
            )
        ) as db:
            db.execute("PRAGMA busy_timeout = 15000;")
            db.row_factory = sqlite3.Row
            cols = {r[1] for r in db.execute("PRAGMA table_info(contact);").fetchall()}
            if "tags" in cols and "username" in cols:
                for row in db.execute(
                    "SELECT username, tags FROM contact WHERE tags IS NOT NULL AND tags != '';"
                ).fetchall():
                    uname = str(row["username"] or "").strip()
                    raw_tags = str(row["tags"] or "").strip()
                    if uname and raw_tags:
                        tags_by_user[uname] = [
                            t.strip() for t in raw_tags.split(",") if t.strip()
                        ]
    except sqlite3.Error as exc:
        raise PrivacyMetadataError(
            f"Failed to read contact tags for privacy evaluation: {type(exc).__name__}"
        ) from exc
    return tags_by_user


def _paginate_reader_items(
    fetch_fn: Callable[..., Any],
    *,
    label: str,
    batch_size: int = _METADATA_BATCH_SIZE,
    max_batches: int = _MAX_METADATA_BATCHES,
) -> List[Mapping[str, Any]]:
    """Exhaustively paginate a reader list method without truncating at 2000 items."""
    collected: List[Mapping[str, Any]] = []
    seen_usernames: set[str] = set()
    offset = 0
    for _ in range(max_batches):
        try:
            batch = fetch_fn(limit=batch_size, offset=offset)
        except TypeError:
            if offset > 0:
                break
            try:
                batch = fetch_fn(limit=batch_size)
            except Exception as exc:
                raise PrivacyMetadataError(
                    f"Failed to load {label} for privacy evaluation: {type(exc).__name__}"
                ) from exc
        except Exception as exc:
            raise PrivacyMetadataError(
                f"Failed to load {label} for privacy evaluation: {type(exc).__name__}"
            ) from exc

        if not batch or not isinstance(batch, Iterable) or isinstance(batch, (str, bytes, Mapping)):
            break
        batch_items = [item for item in batch if isinstance(item, Mapping)]
        if not batch_items:
            break

        new_usernames = 0
        for item in batch_items:
            uname = str(item.get("username") or "").strip()
            if uname:
                if uname not in seen_usernames:
                    seen_usernames.add(uname)
                    new_usernames += 1
            collected.append(item)

        if len(batch_items) < batch_size:
            break
        # Guard against test stubs that ignore offset and return the same page forever.
        if offset > 0 and seen_usernames and new_usernames == 0:
            break
        offset += len(batch_items)
    return collected


def _build_all_name_index(
    meta_map: Mapping[str, Mapping[str, Any]],
) -> Dict[str, List[Mapping[str, Any]]]:
    """Build O(1) casefolded lookup from username/display/remark/nick/alias -> entries."""
    index: Dict[str, List[Mapping[str, Any]]] = {}
    seen_by_key: Dict[str, set[str]] = {}
    for entry in meta_map.values():
        if not isinstance(entry, Mapping):
            continue
        uname = str(entry.get("username") or "").strip()
        dedup_id = uname or str(id(entry))
        for field in ("username", "display_name", "remark", "nick_name", "nickname", "alias"):
            val = str(entry.get(field) or "").strip().casefold()
            if not val:
                continue
            seen = seen_by_key.setdefault(val, set())
            if dedup_id in seen:
                continue
            seen.add(dedup_id)
            index.setdefault(val, []).append(entry)
    return index


class SessionMetaIndex:
    """Canonical session/contact metadata index with O(1) name lookup and Msg_<md5> aliases."""

    def __init__(
        self,
        meta_map: Dict[str, Dict[str, Any]],
        *,
        name_index: Optional[Dict[str, List[Mapping[str, Any]]]] = None,
        all_name_index: Optional[Dict[str, List[Mapping[str, Any]]]] = None,
    ) -> None:
        self.meta_map: Dict[str, Dict[str, Any]] = meta_map
        self.name_index: Dict[str, List[Mapping[str, Any]]] = (
            name_index
            if name_index is not None
            else PrivacyPolicy().build_name_meta_index(meta_map)
        )
        self.all_name_index: Dict[str, List[Mapping[str, Any]]] = (
            all_name_index if all_name_index is not None else _build_all_name_index(meta_map)
        )

    @classmethod
    def empty(cls) -> SessionMetaIndex:
        return cls({}, name_index={}, all_name_index={})

    @classmethod
    def build(
        cls,
        reader: Any,
        *,
        include_chats: bool = True,
        policy: Optional[PrivacyPolicy] = None,
    ) -> SessionMetaIndex:
        """Build canonical meta-map combining all contacts, tags, chats, and Msg_<md5> aliases.

        Fails closed by raising ``PrivacyMetadataError`` if metadata sources fail to load.
        """
        if policy is not None and policy.is_empty:
            return cls.empty()

        contact_cache: Dict[str, Dict[str, Any]] = {}
        extra_known_users: set[str] = set()

        sender = getattr(reader, "sender", None)
        if sender is not None:
            snapshot_fn = getattr(sender, "snapshot_contacts", None)
            if callable(snapshot_fn):
                try:
                    snap = snapshot_fn()
                except Exception as exc:
                    raise PrivacyMetadataError(
                        f"Failed to load sender contacts for privacy evaluation: {type(exc).__name__}"
                    ) from exc
                if isinstance(snap, Mapping):
                    for uname, info in snap.items():
                        u = str(uname or "").strip()
                        if u and isinstance(info, Mapping):
                            contact_cache[u] = dict(info)
                snap_n2i_fn = getattr(sender, "snapshot_name2id", None)
                if callable(snap_n2i_fn):
                    try:
                        n2i_snap = snap_n2i_fn()
                        if isinstance(n2i_snap, Mapping):
                            for shard_map in n2i_snap.values():
                                if isinstance(shard_map, Mapping):
                                    for uname in shard_map.values():
                                        u = str(uname or "").strip()
                                        if u:
                                            extra_known_users.add(u)
                    except Exception as exc:
                        raise PrivacyMetadataError(
                            f"Failed to load Name2Id mappings for privacy evaluation: {type(exc).__name__}"
                        ) from exc
            else:
                raw_cache = getattr(sender, "_contact_cache", None)
                if isinstance(raw_cache, Mapping):
                    ensure_fn = getattr(sender, "_ensure_loaded", None)
                    if callable(ensure_fn):
                        try:
                            ensure_fn()
                        except Exception as exc:
                            raise PrivacyMetadataError(
                                f"Failed to load sender contacts for privacy evaluation: {type(exc).__name__}"
                            ) from exc
                    lock = getattr(sender, "_lock", None)
                    if lock is not None:
                        with lock:
                            raw_copy = dict(getattr(sender, "_contact_cache", {}) or {})
                    else:
                        raw_copy = dict(getattr(sender, "_contact_cache", {}) or {})
                    for uname, info in raw_copy.items():
                        u = str(uname or "").strip()
                        if u and isinstance(info, Mapping):
                            contact_cache[u] = dict(info)

        # Fallback to full paginated list_contacts when sender cache is unavailable/empty
        # (e.g., lightweight test/mock readers or custom HistoryReader implementations).
        if not contact_cache:
            list_contacts_fn = getattr(reader, "list_contacts", None)
            if callable(list_contacts_fn):
                for row in _paginate_reader_items(list_contacts_fn, label="contacts"):
                    uname = str(row.get("username") or "").strip()
                    if not uname:
                        continue
                    existing = contact_cache.get(uname)
                    if existing is None:
                        contact_cache[uname] = dict(row)
                    else:
                        contact_cache[uname] = _merge_meta_entry(existing, row)

        contact_db = getattr(reader, "contact_db", None)
        tags_by_user = _load_contact_tags_strict(contact_db)

        chats_by_user: Dict[str, Mapping[str, Any]] = {}
        if include_chats:
            list_chats_fn = getattr(reader, "list_chats", None)
            if callable(list_chats_fn):
                for chat in _paginate_reader_items(list_chats_fn, label="chats"):
                    uname = str(chat.get("username") or "").strip()
                    if not uname:
                        continue
                    prev_chat = chats_by_user.get(uname)
                    if prev_chat is None:
                        chats_by_user[uname] = chat
                    else:
                        chats_by_user[uname] = _merge_meta_entry(prev_chat, chat)

        all_non_msg_users = (
            set(contact_cache) | set(tags_by_user) | set(chats_by_user) | extra_known_users
        )
        reverse_md5: Dict[str, str] = {}
        for uname in all_non_msg_users:
            if uname and not uname.startswith("Msg_"):
                reverse_md5[md5_table(uname)] = uname

        msg_chat_by_canon: Dict[str, Mapping[str, Any]] = {}
        unmapped_msg_chats: List[str] = []
        for key, chat in chats_by_user.items():
            if key.startswith("Msg_"):
                canon = reverse_md5.get(key)
                if canon:
                    msg_chat_by_canon[canon] = chat
                else:
                    unmapped_msg_chats.append(key)

        canonical_users = sorted(
            u
            for u in (
                set(contact_cache)
                | set(tags_by_user)
                | set(chats_by_user)
                | set(msg_chat_by_canon)
            )
            if u and not u.startswith("Msg_")
        )

        # Pass 1: build canonical non-Msg_ entries (plus unmapped standalone Msg_ entries).
        meta_map: Dict[str, Dict[str, Any]] = {}
        for uname in canonical_users:
            info = contact_cache.get(uname, {})
            chat = chats_by_user.get(uname, {})
            msg_chat = msg_chat_by_canon.get(uname, {})
            tbl = md5_table(uname)

            chat_disp = _first_nonempty(chat.get("display_name"))
            if chat_disp == tbl:
                chat_disp = ""
            info_disp = _first_nonempty(info.get("display_name"))
            if info_disp == tbl:
                info_disp = ""
            msg_disp = _first_nonempty(msg_chat.get("display_name"))
            if msg_disp == tbl:
                msg_disp = ""

            remark = _first_nonempty(chat.get("remark"), info.get("remark"), msg_chat.get("remark"))
            nick_name = _first_nonempty(
                chat.get("nick_name"),
                chat.get("nickname"),
                info.get("nick_name"),
                info.get("nickname"),
                msg_chat.get("nick_name"),
                msg_chat.get("nickname"),
            )
            alias = _first_nonempty(chat.get("alias"), info.get("alias"), msg_chat.get("alias"))
            display_name = _first_nonempty(
                chat_disp, info_disp, remark, nick_name, alias, msg_disp, uname
            )
            tags = _merge_tags(
                chat.get("tags"),
                info.get("tags"),
                tags_by_user.get(uname),
                msg_chat.get("tags"),
            )
            is_group = (
                bool(chat.get("is_group") or info.get("is_group") or msg_chat.get("is_group"))
                or uname.lower().endswith(_GROUP_SUFFIXES)
            )
            meta_map[uname] = {
                "username": uname,
                "display_name": display_name,
                "remark": remark,
                "nick_name": nick_name,
                "alias": alias,
                "tags": tags,
                "is_group": is_group,
            }

        for msg_key in unmapped_msg_chats:
            chat = chats_by_user[msg_key]
            remark = _first_nonempty(chat.get("remark"))
            nick_name = _first_nonempty(chat.get("nick_name"), chat.get("nickname"))
            alias = _first_nonempty(chat.get("alias"))
            display_name = _first_nonempty(
                chat.get("display_name"), remark, nick_name, alias, msg_key
            )
            meta_map[msg_key] = {
                "username": msg_key,
                "display_name": display_name,
                "remark": remark,
                "nick_name": nick_name,
                "alias": alias,
                "tags": _merge_tags(chat.get("tags")),
                "is_group": bool(chat.get("is_group")),
            }

        # Pass 2: attach Msg_<md5> table aliases without clobbering richer canonical fields.
        for uname in canonical_users:
            tbl = md5_table(uname)
            canon_entry = meta_map[uname]
            if tbl in meta_map:
                meta_map[tbl] = _merge_meta_entry(meta_map[tbl], canon_entry)
            else:
                meta_map[tbl] = canon_entry

        person_name_index = (policy or PrivacyPolicy()).build_name_meta_index(meta_map)
        all_name_index = _build_all_name_index(meta_map)
        return cls(meta_map, name_index=person_name_index, all_name_index=all_name_index)

    def resolve_matches_by_name(self, identifier: str) -> List[Mapping[str, Any]]:
        ident = str(identifier or "").strip()
        if not ident:
            return []
        direct = self.meta_map.get(ident)
        if direct is not None:
            return [direct]
        return list(self.all_name_index.get(ident.casefold(), ()))


MetaSource = Union[SessionMetaIndex, Mapping[str, Mapping[str, Any]]]


def _unwrap_meta(
    meta: MetaSource,
) -> Tuple[
    Mapping[str, Mapping[str, Any]],
    Optional[Mapping[str, List[Mapping[str, Any]]]],
    Optional[Mapping[str, List[Mapping[str, Any]]]],
]:
    if isinstance(meta, SessionMetaIndex):
        return meta.meta_map, meta.name_index, meta.all_name_index
    return meta, None, None


def resolve_meta_matches_by_name(
    identifier: str, meta: MetaSource
) -> List[Mapping[str, Any]]:
    """Resolve an identifier/display name/remark/nickname/alias to metadata entries."""
    if isinstance(meta, SessionMetaIndex):
        return meta.resolve_matches_by_name(identifier)
    ident = str(identifier or "").strip()
    if not ident:
        return []
    direct = meta.get(ident)
    if direct is not None:
        return [direct]
    ident_cf = ident.casefold()
    matches: List[Mapping[str, Any]] = []
    seen_users: set[str] = set()
    for entry in meta.values():
        uname = str(entry.get("username") or "").strip()
        if not uname or uname in seen_users:
            continue
        if any(
            str(entry.get(k) or "").strip().casefold() == ident_cf
            for k in ("username", "display_name", "remark", "nick_name", "nickname", "alias")
        ):
            seen_users.add(uname)
            matches.append(entry)
    return matches


def is_session_excluded(
    policy: PrivacyPolicy,
    session_id: str,
    meta: MetaSource,
    *,
    extra_display: str = "",
    extra_remark: str = "",
    extra_nick: str = "",
    extra_alias: str = "",
    extra_tags: Any = None,
    is_group: Optional[bool] = None,
) -> bool:
    """Return True if a session or contact identifier is excluded under policy + metadata."""
    if policy.is_empty:
        return False
    meta_map, _, _ = _unwrap_meta(meta)
    entry = meta_map.get(session_id) or {}
    resolved_is_group = (
        is_group
        if is_group is not None
        else (entry["is_group"] if isinstance(entry.get("is_group"), bool) else None)
    )
    return policy.is_excluded(
        str(entry.get("username") or session_id),
        display_name=extra_display or str(entry.get("display_name") or ""),
        remark=extra_remark or str(entry.get("remark") or ""),
        tags=extra_tags if extra_tags is not None else entry.get("tags"),
        nick_name=extra_nick or str(entry.get("nick_name") or entry.get("nickname") or ""),
        alias=extra_alias or str(entry.get("alias") or ""),
        is_group=resolved_is_group,
    )


def is_target_excluded(
    policy: PrivacyPolicy,
    target: str,
    meta: MetaSource,
    *,
    extra_display: str = "",
    is_group: Optional[bool] = None,
) -> bool:
    """Return True if a target wxid, Msg_<md5>, or display/remark/nick/alias is excluded."""
    if policy.is_empty:
        return False
    meta_map, _, _ = _unwrap_meta(meta)
    t = str(target or "").strip()
    if is_session_excluded(
        policy, t, meta_map, extra_display=extra_display, is_group=is_group
    ):
        return True
    if t and t not in meta_map:
        for entry in resolve_meta_matches_by_name(t, meta):
            uname = str(entry.get("username") or "")
            if is_session_excluded(policy, uname, meta_map, is_group=is_group):
                return True
    return False


def _favorite_node_excluded(
    policy: PrivacyPolicy,
    node: Mapping[str, Any],
    meta: MetaSource,
    *,
    depth: int = 0,
) -> bool:
    if depth > 4:
        return False
    chat_id = str(node.get("chat") or node.get("session") or "").strip()
    chat_name = str(node.get("chat_name") or "").strip()
    if chat_id:
        if is_session_excluded(policy, chat_id, meta, extra_display=chat_name):
            return True
    elif chat_name:
        if is_target_excluded(policy, chat_name, meta):
            return True

    person_pairs = (
        ("from_user", "from_name"),
        ("sender_wxid", "sender"),
        ("sender_wxid", "sender_name"),
    )
    for id_key, name_key in person_pairs:
        uid = str(node.get(id_key) or "").strip()
        uname = str(node.get(name_key) or "").strip()
        if uid:
            if is_session_excluded(policy, uid, meta, extra_display=uname, is_group=False):
                return True
        if uname and not uid:
            if is_target_excluded(policy, uname, meta, is_group=False):
                return True

    for name_only_key in ("author", "source_name"):
        val = str(node.get(name_only_key) or "").strip()
        if val and is_target_excluded(policy, val, meta, is_group=False):
            return True

    nested_items = node.get("items")
    if isinstance(nested_items, list):
        for sub in nested_items:
            if isinstance(sub, Mapping) and _favorite_node_excluded(
                policy, sub, meta, depth=depth + 1
            ):
                return True
    return False


def is_favorite_visible(
    policy: PrivacyPolicy,
    fav: Mapping[str, Any],
    meta: MetaSource,
) -> bool:
    """Return True when a favorite (including nested items/authors) is not excluded."""
    if policy.is_empty:
        return True
    return not _favorite_node_excluded(policy, fav, meta)


def filter_favorite(
    policy: PrivacyPolicy,
    fav: Mapping[str, Any],
    meta: MetaSource,
) -> Optional[Dict[str, Any]]:
    """Filter one favorite item and scrub any nested excluded quoted replies."""
    if not isinstance(fav, Mapping):
        return None
    if policy.is_empty:
        return dict(fav)
    if not is_favorite_visible(policy, fav, meta):
        return None

    meta_map, name_index, _ = _unwrap_meta(meta)
    resolved_name_index = (
        name_index if name_index is not None else policy.build_name_meta_index(meta_map)
    )
    out = dict(fav)

    # Scrub quoted reply or embedded <refermsg> from excluded authors across text fields.
    quoted_obj = out.get("quoted")
    has_refermsg = any(
        isinstance(out.get(fld), str) and "<refermsg" in str(out.get(fld)).lower()
        for fld in ("content", "text", "description")
    )
    if isinstance(quoted_obj, Mapping) or has_refermsg:
        should_pop_quoted = False
        for fld in ("content", "text", "description"):
            val = out.get(fld)
            if not isinstance(val, str):
                continue
            probe: Dict[str, Any] = {"content": val}
            if isinstance(quoted_obj, Mapping):
                probe["quoted"] = quoted_obj
            cleaned = policy.filter_message(
                probe,
                session_meta_map=meta_map,
                _name_index=resolved_name_index,
            )
            if cleaned is None:
                return None
            out[fld] = cleaned.get("content", val)
            if isinstance(quoted_obj, Mapping) and "quoted" not in cleaned:
                should_pop_quoted = True
        if isinstance(quoted_obj, Mapping) and not should_pop_quoted:
            probe = {"content": "", "quoted": quoted_obj}
            cleaned = policy.filter_message(
                probe,
                session_meta_map=meta_map,
                _name_index=resolved_name_index,
            )
            if cleaned is None:
                return None
            if "quoted" not in cleaned:
                should_pop_quoted = True
        if should_pop_quoted:
            out.pop("quoted", None)
    return out


def filter_favorites_payload(
    policy: PrivacyPolicy,
    payload: Dict[str, Any],
    meta: MetaSource,
) -> Dict[str, Any]:
    """Filter a favorites response envelope cleanly without mutating the input."""
    if policy.is_empty or not isinstance(payload, Mapping) or not isinstance(payload.get("favorites"), list):
        return dict(payload) if isinstance(payload, Mapping) else payload
    filtered: List[Dict[str, Any]] = []
    for fav in payload["favorites"]:
        cleaned = filter_favorite(policy, fav, meta)
        if cleaned is not None:
            filtered.append(cleaned)
    out = dict(payload)
    out["favorites"] = filtered
    out["total"] = len(filtered)
    if "count" in out:
        out["count"] = len(filtered)
    return out


def is_recall_visible(
    policy: PrivacyPolicy,
    rec: Mapping[str, Any],
    meta: MetaSource,
) -> bool:
    """Return True if a recall record's session and sender are permitted by policy."""
    if policy.is_empty:
        return True
    rec_chat = str(
        rec.get("chatroom") or rec.get("chatroom_id") or rec.get("session") or ""
    ).strip()
    if rec_chat and is_target_excluded(policy, rec_chat, meta):
        return False
    sender_wxid = str(rec.get("sender_wxid") or "").strip()
    sender_name = str(rec.get("sender") or rec.get("sender_name") or "").strip()
    if (sender_wxid or sender_name) and is_session_excluded(
        policy,
        sender_wxid,
        meta,
        extra_display=sender_name,
        is_group=False,
    ):
        return False
    if not sender_wxid and sender_name and is_target_excluded(
        policy, sender_name, meta, is_group=False
    ):
        return False
    return True


def filter_recall(
    policy: PrivacyPolicy,
    rec: Mapping[str, Any],
    meta: MetaSource,
) -> Optional[Dict[str, Any]]:
    """Filter and scrub one recall record using both session/sender checks and message scrubbing."""
    if not isinstance(rec, Mapping):
        return None
    if policy.is_empty:
        return dict(rec)
    if not is_recall_visible(policy, rec, meta):
        return None
    meta_map, name_index, _ = _unwrap_meta(meta)
    resolved_name_index = (
        name_index if name_index is not None else policy.build_name_meta_index(meta_map)
    )
    return policy.filter_message(
        rec, session_meta_map=meta_map, _name_index=resolved_name_index
    )


def is_moment_author_excluded(
    policy: PrivacyPolicy,
    post: Mapping[str, Any],
    meta: MetaSource,
) -> bool:
    """Return True if a Moments post author is excluded by policy."""
    if policy.is_empty:
        return False
    meta_map, _, _ = _unwrap_meta(meta)
    author_id = str(
        post.get("user_name") or post.get("username") or post.get("author") or ""
    ).strip()
    nickname = str(
        post.get("nickname") or post.get("nick_name") or post.get("display_name") or ""
    ).strip()
    if is_session_excluded(
        policy,
        author_id,
        meta_map,
        extra_display=nickname,
        extra_nick=nickname,
        is_group=False,
    ):
        return True
    if author_id not in meta_map and nickname:
        if is_target_excluded(policy, nickname, meta, is_group=False):
            return True
    return False


def is_index_hit_visible(
    policy: PrivacyPolicy,
    hit: Mapping[str, Any],
    meta: MetaSource,
) -> bool:
    """Return True when a multimodal index search hit is permitted by policy."""
    if policy.is_empty:
        return True
    meta_map, name_index, _ = _unwrap_meta(meta)
    resolved_name_index = (
        name_index if name_index is not None else policy.build_name_meta_index(meta_map)
    )
    if policy.is_index_hit_excluded(hit, meta_map, _name_index=resolved_name_index):
        return False
    hit_meta = hit.get("metadata") if isinstance(hit.get("metadata"), Mapping) else {}
    sess = str(hit.get("session") or hit_meta.get("table") or "").strip()
    if sess and is_target_excluded(policy, sess, meta):
        return False
    for wxid_key, name_key in (("sender_wxid", "sender"), ("from_user", "from_name")):
        uid = str(hit_meta.get(wxid_key) or "").strip()
        uname = str(hit_meta.get(name_key) or "").strip()
        if (uid or uname) and is_session_excluded(
            policy, uid, meta_map, extra_display=uname, is_group=False
        ):
            return False
        if uname and not uid and is_target_excluded(policy, uname, meta, is_group=False):
            return False
    for disp_key in ("chat_name", "session_display_name"):
        disp = str(hit.get(disp_key) or hit_meta.get(disp_key) or "").strip()
        if disp and is_target_excluded(policy, disp, meta):
            return False
    return True


def filter_dossier_payload(
    policy: PrivacyPolicy,
    built: Dict[str, Any],
    meta: MetaSource,
) -> Dict[str, Any]:
    """Canonical defense-in-depth dossier filtering shared by MCP and REST."""
    if policy.is_empty or not isinstance(built, Mapping):
        return dict(built) if isinstance(built, Mapping) else built
    meta_map, name_index, _ = _unwrap_meta(meta)
    resolved_name_index = (
        name_index if name_index is not None else policy.build_name_meta_index(meta_map)
    )

    c_info = built.get("contact") if isinstance(built.get("contact"), Mapping) else {}
    c_uname = str(c_info.get("username") or "").strip()
    if c_uname and (
        is_session_excluded(
            policy,
            c_uname,
            meta_map,
            extra_display=str(c_info.get("display_name") or ""),
            extra_remark=str(c_info.get("remark") or ""),
            extra_nick=str(c_info.get("nick_name") or ""),
            extra_alias=str(c_info.get("alias") or ""),
            is_group=False,
        )
        or is_target_excluded(policy, c_uname, meta, is_group=False)
    ):
        return {"schema": "wechat.core.v1", "found": False, "excluded": True}

    out = dict(built)
    if isinstance(out.get("direct_messages"), list):
        out["direct_messages"] = [
            filtered_dm
            for filtered_dm in (
                policy.filter_message(
                    dm, session_meta_map=meta_map, _name_index=resolved_name_index
                )
                for dm in out["direct_messages"]
                if isinstance(dm, Mapping)
            )
            if filtered_dm is not None
        ]

    if isinstance(out.get("candidates"), list):
        out["candidates"] = [
            cand
            for cand in out["candidates"]
            if isinstance(cand, Mapping)
            and not is_session_excluded(
                policy,
                str(cand.get("username") or ""),
                meta_map,
                extra_display=str(cand.get("display_name") or ""),
                extra_remark=str(cand.get("remark") or ""),
                extra_nick=str(cand.get("nick_name") or ""),
                extra_alias=str(cand.get("alias") or ""),
                is_group=None,
            )
        ]

    if isinstance(out.get("shared_groups"), list):
        filtered_groups = [
            grp
            for grp in out["shared_groups"]
            if isinstance(grp, Mapping)
            and not is_session_excluded(
                policy,
                str(grp.get("group_id") or grp.get("username") or ""),
                meta_map,
                extra_display=str(grp.get("display_name") or ""),
                is_group=True,
            )
        ]
        out["shared_groups"] = filtered_groups
        if isinstance(out.get("relationship"), Mapping):
            rel = dict(out["relationship"])
            rel["shared_group_count"] = len(filtered_groups)
            out["relationship"] = rel

    if isinstance(out.get("shared_media"), list):
        filtered_media: List[Any] = []
        for item in out["shared_media"]:
            if not isinstance(item, Mapping):
                filtered_media.append(item)
                continue
            cleaned_media = policy.filter_message(
                item, session_meta_map=meta_map, _name_index=resolved_name_index
            )
            if cleaned_media is not None:
                filtered_media.append(cleaned_media)
        out["shared_media"] = filtered_media

    if isinstance(out.get("favorites"), list):
        filtered_favs: List[Dict[str, Any]] = []
        for fav in out["favorites"]:
            cleaned_fav = filter_favorite(policy, fav, meta)
            if cleaned_fav is not None:
                filtered_favs.append(cleaned_fav)
        out["favorites"] = filtered_favs

    if isinstance(out.get("moments"), list):
        out["moments"] = [
            post
            for post in out["moments"]
            if isinstance(post, Mapping) and not is_moment_author_excluded(policy, post, meta)
        ]

    if isinstance(out.get("recalls"), list):
        filtered_recalls: List[Any] = []
        for rec in out["recalls"]:
            if not isinstance(rec, Mapping):
                filtered_recalls.append(rec)
                continue
            cleaned_rec = filter_recall(policy, rec, meta)
            if cleaned_rec is not None:
                filtered_recalls.append(cleaned_rec)
        out["recalls"] = filtered_recalls

    return out


@dataclass(frozen=True)
class PagedFilterResult:
    """Result of privacy-filtered batched pagination."""

    items: List[Dict[str, Any]]
    has_more: bool
    total: int
    total_is_exact: bool


def filter_transform_paged_items(
    fetch_page: Callable[[int, int], List[Dict[str, Any]]],
    transform_fn: Callable[[Dict[str, Any]], Optional[Dict[str, Any]]],
    *,
    limit: int,
    offset: int,
    max_batch: int = 1000,
    count_total: bool = False,
    max_batches: int = 25,
) -> PagedFilterResult:
    """Collect, transform, and paginate bounded items across batched reader fetches.

    Supports arbitrary large offsets without hard single-fetch caps and optionally
    computes an accurate total visible count when ``count_total=True``.
    """
    eff_limit = max(1, min(int(limit), 1000))
    eff_offset = max(0, int(offset))
    cap = max(1, min(int(max_batch), 1000))
    if count_total or eff_offset >= 200:
        batch_size = min(cap, max(eff_limit * 2, eff_offset + eff_limit, min(cap, 200)))
    else:
        batch_size = min(cap, max(eff_limit * 2, min(cap, 200)))
    eff_max_batches = min(
        _MAX_METADATA_BATCHES,
        max(int(max_batches), ((eff_offset + eff_limit) // batch_size) + 25),
    )

    page: List[Dict[str, Any]] = []
    visible_count = 0
    scan_offset = 0
    exhausted = False

    for _ in range(eff_max_batches):
        raw = fetch_page(batch_size, scan_offset)
        if not raw:
            exhausted = True
            break
        for item in raw:
            transformed = transform_fn(item)
            if transformed is not None:
                if eff_offset <= visible_count < eff_offset + eff_limit:
                    page.append(transformed)
                visible_count += 1
                if not count_total and visible_count > eff_offset + eff_limit:
                    return PagedFilterResult(
                        items=page,
                        has_more=True,
                        total=visible_count,
                        total_is_exact=False,
                    )
        if len(raw) < batch_size:
            exhausted = True
            break
        scan_offset += len(raw)

    has_more = (eff_offset + len(page)) < visible_count or (not exhausted)
    return PagedFilterResult(
        items=page,
        has_more=has_more,
        total=visible_count,
        total_is_exact=exhausted,
    )


def filter_paged_items(
    fetch_page: Callable[[int, int], List[Dict[str, Any]]],
    keep_fn: Callable[[Dict[str, Any]], bool],
    *,
    limit: int,
    offset: int,
    max_batch: int = 1000,
    count_total: bool = False,
    max_batches: int = 25,
) -> PagedFilterResult:
    """Collect bounded filtered page accurately across batched reader fetches."""
    return filter_transform_paged_items(
        fetch_page,
        lambda item: dict(item) if keep_fn(item) else None,
        limit=limit,
        offset=offset,
        max_batch=max_batch,
        count_total=count_total,
        max_batches=max_batches,
    )
