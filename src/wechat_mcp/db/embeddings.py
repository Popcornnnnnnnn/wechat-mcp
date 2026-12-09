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

"""Pure-stdlib loopback-only local embedding client, float32 packing, cosine math & RRF."""
from __future__ import annotations

from array import array
import ipaddress
import json
import math
import os
import re
import struct
import sys
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_EMBED_URL = "http://127.0.0.1:11434"
DEFAULT_EMBED_MODEL = "nomic-embed-text"
VALID_EMBED_PROVIDERS = ("auto", "ollama", "openai")
_MAX_EMBED_RESPONSE_BYTES = 16 * 1024 * 1024
_CTRL_SPACE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\s]")


def validate_loopback_embed_url(url: str) -> str:
    """Validate that an embedding endpoint URL targets loopback only (SSRF guard)."""
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("embed_url cannot be empty")
    if _CTRL_SPACE_RE.search(raw):
        raise ValueError("embed_url must not contain whitespace or control characters")

    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"embed_url must use http or https scheme, got {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("embed_url must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("embed_url must not contain query parameters or fragments")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("embed_url must include a host")

    if host != "localhost":
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError(
                f"embed_url host {host!r} rejected: only loopback addresses (127.0.0.1, localhost, [::1]) are permitted"
            ) from exc
        if isinstance(ip_obj, ipaddress.IPv4Address):
            if not ip_obj.is_loopback:
                raise ValueError(f"embed_url IPv4 host {host!r} must be loopback")
        elif isinstance(ip_obj, ipaddress.IPv6Address):
            if ip_obj != ipaddress.IPv6Address("::1"):
                raise ValueError(f"embed_url IPv6 host {host!r} must be ::1")

    # Force port parsing check if malformed
    _ = parsed.port
    norm_path = parsed.path.rstrip("/")
    return f"{scheme}://{parsed.netloc}{norm_path}"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP redirects so loopback embedding calls cannot pivot off-host."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirects are disabled for loopback embedding URLs ({code})",
            headers,
            fp,
        )


def pack_vector(vec: Sequence[float]) -> bytes:
    """L2-normalize and pack a finite float sequence into little-endian float32 bytes."""
    if not vec:
        raise ValueError("Embedding vector must not be empty")
    vals: List[float] = []
    sq_sum = 0.0
    for item in vec:
        val = float(item)
        if not math.isfinite(val):
            raise ValueError("Embedding vector contains non-finite values")
        vals.append(val)
        sq_sum += val * val
    norm = math.sqrt(sq_sum)
    if norm <= 0.0 or not math.isfinite(norm):
        raise ValueError("Embedding vector has zero or non-finite norm")
    normed = [v / norm for v in vals]
    return struct.pack(f"<{len(normed)}f", *normed)


def unpack_vector(blob: bytes) -> array[float]:
    """Unpack little-endian float32 bytes into a Python float32 array."""
    if not blob or len(blob) % 4 != 0:
        raise ValueError(f"Invalid float32 vector blob length: {len(blob) if blob else 0}")
    arr = array("f")
    arr.frombytes(blob)
    if sys.byteorder != "little":
        arr.byteswap()
    return arr


def cosine_similarity_unit(a: Sequence[float], b: Sequence[float]) -> float:
    """Compute dot-product cosine similarity for pre-normalized vectors."""
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = math.fsum(float(x) * float(y) for x, y in zip(a, b))
    if not math.isfinite(dot):
        return 0.0
    return max(-1.0, min(1.0, dot))


def rrf_fuse(
    lexical_ids: Sequence[str],
    semantic_ids: Sequence[str],
    *,
    k: int = 60,
    lexical_weight: float = 1.0,
    semantic_weight: float = 1.0,
) -> List[Tuple[str, float]]:
    """Fuse ranked lexical and semantic doc keys using Reciprocal Rank Fusion."""
    eff_k = max(1, int(k))
    lex_rank: Dict[str, int] = {}
    for idx, doc_id in enumerate(lexical_ids, start=1):
        if doc_id and doc_id not in lex_rank:
            lex_rank[doc_id] = idx
    sem_rank: Dict[str, int] = {}
    for idx, doc_id in enumerate(semantic_ids, start=1):
        if doc_id and doc_id not in sem_rank:
            sem_rank[doc_id] = idx

    all_ids = set(lex_rank) | set(sem_rank)
    scored: List[Tuple[str, float, int, int]] = []
    for doc_id in all_ids:
        lr = lex_rank.get(doc_id)
        sr = sem_rank.get(doc_id)
        score = 0.0
        if lr is not None:
            score += float(lexical_weight) / (eff_k + lr)
        if sr is not None:
            score += float(semantic_weight) / (eff_k + sr)
        best_rank = min(lr or 10**9, sr or 10**9)
        scored.append((doc_id, score, -best_rank, doc_id))

    scored.sort(key=lambda item: (-item[1], -item[2], item[3]))
    return [(doc_id, score) for doc_id, score, _, _ in scored]


class LocalEmbeddingClient:
    """Minimal loopback HTTP client for Ollama and OpenAI-compatible local embedding servers."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_EMBED_URL,
        model: str = DEFAULT_EMBED_MODEL,
        provider: str = "auto",
        timeout: float = 15.0,
    ) -> None:
        self.base_url = validate_loopback_embed_url(base_url)
        clean_model = str(model or "").strip()
        if not clean_model:
            raise ValueError("embed_model must not be empty")
        self.model = clean_model
        norm_provider = str(provider or "auto").strip().lower()
        if norm_provider not in VALID_EMBED_PROVIDERS:
            raise ValueError(
                f"embed_provider must be one of {VALID_EMBED_PROVIDERS}, got {provider!r}"
            )
        self.provider = norm_provider
        eff_timeout = float(timeout)
        if not math.isfinite(eff_timeout) or eff_timeout <= 0:
            raise ValueError("embed_timeout_seconds must be positive")
        self.timeout = eff_timeout

    def _opener(self) -> urllib.request.OpenerDirector:
        return urllib.request.build_opener(_NoRedirectHandler())

    def _read_bounded(self, resp: Any) -> bytes:
        data = resp.read(_MAX_EMBED_RESPONSE_BYTES + 1)
        if len(data) > _MAX_EMBED_RESPONSE_BYTES:
            raise RuntimeError("Embedding endpoint response exceeded 16 MiB limit")
        return data

    def _post_json(self, path: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
        target_url = f"{self.base_url}{path}"
        body = json.dumps(dict(payload), ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            target_url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        with self._opener().open(req, timeout=self.timeout) as resp:
            raw = self._read_bounded(resp)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Embedding endpoint returned non-object JSON payload")
        return parsed

    def is_available(self) -> bool:
        """Probe whether the loopback embedding server responds cleanly."""
        parsed = urllib.parse.urlsplit(self.base_url)
        probe_timeout = min(self.timeout, 2.0)
        paths = (
            ("/api/tags", "/v1/models")
            if self.provider != "openai"
            else ("/v1/models", "/models")
        )
        if parsed.path.rstrip("/").endswith("/v1"):
            paths = ("/models", "/v1/models")
        for path in paths:
            try:
                req = urllib.request.Request(
                    f"{self.base_url}{path}",
                    method="GET",
                    headers={"Accept": "application/json"},
                )
                with self._opener().open(req, timeout=probe_timeout) as resp:
                    if 200 <= getattr(resp, "status", 200) < 300:
                        return True
            except Exception:
                continue
        return False

    def _embed_ollama(self, texts: List[str]) -> List[List[float]]:
        try:
            data = self._post_json("/api/embed", {"model": self.model, "input": texts})
            vecs = data.get("embeddings")
            if isinstance(vecs, list) and len(vecs) == len(texts):
                return [[float(x) for x in v] for v in vecs]
            if isinstance(data.get("embedding"), list) and len(texts) == 1:
                return [[float(x) for x in data["embedding"]]]
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise

        out: List[List[float]] = []
        for item in texts:
            legacy = self._post_json(
                "/api/embeddings", {"model": self.model, "prompt": item}
            )
            vec = legacy.get("embedding")
            if not isinstance(vec, list) or not vec:
                raise ValueError("Ollama /api/embeddings response missing 'embedding'")
            out.append([float(x) for x in vec])
        return out

    def _embed_openai(self, texts: List[str]) -> List[List[float]]:
        parsed = urllib.parse.urlsplit(self.base_url)
        path = "/embeddings" if parsed.path.rstrip("/").endswith("/v1") else "/v1/embeddings"
        data = self._post_json(path, {"model": self.model, "input": texts})
        rows = data.get("data")
        if not isinstance(rows, list):
            raise ValueError("OpenAI-compatible /embeddings response missing 'data' list")
        ordered: List[Tuple[int, List[float]]] = []
        for fallback_idx, row in enumerate(rows):
            if not isinstance(row, dict) or not isinstance(row.get("embedding"), list):
                raise ValueError("Embedding item missing vector list")
            row_idx = int(row.get("index", fallback_idx))
            ordered.append((row_idx, [float(x) for x in row["embedding"]]))
        ordered.sort(key=lambda pair: pair[0])
        if len(ordered) != len(texts):
            raise ValueError(
                f"Embedding count mismatch: expected {len(texts)}, got {len(ordered)}"
            )
        return [vec for _, vec in ordered]

    def embed_texts(self, texts: Sequence[str]) -> List[List[float]]:
        """Generate dense embedding vectors for one batch of texts."""
        if not texts:
            return []
        cleaned = [str(t or "").strip() or " " for t in texts]
        if self.provider == "ollama":
            return self._embed_ollama(cleaned)
        if self.provider == "openai":
            return self._embed_openai(cleaned)

        parsed = urllib.parse.urlsplit(self.base_url)
        if parsed.path.rstrip("/").endswith("/v1"):
            return self._embed_openai(cleaned)
        prefer_ollama = parsed.port == 11434
        if prefer_ollama:
            try:
                return self._embed_ollama(cleaned)
            except urllib.error.HTTPError as exc:
                if exc.code not in (404, 405):
                    raise
            return self._embed_openai(cleaned)
        try:
            return self._embed_openai(cleaned)
        except urllib.error.HTTPError as exc:
            if exc.code not in (404, 405):
                raise
            return self._embed_ollama(cleaned)


def build_embedding_client(
    config: Optional[Any] = None,
    *,
    url: Optional[str] = None,
    model: Optional[str] = None,
    provider: Optional[str] = None,
    timeout: Optional[float] = None,
    allow_default: bool = False,
) -> Optional[LocalEmbeddingClient]:
    """Construct LocalEmbeddingClient from overrides/config/env without network I/O."""
    cfg_url = getattr(config, "embed_url", None) if config is not None else None
    cfg_model = getattr(config, "embed_model", None) if config is not None else None
    cfg_provider = getattr(config, "embed_provider", None) if config is not None else None
    cfg_timeout = getattr(config, "embed_timeout_seconds", None) if config is not None else None

    eff_url = (
        str(url).strip()
        if url is not None and str(url).strip()
        else (
            str(os.environ.get("WECHAT_EMBED_URL") or "").strip()
            or (str(cfg_url).strip() if cfg_url else "")
        )
    )
    eff_model = (
        str(model).strip()
        if model is not None and str(model).strip()
        else (
            str(os.environ.get("WECHAT_EMBED_MODEL") or "").strip()
            or (str(cfg_model).strip() if cfg_model else "")
        )
    )
    if not eff_url and not eff_model and not allow_default:
        return None

    eff_url = eff_url or DEFAULT_EMBED_URL
    eff_model = eff_model or DEFAULT_EMBED_MODEL
    eff_provider = (
        str(provider).strip().lower()
        if provider is not None and str(provider).strip()
        else (
            str(os.environ.get("WECHAT_EMBED_PROVIDER") or "").strip().lower()
            or (str(cfg_provider).strip().lower() if cfg_provider else "auto")
        )
    )
    if timeout is not None:
        eff_timeout = float(timeout)
    elif os.environ.get("WECHAT_EMBED_TIMEOUT_SECONDS"):
        eff_timeout = float(os.environ["WECHAT_EMBED_TIMEOUT_SECONDS"])
    elif cfg_timeout is not None:
        eff_timeout = float(cfg_timeout)
    else:
        eff_timeout = 15.0

    return LocalEmbeddingClient(
        base_url=eff_url,
        model=eff_model,
        provider=eff_provider or "auto",
        timeout=eff_timeout,
    )
