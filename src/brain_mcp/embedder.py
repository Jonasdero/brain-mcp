"""Client of the embedder (Ollama ``/api/embed``).

Texts go to the embedder service and nowhere else. Vectors are checked (count, dimension,
finite) and L2-normalised here. Nothing about the texts or the responses is logged: only
the failure kind. ``ok`` is the outcome of the last call and feeds ``get_status``.
"""

from __future__ import annotations

import asyncio
import logging
import math
import struct
from typing import Any

import httpx

logger = logging.getLogger("brain_mcp.embedder")

BATCH_TIMEOUT_S = 60.0
QUERY_TIMEOUT_S = 10.0
CHECK_TIMEOUT_S = 5.0
RETRIES = 3  # after the first attempt: waits of 1, 4 and 16 times the retry base


class EmbedderError(Exception):
    """``kind``: unavailable (network, timeout, 5xx), bad_dim (wrong size, config problem)
    or rejected (the embedder answered but not usably)."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def to_blob(vec: list[float]) -> bytes:
    """float32 little endian, the format of ``embeddings.vec``."""
    return struct.pack(f"<{len(vec)}f", *vec)


class Embedder:
    def __init__(
        self,
        url: str,
        model: str,
        dim: int,
        retry_base_s: float = 1.0,
        query_timeout_s: float = QUERY_TIMEOUT_S,
    ) -> None:
        self.url = url
        self.model = model
        self.dim = dim
        self.retry_base_s = retry_base_s
        self.query_timeout_s = query_timeout_s
        self.ok = False
        self._client: httpx.AsyncClient | None = None

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            # trust_env off: proxy variables must never redirect note text elsewhere.
            self._client = httpx.AsyncClient(base_url=self.url, trust_env=False)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def check(self) -> bool:
        """Is the embedder up and does it list the model? Never raises."""
        try:
            resp = await self._http().get("/api/tags", timeout=CHECK_TIMEOUT_S)
            resp.raise_for_status()
            names = {str(m.get("name", "")) for m in resp.json().get("models", [])}
            self.ok = any(n == self.model or n.startswith(f"{self.model}:") for n in names)
        except (httpx.HTTPError, ValueError, AttributeError):
            self.ok = False
        return self.ok

    async def embed(
        self, texts: list[str], timeout_s: float, *, busy_is_ok: bool = False
    ) -> list[list[float]]:
        """One attempt. Raises ``EmbedderError``.

        ``busy_is_ok``: a timeout does not mean the embedder is down (a query waiting behind an
        index batch), so ``ok`` is left as it was.
        """
        try:
            resp = await self._http().post(
                "/api/embed",
                json={"model": self.model, "input": texts, "truncate": True, "keep_alive": -1},
                timeout=timeout_s,
            )
        except httpx.TimeoutException:
            self.ok = self.ok if busy_is_ok else False
            raise EmbedderError("unavailable") from None
        except httpx.HTTPError:
            self.ok = False
            raise EmbedderError("unavailable") from None
        if resp.status_code >= 500:
            self.ok = False
            raise EmbedderError("unavailable")
        if resp.status_code != 200:
            raise EmbedderError("rejected")
        try:
            raw: Any = resp.json()["embeddings"]
            vectors = [[float(x) for x in v] for v in raw]
        except (ValueError, KeyError, TypeError):
            raise EmbedderError("rejected") from None
        if len(vectors) != len(texts):
            raise EmbedderError("rejected")
        out: list[list[float]] = []
        for vec in vectors:
            if len(vec) != self.dim:
                raise EmbedderError("bad_dim")
            norm = math.sqrt(sum(x * x for x in vec))
            if not math.isfinite(norm) or norm == 0:
                raise EmbedderError("rejected")
            out.append([x / norm for x in vec])
        self.ok = True
        return out

    async def embed_with_retry(self, texts: list[str]) -> list[list[float]]:
        """Index batches: retry transient failures (not config problems) with backoff."""
        for attempt in range(RETRIES + 1):
            try:
                return await self.embed(texts, BATCH_TIMEOUT_S)
            except EmbedderError as exc:
                if exc.kind == "bad_dim" or attempt == RETRIES:
                    raise
                logger.warning("embed attempt failed: kind=%s attempt=%d", exc.kind, attempt + 1)
                await asyncio.sleep(self.retry_base_s * 4**attempt)
        raise AssertionError("unreachable")

    async def embed_query(self, text: str) -> list[float]:
        """The query vector (single attempt, 10 s)."""
        return (await self.embed([text], self.query_timeout_s, busy_is_ok=True))[0]
