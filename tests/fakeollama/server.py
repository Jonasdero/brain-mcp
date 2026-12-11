"""A loopback fixture that speaks the two Ollama endpoints brain-mcp uses.

It stands in for the external embedder at the network boundary (the code under test is the
real brain-mcp server talking real HTTP to it). Vectors are deterministic:

* A text is split into Unicode word tokens, lowercased, with diacritics folded (``ß`` -> ``ss``).
* Every token is mapped to a concept: tokens of one row of ``SYNONYMS`` share the concept of the
  first word of the row (``hund`` and ``dog`` are one concept), all other tokens are their own
  concept.
* A concept contributes to ``HASHES_PER_CONCEPT`` dimensions chosen by sha256 of the concept
  (sign included). The vector is the sum, L2-normalised.

So two texts with the same concepts have cosine 1 even when they share no word, and unrelated
texts have a cosine near 0. Knobs: ``down`` (HTTP 503), ``slow_s`` (delay), ``wrong_dim``,
``fail_n`` (the next n embed calls fail with 500, then it works). Counters: ``embed_requests``,
``inputs_total``, ``inputs_by_hash`` (sha256 of each input text), ``tags_requests``.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
import unicodedata
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

SYNONYMS: tuple[tuple[str, ...], ...] = (
    ("hund", "dog", "hunde", "dogs"),
    ("rechnung", "invoice", "rechnungen", "invoices"),
    ("katze", "cat", "katzen", "cats"),
    ("haus", "house", "home"),
    ("auto", "car", "wagen"),
)
HASHES_PER_CONCEPT = 4
_WORD = re.compile(r"\w+", re.UNICODE)
_CONCEPT = {word: row[0] for row in SYNONYMS for word in row}


def fold(token: str) -> str:
    token = token.lower().replace("ß", "ss")
    decomposed = unicodedata.normalize("NFKD", token)
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def vector(text: str, dim: int) -> list[float]:
    acc = [0.0] * dim
    for raw in _WORD.findall(text):
        token = fold(raw)
        concept = _CONCEPT.get(token, token)
        digest = hashlib.sha256(concept.encode()).digest()
        for k in range(HASHES_PER_CONCEPT):
            index = int.from_bytes(digest[4 * k : 4 * k + 3], "big") % dim
            acc[index] += 1.0 if digest[4 * k + 3] & 1 else -1.0
    norm = math.sqrt(sum(v * v for v in acc))
    if norm == 0:
        acc[0] = 1.0
        return acc
    return [v / norm for v in acc]


class FakeOllama:
    def __init__(self, dim: int = 1024, models: tuple[str, ...] = ("bge-m3:latest",)) -> None:
        self.dim = dim
        self.models = list(models)
        self.down = False
        self.slow_s = 0.0
        self.wrong_dim = False
        self.fail_n = 0
        self.embed_requests = 0
        self.tags_requests = 0
        self.inputs_total = 0
        self.inputs_by_hash: Counter[str] = Counter()
        self._lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def _send(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path != "/api/tags":
                    self._send(404, {})
                    return
                with owner._lock:
                    owner.tags_requests += 1
                if owner.down:
                    self._send(503, {"error": "down"})
                    return
                self._send(200, {"models": [{"name": m, "model": m} for m in owner.models]})

            def do_POST(self) -> None:
                if self.path != "/api/embed":
                    self._send(404, {})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                request = json.loads(self.rfile.read(length) or b"{}")
                inputs = request.get("input") or []
                if isinstance(inputs, str):
                    inputs = [inputs]
                with owner._lock:
                    owner.embed_requests += 1
                    failing = owner.fail_n > 0
                    if failing:
                        owner.fail_n -= 1
                if owner.slow_s:
                    time.sleep(owner.slow_s)
                if owner.down:
                    self._send(503, {"error": "down"})
                    return
                if failing:
                    self._send(500, {"error": "transient"})
                    return
                with owner._lock:
                    owner.inputs_total += len(inputs)
                    for text in inputs:
                        owner.inputs_by_hash[hashlib.sha256(text.encode()).hexdigest()] += 1
                dim = owner.dim + 1 if owner.wrong_dim else owner.dim
                self._send(
                    200,
                    {
                        "model": request.get("model", ""),
                        "embeddings": [vector(text, dim) for text in inputs],
                    },
                )

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._httpd.server_address[1]}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)
