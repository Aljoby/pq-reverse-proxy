"""Thread- and process-safe JSON-lines logs (one record per line, O_APPEND)."""
from __future__ import annotations

import json
import os
import threading
import time
from collections import Counter, deque
from pathlib import Path


class JsonlLog:
    def __init__(self, path: str | None, max_bytes: int = 64 * 1024 * 1024):
        self.path = Path(path) if path else None
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, rec: dict) -> None:
        if not self.path:
            return
        rec.setdefault("ts", time.time())
        line = (json.dumps(rec, separators=(",", ":"), default=str) + "\n").encode()
        with self._lock:
            try:
                if self.path.exists() and self.path.stat().st_size > self.max_bytes:
                    os.replace(self.path, self.path.with_suffix(self.path.suffix + ".1"))
            except OSError:
                pass
            # O_APPEND writes of < PIPE_BUF-ish size are atomic across processes on Linux
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)

    def tail(self, n: int = 100) -> list[dict]:
        if not self.path or not self.path.exists():
            return []
        dq: deque = deque(maxlen=n)
        with open(self.path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                dq.append(line)
        out = []
        for line in dq:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        return out


def summarise(records: list[dict]) -> dict:
    status = Counter(r.get("pqc_status", "unknown") for r in records)
    groups = Counter(r.get("group") or "none" for r in records)
    offers = Counter(r.get("client_offer", "unknown") for r in records)
    tot = sum(status.values()) or 1
    return {
        "sessions": sum(status.values()),
        "by_status": dict(status),
        "full_pqc_share": round(status.get("full_pqc", 0) / tot, 4),
        "by_group": dict(groups),
        "by_client_offer": dict(offers),
        "obsolete_kyber_clients": sum(1 for r in records if r.get("obsolete_kyber_offered")),
        "clienthellos_exceeding_one_1460B_segment": sum(1 for r in records if (r.get("clienthello_segments_at_1460") or 0) > 1),
        "resumed": sum(1 for r in records if r.get("resumed")),
        "by_enforcement_level": dict(Counter(r.get("enforcement_level") or "unknown" for r in records)),
    }
