"""Tiny in-process pub/sub used to push live updates to browsers via Server-Sent Events."""

from __future__ import annotations

import json
import queue
import threading
from typing import Iterator, List


class EventBus:
    def __init__(self) -> None:
        self._subscribers: List[queue.Queue] = []
        self._lock = threading.Lock()

    def publish(self, kind: str, data: dict) -> None:
        message = f"event: {kind}\ndata: {json.dumps(data, default=str)}\n\n"
        with self._lock:
            subscribers = list(self._subscribers)
        for q in subscribers:
            try:
                q.put_nowait(message)
            except queue.Full:  # a stalled browser must not block monitoring
                pass

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def stream(self, heartbeat: float = 15.0) -> Iterator[str]:
        q: queue.Queue = queue.Queue(maxsize=200)
        with self._lock:
            self._subscribers.append(q)
        try:
            yield "retry: 3000\n\n"
            while True:
                try:
                    yield q.get(timeout=heartbeat)
                except queue.Empty:
                    yield ": keep-alive\n\n"
        finally:
            with self._lock:
                self._subscribers.remove(q)
