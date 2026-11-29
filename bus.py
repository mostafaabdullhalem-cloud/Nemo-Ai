"""In-process event bus feeding Server-Sent Events to dashboards (Windows/Web/Android PWA)."""
from __future__ import annotations
import queue, threading, json, time

_subs: list[queue.Queue] = []
_lock = threading.Lock()


def subscribe() -> queue.Queue:
    q: queue.Queue = queue.Queue(maxsize=200)
    with _lock:
        _subs.append(q)
    return q


def unsubscribe(q) -> None:
    with _lock:
        if q in _subs:
            _subs.remove(q)


def publish(kind: str, data: dict | None = None) -> None:
    msg = {'type': kind, 'data': data or {}, 'ts': time.time()}
    with _lock:
        targets = list(_subs)
    for q in targets:
        try:
            q.put_nowait(msg)
        except queue.Full:
            pass


def sse_stream(q):
    try:
        yield 'retry: 3000\n\n'
        while True:
            try:
                msg = q.get(timeout=15)
                yield f'data: {json.dumps(msg, ensure_ascii=False)}\n\n'
            except queue.Empty:
                yield ': keep-alive\n\n'
    finally:
        unsubscribe(q)
