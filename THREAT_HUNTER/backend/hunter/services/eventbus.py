"""In-process publish/subscribe used for Server-Sent Events (single backend process)."""
import json
import queue
import threading


class EventBus:
    def __init__(self):
        self._subs, self._lock = set(), threading.Lock()

    def subscribe(self):
        q = queue.Queue(maxsize=500)
        with self._lock:
            self._subs.add(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            self._subs.discard(q)

    def publish(self, event_type, data):
        msg = {"type": event_type, "data": data}
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(msg)
            except queue.Full:                     # slow consumer: drop its oldest event, never block the producer
                try:
                    q.get_nowait(); q.put_nowait(msg)
                except queue.Empty:
                    pass

    @staticmethod
    def format_sse(msg):
        return f"event: {msg['type']}\ndata: {json.dumps(msg['data'], default=str)}\n\n"


bus = EventBus()
