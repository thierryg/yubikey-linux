"""In-process publish/subscribe bus (Observer pattern).

Producers (device monitor, transactions) publish :class:`Event` objects on a
topic; consumers (GUI, tray, API long-poll, logger) subscribe without knowing
the producers. Handlers run synchronously in the publisher's thread; a GUI
subscriber must marshal to its own thread (the Qt front end uses a queued
signal).
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List

log = logging.getLogger(__name__)

#: Topics published by the package.
DEVICE_ADDED = "device.added"
DEVICE_REMOVED = "device.removed"
DEVICES_REFRESHED = "devices.refreshed"
TRANSACTION_APPLIED = "transaction.applied"
TRANSACTION_ROLLED_BACK = "transaction.rolled_back"
HEALTH_CHANGED = "health.changed"
ANY = "*"

Handler = Callable[["Event"], None]


@dataclass(frozen=True)
class Event:
    """A notification: ``topic`` plus an arbitrary ``payload``."""

    topic: str
    payload: Dict[str, Any] = field(default_factory=dict)


class EventBus:
    """Thread-safe topic-based event bus."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._handlers: Dict[str, List[Handler]] = {}

    def subscribe(self, topic: str, handler: Handler) -> Callable[[], None]:
        """Register ``handler`` for ``topic`` (``"*"`` = every topic).

        :returns: a function that removes the subscription.
        """
        with self._lock:
            self._handlers.setdefault(topic, []).append(handler)

        def unsubscribe() -> None:
            with self._lock:
                try:
                    self._handlers.get(topic, []).remove(handler)
                except ValueError:
                    pass
        return unsubscribe

    def publish(self, topic: str, **payload: Any) -> Event:
        """Deliver an event to every subscriber of ``topic`` and of ``"*"``.

        A failing handler is logged and never prevents delivery to the others.
        """
        event = Event(topic, dict(payload))
        with self._lock:
            handlers = list(self._handlers.get(topic, [])) + list(self._handlers.get(ANY, []))
        for handler in handlers:
            try:
                handler(event)
            except Exception:  # noqa: BLE001 - isolation of subscribers is the point
                log.exception("event handler failed for %s", topic)
        return event

    def subscriber_count(self, topic: str) -> int:
        """Number of handlers registered for exactly ``topic``."""
        with self._lock:
            return len(self._handlers.get(topic, []))
