"""Tests for yubikey_linux.core.events."""

import threading

import pytest

from yubikey_linux.core import events as ev
from yubikey_linux.core.events import ANY, Event, EventBus


def test_topics_constants():
    assert ev.DEVICE_ADDED == "device.added" and ev.DEVICE_REMOVED == "device.removed"
    assert ANY == "*"


def test_event_is_frozen():
    e = Event("t", {"a": 1})
    with pytest.raises(Exception):
        e.topic = "x"


def test_publish_to_topic_subscribers():
    bus, got = EventBus(), []
    bus.subscribe("a", got.append)
    e = bus.publish("a", x=1)
    assert got == [e] and e.payload == {"x": 1} and e.topic == "a"


def test_other_topic_not_delivered():
    bus, got = EventBus(), []
    bus.subscribe("a", got.append)
    bus.publish("b")
    assert got == []


def test_wildcard_receives_all_after_specific():
    bus, order = EventBus(), []
    bus.subscribe(ANY, lambda e: order.append(("any", e.topic)))
    bus.subscribe("a", lambda e: order.append(("a", e.topic)))
    bus.publish("a")
    bus.publish("b")
    assert order == [("a", "a"), ("any", "a"), ("any", "b")]


def test_unsubscribe_and_idempotent():
    bus, got = EventBus(), []
    unsub = bus.subscribe("a", got.append)
    assert bus.subscriber_count("a") == 1
    unsub()
    unsub()
    bus.publish("a")
    assert got == [] and bus.subscriber_count("a") == 0


def test_failing_handler_isolated(caplog):
    bus, got = EventBus(), []

    def bad(e):
        raise RuntimeError("boom")
    bus.subscribe("a", bad)
    bus.subscribe("a", got.append)
    bus.publish("a")
    assert len(got) == 1 and "event handler failed" in caplog.text


def test_subscriber_count_exact_topic_only():
    bus = EventBus()
    bus.subscribe(ANY, lambda e: None)
    assert bus.subscriber_count("a") == 0 and bus.subscriber_count(ANY) == 1


def test_handler_may_unsubscribe_during_publish():
    bus, got = EventBus(), []
    holder = {}

    def once(e):
        got.append(e)
        holder["u"]()
    holder["u"] = bus.subscribe("a", once)
    bus.publish("a")
    bus.publish("a")
    assert len(got) == 1


def test_payload_is_copied():
    bus = EventBus()
    d = {"k": 1}
    e = bus.publish("a", **d)
    d["k"] = 2
    assert e.payload == {"k": 1}


def test_thread_safety():
    bus, got, lock = EventBus(), [], threading.Lock()

    def h(e):
        with lock:
            got.append(e)
    bus.subscribe("a", h)
    threads = [threading.Thread(target=lambda: [bus.publish("a") for _ in range(50)]) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(got) == 200
