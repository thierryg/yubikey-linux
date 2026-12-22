# SPDX-License-Identifier: MIT
"""End-to-end test of ahsm-sim through the vpcd protocol.

A tiny vpcd stand-in (TCP server) accepts the simulator connection, asks for
the ATR and sends real APDUs, exactly as pcscd's vpcd driver would.

Run: python3 -B -m pytest -p no:cacheprovider tests/sim
(needs the host build: make build)
"""
from __future__ import annotations

import os
import socket
import struct
import subprocess
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SIM = Path(os.environ.get("AHSM_SIM", REPO / "build" / "ahsm-sim"))


def _frame(payload: bytes) -> bytes:
    return struct.pack(">H", len(payload)) + payload


def _recv_frame(conn: socket.socket) -> bytes:
    def exact(n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("simulator closed the connection")
            buf += chunk
        return buf

    (n,) = struct.unpack(">H", exact(2))
    return exact(n)


@pytest.fixture()
def card():
    if not SIM.exists():
        pytest.skip(f"{SIM} not built (make build)")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(10)
    port = srv.getsockname()[1]
    with tempfile.TemporaryDirectory() as state:
        proc = subprocess.Popen([str(SIM), "--no-uhid", "--touch", "auto", "--state", state,
                                 "--vpcd", f"127.0.0.1:{port}"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            conn, _ = srv.accept()
            conn.settimeout(20)

            def transmit(apdu: bytes) -> tuple[bytes, int]:
                data = b""
                while True:
                    conn.sendall(_frame(apdu))
                    r = _recv_frame(conn)
                    data += r[:-2]
                    sw = r[-2] << 8 | r[-1]
                    if sw >> 8 != 0x61:
                        return data, sw
                    apdu = bytes([0x00, 0xC0, 0x00, 0x00, 0x00])

            conn.sendall(_frame(b"\x01"))  # power on (no answer)
            conn.sendall(_frame(b"\x04"))  # get ATR
            atr = _recv_frame(conn)
            yield transmit, atr
            conn.close()
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            srv.close()


def select(aid: str) -> bytes:
    a = bytes.fromhex(aid)
    return bytes([0x00, 0xA4, 0x04, 0x00, len(a)]) + a


def test_atr_is_t1_and_not_yubico(card):
    _, atr = card
    assert atr[0] == 0x3B
    assert b"Yubi" not in atr


def test_all_card_applications_answer(card):
    transmit, _ = card
    for aid in ("A000000527471117", "A0000005272101", "A000000308", "D27600012401", "A0000005272001"):
        _, sw = transmit(select(aid))
        assert sw == 0x9000, aid


def test_oath_put_and_calculate_rfc4226(card):
    transmit, _ = card
    assert transmit(select("A0000005272101"))[1] == 0x9000
    name = b"test"
    secret = b"12345678901234567890"  # RFC 4226 appendix D
    # PUT: name 71, key 73 (type HOTP 0x10 | SHA1 0x01, 6 digits).
    body = bytes([0x71, len(name)]) + name + bytes([0x73, 2 + len(secret), 0x11, 6]) + secret
    assert transmit(bytes([0x00, 0x01, 0x00, 0x00, len(body)]) + body)[1] == 0x9000
    # CALCULATE (truncated) for HOTP: counter 0 -> 755224.
    body = bytes([0x71, len(name)]) + name + bytes([0x74, 0x00])
    data, sw = transmit(bytes([0x00, 0xA2, 0x00, 0x01, len(body)]) + body)
    assert sw == 0x9000
    assert data[0] == 0x76 and data[2] == 6
    assert int.from_bytes(data[3:7], "big") % 10**6 == 755224


def test_piv_serial_matches_management(card):
    transmit, _ = card
    assert transmit(select("A000000308"))[1] == 0x9000
    serial, sw = transmit(bytes([0x00, 0xF8, 0x00, 0x00, 0x00]))
    assert sw == 0x9000 and len(serial) == 4
    assert transmit(select("A000000527471117"))[1] == 0x9000
    info, sw = transmit(bytes([0x00, 0x1D, 0x00, 0x00, 0x00]))
    assert sw == 0x9000
    # Device info TLV: length byte then tag 02 (serial).
    tlv = info[1:]
    i = 0
    found = None
    while i < len(tlv):
        tag, ln = tlv[i], tlv[i + 1]
        if tag == 0x02:
            found = tlv[i + 2:i + 2 + ln]
        i += 2 + ln
    assert found == serial
