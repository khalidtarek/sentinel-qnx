"""SOME/IP codec for the laptop simulators.

Byte-identical to original/apps/sentinel/someip.c: 16-byte header, protocol version 1,
interface version 1, return code 0, length = 8 + payload length.
Service/method IDs come from original/config/sentinel-rules.json (one source of truth).
"""
import json
import os
import struct

HDR = 16
REQUEST, REQUEST_NO_RETURN, NOTIFICATION, RESPONSE = 0x00, 0x01, 0x02, 0x80
DEFAULT_PORT = 30509

CLIENT_ECU, CLIENT_DIAG, CLIENT_ATTACKER = 0x0020, 0x0021, 0x0066

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_RULES = os.path.join(_ROOT, "config", "sentinel-rules.json")


def build(service, method, client, session, payload=b"", msg_type=NOTIFICATION):
    """Return one SOME/IP frame as bytes."""
    if not (0 <= service <= 0xFFFF and 0 <= method <= 0xFFFF):
        raise ValueError("service/method must be 16-bit")
    return struct.pack(">HHIHHBBBB", service, method, 8 + len(payload), client,
                       session & 0xFFFF, 1, 1, msg_type, 0) + bytes(payload)


def parse(frame):
    """Parse a frame; returns a dict or None if malformed (same rules as someip_parse)."""
    if len(frame) < HDR:
        return None
    service, method, length, client, session, proto, iface, mtype, rc = struct.unpack(">HHIHHBBBB", frame[:HDR])
    if proto != 1 or length < 8 or length + 8 != len(frame):
        return None
    return dict(service=service, method=method, length=length, client=client, session=session,
                proto=proto, iface=iface, type=mtype, rc=rc, payload=frame[HDR:])


def u16_payload(value, total_len=4):
    """Big-endian u16 value at offset 0, zero padded to total_len."""
    return struct.pack(">H", value & 0xFFFF) + b"\x00" * (total_len - 2)


def load_ids(path=DEFAULT_RULES):
    """Map rule name -> (service, method) from the IDS rules file."""
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    return {r["name"]: (int(str(r["service"]), 0), int(str(r["method"]), 0)) for r in cfg["rules"]}


def parse_hostport(s, default_port=DEFAULT_PORT):
    host, _, port = s.partition(":")
    return host, int(port) if port else default_port
