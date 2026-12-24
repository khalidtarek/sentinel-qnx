"""Reference model of original/apps/sentinel/rules.c (test oracle only, never on the vehicle).

Same checks in the same order, same verdict kinds, same offender/ban logic.
If this and the C engine ever disagree, the C engine is the spec: fix this file.
"""
import json
import socket
import struct

import someip


def _num(v, default):
    if v is None:
        return default
    return int(v, 0) if isinstance(v, str) else int(v)


def ip2int(s):
    return struct.unpack(">I", socket.inet_aton(s))[0]


class Rule:
    def __init__(self, d, earlier):
        self.name = d["name"]
        self.service = _num(d.get("service"), 0)
        self.method = _num(d.get("method"), 0)
        self.sources = [ip2int(s) for s in d.get("sources", [])][:4]
        self.payload_len = _num(d.get("payload_len"), -1)
        self.freshness = d.get("freshness") == "session"
        self.min_interval_ms = _num(d.get("min_interval_ms"), 0)
        self.max_rate_per_s = _num(d.get("max_rate_per_s"), 0)
        rg = d.get("range")
        self.range = (_num(rg.get("offset"), 0), _num(rg.get("bytes"), 2), _num(rg.get("min"), 0),
                      _num(rg.get("max"), 0)) if rg else None
        self.is_text = d.get("text") is True
        self.deny_signal, self.deny_gt = None, 0
        if "deny_if" in d:
            names = [r.name for r in earlier]
            sig = d["deny_if"].get("signal")
            if sig not in names:
                raise ValueError(f"rule {self.name}: interlock signal must be defined earlier")
            self.deny_signal, self.deny_gt = names.index(sig), _num(d["deny_if"].get("gt"), 0)
        self.seen = False
        self.last_session = self.last_ms = self.last_value = 0
        self.win_start = self.win_count = 0


class Engine:
    def __init__(self, cfg):
        resp = cfg.get("response", {})
        self.ban_after = _num(resp.get("ban_after"), 3)
        self.rules = []
        for d in cfg["rules"]:
            self.rules.append(Rule(d, self.rules))
        self.offenders = {}   # ip -> [count, banned]

    @classmethod
    def from_file(cls, path=someip.DEFAULT_RULES):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    def _protected(self, ip):
        return any(ip in r.sources for r in self.rules)

    def evaluate(self, src_ip, frame, now_ms):
        """Return (kind, rule_name, request_ban). kind == 'OK' means accepted."""
        src = ip2int(src_ip) if isinstance(src_ip, str) else src_ip
        kind, r = self._check(src, frame, now_ms)
        ban = False
        if kind != "OK" and not self._protected(src):
            ent = self.offenders.setdefault(src, [0, False])
            ent[0] += 1
            if ent[0] >= self.ban_after and not ent[1]:
                ent[1] = ban = True
        return kind, (r.name if r else "-"), ban

    def _check(self, src, frame, now):
        m = someip.parse(frame)
        if m is None:
            return "MALFORMED", None
        r = next((x for x in self.rules if x.service == m["service"] and x.method == m["method"]), None)
        if r is None:
            return "UNKNOWN_ID", None
        p = m["payload"]
        if r.sources and src not in r.sources:
            return "SPOOFED_SOURCE", r
        if r.payload_len >= 0 and len(p) != r.payload_len:
            return "BAD_LENGTH", r
        if r.freshness and r.seen:
            d = (m["session"] - r.last_session) & 0xFFFF
            if d == 0 or d > 1000:
                return "REPLAY", r
        if r.min_interval_ms and r.seen and now - r.last_ms < r.min_interval_ms:
            return "TIMING", r
        if r.max_rate_per_s:
            if now - r.win_start >= 1000:
                r.win_start, r.win_count = now, 0
            r.win_count += 1
            if r.win_count > r.max_rate_per_s:
                return "RATE", r
        val = 0
        if r.range:
            off, nb, lo, hi = r.range
            if off + nb > len(p):
                return "BAD_LENGTH", r
            val = int.from_bytes(p[off:off + nb], "big")
            if not lo <= val <= hi:
                return "OUT_OF_RANGE", r
        if r.deny_signal is not None:
            s = self.rules[r.deny_signal]
            if not s.seen or s.last_value > r.deny_gt:
                return "UNSAFE_CONTEXT", r
        r.seen, r.last_session, r.last_ms, r.last_value = True, m["session"], now, val
        return "OK", r
