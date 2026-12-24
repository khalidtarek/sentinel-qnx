#!/usr/bin/env python3
"""Legit body/chassis ECU on the simulated SOME/IP bus (requirement SIM-1).

  ecu_sim.py --src 10.0.0.20 --dst 10.0.0.2[:30509] [--period-ms 20] [--seconds 60] [--start-session N]
             [--state-file /tmp/ecu_state.json] [--record frames.jsonl]

Sends vehicle_speed and brake_pressure every period with session counters that
advance by 1, following a repeating drive profile: accelerate to 60 km/h, cruise,
brake to a stop, stand still.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import someip  # noqa: E402
import simnet  # noqa: E402

PROFILE_S = 40.0     # one drive cycle


def speed_at(t):
    """Speed in 0.1 km/h at time t (s) in the drive cycle."""
    t = t % PROFILE_S
    if t < 10:
        return int(600 * t / 10)               # accelerate 0 -> 60 km/h
    if t < 25:
        return 600                             # cruise
    if t < 32:
        return int(600 * (32 - t) / 7)         # brake to stop
    return 0                                   # parked (door unlock allowed)


def brake_at(t):
    """Brake pressure in 0.1 bar."""
    t = t % PROFILE_S
    return 350 if 25 <= t < 32 else 0


def frames(ids, period_ms=20, seconds=None, start_session=1, state=None):
    """Yield (delay_ms, frame). `state` (dict) is updated with the last counters."""
    svc_s, m_s = ids["vehicle_speed"]
    svc_b, m_b = ids["brake_pressure"]
    sess = start_session
    t_ms = 0
    first = True
    while seconds is None or t_ms < seconds * 1000:
        t = t_ms / 1000.0
        v = speed_at(t)
        if state is not None:
            state.update(session=sess, speed=v, t=t)
        yield (0 if first else period_ms,
               someip.build(svc_s, m_s, someip.CLIENT_ECU, sess, someip.u16_payload(v)))
        yield (0, someip.build(svc_b, m_b, someip.CLIENT_ECU, sess, someip.u16_payload(brake_at(t))))
        first = False
        sess = (sess + 1) & 0xFFFF or 1
        t_ms += period_ms


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", default="", help="source IP to bind (ECU address, e.g. 10.0.0.20)")
    ap.add_argument("--dst", default="127.0.0.1", help="vehicle host[:port]")
    ap.add_argument("--period-ms", type=int, default=20)
    ap.add_argument("--start-session", type=int, default=1, help="first session counter (continue after an earlier run; sentineld rejects counters that go backwards)")
    ap.add_argument("--seconds", type=float, default=None, help="stop after N seconds (default: forever)")
    ap.add_argument("--rules", default=someip.DEFAULT_RULES)
    ap.add_argument("--state-file", help="write last counters here 10x per second (used by attacker --mode mimic)")
    ap.add_argument("--record", help="append every frame as JSON lines (for attacker --from-capture)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)

    ids = someip.load_ids(a.rules)
    state = {}
    gen = frames(ids, a.period_ms, a.seconds, start_session=a.start_session, state=state)
    rec = open(a.record, "a", encoding="utf-8") if a.record else None

    def tap():
        last_dump = -1
        for d, f in gen:
            yield d, f          # sent; `state` describes the step on the wire
            if rec:
                rec.write(json.dumps({"payload_hex": f.hex()}) + "\n")
            if a.state_file and int(state["t"] * 10) != last_dump:
                last_dump = int(state["t"] * 10)      # 10x per second
                tmp = a.state_file + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(state, fh)
                os.replace(tmp, a.state_file)

    print(f"ecu_sim: {a.src or 'any'} -> {a.dst}, period {a.period_ms} ms", file=sys.stderr)
    n = simnet.run(tap(), a.src, someip.parse_hostport(a.dst), a.verbose)
    if rec:
        rec.close()
    print(f"ecu_sim: sent {n} frames", file=sys.stderr)


if __name__ == "__main__":
    main()
