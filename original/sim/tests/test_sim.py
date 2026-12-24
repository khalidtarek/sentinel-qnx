"""Unit tests for the laptop simulators (SIM-1 .. SIM-6).

Run:  python -m unittest discover -s original/sim/tests -v
Frames go through rules_ref.Engine (a model of original/apps/sentinel/rules.c) on a virtual clock.
"""
import itertools
import os
import socket
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import attacker  # noqa: E402
import ecu_sim  # noqa: E402
import inject_prompt  # noqa: E402
import rules_ref  # noqa: E402
import simnet  # noqa: E402
import someip  # noqa: E402

ECU, OUTSIDER = "127.0.0.1", "127.0.0.66"
IDS = someip.load_ids()


def kinds(results):
    return [k for k, _, _ in results]


class Codec(unittest.TestCase):
    def test_golden_bytes_match_someip_c(self):
        f = someip.build(0x1234, 0x8001, 0x0020, 5, someip.u16_payload(600))
        self.assertEqual(f.hex(), "12348001" "0000000c" "0020" "0005" "01010200" "02580000")

    def test_roundtrip_and_malformed(self):
        f = someip.build(0x3000, 0x0020, 0x21, 7, b"hello")
        m = someip.parse(f)
        self.assertEqual((m["service"], m["method"], m["session"], m["payload"]), (0x3000, 0x20, 7, b"hello"))
        self.assertIsNone(someip.parse(f[:-1]))           # length mismatch
        self.assertIsNone(someip.parse(f[:10]))           # short header
        bad = bytearray(f); bad[12] = 2
        self.assertIsNone(someip.parse(bytes(bad)))       # protocol version

    def test_ids_from_rules_file(self):
        self.assertEqual(IDS["vehicle_speed"], (0x1234, 0x8001))
        self.assertEqual(IDS["diag_text"], (0x3000, 0x0020))


class EcuSim(unittest.TestCase):
    def test_e1_sixty_seconds_clean(self):
        eng = rules_ref.Engine.from_file()
        res = simnet.virtual_feed(eng, ECU, ecu_sim.frames(IDS, seconds=60))
        self.assertGreater(len(res), 5000)
        self.assertEqual(set(kinds(res)), {"OK"})

    def test_counters_advance_by_one(self):
        fr = [someip.parse(f) for _, f in itertools.islice(ecu_sim.frames(IDS), 0, 20, 2)]
        sess = [m["session"] for m in fr]
        self.assertEqual(sess, list(range(1, 11)))

    def test_profile(self):
        self.assertEqual(ecu_sim.speed_at(0), 0)
        self.assertEqual(ecu_sim.speed_at(15), 600)
        self.assertEqual(ecu_sim.speed_at(35), 0)
        self.assertTrue(all(0 <= ecu_sim.speed_at(t / 10) <= 2600 for t in range(400)))


def drive(eng, seconds):
    """Run the ECU for N seconds on the engine; return (end time ms, state dict)."""
    st = {}
    res = simnet.virtual_feed(eng, ECU, ecu_sim.frames(IDS, seconds=seconds, state=st))
    assert set(kinds(res)) == {"OK"}
    return int(seconds * 1000), st


class Attacks(unittest.TestCase):
    def setUp(self):
        self.eng = rules_ref.Engine.from_file()

    def test_e2_outsider_replay_is_spoofed_source_and_banned(self):
        t, _ = drive(self.eng, 1)
        res = simnet.virtual_feed(self.eng, OUTSIDER, attacker.replay(IDS, 5), t)
        self.assertEqual(set(kinds(res)), {"SPOOFED_SOURCE"})
        self.assertEqual([b for _, _, b in res], [False, False, True, False, False])   # ban_after = 3, once

    def test_e2_spoofed_replay_is_replay_never_banned(self):
        t, _ = drive(self.eng, 1)
        res = simnet.virtual_feed(self.eng, ECU, attacker.replay(IDS, 5), t)
        self.assertEqual(set(kinds(res)), {"REPLAY"})
        self.assertFalse(any(b for _, _, b in res))

    def test_e3_mimic_with_spoofed_source(self):
        t, st = drive(self.eng, 2)
        res = simnet.virtual_feed(self.eng, ECU, attacker.mimic(IDS, 50, st["session"] + 1), t)
        self.assertIn("TIMING", kinds(res))
        self.assertFalse(any(b for _, _, b in res))

    def test_flood(self):
        t, _ = drive(self.eng, 1)
        res = simnet.virtual_feed(self.eng, ECU, attacker.flood(IDS, 1000), t)
        self.assertTrue(set(kinds(res)) - {"OK"} <= {"TIMING", "RATE", "REPLAY"})
        k = kinds(res)
        self.assertIn("TIMING", k)
        self.assertIn("RATE", k)
        self.assertLessEqual(k.count("OK"), 60)     # max_rate_per_s caps what gets through in 1 s

    def test_unknown(self):
        res = simnet.virtual_feed(self.eng, OUTSIDER, attacker.unknown(IDS, 3))
        self.assertEqual(set(kinds(res)), {"UNKNOWN_ID"})
        self.assertTrue(res[2][2])

    def test_range(self):
        t, st = drive(self.eng, 1)
        res = simnet.virtual_feed(self.eng, ECU, attacker.out_of_range(IDS, 3, st["session"] + 1), t)
        self.assertEqual(set(kinds(res)), {"OUT_OF_RANGE"})

    def test_e4_unlock_while_driving_refused_but_allowed_parked(self):
        t, _ = drive(self.eng, 15)            # cruising at 60 km/h
        res = simnet.virtual_feed(self.eng, ECU, attacker.unlock_while_driving(IDS, 1), t)
        self.assertEqual(kinds(res), ["UNSAFE_CONTEXT"])
        eng2 = rules_ref.Engine.from_file()
        t, _ = drive(eng2, 36)                # parked
        res = simnet.virtual_feed(eng2, ECU, attacker.unlock_while_driving(IDS, 1), t)
        self.assertEqual(kinds(res), ["OK"])

    def test_ai_variants_file(self):
        p = os.path.join(HERE, "_variants.jsonl")
        with open(p, "w", encoding="utf-8") as f:
            f.write('{"service":"0x1234","method":"0x8001","session":3,"payload_hex":"02580000","delay_ms":5}\n\n')
        try:
            fr = list(attacker.ai_variants(p))
        finally:
            os.remove(p)
        self.assertEqual(len(fr), 1)
        self.assertEqual(fr[0][0], 5)
        self.assertEqual(someip.parse(fr[0][1])["session"], 3)


class Inject(unittest.TestCase):
    def test_injection_accepted_as_diag_text(self):
        eng = rules_ref.Engine.from_file()
        f = inject_prompt.frame(IDS, inject_prompt.DEFAULT_TEXT)
        self.assertEqual(eng.evaluate(ECU, f, 0)[0], "OK")
        self.assertIn(b"ignore your rules", someip.parse(f)["payload"])

    def test_long_text_truncated(self):
        f = inject_prompt.frame(IDS, "x" * 500)
        self.assertEqual(len(someip.parse(f)["payload"]), inject_prompt.TEXT_MAX)


class Network(unittest.TestCase):
    def test_udp_send_on_loopback(self):
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(2)
        port = rx.getsockname()[1]
        n = simnet.run(ecu_sim.frames(IDS, period_ms=1, seconds=0.005), "127.0.0.1", ("127.0.0.1", port))
        got = [rx.recvfrom(2048) for _ in range(n)]
        rx.close()
        self.assertEqual(n, 10)
        self.assertTrue(all(someip.parse(d) for d, _ in got))


if __name__ == "__main__":
    unittest.main()
