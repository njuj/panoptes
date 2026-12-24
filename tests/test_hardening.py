"""Hostile captures, logs and DNS packets, the trap under load, false positives, and the evidence behind alerts.

Every input here is synthetic and built in memory; nothing talks to the network (the trap's upstream is replaced)."""

import contextlib
import io
import json
import random
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unicodedata
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import simulate as S  # noqa: E402
from make_tls_capture import tcp  # noqa: E402
from panoptes import cli as cli_mod, domains as D, sources, trap as trap_mod, wire  # noqa: E402
from panoptes.engine import Conn, Dns, Engine  # noqa: E402
from panoptes.trap import Policy, Trap  # noqa: E402

ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}
SHB = struct.pack("<II", 0x0A0D0D0A, 28) + b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1) + struct.pack("<I", 28)
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
MAL = r"C:\Users\victim\AppData\Local\Temp\svch0st.exe"


def pcap(frames) -> bytes:
    head = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return head + b"".join(struct.pack("<IIII", 1, 0, len(f), len(f)) + f for f in frames)


def block(btype: int, body: bytes) -> bytes:
    return struct.pack("<II", btype, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))


def epb(frame: bytes, hi: int = 0, lo: int = 0) -> bytes:
    return block(6, struct.pack("<IIIII", 0, hi, lo, len(frame), len(frame)) + frame + b"\0" * (-len(frame) % 4))


def cli(*args):
    return subprocess.run([sys.executable, "-m", "panoptes", *args], cwd=ROOT, env=ENV, capture_output=True,
                          text=True, encoding="utf-8", timeout=120)


class Files(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)

    def file(self, name, data):
        p = self.dir / name
        p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return p

    def read(self, p):
        notes = []
        return list(sources.read(p, notes)), notes


class ExitCodes(Files):
    def test_an_argument_argparse_quotes_back_is_escaped(self):
        # argparse repeats an unknown option in its error, and a file name can start with "-"
        bad = "--x\x1b]0;pwn\x07\u202e"
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            cli_mod.build_parser().parse_args(["analyze", "x", bad])
        self.assertEqual(e.exception.code, 2)
        self.assertIn("unrecognized arguments: --x\\x1b]0;pwn\\x07\\u202e", err.getvalue())
        for raw in "\x1b\x07\u202e":
            self.assertNotIn(raw, err.getvalue())

    def test_exit_codes_as_the_readme_says(self):
        names = self.file("names.txt", "kira-lab-c2.duckdns.org\n")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_mod.main(["analyze", "--json", "--no-color", str(names), str(self.dir / "nope.pcap")])
        self.assertEqual(code, 2)                                   # one file could not be read
        self.assertIn('"rule": "dynamic-dns"', out.getvalue())     # the other's alerts are still printed
        self.assertIn("nope.pcap", err.getvalue())

    def test_json_alerts_name_the_file_they_came_from(self):
        # an alert line from analyze said nothing of which input raised it; "source" is additive
        a = self.file("a.txt", "kira-lab-c2.duckdns.org\n")
        b = self.file("b.txt", "pool.supportxmr.com\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli_mod.main(["analyze", "--json", "--no-color", "--min-severity", "info", str(a), str(b)])
        alerts = [json.loads(l) for l in out.getvalue().splitlines() if l.startswith("{")]
        by_rule = {x["rule"]: x for x in alerts}
        self.assertEqual(by_rule["dynamic-dns"]["source"], str(a))
        self.assertTrue(any(x["source"] == str(b) for x in alerts), alerts)
        self.assertTrue(all(x["schema_version"] == 2 for x in alerts))


class Captures(Files):
    def test_damaged_interface_blocks_are_skipped(self):
        dns = S.udp("10.0.0.1", 5000, "10.0.0.2", 53, wire.query("victim.duckdns.org"))
        cut_option = struct.pack("<HHI", 1, 0, 0) + struct.pack("<HH", 9, 1)          # if_tsresol without its value
        for name, idb, read in (("empty", block(1, b""), []), ("cut option", block(1, cut_option), ["victim.duckdns.org"])):
            with self.subTest(name):
                p = self.file("c.pcapng", SHB + idb + block(1, struct.pack("<HHI", 1, 0, 0)) + epb(dns))
                evs, _ = self.read(p)                  # the packet is on interface 0, the damaged one
                self.assertEqual([e.name for e in evs], read)

    def test_packets_that_cannot_be_read_are_noted(self):
        # before, each of these packets was dropped or cut short without a word
        dns = S.udp("10.0.0.1", 5000, "10.0.0.2", 53, wire.query("victim.duckdns.org"))
        idb, good = block(1, struct.pack("<HHI", 1, 0, 0)), epb(dns)
        cases = {"an interface the capture does not describe": SHB + good,
                 "more bytes than their block holds":
                     SHB + idb + block(6, struct.pack("<IIIII", 0, 0, 0, len(dns) + 64, len(dns)) + dns + b"\0" * (-len(dns) % 4)),
                 "a length that differs from their header": SHB + idb + good[:-4] + struct.pack("<I", len(good) + 4),
                 "link type 147 not read": SHB + block(1, struct.pack("<HHI", 147, 0, 0)) + good}
        for words, data in cases.items():
            with self.subTest(words):
                _, notes = self.read(self.file("n.pcapng", data))
                self.assertTrue(any(words in n for n in notes), notes)
        # a timestamp resolution whose option runs past its block: before, read anyway (here: seconds, not microseconds)
        bad_res = block(1, struct.pack("<HHI", 1, 0, 0) + struct.pack("<HH", 9, 0xFFFF) + bytes(4))
        evs, notes = self.read(self.file("o.pcapng", SHB + bad_res + epb(dns, 0, 5_000_000)))
        self.assertTrue(any("an option that runs past their block" in n for n in notes), notes)
        self.assertEqual({e.ts for e in evs}, {5.0})
        pc = bytearray(S.pcap([(1.0, dns)]))
        struct.pack_into("<I", pc, 20, 147)
        _, notes = self.read(self.file("n.pcap", bytes(pc)))
        self.assertIn("1 packets of link type 147 not read", " ".join(notes))
        _, notes = self.read(self.file("e.pcap", b""))
        self.assertEqual(notes, ["the file is empty"])

    def test_binary_data_that_is_no_capture_is_an_error_not_a_list_of_names(self):
        # before, a capture with a damaged magic number (or any binary file) was read as one name per line:
        # random bytes gave "lookups" and even alerts, and the run looked successful
        rnd = random.Random(36)
        for name, data in (("zeroed magic", b"\0\0\0\0" + S.pcap(S.lookup_frames(1.0, "victim.duckdns.org", "8.8.8.8", 1))[4:]),
                           ("random", bytes(rnd.randrange(256) for _ in range(65536)))):
            with self.subTest(name):
                p = self.file("x.pcap", data)
                with self.assertRaises(sources.SourceError):
                    list(sources.read(p, []))
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli_mod.main(["analyze", str(p), "--json", "--no-color"])
                self.assertEqual(code, 2)
                self.assertIn("binary data", err.getvalue())
                self.assertNotIn('"rule"', out.getvalue())          # no alert from the bytes

    def test_packets_dropped_for_other_damage_are_noted_too(self):
        # e3-ci review of unit 03: these were still dropped without a word
        dns = S.udp("10.0.0.1", 5000, "10.0.0.2", 53, wire.query("victim.duckdns.org"))
        idb, short_idb = block(1, struct.pack("<HHI", 1, 0, 0)), block(1, b"\1\0")
        cases = {"an interface whose description is damaged": SHB + short_idb + epb(dns),
                 "too short to hold a packet header": SHB + idb + block(6, bytes(12)),
                 "simple packet, no interface": SHB + block(3, struct.pack("<I", len(dns)) + dns)}
        for words, data in cases.items():
            with self.subTest(words):
                evs, notes = self.read(self.file("n.pcapng", data))
                self.assertEqual(evs, [])
                want = "interface the capture does not describe" if "simple" in words else words
                self.assertTrue(any(want in n for n in notes), notes)
        # the obsolete Packet Block (type 2) is read: 16-bit interface, then the EPB's fields
        old = block(2, struct.pack("<HHIIII", 0, 0, 0, 7_000_000, len(dns), len(dns)) + dns + b"\0" * (-len(dns) % 4))
        evs, notes = self.read(self.file("o.pcapng", SHB + idb + old))
        self.assertEqual(([e.name for e in evs], [e.ts for e in evs], notes), (["victim.duckdns.org"], [7.0], []))
        # lines that are not Zeek lines (no #fields line before them) are said, not dropped
        evs, notes = self.read(self.file("z.log", b"junk\x01 #fields\tts\tquery\nmore junk\n"))
        self.assertEqual(evs, [])
        self.assertTrue(any("2 lines come before any #fields line" in n for n in notes), notes)

    def test_a_nul_byte_in_a_zeek_log_or_saved_events_does_not_refuse_the_file(self):
        # the binary-data check guards only the list of names: with it first, these whole files were refused
        zeek = b"#separator \\x09\n#fields\tts\tquery\n1.0\tbad\0.duckdns.org\n2.0\tvictim.duckdns.org\n"
        saved = (b'{"kind": "dns", "ts": 1.0, "name": "bad\0.duckdns.org"}\n'      # a raw NUL: that line is skipped
                 b'{"kind": "dns", "ts": 2.0, "name": "victim.duckdns.org"}\n')
        for name, data in (("dns.log", zeek), ("events.jsonl", saved)):
            with self.subTest(name):
                evs, _ = self.read(self.file(name, data))
                self.assertIn("victim.duckdns.org", [e.name for e in evs])

    def test_a_forged_packet_length_ends_the_capture_with_a_note(self):
        good = S.lookup_frames(1.0, "victim.duckdns.org", "203.0.113.9", 1)
        data = S.pcap(good) + struct.pack("<IIII", 2, 0, 0xFFFFFFF0, 0xFFFFFFF0) + b"x" * 64
        evs, notes = self.read(self.file("f.pcap", data))
        self.assertEqual([e.name for e in evs], ["victim.duckdns.org"])
        self.assertIn("4,294,967,280 bytes", notes[0])

    def test_a_capture_is_read_one_packet_at_a_time(self):
        pad = tcp("10.0.0.1", 40000, "10.0.0.3", 80, 1, b"G" * 1400)
        p = self.file("big.pcap", pcap([pad] * 15000))       # 21 MB
        tracemalloc.start()
        for _ in sources.read(p):
            pass
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertLess(peak, 2 * 2**20)

    def test_an_oversized_record_is_skipped_not_read(self):
        dns = S.udp("10.0.0.1", 5000, "10.0.0.2", 53, wire.query("victim.duckdns.org"))
        big = 17 << 20
        data = (pcap([]) + struct.pack("<IIII", 1, 0, big, big) + bytes(big)
                + struct.pack("<IIII", 2, 0, len(dns), len(dns)) + dns)
        p = self.file("oversized.pcap", data)
        tracemalloc.start()
        evs, notes = self.read(p)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertEqual([e.name for e in evs], ["victim.duckdns.org"])
        self.assertIn("claims 17,825,792 bytes: skipped", notes[0])
        self.assertLess(peak, 2 * 2**20)

    def test_open_tls_connections_are_bounded(self):
        hello = b"\x16\x03\x01\x02\x00"
        frames = [tcp("10.0.1.%d" % (i % 250), 1024 + i, "203.0.113.5", 443, 1, hello) for i in range(300)]
        old, sources.MAX_FLOWS = sources.MAX_FLOWS, 100
        self.addCleanup(setattr, sources, "MAX_FLOWS", old)
        _, notes = self.read(self.file("open.pcap", pcap(frames)))
        self.assertTrue(any("more than 100 TCP connections" in n for n in notes), notes)
        closed = [tcp("10.0.1.%d" % (i % 250), 1024 + i, "203.0.113.5", 443, 1, hello, flags=0x19) for i in range(300)]
        _, notes = self.read(self.file("closed.pcap", pcap(closed)))    # FIN with the data: each one is let go
        self.assertEqual(notes, [])


class SeededDamage(Files):
    """Seeded random damage to captures and saved events. `analyze` catches OSError and SourceError per file;
    anything else would end the run, so nothing else may come out of the readers, the engine or the output."""

    def analyze(self, p):
        for extra in ([], ["--json"], ["-v"]):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertIn(cli_mod.main(["analyze", str(p), "--no-color", *extra]), (0, 1, 2))

    def test_damaged_captures(self):
        rnd = random.Random(34)
        dns = S.pcap(S.lookup_frames(1000.0, "victim.duckdns.org", "8.8.8.8", 7) +
                     [(1001.0, S.syn("192.168.1.20", 50001, "8.8.8.8", 443))])
        for good in (dns, (ROOT / "tests" / "fixtures" / "tls.pcap").read_bytes()):
            for _ in range(150):
                data = bytearray(good[:rnd.randrange(len(good) + 1)] if rnd.random() < .2 else good)
                for _ in range(rnd.randrange(1, 30)):
                    if data:
                        data[rnd.randrange(len(data))] = rnd.randrange(256)
                self.analyze(self.file("x.pcap", bytes(data)))

    def test_saved_events_with_extreme_values(self):
        rnd = random.Random(35)
        pick = {"num": [0, -1, 1e18, -1e18, 2 ** 63, 1e308, 253402300800, -62135596801, 1000.5],
                "int": [0, -1, 65536, 2 ** 64, 443, 53, 4444],
                "str": ["", ".", "a" * 300, "x." * 130, "victim.duckdns.org", "\x1b[2J.example", "xn--zz", "8.8.8.8",
                        "::1", "999.1.1.1", "\u4f8b\u3048.jp", "a..b", "-.example.com"]}
        kinds = {"dns": {"ts": "num", "name": "str", "qtype": "str", "rcode": "str", "pid": "int", "process": "str"},
                 "conn": {"ts": "num", "ip": "str", "port": "int", "proto": "str", "pid": "int", "process": "str"},
                 "tls": {"ts": "num", "ip": "str", "port": "int", "sni": "str", "subject": "str", "issuer": "str",
                         "serial": "int"}}
        read = 0
        for _ in range(80):
            lines = []
            for _ in range(rnd.randrange(1, 40)):
                kind = rnd.choice(list(kinds))
                ev = {f: rnd.choice(pick[t]) for f, t in kinds[kind].items()
                      if f in ("ts", "name", "ip", "port") or rnd.random() < .9}
                if kind == "dns":
                    ev["answers"] = [rnd.choice(pick["str"]) for _ in range(rnd.randrange(3))]
                lines.append(json.dumps({**ev, "kind": kind}))
            p = self.file("e.jsonl", "\n".join(lines) + "\n")
            read += len(self.read(p)[0])
            self.analyze(p)
        self.assertGreater(read, 1000)                 # most events are well formed: the engine sees them


class DnsWire(unittest.TestCase):
    def test_a_question_cut_short_is_a_wire_error(self):
        with self.assertRaises(wire.WireError):
            wire.parse(struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x01a\x00")
        with self.assertRaises(wire.WireError):
            wire.parse(struct.pack("!HHHHHH", 7, 0x8180, 0, 1, 0, 0) + b"\x01a\x00\x00\x01")

    def test_names_longer_than_dns_allows_are_refused(self):
        longest = ".".join(["a" * 63] * 3) + "." + "b" * 61
        self.assertEqual(wire.parse(wire.query(longest)).questions[0][0], longest)
        # ten compression hops of 320 bytes each, all legal pointers: 3,199 characters before
        hops, start, prev = bytearray(), 18, None
        for _ in range(10):
            here = start + len(hops)
            hops += b"".join(b"\x3f" + b"b" * 63 for _ in range(5)) + (struct.pack("!H", 0xC000 | prev) if prev else b"\0")
            prev = here
        msg = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + struct.pack("!HHH", 0xC000 | prev, 1, 1) + hops
        with self.assertRaises(wire.WireError):
            wire.parse(msg)

    def test_the_engine_ignores_names_no_resolver_would_carry(self):
        e = Engine()
        t = time.perf_counter()
        e.feed(Dns(0, "x" * 64000 + ".duckdns.org"))
        self.assertLess(time.perf_counter() - t, .05)
        self.assertEqual(e.alerts, {})


class Output(Files):
    def test_escape_sequences_and_bidi_in_names_are_shown_escaped(self):
        p = self.file("names.txt", "evil\u202emoc.duckdns.org\nx\x1b]0;owned\x07\x1b[8m.duckdns.org\n")
        r = cli("analyze", str(p), "-v", "--no-color")
        self.assertNotIn("\x1b", r.stdout)
        self.assertNotIn("\u202e", r.stdout)
        self.assertIn("evil\\u202emoc.duckdns.org", r.stdout)
        self.assertIn("x\\x1b]0;owned\\x07\\x1b[8m.duckdns.org", r.stdout)

    def test_saved_events_cannot_drive_the_terminal(self):
        # every field of a saved event is the saver's to choose, addresses included
        events = [{"kind": "conn", "ts": 1000.0, "ip": "8.8.8.8\x1b]0;forged\x07\x1b[2J", "port": 443},
                  {"kind": "tls", "ts": 1001.0, "ip": "8.8.4.4\x1b[31m", "port": 443, "sni": "a\u2028b.example"},
                  {"kind": "dns", "ts": 1002.0, "name": "x\u2029y\U000e0041.duckdns.org", "answers": ["8.8.8.8"]}]
        p = self.file("ev.jsonl", "".join(json.dumps(e) + "\n" for e in events))
        r = cli("analyze", str(p), "-v", "--no-color")
        bad = {f"U+{ord(c):04X}" for c in r.stdout + r.stderr if c not in "\n\t" and unicodedata.category(c) in
               ("Cc", "Cf", "Zl", "Zp")}
        self.assertEqual(bad, set())
        self.assertIn("8.8.4.4\\x1b[31m:443", r.stdout)
        self.assertIn("\\U000e0041", r.stdout)

    def test_an_unexpected_error_exits_2_with_an_escaped_traceback(self):
        # before, a bug raised out of main: exit 1 (which means alerts) and a raw traceback
        from unittest import mock
        p = self.file("names.txt", "a.duckdns.org\n")
        err = io.StringIO()
        with mock.patch.object(cli_mod, "Engine", side_effect=RuntimeError("bug \x1b]0;owned\x07 \u202e")), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(err):
            code = cli_mod.main(["analyze", str(p), "--no-color"])
        err = err.getvalue()
        self.assertEqual(code, 2)                         # the error code, not 1 (findings)
        self.assertIn("RuntimeError: bug \\x1b]0;owned\\x07 \\u202e", err)
        self.assertNotIn("\x1b", err)

    def test_unassigned_and_surrogate_code_points_are_escaped(self):
        # U+0378 and U+2065 are unassigned (Cn) in Unicode 15-17 (Python 3.12-3.15): a newer Unicode may make them
        # format characters; a lone surrogate would print as "?"; U+E000 is private use (Co) and stays
        from panoptes.cli import clean
        self.assertEqual(clean("a\u0378b\u2065c\ud800d\ue000e"), "a\\u0378b\\u2065c\\ud800d\ue000e")
        p = self.file("names.txt", "x\u2065y.duckdns.org\n")
        r = cli("analyze", str(p), "-v", "--no-color")
        self.assertNotIn("\u2065", r.stdout)
        self.assertIn("x\\u2065y.duckdns.org", r.stdout)

    def test_bad_lines_are_skipped_and_counted(self):
        jsonl = self.file("ev.jsonl", '{"kind": "dns", "ts": 1, "name": "a.duckdns.org"}\n{"kind": "dns", "ts": 2, "nmae": "x"}\n'
                                      '{"kind": "conn", "ts": 3, "ip": "203.0.113.9", "port": [1]}\nnot json\n'
                                      '{"kind": "dns", "ts": NaN, "name": "c.duckdns.org"}\n'
                                      '{"kind": "dns", "ts": 4, "name": "b.duckdns.org"}\n')
        zeek = self.file("dns.log", "#fields\tts\tquery\tqtype_name\trcode_name\tanswers\n"
                                    "x\ta.no-ip.org\tA\tNOERROR\t-\n1.0\tb.no-ip.org\tA\tNOERROR\t-\n")
        for p, alerts, skipped in ((jsonl, 2, "4 lines could not be read"), (zeek, 1, "1 line could not be read")):
            with self.subTest(p.name):
                r = cli("analyze", str(p), "--json")
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(len(r.stdout.splitlines()), alerts)
                self.assertIn(skipped, r.stderr)

    def test_a_bad_file_does_not_stop_the_others(self):
        bad = self.file("bad.pcap", b"\xd4\xc3\xb2\xa1" + b"\0" * 10)
        good = self.file("good.txt", "x.duckdns.org\n")
        r = cli("analyze", str(bad), str(good), "--json")
        self.assertEqual(r.returncode, 2)
        self.assertEqual([json.loads(l)["target"] for l in r.stdout.splitlines()], ["x.duckdns.org"])

    def test_timestamps_past_the_platform_clock(self):
        frame = S.udp("10.0.0.1", 5000, "10.0.0.2", 53, wire.query("victim.duckdns.org"))
        idb = block(1, struct.pack("<HHI", 1, 0, 0) + struct.pack("<HHB3x", 9, 1, 0) + struct.pack("<HH", 0, 0))  # seconds
        p = self.file("ts.pcapng", SHB + idb + epb(frame, 0xFFFFFFFF, 0xFFFFFFFF))
        r = cli("analyze", str(p), "--no-color")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("victim.duckdns.org: dynamic dns", r.stdout)


class TrapUnderLoad(unittest.TestCase):
    def start(self, policy, forward):
        t = Trap(Engine(), policy, None, "127.0.0.1", 0)
        t._forward = forward
        threading.Thread(target=t.serve, daemon=True).start()
        self.addCleanup(t.stop)
        return t

    def test_a_flood_never_holds_more_than_a_fixed_number_of_threads(self):
        release = threading.Event()
        t = self.start(Policy("forward"), lambda data: (release.wait(10), None)[1])
        before = threading.active_count()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        for i in range(500):
            s.sendto(wire.query(f"n{i}.example.com", "A", i), t.address)
        time.sleep(1)
        busy = threading.active_count() - before
        release.set()
        self.assertLessEqual(busy, trap_mod.IN_FLIGHT)

    def test_truncated_queries_are_dropped_quietly(self):
        died = []
        old, threading.excepthook = threading.excepthook, lambda a: died.append(a.exc_type)
        self.addCleanup(setattr, threading, "excepthook", old)
        t = self.start(Policy("nxdomain"), None)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        for _ in range(5):
            s.sendto(struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x01a\x00", t.address)
        s.settimeout(3)
        s.sendto(wire.query("after.example.com", "A", 8), t.address)
        self.assertEqual(wire.parse(s.recvfrom(4096)[0]).rcode, "NXDOMAIN")
        self.assertEqual(died, [])


class UpstreamAnswers(unittest.TestCase):
    """A fake upstream on 127.0.0.1: before its real answer, the trap's port gets a forged one from another port, one
    with the wrong id and one for another name. Only the real one may come back."""

    def test_only_the_upstreams_answer_to_this_query_is_taken(self):
        upstream, spoofer = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
        for s in (upstream, spoofer):
            self.addCleanup(s.close)
        upstream.bind(("127.0.0.1", 0))
        old = trap_mod.UPSTREAM_PORT
        trap_mod.UPSTREAM_PORT = upstream.getsockname()[1]
        self.addCleanup(setattr, trap_mod, "UPSTREAM_PORT", old)
        query = wire.query("victim.example.com", "A", 0x4242)

        def serve():
            data, port = upstream.recvfrom(4096)
            spoofer.sendto(wire.reply(data, ipv4="8.8.4.4"), port)                           # another source port
            upstream.sendto(b"\x00\x01" + wire.reply(data, ipv4="8.8.4.4")[2:], port)          # wrong id
            upstream.sendto(wire.reply(wire.query("other.example.com", "A", 0x4242), ipv4="8.8.4.4"), port)
            upstream.sendto(b"\x42", port)                                                     # not DNS
            upstream.sendto(wire.reply(data, ipv4="8.8.8.8"), port)
        threading.Thread(target=serve, daemon=True).start()
        t = Trap(Engine(), Policy("forward", upstream="127.0.0.1"), None, "127.0.0.1", 0)
        self.addCleanup(t.sock.close)
        answer = wire.parse(t._forward(query))
        self.assertEqual([d for _, typ, _, d in answer.answers if typ == "A"], ["8.8.8.8"])

    def test_no_answer_in_time_is_none(self):
        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(upstream.close)
        upstream.bind(("127.0.0.1", 0))
        old = trap_mod.UPSTREAM_PORT
        trap_mod.UPSTREAM_PORT = upstream.getsockname()[1]
        self.addCleanup(setattr, trap_mod, "UPSTREAM_PORT", old)
        t = Trap(Engine(), Policy("forward", upstream="127.0.0.1"), None, "127.0.0.1", 0)
        self.addCleanup(t.sock.close)
        started = time.monotonic()
        self.assertIsNone(t._forward(wire.query("quiet.example.com")))
        self.assertLess(time.monotonic() - started, 4)


class Guard(unittest.TestCase):
    def guard(self):
        sent = []
        t = Trap(Engine(), Policy("guard"), None, "127.0.0.1", 0)
        self.addCleanup(t.sock.close)
        t._forward = lambda data: (sent.append(wire.parse(data).questions[0][0]), wire.reply(data, rcode=3))[1]
        return t, sent

    def test_exfiltration_is_blocked_for_the_whole_domain(self):
        t, sent = self.guard()
        names = S.tunnel_dnscat(os.urandom(300), "c2.example-cdn.net")
        for n in names:
            t.handle(wire.query(n, "TXT", 9), ("127.0.0.2", 5555))
        self.assertEqual(len(names), 10)
        self.assertLessEqual(len(sent), 2)                      # what it takes to reach a verdict

    def test_every_name_a_high_alert_counts_is_blocked(self):
        t, sent = self.guard()
        names = S.dga_cryptolocker(4, 6)
        for n in names + [names[4]]:                            # the DGA asks for the one that answered again
            t.handle(wire.query(n, "A", 9), ("127.0.0.2", 5555))
        self.assertEqual(sent, names)


class FalsePositives(unittest.TestCase):
    def periodic(self, name, every, process=None):
        e = Engine()
        for i in range(12):
            e.feed(Dns(i * every, name, answers=["198.51.100.4"], process=process))
            e.feed(Conn(i * every + .1, "198.51.100.4", 443, process=process))
        return {(a.rule, a.severity) for a in e.alerts.values()}

    def test_update_and_sync_services_are_not_beacons(self):
        for name, every, proc in (("bolt.dropbox.com", 90, r"C:\Program Files\Dropbox\Client\Dropbox.exe"),
                                  ("go-updater.brave.com", 3600, r"C:\Program Files\BraveSoftware\Update\BraveUpdate.exe"),
                                  ("occ-0-1234-56.1.nflxso.net", 60, None)):
            with self.subTest(name):
                self.assertEqual(self.periodic(name, every, proc), set())

    def test_a_browser_tab_polling_its_site_is_not_shown_as_a_beacon(self):
        self.assertEqual(self.periodic("o12345.ingest.sentry.io", 30, CHROME), {("beacon", "info")})
        self.assertIn(("beacon", "critical"), self.periodic("o12345.ingest.sentry.io", 30, MAL))

    def test_netflix_video_cdn_is_not_a_dga(self):
        self.assertTrue(D.generated("nflxvideo"))                # the letter model alone would flag it
        e = Engine()
        e.feed(Dns(0, "ipv4-c001-jed001-ix.1.oca.nflxvideo.net", answers=["198.51.100.5"]))
        self.assertEqual(e.alerts, {})


class Evidence(unittest.TestCase):
    def test_every_alert_says_what_it_rests_on(self):
        e = Engine()
        for ev in ([Dns(0, "victim.duckdns.org", answers=["91.92.240.10"], process=MAL), Conn(1, "91.92.240.10", 4782, process=MAL)]
                   + [Conn(t, "45.137.21.9", 443, process=MAL) for t in S.beacon(1000, 30, 10)]
                   + [Dns(i, n, rcode="NXDOMAIN", process=MAL) for i, n in enumerate(S.dga_cryptolocker(4, 3))]):
            e.feed(ev)
        out = {a.rule: a.to_dict() for a in e.alerts.values()}
        for a in out.values():
            self.assertEqual(a["schema_version"], 2)
            self.assertIn(a["confidence"], ("strong", "moderate", "weak"))
            self.assertEqual(a["evidence"]["location"], "runs from a temp folder")
            json.dumps(a)
        self.assertEqual(out["beacon"]["evidence"]["interval_s"], 30.0)
        self.assertEqual((out["rat-port"]["confidence"], out["rat-port"]["evidence"]["port"]), ("weak", 4782))
        self.assertEqual(out["dga"]["evidence"]["names"], 3)
        self.assertEqual(out["dynamic-dns"]["evidence"]["category"], "dynamic-dns")


class SourceHygiene(unittest.TestCase):
    def test_no_bidi_or_invisible_characters_in_the_source(self):
        hidden = {0x061C, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
        for path in [*ROOT.glob("panoptes/*.py"), *ROOT.glob("tests/*.py")]:
            text = path.read_text(encoding="utf-8")
            self.assertEqual([hex(ord(c)) for c in text if ord(c) in hidden], [], path.name)


if __name__ == "__main__":
    unittest.main()
