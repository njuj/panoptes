"""TCP reassembly, the handshakes and DNS lookups read through it, and the `sessions` command.

Every capture here is synthetic and built in memory; the ClientHellos are made by OpenSSL, offline."""

import contextlib
import io
import json
import random
import struct
import sys
import time
import unittest
import unicodedata
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import simulate as S  # noqa: E402
from panoptes import cli as cli_mod, sessions, sources, tcp, wire  # noqa: E402
from panoptes.engine import Conn, Dns, Engine, Tls  # noqa: E402
from test_hardening import SHB, Files, block, epb, pcap  # noqa: E402
from test_tls import FIXTURE, client_hello  # noqa: E402

C, SRV = "10.0.0.5", "198.51.100.9"
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


def seg(src, sport, dst, dport, seq, data=b"", flags=PSH | ACK, ack=1, offset=5):
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, offset << 4, flags, 65535, 0, 0)
    return S._eth(S._ipv4(src, dst, 6, hdr + data))


class Flow:
    """Frames of one synthetic connection between C and SRV, with real sequence numbers."""

    def __init__(self, port=443, sport=50000, isn=1000, peer=9000):
        self.port, self.sport, self.isn, self.peer = port, sport, isn, peer

    def up(self, off, data=b"", flags=PSH | ACK):
        return seg(C, self.sport, SRV, self.port, self.isn + 1 + off, data, flags, self.peer + 1)

    def down(self, off, data=b"", flags=PSH | ACK):
        return seg(SRV, self.port, C, self.sport, self.peer + 1 + off, data, flags, self.isn + 1)

    def open(self):
        return [self.up(-1, flags=SYN), self.down(-1, flags=SYN | ACK), self.up(0, flags=ACK)]

    def close(self, up, down):
        return [self.up(up, flags=FIN | ACK), self.down(down, flags=FIN | ACK), self.up(up + 1, flags=ACK)]


def message(name, mid=7, answer=None):
    q = wire.query(name, "A", mid)
    m = wire.reply(q, ipv4=answer) if answer else q
    return struct.pack("!H", len(m)) + m


class Base(Files):
    def capture(self, frames, name="s.pcap"):
        return self.file(name, S.pcap([(1000.0 + i / 100, f) for i, f in enumerate(frames)]))

    def events(self, frames):
        return self.read(self.capture(frames))

    def names(self, frames):
        return [e.sni for e in self.events(frames)[0] if isinstance(e, Tls) and not e.subject]

    def sessions(self, frames):
        notes = []
        return list(sessions.read(self.capture(frames), notes)), notes

    def one(self, frames):
        found, _ = self.sessions(frames)
        self.assertEqual(len(found), 1, found)
        return found[0]


class SplitHandshakes(Base):
    """Each of these was missed before the reassembler: analyze saw a connection and no name or certificate."""

    def setUp(self):
        super().setUp()
        self.hello = client_hello("c2.duckdns.org")

    def test_a_client_hello_whose_first_segment_is_one_byte(self):
        f = Flow()
        frames = f.open() + [f.up(0, self.hello[:1]), f.up(1, self.hello[1:])]
        self.assertEqual(self.names(frames), ["c2.duckdns.org"])
        e = Engine()
        for ev in self.events(frames)[0]:
            e.feed(ev)
        self.assertIn("dynamic-dns", {a.rule for a in e.alerts.values()})

    def test_a_client_hello_whose_first_segment_arrives_last(self):
        f, h = Flow(), self.hello
        parts = [f.up(i, h[i:i + 90]) for i in range(0, len(h), 90)]
        self.assertEqual(self.names(f.open() + parts[::-1]), ["c2.duckdns.org"])

    def test_a_retransmission_that_carries_more_than_the_first_copy(self):
        f, h = Flow(), self.hello
        self.assertEqual(self.names(f.open() + [f.up(0, h[:60]), f.up(0, h[:200]), f.up(150, h[150:])]), ["c2.duckdns.org"])

    def test_a_certificate_split_after_its_first_byte(self):
        # the AsyncRAT server's flight of the fixture, sent again as one byte and the rest
        frames = [f for *_, f in sources._frames(FIXTURE, [])]
        flight = {}
        for f in frames:
            src, _, proto, p, _ = sources._ip(f[14:])
            if proto == 6 and src == "203.0.113.66" and len(p) > 20:
                flight.setdefault(struct.unpack_from("!I", p, 4)[0], p[20:])
        data = b"".join(flight[k] for k in sorted(flight))
        f = Flow(6606)
        evs, _ = self.events(f.open() + [f.down(0, data[:1]), f.down(1, data[1:])])
        self.assertEqual([e.subject for e in evs if isinstance(e, Tls)], ["CN=AsyncRAT Server"])

    def test_the_padding_of_a_short_frame_is_not_data(self):
        f = Flow()
        frames = [x + bytes(max(0, 60 - len(x))) for x in f.open()] + [f.up(0, self.hello)]
        self.assertEqual(self.names(frames), ["c2.duckdns.org"])
        r = self.one(frames)
        self.assertEqual((r["client"]["bytes"], r["server"]["bytes"]), (len(self.hello), 0))

    def test_sequence_numbers_that_wrap_around(self):
        f, h = Flow(isn=0xFFFFFFFF - 50), self.hello
        frames = f.open() + [f.up(100, h[100:]), f.up(0, h[:100])]
        self.assertEqual(self.names(frames), ["c2.duckdns.org"])
        r = self.one(frames)
        self.assertEqual((r["client"]["bytes"], r["client"]["gaps"], r["sni"]), (len(h), 0, "c2.duckdns.org"))

    def test_a_forged_syn_does_not_make_the_reader_lose_the_stream(self):
        f, h = Flow(), self.hello
        forged = Flow(isn=5_000_000)
        frames = f.open() + [f.up(0, h[:60]), forged.up(-1, flags=SYN), f.up(60, h[60:])]
        self.assertEqual(self.names(frames), ["c2.duckdns.org"])
        self.assertEqual([o["kind"] for o in self.one(frames)["observations"]], ["second-syn"])

    def test_a_forged_fin_inside_a_client_hello_does_not_end_the_stream(self):
        # checksums are not checked, so the receiver may have dropped that FIN and read on
        f, h = Flow(), self.hello
        for name, fins in (("one side", [f.up(20, flags=FIN | ACK)]),
                           ("both sides", [f.up(20, flags=FIN | ACK), f.down(0, flags=FIN | ACK)])):
            with self.subTest(name):
                self.assertEqual(self.names(f.open() + [f.up(0, h[:20]), *fins, f.up(20, h[20:])]), ["c2.duckdns.org"])

    def test_a_different_copy_of_a_stream_that_is_not_tls_is_noted_too(self):
        f = Flow()
        _, notes = self.events(f.open() + [f.up(0, b"\x17\x03\x03\0\x05hello"), f.up(0, self.hello)])
        self.assertTrue(any("different content" in n for n in notes), notes)

    def test_missing_bytes_are_noted_not_skipped(self):
        f, h = Flow(), self.hello
        evs, notes = self.events(f.open() + [f.up(0, h[:60]), f.up(100, h[100:])])
        self.assertEqual([e for e in evs if isinstance(e, Tls)], [])
        self.assertTrue(any("bytes missing from the capture" in n for n in notes), notes)

    def test_a_second_different_copy_is_noted_and_the_first_is_kept(self):
        f = Flow()
        evs, notes = self.events(f.open() + [f.up(0, self.hello), f.up(0, client_hello("ok.example.org"))])
        self.assertEqual([e.sni for e in evs if isinstance(e, Tls)], ["c2.duckdns.org"])
        self.assertTrue(any("different content" in n for n in notes), notes)


class DnsOverTcp(Base):
    def test_lookups_split_and_joined(self):
        q, r = message("victim.duckdns.org"), message("victim.duckdns.org", answer="203.0.113.9")
        q2 = message("second.example.com", 8)
        f = Flow(53)
        up = q + q2
        frames = f.open() + [f.up(0, up[:1]), f.up(1, up[1:20]), f.up(20, up[20:]), f.down(5, r[5:]), f.down(0, r[:5])]
        evs, notes = self.events(frames)
        self.assertEqual([(e.name, e.answers, e.rcode) for e in evs if isinstance(e, Dns)],
                         [("victim.duckdns.org", ["203.0.113.9"], "NOERROR"), ("second.example.com", [], "NOANSWER")])
        self.assertEqual(sum(isinstance(e, Conn) for e in evs), 1)
        self.assertEqual(notes, [])

    def test_tls_on_the_dns_port_is_still_read_as_tls(self):
        f, h = Flow(53), client_hello("c2.duckdns.org")
        self.assertEqual(self.names(f.open() + [f.up(0, h)]), ["c2.duckdns.org"])

    def test_a_long_lived_connection_is_read_to_its_end_in_bounded_memory(self):
        f, off, frames = Flow(53), 0, []
        for i in range(8000):                               # 350 KB of queries, more than is kept at once
            m = message(f"host{i}.example.com", i)
            frames.append(f.up(off, m))
            off += len(m)
        with mock.patch.object(tcp, "MAX_HELD", 200_000):
            evs, notes = self.events(f.open() + frames)
        self.assertGreater(off, 2 * 128 * 1024)
        self.assertEqual(len([e for e in evs if isinstance(e, Dns)]), 8000)
        self.assertEqual(notes, [])


class Reassembler(unittest.TestCase):
    def test_against_a_byte_by_byte_model(self):
        rnd = random.Random(1224)
        for _ in range(400):
            size, isn = rnd.randrange(1, 300), rnd.choice([0, 7, 0xFFFFFFFF - rnd.randrange(300)])
            stream = bytes(rnd.randrange(1, 0x55) for _ in range(size))      # no byte turns into the zero of a keep-alive
            h = tcp.Half(rnd.choice([40, 10_000]))
            h.base, h.syn = isn, True
            model, differ = {}, 0
            for _ in range(rnd.randrange(1, 40)):
                a = rnd.randrange(size)
                data = bytearray(stream[a:a + rnd.randrange(1, 60)])
                if rnd.random() < .2:
                    data[rnd.randrange(len(data))] ^= 0x55
                h.add((isn + a) & 0xFFFFFFFF, bytes(data))
                for k, b in enumerate(data, a):
                    if h.keep > size and model.get(k, b) != b:
                        differ += 1
                    model.setdefault(k, b)
            for (start, end, content, *_), nxt in zip(h.pieces, h.pieces[1:] + [[tcp.INF]]):
                self.assertLess(end, nxt[0])
                self.assertTrue(all(k in model for k in range(start, end)))
                self.assertEqual(bytes(content), bytes(model[k] for k in range(start, start + len(content))))
                self.assertLessEqual(start + len(content), max(h.keep, start))
                if h.keep > size:
                    self.assertEqual(len(content), end - start)
            self.assertEqual(h.bytes, len(model))
            last = max(model) + 1
            self.assertEqual(h.gaps()[1], last - len(model))
            self.assertEqual({k for a, b in h.missing() for k in range(a, b)}, set(range(last)) - set(model))
            self.assertEqual(h.held, sum(len(p[2]) + tcp.PIECE_COST for p in h.pieces))
            if h.keep > size:
                self.assertEqual(h.conflict_bytes, differ)

    def test_a_stream_longer_than_the_sequence_space(self):
        h = tcp.Half(100)
        h.base = seq = 0xFFFFFF00
        chunk = b"x" * 60000
        big = 90_000                                       # 5.4 GB of one repeated chunk: only ranges are kept
        for _ in range(big):
            h.add(seq, chunk)
            seq = (seq + 60000) & 0xFFFFFFFF
        self.assertEqual((h.bytes, h.gaps(), len(h.pieces), h.strays), (big * 60000, (0, 0), 1, 0))
        self.assertLess(h.held, 1000)

    def test_a_keep_alive_is_not_a_conflict(self):
        h = tcp.Half(100)
        h.base = 0
        for seq, data in ((0, b"abc"), (2, b"\0"), (3, b"d")):
            h.add(seq, data)
        self.assertEqual((h.conflicts, bytes(h.pieces[0][2])), (0, b"abcd"))
        h.add(3, b"X")
        self.assertEqual((h.conflicts, h.conflict_at, bytes(h.pieces[0][2])), (1, 3, b"abcd"))

    def test_forged_far_segments_do_not_move_the_stream(self):
        h = tcp.Half(100)
        h.base = 0
        h.add(0, b"ab")
        h.add(0x7FFFFFFF, b"far")                          # half the sequence space away: no window reaches it
        for k in range(1, 40):
            h.add(k * 20_000_000, b"far")
        h.add(2, b"cd")
        self.assertEqual((h.strays, bytes(h.pieces[0][2])), (1, b"abcd"))

    def test_too_many_gaps_give_up_the_furthest_and_count_it(self):
        h = tcp.Half(10_000)
        h.base = 0
        for k in range(1, 1000):
            h.add(k * 10, b"xyz")
        self.assertEqual(len(h.pieces), tcp.MAX_PIECES)
        self.assertEqual((h.bytes, h.gaps()), (999 * 3, (999, 10 + 998 * 7)))
        h.add(0, b"0123456789")                            # the start still fills in
        self.assertEqual(bytes(h.pieces[0][2]), b"0123456789xyz")


class Limits(Base):
    def test_the_bytes_held_for_all_connections_are_bounded(self):
        table = tcp.Table(50_000, 1 << 20, lambda c: None)
        rnd = random.Random(5)
        with mock.patch.object(tcp, "MAX_HELD", 300_000):
            for i in range(6000):
                seq = rnd.randrange(1 << 18)
                table.segment(1.0, C, SRV, seg(C, 1000 + i % 60, SRV, 443, seq, b"z" * rnd.randrange(1, 900))[34:])
                self.assertLess(table.held, 300_000 + 1000)
                self.assertGreaterEqual(table.held, 0)
        self.assertEqual(table.held, sum(h.held for c in table.conns.values() for h in c.halves))
        self.assertTrue(any(c.released for c in table.conns.values()))

    def test_a_limit_that_cut_something_says_so(self):
        hello = client_hello("c2.duckdns.org")
        with mock.patch.object(tcp, "MAX_HELD", 1500):
            frames = []
            for i in range(4):
                f = Flow(sport=50000 + i)
                frames += f.open() + [f.up(0, hello)]
            f = Flow(sport=50000)
            found, notes = self.sessions(frames + [f.up(len(hello), b"more"), f.up(0, hello)])
        self.assertEqual([r["sni"] for r in found], ["c2.duckdns.org"] * 4)          # recognised before it was dropped
        self.assertTrue(any("dropped early" in x for x in found[0]["limits"]), found[0])
        self.assertTrue(any("were not compared" in x for x in found[0]["limits"]), found[0])
        self.assertTrue(any("was dropped early" in n for n in notes), notes)
        with mock.patch.object(tcp, "MAX_HELD", 300):
            f = Flow()
            _, notes = self.events(f.open() + [f.up(0, hello[:200]), f.up(200, hello[200:])])
        self.assertTrue(any("a memory limit was reached" in n for n in notes), notes)

    def test_connections_past_the_limit_let_the_idlest_go(self):
        frames = []
        for i in range(30):
            f = Flow(sport=50000 + i)
            frames += f.open()
        with mock.patch.object(sources, "MAX_FLOWS", 10):
            found, notes = self.sessions(frames)
        self.assertEqual(len(found), 30)
        self.assertEqual(sum(bool(r["limits"]) for r in found), 20)
        self.assertTrue(any("20 open ones were let go early" in n for n in notes), notes)

    def test_hostile_segments_cost_linear_cpu_time(self):
        def cost(order, size=1, keep=128 * 1024, wrong=False):
            h = tcp.Half(keep)
            h.base = 0
            start = time.process_time()
            for k in order:
                h.add(k * size & 0xFFFFFFFF, (b"y" if wrong and k % 2 else b"x") * size)
            return time.process_time() - start
        n = 30_000
        rnd = random.Random(3)
        shapes = {"descending": range(n, 0, -1), "every other byte": range(0, 2 * n, 2), "one far apart": [k * 5000 for k in range(n)],
                  "random": [rnd.randrange(n) for _ in range(n)]}
        for name, order in shapes.items():
            with self.subTest(name):
                self.assertLess(cost(order), 3)
        with self.subTest("large copies that all differ"):
            h = tcp.Half(128 * 1024)
            h.base = 0
            h.add(0, b"a" * 60000)
            start = time.process_time()
            for _ in range(200):                             # 12 MB of conflicting copies
                h.add(0, b"b" * 60000)
            self.assertLess(time.process_time() - start, 5)
            self.assertEqual(h.conflicts, 200)

    def test_many_tiny_connections_cost_linear_cpu_time(self):
        def cost(n):
            segs = [seg(C, i % 60000 + 1, "198.51.%d.9" % (i // 60000), 443, i, b"\x16", SYN if i % 2 else PSH)[34:] for i in range(n)]
            table = tcp.Table(1000, sessions.KEEP, sessions._recognise)
            start = time.process_time()
            for i, s in enumerate(segs):
                table.segment(1.0, C, "198.51.%d.9" % (i // 60000), s)
                table.finished.clear()
            return time.process_time() - start
        small, large = cost(20_000), cost(80_000)
        self.assertLess(large, 6)
        self.assertLess(large, 12 * max(small, .05))         # four times the work: far from sixteen times the time


class Sessions(Base):
    def test_a_whole_tls_connection(self):
        hello = client_hello("files.example.org")
        server = b"\x16\x03\x03\x00\x34\x02\x00\x00\x30\x03\x03" + bytes(32) + b"\0\x13\x01\0" + b"\0\x08\0\x2b\0\x02\x03\x04" + b"\0\0"
        server = server[:3] + struct.pack("!H", len(server) - 5) + b"\x02" + (len(server) - 9).to_bytes(3, "big") + server[9:]
        f = Flow()
        r = self.one(f.open() + [f.up(0, hello[:100]), f.up(100, hello[100:]), f.down(0, server)] + f.close(len(hello), len(server)))
        self.assertEqual((r["client"]["ip"], r["client"]["port"], r["server"]["ip"], r["server"]["port"]), (C, 50000, SRV, 443))
        self.assertEqual((r["client"]["bytes"], r["server"]["bytes"]), (len(hello), len(server)))
        self.assertEqual((r["first"], round(r["last"] - r["first"], 2)), (1000.0, .08))
        self.assertEqual(r["state"], ["syn", "syn-ack", "established", "fin"])
        self.assertEqual((r["protocol"], r["sni"], r["version"], r["version_from"], r["recognised_by"]),
                         ("TLS", "files.example.org", "TLS 1.3", "ServerHello", "ClientHello"))
        self.assertEqual((r["observations"], r["limits"], r["client_known_by"], r["schema_version"]), ([], [], "SYN", 1))
        self.assertEqual((r["complete"], r["client"]["incomplete"], r["first_frame"], r["last_frame"]), (True, [], 1, 9))
        self.assertEqual(r["client"]["runs"], [{"start": 0, "end": len(hello), "first_frame": 4, "last_frame": 5}])

    def test_protocols_are_recognised_from_content_not_from_the_port(self):
        http = b"GET /a?b=1 HTTP/1.1\r\nUser-Agent: secret-agent\r\nHost: www.example.org\r\nCookie: k=v\r\n\r\nhost: fake"
        cases = [(80, http, {"protocol": "HTTP", "request": "GET /a?b=1 HTTP/1.1", "host": "www.example.org"}, None),
                 (443, http, {"protocol": "HTTP"}, "the content is HTTP, on port 443, which is registered for TLS"),
                 (22, b"SSH-2.0-OpenSSH_9.9\r\n", {"protocol": "SSH", "banner": "SSH-2.0-OpenSSH_9.9"}, None),
                 (80, client_hello("x.example"), {"protocol": "TLS", "sni": "x.example"}, "the content is TLS, on port 80"),
                 (53, message("a.example.org"), {"protocol": "DNS", "query": "a.example.org", "qtype": "A"}, None),
                 (8080, message("a.example.org"), {"protocol": "DNS"}, None),
                 (25, b"SSH-2.0-x\r\n", {"protocol": "SSH"}, "on port 25, which is registered for SMTP"),
                 (443, b"\x05\x01\x00 custom", {"protocol": "unknown", "recognised_by": None}, "not recognised as TLS"),
                 (4444, b"\x05\x01\x00 custom", {"protocol": "unknown"}, None),
                 (25, b"EHLO x\r\n", {"protocol": "unknown"}, None)]
        for port, data, want, odd in cases:
            with self.subTest(port=port, want=want):
                f = Flow(port)
                r = self.one(f.open() + [f.up(0, data)])
                self.assertEqual({k: r[k] for k in want}, want)
                self.assertEqual([o["kind"] for o in r["observations"]], ["port-mismatch"] if odd else [])
                self.assertIn(odd or "", " ".join(o["detail"] for o in r["observations"]))
                for private in ("secret-agent", "k=v", "custom", "fake", "EHLO"):
                    self.assertNotIn(private, json.dumps(r))

    def test_gaps_conflicts_and_a_reset(self):
        f = Flow(4444)
        r = self.one(f.open() + [f.up(0, b"abcdef"), f.up(2, b"cXef"), f.up(10, b"klm"), f.down(0, b"ok"),
                                 f.up(20, flags=FIN | ACK), f.down(2, flags=RST | ACK)])
        c = r["client"]
        self.assertEqual((c["bytes"], c["gaps"], c["gap_bytes"], c["repeated_bytes"]), (9, 2, 11, 4))
        self.assertEqual((c["conflicts"], c["conflict_bytes"], c["conflict_at"]), (1, 1, 3))
        self.assertEqual([(o["kind"], o["frame"]) for o in r["observations"]], [("overlap-conflict", 5)])
        self.assertEqual((c["missing"], c["conflict_frame"]), ([{"start": 6, "end": 10}, {"start": 13, "end": 20}], 5))
        self.assertEqual([(x["start"], x["end"], x["first_frame"]) for x in c["runs"]], [(0, 6, 4), (10, 13, 6)])
        self.assertEqual((r["complete"], c["incomplete"]), (False, ["bytes are missing"]))
        self.assertEqual(r["state"][-2:], ["fin", "rst"])

    def test_complete_is_said_only_when_no_byte_can_be_missing(self):
        f = Flow(4444)
        whole = f.open() + [f.up(0, b"abc"), f.down(0, b"defg")] + f.close(3, 4)
        r = self.one(whole)
        self.assertEqual((r["complete"], r["client"]["missing"], r["server"]["missing"]), (True, [], []))
        for drop in range(len(whole)):
            r = self.one(whole[:drop] + whole[drop + 1:])
            # the bare ACKs (packets 3 and 8) carry nothing; without any other packet something is not proven
            self.assertEqual(r["complete"], drop in (2, 7), (drop, r))

    def test_data_after_a_fin_leaves_the_side_incomplete(self):
        f = Flow(4444)
        start = f.open() + [f.up(0, b"x" * 10), f.up(10, flags=FIN | ACK)]
        end = [f.down(0, flags=FIN | ACK)]
        late = {"data at the FIN": [f.up(10, b"y" * 10)], "data after a gap": [f.up(15, b"y" * 10)],
                "a second FIN further on": [f.up(20, flags=FIN | ACK)], "an ACK further on": [f.up(21, flags=ACK)]}
        for name, more in late.items():
            for order, frames in (("before the server's FIN", start + more + end), ("after it", start + end + more)):
                with self.subTest(name, order=order):
                    r = self.one(frames)
                    self.assertEqual((r["complete"], r["client"]["complete"], r["server"]["complete"]), (False, False, True))
        r = self.one(start + late["data at the FIN"] + end)
        self.assertEqual((r["client"]["bytes"], r["client"]["incomplete"]), (20, ["it has bytes past its own FIN"]))
        self.assertEqual(self.one(start + late["a second FIN further on"] + end)["client"]["missing"], [{"start": 10, "end": 20}])
        self.assertTrue(self.one(start + [f.up(10, flags=FIN | ACK)] + end + [f.up(11, flags=ACK)])["complete"])

    def test_far_data_after_both_fins_is_another_record_and_leaves_the_first_in_doubt(self):
        a, b = Flow(80), Flow(80, isn=700_000_000)
        found, _ = self.sessions(a.open() + [a.up(0, b"abc")] + a.close(3, 0) + [b.up(0, b"GET / HTTP/1.1\r\n\r\n")])
        self.assertEqual([(r["protocol"], r["complete"]) for r in found], [("unknown", False), ("HTTP", False)])
        self.assertEqual(found[0]["client"]["incomplete"], ["it has bytes past its own FIN"])

    def test_packets_the_capture_cut_short_leave_the_stream_incomplete(self):
        f, data = Flow(4444), b"x" * 100
        head = f.open() + [f.down(0, flags=FIN | ACK)]
        for flags in (PSH | ACK, FIN | PSH | ACK):              # the last data packet, kept only up to its 30th byte
            with self.subTest(flags=flags):
                last = f.up(0, data, flags)[:54 + 30]
                found, notes = self.sessions(head + [last] + ([f.up(100, flags=FIN | ACK)] if not flags & FIN else []))
                c = found[0]["client"]
                self.assertEqual((c["bytes"], c["missing"], c["complete"]), (30, [{"start": 30, "end": 100}], False))
                self.assertTrue(any("captured only in part" in n for n in notes), notes)
        for at, raw in ((16, b"\0\0"), (20, b"\x20\0")):         # the IP length left to the network card; a first fragment
            unsized = bytearray(f.up(0, data, FIN | ACK))
            unsized[at:at + 2] = raw
            r = self.one(head + [bytes(unsized)])
            self.assertEqual((r["client"]["missing"], r["client"]["incomplete"]), ([], ["the full length of a packet is not known"]))

    def test_frame_numbers_count_the_packets_that_were_not_read(self):
        f = Flow(4444)
        frames = f.open()
        junk = b"\xff" * 60                                     # not IP: numbered, not read
        r = self.one([junk, frames[0], junk, frames[1], frames[2], f.up(0, b"abc"), junk])
        self.assertEqual((r["first_frame"], r["last_frame"], r["client"]["runs"][0]["first_frame"]), (2, 6, 6))
        idb = block(1, struct.pack("<HHI", 1, 0, 0))
        p = self.file("n.pcapng", SHB + idb + block(6, bytes(12)) + epb(frames[0]))    # a damaged block, then the SYN
        self.assertEqual(next(sessions.read(p, []))["first_frame"], 2)

    def test_the_ranges_listed_are_bounded_and_the_rest_counted(self):
        f = Flow(4444)
        r = self.one(f.open() + [f.up(10 * k, b"abc") for k in range(1, 60)])
        self.assertEqual((len(r["client"]["missing"]), len(r["client"]["runs"]), r["client"]["gaps"]), (20, 20, 59))
        self.assertTrue(any("only the first 20" in x for x in r["limits"]), r["limits"])

    def test_a_connection_the_capture_joined_in_the_middle(self):
        f = Flow(9999, sport=50000)
        r = self.one([f.down(500, b"data"), f.up(700, b"more")])
        self.assertEqual((r["state"], r["server"]["port"], r["client"]["gaps"]), (["mid-stream"], 9999, 0))
        self.assertIn("a guess", r["client_known_by"])
        f = Flow(60000, sport=443)                            # the hello says who the client is, whatever the ports
        r = self.one([f.up(0, client_hello("x.example"))])
        self.assertEqual((r["client"]["port"], r["client_known_by"]), (443, "ClientHello"))

    def test_reused_ports_are_two_connections(self):
        a, b = Flow(80), Flow(80, isn=777_000, peer=888_000)
        get = b"GET /%d HTTP/1.1\r\n\r\n"
        first, second = [x.open() + [x.up(0, get % i), x.down(0, b"x")] for i, x in enumerate((a, b))]
        for name, frames in (("closed", first + a.close(len(get) - 1, 1) + second), ("its end not captured", first + second)):
            with self.subTest(name):
                found, _ = self.sessions(frames)
                self.assertEqual([r["request"] for r in found], ["GET /0 HTTP/1.1", "GET /1 HTTP/1.1"])
                self.assertEqual([r["client"]["gaps"] for r in found], [0, 0])

    def test_lengths_that_lie(self):
        f = Flow(80)
        good = f.open() + [f.up(0, b"GET / HTTP/1.1\r\n\r\n")]
        for name, bad in (("header shorter than TCP's", seg(C, 50000, SRV, 80, 1001, b"junk", offset=2)),
                          ("header longer than the packet", seg(C, 50000, SRV, 80, 1001, b"junk", offset=15))):
            with self.subTest(name):
                found, notes = self.sessions(good[:3] + [bad] + good[3:])
                self.assertEqual((found[0]["request"], found[0]["client"]["conflicts"]), ("GET / HTTP/1.1", 0))
                self.assertTrue(any("impossible header length" in n for n in notes), notes)
        lying = struct.pack("!H", 60000) + b"\0" * 30         # a DNS length far past the data
        self.assertEqual(self.one(Flow(53).open() + [Flow(53).up(0, lying)])["protocol"], "unknown")

    def test_output_is_escaped_and_lists_every_connection(self):
        f = Flow(80)
        p = self.capture(f.open() + [f.up(0, b"GET /\x1b[2J\xad HTTP/1.1\r\nHost: \x9b31mx\x07\r\n\r\n")])
        for args in ([], ["--json"]):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli_mod.main(["sessions", str(p), "--no-color", *args])
            self.assertEqual((code, err.getvalue()), (0, ""))
            bad = {hex(ord(c)) for c in out.getvalue() if c != "\n" and unicodedata.category(c) in cli_mod.UNSAFE}
            self.assertEqual(bad, set())
        record = json.loads(out.getvalue())
        self.assertEqual((record["host"], record["source"]), ("\x9b31mx\x07", str(p)))

    def test_only_captures_are_read_and_one_bad_file_does_not_stop_the_others(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_mod.main(["sessions", "--json", str(self.file("n.txt", "x.duckdns.org\n")), str(FIXTURE)])
        self.assertEqual(code, 2)
        self.assertIn("not a pcap or pcapng capture", err.getvalue())
        self.assertEqual([json.loads(l)["sni"] for l in out.getvalue().splitlines()],
                         [None, "cdn.update-check.net", "wiki.example.com", "victim-pc.duckdns.org"])

    def test_damaged_captures_never_stop_the_run(self):
        rnd = random.Random(1224)
        f = Flow(53)
        dns = f.open() + [f.up(0, message("victim.duckdns.org")), f.down(0, message("victim.duckdns.org", answer="8.8.8.8"))]
        for good in (pcap(dns), FIXTURE.read_bytes()):
            for _ in range(150):
                data = bytearray(good)
                for _ in range(rnd.randrange(1, 30)):
                    data[rnd.randrange(24, len(data))] = rnd.randrange(256)
                p = self.file("x.pcap", bytes(data))
                for args in (["sessions", str(p)], ["sessions", str(p), "--json"], ["analyze", str(p), "--json"]):
                    err = io.StringIO()
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                        cli_mod.main([*args, "--no-color"])
                    self.assertNotIn("Traceback", err.getvalue())


if __name__ == "__main__":
    unittest.main()
