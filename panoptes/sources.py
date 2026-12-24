"""Offline sources: packet captures (pcap and pcapng, as Wireshark and tcpdump write them), Zeek's dns.log,
and plain lists of domain names. Each becomes the engine's Dns and Conn events."""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import math
import os
import struct
from pathlib import Path
from typing import Iterator

from . import tcp, tls, wire
from .engine import Conn, Dns, Tls


class SourceError(ValueError):
    pass


PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
MAX_RECORD = 16 << 20      # one packet or block; real ones are at most a few hundred KB
LINK_TYPES = {0, 1, 12, 101, 113, 228, 229, 276}   # the link types _l3 reads
MAX_FLOWS = 50_000          # TCP connections followed at once; about 92 MB when every one stops inside a handshake


# packets

def _l3(link: int, data: bytes) -> bytes | None:
    """The IP packet inside a frame of the given link type."""
    if link == 1:                                      # Ethernet, with optional VLAN tags
        if len(data) < 14:
            return None
        etype, off = struct.unpack_from("!H", data, 12)[0], 14
        while etype in (0x8100, 0x88A8) and len(data) >= off + 4:
            etype, off = struct.unpack_from("!H", data, off + 2)[0], off + 4
        return data[off:] if etype in (0x0800, 0x86DD) else None
    if link == 113:                                    # Linux cooked capture
        return data[16:] if len(data) > 16 and struct.unpack_from("!H", data, 14)[0] in (0x0800, 0x86DD) else None
    if link == 276:                                    # Linux cooked capture v2
        return data[20:] if len(data) > 20 else None
    if link in (101, 12, 228, 229):                    # raw IP
        return data
    if link == 0:                                      # BSD loopback
        return data[4:]
    return None


def _ip(pkt: bytes):
    """(src, dst, proto, payload, cut) of an IPv4 or IPv6 packet, without the padding a short Ethernet frame ends with.
    `cut`: bytes the capture left out, None when that is not known: the packet does not
    say its length (left to the network card), or is a first fragment."""
    if not pkt:
        return None
    v = pkt[0] >> 4
    if v == 4 and len(pkt) >= 20:
        ihl = (pkt[0] & 0xF) * 4
        if struct.unpack_from("!H", pkt, 6)[0] & 0x1FFF:          # a later fragment
            return None
        total = struct.unpack_from("!H", pkt, 2)[0]               # 0 when the network card was to fill it in
        more = pkt[6] & 0x20                                      # the first fragment: the rest is not put back
        cut = max(0, total - len(pkt)) if total >= ihl and not more else None
        if total >= ihl:
            pkt = pkt[:total]
        return str(ipaddress.IPv4Address(pkt[12:16])), str(ipaddress.IPv4Address(pkt[16:20])), pkt[9], pkt[ihl:], cut
    if v == 6 and len(pkt) >= 40:
        nxt, off, size = pkt[6], 40, struct.unpack_from("!H", pkt, 4)[0]
        cut = max(0, 40 + size - len(pkt)) if size else None
        if size:
            pkt = pkt[:40 + size]
        while nxt in (0, 43, 60) and len(pkt) >= off + 8:           # skip extension headers
            nxt, off = pkt[off], off + 8 + pkt[off + 1] * 8
        return str(ipaddress.IPv6Address(pkt[8:24])), str(ipaddress.IPv6Address(pkt[24:40])), nxt, pkt[off:], cut
    return None


def _frames(path: Path, notes: list) -> Iterator[tuple[int, float, int, bytes]]:
    """(number, timestamp, link type, frame) for each packet, read one record at a time. Numbers start at 1 and count
    the packets that could not be read too, as Wireshark's do."""
    n = 0
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        head = f.read(24)
        if len(head) < 24:
            raise SourceError(f"{path.name}: too short to be a capture")
        magic = head[:4]
        if magic in PCAP_MAGIC:
            e = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
            link = struct.unpack_from(e + "I", head, 20)[0] & 0x0FFFFFFF
            while rec := f.read(16):
                if len(rec) < 16:
                    notes.append(f"the capture ends inside a packet header at byte {f.tell() - len(rec):,}")
                    return
                n += 1
                sec, frac, incl, _ = struct.unpack_from(e + "IIII", rec)
                at, left = f.tell() - 16, size - f.tell()
                if incl > left:                                  # cut short, or a forged length: nothing after it can be trusted
                    notes.append(f"a packet at byte {at:,} claims {incl:,} bytes, more than the file has left")
                    if incl <= MAX_RECORD:
                        yield n, sec + frac / (1e9 if nano else 1e6), link, f.read(left)
                    return
                if incl > MAX_RECORD:
                    notes.append(f"a packet at byte {at:,} claims {incl:,} bytes: skipped")
                    f.seek(incl, os.SEEK_CUR)
                    continue
                yield n, sec + frac / (1e9 if nano else 1e6), link, f.read(incl)
            return
        if magic != b"\x0a\x0d\x0d\x0a":
            raise SourceError(f"{path.name}: not a pcap or pcapng capture")
        f.seek(0)
        e, links, res = "<", [], []
        lost = {"no interface": 0, "cut": 0, "trailer": 0, "options": 0, "damaged interface": 0, "short": 0}
        while block := f.read(12):                               # type, length and the first body word
            if len(block) < 12:
                notes.append(f"the capture ends inside a block at byte {f.tell() - len(block):,}")
                return _lost(notes, lost)
            btype = struct.unpack_from(e + "I", block)[0]
            if btype == 0x0A0D0D0A:
                e = "<" if block[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
                links, res = [], []
            blen = struct.unpack_from(e + "I", block, 4)[0]
            if blen < 12 or blen - 12 > size - f.tell():
                notes.append(f"a block at byte {f.tell() - 12:,} has an impossible length ({blen:,})")
                return _lost(notes, lost)
            n += btype in (2, 3, 6)
            if blen > MAX_RECORD:
                notes.append(f"a block at byte {f.tell() - 12:,} claims {blen:,} bytes: skipped")
                f.seek(blen - 12, os.SEEK_CUR)
                continue
            raw = block[8:] + f.read(blen - 12)
            body = raw[:-4]
            if raw[-4:] != block[4:8]:
                lost["trailer"] += 1
            if btype == 1:                                           # interface description
                if len(body) < 8:
                    links.append(None)                               # keep the numbering; its packets are skipped
                    res.append(1e6)
                    continue
                links.append(struct.unpack_from(e + "H", body, 0)[0])
                res.append(1e6)
                k = 8
                while k + 4 <= len(body):                            # options: if_tsresol
                    code, ln = struct.unpack_from(e + "HH", body, k)
                    if code == 0:
                        break
                    if k + 4 + ln > len(body):                       # past its block: the value is not trusted
                        lost["options"] += 1
                        break
                    if code == 9 and ln >= 1:
                        r = body[k + 4]
                        res[-1] = 2 ** (r & 0x7F) if r & 0x80 else 10 ** r
                    k += 4 + (ln + 3) // 4 * 4
            elif btype in (2, 3, 6):                                 # packet, simple packet, enhanced packet
                if len(body) < (4 if btype == 3 else 20):
                    lost["short"] += 1
                    continue
                if btype == 3:
                    iface, ts, cap = 0, 0, len(body) - 4
                else:                                                # the obsolete block 2 has a 16-bit interface
                    iface, hi, lo, cap = struct.unpack_from(e + ("H2xIII" if btype == 2 else "IIII"), body, 0)
                    if cap > len(body) - 20:
                        lost["cut"] += 1
                if iface >= len(links):
                    lost["no interface"] += 1
                elif links[iface] is None:
                    lost["damaged interface"] += 1
                else:
                    start = 4 if btype == 3 else 20
                    yield n, (0.0 if btype == 3 else ((hi << 32) | lo) / res[iface]), links[iface], body[start:start + cap]
        _lost(notes, lost)


def _lost(notes: list, lost: dict) -> None:
    """Notes for pcapng packets and blocks that were damaged or could not be read."""
    if lost["no interface"]:
        notes.append(f"{lost['no interface']:,} packets name an interface the capture does not describe: not read")
    if lost["damaged interface"]:
        notes.append(f"{lost['damaged interface']:,} packets are on an interface whose description is damaged: not read")
    if lost["short"]:
        notes.append(f"{lost['short']:,} packet blocks are too short to hold a packet header (damaged): not read")
    if lost["cut"]:
        notes.append(f"{lost['cut']:,} packets claim more bytes than their block holds: read cut short")
    if lost["trailer"]:
        notes.append(f"{lost['trailer']:,} blocks end with a length that differs from their header (damaged)")
    if lost["options"]:
        notes.append(f"{lost['options']:,} interface descriptions have an option that runs past their block (damaged): "
                     "their timestamps are read in microseconds")


def _packets(path: Path, notes: list) -> Iterator[tuple[int, float, str, str, int, bytes, int | None]]:
    """(number, timestamp, source, destination, protocol, payload, cut) of each IP packet."""
    unknown: dict[int, int] = {}
    for n, ts, link, frame in _frames(path, notes):
        if link not in LINK_TYPES:
            unknown[link] = unknown.get(link, 0) + 1
            continue
        pkt = _l3(link, frame)
        ip = _ip(pkt) if pkt else None
        if ip:
            yield n, ts, *ip
    for link, n in sorted(unknown.items()):
        notes.append(f"{n:,} packets of link type {link} not read: panoptes reads Ethernet, Linux cooked, raw IP and loopback")


def _dns_message(data: bytes, pending: dict, ts: float, src: str, sport: int, dst: str, dport: int) -> Iterator[Dns]:
    try:
        m = wire.parse(data)
    except (wire.WireError, struct.error, ValueError):
        return
    if not m.questions:
        return
    name, qtype = m.questions[0]
    if not m.response:
        pending[(m.id, src, sport)] = (ts, name, qtype)
        return
    asked = pending.pop((m.id, dst, dport), (ts, name, qtype))
    answers = [d for _, t, _, d in m.answers if t in ("A", "AAAA")]
    yield Dns(asked[0], name, qtype, answers, m.rcode)


class _Streams:
    """Reads the TLS handshakes and DNS messages out of the TCP connections of one capture."""

    def __init__(self, pending: dict):
        self.pending = pending
        self.table = tcp.Table(MAX_FLOWS, tls.MAX_STREAM, self.cut)
        self.unread = self.gapped = self.evicted = 0
        self.odd = [0, 0]                              # connections with conflicting copies, with stray segments

    def cut(self, c: tcp.Connection) -> None:
        """The content of `c` is about to be dropped: whatever was still being read from it is lost."""
        for h in c.halves:
            if h.reader is not False and h.pieces:
                self.unread += 1
                h.reader = False

    def over(self) -> None:
        for c in self.table.finished:
            waiting = [h for h in c.halves if h.reader is not False and h.pieces and h.fin is None
                       and (h.reader != "dns" or h.fed < h.pieces[-1][1])]
            self.evicted += c.evicted and bool(waiting)
            self.gapped += not c.evicted and any(h.gaps()[0] for h in c.halves if h.reader is not False and h.pieces)
            self.odd[0] += any(h.conflicts for h in c.halves)
            self.odd[1] += any(h.strays for h in c.halves)
        self.table.finished.clear()

    def segment(self, ts: float, src: str, dst: str, payload: bytes, frame: int, cut: int | None) -> Iterator[Dns | Tls]:
        got = self.table.segment(ts, src, dst, payload, frame, cut)
        if self.table.finished:
            self.over()
        if got is None:
            return
        c, side = got
        h, (_, sport), (_, dport) = c.halves[side], c.ends[side], c.ends[1 - side]
        if not h.pieces:
            return
        first = h.pieces[0]
        if first[0] == 0 < h.start:                    # what came before the point reading began: begin again
            h.reader, h.start, h.fed = None, 0, 0
        if h.reader is None:
            head, dns = first[2], 53 in (sport, dport)
            tls_like = b"\x16\x03".startswith(head[:2])
            if tls_like and len(head) < (6 if dns else 2):
                return
            if tls_like and (not dns or head[5] in (1, 2, 11)):   # on port 53, 16 03 could be the length of a DNS message
                h.reader, h.start = tls.Stream(), first[0]
            elif first[0]:
                return                                 # wait for the start
            elif dns:
                h.reader = "dns"
            else:                                      # not TLS, or the capture joined it mid-stream
                self.table.settle(h)
                h.reader = False
        if h.reader is False:
            return
        run = next((p for p in h.pieces if p[0] <= h.start + h.fed <= p[1]), None)
        if run is None:
            return
        if h.reader == "dns":
            yield from self._dns(h, run, ts, src, sport, dst, dport)
        else:
            yield from self._tls(c, side, run, ts, src, sport, dst, dport)
        if h.reader and len(run[2]) < run[1] - run[0]:
            self.unread += 1                           # content past the limit is not kept
            h.reader = False

    def _dns(self, h: tcp.Half, run: list, ts, src, sport, dst, dport) -> Iterator[Dns]:
        """The length-prefixed messages of DNS over TCP (RFC 1035 4.2.2)."""
        data = run[2]
        while (at := h.fed - run[0]) + 2 <= len(data):
            n = int.from_bytes(data[at:at + 2], "big")
            if n < 12:                                 # shorter than a DNS header: not DNS
                h.reader = False
                self.table.settle(h)
                return
            if at + 2 + n > len(data):
                break
            yield from _dns_message(bytes(data[at + 2:at + 2 + n]), self.pending, ts, src, sport, dst, dport)
            h.fed += 2 + n
        if h.fed - run[0] > tls.MAX_STREAM // 2:       # a long-lived connection: let go of messages already read
            before = h.held
            h.trim(h.fed)
            self.table.held += h.held - before

    def _tls(self, c: tcp.Connection, side: int, run: list, ts, src, sport, dst, dport) -> Iterator[Tls]:
        h, stream = c.halves[side], c.halves[side].reader
        chunk = bytes(run[2][h.start + h.fed - run[0]:])
        h.fed += len(chunk)
        for mtype, body in stream.feed(chunk):
            if mtype == 1:                             # ClientHello
                name = c.found = tls.sni(body)
                stream.done = True
                if name:
                    yield Tls(ts, dst, dport, sni=name)
            elif mtype == 11:                          # the server's Certificate (TLS 1.2 and older)
                stream.done = True
                cert = tls.leaf_cert(body)
                if cert:
                    yield Tls(ts, src, sport, sni=c.found, subject=tls.dn(cert.subject),
                              issuer=tls.dn(cert.issuer), serial=cert.serial)
        if stream.done:                                # keep what was read: a second, different copy may still come
            h.reader, h.keep = False, min(h.keep, h.start + h.fed)

    def notes(self) -> Iterator[str]:
        for key in list(self.table.conns):
            self.table.finish(key)
        self.over()
        if self.evicted:
            yield (f"more than {MAX_FLOWS:,} TCP connections open at once: {self.evicted:,} let go before their TLS "
                   "handshake or DNS message was complete")
        if self.unread:
            yield f"{self.unread:,} TCP streams not read to the end of their TLS handshake or DNS messages: a memory limit was reached"
        if self.gapped:
            yield (f"{self.gapped:,} TCP connections have bytes missing from the capture where a TLS handshake or DNS message "
                   "was expected: not read past the gap")
        if self.odd[0]:
            yield (f"{self.odd[0]:,} TCP connections carry the same bytes twice with different content (the first copy was read): "
                   "a known way to hide traffic from a monitor; `panoptes sessions` shows which")
        if self.odd[1]:
            yield f"{self.odd[1]:,} TCP connections have segments whose sequence number is outside any window: not read"
        yield from self.table.notes()


def from_capture(path: Path, notes: list | None = None) -> Iterator[Dns | Conn | Tls]:
    notes = [] if notes is None else notes
    pending: dict[tuple, tuple[float, str, str]] = {}
    streams = _Streams(pending)
    syns: dict[tuple, Conn] = {}
    for n, ts, src, dst, proto, payload, cut in _packets(path, notes):
        if proto == 17 and len(payload) >= 8:
            sport, dport = struct.unpack_from("!HH", payload, 0)
            if 53 in (sport, dport) or 5353 in (sport, dport):
                yield from _dns_message(payload[8:], pending, ts, src, sport, dst, dport)
        elif proto == 6 and len(payload) >= 20:
            sport, dport = struct.unpack_from("!HH", payload, 0)
            flags = payload[13]
            if flags & 0x02 and not flags & 0x10:                    # SYN without ACK: a new outbound connection
                syns[(src, sport, dst, dport)] = Conn(ts, dst, dport, "tcp")
            yield from streams.segment(ts, src, dst, payload, n, cut)
            if payload[(payload[12] >> 4) * 4:]:
                c = syns.pop((src, sport, dst, dport), None)
                if c:
                    yield c                                          # after its ClientHello, which may name it
    notes.extend(streams.notes())
    for (_, _, _), (ts, name, qtype) in pending.items():           # queries that never got an answer
        yield Dns(ts, name, qtype, [], "NOANSWER")
    yield from sorted(syns.values(), key=lambda c: c.ts)            # connections that never sent data


# logs

def _lines(path: Path):
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            yield line.rstrip("\n")


def _skipped(notes: list, bad: int, first: int):
    if bad:
        notes.append(f"{bad:,} line{'s' if bad > 1 else ''} could not be read and {'were' if bad > 1 else 'was'} skipped "
                     f"(first: line {first})")


def from_zeek(path: Path, notes: list | None = None) -> Iterator[Dns]:
    notes = [] if notes is None else notes
    fields: list[str] = []
    bad = first = headless = 0
    for i, line in enumerate(_lines(path), 1):
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if line.startswith("#"):
            continue
        if not fields:                  # a Zeek log has no data before its #fields line
            headless += 1
            continue
        row = dict(zip(fields, line.split("\t")))
        try:
            ts = float(row.get("ts", 0) or 0)
        except ValueError:
            ts = math.nan
        if not math.isfinite(ts):
            bad, first = bad + 1, first or i
            continue
        answers = [a for a in row.get("answers", "-").split(",") if a not in ("-", "")]
        yield Dns(ts, row.get("query", ""), row.get("qtype_name", "A"),
                  [a for a in answers if a.replace(".", "").replace(":", "").isalnum()], row.get("rcode_name", "NOERROR"))
    _skipped(notes, bad, first)
    if headless:
        notes.append(f"{headless:,} lines come before any #fields line: not read as Zeek")


# field types of the saved events, as their annotations spell them
FIELD_TYPES = {"float": (int, float), "int": int, "str": str, "list[str]": list}


def _event(d: dict) -> Dns | Conn | Tls:
    kind = d.pop("kind", "dns")
    ev = Dns(**d) if kind == "dns" else Tls(**d) if kind == "tls" else Conn(**d)
    for f in dataclasses.fields(ev):
        v = getattr(ev, f.name)
        if v is None and f.type.endswith("None"):
            continue
        if (not isinstance(v, FIELD_TYPES[f.type.removesuffix(" | None")]) or isinstance(v, bool)
                or isinstance(v, float) and not math.isfinite(v) or isinstance(v, list) and not all(isinstance(x, str) for x in v)):
            raise ValueError(f"{f.name} has the wrong type")
    return ev


def from_jsonl(path: Path, notes: list | None = None) -> Iterator[Dns | Conn | Tls]:
    """panoptes' own --save format, one event per line."""
    notes = [] if notes is None else notes
    bad = first = 0
    for i, line in enumerate(_lines(path), 1):
        if not line.strip():
            continue
        try:
            ev = _event(json.loads(line))
        except (ValueError, TypeError, AttributeError):
            bad, first = bad + 1, first or i
            continue
        yield ev
    _skipped(notes, bad, first)


def from_list(path: Path) -> Iterator[Dns]:
    for i, line in enumerate(_lines(path)):
        name = line.strip().split()[0] if line.strip() and not line.startswith("#") else ""
        if name:
            yield Dns(float(i), name)


def read(path: Path, notes: list | None = None) -> Iterator[Dns | Conn | Tls]:
    """Events from one file; anything skipped or cut short is described in `notes`."""
    with path.open("rb") as f:
        head = f.read(4096)
    if head[:4] in PCAP_MAGIC or head[:4] == b"\x0a\x0d\x0d\x0a":
        return from_capture(path, notes)
    if not head and notes is not None:
        notes.append("the file is empty")
    text = head.decode("utf-8", errors="replace")
    if text.startswith("#separator") or "#fields" in text:
        return from_zeek(path, notes)
    if text.lstrip().startswith("{"):
        return from_jsonl(path, notes)
    if b"\0" in head:                  # a damaged capture or another binary file: never read it as a list of names
        raise SourceError(f"{path.name}: not a capture, Zeek log, saved events or list of names (binary data)")
    return from_list(path)
