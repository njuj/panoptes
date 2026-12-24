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

from . import tls, wire
from .engine import Conn, Dns, Tls


class SourceError(ValueError):
    pass


PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
MAX_RECORD = 16 << 20      # one packet or block; real ones are at most a few hundred KB
LINK_TYPES = {0, 1, 12, 101, 113, 228, 229, 276}   # the link types _l3 reads
MAX_FLOWS = 50_000          # TCP connections followed at once; about 30 MB when every one is left open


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
    """(src, dst, proto, payload) of an IPv4 or IPv6 packet."""
    if not pkt:
        return None
    v = pkt[0] >> 4
    if v == 4 and len(pkt) >= 20:
        ihl = (pkt[0] & 0xF) * 4
        if struct.unpack_from("!H", pkt, 6)[0] & 0x1FFF:          # a later fragment
            return None
        return str(ipaddress.IPv4Address(pkt[12:16])), str(ipaddress.IPv4Address(pkt[16:20])), pkt[9], pkt[ihl:]
    if v == 6 and len(pkt) >= 40:
        nxt, off = pkt[6], 40
        while nxt in (0, 43, 60) and len(pkt) >= off + 8:           # skip extension headers
            nxt, off = pkt[off], off + 8 + pkt[off + 1] * 8
        return str(ipaddress.IPv6Address(pkt[8:24])), str(ipaddress.IPv6Address(pkt[24:40])), nxt, pkt[off:]
    return None


def _frames(path: Path, notes: list) -> Iterator[tuple[float, int, bytes]]:
    """(timestamp, link type, frame) for each packet, read one record at a time."""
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
                sec, frac, incl, _ = struct.unpack_from(e + "IIII", rec)
                at, left = f.tell() - 16, size - f.tell()
                if incl > left:                                  # cut short, or a forged length: nothing after it can be trusted
                    notes.append(f"a packet at byte {at:,} claims {incl:,} bytes, more than the file has left")
                    if incl <= MAX_RECORD:
                        yield sec + frac / (1e9 if nano else 1e6), link, f.read(left)
                    return
                if incl > MAX_RECORD:
                    notes.append(f"a packet at byte {at:,} claims {incl:,} bytes: skipped")
                    f.seek(incl, os.SEEK_CUR)
                    continue
                yield sec + frac / (1e9 if nano else 1e6), link, f.read(incl)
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
                    yield (0.0 if btype == 3 else ((hi << 32) | lo) / res[iface]), links[iface], body[start:start + cap]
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


def _tls_segment(flows: dict, names: dict, ts: float, src: str, sport: int, dst: str, dport: int, seq: int,
                 data: bytes) -> Iterator[Tls]:
    """Follow one direction of a TCP connection through its TLS handshake, segments put back in order."""
    key = (src, sport, dst, dport)
    f = flows.get(key)
    if f is None:
        if key in flows or data[:1] != b"\x16" or data[1:2] != b"\x03":
            flows[key] = None                          # not TLS, or the capture joined it mid-stream
            return
        if len(flows) >= MAX_FLOWS:
            return
        f = flows[key] = [tls.Stream(), seq, {}]
    stream, expect, early = f
    if seq != expect:
        if 0 < (seq - expect) & 0xFFFFFFFF < tls.MAX_STREAM and len(early) < 256:
            early[seq] = data                          # arrived before a gap: keep it until the gap fills
        return                                         # (or a retransmission of what we already have)
    chunks = [data]
    expect = (seq + len(data)) & 0xFFFFFFFF
    while expect in early:
        chunks.append(early.pop(expect))
        expect = (expect + len(chunks[-1])) & 0xFFFFFFFF
    f[1] = expect
    for mtype, body in stream.feed(b"".join(chunks)):
        if mtype == 1:                                 # ClientHello
            name = names[key] = tls.sni(body)
            stream.done = True
            if name:
                yield Tls(ts, dst, dport, sni=name)
        elif mtype == 11:                              # the server's Certificate (TLS 1.2 and older)
            stream.done = True
            cert = tls.leaf_cert(body)
            if cert:
                yield Tls(ts, src, sport, sni=names.get((dst, dport, src, sport)), subject=tls.dn(cert.subject),
                          issuer=tls.dn(cert.issuer), serial=cert.serial)
    if stream.done:
        flows[key] = None


def from_capture(path: Path, notes: list | None = None) -> Iterator[Dns | Conn | Tls]:
    notes = [] if notes is None else notes
    pending: dict[tuple, tuple[float, str, str]] = {}
    flows: dict[tuple, list | None] = {}
    names: dict[tuple, str | None] = {}
    syns: dict[tuple, Conn] = {}
    full = 0
    unknown: dict[int, int] = {}
    for ts, link, frame in _frames(path, notes):
        if link not in LINK_TYPES:
            unknown[link] = unknown.get(link, 0) + 1
            continue
        pkt = _l3(link, frame)
        ip = _ip(pkt) if pkt else None
        if not ip:
            continue
        src, dst, proto, payload = ip
        if proto == 17 and len(payload) >= 8:
            sport, dport = struct.unpack_from("!HH", payload, 0)
            if 53 not in (sport, dport) and 5353 not in (sport, dport):
                continue
            try:
                m = wire.parse(payload[8:])
            except (wire.WireError, struct.error, ValueError):
                continue
            if not m.questions:
                continue
            name, qtype = m.questions[0]
            if not m.response:
                pending[(m.id, src, sport)] = (ts, name, qtype)
                continue
            asked = pending.pop((m.id, dst, dport), (ts, name, qtype))
            answers = [d for _, t, _, d in m.answers if t in ("A", "AAAA")]
            yield Dns(asked[0], name, qtype, answers, m.rcode)
        elif proto == 6 and len(payload) >= 20:
            sport, dport = struct.unpack_from("!HH", payload, 0)
            flags = payload[13]
            if flags & 0x02 and not flags & 0x10:                    # SYN without ACK: a new outbound connection
                syns[(src, sport, dst, dport)] = Conn(ts, dst, dport, "tcp")
            data = payload[(payload[12] >> 4) * 4:]
            key = (src, sport, dst, dport)
            if data:
                full += len(flows) >= MAX_FLOWS and key not in flows
                yield from _tls_segment(flows, names, ts, src, sport, dst, dport, struct.unpack_from("!I", payload, 4)[0], data)
                c = syns.pop(key, None)
                if c:
                    yield c                                          # after its ClientHello, which may name it
            if flags & 0x05:                                         # FIN or RST: this direction is over
                flows.pop(key, None)
    for link, n in sorted(unknown.items()):
        notes.append(f"{n:,} packets of link type {link} not read: panoptes reads Ethernet, Linux cooked, raw IP and loopback")
    if full:
        notes.append(f"more than {MAX_FLOWS:,} TCP connections open at once: {full:,} segments of later ones not read for TLS")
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
