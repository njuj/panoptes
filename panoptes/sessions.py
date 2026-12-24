"""One record per TCP connection of a capture: who, when, how much, what is missing, and which protocol its first
bytes are, read from the content and not from the port. Only header fields are taken from the content."""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Iterator

from . import sources, tcp, tls, wire

KEEP = 32 * 1024                  # bytes of each direction kept: what a first message needs, and where copies are compared
MAX_LISTED = 20                   # runs and missing ranges listed per direction; `gaps` counts them all
MAX_FIELD = 256                   # characters of one field taken from the content
SCHEMA_VERSION = 1

# what a well-known port is registered for; the protocols of the second line are not recognised here
WELL_KNOWN = {53: "DNS", 22: "SSH", 80: "HTTP", 443: "TLS", 853: "TLS",
              21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 445: "SMB", 3389: "RDP"}
ASKING = {"ClientHello", "request line", "length-prefixed query"}        # what only a client sends
RECOGNISED = {"DNS", "SSH", "HTTP", "TLS"}

REQUEST = re.compile(rb"[A-Z]{3,20} [^ \r\n]+ HTTP/\d(?:\.\d)?(?=\r?\n)")
STATUS = re.compile(rb"HTTP/\d(?:\.\d)? \d{3}(?=[ \r\n])")
HOST = re.compile(rb"\r?\nhost:[ \t]*([^\r\n]*)", re.I)
BANNER = re.compile(rb"SSH-\d\.\d{1,2}-[^\r\n]*")


def _text(raw: bytes) -> str:
    text = raw.decode("latin-1")
    return text if len(text) <= MAX_FIELD else text[:MAX_FIELD] + "... (cut)"


def _tls(data: bytes) -> dict | None:
    if len(data) < 6 or data[0] != 22 or data[1] != 3 or data[2] > 4 or data[5] not in (1, 2):
        return None
    kind = "ClientHello" if data[5] == 1 else "ServerHello"
    for mtype, body in tls.Stream().feed(data):
        if mtype == data[5]:
            found = {"protocol": "TLS", "recognised_by": kind, "version": tls.version(body, mtype == 2),
                     "version_from": "ServerHello" if mtype == 2 else "ClientHello (newest offered)"}
            return found if mtype == 2 else {**found, "sni": tls.sni(body)}
        break
    return {"protocol": "TLS", "recognised_by": f"the start of a {kind} (the rest was not captured or not kept)"}


def _http(data: bytes) -> dict | None:
    if m := REQUEST.match(data):
        head = data[m.end():].split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
        host = HOST.search(head)
        return {"protocol": "HTTP", "recognised_by": "request line", "request": _text(m[0]),
                "host": _text(host[1].strip()) if host else None}
    if m := STATUS.match(data):
        return {"protocol": "HTTP", "recognised_by": "status line", "status": _text(m[0])}
    return None


def _ssh(data: bytes) -> dict | None:
    m = BANNER.match(data[:1024])
    return {"protocol": "SSH", "recognised_by": "version banner", "banner": _text(m[0])} if m else None


def _dns(data: bytes) -> dict | None:
    """A length-prefixed DNS message: exact length, the standard query opcode, one question of a known type."""
    if len(data) < 14 or (n := int.from_bytes(data[:2], "big")) < 17 or len(data) < 2 + n:
        return None
    _, flags, questions = struct.unpack_from("!HHH", data, 2)
    if flags & 0x7840 or questions != 1:
        return None
    try:
        m = wire.parse(data[2:2 + n])
    except (wire.WireError, struct.error, ValueError):
        return None
    name, qtype = m.questions[0]
    if qtype not in wire.TYPE_IDS:
        return None
    return {"protocol": "DNS", "recognised_by": "length-prefixed " + ("response" if m.response else "query"),
            "query": _text(name.encode("latin-1", "replace")), "qtype": qtype}


def _recognise(c: tcp.Connection) -> None:
    """Sets c.found from the first captured run of each direction, once, before that content is dropped."""
    if c.released:
        return
    found = []
    for h in c.halves:
        data = bytes(h.pieces[0][2]) if h.pieces else b""
        got = next((r for read in (_tls, _http, _ssh, _dns) if (r := read(data))), None)
        found.append(got)
    c.found = found


def _side(h: tcp.Half, end: tuple) -> dict:
    count, size = h.gaps()
    return {"ip": end[0], "port": end[1], "packets": h.packets, "bytes": h.bytes, "gaps": count, "gap_bytes": size,
            "complete": not h.incomplete(), "incomplete": h.incomplete(),
            "missing": [{"start": a, "end": b} for a, b in h.missing()[:MAX_LISTED]],
            "runs": [{"start": p[0], "end": p[1], "first_frame": p[3], "last_frame": p[4]} for p in h.pieces[:MAX_LISTED]],
            "repeated_bytes": h.repeated, "conflicts": h.conflicts, "conflict_bytes": h.conflict_bytes,
            "conflict_at": h.conflict_at, "conflict_frame": h.conflict_frame}


def _record(c: tcp.Connection) -> dict:
    _recognise(c)
    asked = [i for i, r in enumerate(c.found) if r and r["recognised_by"] in ASKING]
    if c.opener is not None:
        client, known_by = c.opener, "SYN"
    elif len(asked) == 1:
        client, known_by = asked[0], c.found[asked[0]]["recognised_by"]
    else:
        client, known_by = int(c.ends[0][1] < c.ends[1][1]), "higher port (a guess: its SYN was not captured)"
    order = (client, 1 - client)
    names = ("client", "server")
    halves = [c.halves[i] for i in order]
    found = [c.found[i] for i in order]
    # a hello or request says more than the answer to it; a ServerHello knows the version that was agreed on
    app = dict(found[0] or found[1] or {"protocol": "unknown", "recognised_by": None})
    if found[0] and found[1] and app["protocol"] == found[1]["protocol"] == "TLS" and found[1].get("version"):
        app.update(version=found[1]["version"], version_from=found[1]["version_from"])
    protocol, port = app.pop("protocol"), c.ends[order[1]][1]

    seen = []
    want = WELL_KNOWN.get(port)
    if want and protocol not in ("unknown", want):
        seen.append(("port-mismatch", f"the content is {protocol}, on port {port}, which is registered for {want}", None))
    elif want in RECOGNISED and protocol == "unknown" and halves[0].syn and halves[0].bytes and not halves[0].gaps()[0] \
            and not c.released:
        seen.append(("port-mismatch", f"the client's first bytes are not recognised as {want}, on port {port}, which is "
                                      f"registered for it", None))
    if found[0] and found[1] and found[0]["protocol"] != found[1]["protocol"]:
        seen.append(("mixed-protocols", f"the client sent {found[0]['protocol']}, the server {found[1]['protocol']}", None))
    for name, h in zip(names, halves):
        if h.conflicts:
            seen.append(("overlap-conflict", f"{name}: {h.conflicts:,} segments repeat bytes with different content "
                                             f"({h.conflict_bytes:,} bytes differ, first at offset {h.conflict_at:,}); "
                                             "the first copy was kept", h.conflict_frame))
        if h.strays:
            seen.append(("stray-segments", f"{name}: {h.strays:,} segments with a sequence number outside any window: not placed", h.stray_frame))
        if h.moved:
            seen.append(("sequence-jump", f"{name}: the first data does not follow the SYN's sequence number", None))
        if h.before:
            seen.append(("before-start", f"{name}: {h.before:,} bytes come before the first byte of the stream as captured: not placed", None))
    if c.resyn:
        seen.append(("second-syn", f"{c.resyn:,} SYN packets with another sequence number while the connection was open", c.resyn_frame))

    limits = []
    if c.evicted and not c.closed:
        limits.append("let go early: too many connections open at once; later packets of it are a record of their own")
    if c.released:
        limits.append("its content was dropped early to stay in the memory limit: later bytes were not read or compared")
    for name, h in zip(names, halves):
        if h.unchecked:
            limits.append(f"{name}: {h.unchecked:,} repeated bytes were not compared (only the first {KEEP:,} bytes of a direction are kept)")
        if h.folded:
            limits.append(f"{name}: {h.folded:,} gaps were closed early (too many at once): counted as missing but not listed, and "
                          "data that filled them later counts as repeated")
        if max(len(h.pieces), len(h.missing())) > MAX_LISTED:
            limits.append(f"{name}: only the first {MAX_LISTED} runs and missing ranges are listed")
    return {"client": _side(halves[0], c.ends[order[0]]), "server": _side(halves[1], c.ends[order[1]]),
            "client_known_by": known_by,
            "first": c.first, "last": c.last, "first_frame": c.first_frame, "last_frame": c.last_frame,
            "complete": not any(h.incomplete() for h in halves), "state": c.seen if c.opener is not None else ["mid-stream", *c.seen],
            "protocol": protocol, **app, "observations": [{"kind": k, "detail": d, "frame": f} for k, d, f in seen], "limits": limits,
            "schema_version": SCHEMA_VERSION}


def read(path: Path, notes: list) -> Iterator[dict]:
    """The connections of a capture: in the order they began, except that ones let go early to stay within the limits
    come first."""
    with path.open("rb") as f:
        magic = f.read(4)
    if magic not in sources.PCAP_MAGIC and magic != b"\x0a\x0d\x0d\x0a":
        raise sources.SourceError(f"{path.name}: not a pcap or pcapng capture (sessions reads packets only)")
    table = tcp.Table(sources.MAX_FLOWS, KEEP, _recognise)
    early = dropped = 0
    for frame, ts, src, dst, proto, payload, cut in sources._packets(path, notes):
        if proto != 6 or len(payload) < 20:
            continue
        table.segment(ts, src, dst, payload, frame, cut)
        for c in table.finished:
            early += c.evicted and not c.closed
            dropped += c.released
            yield _record(c)
        table.finished.clear()
    for key in sorted(table.conns, key=lambda k: table.conns[k].first):
        table.finish(key)
        c = table.finished.pop()
        dropped += c.released
        yield _record(c)
    if early:
        notes.append(f"more than {sources.MAX_FLOWS:,} TCP connections at once: {early:,} open ones were let go early")
    if dropped:
        notes.append(f"the content of {dropped:,} connections was dropped early to stay in {tcp.MAX_HELD >> 20} MB: what came "
                     "later was not read or compared")
    notes.extend(table.notes())
