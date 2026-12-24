"""TCP reassembly over captured packets: both directions of each connection, put back in order by sequence number.

What a capture cannot show is said, never filled in: missing bytes are gaps, and bytes sent twice with different
content (a known way to show a monitor one thing and the receiver another) are conflicts, where the first copy is
kept. Checksums and TTLs are not checked, so a segment the receiver would have dropped still counts as a copy."""

from __future__ import annotations

import struct
from bisect import bisect_right
from collections import OrderedDict
from operator import ne

MAX_HELD = 32 << 20        # bytes of content kept for all connections together
MAX_PIECES = 256           # separate runs of bytes per direction while gaps wait to fill
RELEASED_PIECES = 2        # the same, once a connection's content was dropped to stay in MAX_HELD
PIECE_COST = 200           # what one run costs in memory besides its bytes, counted in MAX_HELD
WINDOW = 1 << 30           # the largest TCP window: a sequence number further away belongs to no segment in flight
NEAR = 1 << 20             # after both FINs, data this close to the stream still belongs to it
MARK = 16                  # content kept of a stream not worth reading: enough to see a different second copy begin
FIN, SYN, RST, ACK = 1, 2, 4, 16
INF = float("inf")


class Half:
    """One direction. Offsets count from the first byte after the SYN, or from the first byte captured."""
    __slots__ = ("base", "syn", "pieces", "keep", "floor", "near", "fin", "held", "packets", "repeated", "conflicts",
                 "conflict_bytes", "conflict_at", "conflict_frame", "unchecked", "runs", "cost", "before", "strays",
                 "stray_frame", "moved", "folded", "folded_bytes", "late", "tail", "unsized", "reader", "start", "fed")

    def __init__(self, keep: int):
        self.base = self.fin = self.conflict_at = self.conflict_frame = self.stray_frame = self.reader = None
        # [start, end, content, first frame, last frame]: sorted, apart; content may stop short of end
        self.pieces: list[list] = []
        self.tail = 0                      # how far packets the capture cut short say they reached
        self.unsized = False               # the full length of a packet is not known: something could be missing
        self.keep = keep                   # content is kept for this many bytes after floor
        self.syn = self.moved = self.late = False
        self.floor = self.near = self.held = self.packets = self.repeated = self.conflicts = self.conflict_bytes = 0
        self.runs, self.cost = MAX_PIECES, PIECE_COST
        self.unchecked = self.before = self.strays = self.folded = self.folded_bytes = self.start = self.fed = 0

    def offset(self, seq: int) -> int | None:
        """Where a sequence number falls in the stream, past any number of wraparounds; None when it is too far."""
        delta = ((seq - self.base - self.near + 0x80000000) & 0xFFFFFFFF) - 0x80000000
        return self.near + delta if abs(delta) <= WINDOW else None

    def add(self, seq: int, data: bytes, frame: int = 0) -> None:
        off = self.offset(seq)
        if not self.pieces and (off is None or off < 0) and data[:2] == b"\x16\x03":
            self.base, self.near, off, self.moved = seq, 0, 0, True    # a handshake that does not follow the SYN captured
        if off is None:
            self.strays += 1
            self.stray_frame = self.stray_frame or frame
            return
        if data == b"\0" and off == (self.pieces[0][1] if self.pieces else 0) - 1:
            return                                                     # a keep-alive repeats the last byte as a zero
        if off < self.floor:
            cut = min(self.floor - off, len(data))
            self.before += cut
            off, data = off + cut, data[cut:]
        pos, end, ps = off, off + len(data), self.pieces
        i = bisect_right(ps, [off, INF])
        if i and ps[i - 1][1] > off:
            i -= 1
        while pos < end:
            nxt = ps[i] if i < len(ps) else None
            if nxt and nxt[0] <= pos:                                  # already have these bytes: compare them
                stop = min(end, nxt[1])
                self._compare(nxt, pos, data[pos - off:stop - off], frame)
                pos, i = stop, i + 1
                continue
            stop = min(end, nxt[0]) if nxt else end                     # new bytes, up to the next run
            if i and ps[i - 1][1] == pos:
                i -= 1
                self.near = stop
            else:
                ps.insert(i, [pos, pos, bytearray(), frame, frame])
                self.held += self.cost
            self._extend(ps[i], data[pos - off:stop - off], stop - pos, frame, frame)
            pos = stop
            if nxt and nxt[0] == stop:                                 # the gap before the next run is closed
                self.held -= len(nxt[2]) + self.cost
                self._extend(ps[i], nxt[2], nxt[1] - nxt[0], nxt[3], nxt[4])
                del ps[i + 1]
            else:
                i += 1
        self._fold()

    def _fold(self) -> None:
        """Over the limit of runs, stop waiting for the gap furthest from the start: it stays counted as missing."""
        while len(self.pieces) > self.runs:
            b = self.pieces.pop()
            a = self.pieces[-1]
            self.folded += 1
            self.folded_bytes += b[0] - a[1]
            self.held -= len(b[2]) + self.cost
            a[1], a[3], a[4] = b[1], min(a[3], b[3]), max(a[4], b[4])

    def _extend(self, piece: list, data, size: int, first: int, last: int) -> None:
        room = self.floor + self.keep - piece[1]
        if room > 0 and len(piece[2]) == piece[1] - piece[0]:
            data = data[:room]
            piece[2] += data
            self.held += len(data)
        piece[1] += size
        piece[3], piece[4] = min(piece[3], first), max(piece[4], last)

    def _compare(self, piece: list, pos: int, data: bytes, frame: int) -> None:
        self.repeated += len(data)
        have = piece[2][pos - piece[0]:pos - piece[0] + len(data)]
        self.unchecked += len(data) - len(have)
        if have != data[:len(have)]:
            self.conflicts += 1
            self.conflict_bytes += sum(map(ne, have, data))
            if self.conflict_at is None:
                self.conflict_frame = frame
                self.conflict_at = pos + next(k for k, (a, b) in enumerate(zip(have, data)) if a != b)

    def release(self) -> None:
        """Drop the content; from here on only which bytes were seen is followed."""
        if not self.pieces:
            return
        self.keep, self.runs = 0, RELEASED_PIECES
        self._fold()
        for p in self.pieces:
            p[2] = bytearray()
        self.held = self.cost = 0

    def trim(self, upto: int) -> None:
        """Forget content before `upto`, which lies inside the first run."""
        p = self.pieces[0]
        del p[2][:upto - p[0]]
        self.held -= upto - p[0]
        p[0] = self.floor = upto

    @property
    def bytes(self) -> int:
        return self.floor + sum(p[1] - p[0] for p in self.pieces) - self.folded_bytes

    def missing(self) -> list[tuple[int, int]]:
        """The ranges [start, end) not captured: before the first run, between runs, and up to where the FIN or a packet
        cut short says the stream reached. Gaps closed early are not among them; gaps() counts those too."""
        end = max(self.fin or 0, self.tail)
        edges = [(self.floor, self.floor), *((p[0], p[1]) for p in self.pieces), (end, end)]
        return [(a[1], b[0]) for a, b in zip(edges, edges[1:]) if b[0] > a[1]]

    def gaps(self) -> tuple[int, int]:
        """(how many, bytes) missing."""
        holes = self.missing()
        return len(holes) + self.folded, sum(b - a for a, b in holes) + self.folded_bytes

    def incomplete(self) -> list[str]:
        """Why these bytes cannot be called the whole of what this side sent; empty only when they can."""
        why = []
        if not self.syn or self.moved:
            why.append("its start was not captured")
        if self.fin is None:
            why.append("its end (FIN) was not captured")
        elif self.late or self.pieces and self.pieces[-1][1] > self.fin:
            why.append("it has bytes past its own FIN")
        if self.gaps()[0]:
            why.append("bytes are missing")
        if self.strays:
            why.append("segments could not be placed")
        if self.unsized:
            why.append("the full length of a packet is not known")
        return why


class Connection:
    __slots__ = ("ends", "halves", "opener", "first", "last", "first_frame", "last_frame", "seen", "rst", "resyn", "resyn_frame",
                 "again", "evicted", "released", "found")

    def __init__(self, ends: tuple, ts: float, frame: int, keep: int):
        self.ends = ends                                      # ((ip, port), (ip, port)), in sorted order
        self.halves = (Half(keep), Half(keep))                # what each end sent
        self.opener = self.again = None                       # the end that sent the SYN; a SYN seen while open
        self.found = None                                     # for the caller: what it recognised in the content
        self.first = self.last = ts
        self.first_frame = self.last_frame = frame            # the capture's own packet numbers, from 1
        self.seen: list[str] = []
        self.resyn, self.resyn_frame = 0, None
        self.rst = self.evicted = self.released = False

    @property
    def closed(self) -> bool:
        return self.rst or all(h.fin is not None for h in self.halves)

    def saw(self, what: str) -> None:
        if what not in self.seen:
            self.seen.append(what)


class Table:
    """The connections being followed. `finished` collects those that are over (or had to be let go), for the caller
    to take; `before_release` is called with a connection whose content is about to be dropped to stay in MAX_HELD."""

    def __init__(self, limit: int, keep: int, before_release):
        self.limit, self.keep, self.before_release = limit, keep, before_release
        self.conns: OrderedDict[tuple, Connection] = OrderedDict()      # least recently active first
        self.holding: OrderedDict[int, Connection] = OrderedDict()      # by id, in the order they began to hold content
        self.held = self.malformed = self.short = 0
        self.finished: list[Connection] = []

    def segment(self, ts: float, src: str, dst: str, seg: bytes, frame: int = 0, cut: int | None = 0) -> tuple[Connection, int] | None:
        """Follow one TCP segment. `cut`: how many of its bytes the capture left out; None when that is not known."""
        sport, dport, seq, ack = struct.unpack_from("!HHII", seg)
        size, flags = (seg[12] >> 4) * 4, seg[13]             # urgent data is read in place, as most programs do
        length = len(seg) + (cut or 0) - size                 # of the data, as sent
        if size < 20 or length < 0:                           # shorter than TCP's own header, or past the packet's end
            self.malformed += 1
            return None
        data = seg[size:]
        self.short += bool(cut)
        a, b = (src, sport), (dst, dport)
        key, side = ((a, b), 0) if a <= b else ((b, a), 1)
        if flags & SYN:
            seq = (seq + 1) & 0xFFFFFFFF                      # the SYN takes one number; data starts after it
        c = self.conns.get(key)
        if c is not None and c.again and self._answers(c.again, side, flags, seq, ack, data):
            opener, base, began, at = c.again                   # that SYN was real: a new connection began there
            self.finish(key)
            c = self._open(key, began, at)
            c.opener, c.halves[opener].base, c.halves[opener].syn = opener, base, True
            c.saw("syn")
        elif c is not None and self._over(c, side, flags, seq, data):
            c.halves[side].late |= not flags & SYN            # no SYN proves a new connection: the old one is in doubt
            self.finish(key)
            c = None
        if c is None:
            c = self._open(key, ts, frame)
        else:
            self.conns.move_to_end(key)
        c.first, c.last, c.last_frame = min(c.first, ts), max(c.last, ts), frame
        h = c.halves[side]
        h.packets += 1
        if flags & SYN:
            if h.base is None or h.base == seq:
                h.base, h.syn = seq, True
                if not flags & ACK and c.opener is None:
                    c.opener = side
                c.saw("syn-ack" if flags & ACK else "syn")
            else:                                             # an open connection does not start again: noted, not followed
                c.resyn += 1
                c.resyn_frame = c.resyn_frame or frame
                if not flags & ACK:
                    c.again = (side, seq, ts, frame)
                return c, side
        elif flags & ACK and side == c.opener and c.halves[1 - side].syn:
            c.saw("established")
        if h.base is None and (length or flags & FIN):
            h.base = seq
        if data:
            before = h.held
            h.add(seq, data, frame)
            self._account(c, h.held - before)
        h.unsized |= cut is None and bool(length or flags & FIN)
        if cut and length and (off := h.offset(seq)) is not None:
            h.tail = max(h.tail, off + length)
        if flags & FIN and h.fin is None:
            off = h.offset(seq)
            h.fin = off + length if off is not None and off >= h.floor else None
            if h.fin is not None:
                c.saw("fin")
        elif h.fin is not None and not flags & (SYN | RST) and (off := h.offset(seq)) is not None:
            # sent after the FIN: a bare ACK is one past it; anything further shows that more was sent than the FIN said
            reach = off + length - (not length and not flags & FIN)
            h.tail = max(h.tail, reach)
        if flags & RST:
            c.rst = True
            c.saw("rst")
        return c, side

    @staticmethod
    def _answers(again: tuple, side: int, flags: int, seq: int, ack: int, data: bytes) -> bool:
        """Whether this packet goes on from a SYN seen while the connection was open (reused ports, not a forged SYN)."""
        if side == again[0]:
            return bool(data) and not flags & SYN and seq == again[1]
        return flags & (SYN | ACK) == SYN | ACK and ack == again[1]

    @staticmethod
    def _over(c: Connection, side: int, flags: int, seq: int, data: bytes) -> bool:
        """Whether this packet starts another connection between the same two ends."""
        h, other = c.halves[side], c.halves[1 - side]
        if flags & SYN:
            if flags & ACK or h.base is None:
                return c.closed and h.base is not None and h.base != seq
            return c.closed or h.base != seq and not h.pieces and other.base is None
        if not data or h.base is None:
            return False
        # data at or past a FIN stays: the receiver may have dropped that FIN (a bad checksum is not seen here). Only after
        # both ends closed is data far from the stream taken for a new connection whose SYN was not captured
        off, end = h.offset(seq), max(h.fin or 0, h.pieces[-1][1] if h.pieces else 0)
        return c.closed and (off is None or not h.floor - NEAR <= off <= end + NEAR)

    def _open(self, key: tuple, ts: float, frame: int) -> Connection:
        if len(self.conns) >= self.limit:
            oldest = next(iter(self.conns))
            self.conns[oldest].evicted = True
            self.finish(oldest)
        c = self.conns[key] = Connection(key, ts, frame, self.keep)
        return c

    def _account(self, c: Connection, change: int) -> None:
        self.held += change
        if change > 0:
            self.holding.setdefault(id(c), c)
        while self.held > MAX_HELD and self.holding:
            _, old = self.holding.popitem(last=False)
            self.before_release(old)
            old.released = True
            for h in old.halves:
                self.held -= h.held
                h.release()

    def settle(self, h: Half) -> None:
        """This direction needs no more reading: keep its first bytes only, to see whether another copy differs."""
        self.held -= h.held
        start = h.pieces[0][2][:MARK]
        h.release()
        h.pieces[0][2] = start
        h.held = len(start)
        self.held += h.held

    def notes(self) -> list[str]:
        out = []
        if self.short:
            out.append(f"{self.short:,} TCP segments were captured only in part (snap length, or a forged length): the rest is missing")
        if self.malformed:
            out.append(f"{self.malformed:,} TCP segments have an impossible header length: not read")
        return out

    def finish(self, key: tuple) -> None:
        c = self.conns.pop(key)
        self.holding.pop(id(c), None)
        self.held -= sum(h.held for h in c.halves)
        self.finished.append(c)
