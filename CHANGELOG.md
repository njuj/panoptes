# Changelog

## 0.4.0

### Added
- `panoptes sessions FILE...`: one record per TCP connection of a pcap or pcapng capture: endpoints, first and last
  packet (time and frame number), states seen, bytes each way, missing ranges, overlapping copies that differ, and the protocol its content shows (TLS
  with server name and version, HTTP request line and Host, DNS, SSH banner, else `unknown`) with what it was
  recognised by. A side is `complete` only when its SYN and FIN were captured and no byte can be missing; otherwise
  the reasons are listed. Content that does not match the well-known port is listed as an observation. `--json` prints one
  record per line (`schema_version: 1`). Exit code 0, or 2 when a file could not be read.
- `analyze` reads DNS over TCP (port 53), split messages included. Before, only DNS over UDP was read.
- A TCP reassembler (`panoptes/tcp.py`): both directions, sequence wraparound, retransmissions, overlaps, any order.
  The first copy of a byte is kept; copies that differ, missing bytes, packets cut by the snap length and segments outside any
  window are counted and noted on stderr. Bounded: 32 MB of content for all connections, 256 separate runs per direction.
- `analyze --json`: each alert line has `source`, the input file whose event raised it (additive; `schema_version` stays 2). `watch` and `trap` lines have none.

### Fixed
- `analyze` missed a TLS handshake whose first segment held one byte, arrived after the second, or was sent again with
  more data, and every handshake on a connection whose short Ethernet frames were captured with their padding (the
  padding was read as data). The IP length field is now used to cut it off.
- With more than 50,000 TCP connections open, `analyze` ignored every later one. The least recently active one is now
  let go instead, and noted when its handshake was not complete.

### Security
- A usage error printed the argument argparse quotes back raw: an unknown option such as a file name that starts with
  `-` could carry terminal escapes or bidi marks to stderr. The error text is now escaped like the rest of the output.
- A binary file that is not a capture, such as a pcap whose magic number is damaged, was read as a list of names (one
  per line): its bytes became DNS lookups, random data raised alerts, and the run looked successful. It is now an
  error (exit 2). pcapng packets that name an undescribed interface, packets cut short by their block, blocks whose two
  lengths differ, packets of a link type panoptes does not read and an empty file were dropped or read without a
  word; each is now a note on stderr. A pcapng interface option that runs past its block was still read: a damaged
  timestamp-resolution option could put every packet of that interface a million times later. It is now ignored
  (microseconds, the default) and noted. Still dropped without a word until now, and noted too: pcapng packets
  on an interface whose description is damaged (shorter than 8 bytes), packet blocks too short to hold a packet
  header, a simple packet with no interface described, and lines before any `#fields` line in a file read as
  Zeek (a binary file that holds `#fields` gave no events and no note). The obsolete Packet Block (type 2),
  dropped before, is read.
- An unexpected error (a bug) now exits 2, the documented error code, with Python's traceback escaped like the
  rest of the output. Before, it left main: exit 1, which means alerts, and the traceback, which can quote
  the input, raw on stderr.
- Names, addresses and notes in text output also escape lone surrogates (they printed as `?`) and code points
  unassigned in the running Python's Unicode (category Cn, for example U+2065), which a newer Unicode may make
  format characters. Private-use characters stay as they are. JSON output already escaped both.
- The trap took the first datagram that reached its forwarding socket as the upstream's answer, from any address
  or port, with any id. Someone who could guess the port could answer a forwarded query in the upstream's place
  for every machine using the trap. The socket is now connected to the upstream and an answer must carry the
  query's id and question; others are ignored until the real answer or the 3-second timeout. Answers up to 64 KB
  are read (4 KB before, which cut large EDNS answers).
- `-v` printed a connection's or TLS handshake's address as given, and a saved event file (`--save` format) can
  hold any text there: an escape sequence in it reached the terminal. Addresses and reader notes now pass the
  same escaping as names, which now covers every control, format (tags, U+2028/U+2029 too) and separator
  character, not a fixed list.

## 0.3.1

### Output
- Text output: the severity symbols (heavy X, check mark, warning sign, bullet) are gone; the severity word
  carries the level, and the detail line under an alert moves two columns left to stay under it. JSON output is
  unchanged.

## 0.3.0

### Security
- Captures are read one packet at a time. Before, the whole file was loaded (a 50 MB pcap held 50 MB, a
  45 MB domain list 182 MB); now peak memory no longer grows with the file. A packet or block length that
  runs past the end of the file ends the read with a note instead of a guess, and a packet or block over
  16 MB (one claiming 100 MB was read whole, twice for pcapng) is skipped and noted.
- pcapng: an interface block too short to hold a link type, or an `if_tsresol` option cut before its value,
  raised `struct.error` / `IndexError` and ended the run with a traceback. The damaged interface is now
  skipped with its packets, and the rest of the capture is read.
- TCP reassembly kept every connection that started like TLS until the end of the capture: 200,000
  connections that never finished (a 12 MB capture) held 134 MB. Connections are let go at FIN or RST, at
  most 50,000 are followed at once (30 MB on the same capture), and segments that arrive early are kept
  only within the 128 KB a handshake can use.
- DNS names: the parser accepted names of any length, through compression pointers too (3,199
  characters from 10 legal pointer hops), and every rule then worked on them, quadratically in the number
  of labels (a 64 KB TLS server name took 24 ms per lookup). Names over 255 bytes are refused by the parser
  and over 253 characters ignored by the engine, as no resolver carries them. A question or record cut short
  raised `struct.error`, which killed the trap's handler thread with a traceback; it is now a `WireError`.
- Terminal injection: domain names, TLS server names, certificate fields and program paths were printed
  as they came, so escape sequences could rename the terminal, clear it or hide a line, and U+202E could
  reverse a name. Control and bidi/zero-width characters are now shown escaped (`\x1b`, `\u202e`) in the
  text output, the summary and error messages. JSON output was already escaped.
- The trap started a thread for every packet: 3,000 queries with a slow upstream held 2,327 threads.
  At most 64 queries are handled at once; past that a flood is dropped and clients ask again.
- Guard mode blocked only the exact name that raised an alert, so every chunk of a DNS tunnel was still
  forwarded upstream (10 of 10 in the test), and only names that raised or worsened an alert were blocked
  (2 of 9 names a DGA alert counted). A tunnel or exfiltration alert now blocks its whole domain (1 of
  10 forwarded) and every name a high alert counts is blocked.
- Saved events and Zeek logs: one bad line (unknown field, wrong type, `NaN`, a timestamp that is not a
  number) ended the run with a traceback. Bad lines are skipped and counted on stderr. A timestamp past
  what the platform's clock can show (pcapng resolution of one second, Zeek `1e20`) crashed the text output.
- `analyze` with several files stopped at the first one it could not read; the others are now read and
  the exit code is still 2.

### Detection
- Beacons from a browser are `info` (recorded, not shown by default): an open tab polling its site keeps
  time like an implant. The same traffic from any other program is unchanged.
- Netflix, Dropbox and the browsers' own vendors (Brave, Opera, Vivaldi, Arc) are on the list of big
  operators: Netflix's video CDN `nflxvideo.net` read as a random name, and Dropbox sync and Brave's
  updater were flagged as beacons. Across 149 CDN, update and telemetry names, `nflxvideo.net` was the
  only random-name false positive.
- Regression check against 0.2.0 on 11 inputs (the TLS fixture, simulated DGAs, tunnels, beacons, every
  listed service, a mixed capture, a Zeek log, saved events): the same alerts, severities and counts, except
  the Netflix names above.

### Output
- Every JSON alert gains `confidence` (`strong`, `moderate`, `weak`), `evidence` (the measured facts it
  rests on: interval and jitter of a beacon, the language score of a DGA, the encoded-subdomain count,
  the certificate fields and whether the name or the serial matched, the program's odd location) and
  `schema_version: 2`. Existing keys are unchanged.
- Anything skipped or cut short while reading a file is printed to stderr as `panoptes: <file>: <note>`.

### Known limitations
- Guard mode forwards a name before it is judged: a verdict needs the lookup, so the first one or two
  queries of a tunnel and every new DGA name still reach the upstream resolver. Anyone who can query the trap can get a
  domain blocked for everyone on it by sending tunnel-shaped names under it.
- In a capture the program behind a connection is unknown, so a browser tab polling a site on a timer is
  still a `high` beacon there.
- Connections followed for TLS count every TCP connection that carried data and has not closed; a capture
  with more than 50,000 of them open at once is not read for TLS after that (noted on stderr).
- Up to 256 early segments per connection are kept while a gap fills, so a hostile capture can make
  panoptes hold about as much as its own TCP payload (a 15 MB capture of such segments: 15 MB).
- `watch` and `trap` keep one entry per destination they have seen; a long run grows with the number of
  distinct names (300,000 names under one domain: 39 MB).
