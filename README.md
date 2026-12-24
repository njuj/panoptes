# panoptes

**See every DNS lookup and outbound connection, the program behind each one, and which of them look like malware.** It reads TLS handshakes too, so a C2 server still using its RAT's default certificate is named, and so is a destination whose lookup went over DNS over HTTPS. That covers C2 beacons, domain-generation algorithms, DNS tunneling and exfiltration, RAT default ports, dynamic DNS, mining pools, and stealers phoning home. Its DNS trap works like ApateDNS: it can sinkhole every name for malware analysis, or forward normally and block only the names it flags. It needs nothing but Python's standard library.

[![ci](https://github.com/njuj/panoptes/actions/workflows/ci.yml/badge.svg)](https://github.com/njuj/panoptes/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-c77dff?labelColor=0b0f17)
![deps](https://img.shields.io/badge/dependencies-0-c77dff?labelColor=0b0f17)
![license](https://img.shields.io/badge/license-MIT-c77dff?labelColor=0b0f17)

<p align="center"><img src="docs/banner.svg" width="100%" alt="panoptes: how it works"/></p>

<p align="center"><img src="docs/demo.svg" width="100%" alt="panoptes running in a terminal"/></p>

*Argus Panoptes, the hundred-eyed watchman of Greek myth, never slept with every eye at once.*

```text
$ panoptes analyze tests/fixtures/tls.pcap -v
14:42:07  TLS  -                      203.0.113.66:6606 certificate CN=AsyncRAT Server
14:42:07  CRITICAL AsyncRAT server certificate on 203.0.113.66:6606  T1573.002
          └ the server presented 'CN=AsyncRAT Server': the certificate AsyncRAT generates out of the box, so this is almost certainly its controller
14:42:12  TLS  -                      203.0.113.80:443 hello cdn.update-check.net
14:42:12  TLS  -                      203.0.113.80:443 certificate O=cobaltstrike, OU=AdvancedPenTesting, CN=Major Cobalt Strike
14:42:12  CRITICAL Cobalt Strike server certificate on cdn.update-check.net:443  T1573.002
          └ the server presented 'O=cobaltstrike, OU=AdvancedPenTesting, CN=Major Cobalt Strike', serial 146473198: the certificate Cobalt Strike generates out of the box, so this is almost certainly its controller
14:42:17  TLS  -                      198.51.100.10:443 hello wiki.example.com
14:42:17  TLS  -                      198.51.100.10:443 certificate CN=wiki.example.com, O=Example Intranet
14:42:22  TLS  -                      198.51.100.77:443 hello victim-pc.duckdns.org
14:42:22  HIGH     victim-pc.duckdns.org: dynamic dns  T1568
          └ dynamic DNS: a free name that follows a home IP, the classic address of a RAT's controller

 panoptes v0.3.1  ·  1 file(s)  ·  10 events  ·  0s
   CRITICAL AsyncRAT server certificate on 203.0.113.66:6606
   CRITICAL Cobalt Strike server certificate on cdn.update-check.net:443
   HIGH     victim-pc.duckdns.org: dynamic dns
 2 critical  ·  1 high
```

Four real TLS handshakes made by OpenSSL ([`tests/make_tls_capture.py`](tests/make_tls_capture.py)), with TCP segments out of order and sent twice, as captures show them. Two servers still use the certificate their framework generates (AsyncRAT's `CN=AsyncRAT Server`, Cobalt Strike's `Major Cobalt Strike` with serial 146473198). The third is an ordinary self-signed intranet certificate and stays quiet. The fourth is TLS 1.3: its certificate is encrypted and no DNS lookup was captured, but the name in the ClientHello is enough to flag a duckdns controller.

The DNS trap, in a real run on Windows:

```text
$ panoptes trap --guard -v
 panoptes v0.1.0  ·  DNS trap on 127.0.0.1:53  ·  forwarding to 1.1.1.1, sinkholing names flagged high or worse

14:55:01  DNS  nslookup.exe     github.com A → 20.233.83.145
14:55:01  DNS  nslookup.exe     victim-pc.duckdns.org A → NXDOMAIN  [blocked (sinkholed to 127.0.0.1)]
14:55:01  HIGH     victim-pc.duckdns.org: dynamic dns  nslookup.exe (pid 9624)  T1568
          └ dynamic DNS: a free name that follows a home IP, the classic address of a RAT's controller
14:55:01  CRITICAL pool.supportxmr.com: mining pool  nslookup.exe (pid 13720)  T1496
14:55:02  HIGH     Data hidden in DNS names sent to exfil-test.net  nslookup.exe (pid 9644)  T1048.003
          └ 1 distinct encoded subdomain (a 50-character label, hex-encoded): DNS tunneling or exfiltration
14:55:02  HIGH     Machine-generated domain names from nslookup.exe  nslookup.exe (pid 10548)  T1568.002
          └ 1 random-looking domain, latest qxzvbnmkwprtyl.com (reads like language 2.9/9)
```

That was a real run on Windows: real lookups, real answers, and the program behind each one identified from the socket that asked.

## Four ways to use it

```bash
pip install git+https://github.com/njuj/panoptes

panoptes watch                     # this Windows machine, live: every connection and lookup, with its program
panoptes trap --sinkhole 10.0.0.5  # a DNS server for malware analysis: every name answers with your listener
panoptes analyze capture.pcapng    # Wireshark/tcpdump captures, Zeek dns.log, saved events or a list of domains
panoptes sessions capture.pcapng   # one record per TCP connection of a capture, with the protocol its content shows
```

| mode | what it sees | needs |
|---|---|---|
| `watch` | every new TCP connection (IPv4 and IPv6) and the program that opened it. With the DNS Client log on, also every lookup, its answer, and the program that asked | Windows; `panoptes enable-dns-log` once as administrator for lookups |
| `trap` | every question sent to it. `--sinkhole IP` answers all of them with your address (ApateDNS-style), `--nxdomain` says no name exists, `--guard` forwards normally but sinkholes flagged names, and with no option it forwards and watches | point a machine's or VM's DNS at it; port 53 |
| `analyze` | pcap and pcapng (Ethernet, Linux SLL, raw IP, VLANs; IPv4 and IPv6): DNS over UDP and TCP, connections and TLS handshakes (the server name, and the certificate up to TLS 1.2), with TCP segments put back in order. Also Zeek `dns.log`, panoptes' own `--save` files, plain domain lists | nothing |
| `sessions` | the TCP connections of pcap and pcapng files, see [Sessions](#sessions) | nothing |

`--json` prints one alert per line for a SIEM, with its `confidence` and `evidence` (see [How sure is it](#how-sure-is-it)) and `schema_version: 2`; with `analyze`, `source` names the file whose event raised the line. `-v` prints every lookup and connection as it happens. `--save events.jsonl` records them all so you can analyze them again later. Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` alerts, `2` it could not run (a bad option, a port the trap cannot listen on, `watch` off Windows, `enable-dns-log` refused, an unexpected error: Python's traceback, escaped, on stderr) or could not read one of the files, including a binary file that is not a capture (the others are still read and their alerts printed).

## Sessions

```text
$ panoptes sessions capture.pcap
14:42:12  10.0.0.5:50101 → 198.51.100.9:80  TLS 1.3  0.1s  517 B sent, 0 B received  syn syn-ack established fin · complete · frames 1-8
          └ sni: cdn.update-check.net, recognised by: ClientHello
          └ observed: the content is TLS, on port 80, which is registered for HTTP
14:42:12  10.0.0.5:50102 → 198.51.100.9:8080  HTTP  0.1s  52 B sent, 21 B received  syn syn-ack established · incomplete · frames 9-15
          └ request: GET /status HTTP/1.1, host: intranet.example.com, recognised by: request line
          └ client incomplete: its end (FIN) was not captured
          └ server incomplete: its end (FIN) was not captured, bytes are missing
          └ missing from the server: 883 bytes, at 17-899
          └ observed: client: 1 segments repeat bytes with different content (5 bytes differ, first at offset 6); the first copy was kept (frame 13)
```

A synthetic capture: a ClientHello cut after its first byte and sent in reverse order, and an HTTP request partly sent again with another path.

`sessions` puts each TCP connection back together from its packets and prints one record per connection; `--json` prints one JSON object per line, with `schema_version: 1` and `source`. It raises no alerts: exit code `0`, or `2` when a file could not be read.

| field | meaning |
|---|---|
| `client`, `server` | address, port, packets, distinct stream `bytes` captured. `complete` is true only when the start (SYN) and end (FIN) were captured and no byte between them can be missing; otherwise `incomplete` says why. It says nothing about conflicts. `gaps` and `gap_bytes` count what is missing, `missing` lists the ranges (`start` up to, not including, `end`, counted from the first byte after the SYN) and `runs` the ranges captured, each with the `first_frame` and `last_frame` it came from; both list the first 20. `repeated_bytes`; `conflicts`, `conflict_bytes`, `conflict_at`, `conflict_frame` (the same bytes sent again with different content) |
| `client_known_by` | `SYN`, or what only a client sends (`ClientHello`, `request line`, `length-prefixed query`), or a guess from the port numbers |
| `first`, `last` | earliest and latest packet time, in seconds since 1970 |
| `first_frame`, `last_frame` | numbers of its first and last packet in the file, from 1, counting packets that could not be read |
| `complete` | both sides are complete |
| `state` | what was seen, in order: `syn`, `syn-ack`, `established`, `fin`, `rst`; it starts with `mid-stream` when no SYN of the client was captured |
| `protocol`, `recognised_by` | read from the first bytes, never from the port. TLS: `sni`, `version`, `version_from`. HTTP: `request`, `host` or `status`. SSH: `banner`. DNS: `query`, `qtype`. Anything else is `unknown`. No other content is printed; a field is cut at 256 characters |
| `observations` | facts worth a look, not verdicts, with the first `frame` that showed it where there is one: `port-mismatch`, `mixed-protocols`, `overlap-conflict`, `stray-segments`, `sequence-jump`, `before-start`, `second-syn` |
| `limits` | what a limit kept from being read or compared in this connection |

**Overlaps that differ** are a known way to show a monitor one thing and the receiver another. The first copy is kept and the conflict is reported, here and as a note by `analyze`; which copy the receiver used cannot be known from the capture.

## What it catches

| rule | what it looks for | ATT&CK |
|---|---|---|
| `dns-exfil` | data encoded into names: long hex, base32 or base64 labels, high entropy, many distinct encoded subdomains under one domain (dnscat2, iodine and stealers' DNS channels) | T1048.003 |
| `dns-c2` | repeated TXT / NULL / ANY lookups to one domain: commands and payloads riding in records | T1071.004 |
| `dga` | names that do not read like language, judged by a letter-pair model learned from 4.9 million letter pairs of English | T1568.002 |
| `nx-storm` | one program failing to resolve 10+ different domains in two minutes: a DGA hunting for its live controller | T1568.002 |
| `beacon` | regular check-ins: 6+ contacts at a steady interval (5 s to 2 h, jitter ≤ 20%) to a destination outside the big operators | T1071 |
| `rat-port` | connections on the default ports of njRAT, DarkComet, Quasar, Remcos, AsyncRAT, Poison Ivy, Meterpreter, Cobalt Strike, IRC botnets, Tor | T1571 |
| `lolbin` | `powershell`, `mshta`, `rundll32`, `certutil`, `bitsadmin`… talking to the internet | T1218 |
| `dynamic-dns` · `tunnel` | duckdns, no-ip and friends; ngrok, trycloudflare, serveo… | T1568 · T1572 |
| `chat-api` · `paste` · `file-drop` | the Telegram bot API from anything but Telegram, paste sites, anonymous file drops | T1102 · T1567 |
| `ip-lookup` · `mining-pool` · `tor-gateway` | what-is-my-IP services (a stealer's first question), mining pools, Tor gateways | T1016 · T1496 · T1090.003 |
| `direct-ip` | connections to addresses no lookup produced (only when lookups are visible; in a capture, a TLS server name counts as a lookup) | T1071 |
| `rat-cert` | a server presenting the certificate a RAT or C2 framework generates out of the box: AsyncRAT, DcRat, VenomRAT, Quasar, Cobalt Strike (by name, and by its default keystore's serial) | T1573.002 |
| `doh` | DNS over HTTPS from a program that is not a browser (Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS…): lookups hidden from the DNS log, the trap and DNS filtering | T1071.004 |

**Every name rule also runs on TLS server names.** In a capture, the name in a ClientHello goes through the same checks as a lookup (dynamic DNS, tunnels, paste sites, random names, beacons), so a malware that resolves over DoH, or a capture that started after the lookup, still gives its destination away.

**Context changes severity.** A program running from `Temp`, `Downloads` or the top of `AppData\Roaming` gets one level more. So does a background program calling an IP-lookup or paste service; the same call from a browser is a person, not a stealer. Telegram using its own API is fine. Traffic to big operators (Microsoft, Google, Amazon, Cloudflare, Discord, Netflix, Dropbox, the browser vendors…) never counts as a beacon, because telemetry is periodic by design. A browser keeping time with a site is recorded as an `info` beacon, not shown by default: an open tab polls too.

## How sure is it

Every alert carries a `confidence` and the `evidence` it rests on (in `--json`). Severity says how bad it would be; confidence says how much the observation alone points to malware.

| confidence | meaning | rules |
|---|---|---|
| `strong` | made by malware or attack tools, rarely by anything else | `rat-cert` (a default RAT or C2 certificate, by name or Cobalt Strike's serial), `mining-pool`, `dns-exfil` once 5 or more encoded names went to one domain |
| `moderate` | a pattern malware makes and normal software seldom does | `beacon`, `dns-exfil` (fewer names), `dns-c2`, `nx-storm`, `dga` with 2 or more names or a failed lookup, `lolbin`, `doh`, `dynamic-dns`, `tunnel`, `tor-gateway` |
| `weak` | common in normal use too; worth a look with other signs | `rat-port` (a port alone), `direct-ip`, a single random-looking name, `ip-lookup`, `paste`, `file-drop`, `chat-api` |

The evidence is what was measured: a beacon's contact count, interval and jitter; a DGA's name count, latest name and language score; the number of encoded subdomains and why they look encoded; the certificate's subject and issuer and whether its name or its serial matched; and, when severity was raised for it, where the program runs from.

## How well it works

- **Random-name detection:** across 510 real site names (from a test list and from the links in the VS Code, npm and Python files on my machine), **0** were flagged, including words like *cryptography*, *tawakkalna* and *alriyadh*. It catches **83%** of CryptoLocker-style random names and **87%** of hash-based names. Dictionary-word DGAs (like Suppobox) are not caught.
- **TLS on real servers:** handshakes recorded from real connections to github.com and pypi.org (TLS 1.2 and 1.3) and cloudflare-dns.com read back with the right server names and certificates, and raised **0** alerts.
- **The trap, on Windows:** real `nslookup` queries were answered, sinkholed and blocked, each attributed to `nslookup.exe` by the PID owning the source port.
- **watch, on my everyday PC without administrator rights:** it judged 38 open connections from Claude, Chrome, Discord, ASUS and Windows services and raised **0** alerts.
- **Tests:** 102 tests cover simulated dnscat2 and iodine exfiltration, CryptoLocker and hash DGAs, a jittered 30-second RAT beacon, Quasar's port over duckdns, mshta, stealer habits, pcap and Zeek parsing, real OpenSSL handshakes with AsyncRAT and Cobalt Strike certificates, TCP segments out of order, DoH from a background program, and the trap answering over a real socket. They also cover the quiet side: normal browsing and periodic Microsoft telemetry, a Dropbox client, Brave's updater and a browser tab polling its site. The 35 in `tests/test_hardening.py` feed it hostile input or check exit codes and escaping: saved events whose addresses carry escape sequences, damaged and forged captures, 300 seeded random damages to captures, saved events with extreme values, DNS names past the protocol's limits, escape sequences in names, a flood against the trap, forged answers racing the upstream's, and a DNS tunnel against guard mode. The 39 in `tests/test_sessions.py` check TCP reassembly against a byte-by-byte model, handshakes and lookups split across segments, and the session records. On GitHub's Windows runner (administrator), CI switches on the DNS Client log and checks that `watch` sees real lookups and flags them.

## Limits

- **DNS over HTTPS bypasses system DNS.** Browsers using DoH (Chrome's and Firefox's secure DNS) send their lookups inside HTTPS, so neither the DNS log nor the trap sees them. Their connections are still seen.
- **Without administrator rights, `watch` sees connections only:** IPs and programs, no names. `panoptes enable-dns-log` fixes that once.
- **Dictionary-word DGAs read like language and pass.** A beacon with very high jitter (over 20%) also passes. These are heuristics; they show you where to look.
- **TLS 1.3 encrypts the certificate,** so `rat-cert` needs TLS 1.2 or older (AsyncRAT and its forks use .NET's SslStream, which still negotiates 1.2 on many systems). Encrypted Client Hello hides the server name too; it is still rare outside Cloudflare.
- **Reassembly sees what the capture shows.** IP fragments are not put back together, and checksums and TTLs are not checked, so a segment the receiver would have dropped counts as a copy. Data lost after the last captured segment shows as a gap only when the FIN was captured; without it the side is `incomplete`. Data after a FIN stays in its connection and makes the side `incomplete`, because the receiver may have dropped that FIN; only a new SYN, or data more than 1 MB away once both sides sent a FIN or one reset the connection, starts another record. A forged FIN from each end followed by a forged SYN on the same ports (packets the receiver drops, for example with bad checksums) still starts a new record: the first record can then say `complete` although more data followed, and `analyze` does not read a ClientHello split around them and prints no note.
- **Only the first copy of a byte is read.** When a harmless ClientHello, or bytes that are not TLS, are sent before the real ClientHello at the same place, `analyze` does not see the real server name. The conflict is noted on stderr and listed by `sessions`, but the second copy is not shown. In `analyze`, DNS over TCP is read on port 53 only.
- **Live mode watches TCP only;** UDP flows other than DNS are not followed.
- **Guard mode judges a name after forwarding it,** because the verdict needs the lookup: the first one or two queries of a DNS tunnel, and each new DGA name, still reach the upstream resolver. After that, a tunnel's whole domain is blocked. Anyone who can query the trap can also get a domain blocked for everyone on it, by asking for names that look like a tunnel under it.
- **In a capture the program is unknown,** so a browser tab polling a site on a timer is still a `high` beacon there.
- **The trap answers anyone who can reach it.** It listens on `127.0.0.1` unless told otherwise; with `--listen` on a network address, forward and guard mode make it an open resolver for that network, so keep it off the internet.

## Safety and limits

- **Read-only.** `watch` reads the connection tables and the DNS Client log; `enable-dns-log` is the only setting it changes, and only when asked. The trap forwards only to `--upstream`, never to a server a query names, and in `--sinkhole` and `--nxdomain` mode forwards nothing. A forwarded query's answer is taken only from the upstream's address and port and only with the query's id and question; anything else arriving on that port (a forged answer from someone guessing it) is ignored.
- **Input is untrusted.** Names, server names, addresses, certificate fields, program paths and reader notes are printed with every control, format (bidi, zero-width, tag) and line or paragraph separator character, lone surrogates and code points unassigned in the running Python's Unicode escaped (`\x1b`, `\u202e`, `\u2028`, `\u2065`), so a capture or a saved event file cannot repaint the terminal, hide a line or reverse a name. JSON is escaped as JSON.
- **A bad part is skipped, not the rest.** A damaged pcapng interface skips its own packets; a bad line in saved events or a Zeek log is skipped; a file that cannot be read does not stop the others. Each is reported on stderr (`panoptes: <file>: <note>`), as is a capture that ends early or claims more bytes than it has, pcapng packets on an interface the capture does not describe or whose description is damaged, packet blocks too short to hold a packet header, packets cut short by their block, blocks whose two lengths differ, an interface option that runs past its block (its timestamp resolution is then not used), packets of a link type panoptes does not read, lines of a Zeek-looking file that come before any `#fields` line, and an empty file. The obsolete pcapng Packet Block (type 2) is read like an Enhanced Packet Block. A binary file that is not a pcap or pcapng capture (for example one whose magic number is damaged) is an error (exit 2), never read as a list of names.
- **Bounded work:**

  | limit | value |
  |---|---|
  | memory for a capture or log file | one packet or line at a time, not the file (a 50 MB pcap: under 1 MB; before 0.3.0, 50 MB) |
  | one packet or pcapng block | 16 MB; a bigger one is skipped and noted (a record claiming 100 MB was read whole before) |
  | a DNS name | 255 bytes on the wire, compression pointers followed (at most 11 deep); longer names are refused and ignored by the rules |
  | TCP connections followed at once | 50,000 (about 92 MB when every one stops inside a TLS handshake); past that the least recently active one is let go |
  | content kept for all TCP connections | 32 MB; past that the content of the connection that has held some the longest is dropped |
  | content kept of one direction | 128 KB in `analyze`, 32 KB in `sessions`: overlapping copies are compared inside it |
  | separate runs of bytes per direction | 256 while gaps wait to fill; past that the furthest gap is closed and stays counted |
  | queries the trap handles at once | 64; past that a flood is dropped (3,000 queries with a slow upstream held 2,327 threads before) |
  | distinct subdomains counted per domain | 200 (the point where `dns-exfil` fires) |

- **Known limits of the limits.** A stream still being read is held up to three times (as captured, as TLS records, as handshake messages), so the 32 MB can mean about 100 MB. Whatever a limit cut is noted on stderr, and in `sessions` also in the record. `analyze` keeps one entry per connection attempt that never sent data and per unanswered query until the end of the capture. `watch` and `trap` keep one entry per destination they have seen, so a long run grows with the number of distinct names (300,000 under one domain: 39 MB).

## Layout

```
panoptes/engine.py    the rules: events in, alerts out
panoptes/domains.py   registrable names, the letter-pair model, encoded-data checks, service lists
panoptes/wire.py      DNS messages on the wire (parse and answer)
panoptes/trap.py      the DNS server: forward, sinkhole, nxdomain, guard
panoptes/windows.py   live Windows: connection tables with owners, the DNS Client log (ctypes, read-only)
panoptes/sources.py   pcap, pcapng, Zeek dns.log, saved events, domain lists; the TLS and DNS inside TCP streams
panoptes/tcp.py       TCP reassembly: order, gaps, overlaps, limits
panoptes/sessions.py  one record per TCP connection, with the protocol its content shows
panoptes/tls.py       ClientHello server names, X.509 certificates (a small DER reader), default RAT/C2 certificates
tests/simulate.py     malware-shaped traffic and pcap bytes, generated offline
tests/make_tls_capture.py   real OpenSSL handshakes, in memory, written as tests/fixtures/tls.pcap
tests/test_sessions.py      reassembly against a byte-by-byte model, split handshakes, DNS over TCP, session records
tests/test_hardening.py     hostile captures, logs and packets, the trap under load, false positives, evidence
```

## License

MIT © kira
