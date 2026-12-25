# net-01: own pcap and pcapng reader, 2026-12-22

Branch `net-01`, stacked on `img-01`, not merged. Network add-on: Planned -> Partial 0.1.0. What it reads, how it hides
secrets and what it does NOT check: `docs/NETWORK_FORMAT.md`.

## Files
- `forensicsre/engines/net/`: `capture.py` (pcap, pcapng), `decode.py` (frames, IP, TCP, UDP), `apps.py` (DNS, HTTP, TLS
  names, hiding), `flows.py` (connections, putting TCP pieces in order).
- `addons/network/analyze.py`: findings (overview, DNS, HTTP, TLS, unencrypted login data, unreadable parts), work file.
- `run.py analyze` without `--addon` and the chat helper recognise a recording by content; the GUI can start the add-on.

## Oracle: tshark 4.6.4, Ubuntu VM
Recordings of our own HTTP (IPv4, IPv6), TLS and DNS services in a network namespace of their own
(`lab/net_oracle_make.py`), compared by `lab/net_oracle.py`: packets, bytes, first and last time per connection; method,
host and path; TLS names; DNS id, name, type and addresses.

| Recording | Compared | Different |
|---|---|---|
| full.pcap (Ethernet, 1,920 packets) | 448 | 0 |
| any.pcap (Linux cooked 2) | 448 | 0 |
| nano.pcap (nanoseconds) | 448 | 0 |
| ng.pcapng, nanong.pcapng (made by editcap) | 448 each | 0 |

In each: 115 connections, 180 HTTP requests, 20 TLS hellos (one without a name), 132 DNS messages.

Damaged on purpose; here the two readers differ, because each guesses or gives up at other places:

| Recording | Connections equal | Real HTTP requests (180 sent) | TLS names equal | DNS equal |
|---|---|---|---|---|
| lost.pcap (3% of the packets removed) | 115 of 115 | ours 172, tshark 167 | 20 of 20 | 130 of 130 |
| short.pcap (200 bytes per packet) | 115 of 115 | ours 180, tshark 134 | 0 of 20 | 132 of 132 |
| damaged1.pcap (0.2% of bytes changed) | 174 of 178 | ours 159, tshark 167 | 16 of 20 | 116 of 123 |
| damaged2.pcap (2% of bytes changed) | 629 of 634 | ours 90, tshark 94 | 2 of 11 | 77 of 106 |

- No crash on any of them, nor on 600 randomly damaged small files, all cut-off lengths tried and 2,200 random frames.
- With damaged bytes we find fewer names than tshark. With cut-off packets no TLS name is read (tshark shows 20 empty ones).
- After lost bytes both readers also list "requests" that are text inside uploaded files (our test files hold such text on
  purpose). Ours are marked in the finding.
- The planted password, token and cookie values are in none of the nine outputs.
- Speed in the VM: 192,000 packets in 3.6 s.

## Found by the oracle and fixed
- A damaged line end made the next header (a cookie) part of the host name: the host now ends at the first control byte.
- A damaged parameter name (`4oken=`) showed its value: after missing bytes every value is hidden now.
- A hole inside an uploaded file started a search for requests in it: the known length of the body is used now.
- DNS over TCP was given up after one lost packet.

## Limits of this check
- Only our own services and one set of recordings; no recording from a real network or another person was read.
- TCP checksums are not checked, so changed bytes without a hole are not noticed; a secret under a parameter name damaged
  that way would be shown.
- Not compared with tshark: VLAN, big-endian files, BSD loopback, raw IP, several pcapng sections (hand-built tests only).
- tshark had to read through stdin: Ubuntu's AppArmor profile does not let it open files in this folder.

## Tests
`tests/test_network.py`: 32 tests. Full suites (`lab/par_suite.py`):
- Windows 11: modules 206, found 2615, ran 2615, skipped 9, modules failed 0, 514s with 8 workers
- Ubuntu: modules 206, found 2615, ran 2615, skipped 4, modules failed 0, 394s with 4 workers
- The first full run had 1 failure on both: the rehearsed answer of demo scenario 2 (`tests/data/ask_next_scenarios_1_2.json`)
  quotes the Network add-on as "planned (not built yet)". Two lines and the hash of that answer were updated. **After a
  merge the chat answer in scenario 2 shows these two new lines**, also compared with the rehearsal logs in docs/oracle.
