# Network add-on: what it reads and what it says (0.1.0, 2026-12-22)

Analogy: a recording is a box of dated envelopes. The add-on sorts them into conversations, reads the names written on
the outside and lists who wrote to whom, when and how much. It does not judge, and it never repeats a password.

```
py -3.14 run.py analyze --case ID --evidence E001 --addon network        (python3 on Linux; chosen by content too)
```

## What is read
- **Files:** pcap (both byte orders, microseconds and nanoseconds) and pcapng (sections, several interfaces, their time
  units, packet counts lost while recording). Read only. Nothing is captured live, looked up or contacted.
- **Frames:** Ethernet with VLAN tags, raw IP, loopback, Linux cooked (1 and 2). Other kinds are counted by name.
- **Connections:** one pair of addresses and ports, both directions: IPv4, IPv6, TCP, UDP; other IP protocols by address.
  Packets, bytes, first and last time (UTC, from the clock of the recording computer), who started.
- **DNS** on ports 53 (UDP and TCP), 5353, 5355: names asked for, A, AAAA, CNAME, NS and PTR answers, answer codes.
- **HTTP/1.x** on every TCP port: method, host, path. Pieces are put in order; bodies are skipped by their length.
- **TLS:** the server name and protocols the client sends in the open, also after an HTTP CONNECT.

## Secrets
Values of `Authorization` and `Cookie` headers are not kept; only that they were there, and the kind (Basic, Bearer ...).
In addresses, `user:password@` and the values of parameters with secret-looking names become `[hidden]`; after missing
bytes every parameter value is hidden. A secret in the path itself, or under an innocent parameter name, is not recognised.
The recording itself still holds everything.

## Damage
A damaged record length ends the reading of a pcap (the next start cannot be known); a damaged pcapng block is skipped
when both copies of its length agree. Missing TCP bytes are counted. A request found after missing bytes is marked: it can
be text inside a sent file. Limits: 5,000,000 packets, 200,000 connections, 100,000 names of each kind; reaching one is said.

## What it does NOT check
- whether traffic is wanted or harmful; nothing is looked up;
- encrypted content, HTTP/2, QUIC (HTTP/3), DNS inside HTTPS or TLS, STARTTLS;
- HTTP answers, page contents and transferred files; mail, FTP, file sharing only as connections;
- IP fragments after the first (counted), tunnels (GRE, IP in IP, VXLAN), Wi-Fi, PPP and USB frames;
- packet checksums, forged addresses, certificates; compressed recordings (`.pcap.gz`) and the modified pcap variant;
- the times are not in `run.py timeline` yet; a port pair that is used again counts as one connection.
