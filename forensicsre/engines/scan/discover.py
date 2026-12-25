"""Own search for computers and open ports (va-16, gap G58): ordinary connections only, with a limit per second, inside a scope that is fixed before the start.

Analogy: a postman with a list of allowed streets. Every door is knocked on once, at a calm pace; a street that is not on the list is refused.
No ping, no half-open connections, no hidden sender: every connection is complete and can be seen in the target's own logs.
"""
from __future__ import annotations

import errno
import ipaddress
import os
import selectors
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import services

MAX_HOSTS, MAX_TRIES, MAX_OPEN, MAX_AGAIN = 256, 1_100_000, 400, 1000     # MAX_OPEN: Windows can watch 512 connections at once
KNOCK = (22, 80, 443, 445, 135, 139, 53, 8080)                            # an open or a closed answer from one of them shows that a computer is there
# ports that are often open, by group; our own choice from the IANA list of service names
USUAL = tuple(sorted({7, 9, 13, 21, 22, 23, 25, 37, 53, 79, 80, 81, 88, 102, 106, 110, 111, 113, 119, 135, 139, 143, 161, 179, 199, 264, 389, 427, 443, 444, 445, 464, 465, 497, 500, 502, 512, 513, 514, 515, 543, 544,
    548, 554, 587, 593, 623, 631, 636, 646, 666, 873, 902, 990, 993, 995, 1025, 1026, 1080, 1099, 1194, 1433, 1434, 1521, 1524, 1723, 1883, 2000, 2049, 2082, 2083, 2121, 2181, 2222, 2375, 2376, 2379, 3000, 3128, 3268,
    3269, 3306, 3389, 3632, 4200, 4369, 4443, 4444, 4505, 4506, 4786, 4848, 5000, 5001, 5060, 5061, 5222, 5353, 5355, 5432, 5555, 5601, 5666, 5672, 5900, 5901, 5984, 5985, 5986, 6000, 6001, 6379, 6443, 6667, 6697, 7000, 7001,
    7070, 7443, 7777, 8000, 8001, 8008, 8009, 8080, 8081, 8088, 8089, 8140, 8161, 8180, 8443, 8500, 8787, 8834, 8888, 9000, 9042, 9090, 9091, 9092, 9100, 9200, 9300, 9390, 9418, 9443, 9999, 10000, 10050, 10051, 10250, 11211,
    15672, 25565, 27017, 27018, 32768, 49152, 49153, 49154, 49155, 50000, 50070}))
UDP_USUAL = services.UDP_COMMON


class Scope:
    """The addresses that may be contacted. Everything that connects asks here first."""

    def __init__(self, targets: list):
        found: list = []
        for text in targets:
            try:
                net = ipaddress.ip_network(text, strict=False)
            except ValueError:
                raise ValueError(f"{text!r} is not an IP address or network; names are not accepted, because they can lead anywhere") from None
            if net.num_addresses > MAX_HOSTS + 2:
                raise ValueError(f"{text}: at most {MAX_HOSTS} addresses at a time")
            found += [services.allowed(str(a)) for a in (net.hosts() if net.num_addresses > 2 else net)]
        self.addresses = list(dict.fromkeys(found))
        if not self.addresses or len(self.addresses) > MAX_HOSTS:
            raise ValueError(f"between 1 and {MAX_HOSTS} addresses at a time")

    def check(self, address: str) -> str:
        if address not in self.addresses:
            raise PermissionError(f"{address} is not in the scope of this scan: refused")
        return address


class Pace:
    """At most so many new connections per second, for all threads together."""

    def __init__(self, per_second: float, clock=time.monotonic, sleep=time.sleep):
        if not 0 < per_second <= 1000:
            raise ValueError("between 1 and 1000 connections per second")
        self.gap, self.next, self.lock, self.clock, self.sleep = 1 / per_second, 0.0, threading.Lock(), clock, sleep

    def wait(self) -> None:
        with self.lock:
            now = self.clock()
            turn = max(now, self.next)
            self.next = turn + self.gap
        if turn > now:
            self.sleep(turn - now)


def _meaning(code: int) -> str:
    if code == 0:
        return "open"
    if code in (errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", -1)):
        return "closed"
    if code in (errno.EHOSTUNREACH, errno.ETIMEDOUT, getattr(errno, "WSAEHOSTUNREACH", -1), getattr(errno, "WSAETIMEDOUT", -1)):
        return "no answer"
    return f"not reached ({os.strerror(code)})"


def sweep(jobs, pace: Pace, seconds: float = 2.5):
    """((address, port), state) as the answers come in. One loop watches up to MAX_OPEN connections: Windows needs two seconds to report a closed port,
    so waiting for one after the other would take hours for all 65,535 ports."""
    jobs, waiting = iter(jobs), {}
    more = True
    with selectors.DefaultSelector() as watch:
        while more or waiting:
            while more and len(waiting) < MAX_OPEN:
                job = next(jobs, None)
                if job is None:
                    more = False
                    break
                pace.wait()
                link = socket.socket(socket.AF_INET6 if ":" in job[0] else socket.AF_INET, socket.SOCK_STREAM)
                link.setblocking(False)
                code = link.connect_ex(job)
                if code in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, getattr(errno, "WSAEWOULDBLOCK", 0)):
                    waiting[link] = (job, time.monotonic() + seconds)
                    watch.register(link, selectors.EVENT_WRITE)
                else:
                    link.close()
                    yield job, _meaning(code)
                if len(waiting) % 16 == 0:
                    break
            if not waiting:
                continue                                                  # Windows refuses to watch nothing
            done = dict.fromkeys(key.fileobj for key, _ in watch.select(0 if more and len(waiting) < MAX_OPEN else 0.05))
            now = time.monotonic()
            late = [link for link, (_, end) in waiting.items() if end < now and link not in done]
            for link, state in [*done.items(), *((link, "no answer") for link in late)]:
                job, _ = waiting.pop(link)
                state = state or _meaning(link.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR))
                watch.unregister(link)
                link.close()
                yield job, state


def duration(tries: int, pace: Pace, seconds: float = 2.5) -> float:
    """Longest time to expect, in seconds."""
    return tries * max(pace.gap, seconds / MAX_OPEN)


def ports(scope: Scope, wanted: list, pace: Pace, seconds: float = 2.5, skip_silent: bool = True, tell=lambda text: None) -> dict:
    """{address: {"state", "open", "closed", "no answer", "other"}}. Computers that answer none of the first questions are not asked further."""
    if len(scope.addresses) * len(wanted) > MAX_TRIES:
        raise ValueError(f"{len(scope.addresses)} addresses with {len(wanted)} ports are too many questions (limit {MAX_TRIES}); take fewer ports or a smaller network")

    def ask(pairs):
        return sweep(((scope.check(a), p) for a, p in pairs), pace, seconds)
    out = {a: {"state": "asked", "open": [], "closed": 0, "no answer": [], "other": {}} for a in scope.addresses}
    alive, answers, said = set(scope.addresses), {}, 0
    if skip_silent and len(scope.addresses) > 1:
        alive = {a for (a, _), state in ask((a, p) for p in KNOCK for a in scope.addresses) if state in ("open", "closed")}
        tell(f"{len(alive)} of {len(scope.addresses)} addresses answered")
        for a in set(scope.addresses) - alive:
            out[a]["state"] = "no answer to the first questions; not asked further"
    total, here = len(alive) * len(wanted), [a for a in scope.addresses if a in alive]
    if total > 3000:
        tell(f"{total:,} questions, at most about {max(1, round(duration(total, pace, seconds) / 60))} minutes")
    for number, (job, state) in enumerate(ask((a, p) for p in wanted for a in here), 1):           # port by port over all computers: calmer for each of them
        answers[job] = state
        if total > 3000 and number * 10 // total > said:
            said = number * 10 // total
            tell(f"{said * 10} % of the ports asked, {sum(s == 'open' for s in answers.values())} open")
    # a lost packet looks like a filtered port: where others answered, the silent ones are asked a second time
    silent = [j for j, s in answers.items() if s == "no answer"]
    if len(silent) <= MAX_AGAIN and len(silent) < len(answers):
        answers.update(ask(silent))
    for address, port in sorted(answers):
        row, state = out[address], answers[address, port]
        if state in ("open", "no answer"):
            row[state].append(port)
        elif state == "closed":
            row["closed"] += 1
        else:
            row["other"].setdefault(state, []).append(port)
    for row in out.values():
        if row["state"] == "asked":
            row["state"] = "answers" if row["open"] or row["closed"] else "no answer"
    return out


def names(scope: Scope, found: dict, pace: Pace, seconds: float = 2.5, udp: list = ()) -> list:
    """The greeting of every open port (engine services), one after another per computer, and the UDP questions."""
    def look(job):
        address, port, kind = job
        pace.wait()
        row = (services.look_udp if kind == "udp" else services.look)(scope.check(address), port, seconds)
        return {"address": address, "protocol": kind, **row}
    jobs = [(a, p, "tcp") for a, r in found.items() for p in r["open"]] + [(a, p, "udp") for a, r in found.items() if r["state"] == "answers" for p in udp]
    with ThreadPoolExecutor(16) as pool:
        rows = list(pool.map(look, jobs))
        rows = services.known_by_mapper(services.ask_busy_again(rows, lambda r: look((r["address"], r["port"], r["protocol"]))))
        if udp:
            list(pool.map(lambda a: services.settle([r for r in rows if r["address"] == a], a), dict.fromkeys(r["address"] for r in rows)))
    return rows
