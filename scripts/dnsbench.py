#!/usr/bin/env python3
"""DNS answer-latency benchmark for dns-blocker (no dependencies).

Measures how fast a running dns-blocker answers each kind of query:
  - blocked   (filter hit)
  - upstream  (first lookup of a domain that is not cached yet)
  - cached    (repeat lookup served from the in-memory cache)

Usage:
  # start a server (release build gives representative numbers)
  cargo build --release --bin dns-blocker
  ./target/release/dns-blocker --dns-port 15338 --web-port 18083 \
      --db-path /tmp/bench.db --skip-initial-sync

  python3 scripts/dnsbench.py                       # 127.0.0.1:15338
  python3 scripts/dnsbench.py --host 192.168.1.2 --port 53 -n 5000

Numbers include this client's own overhead and the network between client and
server. Compare runs on the same machine; don't compare across machines.
"""
import argparse
import random
import socket
import statistics
import struct
import time


def build_query(name: str, qid: int) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    # header: id, flags=RD, 1 question; question: type A, class IN
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)


class Client:
    def __init__(self, host: str, port: int, timeout: float):
        self.addr = (host, port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)

    def ask(self, name: str) -> tuple[float, int]:
        """Return (latency in microseconds, DNS rcode)."""
        qid = random.randint(0, 65535)
        start = time.perf_counter()
        self.sock.sendto(build_query(name, qid), self.addr)
        while True:
            data, _ = self.sock.recvfrom(4096)
            if struct.unpack(">H", data[:2])[0] == qid:
                break
        return (time.perf_counter() - start) * 1e6, data[3] & 0x0F


def bench(client: Client, label: str, name: str, n: int) -> None:
    client.ask(name)  # warm-up (also fills the cache)
    xs = sorted(client.ask(name)[0] for _ in range(n))
    p99 = xs[max(0, int(n * 0.99) - 1)]
    print(f"{label:<40} median {statistics.median(xs):8.0f} µs   p99 {p99:8.0f} µs   (n={n})")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=15338)
    ap.add_argument("-n", type=int, default=2000, help="queries per repeated test")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--blocked", default="ads.doubleclick.net",
                    help="a domain the server blocks (doubleclick.net is built in)")
    ap.add_argument("--upstream", nargs="+", default=["example.com", "wikipedia.org", "github.com"],
                    help="domains for first-lookup (cache miss) timing")
    args = ap.parse_args()

    c = Client(args.host, args.port, args.timeout)
    bench(c, "blocked (filter hit)", args.blocked, args.n)

    reachable = None
    for d in args.upstream:
        try:
            us, rc = c.ask(d)
            print(f"{'upstream first lookup ' + d:<40} {us / 1000:8.1f} ms   (rcode {rc})")
            reachable = reachable or d
        except socket.timeout:
            print(f"{'upstream first lookup ' + d:<40} timeout")

    if reachable:
        bench(c, f"cache hit ({reachable})", reachable, args.n)
    else:
        print("cache test skipped: no upstream answered")


if __name__ == "__main__":
    main()
