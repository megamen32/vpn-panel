#!/usr/bin/env python3
"""Loopback-only wire/load fixture; dnspython supplies all DNS encoding and IO."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import socketserver
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import time

import dns.message
import dns.query
import dns.rcode
import dns.rrset

HOST = "127.0.0.1"
LAN, PUBLIC, UPSTREAM = 15353, 15354, 15355
RULES, WORKERS, HZ, SECONDS = 10000, 8, 25, 30
ORDINARY, SELECTED, PUBLIC_EDGE, BLOCK = "192.0.2.20", "203.0.113.1", "198.51.100.40", "0.0.0.0"
OK, REFUSED, SERVFAIL = dns.rcode.NOERROR, dns.rcode.REFUSED, dns.rcode.SERVFAIL


def configuration():
    def rule(name, through, conditions):
        return dict(id=name, text=name, match="suffix", through=[through], conditions=conditions)

    both = ["internalDns", "externalDns"]
    rules = [rule(f"unused-{i:05}.test", "direct", both) for i in range(RULES - 2)]
    rules += [rule("selected.test", "proxy", both), rule("lan-only.test", "proxy", ["internalDns"])]
    return dict(
        defaultClientId="fixture", clients={"fixture": {"enabled": True}},
        defaultRoute="direct", localDefaultRoute="direct", baseDotName="resolver.test",
        udpListen=dict(host=HOST, port=LAN, profile="local"),
        publicDnsListen=dict(host=HOST, port=PUBLIC),
        dohListen=dict(host=HOST, port=18053, profile="local"),
        directDns=dict(host=HOST, port=UPSTREAM, timeoutMs=500), fallbackEnabled=False,
        proxyDoh=dict(urlHost="unused-proxy.test"), backupDoh=dict(urlHost="unused-backup.test"),
        httpProxy=dict(host=HOST, port=13128),
        edgeProfiles={profile: dict(enabled=True, ipv4=ip, ttl=60)
                      for profile, ip in (("local", SELECTED), ("public", PUBLIC_EDGE))},
        rules=rules, staticASuffix={"blocked.test": [BLOCK]},
    )


def upstream_reply(query):
    response = dns.message.make_response(query)
    name = query.question[0].name
    if str(name).endswith(".refused.test."):
        response.set_rcode(REFUSED)
    else:
        response.answer.append(dns.rrset.from_text(name, 60, "IN", "A", ORDINARY))
    return response


@contextmanager
def upstream():
    counts = Counter()

    def handle(request, peer, _server):
        wire, sock = request
        query = dns.message.from_wire(wire)
        counts[str(query.question[0].name)] += 1
        sock.sendto(upstream_reply(query).to_wire(), peer)

    with socketserver.UDPServer((HOST, UPSTREAM), handle) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield counts
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def resolver(binary, directory):
    config = directory / "config.json"
    config.write_text(json.dumps(configuration()), encoding="utf-8")
    env = dict(SMART_DNS_CONFIG=str(config), SMARTDNS_CACHE_FILE=str(directory / "cache"),
               GOMAXPROCS="2", GOGC="100")
    with (directory / "stderr").open("w+") as log:
        with subprocess.Popen([binary], cwd=directory, env=env, stdout=log, stderr=log) as proc:
            try:
                deadline = time.monotonic() + 5
                while "smartdns started" not in (directory / "stderr").read_text():
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError((directory / "stderr").read_text())
                    time.sleep(0.01)
                yield proc.pid
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def query(port, transport, name):
    request = dns.message.make_query(name, "A")
    answer = transport(request, HOST, port=port, timeout=1)
    return answer.rcode(), tuple(rr.address for rrset in answer.answer for rr in rrset)


def matrix(counts):
    for port, profile, selected in ((LAN, "LAN", SELECTED), (PUBLIC, "public-plain", PUBLIC_EDGE)):
        for transport in (dns.query.udp, dns.query.tcp):
            cases = (
                ("ordinary", "ordinary", (OK, (ORDINARY,)), 1),
                ("selected", "selected", (OK, (selected,)), 0),
                ("LAN-only", "lan-only", (OK, (SELECTED if port == LAN else ORDINARY,)), int(port == PUBLIC)),
                ("block (static sinkhole)", "blocked", (OK, (BLOCK,)), 0),
                ("upstream REFUSED", "refused", (SERVFAIL, ()), 1),
            )
            for label, suffix, expected, calls in cases:
                name = f"p{port}-{transport.__name__}.{suffix}.test."
                observed = query(port, transport, name)
                hits = counts[name]
                print(f"{profile} {transport.__name__.upper()} {label}: "
                      f"{dns.rcode.to_text(observed[0])} {' '.join(observed[1]) or '-'} upstream_udp={hits}")
                if (observed, hits) != (expected, calls):
                    raise RuntimeError(f"{name}: expected {(expected, calls)}, got {(observed, hits)}")


def slot_query(worker, slot):
    category = slot % 10
    transport = dns.query.tcp if (slot // 10 + worker) % 5 == 0 else dns.query.udp
    if category < 3:
        return transport, f"hot{category}.ordinary.test.", (OK, (ORDINARY,))
    if category < 6:
        return transport, f"w{worker}-{slot}.ordinary.test.", (OK, (ORDINARY,))
    if category < 8:
        return transport, f"w{worker}-{slot}.selected.test.", (OK, (SELECTED,))
    if category == 8:
        return transport, "load.blocked.test.", (OK, (BLOCK,))
    return transport, f"w{worker}-{slot}.refused.test.", (SERVFAIL, ())


def lane(worker, start):
    rows = []
    for slot in range(HZ * SECONDS):
        scheduled = start + (slot + worker / WORKERS) / HZ
        time.sleep(max(0, scheduled - time.monotonic()))
        began = time.monotonic()
        transport, name, expected = slot_query(worker, slot)
        try:
            got = query(LAN, transport, name)
            error = "" if got == expected else "unexpected_answer"
            code = dns.rcode.to_text(got[0])
        except (OSError, EOFError, dns.exception.DNSException) as exc:
            error, code = type(exc).__name__, "no_valid_reply"
        rows.append((transport.__name__, error, code, (time.monotonic() - began) * 1000,
                     max(0, began - scheduled) * 1000))
    return rows


def percentiles(values):
    ordered = sorted(values)
    return "/".join(f"{ordered[(len(ordered) * i + 99) // 100 - 1]:.3f}" for i in (50, 95, 99))


def peak_rss(pid):
    fields = next(line.split() for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                  if line.startswith("VmHWM:"))
    if fields[2] != "kB":
        raise RuntimeError(f"unexpected VmHWM format: {fields}")
    return int(fields[1])


def load(run, pid, counts):
    start = time.monotonic() + 0.3
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        lanes = pool.map(lane, range(WORKERS), [start] * WORKERS)
        rows = [row for result in lanes for row in result]
    elapsed = time.monotonic() - start
    rss = peak_rss(pid)
    errors = Counter(error for _, error, _, _, _ in rows if error)
    codes = Counter(code for _, _, code, _, _ in rows)
    print(f"run={run} elapsed_s={elapsed:.3f} requests={len(rows)} "
          f"peak_rss_kib={rss} errors={dict(errors)} rcodes={dict(sorted(codes.items()))} "
          f"upstream_udp={sum(counts.values())} schedule_lag_ms_p99={percentiles([r[4] for r in rows]).split('/')[-1]}")
    for transport in ("udp", "tcp"):
        valid = [ms for proto, error, _, ms, _ in rows if proto == transport and not error]
        if valid:
            print(f"  {transport.upper()} matched={len(valid)} latency_ms_p50/p95/p99={percentiles(valid)}")
    if errors:
        raise RuntimeError("load returned unexpected results")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda p: str(Path(p).resolve(strict=True)))
    args = parser.parse_args()
    links = json.loads(subprocess.check_output(["ip", "-j", "link"]))
    if [(link["ifname"], "UP" in link["flags"]) for link in links] != [("lo", True)]:
        raise SystemExit("refusing to start outside an up, loopback-only network namespace")
    print(f"rules={RULES} workers={WORKERS} qps={WORKERS * HZ} scheduled_seconds={SECONDS}")
    for run in range(4):
        with TemporaryDirectory(prefix="smartdns-baseline-") as tmp, upstream() as counts:
            with resolver(args.binary, Path(tmp)) as pid:
                if run == 0:
                    matrix(counts)
                else:
                    load(run, pid, counts)


if __name__ == "__main__":
    main()
