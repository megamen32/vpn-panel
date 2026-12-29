"""Read-only NanoKVM comparison from a separate LAN client."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address
import json
import re
import subprocess
import time
from urllib.parse import urlsplit


def parse(text, hz):
    stat, uptime, *lines = text.splitlines()
    fields = stat.rsplit(')', 1)[1].split()
    memory = {k: int(v) * 1024 for k, v in re.findall(
        r'^(\w+):\s+(\d+) kB$', '\n'.join(lines), re.M)}
    return dict(start_ticks=int(fields[19]), uptime_ms=round(float(uptime.split()[0])*1000),
                cpu_ms=(int(fields[11])+int(fields[12]))*1000/hz,
                rss_bytes=memory['VmRSS'], anon_bytes=memory['RssAnon'],
                hwm_bytes=memory['VmHWM'], available_bytes=memory['MemAvailable'])


def delta(a, b):
    cpu = b['cpu_ms'] - a['cpu_ms']
    elapsed = b['uptime_ms'] - a['uptime_ms']
    if a['start_ticks'] != b['start_ticks'] or cpu < 0 or elapsed <= 0:
        raise ValueError
    return dict(cpu_ms=cpu, elapsed_ms=elapsed, cpu_pct=100*cpu/elapsed)


def mbps(size, seconds):
    return size * 8 / seconds / 1_000_000


def run(cmd, limit):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=limit,
                          stdin=subprocess.DEVNULL)


def snapshot(args):
    pid = int(args.pid)
    result = run(['ssh', '-oBatchMode=yes', '-oClearAllForwardings=yes', '--', args.ssh,
                  f'cat /proc/{pid}/stat /proc/uptime /proc/{pid}/status /proc/meminfo'], 5)
    if result.returncode:
        raise ValueError
    return parse(result.stdout, args.hz)


def request(url, route, limit, expected=None, status=200, timeout_test=False):
    result = run(['curl', '-q', '-s', '--max-time', str(limit), '--output', '/dev/null',
                  '--write-out', '%{http_code} %{size_download} %{time_total} %{time_starttransfer}',
                  '--max-filesize', str(expected or 8388608), *route, '--url', url], limit+2)
    code, count, total, first = result.stdout.split()
    if timeout_test and result.returncode == 28:
        return dict(timed_out=True, elapsed_ms=float(total)*1000)
    if timeout_test or result.returncode or int(code) != status or float(total) <= 0:
        raise ValueError
    if expected is not None and int(count) != expected:
        raise ValueError
    return dict(bytes=int(count), total_ms=float(total)*1000, ttfb_ms=float(first)*1000,
                mbps=mbps(int(count), float(total)))


def dns_https(args, url, selected):
    host = urlsplit(url).hostname
    t = time.monotonic()
    result = run(['dig', '-r', '@'+str(args.appliance), '-p', str(args.port),
                  '+tries=1', '+time=2', '+short', host+'.', 'A'], 4)
    ms = (time.monotonic()-t)*1000
    ips = [IPv4Address(s) for s in result.stdout.splitlines() if not s.endswith('.')]
    if result.returncode or not ips or not all(
            ip == args.appliance if selected else ip.is_global and not ip.is_multicast for ip in ips):
        raise ValueError
    return dict(dns_ms=ms, **request(url, ('--noproxy', '*', '--resolve',
                                          f'{host}:443:{ips[0]}'), 10))


def emit(phase, **values):
    print(json.dumps(dict(phase=phase, **values)), flush=True)


def measure(args):
    proxy = ('--noproxy', '', '--proxy', args.proxy)
    first = snapshot(args)
    emit('baseline', **first)
    age = first['uptime_ms'] - first['start_ticks']*1000/args.hz
    if age < 0:
        raise ValueError
    for _ in range(5):
        try:
            ready = request(args.exit, proxy, 2, status=204)
            break
        except ValueError:
            time.sleep(.2)
    else:
        raise ValueError
    after = snapshot(args)
    if first['start_ticks'] != after['start_ticks']:
        raise ValueError
    emit('cold' if age <= 5000 else 'warm',
         ready_upper_ms=after['uptime_ms']-first['start_ticks']*1000/args.hz if age <= 5000 else None,
         exit_ok=True, **ready)

    def download(_):
        return request(args.download, proxy, 30, args.size)

    def parallel():
        with ThreadPoolExecutor(3) as pool:
            start = time.monotonic()
            rows = list(pool.map(download, range(3)))
            return dict(samples=rows, aggregate_mbps=mbps(3*args.size, time.monotonic()-start))

    for phase, action in [('idle', lambda: time.sleep(5)),
                          ('selected', lambda: dns_https(args, args.selected, True)),
                          ('ordinary', lambda: dns_https(args, args.ordinary, False)),
                          ('single', lambda: download(0)), ('parallel', parallel),
                          ('timeout', lambda: request(args.slow, proxy, 1, timeout_test=True)),
                          ('recovery', lambda: request(args.exit, proxy, 5, status=204))]:
        before = after
        emit('begin_'+phase)
        result = action()
        after = snapshot(args)
        if after['start_ticks'] != first['start_ticks']:
            raise ValueError
        emit(phase, result=result, memory_and_cpu=after, delta=delta(before, after))


def main():
    parser = argparse.ArgumentParser()
    for name in ('ssh', 'proxy', 'selected', 'ordinary', 'download', 'slow', 'exit'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--appliance', type=IPv4Address, required=True)
    parser.add_argument('--port', type=int, default=53)
    parser.add_argument('--hz', type=int, default=100)
    parser.add_argument('--pid', type=int, required=True)
    parser.add_argument('--size', type=int, required=True)
    args = parser.parse_args()
    if min(args.pid, args.size, args.hz, args.port) <= 0 or not re.fullmatch(
            r'(http|socks5h)://[a-zA-Z0-9.-]+:\d+', args.proxy):
        raise ValueError
    for url in (args.selected, args.ordinary, args.download, args.slow, args.exit):
        if not re.fullmatch(r'https://[a-zA-Z0-9][a-zA-Z0-9.-]*(/[a-zA-Z0-9._/-]*)?', url):
            raise ValueError
    measure(args)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, ArithmeticError, LookupError, OSError, subprocess.SubprocessError):
        emit('failed')
        raise SystemExit(1)
