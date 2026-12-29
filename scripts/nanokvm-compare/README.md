# NanoKVM A/B measurement

Run from the same wired LAN client (Python 3.9+, OpenSSH, dig, curl 8.4+).
Use an already trusted SSH alias with read access to procfs. No engine control,
profile access, router settings or system DNS changes. Run once per fresh engine
with identical arguments except PID, same exit and same fixture servers. Example
placeholders (replace with public, credential-free test URLs; never pass tokens):

```sh
python3 -B measure.py --ssh nano --pid 123 --appliance 10.77.0.46 \
  --proxy socks5h://10.77.0.46:1080 --selected https://selected.example/check \
  --ordinary https://ordinary.example/check --download https://bench.example/blob \
  --size 1048576 --slow https://bench.example/delay3 --exit https://bench.example/exit
```

Use a client-reachable HTTP or SOCKS5h proxy (an existing local forward works).
Exit fixture **must return 204 only for the expected source IP**, 403 otherwise.
Delay fixture waits three seconds before headers. Other fixtures must return 200
without redirects; blob is a fixed uncompressed file of exactly `--size` bytes.
Only use controlled endpoints. Bodies go to /dev/null. DNS A checks explicitly
query the appliance (`--port` defaults to 53), then pin that answer for HTTPS
with original SNI and certificate validation. Other requests use the proxy.

Compare only successful JSONL runs ending in recovery (exit status zero).
Start within five seconds of process creation for a cold readiness upper bound
including launch-to-probe delay, exit request and SSH sampling; older PIDs report
warm/null. Match probe launch delay across trials. `--hz` is target USER_HZ
(getconf CLK_TCK, default 100). CPU is user plus system, 100% per core, over
target uptime intervals including sampling overhead. RSS/anonymous/available are
boundary samples; HWM is process lifetime peak. DNS includes dig startup; TTFB
and decimal Mbit/s include connection setup. Parallel uses three independent
downloads. Timeout requires curl 28, then exit is rechecked after sampling.
No temporary files or background listeners are created by the harness.

Disposable loopback tests: `python3 -B -m unittest -v` from this directory.
