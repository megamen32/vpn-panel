import { BEZ_DNS_UPSTREAM_HOST, BEZ_DNS_UPSTREAM_IP } from "./macos-smart-dns.js";

/** Manual, non-mutating comparison from the local panel. */
export const macosConnectionDiagnosticsPython = String.raw`COMPARE_LOCK = threading.Lock()
COMPARE_SITE_URL = "https://chatgpt.com/cdn-cgi/trace"
COMPARE_DNS_QUERY = bytes.fromhex("000001000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01"


def compare_row(key, label, state, detail):
    return {"id": key, "label": label, "state": state, "detail": detail,
            "httpCode": None, "totalMs": None, "dnsMs": None, "tcpMs": None, "tlsMs": None, "firstByteMs": None}


def compare_probe(key, label, options, url=None, accepted=None):
    row = compare_row(key, label, "error", "Не удалось выполнить проверку.")
    upstream = key == "upstream"
    expected = {200} if accepted is None else {int(code) for code in accepted}
    try:
        with tempfile.TemporaryDirectory(prefix="bez-compare-") as directory:
            output = Path(directory) / "response"
            args = ["/usr/bin/curl", "-q", "--silent", "--output", str(output) if upstream else "/dev/null",
                    "--connect-timeout", "3", "--max-time", "6", "--max-filesize", "65535",
                    "--write-out", "%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}",
                    *options]
            if upstream:
                args.extend(["--resolve", "${BEZ_DNS_UPSTREAM_HOST}:443:${BEZ_DNS_UPSTREAM_IP}", "--header", "Accept: application/dns-message",
                             "--header", "Content-Type: application/dns-message", "--data-binary", "@-",
                             "https://${BEZ_DNS_UPSTREAM_HOST}/dns-query"])
            else:
                args.append(url or COMPARE_SITE_URL)
                if url:
                    args.insert(2,"--head")
            probe = subprocess.run(args, input=COMPARE_DNS_QUERY if upstream else None, capture_output=True, timeout=8)
            code, *fields = probe.stdout.decode("ascii").split()
            dns, tcp, tls, first, total = (float(value) for value in fields)
            def ms(value):
                return round(max(0, value) * 1000)
            row.update(httpCode=int(code) or None, totalMs=ms(total), dnsMs=ms(dns) if dns else None,
                       tcpMs=ms(tcp - dns) if tcp else None, tlsMs=ms(tls - tcp) if tls else None,
                       firstByteMs=ms(first) if first else None)
            # An HTTP restriction is known once its headers arrive, even when curl
            # later aborts an oversized or stalled error page.
            if not upstream and row["httpCode"] and row["httpCode"] not in expected and 100 <= row["httpCode"] < 600:
                row.update(state="limited", detail="HTTPS доступен, проверочный адрес вернул HTTP " + str(row["httpCode"]) + ".")
            elif probe.returncode:
                row["detail"] = {6: "Имя сайта не разрешилось.", 7: "Не удалось установить соединение.",
                                 28: "Истекло время ожидания.", 35: "Ошибка TLS.", 60: "Ошибка сертификата TLS.",
                                 97: "SOCKS отклонил соединение."}.get(probe.returncode, "Ошибка curl " + str(probe.returncode))
            elif upstream:
                # Match a successful, untruncated DNS reply for our exact A question.
                packet = output.read_bytes()
                if (row["httpCode"] == 200 and len(packet) > len(COMPARE_DNS_QUERY)
                        and packet[:2] == COMPARE_DNS_QUERY[:2] and packet[2] & 0xfa == 0x80
                        and packet[3] & 15 == 0 and packet[4:6] == b"\x00\x01" and packet[6:8] != b"\x00\x00"
                        and packet[12:len(COMPARE_DNS_QUERY)] == COMPARE_DNS_QUERY[12:]):
                    row.update(state="ok", detail="Получен ответ DNS через HTTPS.")
                else:
                    row["detail"] = "DNS-сервер не вернул успешный ответ на запрос."
            elif row["httpCode"] in expected:
                row.update(state="ok", detail="Проверочный адрес ответил HTTP " + str(row["httpCode"]) + ".")
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return row


def connection_compare_payload(url=None, accepted=None):
    if not COMPARE_LOCK.acquire(blocking=False):
        raise RuntimeError("Сравнение уже выполняется.")
    try:
        running = is_running()
        dns = smart_dns_state(running)
        port = int(read_value(PORT_STATE, "socks", "28108"))
        if not 1 <= port <= 65535:
            raise ValueError("Некорректный локальный порт SOCKS.")
        jobs = [
            ("smart_dns", "Smart DNS · системный путь", ["--noproxy", "*"],
             None if dns["running"] else ("Smart DNS задан, но сейчас не обслуживает эту сеть." if dns["configured"] else "Smart DNS выключен.")),
            ("socks", "SOCKS · тот же сайт", ["--noproxy", "", "--socks5-hostname", "127.0.0.1:" + str(port)],
             None if running else "Локальный Xray выключен."),
            ("upstream", "Контрольный DoH · ${BEZ_DNS_UPSTREAM_IP}", ["--noproxy", "*"], None),
        ]
        def measure(key,label,options):
            if url is None or key == "upstream":
                return compare_probe(key,label,options)
            return compare_probe(key,label,options,url,accepted)
        with ThreadPoolExecutor(max_workers=3) as pool:
            pending = {key: pool.submit(measure,key,label,options) for key,label,options,skip in jobs if not skip}
            rows = [compare_row(key, label, "skipped", skip) if skip else pending[key].result()
                    for key, label, options, skip in jobs]
        return {"smartDnsActive": dns["running"], "testedAt": utc_now(), "rows": rows}
    finally:
        COMPARE_LOCK.release()
`;
