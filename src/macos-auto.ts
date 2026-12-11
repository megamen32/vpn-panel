/** Rootless endpoint measurement and routing control embedded in the Bez LaunchAgent. */
export const macosAutoPython = String.raw`
import contextlib
import fcntl

AUTO_ROUND_SECONDS = 300
AUTO_ROUND_MIN_SECONDS = 10
AUTO_ROUND_MAX_SECONDS = 3600
AUTO_STABLE_SPEED_SECONDS = 20 * 60
AUTO_ACTIVE_SPEED_SECONDS = 10 * 60
AI_SERVICE_GROUP = "bez-ai-us"
AI_SERVICE_URL = "https://chatgpt.com/robots.txt"
AI_SERVICE_CODES = {"200"}
AUTO_NEUTRAL_URL = "https://www.gstatic.com/generate_204"
AI_SERVICE_SLOW_MS = 1500
AUTO_SPEED_BYTES = 1048576
PRECISE_SPEED_BYTES = 4 * AUTO_SPEED_BYTES
# Upper estimates relative to a full 1 MiB probe, rounded up from the Mac
# calibration. A larger bound keeps uncertain candidates in the race.
AUTO_SPEED_UPPER = {65536: 6.1, 262144: 3.3, 524288: 2.6}
SPEED_HOST = "speed.cloudflare.com"
AUTO_SPEED_BUDGET = APP_DIR / "auto-speed-budget.json"
AUTO_INSTALLATION = APP_DIR / "auto-installation"
AUTO_ROUTE_CACHE = APP_DIR / "auto-route-cache.json"
AUTO_PROBE_PROTOCOLS = ("vless", "hysteria", "hysteria2")
SPEED_PROBE_LOCK = threading.RLock()
SPEED_PROBE_LOCAL = threading.local()


@contextlib.contextmanager
def speed_probe_guard():
    # Manual and automatic probes share the access link, including a short
    # overlap between an old and replacement dashboard process.
    with SPEED_PROBE_LOCK:
        if getattr(SPEED_PROBE_LOCAL, "held", False):
            yield
            return
        APP_DIR.mkdir(parents=True, exist_ok=True)
        path = APP_DIR / "speed-probe.lock"
        with path.open("a") as stream:
            os.chmod(path, 0o600)
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            SPEED_PROBE_LOCAL.held = True
            try:
                yield
            finally:
                SPEED_PROBE_LOCAL.held = False
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def probe_endpoints(config):
    return list(dict.fromkeys(item["tag"] for item in config.get("outbounds", [])
                              if item.get("tag") and item.get("protocol") in AUTO_PROBE_PROTOCOLS))


def auto_groups(config, active_only=True):
    routing = config.get("routing", {})
    used = {rule.get("balancerTag") for rule in routing.get("rules", [])}
    tags = probe_endpoints(config)
    groups = {}
    for group in routing.get("balancers", []):
        name = group.get("tag")
        if not name or (active_only and name not in used):
            continue
        # Xray's selectors match tag prefixes.
        candidates = [tag for tag in tags if any(tag.startswith(prefix) for prefix in group.get("selector", []))]
        fallback = group.get("fallbackTag")
        if fallback in tags and fallback not in candidates:
            candidates.append(fallback)
        if candidates:
            groups[name] = candidates
    return groups


def effective_auto_groups(config, base):
    """Restore factory fallbacks without widening an explicit exit-country policy."""
    groups = auto_groups(config)
    configured_groups = auto_groups(base)
    base_selectors = {item["tag"]:item.get("selector") for item in base.get("routing", {}).get("balancers", []) if item.get("tag")}
    for policy in config.get("routing", {}).get("balancers", []):
        group = policy.get("tag")
        if group in ("bez-all", "bez-de") and policy.get("selector") != base_selectors.get(group):
            # The materialized country policy constrains the entire primary
            # group, including emergencies and cache-based restorations.
            configured_groups.pop(group, None)
    groups = {group: list(dict.fromkeys(tags + configured_groups.get(group, []))) for group, tags in groups.items()}
    return groups


def routing_call(*args):
    return subprocess.run([str(XRAY_BIN), "api", args[0],
                           "--server=127.0.0.1:{}".format(XRAY_API_PORT), "--timeout=2", *args[1:]],
                          capture_output=True, text=True, timeout=3, check=False)


def routing_targets(group, fallback=None):
    try:
        result = routing_call("bi", group)
        if result.returncode:
            return None, None
        sections = re.split(r"^\s*-\s+", result.stdout, flags=re.MULTILINE)
        values = {}
        for section in sections:
            label, _, rows = section.partition(":")
            match = re.search(r"^[ \t]*1[ \t]+(\S+)[ \t]*$", rows, flags=re.MULTILINE)
            values[label.strip()] = match.group(1) if match else None
        override = values.get("Selecting Override")
        return override, override or values.get("Selects") or fallback
    except (OSError, subprocess.TimeoutExpired):
        return None, None


def routing_override(group, target):
    try:
        result = routing_call("bo", "-b", group, target or "-r")
        return result.returncode == 0 and routing_targets(group)[0] == target
    except (OSError, subprocess.TimeoutExpired):
        return False


def group_quality_preferences(group):
    # Compatibility adapter for the existing built-in country setting.
    # The optimizer below never branches on a group's name or service.
    builtin = BEZ_RECOMMENDED_POLICY["builtinGroups"].get(group,{})
    if builtin.get("qualitySource") == "ai":
        return ai_country_preferences()
    return site_group_preferences(group)


def group_service_profile(group, prefs=None):
    builtin = BEZ_RECOMMENDED_POLICY["builtinGroups"].get(group,{})
    if prefs is None:
        prefs = group_quality_preferences(group)
    key = (prefs or {}).get("check",builtin.get("check","neutral"))
    profile = BEZ_RECOMMENDED_POLICY["probeProfiles"].get(key)
    # A neutral check needs no redundant application-specific requests.
    return profile if profile and profile.get("slowMs") else None


def auto_witness(group):
    builtin = BEZ_RECOMMENDED_POLICY["builtinGroups"].get(group,{})
    if "reachUrl" in builtin:
        return builtin["reachUrl"], set(builtin["reachCodes"])
    if group.startswith("bez-user-"):
        return AUTO_NEUTRAL_URL, {"204"}
    # Retain the previous neutral/legacy measurement contract.
    return "https://t.me/", {"200", "301", "302", "303", "307", "308"}


def auto_curl(port, url, speed=False, head=False):
    command = ["/usr/bin/curl", "-q", "--noproxy", "", "--socks5-hostname", "127.0.0.1:{}".format(port),
               "--silent", "--connect-timeout", "4", "--max-time", "8", "--output", "/dev/null",
               "--write-out", "%{http_code} %{time_starttransfer} %{time_total} %{size_download}"]
    if head:
        command += ["--head", "--connect-timeout", "3", "--max-time", "5"]
    if speed:
        command += ["--max-filesize", str(AUTO_SPEED_BYTES)]
    try:
        result = subprocess.run([*command, url], capture_output=True, text=True, timeout=9, check=False)
        code, first, total, size = result.stdout.split()
        if result.returncode == 0:
            return code, float(first), float(total), int(size)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass
    return None, 0, 0, 0


def auto_head_latency(port, url, expected):
    code, first, _, _ = auto_curl(port, url, head=True)
    return max(1, round(1000 * first)) if code in expected and first > 0 else None


def auto_measure(group, endpoint, port):
    url, expected = auto_witness(group)
    service, elapsed, _, _ = auto_curl(port, url)
    if url == AUTO_NEUTRAL_URL:
        common, common_elapsed = service, elapsed
    else:
        common, common_elapsed, _, _ = auto_curl(port, AUTO_NEUTRAL_URL)
    latencies = [elapsed] if service in expected and elapsed > 0 else []
    # Measure the same service across candidates. An unrelated healthy origin
    # cannot make a route usable for the service this balancer serves.
    if latencies and common == "204" and common_elapsed > 0:
        latencies.append(common_elapsed)
    return {"group": group, "endpoint": endpoint, "reachable": bool(latencies), "checkedAt": utc_now(),
            "latencyMs": round(statistics.median(latencies) * 1000) if latencies else None,
            "serviceLatencyMs": max(1,round(elapsed * 1000)) if service in expected and elapsed > 0 else None,
            "speedMbps": None, "exitIp": None,
            "error": None if latencies else (urlparse(url).hostname + " · " + ("HTTP " + service if service else "нет HTTPS-ответа"))}


def preferred_route_samples(samples, selectors):
    return [sample for sample in samples if any(sample["endpoint"].startswith(prefix) for prefix in selectors)]


def auto_probe_transport():
    dns = smart_dns_state(True)
    if dns["running"]:
        return "smart-dns"
    vpn = vpn_state()
    if vpn["running"]:
        return vpn["backend"]
    proxy = {mode: "127.0.0.1:" + read_value(PORT_STATE, mode, port)
             for mode, port in (("socks", "28108"), ("http", "28109"))}
    effective = active_proxy_state(True, False, proxy)
    if effective in ("http", "socks"):
        return effective
    return "local" if effective == "off" and not dns["configured"] and not PROXY_STATE.exists() else None


def adaptive_speed_plan(by_group, current, pending, recent, speed_order, cursor=None):
    plans = {}
    for group in sorted(current):
        nodes = list(dict.fromkeys(sample["endpoint"] for sample in by_group.get(group, []) if sample["reachable"]))
        if not nodes:
            continue
        active = current[group]
        stats = recent.get(group, {})
        def last_attempt(tag):
            return max(stats.get(tag, {}).get("lastSpeedAttempt", 0), speed_order.get(tag, 0))
        alternatives = [tag for tag in nodes if tag != active]
        challenger = pending.get(group)
        if challenger not in alternatives:
            challenger = min(alternatives, key=lambda tag: (-(stats.get(tag, {}).get("speed", {}).get("score") or 0),
                                                            last_attempt(tag), tag), default=None)
        explorer = min((tag for tag in alternatives if tag != challenger),
                       key=lambda tag: (last_attempt(tag), tag), default=None)
        plans[group] = [{"endpoint": tag, "role": role} for role, tag in
                        (("active", active if active in nodes else None), ("challenger", challenger), ("explore", explorer))
                        if tag is not None]
    slots = [(group, item["role"], item["endpoint"]) for role in ("active", "challenger", "explore")
             for group, plan in plans.items() for item in plan if item["role"] == role]
    # Advance only after an admitted attempt. A denied tick must not move the
    # cursor, otherwise a periodic budget reset can always favor the same group.
    previous = next((index for index, slot in enumerate(slots) if slot[:2] == cursor), None)
    if previous is not None:
        slots = slots[previous + 1:] + slots[:previous + 1]
    # Roles can change as new measurements arrive. Age has precedence over
    # the tie-breaking cursor so a stale explorer cannot keep swapping into a
    # just-passed challenger slot and be skipped forever on a small budget.
    slots.sort(key=lambda slot: max(recent.get(slot[0], {}).get(slot[2], {}).get("lastSpeedAttempt", 0),
                                     speed_order.get(slot[2], 0)))
    unique, seen = [], set()
    for slot in slots:
        if slot[2] not in seen:
            unique.append(slot)
            seen.add(slot[2])
    return plans, unique


def rust_adaptive_speed_plan(by_group, current, pending, recent, speed_order, cursor=None):
    binary = bez_rust_binary()
    if binary is None:
        return None
    payload = {"byGroup": by_group, "current": current, "pending": pending,
               "recent": recent, "speedOrder": speed_order, "cursor": list(cursor) if cursor else None}
    result = subprocess.run([str(binary), "adaptive-speed-plan"],
                            input=json.dumps(payload, ensure_ascii=False).encode(),
                            capture_output=True, timeout=3, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.decode(errors="replace").strip() or "Rust speed plan failed")
    value = json.loads(result.stdout)
    if not isinstance(value, dict) or not isinstance(value.get("plans"), dict) or not isinstance(value.get("order"), list):
        raise RuntimeError("Rust speed plan returned invalid JSON")
    return value


def rust_history_proposal(strategy, current, samples, stats):
    binary = bez_rust_binary()
    if binary is None:
        return None
    payload = {"strategy": strategy, "current": current, "samples": samples, "stats": stats}
    result = subprocess.run([str(binary), "history-proposal"],
                            input=json.dumps(payload, ensure_ascii=False).encode(),
                            capture_output=True, timeout=3, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.decode(errors="replace").strip() or "Rust history proposal failed")
    value = json.loads(result.stdout)
    if not isinstance(value, list) or len(value) != 3:
        raise RuntimeError("Rust history proposal returned invalid JSON")
    return tuple(value)


def recovery_candidate(strategy, active, remaining, stats, selectors, cooling):
    binary = bez_rust_binary()
    if binary is not None:
        payload = {"strategy": strategy, "current": active, "samples": remaining, "stats": stats,
                   "selectors": selectors, "cooling": sorted(cooling)}
        result = subprocess.run([str(binary), "recovery-candidate"], input=json.dumps(payload),
                                text=True, capture_output=True, timeout=3)
        if result.returncode == 0:
            return json.loads(result.stdout)
        if result.returncode != 2 or "unrecognized subcommand" not in result.stderr:
            raise RuntimeError("Не удалось выбрать резервный маршрут")
    fresh = [sample for sample in remaining if sample["endpoint"] not in cooling] or remaining
    return history_candidate(strategy, preferred_route_samples(fresh, selectors) or fresh, stats)


class EndpointProbeXray:
    def __init__(self):
        self.process = None
        self.key = None
        self.ports = {}

    def close(self):
        process, self.process = self.process, None
        self.key = None
        self.ports = {}
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)

    def ensure(self, config, network):
        endpoints = probe_endpoints(config)
        if not endpoints:
            raise RuntimeError("В конфигурации нет маршрутов для проверки")
        listeners = {item.get("tag"): item.get("port") for item in config.get("inbounds", [])
                     if item.get("listen") == "127.0.0.1" and item.get("protocol") == "socks"}
        ports = {tag: listeners.get("bez-canary-node-" + tag) for tag in endpoints}
        if all(isinstance(port, int) and 0 < port < 65536 for port in ports.values()) and is_running():
            if self.process is not None:
                self.close()
            self.ports = ports
            return
        # An older client configuration or diagnostics while the main engine
        # is off can still use the independent rootless probe.
        probe = {key: config[key] for key in ("outbounds", "dns", "policy") if key in config}
        key = (network, json.dumps(probe, sort_keys=True, separators=(",", ":")))
        if self.key == key and self.process is not None and self.process.poll() is None:
            return
        self.close()
        leases = []
        try:
            for tag in endpoints:
                listener = socket.socket()
                leases.append(listener)
                listener.bind(("127.0.0.1", 0))
                self.ports[tag] = listener.getsockname()[1]
        finally:
            for listener in leases:
                listener.close()
        probe["log"] = {"loglevel": "none"}
        probe["inbounds"] = [{"tag": "probe-" + tag, "protocol": "socks", "listen": "127.0.0.1",
                              "port": port, "settings": {"auth": "noauth"}} for tag, port in self.ports.items()]
        probe["routing"] = {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "inboundTag": ["probe-" + tag], "outboundTag": tag} for tag in self.ports]}
        self.process = subprocess.Popen([str(XRAY_BIN), "run", "-c", "stdin:"], stdin=subprocess.PIPE,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            with self.process.stdin as stream:
                stream.write(json.dumps(probe, separators=(",", ":")).encode())
            deadline = time.monotonic() + 3
            first_port = next(iter(self.ports.values()))
            while self.process.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", first_port), timeout=0.2):
                        self.key = key
                        return
                except OSError:
                    time.sleep(0.1)
            raise RuntimeError("Не запустился Xray для замеров")
        except Exception:
            self.close()
            raise


def auto_network():
    return network_context()


def auto_control_generation():
    return (endpoint_selection(config_data()), CONFIG_PATH.read_bytes())


def auto_generation():
    return (*auto_control_generation(), auto_network())


class DiagnosticsInterrupted(RuntimeError):
    pass


def require_auto_generation(generation):
    try:
        if is_running() and auto_heal_settings()["enabled"] and generation == auto_generation():
            return
    except FileNotFoundError:
        pass
    raise DiagnosticsInterrupted()


def auto_runtime_port(config, group):
    tag = "bez-canary-" + group
    return next((item["port"] for item in config.get("inbounds", []) if item.get("tag") == tag),
                int(read_value(PORT_STATE, "socks", "28108")))


def auto_speed(port):
    with speed_probe_guard():
        return unlocked_auto_speed(port)


def unlocked_auto_speed(port):
    url = "https://speed.cloudflare.com/__down?bytes={}".format(AUTO_SPEED_BYTES)
    code, first, total, size = auto_curl(port, url, speed=True)
    if code == "200" and size == AUTO_SPEED_BYTES and total > first > 0:
        return max(0.01, min(100000, round(size * 8 / ((total - first) * 1_000_000), 2)))
    return None


def socks_read(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("SOCKS reply incomplete")
        data.extend(chunk)
    return data


def stream_speed(port, length, should_stop=None, timeout=8):
    with speed_probe_guard():
        return unlocked_stream_speed(port, length, should_stop, timeout)


def unlocked_stream_speed(port, length, should_stop=None, timeout=8):
    # Read and time the same response at every checkpoint. Stop receiving by
    # closing the socket; no separate HTTP request restarts TCP slow start.
    deadline = time.monotonic() + timeout
    received = 0
    host = SPEED_HOST.encode("ascii")
    context = ssl.create_default_context()

    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError("Download deadline reached")
        return seconds

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=min(4, remaining())) as raw:
            raw.sendall(b"\x05\x01\x00")
            if socks_read(raw, 2) != b"\x05\x00":
                raise ConnectionError("SOCKS authentication declined")
            raw.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + (443).to_bytes(2, "big"))
            version, status, reserved, address_type = socks_read(raw, 4)
            if version != 5 or status != 0 or address_type not in (1, 3, 4):
                raise ConnectionError("SOCKS connection declined")
            address_length = socks_read(raw, 1)[0] if address_type == 3 else 4 if address_type == 1 else 16
            socks_read(raw, address_length + 2)
            raw.settimeout(remaining())
            with context.wrap_socket(raw, server_hostname=SPEED_HOST) as tls:
                tls.settimeout(remaining())
                tls.sendall((f"GET /__down?bytes={length} HTTP/1.1\r\nHost: {SPEED_HOST}\r\n"
                             "Accept-Encoding: identity\r\nConnection: close\r\n\r\n").encode("ascii"))
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    if response.status != 200 or not response.read(1):
                        return None, 0
                    received = 1
                    first = time.monotonic()
                    checkpoints = list(AUTO_SPEED_UPPER) if should_stop else []
                    for target in [*checkpoints, length]:
                        while received < target:
                            tls.settimeout(remaining())
                            chunk = response.read1(min(65536, target - received))
                            if not chunk:
                                return None, received
                            received += len(chunk)
                        elapsed = time.monotonic() - first
                        rate = target * 8 / (elapsed * 1_000_000) if elapsed > 0 else None
                        if rate is not None and (target == length or should_stop(target, rate)):
                            return max(0.01, min(100000, round(rate, 2))), received
    except (OSError, http.client.HTTPException):
        pass
    return None, received


def probe_exit_ip(port):
    try:
        result = subprocess.run(["/usr/bin/curl", "-q", "--noproxy", "", "--socks5-hostname", "127.0.0.1:{}".format(port),
                                 "--silent", "--fail", "--connect-timeout", "4", "--max-time", "8", "--max-filesize", "128",
                                 "https://api.ipify.org"], capture_output=True, text=True, timeout=9, check=False)
        if result.returncode == 0:
            return str(ipaddress.ip_address(result.stdout.strip()))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


def auto_budget_plan(now, limit, count):
    try:
        stamps = json.loads(AUTO_SPEED_BUDGET.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stamps = []
    binary = bez_rust_binary()
    if binary is not None:
        request = {"attempts": stamps, "now": now, "limit": limit, "count": count}
        result = subprocess.run([str(binary), "speed-budget"], input=json.dumps(request),
                                text=True, capture_output=True, timeout=3)
        if result.returncode == 0:
            return json.loads(result.stdout)
        if result.returncode != 2 or "unrecognized subcommand" not in result.stderr:
            raise RuntimeError("Не удалось рассчитать бюджет замеров")
    # Older packages may lack the native command until their next update.
    times = sorted(stamp for stamp in stamps if type(stamp) in (int, float) and now - 3600 < stamp <= now) if isinstance(stamps, list) else []
    admitted = count == 0 or not limit or len(times) + count <= limit
    if admitted:
        times.extend([now] * count)
    return {"admitted": admitted, "attempts": times,
            "nextSlotAt": times[-limit] + 3600 if limit and len(times) >= limit else None}


def auto_budget_attempts(now):
    return auto_budget_plan(now, 0, 0)["attempts"]


def auto_budget_status(limit):
    plan = auto_budget_plan(time.time(), limit, 0)
    stamp = plan["nextSlotAt"]
    return {"accountedMiB": len(plan["attempts"]),
            "nextSlotAt": datetime.fromtimestamp(stamp, timezone.utc).isoformat() if stamp is not None else None}


def auto_budget_slot():
    return auto_budget_slots(1)


def auto_budget_slots(count):
    # Reserve a comparison pair atomically; never spend the last slot on only
    # one side and then pretend the resulting measurements are comparable.
    with speed_probe_guard():
        now = time.time()
        limit = auto_heal_settings()["speedLimitMiBPerHour"]
        plan = auto_budget_plan(now, limit, count)
        if not plan["admitted"]:
            return False
        try:
            atomic_json(AUTO_SPEED_BUDGET, plan["attempts"])
        except OSError:
            if limit:
                raise
        return True


def report_auto_samples(strategy, samples):
    if not telemetry_enabled() or not CONFIG_TOKEN or not samples:
        return
    try:
        installation = bez_installation_id()
        fields = ("group", "endpoint", "reachable", "latencyMs", "speedMbps")
        body = json.dumps({"installation": installation, "strategy": strategy, "checkedAt": utc_now(),
                           "samples": [{key: sample[key] for key in fields} for sample in samples]}, separators=(",", ":")).encode()
        request = Request(BASE_URL + "/api/user/bez-endpoint-health", data=body,
                          headers={"Authorization": "Bearer " + CONFIG_TOKEN, "Content-Type": "application/json"})
        with urlopen(request, timeout=8) as response:
            if response.status == 202:
                AUTO_HEAL_STATE["telemetryAcceptedAt"] = utc_now()
    except (OSError, ValueError):
        pass


class EndpointAuto:
    def __init__(self):
        self.probes = EndpointProbeXray()
        self.generation = None
        self.wins = {}
        self.win_times = {}
        self.speed_order = {}
        self.last_full_speed = {}
        self.active_speed_at = {}
        self.policy_speeds = {}
        self.policy_group_turn = {}
        self.policy_round_bytes = {}
        self.service_round_latency = {}
        self.policy_cursor = {}
        self.policy_scope = None
        self.policy_probe_slots = 0
        self.policy_snapshot = {}
        self.threshold_votes = set()
        self.verified_policy_target = None
        self.last_custom_speed = None
        self.speed_cursor = None
        self.probe_plan = {}
        self.probe_plan_network = None
        self.cooldowns = {}
        self.last_promotion = {}
        self.pair_round = {}
        self.rollback_failed = False
        self.prepared_comparisons = {}
        self.probe_hints = {}
        self.comparison_cache = {}
        self.ranking = {}
        self.ranking_network = None
        self.decisions = {}
        self.round_finished = 0
        self.midpoint_checked = False
        self.last_tick = 0

    def close(self):
        self.probes.close()
        self.reset()

    def reset(self):
        self.generation = None
        self.wins.clear()
        self.win_times.clear()
        self.speed_order.clear()
        self.last_full_speed.clear()
        self.active_speed_at.clear()
        self.policy_speeds.clear()
        self.policy_group_turn.clear()
        self.policy_round_bytes.clear()
        self.service_round_latency.clear()
        self.policy_cursor.clear()
        self.policy_scope = None
        self.policy_snapshot.clear()
        self.threshold_votes.clear()
        self.verified_policy_target = None
        self.last_custom_speed = None
        self.speed_cursor = None
        self.probe_plan = {}
        self.probe_plan_network = None
        self.cooldowns.clear()
        self.last_promotion.clear()
        self.pair_round = {}
        self.rollback_failed = False
        self.prepared_comparisons = {}
        self.probe_hints = {}
        self.comparison_cache = {}
        self.ranking = {}
        self.ranking_network = None
        self.decisions = {}
        self.round_finished = 0
        self.midpoint_checked = False

    def schedule_next_round(self):
        self.midpoint_checked = False
        self.last_tick = time.monotonic()
        self.round_finished = self.last_tick

    def next_round_at(self, settings):
        return self.round_finished + settings["intervalSeconds"] if self.round_finished else 0

    def clear_win(self, group):
        self.threshold_votes.discard(group)
        self.wins.pop(group, None)
        self.win_times.pop(group, None)

    def expire_wins(self):
        lifetime = max(600, 2 * auto_heal_settings()["intervalSeconds"])
        now = time.monotonic()
        for group in list(self.wins):
            if group not in self.win_times or now - self.win_times[group] > lifetime:
                self.clear_win(group)

    def fail_candidate(self, group, target, status):
        self.clear_win(group)
        self.probe_hints.pop(group, None)
        self.comparison_cache.pop(group, None)
        seconds = max(60, min(900, 2 * auto_heal_settings()["intervalSeconds"]))
        retry_at = datetime.fromtimestamp(time.time() + seconds, timezone.utc).isoformat()
        self.cooldowns[(group, target)] = {"until": time.monotonic() + seconds, "retryAt": retry_at}
        self.last_promotion[group] = {"status": status, "retryAt": retry_at}

    def candidate_cooldown(self, group, target):
        cooldown = self.cooldowns.get((group, target))
        if cooldown and cooldown["until"] > time.monotonic():
            return cooldown["retryAt"]
        self.cooldowns.pop((group, target), None)
        return None

    def recent_comparison(self, group, active, target, generation):
        cached = self.comparison_cache.get(group)
        lifetime = max(30, min(600, 2 * auto_heal_settings()["intervalSeconds"]))
        if (cached and cached["generation"] == generation and time.monotonic() - cached["at"] <= lifetime
                and cached["comparison"]["active"] == active and cached["comparison"]["candidate"] == target):
            return {**copy.deepcopy(cached["comparison"]), "reused": True}
        return None

    def measure(self, groups, samples):
        routes = [(group, tag) for group, tags in groups.items() for tag in tags]
        with DIAGNOSTICS_LOCK:
            DIAGNOSTICS_STATE.update({"phase": "latency", "total": len(routes)})
        # Many user groups can share a transport and the same neutral origin.
        # Measure that exact pair once, retaining an observation in each group.
        pair_groups = {}
        for group, tag in routes:
            pair_groups.setdefault((auto_witness(group)[0], tag), []).append(group)
        completed = 0
        with ThreadPoolExecutor(max_workers=3) as executor:
            jobs = {executor.submit(auto_measure, names[0], tag, self.probes.ports[tag]): names
                    for (_, tag), names in pair_groups.items()}
            for job in as_completed(jobs):
                row = job.result()
                for name in jobs[job]:
                    samples.append({**row, "group": name})
                completed += len(jobs[job])
                with DIAGNOSTICS_LOCK:
                    DIAGNOSTICS_STATE["done"] = completed
        route_order = {route: index for index, route in enumerate(routes)}
        samples.sort(key=lambda sample: route_order[(sample["group"], sample["endpoint"])])

    def diagnostics(self, samples, endpoint=None):
        config = config_data()
        if CONFIG_PATH.exists():
            config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        network = auto_network()
        self.probes.ensure(config, network)
        groups = auto_groups(config, active_only=False)
        if endpoint is not None:
            if endpoint not in self.probes.ports:
                raise ValueError("Маршрут больше не доступен")
            groups = {group: [endpoint] for group, tags in groups.items() if endpoint in tags} or {"other": [endpoint]}
            self.measure(groups, samples)
            if auto_network() != network:
                raise DiagnosticsInterrupted()
            with DIAGNOSTICS_LOCK:
                DIAGNOSTICS_STATE.update({"phase": "throughput", "done": 0, "total": 1})
            rate, received = stream_speed(self.probes.ports[endpoint], PRECISE_SPEED_BYTES, timeout=35)
            checked = utc_now()
            for sample in samples:
                sample.update({"speedMbps": rate, "speedProbeBytes": received, "speedCheckedAt": checked,
                               "speedStatus": "measured" if rate is not None else "failed"})
            return
        included = {tag for tags in groups.values() for tag in tags}
        extra = [tag for tag in self.probes.ports if tag not in included]
        if extra:
            groups["other"] = extra
        self.measure(groups, samples)
        if auto_network() != network:
            raise DiagnosticsInterrupted()
        with DIAGNOSTICS_LOCK:
            DIAGNOSTICS_STATE["phase"] = "throughput"
        working = dict.fromkeys(sample["endpoint"] for sample in samples if sample["reachable"])
        metadata = {}
        for tag in working:
            if auto_network() != network:
                raise DiagnosticsInterrupted()
            ip = probe_exit_ip(self.probes.ports[tag])
            value = auto_speed(self.probes.ports[tag])
            metadata[tag] = ip, value, utc_now()
        for sample in samples:
            if sample["reachable"]:
                ip, value, stamp = metadata[sample["endpoint"]]
                sample.update({"exitIp": ip, "speedMbps": value, "speedCheckedAt": stamp,
                               "speedStatus": "measured" if value is not None else "failed",
                               "speedProbeBytes": AUTO_SPEED_BYTES if value is not None else None})

    def stable_speed_until(self, group, active, rows, stats, policy, scope, now):
        previous = self.last_full_speed.get(group)
        if not previous or previous[:2] != (scope, active) or now - previous[2] >= AUTO_STABLE_SPEED_SECONDS:
            return None
        baseline = next((row for row in rows if row["endpoint"] == active and row["reachable"]), None)
        metrics = stats.get(active, {})
        ping, speed = metrics.get("ping", {}), metrics.get("speed", {})
        if (not baseline or not ping.get("ready") or not speed.get("ready") or
                ping.get("pendingChange") or speed.get("pendingChange") or
                not finite_positive(ping.get("median")) or not finite_positive(baseline.get("latencyMs")) or
                baseline["latencyMs"] - ping["median"] >= max(75, .2 * ping["median"])):
            return None
        preferred = [] if group in self.policy_snapshot else [
            row for row in preferred_route_samples(rows, policy.get("selector", [])) if row["reachable"]]
        working = preferred or [row for row in rows if row["reachable"]]
        if preferred and not any(row["endpoint"] == active for row in preferred):
            return None
        if len(rows) > 1 and not any(row["endpoint"] != active and stats.get(row["endpoint"], {}).get("speed", {}).get("ready")
                                     for row in working):
            return None
        if history_proposal("maxspeed", active, working, stats)[0]:
            return None
        return previous[2] + AUTO_STABLE_SPEED_SECONDS

    def speed_samples(self, by_group, current, generation, policies, force=False, recent=None):
        by_tag = {}
        if recent is None:
            with DIAGNOSTICS_LOCK:
                recent = route_history_stats(load_diagnostics_history(), generation[2]["key"], json.loads(generation[1]))
        for group, samples in by_group.items():
            for sample in samples:
                by_tag.setdefault(sample["endpoint"], []).append(sample)
                sample.update({"speedMbps": None, "speedEstimateMbps": None, "speedStatus": "deferred",
                               "speedProbeBytes": 0, "speedTotalProbeBytes": 0, "speedCheckedAt": None})
        # Absolute country/quality qualifications do not require a relative
        # bulk-speed duel against the faster healthy fallback.
        pending_targets = {g:tag for g,tag in self.wins.items() if g not in self.threshold_votes}
        for group, hint in list(self.probe_hints.items()):
            if time.monotonic() - hint["at"] > 7200:
                self.probe_hints.pop(group, None)
            elif group not in pending_targets:
                pending_targets[group] = hint["target"]
        # An actual full transfer on this path, transport and active route is
        # required even if another session already accumulated enough history.
        transport = auto_probe_transport()
        scope = (generation, transport)
        now = time.monotonic()
        deferred = {}
        if not force and transport and generation[2]["key"] != "unknown":
            for group, active in current.items():
                if group in pending_targets:
                    continue
                until = self.stable_speed_until(group, active, by_group.get(group, []), recent.get(group, {}),
                                                policies.get(group, {}), scope, now)
                if until is not None:
                    deferred[group] = {"reason": "stable", "refreshInSeconds": max(0, math.ceil(until - now))}
        due = {group: active for group, active in current.items() if group not in deferred}
        for group in due:
            self.last_full_speed.pop(group, None)
        rust_plan = rust_adaptive_speed_plan(by_group, due, pending_targets, recent, self.speed_order, self.speed_cursor)
        if rust_plan is None:
            plans, order = adaptive_speed_plan(by_group, due, pending_targets, recent, self.speed_order, self.speed_cursor)
        else:
            plans = rust_plan["plans"]
            order = [tuple(slot) for slot in rust_plan["order"]]
        self.probe_plan = {"network": generation[2]["key"], "at": utc_now(), "selected": len(order), "attempted": 0,
                           "budgetBlocked": 0, "groups": plans, "deferredGroups": deferred}
        self.probe_plan_network = generation[2]["key"]
        self.prepared_comparisons = {}
        prepared_tags = set()
        budget_denied = False
        all_samples = [sample for rows in by_group.values() for sample in rows]
        pending = sorted((group for group in plans if group in pending_targets), key=lambda group: self.win_times.get(group, 0))
        for group in pending:
            target = pending_targets[group]
            nodes = {item["endpoint"] for item in plans[group]}
            if target == current[group] or target not in nodes or current[group] not in nodes or self.candidate_cooldown(group, target):
                continue
            comparison = self.recent_comparison(group, current[group], target, generation)
            if comparison is None:
                comparison = self.paired_comparison(group, "maxspeed", current[group], target, generation, all_samples)
            self.prepared_comparisons[group] = comparison
            prepared_tags.update(comparison["values"])
            if not comparison["values"]:
                if comparison.get("budgetBlocked") and group not in self.probe_hints:
                    self.probe_hints[group] = {"target": target, "at": time.monotonic()}
                budget_denied = True
                break
            if not comparison.get("reused"):
                self.probe_hints.pop(group, None)
        with DIAGNOSTICS_LOCK:
            DIAGNOSTICS_STATE.update({"phase": "throughput", "done": 0, "total": len(order)})
        attempts = sum(len(comparison["values"]) for comparison in self.prepared_comparisons.values() if not comparison.get("reused"))
        succeeded = sum(value["status"] == "measured" for comparison in self.prepared_comparisons.values()
                        if not comparison.get("reused") for value in comparison["values"].values())
        self.probe_plan["comparisonReused"] = sum(bool(comparison.get("reused")) for comparison in self.prepared_comparisons.values())
        self.probe_plan["attempted"] = attempts
        for index, (group, role, tag) in enumerate(order, start=1):
            require_auto_generation(generation)
            if tag in prepared_tags:
                with DIAGNOSTICS_LOCK:
                    DIAGNOSTICS_STATE["done"] = index
                continue
            value, state = None, "budget"
            received = 0
            checked_at = None
            if not budget_denied and auto_budget_slot():
                attempts += 1
                rate, received = stream_speed(self.probes.ports[tag], AUTO_SPEED_BYTES)
                if rate is not None and received == AUTO_SPEED_BYTES:
                    value, state = rate, "measured"
                    succeeded += 1
                else:
                    state = "failed"
                checked_at = utc_now()
                self.speed_order[tag] = time.time()
                self.speed_cursor = (group, role)
            else:
                budget_denied = True
                self.probe_plan["budgetBlocked"] += 1
            for sample in by_tag[tag]:
                sample.update({"speedMbps": value, "speedEstimateMbps": None, "speedStatus": state,
                                "speedProbeBytes": received, "speedCheckedAt": checked_at,
                                "speedTotalProbeBytes": sample.get("speedTotalProbeBytes", 0) + received})
            self.probe_plan["attempted"] = attempts
            with DIAGNOSTICS_LOCK:
                DIAGNOSTICS_STATE["done"] = index
        for group, active in due.items():
            baseline = next((row for row in by_group.get(group, []) if row["endpoint"] == active), None)
            median = recent.get(group, {}).get(active, {}).get("speed", {}).get("median")
            if (baseline and baseline.get("speedStatus") == "measured" and
                    baseline.get("speedProbeBytes") == AUTO_SPEED_BYTES and finite_positive(baseline.get("speedMbps")) and
                    (not finite_positive(median) or baseline["speedMbps"] >= .75 * median)):
                self.last_full_speed[group] = (scope, active, time.monotonic())
        return "measured" if succeeded else "failed" if attempts else "budget" if order else "deferred"

    def paired_comparison(self, group, strategy, active, target, generation, samples):
        kind = "speed" if strategy == "maxspeed" else "latency"
        comparison = {"kind": kind, "active": active, "candidate": target, "passed": False, "values": {}}
        if active not in self.probes.ports or target not in self.probes.ports:
            comparison.update({"checkedAt": utc_now(), "reason": "Нет независимого порта для сравнения маршрутов"})
            return comparison
        order = [active, target] if self.pair_round.get(group, 0) % 2 == 0 else [target, active]
        url, expected = auto_witness(group)
        with speed_probe_guard():
            if kind == "speed" and not auto_budget_slots(2):
                comparison.update({"checkedAt": utc_now(), "budgetBlocked": True,
                                   "reason": "Недостаточно бюджета для полного парного замера"})
                return comparison
            self.pair_round[group] = self.pair_round.get(group, 0) + 1
            for tag in order:
                require_auto_generation(generation)
                if kind == "speed":
                    rate, received = stream_speed(self.probes.ports[tag], AUTO_SPEED_BYTES)
                    value = rate if rate is not None and received == AUTO_SPEED_BYTES else None
                    stamp = utc_now()
                    state = "measured" if value is not None else "failed"
                    comparison["values"][tag] = {"value": value, "at": stamp, "bytes": received, "status": state}
                    # Replace this round's observation, rather than count an
                    # extra probe as an independent historical vote.
                    for sample in samples:
                        if sample["endpoint"] == tag:
                            sample.update({"speedMbps": value, "speedEstimateMbps": None, "speedStatus": state,
                                           "speedTotalProbeBytes": sample.get("speedTotalProbeBytes", sample.get("speedProbeBytes", 0) or 0) + received,
                                           "speedProbeBytes": received, "speedCheckedAt": stamp, "speedSource": "comparison"})
                    self.speed_order[tag] = time.time()
                else:
                    code, first, _, _ = auto_curl(self.probes.ports[tag], url)
                    value = round(first * 1000) if code in expected and first > 0 else None
                    stamp = utc_now()
                    comparison["values"][tag] = {"value": value, "at": stamp, "status": "measured" if value is not None else "failed"}
                    # The historical latency contract remains unchanged. This
                    # final decision compares only the same service witness.
                    for sample in samples:
                        if sample["endpoint"] == tag and sample["group"] == group:
                            sample.update({"promotionLatencyMs": value, "promotionCheckedAt": stamp})
                require_auto_generation(generation)
        before = comparison["values"][active]["value"]
        after = comparison["values"][target]["value"]
        comparison["checkedAt"] = utc_now()
        if kind == "speed" and self.probe_plan_network == generation[2]["key"]:
            self.probe_plan["comparisonProbes"] = self.probe_plan.get("comparisonProbes", 0) + len(comparison["values"])
            self.probe_plan["attempted"] += len(comparison["values"])
        if before is None or after is None:
            comparison["reason"] = "Парный замер не подтвердил работоспособность обоих маршрутов"
        else:
            comparison["passed"] = route_quality_improved(kind, before, after)
            comparison["reason"] = "Преимущество подтверждено парным замером" if comparison["passed"] else "Свежий парный замер не подтвердил преимущество"
            if kind == "speed":
                self.comparison_cache[group] = {"generation": generation, "at": time.monotonic(), "comparison": copy.deepcopy(comparison)}
        return comparison

    def policy_speed_sample(self, group, row, force):
        tag = row["endpoint"]
        key = (group, tag)
        now = time.monotonic()
        if row.get("speedStatus") in ("measured","failed"):
            value = row.get("speedMbps") if row.get("speedProbeBytes") == AUTO_SPEED_BYTES else None
            self.policy_speeds[key] = (now, value)
            return value if finite_positive(value) else None
        stamp, cached = self.policy_speeds.get(key, (-1e12, None))
        if now - stamp < (600 if cached else 60) and (not force or now - stamp < 60):
            return cached
        if self.policy_probe_slots <= 0 or not self.probes.ports.get(tag):
            return None
        if row.get("speedStatus") == "budget":
            return None
        self.policy_probe_slots -= 1
        self.policy_group_turn[group] = now
        if not self.probe_plan:
            self.probe_plan = {"network":self.ranking_network,"at":utc_now(),"selected":0,"attempted":0,"budgetBlocked":0,"groups":{}}
            self.probe_plan_network = self.ranking_network
        planned = self.probe_plan["groups"]
        if tag not in {r["endpoint"] for routes in planned.values() for r in routes}:
            self.probe_plan["selected"] += 1
        if tag not in {r["endpoint"] for r in planned.get(group,[])}:
            planned.setdefault(group,[]).append({"endpoint":tag,"role":"threshold"})
        if not auto_budget_slot():
            self.probe_plan["budgetBlocked"] += 1
            return None
        self.probe_plan["attempted"] += 1
        self.probe_plan["qualificationProbes"] = self.probe_plan.get("qualificationProbes",0) + 1
        rate, received = stream_speed(self.probes.ports[tag], AUTO_SPEED_BYTES)
        value = rate if received == AUTO_SPEED_BYTES and finite_positive(rate) else None
        self.policy_round_bytes[tag] = self.policy_round_bytes.get(tag, 0) + received
        row.update({"speedMbps":value, "speedStatus":"measured" if value is not None else "failed",
                    "speedCheckedAt":utc_now(),"speedProbeBytes":received,"speedSource":"group-policy",
                    "speedTotalProbeBytes":self.policy_round_bytes[tag]})
        self.policy_speeds[key] = (now,value)
        return value

    def preference_proposal(self, group, active, rows, stats, prefs, strategy, generation, countries):
        country = prefs["country"]
        minimum, maximum = prefs.get("minSpeedMbps"), prefs.get("maxLatencyMs")
        evidence = {}
        report = {"country":country,"minSpeedMbps":minimum,"maxLatencyMs":maximum,
                  "check":prefs.get("check",BEZ_RECOMMENDED_POLICY["builtinGroups"].get(group,{}).get("check","neutral")),
                  "evidence":evidence}
        working = [row for row in rows if row["reachable"]]
        baseline = next((row for row in working if row["endpoint"] == active), None)
        def quality(row, confirm=False):
            tag = row["endpoint"]
            service = group_service_profile(group,prefs)
            origin,codes = (service["url"],set(service["codes"])) if service else auto_witness(group)
            key = (origin,tag)
            if tag not in self.probes.ports:
                value = None
            elif service and not confirm and key in self.service_round_latency:
                value = self.service_round_latency[key]
            elif service or confirm:
                require_auto_generation(generation)
                value = auto_head_latency(self.probes.ports[tag], origin, codes)
            else:
                value = row.get("serviceLatencyMs",row.get("latencyMs"))
            # A slow/failed application probe never needs a bulk transfer.
            state = "pass" if finite_positive(value) and (maximum is None or value < maximum) else "fail"
            rate = None
            if state == "pass" and minimum is not None:
                last = self.policy_speeds.get((group,tag))
                failed_before = last and finite_positive(last[1]) and last[1] <= minimum
                require_auto_generation(generation)
                rate = self.policy_speed_sample(group,row,confirm or failed_before)
                state = "unknown" if rate is None else "pass" if rate > minimum else "fail"
            evidence[tag] = {"state":state,"latencyMs":value,"speedMbps":rate,"country":countries.get(tag)}
            return state
        if not baseline:
            return None,False,"Нет подтверждения доступности действующего маршрута",report
        active_state = quality(baseline)
        preferred = country != "auto" and countries.get(active) == country
        alternatives = [row for row in working if row["endpoint"] != active and not self.candidate_cooldown(group,row["endpoint"])]
        def order(row):
            score = stats.get(row["endpoint"],{}).get("speed" if strategy=="maxspeed" else "ping",{}).get("score")
            return (-(score or 0) if strategy=="maxspeed" else score or row["latencyMs"],row["latencyMs"],row["endpoint"])
        alternatives.sort(key=order)
        if active_state == "pass":
            tier = [r for r in working if country == "auto" or countries.get(r["endpoint"]) == countries.get(active)]
            better, _, why = history_proposal(strategy,active,tier,stats)
        else:
            better, why = None, ""
        desired = [r for r in alternatives if country != "auto" and countries.get(r["endpoint"]) == country]
        fallback = [r for r in alternatives if r not in desired]
        if active_state == "pass" and (preferred or country == "auto"):
            pool = [r for r in alternatives if r["endpoint"] == better]
        elif active_state == "unknown" and (preferred or country == "auto"):
            pool = []
        else:
            # Verify the best country candidate and one rotating alternative,
            # with a separate slot for an allowed fallback on degradation.
            rotating = self.policy_cursor.get(group, 0)
            self.policy_cursor[group] = rotating + 1
            def shortlist(options):
                if len(options) <= 2:
                    return list(options)
                vote = self.wins.get(group)
                leader = next((r for r in options if r["endpoint"] == vote), options[0])
                others = [r for r in options if r is not leader]
                return [leader, others[rotating % len(others)]]
            pool = shortlist(desired) + (shortlist(fallback) if active_state == "fail" else [])
            if not pool and better:
                pool = [r for r in alternatives if r["endpoint"] == better]
        for row in pool:
            tag = row["endpoint"]
            if quality(row, self.wins.get(group) == tag) != "pass":
                continue
            threshold_move = active_state == "fail" or (country != "auto" and not preferred and countries.get(tag) == country)
            if threshold_move:
                reason = ("Предпочтительная страна соответствует заданным порогам" if countries.get(tag) == country else
                          "Резервный маршрут соответствует порогам группы")
            else:
                reason = why
            return tag, threshold_move, reason, report
        reason = {"pass":"Текущий маршрут соответствует условиям группы",
                  "unknown":"Для сравнения не хватает свежего полного замера скорости",
                  "fail":"Действующий маршрут не укладывается в пороги. Подходящая замена не подтверждена"}[active_state]
        return None,False,reason,report

    def round(self, generation, strategy, groups, speed, samples):
        self.expire_wins()
        self.rollback_failed = False
        self.prepared_comparisons = {}
        config = json.loads(generation[1])
        policies = {group["tag"]: group for group in config["routing"]["balancers"]}
        current = {group: routing_targets(group)[1] or policies[group].get("fallbackTag") for group in groups}
        checks = dict(groups)
        self.measure(checks, samples)
        require_auto_generation(generation)
        by_group = {group: [sample for sample in samples if sample["group"] == group] for group in checks}
        with DIAGNOSTICS_LOCK:
            ranking = route_history_stats(load_diagnostics_history(), generation[2]["key"], config, samples)
        self.ranking = ranking
        self.ranking_network = generation[2]["key"]
        self.decisions = {}
        countries = country_route_map(config)
        prefs = {g:p for g in groups if (p := group_quality_preferences(g)) is not None and (
            countries or p["country"] == "auto" or g.startswith("bez-user-"))}
        strategies = {g:prefs.get(g,{}).get("strategy", strategy) for g in groups}
        scope = (generation,auto_probe_transport() if prefs else None)
        if scope != self.policy_scope or (prefs and (generation[2]["key"]=="unknown" or not scope[1])):
            self.policy_speeds.clear()
            self.policy_scope = scope
        for g in set(prefs) | set(self.policy_snapshot):
            if prefs.get(g) != self.policy_snapshot.get(g):
                self.clear_win(g)
                self.probe_hints.pop(g,None)
                self.comparison_cache.pop(g,None)
        self.policy_snapshot = dict(prefs)
        self.verified_policy_target = None
        self.policy_probe_slots = 2
        self.service_round_latency.clear()
        group_strategy = strategy
        recovered = self.recover_failed_routes(generation, strategies, groups, by_group, current, policies, config, ranking)
        for group in groups:
            service = group_service_profile(group,prefs.get(group))
            if service and group not in recovered:
                if self.recover_service(group,service,generation,by_group[group],current,policies[group],config):
                    recovered.add(group)
        speed_groups = [g for g in groups if strategies[g] == "maxspeed"]
        custom = sorted(g for g in speed_groups if g.startswith("bez-user-"))
        if custom:
            chosen = custom[(custom.index(self.last_custom_speed)+1) % len(custom)] if self.last_custom_speed in custom else custom[0]
            self.last_custom_speed = chosen
            speed_groups = [g for g in speed_groups if g not in custom or g == chosen]
        self.probe_plan = {}
        self.probe_plan_network = None
        if speed_groups:
            speed["state"] = self.speed_samples({g:by_group[g] for g in speed_groups},{g:current[g] for g in speed_groups},
                                               generation,policies,speed.get("force",False),ranking)
        require_auto_generation(generation)
        if self.probe_plan.get("attempted"):
            with DIAGNOSTICS_LOCK:
                ranking = route_history_stats(load_diagnostics_history(), generation[2]["key"], config, samples)
        self.ranking = ranking
        self.ranking_network = generation[2]["key"]
        with DIAGNOSTICS_LOCK:
            DIAGNOSTICS_STATE["phase"] = "selection"
        require_auto_generation(generation)
        self.policy_round_bytes = {}
        for row in samples:
            tag = row["endpoint"]
            self.policy_round_bytes[tag] = max(self.policy_round_bytes.get(tag,0),row.get("speedTotalProbeBytes") or row.get("speedProbeBytes") or 0)
            if row["group"] in prefs and row.get("speedStatus") in ("measured","failed"):
                rate = row.get("speedMbps") if row.get("speedProbeBytes") == AUTO_SPEED_BYTES else None
                self.policy_speeds[(row["group"],tag)] = (time.monotonic(), rate if finite_positive(rate) else None)
        # When the two extra quota slots are occupied, an older group gets
        # first access next time. Pending confirmations keep their second vote.
        for group in sorted(groups, key=lambda g:(g not in self.wins,self.policy_group_turn.get(g,0))):
            strategy = strategies[group]
            if group in recovered:
                if group in self.decisions:
                    self.decisions[group]["strategy"] = strategy
                continue
            measurements = by_group[group]
            override, active = routing_targets(group)
            policy = policies[group]
            active = active or policy.get("fallbackTag")
            if active != current[group]:
                self.clear_win(group)
                continue
            selectors = policy.get("selector", [])
            preferred = preferred_route_samples(measurements, selectors)
            working_preferred = [sample for sample in preferred if sample["reachable"]]
            preference_recovery = False
            threshold_move = False
            quality_report = None
            if group in prefs:
                target, threshold_move, reason, quality_report = self.preference_proposal(
                    group,active,measurements,ranking.get(group,{}),prefs[group],strategy,generation,countries)
                urgent = False
            elif working_preferred and active and not any(active.startswith(prefix) for prefix in selectors):
                target = history_candidate(strategy, working_preferred, ranking.get(group, {}))
                urgent = False
                preference_recovery = True
                reason = "Восстановление предпочтительной группы маршрутов"
            else:
                target, urgent, reason = history_proposal(strategy, active, preferred if working_preferred else measurements,
                                                          ranking.get(group, {}))
            self.decisions[group] = {"active": active, "candidate": target, "urgent": urgent,
                                     "reason": reason, "status": "hold", "strategy":strategy}
            if quality_report:
                self.decisions[group]["qualityPolicy"] = quality_report
            url, expected = auto_witness(group)
            proxy_port = auto_runtime_port(config, group)
            baseline = next((sample for sample in measurements if sample["endpoint"] == active), None)
            qualified = not quality_report or quality_report["evidence"].get(active,{}).get("state") == "pass"
            if override and baseline and baseline["reachable"] and qualified:
                # Record the already active, freshly witnessed route too,
                # even when no override change is necessary.
                with COMMAND_LOCK:
                    require_auto_generation(generation)
                    if routing_targets(group)[0] == active:
                        self.remember_route(group, active, generation)
            if not target or target == active:
                self.clear_win(group)
                if not override and baseline and baseline["reachable"] and qualified:
                    if not self.confirm_route(group, active, None, proxy_port, url, expected, generation):
                        self.decisions[group].update(self.last_promotion[group])
                continue
            if urgent and active in self.probes.ports:
                code, _, _, _ = auto_curl(self.probes.ports[active], url)
                if code in expected:
                    self.clear_win(group)
                    self.decisions[group]["status"] = "recovered"
                    continue
            retry_at = None if urgent else self.candidate_cooldown(group, target)
            if retry_at:
                self.clear_win(group)
                self.decisions[group].update({"status": "cooldown", "retryAt": retry_at,
                                               "reason": "Пауза после неудачной проверки кандидата"})
                continue
            if not route_vote_confirmed(target, urgent, self.wins.get(group)):
                self.wins[group] = target
                self.win_times[group] = time.monotonic()
                if threshold_move:
                    self.threshold_votes.add(group)
                else:
                    self.threshold_votes.discard(group)
                self.decisions[group]["status"] = "confirm-next"
                continue
            if not urgent and not threshold_move:
                comparison = self.prepared_comparisons.get(group)
                if not comparison or comparison["active"] != active or comparison["candidate"] != target:
                    comparison = self.paired_comparison(group, strategy, active, target, generation, samples)
                if preference_recovery:
                    # Regional preference can break a near tie. Both members
                    # still need a complete, comparable observation.
                    values = comparison.get("values", {})
                    before = values.get(active, {}).get("value")
                    after = values.get(target, {}).get("value")
                    comparable = finite_positive(before) and finite_positive(after) and (
                        after >= .8 * before if strategy == "maxspeed" else after <= before + max(75, .25 * before))
                    comparison = {**comparison, "passed": comparable, "reason": (
                        "Предпочтительный маршрут сопоставим с текущим" if comparable else
                        comparison["reason"] if comparison.get("budgetBlocked") else
                        "Сравнение не подтвердило качество предпочтительного маршрута")}
                service = group_service_profile(group,prefs.get(group))
                if comparison["passed"] and service:
                    origin = self.service_promotion_check(service,active,target,generation)
                    comparison = {**comparison, "serviceCheck": origin, "passed": origin["passed"]}
                    if not comparison["passed"]:
                        comparison["reason"] = service["label"] + ": кандидат медленнее либо недоступен"
                self.decisions[group]["comparison"] = comparison
                if not comparison["passed"]:
                    if comparison.get("budgetBlocked"):
                        # This round supplied a fresh historical vote for
                        # the same target. Preserve it while two budget
                        # slots accumulate, without trusting stale votes.
                        self.wins[group] = target
                        self.win_times[group] = time.monotonic()
                        if self.probe_hints.get(group, {}).get("target") != target:
                            self.probe_hints[group] = {"target": target, "at": time.monotonic()}
                    else:
                        self.clear_win(group)
                    self.decisions[group].update({"status": "comparison-hold", "reason": comparison["reason"]})
                    continue
            self.verified_policy_target = (group,target,prefs[group]) if group in prefs else None
            if not self.confirm_route(group, target, override, proxy_port, url, expected, generation):
                self.decisions[group].update(self.last_promotion[group])
                continue
            self.clear_win(group)
            self.decisions[group]["status"] = "switched"
            switch = {"at": utc_now(), "from": active, "to": target, "balancer": group,
                      "network": generation[2]["key"], "reason": reason}
            AUTO_HEAL_STATE["lastSwitch"] = switch
            append_auto_heal_log("switched", switch)
        available = sum(any(sample["reachable"] for sample in by_group[group])
                        and not (self.decisions.get(group, {}).get("urgent") and
                                 self.decisions[group]["status"] not in ("switched", "recovered")) for group in groups)
        status = "healthy" if available == len(groups) else "degraded" if available else "unavailable"
        detail = "Рабочие маршруты в {}/{} группах".format(available, len(groups))
        if self.rollback_failed:
            status, detail = "error", "Не удалось подтвердить восстановление предыдущего маршрута"
        AUTO_HEAL_STATE.update({"status": status, "lastCheck": utc_now(), "detail": detail,
                                "healing": False})
        if any(s.get("speedSource") == "group-policy" for s in samples):
            speed["state"] = "measured" if any(finite_positive(s.get("speedMbps")) for s in samples) else "failed"
        self.observe_ping_speeds(groups, strategies, by_group, policies, generation, speed)
        report_auto_samples(group_strategy, [sample for sample in samples if sample["group"] in groups])
        save_auto_heal_state()

    def observe_ping_speeds(self, groups, strategies, by_group, policies, generation, speed):
        # Observation is independent from the route-selection objective. Do
        # not run speed duels or alter a ping strategy's candidate selection.
        # Limit background traffic to two 1 MiB transfers per round and use
        # the very same budget and network-generation guard as Auto Speed.
        now = time.monotonic()
        due = []
        for group in groups:
            if strategies[group] != "leastping":
                continue
            active = routing_targets(group)[1] or policies[group].get("fallbackTag")
            row = next((item for item in by_group[group] if item["endpoint"] == active and item["reachable"]), None)
            if not row or not self.probes.ports.get(active):
                continue
            key = (group, active)
            if row.get("speedStatus") == "measured" and finite_positive(row.get("speedMbps")):
                self.active_speed_at[key] = now
                continue
            if row.get("speedStatus") == "failed":
                self.active_speed_at[key] = now
                continue
            previous = self.active_speed_at.get(key, -1e12)
            if now - previous >= AUTO_ACTIVE_SPEED_SECONDS:
                due.append((previous, group, active, row))
        attempted = 0
        budget_blocked = False
        for _, group, active, row in sorted(due, key=lambda item:(item[0], item[1]))[:2]:
            require_auto_generation(generation)
            if (routing_targets(group)[1] or policies[group].get("fallbackTag")) != active:
                continue
            if not auto_budget_slot():
                row["speedStatus"] = "budget"
                budget_blocked = True
                continue
            attempted += 1
            rate, received = stream_speed(self.probes.ports[active], AUTO_SPEED_BYTES)
            require_auto_generation(generation)
            if (routing_targets(group)[1] or policies[group].get("fallbackTag")) != active:
                continue
            self.active_speed_at[(group, active)] = time.monotonic()
            value = rate if received == AUTO_SPEED_BYTES and finite_positive(rate) else None
            row.update({"speedMbps": value, "speedStatus": "measured" if value is not None else "failed",
                        "speedCheckedAt": utc_now(), "speedProbeBytes": received,
                        "speedSource": "active-observation",
                        "speedTotalProbeBytes": (row.get("speedTotalProbeBytes") or 0) + received})
        if any(finite_positive(row.get("speedMbps")) for rows in by_group.values() for row in rows):
            speed["state"] = "measured"
        elif attempted:
            speed["state"] = "failed"
        elif budget_blocked and speed.get("state", "due") in ("due", "deferred", "latency-only"):
            speed["state"] = "budget"
        elif speed.get("state", "due") in ("due", "latency-only"):
            speed["state"] = "deferred" if any(row.get("reachable") for rows in by_group.values() for row in rows) else "no-route"

    def service_times(self, service, tag, generation, count):
        values = []
        for _ in range(count):
            require_auto_generation(generation)
            port = self.probes.ports.get(tag)
            values.append(auto_head_latency(port,service["url"],set(service["codes"])) if port else None)
        require_auto_generation(generation)
        return values

    def service_promotion_check(self, service, active, target, generation):
        before, after = [], []
        for order in ((active, target), (target, active)):
            for tag in order:
                (before if tag == active else after).extend(self.service_times(service,tag,generation,1))
        passed = (all(v is not None for v in before + after) and
                  max(after) <= min(service["slowMs"], min(before) + max(250, .5 * min(before))))
        return {"origin":urlparse(service["url"]).hostname,"activeMs":before,"candidateMs":after,"passed":passed}

    def recover_service(self, group, service, generation, rows, current, policy, config):
        active = current[group]
        active_row = next((row for row in rows if row["endpoint"] == active), None)
        if not active_row or not active_row["reachable"] or active not in self.probes.ports:
            return False
        slow = max(service["slowMs"],self.policy_snapshot.get(group,{}).get("maxLatencyMs") or 0)
        key = (service["url"],active)
        before = [self.service_round_latency[key]] if key in self.service_round_latency else self.service_times(service,active,generation,1)
        self.service_round_latency[key] = before[0]
        if before[0] is not None and before[0] < slow:
            return False
        before += self.service_times(service,active,generation,1)
        self.service_round_latency[key] = before[-1]
        if before[-1] is not None and before[-1] < slow:
            return False
        self.clear_win(group)
        evidence = {"origin":urlparse(service["url"]).hostname,"activeMs":before,"candidatesMs":{}}
        decision = {"active": active, "candidate": None, "urgent": True, "status": "service-degraded",
                    "reason": service["label"] + ": два медленных ответа или отказа", "serviceCheck": evidence}
        self.decisions[group] = decision
        # Only this balancer's already permitted, API-reachable candidates
        # can participate. Reserve one slot for an explicit fallback.
        candidates = sorted((r for r in rows if r["reachable"] and r["endpoint"] != active and
                             not self.candidate_cooldown(group, r["endpoint"])),
                            key=lambda r: r["latencyMs"])
        candidates = [row["endpoint"] for row in candidates]
        fallback = next((tag for tag in candidates if not any(tag.startswith(p) for p in policy.get("selector", []))), None)
        shortlist = list(dict.fromkeys([*candidates[:2], *([fallback] if fallback else []), *candidates[2:]]))[:3]
        threshold = min([service["recoveryMs"]] + [v / 1.5 for v in before if v is not None])
        for target in shortlist:
            after = self.service_times(service,target,generation,1)
            evidence["candidatesMs"][target] = after
            if after[0] is None or after[0] > threshold:
                continue
            after += self.service_times(service,target,generation,1)
            if after[-1] is None or after[-1] > threshold:
                continue
            override, observed = routing_targets(group)
            if (observed or policy.get("fallbackTag")) != active:
                decision.update({"status": "superseded"})
                return True
            url, expected = auto_witness(group)
            decision["candidate"] = target
            if not self.confirm_route(group, target, override, auto_runtime_port(config, group), url, expected, generation):
                decision.update(self.last_promotion.get(group, {}))
                if self.rollback_failed or decision["status"] == "superseded":
                    break
                continue
            current[group] = target
            decision.update({"status": "switched", "reason": "Два подтверждения доступности " + service["label"] + " на резервном маршруте"})
            switch = {"at": utc_now(), "from": active, "to": target, "balancer": group,
                      "network": generation[2]["key"], "reason": decision["reason"]}
            AUTO_HEAL_STATE["lastSwitch"] = switch
            append_auto_heal_log("switched", switch)
            save_auto_heal_state()
            break
        return True

    def recover_failed_routes(self, generation, strategy, groups, by_group, current, policies, config, ranking):
        # Failover is independent of the much longer throughput scan. We
        # only use history to rank candidates already verified in this network.
        handled = set()
        require_auto_generation(generation)
        for group in groups:
            override, active = routing_targets(group)
            policy = policies[group]
            active = active or policy.get("fallbackTag")
            if active != current[group]:
                self.clear_win(group)
                continue
            samples = by_group[group]
            baseline = next((s for s in samples if s["endpoint"] == active), None)
            if baseline and baseline["reachable"]:
                continue
            remaining = [sample for sample in samples if sample["reachable"] and sample["endpoint"] != active]
            if not remaining:
                continue
            reason = "Аварийный выбор по свежей доступности и истории сети"
            self.decisions[group] = {"active": active, "candidate": None, "urgent": True,
                                     "reason": reason, "status": "hold"}
            url, expected = auto_witness(group)
            if active in self.probes.ports:
                code, _, _, _ = auto_curl(self.probes.ports[active], url)
                require_auto_generation(generation)
                if code in expected:
                    self.clear_win(group)
                    self.decisions[group]["status"] = "recovered"
                    handled.add(group)
                    continue
            attempts = []
            while remaining:
                require_auto_generation(generation)
                # Prefer another candidate after a failed canary, but an
                # outage may still retry a cooling route as the last option.
                cooling = {row["endpoint"] for row in remaining if self.candidate_cooldown(group, row["endpoint"])}
                selected_strategy = strategy.get(group, "leastping") if isinstance(strategy, dict) else strategy
                target = recovery_candidate(selected_strategy, active, remaining, ranking.get(group, {}),
                                            policy.get("selector", []), cooling)
                if not target:
                    break
                remaining = [sample for sample in remaining if sample["endpoint"] != target]
                attempts.append(target)
                self.decisions[group].update({"candidate": target, "attemptedCandidates": list(attempts)})
                if not self.confirm_route(group, target, override, auto_runtime_port(config, group), url, expected, generation):
                    self.decisions[group].update(self.last_promotion.get(group, {"status": "rollback"}))
                    if self.rollback_failed or self.last_promotion.get(group, {}).get("status") == "superseded":
                        break
                    continue
                current[group] = target
                self.clear_win(group)
                self.decisions[group].pop("retryAt", None)
                self.decisions[group]["status"] = "switched"
                switch = {"at": utc_now(), "from": active, "to": target, "balancer": group,
                           "network": generation[2]["key"], "reason": reason}
                AUTO_HEAL_STATE["lastSwitch"] = switch
                append_auto_heal_log("switched", switch)
                save_auto_heal_state()
                break
            handled.add(group)
        return handled

    def restore_promotion(self, group, target, previous, generation, interrupted=False):
        # A physical-network transition does not rematerialize Xray. Undo our
        # unverified override, but never overwrite a concurrent user/config edit.
        try:
            current_generation = auto_generation()
            with COMMAND_LOCK:
                observed = routing_targets(group)[0]
                if (current_generation[:2] != generation[:2] or auto_control_generation() != generation[:2]
                        or not is_running() or observed not in (target, previous)):
                    self.clear_win(group)
                    self.last_promotion[group] = {"status": "superseded"}
                    return False
                restored = observed == previous or (routing_override(group, previous) and routing_targets(group)[0] == previous)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            restored = False
        status = "interrupted" if restored and interrupted else "rollback" if restored else "rollback-failed"
        self.fail_candidate(group, target, status)
        if not restored:
            self.rollback_failed = True
            append_auto_heal_log("rollback-failed", {"balancer": group, "candidate": target, "previous": previous,
                                                     "network": generation[2]["key"]})
        return restored

    def verify_policy_context(self, group):
        if group in self.policy_snapshot:
            if (group_quality_preferences(group) != self.policy_snapshot[group] or
                    (self.policy_scope and auto_probe_transport() != self.policy_scope[1])):
                raise DiagnosticsInterrupted()

    def confirm_route(self, group, target, previous, port, url, expected, generation):
        require_auto_generation(generation)
        self.last_promotion[group] = {"status": "checking"}
        target_port = self.probes.ports.get(target)
        if target_port is None:
            self.fail_candidate(group, target, "preflight-failed")
            return False
        code, _, _, _ = auto_curl(target_port, url)
        require_auto_generation(generation)
        service = group_service_profile(group,self.policy_snapshot.get(group))
        if code not in expected or (service and auto_head_latency(target_port,service["url"],set(service["codes"])) is None):
            self.fail_candidate(group, target, "preflight-failed")
            return False
        try:
            with COMMAND_LOCK:
                require_auto_generation(generation)
                if routing_targets(group)[0] != previous:
                    self.clear_win(group)
                    self.last_promotion[group] = {"status": "superseded"}
                    return False
                self.verify_policy_context(group)
                changed = routing_override(group, target)
            if changed:
                code, _, _, _ = auto_curl(port, url)
                limit = None
                if self.verified_policy_target and self.verified_policy_target[:2] == (group,target):
                    limit = self.verified_policy_target[2].get("maxLatencyMs")
                service_ok = True
                if service or limit is not None:
                    site,codes = (service["url"],set(service["codes"])) if service else auto_witness(group)
                    elapsed = auto_head_latency(port,site,codes)
                    service_ok = elapsed is not None and (limit is None or elapsed < limit)
                require_auto_generation(generation)
                with COMMAND_LOCK:
                    self.verify_policy_context(group)
                    if auto_control_generation() != generation[:2]:
                        self.clear_win(group)
                        self.last_promotion[group] = {"status": "superseded"}
                        return False
                    if code in expected and service_ok and routing_targets(group)[0] == target:
                        self.remember_route(group, target, generation)
                        self.probe_hints.pop(group, None)
                        self.comparison_cache.pop(group, None)
                        self.last_promotion[group] = {"status": "confirmed"}
                        return True
            require_auto_generation(generation)
        except DiagnosticsInterrupted as error:
            self.restore_promotion(group, target, previous, generation, interrupted=True)
            if self.rollback_failed:
                raise RuntimeError("Не удалось восстановить маршрут после смены сети") from error
            raise
        self.restore_promotion(group, target, previous, generation)
        return False

    def remember_route(self, group, target, generation):
        network = generation[2]["key"]
        if network == "unknown":
            return
        mode = read_value(STATE_PATH, "mode", "smart")
        revision = route_revisions(json.loads(generation[1])).get(target)
        if not revision:
            return
        try:
            cache = json.loads(AUTO_ROUTE_CACHE.read_text(encoding="utf-8"))
            if not isinstance(cache, dict):
                cache = {}
        except (OSError, ValueError):
            cache = {}
        if cache.get("version") != 2:
            cache = {"version": 2, "legacy": cache, "networks": {}}
        routes = cache.setdefault("networks", {}).setdefault(network, {}).setdefault(mode, {})
        value = {"endpoint": target, "revision": revision}
        if routes.get(group) != value:
            routes[group] = value
            try:
                atomic_json(AUTO_ROUTE_CACHE, cache)
            except OSError:
                pass

    def midpoint_alarm(self, now, settings, generation, config, groups):
        interval = settings["intervalSeconds"]
        if (self.midpoint_checked or interval < 120 or not self.round_finished or
                now < self.round_finished + interval / 2 or generation[2]["key"] == "unknown" or
                AUTO_HEAL_STATE.get("status") != "healthy"):
            return False
        self.midpoint_checked = True
        # Only exact production group inbounds can witness the selected route.
        # A generic local SOCKS port could silently route to a different group.
        ports = {item.get("tag"): item["port"] for item in config.get("inbounds", []) if item.get("port")}
        checks = [(group, ports["bez-canary-" + group]) for group in groups if "bez-canary-" + group in ports]
        if not checks:
            return False
        def healthy(check):
            group, port = check
            service = group_service_profile(group)
            if service:
                elapsed = auto_head_latency(port,service["url"],set(service["codes"]))
                return elapsed is not None and elapsed < service["slowMs"]
            url, expected = auto_witness(group)
            return auto_head_latency(port, url, expected) is not None
        require_auto_generation(generation)
        with ThreadPoolExecutor(max_workers=min(3, len(checks))) as executor:
            outcomes = list(executor.map(healthy, checks))
        require_auto_generation(generation)
        return not all(outcomes)

    def tick(self, force=False):
        config = config_data()
        mode, selected = endpoint_selection(config)
        settings = auto_heal_settings()
        enabled = settings["enabled"]
        running = is_running()
        if mode != "auto" or not running or not enabled:
            self.close()
            state = "manual" if mode == "manual" else "disabled" if not enabled else "stopped"
            if AUTO_HEAL_STATE["status"] != state or AUTO_HEAL_STATE["healing"]:
                AUTO_HEAL_STATE.update({"status": state, "detail": None, "healing": False})
                save_auto_heal_state()
            return
        now = time.monotonic()
        if self.last_tick and now - self.last_tick > AUTO_ROUND_SECONDS:
            self.close()
        self.last_tick = now
        generation = auto_generation()
        if generation != self.generation:
            self.reset()
            self.generation = generation
        config = json.loads(generation[1])
        groups = effective_auto_groups(config, config_data())
        if not groups:
            AUTO_HEAL_STATE.update({"status": "unavailable", "detail": "Нет групп автоматического выбора", "healing": False})
            return
        if not force and now < self.next_round_at(settings):
            if not self.midpoint_alarm(now, settings, generation, config, groups):
                return
        # Publish admission without replacing the last completed check.
        with AUTO_HEAL_LOCK:
            if self.rollback_failed or AUTO_HEAL_STATE.get("lastRollbackError"):
                retain_auto_rollback_error()
            else:
                AUTO_HEAL_STATE.update({"status": "checking", "detail": "Проверка маршрутов запущена..."})
            AUTO_HEAL_STATE["healing"] = True
            save_auto_heal_state()
        strategy = "maxspeed" if selected == "auto-maxspeed" else "leastping"
        speed = {"state": "due", "force": force}
        def scan(samples):
            self.probes.ensure(config, generation[2])
            self.round(generation, strategy, groups, speed, samples)
            # Capture a completed round, never the partially reset mutable
            # state visible while the next scan is running.
            require_auto_generation(generation)
            return {"scope": auto_result_scope(strategy, config, generation[2]),
                    "decisions": copy.deepcopy(self.decisions),
                    "probePlan": copy.deepcopy(self.probe_plan)}
        try:
            record_diagnostics(strategy, scan, speed)
        finally:
            self.schedule_next_round()


ENDPOINT_AUTO = EndpointAuto()
`;
