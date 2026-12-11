import { BEZ_DESKTOP_CONTRACT } from "./bez-desktop-contract.js";

/** macOS observations and commands for the shared desktop contract. */
export const macosDesktopAdapterPython = String.raw`
import os
import hashlib
import ipaddress
import re
import shlex
import subprocess

DESKTOP_HOSTS = json.loads(_bez_contract_base64.b64decode("__BEZ_DESKTOP_HOST_TARGETS__").decode("utf-8"))
DESKTOP_HOST_TARGETS = DESKTOP_HOSTS["targets"]

def desktop_capabilities():
    return {
        "profiles": ["smart", "full", "except-ru", "custom"],
        "connections": ["off", "local", "global", "vpn", "smart-dns"],
        "transports": ["http", "socks"],
        "actions": ["profile", "connection", "endpoint", "endpoint-auto-ping", "endpoint-auto-speed",
                    "update", "upgrade", "auto-update", "check", "route-check", "hosts-target", "hosts-group",
                    "stop-active-tunnel", "stop-all-bez-tunnels", "off"],
    }


def desktop_registry_label(key, identity):
    entries = BEZ_DESKTOP_CONTRACT.get(key, [])
    if isinstance(entries, dict):
        row = entries.get(identity)
        if isinstance(row, str):
            return row
        if isinstance(row, dict):
            return row.get("label", identity)
    if isinstance(entries, list):
        for row in entries:
            if isinstance(row, dict) and row.get("id") == identity:
                return row.get("label", identity)
    return identity


def desktop_hosts_lines(text):
    rows = []
    for raw in text.splitlines():
        trimmed = raw.strip()
        enabled = not trimmed.startswith("#")
        candidate = trimmed if enabled else trimmed[1:].strip()
        fields = candidate.split()
        entry = False
        if len(fields) >= 2 and " #" not in candidate:
            try:
                ipaddress.ip_address(fields[0])
                entry = True
            except ValueError:
                pass
        rows.append({"raw": raw, "ip": fields[0] if entry else None,
                     "names": fields[1:] if entry else [], "enabled": enabled})
    return rows


def desktop_hosts_in_group(names, group):
    values = [name.lower() for name in names]
    if not values or any(name in ("localhost", "broadcasthost") for name in values):
        return False
    if group == "all":
        return True
    if group == "openai":
        return any(any(term in name for term in ("openai", "chatgpt", "oaiusercontent", "oaistatic",
                                                 "oaistatsig", "workos", "datadoghq", "sentry")) for name in values)
    if group == "proton":
        return any("proton" in name or name == "pm.me" or name.endswith(".pm.me") for name in values)
    if group == "claude":
        return any("claude" in name or "anthropic" in name for name in values)
    return False


def desktop_hosts_state():
    try:
        text = HOSTS_SOURCE_PATH.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"targets": [], "groups": [], "enabledCount": None, "totalCount": None}
    records = [row for row in desktop_hosts_lines(text) if row["ip"] and desktop_hosts_in_group(row["names"], "all")]
    block = text.partition(DESKTOP_HOSTS["begin"])
    current = block[2].split(DESKTOP_HOSTS["end"], 1)[0] if block[1] and DESKTOP_HOSTS["end"] in block[2] else ""
    match = re.search(r"(?m)^# OpenAI/Claude via (vpn2|vusa|fin) Xray SNI edge[ \t]*$", current)
    target = match.group(1) if match else "off"
    targets = [{"id": item["id"], "label": item["label"], "checked": item["id"] == target}
               for item in DESKTOP_HOST_TARGETS]
    targets.extend({"id": identity, "label": BEZ_DESKTOP_CONTRACT["hostActions"][identity], "checked": identity == target}
                   for identity in ("off", "sync"))
    groups = []
    for identity in ("all", "openai", "proton", "claude"):
        selected = [row for row in records if desktop_hosts_in_group(row["names"], identity)]
        groups.append({"id": identity, "label": desktop_registry_label("hostsGroups", identity),
                       "checked": bool(selected) and all(row["enabled"] for row in selected),
                       "enabled": bool(selected), "count": len(selected)})
    return {"targets": targets, "groups": groups, "enabledCount": sum(row["enabled"] for row in records),
            "totalCount": len(records)}


def desktop_toggle_hosts_group(group, enabled):
    if group not in ("all", "openai", "proton", "claude") or not isinstance(enabled, bool):
        raise ValueError("Некорректная группа hosts")
    original = HOSTS_SOURCE_PATH.read_text(encoding="utf-8")
    rows = desktop_hosts_lines(original)
    changed = 0
    for row in rows:
        if row["ip"] and desktop_hosts_in_group(row["names"], group) and row["enabled"] != enabled:
            row["enabled"] = enabled
            changed += 1
    if not changed:
        return "Записи hosts уже в выбранном состоянии"
    lines = []
    for row in rows:
        if row["ip"] is None:
            lines.append(row["raw"])
        else:
            entry = "\t".join([row["ip"], *row["names"]])
            lines.append(entry if row["enabled"] else "# " + entry)
    content = "\n".join(lines) + "\n"
    APP_DIR.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", prefix=".hosts-", dir=APP_DIR, delete=False) as stream:
            temporary = stream.name
            os.chmod(temporary, 0o600)
            stream.write(content)
        # Preserve the existing administrator-authorized operation, now owned
        # by the local agent. A concurrent edit must never be overwritten.
        checksum = hashlib.sha256(original.encode("utf-8")).hexdigest()
        target = shlex.quote(str(HOSTS_SOURCE_PATH))
        command = ('test "$(/usr/bin/shasum -a 256 ' + target + ' | /usr/bin/awk \'{print $1}\')" = ' +
                   shlex.quote(checksum) + ' || exit 73; /bin/cp ' + target + ' ' +
                   shlex.quote(str(HOSTS_SOURCE_PATH) + ".bez-tray.bak") + ' && /bin/cat ' +
                   shlex.quote(temporary) + ' > ' + target +
                   ' && /usr/bin/dscacheutil -flushcache && (/usr/bin/killall -HUP mDNSResponder || true)')
        apple = 'do shell script "' + command.replace("\\", "\\\\").replace('"', '\\"') + '" with administrator privileges'
        result = subprocess.run(["/usr/bin/osascript", "-e", apple], capture_output=True, text=True, timeout=120, check=False)
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or "Не удалось изменить hosts")
        return "Записи hosts обновлены"
    finally:
        if temporary:
            Path(temporary).unlink(missing_ok=True)


def desktop_active_tunnels(legacy):
    import ipaddress
    runtime_subprocess = globals().get("subprocess")
    if runtime_subprocess is None or not hasattr(runtime_subprocess, "PIPE"):
        return []

    def command_output(arguments):
        try:
            result = runtime_subprocess.run(arguments, capture_output=True, text=True, timeout=3, check=False)
            return (result.stdout or "") if result.returncode == 0 else ""
        except (OSError, TypeError, ValueError, runtime_subprocess.SubprocessError):
            return ""

    # Every interface header terminates the previous block.
    addresses = {}
    current = None
    for line in command_output(["/sbin/ifconfig"]).splitlines():
        header = re.match(r"^([^\s:]+):", line)
        if header:
            name = header.group(1)
            current = name if re.fullmatch(r"utun\d+", name) else None
            continue
        if current is None:
            continue
        inet = re.match(r"^\s+inet(6)?\s+(\S+)", line)
        if not inet:
            continue
        try:
            address = ipaddress.ip_address(inet.group(2).split("%", 1)[0])
        except ValueError:
            continue
        if address.is_link_local or address.is_unspecified or address.is_loopback:
            continue
        if current not in addresses or address.version == 4:
            addresses[current] = str(address)
    if not addresses:
        return []

    # Darwin UTUN control units are one-based; interface suffix is unit-1.
    owners = {}
    for line in command_output(["/usr/sbin/netstat", "-anv", "-f", "system"]).splitlines():
        fields = line.split()
        if len(fields) < 11 or fields[0] != "kctl" or fields[-1] != "com.apple.net.utun_control":
            continue
        try:
            name, pid = fields[7].rsplit(":", 1)
            unit, pid = int(fields[-3]), int(pid)
            if unit <= 0 or pid <= 0 or not name:
                continue
        except (ValueError, IndexError):
            continue
        interface = f"utun{unit - 1}"
        if interface in addresses:
            owners.setdefault(interface, set()).add((name, pid))

    pids = sorted({pid for candidates in owners.values() for _, pid in candidates})
    executables = {}
    if pids:
        for line in command_output(["/bin/ps", "-p", ",".join(map(str, pids)), "-o", "pid=,comm="]).splitlines():
            fields = line.strip().split(None, 1)
            if len(fields) == 2 and fields[0].isdigit():
                executables[int(fields[0])] = fields[1]

    forgotten = not bool(legacy.get("running"))
    tunnels = []
    for interface_name, address in addresses.items():
        candidates = owners.get(interface_name, set())
        owner, pid = next(iter(candidates)) if len(candidates) == 1 else ("unknown", None)
        executable = executables.get(pid, "")
        basename = executable.rsplit("/", 1)[-1] or owner
        # Apple device pairing and identity-service links are not VPNs.
        if owner.lower() in ("remotepairingd", "identityservices", "identityservicesd") and executable.startswith(("/System/", "/usr/libexec/", "/Library/Apple/System/")):
            continue
        bez_path = executable.startswith(("/Library/Application Support/BezVPN/",
                                          str(Path.home() / "Library/Application Support/BezVPN") + "/",
                                          str(Path.home() / ".local/lib/bez-rust") + "/"))
        bez_owned = bez_path and basename.lower() in ("xray", "sing-box", "bez-vpn", "native-xray", "bez")
        protected = (not executable.startswith("/") or
                     executable.startswith(("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/Library/SystemExtensions/")) or
                     "tailscale" in executable.lower() or basename.lower() in ("ssh", "tailscaled", "nehelper", "nesessionmanager", "identityservicesd", "remotepairingd"))
        label = f"{interface_name} {address} · {owner}"
        if pid is not None:
            label += f" ({pid})"
        label += " · Bez" if bez_owned else " · чужой"
        if bez_owned and forgotten:
            label += " · Bez забыл туннель"
        tunnels.append({"id": interface_name, "label": label, "owner": owner, "pid": pid,
                        "bezOwned": bez_owned, "enabled": bez_owned or (pid is not None and not protected)})
    return tunnels


def desktop_stop_active_tunnel(interface_name):
    tunnels = desktop_active_tunnels(status_payload())
    tunnel = next((item for item in tunnels if item["id"] == interface_name), None)
    if tunnel is None:
        raise ValueError("Туннель уже завершён или больше не принадлежит этому процессу")
    if tunnel["bezOwned"]:
        return run_cli(["vpn", "off"])
    if not tunnel["enabled"] or tunnel["pid"] is None:
        raise ValueError("Этот туннель нельзя остановить из Bez")
    runtime_subprocess = globals().get("subprocess")
    if runtime_subprocess is None:
        raise ValueError("Управление туннелями недоступно")
    result = runtime_subprocess.run(["/usr/bin/sudo", "-n", "/bin/kill", str(tunnel["pid"])],
                                    capture_output=True, text=True, timeout=5, check=False)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Не удалось остановить туннель")
    return f"Туннель {interface_name} остановлен"


def desktop_rust_state(legacy):
    """Use the pure Rust projection when the native Rust CLI is installed."""
    runtime_os = globals().get("os")
    runtime_subprocess = globals().get("subprocess")
    if runtime_os is None or runtime_subprocess is None:
        return None
    binary = bez_rust_binary("BEZ_RUST_DESKTOP_BIN")
    if binary is None:
        return None
    subprocess_error = getattr(runtime_subprocess, "SubprocessError", Exception)
    try:
        result = runtime_subprocess.run(
            [binary, "desktop-state", "--client-version", CLI_VERSION],
            input=json.dumps(legacy, ensure_ascii=False),
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if result.returncode != 0:
            return None
        state = json.loads(result.stdout)
        if state.get("schema") != "bez.desktop.state.v1":
            return None
        return state
    except (OSError, ValueError, TypeError, subprocess_error):
        return None


def desktop_rust_action_plan(state, payload):
    runtime_os = globals().get("os")
    runtime_subprocess = globals().get("subprocess")
    if runtime_os is None or runtime_subprocess is None:
        return None
    binary = bez_rust_binary("BEZ_RUST_DESKTOP_BIN")
    if binary is None:
        return None
    subprocess_error = getattr(runtime_subprocess, "SubprocessError", Exception)
    try:
        result = runtime_subprocess.run(
            [binary, "desktop-action-plan"],
            input=json.dumps({"state": state, "action": payload}, ensure_ascii=False),
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if result.returncode != 0 and "unrecognized subcommand" in (result.stderr or ""):
            return None
        response = json.loads(result.stdout or "{}")
        if result.returncode != 0:
            raise ValueError(response.get("error") or "invalid_action")
        return response
    except (OSError, ValueError, TypeError, subprocess_error):
        raise


def desktop_state_payload(legacy=None):
    legacy = status_payload() if legacy is None else legacy
    rust_state = desktop_rust_state(legacy)
    connection = rust_state["connection"] if rust_state else bez_desktop_connection(legacy.get("connection"))
    if rust_state:
        transport = rust_state.get("transport")
    else:
        raw_transport = legacy.get("connection") if legacy.get("connection") in ("http", "socks") else legacy.get("activeProxy") if legacy.get("activeProxy") in ("http", "socks") else None
        transport = raw_transport if connection == "global" else None
    profile = rust_state["routing"]["mode"] if rust_state else bez_desktop_profile(legacy.get("profile"))
    endpoint = legacy.get("endpoint") or {}
    projected_endpoint = rust_state.get("endpoint") if rust_state else None
    if projected_endpoint:
        candidates = projected_endpoint.get("candidates") or []
        primary = projected_endpoint.get("active")
        endpoint_status = projected_endpoint.get("statusLabel") or "Выход пока не выбран"
    else:
        routes = endpoint.get("routes") or []
        primary = endpoint.get("primary")
        tags = list(dict.fromkeys(([primary] if primary else []) +
                                 [row.get("tag") for row in routes if row.get("tag")] +
                                 list(endpoint.get("candidates") or [])))
        candidates = []
        for tag in tags:
            evidence = (legacy.get("measurements") or {}).get(tag) or {}
            roles = [row.get("role") for row in routes if row.get("tag") == tag and row.get("role")]
            parts = [tag, *roles]
            if isinstance(evidence.get("latencyMs"), (int, float)):
                parts.append(str(round(evidence["latencyMs"])) + " мс")
            if isinstance(evidence.get("speedMbps"), (int, float)):
                parts.append(format(evidence["speedMbps"], ".2f") + " Мбит/с")
            if evidence.get("reachable") is False:
                parts.append("×")
            candidates.append({"id": tag, "label": " · ".join(parts), "roles": roles, **evidence})
        active_candidate = next((item for item in candidates if item["id"] == primary), None)
        endpoint_status = active_candidate["label"] if active_candidate else "Выход пока не выбран"
    connection_status = rust_state["connectionStatus"] if rust_state else ("Без подключения" if connection == "off" else "Local · proxy только для приложений" if connection == "local" else "Global · системный " + str(transport or "proxy").upper() if connection == "global" else "VPN · системный туннель" if connection == "vpn" else "Smart DNS · выбранные домены" if connection == "smart-dns" else "Подключение не определено")
    update = cli_update_payload()
    state = {
        "schema": BEZ_DESKTOP_CONTRACT["stateSchema"], "contractVersion": BEZ_DESKTOP_CONTRACT["contractVersion"], "clientVersion": CLI_VERSION,
        "running": bool(rust_state["running"] if rust_state else legacy.get("running")),
        "connection": connection, "transport": transport, "connectionStatus": connection_status,
        "routing": {"mode": profile, "default": bez_desktop_default_route(profile)},
        "endpoint": {"selected": endpoint.get("selected"), "active": primary, "statusLabel": endpoint_status, "candidates": candidates,
                     "strategy": endpoint.get("strategy")},
        "capabilities": desktop_capabilities(),
        "update": {"state": update.get("state", "idle"), "current": update.get("currentVersion", CLI_VERSION),
                   "latest": update.get("latestVersion"), "automatic": bool(update.get("autoUpdateEnabled")),
                   "error": update.get("error"), "configState": update_payload().get("state")},
        "network": legacy.get("network") or network_context(),
        "hosts": desktop_hosts_state(),
        "activeTunnels": desktop_active_tunnels(legacy),
        "proxy": legacy.get("proxy", {}), "proxyManaged": bool(PROXY_STATE.exists()),
        "proxyDiagnostics": legacy.get("proxyDiagnostics", {}), "detailsUrl": "/advanced#advanced",
        "csrfToken": CSRF_TOKEN,
        "support": legacy.get("support") or support_settings_payload(),
        "statusLabel": BEZ_DESKTOP_CONTRACT["statusLabels"]["off" if connection == "off" else "unknown" if connection == "unknown" else "ready" if legacy.get("running") else "degraded"],
    }
    state["menu"] = bez_desktop_menu(state)
    return state


def desktop_action(payload):
    state = desktop_state_payload()
    action = payload.get("action")
    if action in ("stop-active-tunnel", "stop-all-bez-tunnels"):
        error = bez_desktop_action_error(state, payload)
        if error:
            raise ValueError(error)
        with COMMAND_LOCK:
            message = desktop_stop_active_tunnel(payload["value"]) if action == "stop-active-tunnel" else run_cli(["vpn", "off"])
        legacy = status_payload()
        return 200, {"message": message, "state": desktop_state_payload(legacy), "status": legacy}
    rust_plan = desktop_rust_action_plan(state, payload)
    error = bez_desktop_action_error(state, payload) if rust_plan is None else None
    if error:
        raise ValueError(error)
    value = payload.get("value")
    if action == "profile":
        profile = bez_desktop_profile(value)
        command = {"full": "all", "except-ru": "ru"}.get(profile, profile)
        with PROFILE_COMMAND_LOCK:
            arguments = (rust_plan or {}).get("arguments") or ["profile", command]
            message = run_cli(arguments + (["--use-cached"] if payload.get("confirmation") == "profile-cache" else []))
    elif action in ("connection", "off"):
        arguments = (rust_plan or {}).get("arguments") or ["connection", "off" if action == "off" else (payload.get("transport") or value)]
        mode = arguments[1]
        with bez_connection_guard(mode):
            message = run_cli(arguments)
    elif action in ("endpoint", "endpoint-auto-ping", "endpoint-auto-speed"):
        arguments = (rust_plan or {}).get("arguments") or (["endpoint", value] if action == "endpoint" else [
            "endpoint", "auto", "leastping" if action == "endpoint-auto-ping" else "maxspeed"])
        with COMMAND_LOCK:
            message = run_cli(arguments)
    elif action == "update":
        return 202, {"operation": start_update(), "state": desktop_state_payload()}
    elif action == "check":
        return 202, {"operation": start_diagnostics(), "state": desktop_state_payload()}
    elif action == "upgrade":
        message = run_cli((rust_plan or {}).get("arguments") or ["auto-update", "now"])
    elif action == "auto-update":
        with COMMAND_LOCK:
            message = run_cli((rust_plan or {}).get("arguments") or ["auto-update", "on" if value else "off"])
    elif action == "route-check":
        with PROFILE_COMMAND_LOCK, COMMAND_LOCK, site_runtime_guard():
            result = site_edit({"address": (rust_plan or {}).get("hostname", value), "action": "check"})
        return 200, {"result": result, "state": desktop_state_payload()}
    elif action == "hosts-target":
        with COMMAND_LOCK:
            confirmation = payload.get("confirmation")
            target = (rust_plan or {}).get("target", value)
            message = run_cli(["hosts", "sync"] + (["--accept-unverified"] if confirmation == "hosts-unverified" else [])) if target == "sync" else apply_hosts(target, confirmation)
    elif action == "hosts-group":
        with PROFILE_COMMAND_LOCK, COMMAND_LOCK, site_runtime_guard():
            message = desktop_toggle_hosts_group((rust_plan or {}).get("group", value), (rust_plan or {}).get("enabled", payload.get("enabled")))
    else:
        raise ValueError("Действие не поддерживается на этом устройстве")
    legacy = status_payload()
    return 200, {"message": message, "state": desktop_state_payload(legacy), "status": legacy}
`;


/** Existing dashboard controls use the same dispatcher as both native trays. */
export function macosDesktopBrowserSupport(): string {
  return String.raw`
const desktopContract = ${JSON.stringify(BEZ_DESKTOP_CONTRACT)};
function desktopActionForRequest(path, body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const only = (...keys) => Object.keys(body).every(key => keys.includes(key));
  if (path === "/api/profile" && only("profile")) {
    const profile = desktopContract.profiles.find(item => item.aliases.includes(body.profile));
    return profile ? {action: "profile", value: profile.id} : null;
  }
  if (path === "/api/connection" && only("mode")) {
    const connection = desktopContract.connections.find(item => item.aliases.includes(body.mode));
    if (!connection) return null;
    const action = {action: "connection", value: connection.id};
    if (desktopContract.transports.some(item => item.id === body.mode)) action.transport = body.mode;
    return action;
  }
  if (path === "/api/endpoint" && only("endpoint", "strategy")) {
    if (body.endpoint === "auto" && [undefined, "leastping", "maxspeed"].includes(body.strategy)) {
      return {action: body.strategy === "maxspeed" ? "endpoint-auto-speed" : "endpoint-auto-ping"};
    }
    return body.strategy === undefined && typeof body.endpoint === "string"
      ? {action: "endpoint", value: body.endpoint} : null;
  }
  if (path === "/api/off" && only()) return {action: "off"};
  if (path === "/api/update" && only()) return {action: "update"};
  if (path === "/api/diagnostics/run" && only()) return {action: "check"};
  if (path === "/api/cli-update") {
    if (only("install") && body.install === true) return {action: "upgrade"};
    if (only("enabled") && typeof body.enabled === "boolean") return {action: "auto-update", value: body.enabled};
  }
  if (path === "/api/hosts" && only("target") && typeof body.target === "string" && body.target !== "refresh") {
    return {action: "hosts-target", value: body.target};
  }
  if (path === "/api/site-rule" && only("address", "action") && body.action === "check" &&
      typeof body.address === "string" && /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/.test(body.address.trim())) {
    return {action: "route-check", value: body.address.trim()};
  }
  return null;
}
async function desktopLegacyResponse(path, result) {
  if (path === "/api/site-rule") return result.result;
  if (path === "/api/update" || path === "/api/diagnostics/run") return result.operation;
  if (path === "/api/cli-update") return {...await request("/api/cli-update"), message: result.message};
  return {message: result.message, status: result.status || await request("/api/status"), state: result.state};
}
`;
}
