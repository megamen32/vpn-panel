#!/usr/bin/env python3
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import urllib.request
from urllib.parse import parse_qs, unquote, urlparse

ROOT = Path(__file__).resolve().parent
CONFIGS_DIR = ROOT / "configs"
INDEX_PATH = CONFIGS_DIR / "index.txt"
SINGBOX = ROOT / "sing-box"
SINGBOX_VERSION = "1.13.13"
RUNTIME_DIR = ROOT / ".runtime"
STATE_PATH = RUNTIME_DIR / "state.json"

PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 10808
PING_ATTEMPTS = 2
PING_TIMEOUT = 2.0
PING_WORKERS = 20

RU_DIRECT_DOMAINS = [
    "vk.com", "vk.ru", "vk.me", "vkontakte.ru", "userapi.com", "max.ru",
    "sberbank.ru", "sber.ru", "sbermobile.ru", "sberonline.ru",
    "sbbol.ru", "sberbusiness.ru",
    "tinkoff.ru", "tbank.ru", "tinkoff.com",
    "rshb.ru", "alphabank.ru", "vtb.ru",
    "ozon.ru", "wildberries.ru", "wb.ru",
]

BASE_TEMPLATE = {
    "log": {"level": "warn"},
    "dns": {
        "servers": [
            {"tag": "google", "type": "https", "server": "8.8.8.8", "detour": "proxy"},
            {"tag": "local", "type": "udp", "server": "77.88.8.8"},
        ],
        "rules": [{"domain_suffix": RU_DIRECT_DOMAINS, "server": "local"}],
        "strategy": "ipv4_only",
    },
    "inbounds": [
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": PROXY_HOST,
            "listen_port": DEFAULT_PROXY_PORT,
        }
    ],
    "route": {
        "default_domain_resolver": "local",
        "rules": [
            {"protocol": "bittorrent", "outbound": "direct"},
            {"domain_suffix": RU_DIRECT_DOMAINS, "outbound": "direct"},
        ],
        "final": "proxy",
    },
}


def singbox_asset_name():
    system = platform.system().lower()
    if system not in ("darwin", "linux"):
        print("unsupported operating system for sing-box: {}".format(platform.system()), file=sys.stderr)
        sys.exit(1)

    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    else:
        print("unsupported architecture for sing-box: {}".format(platform.machine()), file=sys.stderr)
        sys.exit(1)
    return "sing-box-{}-{}-{}.tar.gz".format(SINGBOX_VERSION, system, arch)


def download_file(url, dest):
    try:
        with urllib.request.urlopen(url, timeout=60) as response, open(dest, "wb") as output:
            shutil.copyfileobj(response, output)
    except Exception as exc:
        print("download failed: {} ({})".format(url, exc), file=sys.stderr)
        sys.exit(1)


def cmd_install_singbox(force=False):
    if SINGBOX.exists() and os.access(SINGBOX, os.X_OK) and not force:
        print("sing-box already installed: {}".format(SINGBOX))
        print("use 'vpn install-sing-box --force' to replace it")
        return

    asset = singbox_asset_name()
    url = "https://github.com/SagerNet/sing-box/releases/download/v{}/{}".format(
        SINGBOX_VERSION, asset
    )
    print("downloading {}".format(url))

    with tempfile.TemporaryDirectory(prefix="vpn-sing-box-") as tmp:
        tmpdir = Path(tmp)
        archive = tmpdir / asset
        download_file(url, archive)
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(tmpdir)

        candidates = [p for p in tmpdir.rglob("sing-box") if p.is_file()]
        if not candidates:
            print("sing-box binary not found in archive", file=sys.stderr)
            sys.exit(1)
        shutil.copy2(candidates[0], SINGBOX)
        os.chmod(SINGBOX, 0o755)

    subprocess.run([str(SINGBOX), "version"], check=False)
    print("installed: {}".format(SINGBOX))


def parse_port(raw, label):
    try:
        port = int(raw)
    except ValueError:
        print("invalid {}: {}".format(label, raw), file=sys.stderr)
        sys.exit(2)
    if port < 1 or port > 65535:
        print("{} out of range: {}".format(label, raw), file=sys.stderr)
        sys.exit(2)
    return port


def env_proxy_port():
    raw = os.environ.get("VPN_PROXY_PORT") or os.environ.get("VPN_PORT")
    if not raw:
        return None
    return parse_port(raw, "VPN_PROXY_PORT/VPN_PORT")


def parse_vless(url):
    """Parse a vless:// URL into a flat dict of fields."""
    u = urlparse(url)
    if u.scheme != "vless":
        raise ValueError("not a vless url: {}".format(url[:50]))
    if not u.username:
        raise ValueError("missing VLESS UUID/userinfo")
    if not u.hostname:
        raise ValueError("missing VLESS host")
    try:
        port = u.port or 443
    except ValueError as e:
        raise ValueError("invalid VLESS port: {}".format(e))

    qs = {}
    for k, v in parse_qs(u.query).items():
        qs[k] = v[0] if v else ""

    name = unquote(u.fragment) if u.fragment else "{}:{}".format(u.hostname, port)
    return {
        "uuid": u.username,
        "host": u.hostname,
        "port": port,
        "name": name,
        "security": qs.get("security", "none"),
        "type": qs.get("type", "tcp"),
        "sni": qs.get("sni", u.hostname),
        "pbk": qs.get("pbk", ""),
        "sid": qs.get("sid", ""),
        "fp": qs.get("fp", "chrome"),
        "flow": qs.get("flow", ""),
        "transport_host": qs.get("host", ""),
        "transport_path": qs.get("path", ""),
        "header_type": qs.get("headerType", "none"),
    }


def build_outbound(p):
    out = {
        "type": "vless",
        "tag": "proxy",
        "server": p["host"],
        "server_port": p["port"],
        "uuid": p["uuid"],
    }
    if p["flow"]:
        out["flow"] = p["flow"]

    tls = {
        "enabled": True,
        "server_name": p["sni"],
        "utls": {"enabled": True, "fingerprint": p["fp"] or "chrome"},
    }
    if p["security"] == "reality":
        reality = {"enabled": True}
        if p["pbk"]:
            reality["public_key"] = p["pbk"]
        if p["sid"]:
            reality["short_id"] = p["sid"]
        tls["reality"] = reality
    out["tls"] = tls

    t = p["type"]
    if t == "grpc":
        out["transport"] = {"type": "grpc", "service_name": p["transport_path"] or ""}
    elif t == "xhttp":
        transport = {"type": "xhttp"}
        if p["transport_host"]:
            transport["host"] = p["transport_host"]
        if p["transport_path"]:
            transport["path"] = p["transport_path"]
        out["transport"] = transport
    elif t == "ws":
        transport = {"type": "ws"}
        if p["transport_host"]:
            transport["headers"] = {"Host": p["transport_host"]}
        if p["transport_path"]:
            transport["path"] = p["transport_path"]
        out["transport"] = transport
    return out


def build_full_config(parsed):
    cfg = json.loads(json.dumps(BASE_TEMPLATE))
    cfg["outbounds"] = [
        build_outbound(parsed),
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"},
    ]
    return cfg


def read_clipboard():
    commands = [
        ["pbpaste"],
        ["xclip", "-selection", "clipboard", "-o"],
        ["xsel", "--clipboard", "--output"],
        ["wl-paste"],
    ]
    for cmd in commands:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True)
        except FileNotFoundError:
            continue
        if r.returncode == 0 and r.stdout.strip():
            print("reading from clipboard via {}".format(cmd[0]))
            return r.stdout
    return None


def read_source(source):
    if source is None:
        default_file = ROOT / "servers.txt"
        if default_file.exists():
            text = default_file.read_text(encoding="utf-8")
            if text.strip():
                print("reading from {}".format(default_file))
                return text

        text = read_clipboard()
        if text is not None:
            return text

        print("no source provided and no non-empty servers.txt found", file=sys.stderr)
        print("usage: vpn update servers.txt", file=sys.stderr)
        sys.exit(1)

    if source == "-":
        print("reading from stdin")
        return sys.stdin.read()

    print("reading from {}".format(source))
    return Path(source).read_text(encoding="utf-8")


def cmd_update(source):
    text = read_source(source)
    urls = re.findall(r"vless://[^\s]+", text)
    if not urls:
        print("no vless:// urls found", file=sys.stderr)
        sys.exit(1)

    print("found {} vless urls".format(len(urls)))

    parsed_items = []
    warnings = []
    for i, url in enumerate(urls, 1):
        try:
            p = parse_vless(url)
        except Exception as e:
            warnings.append("#{}: parse failed: {}".format(i, e))
            continue

        if p["security"] == "reality" and not p["pbk"]:
            warnings.append("#{} ({}): missing pbk, connect will fail".format(i, p["name"]))

        parsed_items.append((i, p))

    if not parsed_items:
        print("no valid vless configs generated", file=sys.stderr)
        if warnings:
            print("parser warnings:", file=sys.stderr)
            for w in warnings:
                print("  - {}".format(w), file=sys.stderr)
        sys.exit(1)

    CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
    for old in CONFIGS_DIR.glob("*.json"):
        old.unlink()

    index_lines = []
    for i, p in parsed_items:
        cfg = build_full_config(p)
        (CONFIGS_DIR / "{}.json".format(i)).write_text(
            json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        safe_name = p["name"].replace("|", "/")
        index_lines.append("{}|{}|{}:{}".format(i, safe_name, p["host"], p["port"]))

    INDEX_PATH.write_text("\n".join(index_lines) + "\n", encoding="utf-8")
    print("updated {} configs in {}".format(len(index_lines), CONFIGS_DIR))
    cmd_check(exit_on_error=False)

    if warnings:
        print("\nparser warnings:")
        for w in warnings:
            print("  - {}".format(w))


def read_index():
    if not INDEX_PATH.exists():
        print("index not found: {}".format(INDEX_PATH), file=sys.stderr)
        print("run first: vpn update servers.txt", file=sys.stderr)
        sys.exit(1)

    rows = []
    for line in INDEX_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("|", 2)
        if len(parts) < 3:
            continue
        n, name, addr = parts
        host, _, port = addr.rpartition(":")
        try:
            rows.append({"n": int(n), "name": name, "host": host, "port": int(port)})
        except ValueError:
            continue
    return rows


def find_index_line(config_number):
    if not INDEX_PATH.exists():
        return ""
    wanted = str(config_number)
    for line in INDEX_PATH.read_text(encoding="utf-8").splitlines():
        if line.split("|", 1)[0] == wanted:
            return line
    return ""


def tcp_ping(host, port, timeout=PING_TIMEOUT, attempts=PING_ATTEMPTS):
    """Return min RTT in ms across attempts, or None on failure."""
    best = None
    for _ in range(attempts):
        try:
            t0 = time.perf_counter()
            with socket.create_connection((host, port), timeout=timeout):
                pass
            rtt = (time.perf_counter() - t0) * 1000.0
            best = rtt if best is None else min(best, rtt)
        except Exception:
            continue
    return best


def ping_sort_key(row):
    rtt = row.get("rtt")
    return (rtt is None, rtt if rtt is not None else 9e9, row["n"])


def ping_rows(rows):
    results = []
    with ThreadPoolExecutor(max_workers=PING_WORKERS) as ex:
        futures = {
            ex.submit(tcp_ping, row["host"], row["port"]): row
            for row in rows
        }
        for fut in as_completed(futures):
            row = dict(futures[fut])
            row["rtt"] = fut.result()
            results.append(row)
    return sorted(results, key=ping_sort_key)


def format_rtt(rtt):
    return "{:6.1f}ms".format(rtt) if rtt is not None else "  FAIL "


def print_ping_table(rows):
    print("{:>3}  {:>8}  server".format("#", "rtt"))
    print("-" * 70)
    for row in rows:
        print(
            "{:>3}  {:>8}  {}:{}  {}".format(
                row["n"], format_rtt(row.get("rtt")), row["host"], row["port"], row["name"]
            )
        )


def select_best():
    rows = read_index()
    print(
        "pinging {} servers (TCP, {} attempts each)...".format(len(rows), PING_ATTEMPTS),
        file=sys.stderr,
    )
    results = ping_rows(rows)
    alive = [row for row in results if row.get("rtt") is not None]
    if not alive:
        print("no reachable servers found", file=sys.stderr)
        sys.exit(1)
    return alive[0], results


def cmd_ping():
    rows = read_index()
    print("pinging {} servers (TCP, {} attempts each)...\n".format(len(rows), PING_ATTEMPTS))
    print_ping_table(ping_rows(rows))


def cmd_best():
    best, _ = select_best()
    print(
        "#{n}  {rtt}  {host}:{port}  {name}".format(
            n=best["n"],
            rtt=format_rtt(best["rtt"]).strip(),
            host=best["host"],
            port=best["port"],
            name=best["name"],
        )
    )


def cmd_list():
    for row in read_index():
        print("{:>3}  {}  {}:{}".format(row["n"], row["name"], row["host"], row["port"]))


def cmd_check(exit_on_error=True):
    if not SINGBOX.exists():
        print("sing-box binary not found: {}".format(SINGBOX), file=sys.stderr)
        if exit_on_error:
            sys.exit(1)
        return False

    json_files = sorted(CONFIGS_DIR.glob("*.json"), key=lambda path: int(path.stem))
    if not json_files:
        print("no generated configs found in {}".format(CONFIGS_DIR), file=sys.stderr)
        print("run first: vpn update servers.txt", file=sys.stderr)
        if exit_on_error:
            sys.exit(1)
        return False

    broken = []
    for cfg_file in json_files:
        r = subprocess.run(
            [str(SINGBOX), "check", "-c", str(cfg_file)],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            text_out = (r.stderr or r.stdout).strip()
            err = text_out.splitlines()[-1] if text_out else "unknown error"
            err = re.sub(r"\x1b\[[0-9;]*m", "", err)
            broken.append((cfg_file.stem, err))

    if broken:
        print("{} configs failed sing-box check:".format(len(broken)))
        for n, err in broken:
            print("  - #{}: {}".format(n, err))
        if exit_on_error:
            sys.exit(1)
        return False

    print("all {} configs validated OK".format(len(json_files)))
    return True


def proxy_is_open(port, timeout=0.5):
    try:
        with socket.create_connection((PROXY_HOST, port), timeout=timeout):
            return True
    except Exception:
        return False


def read_state():
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return None
    try:
        data["port"] = int(data["port"])
    except Exception:
        return None
    return data


def active_port():
    explicit = env_proxy_port()
    if explicit is not None:
        if proxy_is_open(explicit, timeout=0.3):
            return explicit
        return None

    state = read_state()
    if not state:
        return None

    port = state["port"]
    if proxy_is_open(port, timeout=0.3):
        return port
    return None


def require_active_port():
    port = active_port()
    if port is not None:
        return port

    explicit = env_proxy_port()
    if explicit is not None:
        print(
            "selected proxy port {} is not reachable".format(explicit),
            file=sys.stderr,
        )
        print("start VPN with the same VPN_PROXY_PORT/VPN_PORT or unset the override", file=sys.stderr)
        sys.exit(1)

    state = read_state()
    if state:
        print(
            "last recorded proxy port {} is not reachable".format(state.get("port")),
            file=sys.stderr,
        )
    else:
        print("no active VPN state found in this vpn copy", file=sys.stderr)
    print("start VPN in another terminal first: vpn", file=sys.stderr)
    sys.exit(1)


def choose_run_port():
    current_state = read_state()
    if current_state and proxy_is_open(current_state["port"], timeout=0.2):
        print(
            "this vpn copy already has an active proxy at {}:{}".format(
                PROXY_HOST, current_state["port"]
            ),
            file=sys.stderr,
        )
        print("source vpn/env.sh in another terminal, then run codex, or stop the running vpn first", file=sys.stderr)
        sys.exit(1)

    explicit = env_proxy_port()
    port = explicit if explicit is not None else DEFAULT_PROXY_PORT
    if proxy_is_open(port, timeout=0.2):
        print("port {} is already in use".format(port), file=sys.stderr)
        if explicit is not None:
            print("unset VPN_PROXY_PORT/VPN_PORT or free the selected port", file=sys.stderr)
        else:
            print("free port {} or set VPN_PROXY_PORT/VPN_PORT explicitly".format(port), file=sys.stderr)
        sys.exit(1)
    return port


def proxy_env(port):
    http_proxy = "http://{}:{}".format(PROXY_HOST, port)
    socks_proxy = "socks5://{}:{}".format(PROXY_HOST, port)
    return {
        "HTTP_PROXY": http_proxy,
        "HTTPS_PROXY": http_proxy,
        "ALL_PROXY": socks_proxy,
        "http_proxy": http_proxy,
        "https_proxy": http_proxy,
        "all_proxy": socks_proxy,
        "npm_config_proxy": http_proxy,
        "npm_config_https_proxy": http_proxy,
    }


def shell_quote(value):
    return "'" + value.replace("'", "'\"'\"'") + "'"


def cmd_proxy():
    port = require_active_port()
    for key, value in proxy_env(port).items():
        print("export {}={}".format(key, shell_quote(value)))


def cmd_unproxy():
    print("unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy npm_config_proxy npm_config_https_proxy")


def cmd_status():
    state = read_state()
    port = active_port()
    if port is not None:
        source = "env" if env_proxy_port() is not None else "state"
        print("proxy is up: {}:{} ({})".format(PROXY_HOST, port, source))
        if state and state.get("config_number"):
            print("config: #{}".format(state["config_number"]))
        return

    if state:
        print("proxy is down: recorded port {} is not reachable".format(state.get("port")))
    else:
        print("proxy is down: no active VPN state found in this vpn copy")
    sys.exit(1)


def cmd_port():
    print(require_active_port())


def codex_version():
    codex = shutil.which("codex")
    if not codex:
        return None, None
    try:
        r = subprocess.run([codex, "--version"], capture_output=True, text=True, timeout=10)
    except Exception:
        return codex, "version check failed"
    version = (r.stdout or r.stderr).strip() or "version unknown"
    return codex, version


def proxied_env(port):
    env = os.environ.copy()
    env.update(proxy_env(port))
    return env


def run_checked(cmd, env):
    print("running: {}".format(" ".join(cmd)), file=sys.stderr)
    r = subprocess.run(cmd, env=env)
    if r.returncode != 0:
        sys.exit(r.returncode)


def install_codex_with_npm(env):
    npm = shutil.which("npm")
    if not npm:
        return False
    run_checked([npm, "install", "-g", "@openai/codex"], env)
    return True


def install_codex_with_script(env):
    if shutil.which("curl"):
        fetch_cmd = ["curl", "-fsSL", "https://chatgpt.com/codex/install.sh"]
    elif shutil.which("wget"):
        fetch_cmd = ["wget", "-qO-", "https://chatgpt.com/codex/install.sh"]
    else:
        print("need npm, curl, or wget to install Codex", file=sys.stderr)
        sys.exit(1)

    print("running official Codex installer through proxy", file=sys.stderr)
    fetch = subprocess.run(fetch_cmd, env=env, capture_output=True)
    if fetch.returncode != 0:
        sys.stderr.buffer.write(fetch.stderr)
        sys.exit(fetch.returncode)

    sh = shutil.which("sh") or "/bin/sh"
    run = subprocess.run([sh], input=fetch.stdout, env=env)
    if run.returncode != 0:
        sys.exit(run.returncode)


def cmd_install_codex(args):
    force = "--force" in args
    method = None
    if "--npm" in args:
        method = "npm"
    if "--script" in args:
        method = "script"

    codex, version = codex_version()
    if codex and not force:
        print("codex already installed: {}".format(codex))
        print(version)
        print("use 'vpn install-codex --force' to reinstall")
        return

    port = require_active_port()
    env = proxied_env(port)
    print("installing Codex through proxy {}:{}".format(PROXY_HOST, port), file=sys.stderr)

    if method == "npm":
        if not install_codex_with_npm(env):
            print("npm not found", file=sys.stderr)
            sys.exit(1)
    elif method == "script":
        install_codex_with_script(env)
    else:
        if not install_codex_with_npm(env):
            install_codex_with_script(env)

    codex, version = codex_version()
    if codex:
        print("installed codex: {}".format(codex))
        print(version)
    else:
        print("Codex installer finished, but 'codex' is not in PATH", file=sys.stderr)
        sys.exit(1)


def runtime_config_path(n, port):
    return RUNTIME_DIR / "config-{}-{}.json".format(n, port)


def build_runtime_config(cfg, n, port):
    try:
        data = json.loads(cfg.read_text(encoding="utf-8"))
    except Exception as e:
        print("failed to read config {}: {}".format(cfg, e), file=sys.stderr)
        sys.exit(1)

    patched = False
    for inbound in data.get("inbounds", []):
        if inbound.get("tag") == "mixed-in" or inbound.get("type") == "mixed":
            inbound["listen"] = PROXY_HOST
            inbound["listen_port"] = port
            patched = True
    if not patched:
        print("config {} has no mixed inbound to patch".format(cfg), file=sys.stderr)
        sys.exit(1)

    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    out = runtime_config_path(n, port)
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def write_state(n, port, runtime_cfg):
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    state = {
        "port": port,
        "host": PROXY_HOST,
        "pid": os.getpid(),
        "config_number": str(n),
        "runtime_config": str(runtime_cfg),
        "updated_at": int(time.time()),
    }
    STATE_PATH.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")


def run_config(n):
    cfg = CONFIGS_DIR / "{}.json".format(n)
    if not cfg.exists():
        print("No config #{}. Use 'vpn list' to see all.".format(n), file=sys.stderr)
        sys.exit(1)

    if not SINGBOX.exists():
        print("sing-box binary not found: {}".format(SINGBOX), file=sys.stderr)
        sys.exit(1)

    port = choose_run_port()
    runtime_cfg = build_runtime_config(cfg, n, port)

    info = find_index_line(n)

    if info:
        parts = info.split("|")
        if len(parts) >= 3:
            print("-> {}  ({})".format(parts[1], parts[2]), flush=True)
    print("local proxy: {}:{}".format(PROXY_HOST, port), flush=True)

    if os.environ.get("VPN_DRY_RUN") == "1":
        print("dry run: {} run -c {}".format(SINGBOX, runtime_cfg))
        return

    write_state(n, port, runtime_cfg)
    os.execv(str(SINGBOX), [str(SINGBOX), "run", "-c", str(runtime_cfg)])


def cmd_auto():
    best, _ = select_best()
    print(
        "best server: #{n} {rtt} {host}:{port} {name}".format(
            n=best["n"],
            rtt=format_rtt(best["rtt"]).strip(),
            host=best["host"],
            port=best["port"],
            name=best["name"],
        ),
        file=sys.stderr,
        flush=True,
    )
    run_config(str(best["n"]))


def print_help():
    print("usage:")
    print("  vpn                  pick best reachable server, run it on the configured local port")
    print("  vpn N                run config #N on the configured local port")
    print("  vpn best             print best reachable server")
    print("  vpn list             list all configs")
    print("  vpn ping             tcp-ping all servers, sorted by latency")
    print("  vpn check            validate generated sing-box configs")
    print("  vpn install-sing-box download sing-box into this vpn copy")
    print("  vpn install-codex    install Codex through this copy's active VPN")
    print("  vpn status           check this copy's active local proxy")
    print("  vpn port             print this copy's active local proxy port")
    print("  vpn update           rebuild configs from ./servers.txt or clipboard")
    print("  vpn update <file>    rebuild configs from file ('-' for stdin)")
    print("  vpn proxy            print proxy env exports for this copy's active proxy")
    print("  vpn unproxy          print proxy env unsets")
    print("")
    print("advanced:")
    print("  VPN_PROXY_PORT=10809 vpn 17  # override the default local port")


def main():
    args = sys.argv[1:]
    if not args:
        cmd_auto()
        return

    cmd = args[0]

    if cmd in ("-h", "--help", "help"):
        print_help()
        return

    if cmd in ("install-sing-box", "install-singbox"):
        force = len(args) >= 2 and args[1] == "--force"
        cmd_install_singbox(force=force)
        return

    if cmd in ("install-codex", "install_codex"):
        cmd_install_codex(args[1:])
        return

    if cmd == "update":
        source = args[1] if len(args) >= 2 else None
        cmd_update(source)
        return

    if cmd == "ping":
        cmd_ping()
        return

    if cmd == "best":
        cmd_best()
        return

    if cmd in ("list", "-l"):
        cmd_list()
        return

    if cmd in ("check", "validate"):
        cmd_check()
        return

    if cmd == "status":
        cmd_status()
        return

    if cmd == "port":
        cmd_port()
        return

    if cmd in ("proxy", "env"):
        cmd_proxy()
        return

    if cmd in ("unproxy", "off", "off-env"):
        cmd_unproxy()
        return

    if cmd == "run":
        if len(args) < 2:
            cmd_auto()
        elif args[1] == "best":
            cmd_auto()
        else:
            run_config(args[1])
        return

    run_config(cmd)


if __name__ == "__main__":
    main()
