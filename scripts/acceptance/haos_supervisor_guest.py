"""Exercise the real Home Assistant Supervisor app upgrade inside QEMU."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from socketserver import BaseRequestHandler, UDPServer

import pexpect
import yaml

from haos_supervisor_contract import (
    LAB_IMAGE, app_container_name, check_transition, fixture_dns_answer, sandbox_options, serial_result_pattern, serial_start_pattern,
    smart_git_route,
    store_config, supervisor_current,
)

SLUG = "bezrabotnyi_transparent_smart_edge"
PREFIX = LAB_IMAGE.split("/")[0]
RUN = Path(os.environ["RUNNER_TEMP"]) / "haos-lab"
STORE_PATH = "/store/.git"
FIXTURE_ANSWER = "198.51.100.27"


class FixtureUpstream(BaseRequestHandler):
    def handle(self):
        request, socket = self.request
        answer = fixture_dns_answer(request)
        if answer:
            self.server.answers += 1
            socket.sendto(answer, self.client_address)


class PrivateGitStore(BaseHTTPRequestHandler):
    """Expose only smart HTTP fetch/shallow clone for the disposable repo."""

    def handle_read(self):
        route = smart_git_route(self.command, self.path)
        if route is None:
            self.send_error(404)
            return
        path, query = route
        length = self.headers.get("Content-Length", "0")
        if not (length.isascii() and length.isdecimal()) or int(length) > 1024 * 1024:
            self.send_error(413)
            return
        env = {
            "PATH": os.environ["PATH"],
            "GIT_PROJECT_ROOT": str(RUN / "http"),
            "GIT_HTTP_EXPORT_ALL": "1",
            "REQUEST_METHOD": self.command,
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "CONTENT_LENGTH": length,
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "HTTP_GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
        }
        try:
            result = subprocess.run(["git", "http-backend"], env=env, input=self.rfile.read(int(length)),
                                    capture_output=True, timeout=30, check=True)
            head, body = result.stdout.split(b"\r\n\r\n", 1)
            headers = dict(line.split(": ", 1) for line in head.decode("ascii").split("\r\n"))
            status = int(headers.pop("Status", "200").split()[0])
        except (ValueError, subprocess.SubprocessError):
            self.send_error(502, "Fixture Git backend failed")
            return
        self.send_response(status)
        for key, value in headers.items():
            if key.lower() != "content-length":
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = handle_read
    do_POST = handle_read


def exec_host(*argv, **kw):
    return subprocess.run(argv, check=True, text=True, **kw).stdout


def publish_store(source, version):
    config = sandbox_options(yaml.safe_load(store_config(source.read_text(), version)))
    repo = RUN / "http" / "store"
    app = repo / SLUG
    app.mkdir(parents=True, exist_ok=True)
    (app / "config.yaml").write_text(yaml.safe_dump(config, sort_keys=False))
    if not (repo / ".git").exists():
        exec_host("git", "init", "--initial-branch=main", str(repo), stdout=subprocess.DEVNULL)
        (repo / "repository.yaml").write_text('name: "BezVPN disposable fixture"\nmaintainer: "BezVPN CI"\nurl: "http://10.0.2.2:18080/store/.git"\n')
    exec_host("git", "-C", str(repo), "add", ".", stdout=subprocess.DEVNULL)
    exec_host("git", "-C", str(repo), "-c", "user.name=CI", "-c", "user.email=ci@example.invalid",
              "commit", "-m", version, stdout=subprocess.DEVNULL)


def command(vm, text, timeout=100, private=False, pre_auth_debug=False):
    key = hashlib.sha256(text.encode()).hexdigest()[:14]
    vm.sendline(f"printf '\\n__HAOS_BEGIN_{key}\\n'; {text}; printf '\\n__HAOS_{key}_%s\\n' \"$?\"")
    try:
        vm.expect(serial_start_pattern(key), timeout=min(timeout, 45))
        vm.expect(serial_result_pattern(key), timeout=timeout)
    except (pexpect.TIMEOUT, pexpect.EOF):
        if pre_auth_debug:
            print("Guest console framing before authentication:", repr(vm.before[-1800:]), flush=True)
        raise RuntimeError("guest command did not complete" if private else f"guest command timed out: {text}") from None
    status = int(vm.match.group(1))
    output = vm.before.strip()
    if status:
        raise RuntimeError("guest authentication command failed" if private else f"guest command failed ({status}): {text}\n{output}")
    return output


def cli_json(vm, command_text):
    raw = command(vm, f"ha --raw-json {command_text}")
    payload = json.loads(raw[raw.index("{"):])
    if payload.get("result") != "ok":
        raise RuntimeError(f"Supervisor rejected {command_text}: {payload.get('message')}")
    return payload["data"]


def wait_ready(check, seconds, description):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
        except (ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
            pass
        time.sleep(8)
    raise RuntimeError(f"timed out waiting for {description}")


def dns(port):
    ans = exec_host("dig", "+short", "+time=4", "+tries=1", "-p", str(port),
                    "@127.0.0.1", "example.com", "A", capture_output=True)
    return FIXTURE_ANSWER in ans.splitlines()


def app_dns(vm, container, phase, upstream):
    initial = upstream.answers
    try:
        return wait_ready(lambda: dns(21053) and upstream.answers > initial, 150,
                          f"{phase} Smart DNS answer from the disposable upstream")
    except RuntimeError:
        print(f"{phase} fixture upstream answers during probe: {upstream.answers - initial}", flush=True)
        for label, probe in [
            ("owned container", f"docker inspect -f '{{{{.State.Status}}}} {{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{end}}}}' {container}"),
            ("DNS listener", "ss -lun | grep -F ':1053 '"),
        ]:
            try:
                print(f"{label}: {command(vm, probe)}", flush=True)
            except RuntimeError as error:
                print(f"{label} not available: {error}", flush=True)
        raise


def main():
    revision = os.environ["CANDIDATE_SHA"]
    candidate = RUN / "candidate-config.yaml"
    publish_store(RUN / "baseline-config.yaml", "0.1.40")
    server = ThreadingHTTPServer(("127.0.0.1", 18080), PrivateGitStore)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    upstream = UDPServer(("127.0.0.1", 15353), FixtureUpstream)
    upstream.answers = 0
    dns_thread = Thread(target=upstream.serve_forever, daemon=True)
    dns_thread.start()
    vm = None
    try:
        if not dns(15353):
            raise RuntimeError("local DNS upstream preflight failed")
        clone = RUN / "shallow-store-preflight"
        # Same Git service, path, port and flags Supervisor uses. The guest
        # reaches this loopback service through the QEMU host alias 10.0.2.2.
        exec_host("git", "clone", "--depth=1", "--recurse-submodules", "--shallow-submodules",
                  f"http://127.0.0.1:18080{STORE_PATH}", str(clone))
        baseline = yaml.safe_load((clone / SLUG / "config.yaml").read_text())
        if str(baseline["version"]) != "0.1.40":
            raise RuntimeError("shallow Store preflight did not retrieve the pinned baseline")
        print("Smart HTTP shallow Store clone verified before VM boot", flush=True)
        vm = pexpect.spawn("qemu-system-aarch64", [
            "-machine", "virt", "-accel", "tcg,thread=multi", "-cpu", "cortex-a72", "-smp", "2", "-m", "4096",
            "-bios", "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd", "-nographic", "-no-reboot",
            "-drive", f"if=virtio,format=qcow2,file={RUN / 'haos.qcow2'}",
            "-netdev", "user,id=n,hostfwd=udp:127.0.0.1:21053-:1053",
            "-device", "virtio-net-pci,netdev=n,romfile=",  # Disk boot; no optional PXE ROM.
        ], encoding="utf-8", codec_errors="replace")
        vm.expect("homeassistant login:", timeout=600)
        vm.sendline("root")
        selection = vm.expect([r"(?:^|[\r\n])ha[ ]*>[ ]*", r"(?:^|[\r\n])[^\r\n]*#[ ]*$"], timeout=180)
        if selection == 0:
            vm.sendline("login")
            vm.expect(r"(?:^|[\r\n])[^\r\n]*#[ ]*$", timeout=90)
        command(vm, "stty -echo", pre_auth_debug=True)
        print("HAOS guest shell ready", flush=True)
        def read_healthy_supervisor():
            info = cli_json(vm, "supervisor info")
            return info if info.get("healthy") is True else None

        starting = wait_ready(read_healthy_supervisor, 900, "healthy Supervisor")
        if starting.get("update_available") is True:
            print(f"Updating the disposable Supervisor {starting.get('version')} -> {starting.get('version_latest')}", flush=True)
            try:
                command(vm, "ha supervisor update", timeout=300)
            except RuntimeError as error:
                # The CLI can lose its connection when Supervisor replaces itself.
                # Never repeat the write; verify current state below.
                print(f"Supervisor update command did not return success: {error}", flush=True)
        current = wait_ready(lambda: supervisor_current(cli_json(vm, "supervisor info")), 480,
                             "current, healthy Supervisor after native update")
        assert current is True
        print("Supervisor healthy and current", flush=True)

        # Supervisor requires a hostname without a port. Stay entirely inside
        # the QEMU guest/host user network; this name is never public DNS.
        command(vm, f"printf '\\n10.0.2.2 {PREFIX} # bezvpn-supervisor-lab\\n' >> /etc/hosts")
        cert = base64.b64encode((RUN / "tls" / "ca.crt").read_bytes()).decode()
        # HAOS ships a read-only root. Overlay this existing directory inside the
        # disposable guest only, preserving its defaults and using Docker's
        # normal, restricted per-registry CA trust path.
        fixture_docker = "/run/bezvpn-ci-docker"
        command(vm, f"mkdir -p {fixture_docker} && cp -a /etc/docker/. {fixture_docker}/ && "
                f"mkdir -p {fixture_docker}/certs.d/{PREFIX} && "
                f"printf %s {shlex.quote(cert)} | base64 -d > {fixture_docker}/certs.d/{PREFIX}/ca.crt && "
                f"mount --bind {fixture_docker} /etc/docker && "
                f"test -r /proc/$(pidof dockerd)/root/etc/docker/certs.d/{PREFIX}/ca.crt")
        password = (RUN / "registry-password").read_text().strip()
        command(vm, f"ha docker registries add {PREFIX} --username bezvpn-fixture "
                    f"--password {shlex.quote(password)}", private=True)
        registries = cli_json(vm, "docker registries").get("registries", {})
        if registries.get(PREFIX, {}).get("username") != "bezvpn-fixture":
            raise RuntimeError("Supervisor did not register the isolated registry hostname")

        command(vm, f"ha store add http://10.0.2.2:18080{STORE_PATH}", timeout=200)
        catalog = cli_json(vm, "store apps")
        slugs = [app["slug"] for app in catalog["addons"] if app["slug"].endswith("_" + SLUG)]
        if len(slugs) != 1 or not re.fullmatch(r"[a-z0-9_]+", slugs[0]):
            raise RuntimeError("expected exactly one fixture store app")
        slug = slugs[0]
        container = app_container_name(slug)
        command(vm, f"ha apps install {slug}", timeout=420)
        if cli_json(vm, f"apps info {slug}").get("state") != "started":
            command(vm, f"ha apps start {slug}", timeout=180)
        before = cli_json(vm, f"apps info {slug}")
        baseline_image = command(vm, f"docker inspect -f '{{{{.Image}}}}' {container}")
        if baseline_image != (RUN / "baseline-image-id").read_text().strip():
            raise RuntimeError("running baseline image ID differs from pinned registry baseline")
        print(f"Supervisor baseline {before.get('version')} state {before.get('state')} matches pinned image {baseline_image}", flush=True)
        before_dns = app_dns(vm, container, "baseline", upstream)
        print("Supervisor baseline is answering the fixture DNS query", flush=True)

        publish_store(candidate, "0.1.41")
        command(vm, "ha store reload", timeout=200)
        wait_ready(lambda: cli_json(vm, f"apps info {slug}").get("version_latest") == "0.1.41",
                   180, "0.1.41 visible in the Supervisor Store")
        command(vm, f"ha apps update {slug}", timeout=420)
        after = cli_json(vm, f"apps info {slug}")
        installed_image = command(vm, f"docker inspect -f '{{{{.Image}}}}' {container}")
        if installed_image != (RUN / "candidate-image-id").read_text().strip():
            raise RuntimeError("installed image ID differs from the exact candidate build")
        observed = command(vm, f"docker exec {container} cat /usr/share/bez/source-revision")
        print(f"Supervisor candidate {after.get('version')} state {after.get('state')} matches pinned image {installed_image}", flush=True)
        after_dns = app_dns(vm, container, "candidate", upstream)
        check_transition(before, after, revision, observed, before_dns, after_dns)
        print(f"HAOS Supervisor 0.1.40 -> 0.1.41; aarch64; DNS before/after; revision {observed}; image {installed_image}")
    finally:
        if vm is not None:
            vm.close(force=True)
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)
        upstream.shutdown()
        upstream.server_close()
        dns_thread.join(timeout=10)


if __name__ == "__main__":
    main()
