#!/usr/bin/env python3
"""CAS deploy of HAOS regional AUTO leaves. Default: private staging only.

Run on server-100. No credentials are printed. --apply installs source/runtime
and an optional reviewed JQ asset, then signals only the exact sing-box process.
--rollback BACKUP accepts only this transaction's before/after bytes.
"""
import argparse
import datetime as dt
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import signal
import stat
import subprocess
import sys
import tarfile
import time
import uuid

SOURCE = "/data/singbox.json"
RUNTIME = "/data/singbox-runtime.json"
MODULE = "/usr/lib/openai-us-routing.jq"
CONFIGURE = "/usr/bin/configure-runtime-inbounds.sh"
POLICY = "/etc/transparent-smart-edge/openai-us-policy.json"
VALIDATOR = "/usr/bin/validate-singbox-config.sh"
PROTECTED = ["/data/options.json", "/data/proxy-users.json", "/data/config.json",
             "/data/runtime-config.json", CONFIGURE, POLICY, VALIDATOR]
TAGS = {"de-panel-auto": 23444, "us-panel-auto": 23446, "fi-panel-auto": 23448}
GROUPS = {"de-regional": ["de-panel-auto"], "us-regional": ["us-panel-auto"],
          "fi-regional": ["fi-panel-auto"], "world-auto": list(TAGS)}
TARGETS = {
    "haos": ("haos", "10.77.0.12", "root", 2228,
             "app_00000000_bezrabotnyi_transparent_smart_edge", 9095),
    "server44": ("44", "10.77.0.40", "vpnuser", 22, "vpn-smart-edge-standby", 19095),
}
ROOT = Path(__file__).resolve().parent.parent


class Refused(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unpack(raw, names):
    """Read an in-memory tar; never extract an archive to the local filesystem."""
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for member in archive:
            name = member.name.removeprefix("./").lstrip("/")
            require(name in names and member.isfile() and member.size <= 4_000_000,
                    "unexpected archive entry")
            require(name not in result, "duplicate archive entry")
            result[name] = {"data": archive.extractfile(member).read(),
                            "uid": member.uid, "gid": member.gid, "mode": member.mode & 0o777}
    require(set(result) == set(names), "incomplete file snapshot")
    return result


def pack(entries, parents=True):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        directories = set()
        if parents:
            for name in entries:
                directories.update(str(p) for p in Path(name).parents if str(p) != ".")
        for name in sorted(directories, key=lambda p: (p.count("/"), p)):
            info = tarfile.TarInfo(name)
            info.type, info.mode = tarfile.DIRTYPE, 0o700
            archive.addfile(info)
        for name, item in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(item["data"])
            info.mode, info.uid, info.gid = item.get("mode", 0o600), item.get("uid", 0), item.get("gid", 0)
            archive.addfile(info, io.BytesIO(item["data"]))
    return output.getvalue()


class Remote:
    def __init__(self, target, container_id):
        self.target, self.cid = target, container_id
        alias, address, user, port, self.name, self.api = TARGETS[target]
        ssh = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
               "-o", "StrictHostKeyChecking=yes", "-o", "HostName=" + address,
               "-p", str(port), "-l", user, alias]
        self.ssh = (["runuser", "-u", "vpnuser", "--"] if os.geteuid() == 0 else []) + ssh
        self.docker = ["docker"] if target == "haos" else ["sudo", "-n", "docker"]

    def host(self, argv, *, data=b"", operation="remote operation", timeout=40, running=None):
        docker = shlex.join(self.docker)
        identity = docker + " inspect --format '{{.Id}}' " + shlex.quote(self.name)
        guard = "set -eu\ntest \"$(" + identity + ")\" = " + shlex.quote(self.cid) + "\n"
        if self.target == "server44":
            guard += 'test "$(hostname)" = server-44\n'
        if running is not None:
            query = docker + " inspect --format '{{.State.Running}}' " + shlex.quote(self.cid)
            guard += "test \"$(" + query + ")\" = " + ("true" if running else "false") + "\n"
        try:
            result = subprocess.run(self.ssh + [guard + "exec " + shlex.join(argv)],
                                    input=data, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise Refused(operation + " timed out; inspect the receipt before retrying") from None
        require(result.returncode == 0, operation + " failed (exit " + str(result.returncode) + ")")
        return result.stdout

    def shell(self, script, *, data=b"", operation="container operation", timeout=40):
        return self.host(self.docker + ["exec", "-i", "-u", "0", self.cid,
                                       "/bin/bash", "-ceu", script],
                         data=data, operation=operation, timeout=timeout, running=True)

    def files(self, paths):
        names = [p.lstrip("/") for p in paths]
        raw = self.shell(shlex.join(["tar", "-C", "/", "-cf", "-"] + names), operation="snapshot")
        return {"/" + name: item for name, item in unpack(raw, names).items()}

    def copy_out(self, path):
        raw = self.host(self.docker + ["cp", self.cid + ":" + path, "-"], operation="backup read")
        name = Path(path).name
        return unpack(raw, [name])[name]

    def put_private(self, directory, entries):
        script = ("umask 077\ntest ! -e " + shlex.quote(directory) +
                  "\nmkdir -m 0700 " + shlex.quote(directory) +
                  "\ntar -xpf - -C " + shlex.quote(directory))
        self.shell(script, data=pack(entries), operation="private staging")

    def remove_stage(self, directory):
        require(re.fullmatch(r"/data/\.router-autoheal-stage-[a-f0-9]{32}", directory), "invalid staging path")
        self.shell("rm -rf -- " + shlex.quote(directory), operation="staging cleanup")

    def hup(self):
        # Exact argv tail handles both native HAOS and gcompat's loader on44.
        script = r"""
count=0
matched_pid=
for file in /proc/[0-9]*/cmdline; do
  tail=$(tr '\000' '\n' < "$file" 2>/dev/null | tail -n 4) || continue
  if [ "$tail" = $'/usr/bin/sing-box\nrun\n-c\n/data/singbox-runtime.json' ]; then
    matched_pid=$(basename "$(dirname "$file")")
    count=$((count + 1))
  fi
done
test "$count" -eq 1
test "$(tr '\000' '\n' < "/proc/$matched_pid/cmdline" | tail -n 4)" = $'/usr/bin/sing-box\nrun\n-c\n/data/singbox-runtime.json'
kill -HUP "$matched_pid"
printf '%s\n' "$matched_pid"
"""
        return int(self.shell(script, operation="exact sing-box HUP").strip())

    def ready(self, expected, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                raw = self.shell(shlex.join(["curl", "-fsS", "--max-time", "2",
                                             "http://127.0.0.1:" + str(self.api) + "/proxies"]),
                                 operation="Clash readiness", timeout=8)
                proxies = json.loads(raw).get("proxies", {})
                if all(tag in proxies for tag in expected["tags"]) and all(
                    proxies.get(tag, {}).get("all") == members for tag, members in expected["groups"].items()
                ) and all(tag not in proxies for tag in expected["absent"]):
                    return
            except (Refused, ValueError):
                pass
            time.sleep(0.3)
        raise Refused("bounded readiness failed")


def indexed(items):
    require(isinstance(items, list), "expected a tagged list")
    result = {item.get("tag"): item for item in items}
    require(None not in result and len(result) == len(items), "missing or duplicate tag")
    return result


def check_outbounds(before, after, runtime=False):
    old, new = indexed(before["outbounds"]), indexed(after["outbounds"])
    require(set(old) <= set(new) and set(new) - set(old) <= set(TAGS), "unexpected outbound changes")
    require(set(TAGS) <= set(new), "missing AUTO leaves")
    permitted = dict(GROUPS)
    if runtime:
        permitted["openai-us-route"] = list(TAGS)
        permitted["openai-codex-route"] = list(TAGS)
    for tag, original in old.items():
        current = new[tag]
        if tag in permitted:
            require({k: v for k, v in original.items() if k != "outbounds"} ==
                    {k: v for k, v in current.items() if k != "outbounds"},
                    "group settings changed: " + tag)
            previous, members = original.get("outbounds", []), current.get("outbounds", [])
            require(len(set(members)) == len(members), "duplicate group member")
            require([x for x in previous if x not in TAGS] == [x for x in members if x not in TAGS],
                    "existing group members changed: " + tag)
            require(set(members) & set(TAGS) == set(permitted[tag]), "incorrect AUTO group membership")
        else:
            require(original == current, "existing outbound changed: " + tag)
    for tag, port in TAGS.items():
        leaf = new[tag]
        require(leaf.get("type") == "vless" and leaf.get("server") == "10.77.0.11" and
                leaf.get("server_port") == port and not leaf.get("detour"), "incorrect AUTO destination")
        tls = leaf.get("tls", {})
        require(tls.get("enabled") is True and tls.get("reality", {}).get("enabled") is True and
                tls.get("utls", {}).get("enabled") is True and tls.get("insecure", False) is False,
                "AUTO leaf must use verified Reality TLS")
        require(bool(leaf.get("uuid")) and bool(tls.get("server_name")), "incomplete AUTO authentication")
        if tag in old:
            require(old[tag] == leaf, "existing AUTO credentials changed")
    require(set(GROUPS) <= set(old), "required live regional group missing")


def check_source(before, after):
    require({k: v for k, v in before.items() if k != "outbounds"} ==
            {k: v for k, v in after.items() if k != "outbounds"}, "source changed outside outbounds")
    check_outbounds(before, after)


def is_probe_rule(rule):
    inbound = rule.get("inbound", [])
    return isinstance(inbound, list) and len(inbound) == 1 and bool(
        re.fullmatch(r"openai-us-probe-\d+", inbound[0]))


def check_runtime(before, after, api):
    require({k: v for k, v in before.items() if k not in {"outbounds", "inbounds", "route"}} ==
            {k: v for k, v in after.items() if k not in {"outbounds", "inbounds", "route"}},
            "runtime global settings changed")
    check_outbounds(before, after, runtime=True)
    old, new = indexed(before["inbounds"]), indexed(after["inbounds"])
    require(set(old) <= set(new) and all(new[k] == v for k, v in old.items()),
            "existing inbound/authentication changed")
    added = [new[k] for k in set(new) - set(old)]
    require(len(added) <= 3 and all(
        re.fullmatch(r"openai-us-probe-\d+", x["tag"]) and x.get("type") == "http" and
        x.get("listen") == "127.0.0.1" and set(x) == {"tag", "type", "listen", "listen_port"}
        for x in added), "unexpected new listener")
    require({k: v for k, v in before["route"].items() if k != "rules"} ==
            {k: v for k, v in after["route"].items() if k != "rules"}, "route final/settings changed")
    require([r for r in before["route"]["rules"] if not is_probe_rule(r)] ==
            [r for r in after["route"]["rules"] if not is_probe_rule(r)],
            "domain/direct/Telegram rules changed")
    for rule in after["route"]["rules"]:
        if is_probe_rule(rule):
            require(set(rule) == {"inbound", "outbound"} and rule["outbound"] in indexed(after["outbounds"]),
                    "invalid private probe rule")
    ports = [x["listen_port"] for x in new.values() if "listen_port" in x]
    require(api not in ports and len(ports) == len(set(ports)), "listener/controller port collision")
    require(after["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:" + str(api),
            "controller address changed")
    return [x["listen_port"] for x in added]


def expectations(config):
    outbounds = indexed(config["outbounds"])
    groups = {k: outbounds[k]["outbounds"] for k in list(GROUPS) + ["openai-us-route", "openai-codex-route"] if k in outbounds}
    return {"tags": [k for k in TAGS if k in outbounds], "absent": [k for k in TAGS if k not in outbounds],
            "groups": groups}


def native_commands(options, source, runtime, configure):
    def option(name, default):
        value = options.get(name, default)
        return str(value).lower() if isinstance(value, bool) else str(value)
    lanes = []
    for region, port, tag in [("us", 3127, "us-regional"), ("de", 3128, "de-regional"),
                              ("fi", 3126, "fi-helsinki"), ("ru", 3130, "direct"),
                              ("world", 3125, "world-auto")]:
        lanes += [option("lan_" + region + "_proxy_enabled", True),
                  option("lan_" + region + "_proxy_port", port),
                  option("lan_" + region + "_proxy_outbound_tag", tag)]
    telegram = option("telegram_outbound_tag", "us-regional")
    tcp = option("telegram_tcp_outbound_tag", "")
    ai = option("ai_route_enabled", True)
    domains = option("ai_domains_csv", "openai.com,chatgpt.com,oaistatic.com,oaiusercontent.com,oaistatsig.com,sora.com,anthropic.com,claude.ai,claude.com,claudeusercontent.com")
    detect = "telegram_tcp=" + shlex.quote(tcp) + "\n"
    detect += "if [ -z \"$telegram_tcp\" ] && jq -e '.outbounds[]? | select(.tag == \"telegram-proxy5-panel\")' " + shlex.quote(source) + " >/dev/null; then telegram_tcp=telegram-proxy5-panel; fi\n"
    build = ["/bin/bash", configure, source, runtime, option("telegram_tproxy_enabled", False),
             option("telegram_tproxy_port", 12555), telegram] + lanes + ["/data/proxy-users.json", ai, domains]
    validate = [VALIDATOR, runtime, option("singbox_internal_port", 23128),
                option("singbox_outbound_tag", "de-regional"), telegram] + lanes + [ai]
    return (detect + shlex.join(build) + ' "$telegram_tcp"\n' +
            shlex.join(validate) + ' "$telegram_tcp" >/dev/null\n' +
            shlex.join(["/usr/bin/sing-box", "check", "-c", source]) + " >/dev/null 2>&1\n")


def guards(digests):
    return "\n".join("test -f " + shlex.quote(path) + " && test ! -L " + shlex.quote(path) +
                     "\ntest \"$(sha256sum " + shlex.quote(path) + " | cut -d ' ' -f 1)\" = " +
                     shlex.quote(digest) for path, digest in digests.items()) + "\n"


def atomic_lines(path, staged, metadata, token):
    temporary = path + ".router-autoheal-" + token
    return ("test ! -e " + shlex.quote(temporary) + "\ncp -- " + shlex.quote(staged) + " " +
            shlex.quote(temporary) + "\nchown " + str(metadata["uid"]) + ":" + str(metadata["gid"]) +
            " " + shlex.quote(temporary) + "\nchmod " + format(metadata["mode"], "o") + " " +
            shlex.quote(temporary) + "\nmv -f -- " + shlex.quote(temporary) + " " + shlex.quote(path) + "\n")


def rollback(remote, backup, manifest=None):
    if manifest is None:
        manifest = json.loads(remote.copy_out(backup + "/manifest.json")["data"])
    require(manifest["schema"] == 1 and manifest["target"] == remote.target and
            manifest["container_id"] == remote.cid and manifest["backup"] == backup, "rollback identity mismatch")
    paths = manifest["files"]
    require(set(paths) in ({SOURCE, RUNTIME}, {SOURCE, RUNTIME, MODULE}), "unexpected rollback paths")
    originals = {}
    for path, item in paths.items():
        require(re.fullmatch(r"before-\d+", item["backup_file"]), "invalid backup member")
        original = remote.copy_out(backup + "/" + item["backup_file"])
        require(sha(original["data"]) == item["before_sha"], "backup integrity mismatch")
        originals[path] = {**item["metadata"], "data": original["data"]}

    def verify_owned():
        current = {}
        for path, item in paths.items():
            digest = sha(remote.copy_out(path)["data"])
            require(digest in {item["before_sha"], item["after_sha"]}, "rollback CAS conflict: " + path)
            current[path] = digest
        for path, digest in manifest["protected"].items():
            require(sha(remote.copy_out(path)["data"]) == digest, "rollback protected file changed: " + path)
        return current

    current = verify_owned()
    try:
        script = guards(current | manifest["protected"])
        for path, item in paths.items():
            script += atomic_lines(path, backup + "/" + item["backup_file"], item["metadata"], uuid.uuid4().hex)
        remote.shell(script, operation="rollback atomic restore")
        remote.hup()
        remote.ready(manifest["before_api"])
        return {"restored": True, "recovery_restart": False}
    except Refused:
        # Recovery only. Recheck ownership before stopping the same container.
        verify_owned()
        if remote.target == "haos":
            remote.host(["ha", "apps", "stop", remote.name.removeprefix("app_")], operation="rollback recovery stop", timeout=60)
        else:
            remote.host(remote.docker + ["stop", "--time", "10", remote.cid], operation="rollback recovery stop", timeout=25)
        verify_owned()
        # No directory headers: never change /data or /usr/lib permissions.
        remote.host(remote.docker + ["cp", "-a", "-", remote.cid + ":/"],
                    data=pack({p.lstrip("/"): item for p, item in originals.items()}, parents=False),
                    operation="stopped rollback restore", running=False)
        if remote.target == "haos":
            remote.host(["ha", "apps", "start", remote.name.removeprefix("app_")], operation="rollback recovery start", timeout=60)
        else:
            remote.host(remote.docker + ["start", remote.cid], operation="rollback recovery start", timeout=25)
        remote.ready(manifest["before_api"], timeout=30)
        return {"restored": True, "recovery_restart": True}


def execute(args):
    remote = Remote(args.target, args.expected_container_id)
    if args.rollback:
        require(bool(re.fullmatch(r"/data/deploy-backups/router-autoheal-[0-9TZ]+-[a-f0-9]{12}", args.rollback)),
                "invalid backup path")
        return {"target": args.target, "backup": args.rollback, "rollback": rollback(remote, args.rollback)}
    candidate_path = Path(args.candidate)
    st = candidate_path.lstat()
    require(candidate_path.is_absolute() and stat.S_ISREG(st.st_mode) and
            not stat.S_IMODE(st.st_mode) & 0o077 and st.st_size <= 4_000_000, "candidate must be a private regular file")
    candidate = candidate_path.read_bytes()
    snapshot = remote.files([SOURCE, RUNTIME, MODULE] + PROTECTED)
    require(sha(snapshot[SOURCE]["data"]) == args.expected_source_sha256, "fresh source CAS mismatch")
    require(sha(snapshot[RUNTIME]["data"]) == args.expected_runtime_sha256, "fresh runtime CAS mismatch")
    if args.routing_module:
        require(sha(snapshot[MODULE]["data"]) == args.expected_module_sha256, "fresh module CAS mismatch")
        module = Path(args.routing_module).read_bytes()
        require(0 < len(module) <= 1_000_000, "invalid routing module size")
    else:
        module = snapshot[MODULE]["data"]
    if module != snapshot[MODULE]["data"]:
        read_only = remote.host(remote.docker + ["inspect", "--format", "{{.HostConfig.ReadonlyRootfs}}", remote.cid],
                                operation="module filesystem preflight", running=True).strip()
        require(read_only == b"false", "routing module requires an existing writable container layer")
        remote.shell("test -w /usr/lib && test -w " + shlex.quote(MODULE), operation="module write access")
    before_source = json.loads(snapshot[SOURCE]["data"])
    before_runtime = json.loads(snapshot[RUNTIME]["data"])
    after_source = json.loads(candidate)
    check_source(before_source, after_source)
    options = json.loads(snapshot["/data/options.json"]["data"])
    protected = {p: sha(snapshot[p]["data"]) for p in PROTECTED}
    original_digests = {p: sha(snapshot[p]["data"]) for p in [SOURCE, RUNTIME, MODULE]} | protected
    remote.ready(expectations(before_runtime), timeout=5)
    stage = "/data/.router-autoheal-stage-" + uuid.uuid4().hex
    backup = None
    changed = False
    try:
        remote.put_private(stage, {
            "source.json": {"data": candidate},
            "usr/bin/configure-runtime-inbounds.sh": {"data": snapshot[CONFIGURE]["data"], "mode": 0o700},
            "usr/lib/openai-us-routing.jq": {"data": module},
            "etc/transparent-smart-edge/openai-us-policy.json": {"data": snapshot[POLICY]["data"]},
        })
        script = guards(original_digests)
        script += native_commands(options, SOURCE, stage + "/baseline.json", CONFIGURE)
        script += native_commands(options, SOURCE, stage + "/compat.json", stage + "/usr/bin/configure-runtime-inbounds.sh")
        script += native_commands(options, stage + "/source.json", stage + "/runtime.json", stage + "/usr/bin/configure-runtime-inbounds.sh")
        script += guards(original_digests)
        remote.shell(script, operation="native generation and validation", timeout=60)
        built = remote.files([stage + "/" + x for x in ["baseline.json", "compat.json", "runtime.json"]])
        require(json.loads(built[stage + "/baseline.json"]["data"]) == before_runtime, "existing runtime differs from native baseline")
        require(json.loads(built[stage + "/compat.json"]["data"]) == before_runtime, "new module changes existing runtime")
        runtime_bytes = built[stage + "/runtime.json"]["data"]
        after_runtime = json.loads(runtime_bytes)
        new_ports = check_runtime(before_runtime, after_runtime, remote.api)
        port_script = ""
        for port in new_ports:
            port_script += "awk -v p=" + format(port, "04X") + """ '$4=="0A" {split($2,a,":"); if(a[2]==p) found=1} END{exit found}' /proc/net/tcp /proc/net/tcp6\n"""
        remote.shell(port_script or "true", operation="new private listener port check")
        inbound_map = indexed(after_runtime["inbounds"])
        auto_probe_ports = {}
        for tag in TAGS:
            rules = [r for r in after_runtime["route"]["rules"] if is_probe_rule(r) and r["outbound"] == tag]
            require(len(rules) == 1, "AUTO leaf needs exactly one native private probe")
            auto_probe_ports[tag] = inbound_map[rules[0]["inbound"][0]]["listen_port"]
        output = {"target": args.target, "container_id": remote.cid, "checked": True,
                  "source_sha256": sha(candidate), "runtime_sha256": sha(runtime_bytes),
                  "module_sha256": sha(module), "new_private_probe_ports": sorted(new_ports),
                  "auto_tags": list(TAGS), "auto_probe_ports": auto_probe_ports}
        if not args.apply:
            return output | {"applied": False}
        if after_source == before_source and after_runtime == before_runtime and module == snapshot[MODULE]["data"]:
            return output | {"applied": False, "already_current": True}
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = "/data/deploy-backups/router-autoheal-" + stamp + "-" + uuid.uuid4().hex[:12]
        writes = {SOURCE: (candidate, stage + "/source.json"), RUNTIME: (runtime_bytes, stage + "/runtime.json")}
        if module != snapshot[MODULE]["data"]:
            writes[MODULE] = (module, stage + "/usr/lib/openai-us-routing.jq")
        files, entries = {}, {}
        for index, (path, (data, staged)) in enumerate(writes.items()):
            item = snapshot[path]
            name = "before-" + str(index)
            files[path] = {"before_sha": sha(item["data"]), "after_sha": sha(data),
                           "backup_file": name, "metadata": {k: item[k] for k in ["uid", "gid", "mode"]}}
            entries[name] = {"data": item["data"]}
        if MODULE not in writes:
            protected[MODULE] = sha(snapshot[MODULE]["data"])
        manifest = {"schema": 1, "target": args.target, "container_id": remote.cid,
                    "backup": backup, "created_utc": stamp, "files": files, "protected": protected,
                    "before_api": expectations(before_runtime), "after_api": expectations(after_runtime)}
        entries["manifest.json"] = {"data": json.dumps(manifest, sort_keys=True).encode() + b"\n"}
        remote.shell("test ! -L /data/deploy-backups\nmkdir -p /data/deploy-backups", operation="backup parent")
        remote.put_private(backup, entries)
        print(json.dumps({"prepared_backup": backup, "target": args.target, "container_id": remote.cid}), flush=True)
        script = guards(original_digests)
        for path, (_, staged) in writes.items():
            script += atomic_lines(path, staged, files[path]["metadata"], uuid.uuid4().hex)
        changed = True
        remote.shell(script, operation="atomic install")
        remote.hup()
        remote.ready(manifest["after_api"])
        current = remote.files(list(writes) + list(protected))
        require(all(sha(current[p]["data"]) == item["after_sha"] for p, item in files.items()),
                "post-apply managed file drift")
        require(all(sha(current[p]["data"]) == digest for p, digest in protected.items()), "post-apply protected file drift")
        return output | {"applied": True, "backup": backup, "reload": "sing-box SIGHUP"}
    except BaseException:
        if changed and backup:
            try:
                result = rollback(remote, backup)
                print(json.dumps({"applied": False, "backup": backup, "rollback": result}), flush=True)
            except BaseException as failure:
                print(json.dumps({"applied": False, "backup": backup, "rollback": "not confirmed",
                                  "reason": str(failure) if isinstance(failure, Refused) else type(failure).__name__}), flush=True)
        raise
    finally:
        try:
            remote.remove_stage(stage)
        except Refused:
            print(json.dumps({"private_staging_cleanup_pending": stage}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--expected-container-id", required=True)
    parser.add_argument("--candidate")
    parser.add_argument("--expected-source-sha256")
    parser.add_argument("--expected-runtime-sha256")
    parser.add_argument("--routing-module")
    parser.add_argument("--expected-module-sha256")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--apply", action="store_true")
    modes.add_argument("--rollback")
    args = parser.parse_args()
    require(re.fullmatch("[a-f0-9]{64}", args.expected_container_id), "full container ID is required")
    if not args.rollback:
        require(args.candidate and args.expected_source_sha256 and args.expected_runtime_sha256, "candidate and both fresh hashes are required")
        for value in [args.expected_source_sha256, args.expected_runtime_sha256] + ([args.expected_module_sha256] if args.routing_module else []):
            require(value and re.fullmatch("[a-f0-9]{64}", value), "expected SHA256 must be 64 lowercase hex characters")
    require(os.uname().nodename == "vpnuser-server-100", "run this helper on server-100")
    owner = pwd.getpwnam("vpnuser")
    lock_dir = ROOT / ".tmp" / "router-autoheal-locks"
    lock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(not lock_dir.is_symlink(), "unsafe lock directory")
    if os.geteuid() == 0:
        os.chown(lock_dir, owner.pw_uid, owner.pw_gid)
    with open(lock_dir / (args.target + ".lock"), "a+b") as lock:
        if os.geteuid() == 0:
            os.fchown(lock.fileno(), owner.pw_uid, owner.pw_gid)
        os.fchmod(lock.fileno(), 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("another deployment for this target is running") from None
        def interrupted(signum, _frame):
            raise Refused("runner interrupted by signal " + str(signum))
        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGHUP, interrupted)
        print(json.dumps(execute(args), sort_keys=True), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(json.dumps({"ok": False, "reason": str(exc) if isinstance(exc, Refused) else type(exc).__name__}), file=sys.stderr)
        sys.exit(1)
