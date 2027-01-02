#!/usr/bin/env python3
"""Refresh only the userspace VPS lane controller's Tailscale bind."""
from __future__ import annotations

import copy
import fcntl
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys

from controller_release import (
    CONTROLLER, Docker, canonical, digest, fail, load_profile_settings,
    private_directory, profile_binding, regular,
)

BACKUP = CONTROLLER + "-tail-reconcile-previous"
GENERATION = "com.bez.vps-lane.tail-generation"
PREVIOUS = "com.bez.vps-lane.tail-previous"
TAIL_PATH = "/run/tailscale"


def desired_tail(row):
    if row is None or not row["State"]["Running"]:
        return None
    root = row.get("GraphDriver", {}).get("Data", {}).get("MergedDir", "")
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", root) or str(Path(root)) != root or ".." in Path(root).parts:
        fail("Tailscale app has no usable overlay mount")
    source = root + TAIL_PATH
    generation = digest(canonical([row["Id"], row["State"]["StartedAt"], source]))
    return source, generation


def tail_bind(row, profile):
    mounts = row["Mounts"]
    lane = [m for m in mounts if m["Destination"] == "/lane"]
    tail = [m for m in mounts if m["Destination"] == "/tailscale"]
    for found, target in ((lane, "/lane"), (tail, "/tailscale")):
        if len(found) != 1 or found[0]["Type"] != "bind" or found[0]["RW"]:
            fail("expected one read-only bind at " + target)
    config, host = row["Config"], row["HostConfig"]
    if (lane[0]["Source"] != profile["mount"] or host["NetworkMode"] != "host"
            or host.get("AutoRemove") or host.get("VolumesFrom")
            or host["RestartPolicy"]["Name"] != "unless-stopped"
            or config.get("Entrypoint") != ["/lane/controller"]
            or "HAOS_TAIL=1" not in config.get("Env", [])):
        fail("controller does not match the selected userspace lane")
    return tail[0]["Source"]


def replacement(row, profile, desired):
    old_source = tail_bind(row, profile)
    source, generation = desired
    config, host = copy.deepcopy((row["Config"], row["HostConfig"]))
    binds = host.get("Binds") or []
    mounts = host.get("Mounts") or []
    legacy = [b for b in binds if b.split(":")[1:2] == ["/tailscale"]]
    modern = [m for m in mounts if m["Target"] == "/tailscale"]
    if len(legacy) + len(modern) != 1:
        fail("controller mount specification is ambiguous")
    if legacy and legacy != [old_source + ":/tailscale:ro"]:
        fail("unsupported legacy Tailscale mount options")
    if modern and (modern[0]["Type"] != "bind" or modern[0]["Source"] != old_source
                   or not modern[0].get("ReadOnly")):
        fail("Tailscale bind differs from its effective mount")
    host["Binds"] = [b for b in binds if b not in legacy]
    host["Mounts"] = [m for m in mounts if m not in modern] + [
        {**(modern[0] if modern else {}), "Type": "bind", "Source": source,
         "Target": "/tailscale", "ReadOnly": True}]
    config.update(Image=row["Image"], HostConfig=host, Labels={
        **(config.get("Labels") or {}), GENERATION: generation, PREVIOUS: row["Id"]})
    return config


def matches(row, profile, desired):
    return (tail_bind(row, profile) == desired[0]
            and (row["Config"].get("Labels") or {}).get(GENERATION) == desired[1])


def reconcile(docker, profile, app, socket_present):
    """One bounded attempt. Reserved names and labels are the restart journal."""
    upstream = docker.inspect(app)
    desired = desired_tail(upstream)
    if desired is None or not socket_present(upstream["Id"]):
        return "waiting-for-tailscale"

    live, backup = docker.inspect(CONTROLLER), docker.inspect(BACKUP)
    if backup is not None:
        tail_bind(backup, profile)
        if backup["State"]["Running"]:
            fail("reserved backup unexpectedly running")
        if live is not None:
            tail_bind(live, profile)
            if (live["Config"].get("Labels") or {}).get(PREVIOUS) != backup["Id"]:
                fail("canonical controller not owned by the interrupted rebind")
            if not matches(live, profile, desired):
                docker.remove(live["Id"])
                live = None
    elif live is None:
        fail("no existing controller to repair")
    elif not matches(live, profile, desired):
        # Validate that the whole config can be recreated before stopping anything.
        replacement(live, profile, desired)
        if desired_tail(docker.inspect(app)) != desired:
            return "waiting-for-tailscale"
        if live["State"]["Running"]:
            docker.action(live["Id"], "stop?t=3")
        stopped = docker.inspect(CONTROLLER)
        if stopped is None or stopped["Id"] != live["Id"] or stopped["State"]["Running"]:
            fail("controller changed before rebind")
        docker.action(live["Id"], "rename?name=" + BACKUP)
        backup, live = stopped, None

    if live is None:
        if desired_tail(docker.inspect(app)) != desired:
            return "waiting-for-tailscale"
        docker.create(CONTROLLER, replacement(backup, profile, desired))
        live = docker.inspect(CONTROLLER)
        if (live is None or not matches(live, profile, desired)
                or (live["Config"].get("Labels") or {}).get(PREVIOUS) != backup["Id"]):
            fail("replacement readback differs")
    if not live["State"]["Running"]:
        docker.action(live["Id"], "start")
    current = docker.inspect(CONTROLLER)
    if current is None or current["Id"] != live["Id"] or not current["State"]["Running"]:
        fail("controller is not running")
    if desired_tail(docker.inspect(app)) != desired:
        return "waiting-for-tailscale"
    if backup is not None:
        docker.remove(backup["Id"])
        if docker.inspect(BACKUP) is not None:
            fail("rebind backup cleanup incomplete")
        return "rebound"
    return "running"


def remote(profile, app):
    profile_binding(profile)
    if os.geteuid() != 0:
        fail("rebind requires the existing host root authority")
    root = Path(profile["folder"]) / "controller-releases"
    private_directory(root)
    fd = os.open(root / "release.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            fail("release lock is not regular")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("waiting-for-controller-release")
            return

        def socket_present(ident):
            if not re.fullmatch(r"[a-f0-9]{64}", ident):
                fail("invalid Tailscale app identity")
            return subprocess.run(
                ["docker", "--host", "unix:///var/run/docker.sock", "exec", ident,
                 "test", "-S", TAIL_PATH + "/tailscaled.sock"], timeout=8,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ).returncode == 0

        print(reconcile(Docker(), profile, app, socket_present))
    finally:
        os.close(fd)


def main():
    if len(sys.argv) != 2:
        fail("usage: tail_reconcile.py OPERATOR_PROFILE")
    profile, _, row = load_profile_settings(sys.argv[1])
    app = row.get("tailnetContainer")
    if row.get("userspaceTailnet") is not True or not isinstance(app, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", app):
        fail("explicit userspace Tailscale app is required in the private profile")
    # Use the same established SSH/root boundary as controller_release.py.
    files = [regular(Path(__file__).with_name(name), limit=256 * 1024)[0].decode()
             for name in ("controller_release.py", "tail_reconcile.py")]
    program = ("import sys, types\n"
               "module = types.ModuleType('controller_release')\n"
               "sys.modules[module.__name__] = module\n"
               "exec(" + repr(files[0]) + ", module.__dict__)\n"
               "namespace={'__name__':'tail_reconcile_remote'}\n"
               "exec(" + repr(files[1]) + ", namespace)\n"
               "namespace['remote'](" + repr(profile) + "," + repr(app) + ")\n")
    command = ["sudo", "-n", "python3", "-"] if profile["needs_sudo"] else ["python3", "-"]
    try:
        result = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o",
             "ConnectTimeout=5", *profile["ssh"], shlex.join(command)],
            input=program.encode(), timeout=65,
        )
    except subprocess.TimeoutExpired:
        fail("remote rebind timed out; next run will reconcile the reserved names")
    if result.returncode:
        fail("remote rebind did not complete; next run will retry")


if __name__ == "__main__":
    main()
