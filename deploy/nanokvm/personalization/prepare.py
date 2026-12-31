#!/usr/bin/env python3
"""Stage protected per-card NanoKVM rootfs overlays; never activate or flash.

Coordinator supplies seven protected files per uniquely named card directory.
No subscription/key content, host or port is printed. The common package
never receives these files. Production enrollment remains disabled.
"""
import argparse
import base64
import contextlib
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess

NAMES = {"hostname", "subscription", "tunnel.conf", "device_key", "known_hosts", "authorized_keys", "kvm_password"}
LIMITS = {"hostname": 64, "subscription": 4096, "tunnel.conf": 4096,
          "device_key": 16384, "known_hosts": 4096, "authorized_keys": 4096, "kvm_password": 128}
STATE = "staged-only-production-gate-disabled"
DEST = "/etc/bezvpn-enroll"
# Exact current production firstboot-enroll-lib.sh issuer/grammar, not a
# secret URL or instruction to contact the issuer. No network here.
ISSUER = b"https://vpn.bezrabotnyi.com/sub/"
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

class Refused(Exception):
    pass

def require(condition, reason):
    if not condition:
        raise Refused(reason)

def signature(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def protected_dir(fd):
    st = os.fstat(fd)
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
            and stat.S_IMODE(st.st_mode) == 0o700, "unprotected coordinator directory")

@contextlib.contextmanager
def open_absolute_dir(path):
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "absolute protected path required")
    fd = os.open("/", DIR)
    try:
        for piece in path.parts[1:]:
            next_fd = os.open(piece, DIR, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        protected_dir(fd)
        yield fd
    finally:
        os.close(fd)

@contextlib.contextmanager
def protected_file(directory, name):
    fd = os.open(name, FILE, dir_fd=directory)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1
                and 0 < before.st_size <= LIMITS[name], "unprotected or invalid coordinator file")
        data = bytearray()
        while len(data) <= LIMITS[name]:
            part = os.read(fd, LIMITS[name] + 1 - len(data))
            if not part:
                break
            data.extend(part)
        require(len(data) == before.st_size and signature(os.fstat(fd)) == signature(before),
                "coordinator file changed")
        yield bytes(data), fd
        require(signature(os.fstat(fd)) == signature(before), "coordinator file changed")
    finally:
        os.close(fd)

def one_line(data):
    require(data.endswith(b"\n") and data.count(b"\n") == 1 and len(data) > 1
            and all(32 <= x <= 126 for x in data[:-1]), "invalid single-line personal field")
    return data[:-1]

def hostname(data):
    name = one_line(data).decode("ascii")
    require(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name) is not None,
            "invalid hostname")
    return name

def subscription(data):
    value = one_line(data)
    require(value.startswith(ISSUER) and re.fullmatch(rb"[A-Za-z0-9._~-]{1,512}", value[len(ISSUER):]),
            "invalid subscription issuer or syntax")
    return value

def initial_password(data):
    # Staging only, not a claim that the stock vendor auth API will accept
    # every such value. Require a distinct non-default strong printable
    # password; actual Sipeed password application remains a separate gate.
    value = one_line(data)
    require(12 <= len(value) <= 64 and len(set(value)) >= 8,
            "initial KVM password does not meet staging format")
    return value

def valid_host(host):
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        pass
    return (len(host) <= 253 and "." in host and
            all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in host.split(".")))

def port(value, minimum=1):
    require(re.fullmatch(r"[1-9][0-9]{0,4}", value) is not None, "invalid tunnel port")
    number = int(value)
    require(minimum <= number <= 65535, "invalid tunnel port")
    return number

def tunnel(data):
    require(data.endswith(b"\n") and all(x == 10 or 32 <= x <= 126 for x in data),
            "invalid tunnel input")
    fields = {}
    for line in data.decode("ascii").splitlines():
        name, sep, value = line.partition("=")
        require(sep and name in {"SERVER_HOST", "SERVER_PORT", "SERVER_USER", "REMOTE_PORT"}
                and name not in fields, "unknown or duplicate tunnel field")
        fields[name] = value
    require(set(fields) == {"SERVER_HOST", "SERVER_PORT", "SERVER_USER", "REMOTE_PORT"},
            "missing tunnel field")
    host = fields["SERVER_HOST"]
    user = fields["SERVER_USER"]
    require(valid_host(host) and not host.startswith("CHANGE_ME")
            and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}", user)
            and not user.startswith("CHANGE_ME"), "invalid tunnel identity")
    return host, port(fields["SERVER_PORT"]), user, port(fields["REMOTE_PORT"], 1024)

def public_key(value):
    # Only the existing reference's Ed25519 public key contract, no
    # authorized_keys options, cert-authority, private or multiline values.
    parts = value.split(b" ", 2)
    require(len(parts) >= 2 and parts[0] == b"ssh-ed25519" and parts[1],
            "unsupported public key")
    if len(parts) == 3:
        require(len(parts[2]) <= 256 and all(32 <= x <= 126 for x in parts[2]),
                "invalid public key comment")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        raise Refused("invalid public key encoding") from None
    prefix = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32)
    require(len(blob) == len(prefix) + 32 and blob.startswith(prefix)
            and base64.b64encode(blob) == parts[1], "invalid public key encoding")
    return blob

def relay_pin(data, host, relay_port):
    address = host if relay_port == 22 else f"[{host}]:{relay_port}"
    value = one_line(data)
    field, separator, key = value.partition(b" ")
    require(separator and field == address.encode("ascii"), "relay host key is not bound to tunnel endpoint")
    return public_key(key)

def inspect_private_key(fd):
    # Derive the public key from this exact already protected open inode,
    # using the standard OS OpenSSH executable. No key bytes in argv/env,
    # no stdout/stderr forwarded, no generation or network. A passphrase
    # protected key is not suitable for the existing unattended supervisor.
    tool = "/usr/bin/ssh-keygen"
    meta = os.stat(tool)
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0
            and not meta.st_mode & 0o022 and os.access(tool, os.X_OK), "trusted SSH key inspector unavailable")
    fd_root = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
    os.lseek(fd, 0, os.SEEK_SET)
    result = subprocess.run(
        [tool, "-y", "-P", "", "-f", f"{fd_root}/{fd}"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SSH_ASKPASS_REQUIRE": "never"},
        pass_fds=(fd,), timeout=8, check=False,
    )
    require(result.returncode == 0 and 0 < len(result.stdout) <= 1024, "device key invalid")
    return one_line(result.stdout)

@dataclass(repr=False)
class Card:
    name: str
    relay: tuple
    subscription: bytes
    device: bytes
    pin: bytes
    admin: bytes
    password: bytes
    files: dict

def load_card(parent, name, inspect_key):
    directory = os.open(name, DIR, dir_fd=parent)
    try:
        protected_dir(directory)
        require(set(os.listdir(directory)) == NAMES, "missing or unexpected personal file")
        files = {}
        device = None
        for filename in sorted(NAMES):
            with protected_file(directory, filename) as (data, fd):
                files[filename] = data
                if filename == "device_key":
                    device = public_key(inspect_key(fd))
        require(device is not None and hostname(files["hostname"]) == name,
                "card directory and hostname do not match")
        link = subscription(files["subscription"])
        host, relay_port, user, remote_port = tunnel(files["tunnel.conf"])
        pin = relay_pin(files["known_hosts"], host, relay_port)
        admin = public_key(one_line(files["authorized_keys"]))
        require(device != admin and device != pin and admin != pin, "device, admin and relay keys must be distinct")
        return Card(name, (host.lower(), relay_port, user, remote_port), link, device, pin, admin, initial_password(files['kvm_password']), files)
    finally:
        os.close(directory)

def load_batch(parent, inspect_key):
    names = sorted(os.listdir(parent))
    require(1 <= len(names) <= 32, "invalid card batch count")
    cards = []
    for name in names:
        require(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name),
                "invalid card directory name")
        cards.append(load_card(parent, name, inspect_key))
    require(len({c.name for c in cards}) == len(cards)
            and len({c.subscription for c in cards}) == len(cards)
            and len({c.device for c in cards}) == len(cards)
            and len({c.password for c in cards}) == len(cards)
            and len({c.relay[2] for c in cards}) == len(cards)
            and len({c.relay[3] for c in cards}) == len(cards), "duplicate card identity, port, subscription, device key or initial password")
    require(len({c.admin for c in cards}) == 1, "inconsistent owner administrator key")
    require(not ({c.device for c in cards} & ({c.admin for c in cards} | {c.pin for c in cards})),
            "device key reused as privileged key")
    pins = {}
    for card in cards:
        endpoint = card.relay[:2]
        require(endpoint not in pins or pins[endpoint] == card.pin, "inconsistent relay host key pin")
        pins[endpoint] = card.pin
    return cards

@contextlib.contextmanager
def new_file(parent, name):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as stream:
        require(stat.S_IMODE(os.fstat(stream.fileno()).st_mode) == 0o600, "protected output mode missing")
        yield stream
        stream.flush()
        os.fsync(stream.fileno())

def write_overlay(parent, directory, card):
    # An owner-only ordinary directory is consumed by the separate offline
    # ext4 injector. Do not duplicate private bytes in an archive. The
    # injector independently assigns exact root:root target metadata.
    os.mkdir(directory, 0o700, dir_fd=parent)
    fd = os.open(directory, DIR, dir_fd=parent)
    try:
        protected_dir(fd)
        for name in sorted(NAMES):
            with new_file(fd, name) as stream:
                stream.write(card.files[name])
        os.fsync(fd)
    finally:
        os.close(fd)

def prepare(inputs, output, inspect_key):
    output = Path(output)
    require(output.is_absolute() and output.name not in ("", ".", "..")
            and ".." not in output.parts, "absolute protected output required")
    # Validate *all* cards before creating any output. No path/secret is
    # supplied via stdout, archive filenames are neutral ordinals.
    require(not output.is_relative_to(Path(inputs)), "input and output custody must be separate")
    with open_absolute_dir(inputs) as src, open_absolute_dir(output.parent) as parent:
        require((os.fstat(src).st_dev, os.fstat(src).st_ino) !=
                (os.fstat(parent).st_dev, os.fstat(parent).st_ino), "input and output custody must be separate")
        cards = load_batch(src, inspect_key)
        os.mkdir(output.name, 0o700, dir_fd=parent)  # no overwrite
        fd = os.open(output.name, DIR, dir_fd=parent)
        try:
            protected_dir(fd)
            manifest = {"schema": 1, "state": STATE, "partition": "ext4-rootfs",
                        "destination": DEST, "uid": 0, "gid": 0, "directory_mode": "0700",
                        "file_mode": "0600", "cards": []}
            for number, card in enumerate(cards, 1):
                directory = f"card-{number:02d}"
                write_overlay(fd, directory, card)
                manifest["cards"].append({"hostname": card.name, "directory": directory})
            os.fsync(fd)
            # Manifest last: an interrupted batch has no complete manifest
            # and must never be treated as an image-ready input. No retry.
            with new_file(fd, "overlay-manifest.json") as stream:
                stream.write((json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(parent)
    return len(cards)

def main(argv=None, *, inspect_key=inspect_private_key):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        count = prepare(args.inputs, args.output, inspect_key)
    except Refused as error:
        print("personalization=REFUSED: " + str(error))
        return 1
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        print("personalization=REFUSED: protected input/output or key validation unavailable")
        return 1
    print(f"personalization=STAGED_ONLY cards={count}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
