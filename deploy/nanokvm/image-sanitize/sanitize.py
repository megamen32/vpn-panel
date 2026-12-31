#!/usr/bin/env python3
"""Offline, allowlisted cleaner for an *extracted*, unmounted NanoKVM stage."""
import argparse
import contextlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from dataclasses import dataclass

MANIFEST = {
    "schema": 1, "target": "sipeed-nanokvm", "firmware": "1.4.3",
    "firmware_commit": "3b2ba7c0c1214f44da9d328f90bbdd025fac0413",
    "gateway": "0.1.1", "layout": "unmounted-extracted-rootfs-and-bootfs",
}
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
APP = {"bez-gateway", "bez-keeper", "xray", "service"}
APP_STATE = {"settings.json", "stored.json", "config.json", "config.next.json",
             "settings.new", "stored.new", "config.new", "config.next.new"}
HOMES = ("opt/bezvpn", "opt/bezvpn.new", "opt/bezvpn.last", "opt/bezvpn.before")
ENROLL = {"device-id", "pending-id", "subscription", "attempted-id", "installed-id"}
REVERSE = {"device_key", "device_key.pub", "known_hosts", "tunnel.conf"}
SSH_ID = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
SSH_STATE = SSH_ID | {n + ".pub" for n in SSH_ID} | {"known_hosts", "known_hosts.old"}
HOST_KEYS = {"ssh_host_rsa_key", "ssh_host_dsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key"}
HOST_STATE = HOST_KEYS | {n + ".pub" for n in HOST_KEYS}
ROOT_STATE = (
    "device_key", "etc/machine-id", "var/lib/dbus/machine-id",
    "etc/kvm/server.yaml", "etc/kvm/pwd", "etc/kvm/wifi.ssid", "etc/kvm/wifi.pass",
    "etc/kvm/network/dns.mode", "etc/kvm/network/dns.servers", "etc/resolv.conf.dhcp",
    "etc/wpa_supplicant.conf", "etc/hostapd.conf", "etc/udhcpd.wlan0.conf",
    "kvmapp/kvm/ap.ssid", "kvmapp/kvm/ap.pass", "kvmapp/kvm/wifi_state",
    "kvmapp/kvm/wifi_try_connect", "tmp/wifiap", "tmp/resolv.conf", "tmp/bez-gateway.log",
    "tmp/dnsmasq.run", "run/udhcpc.eth0.pid", "run/udhcpc.wlan0.pid",
    "var/run/udhcpd.wlan0.pid", "var/run/bezvpn.pid", "var/run/sshd.pid",
    "var/lib/misc/udhcpd.wlan0.leases", "var/lib/tailscale/tailscaled.state",
)
BOOT_STATE = ("hostname", "eth.nodhcp", "wifi.nodhcp", "wifi.ssid", "wifi.pass",
              "resolv.conf", "resolv.conf.manual.bak", "start_ssh_once")
# Do not delete/replace base auth or base identity templates. The operator
# supplies the verified pristine factory versions from the official image.
BASE_REQUIRED = ("etc/passwd", "etc/shadow", "etc/group", "etc/hostname", "etc/hosts", "etc/resolv.conf")
BASE_OPTIONAL = ("etc/gshadow",)
ALIASES = {
    "var/run": {"/run": "run", "../run": "run", "/tmp": "tmp", "../tmp": "tmp",
                "/tmp/run": "tmp/run", "../tmp/run": "tmp/run"},
    "var/lib": {"/tmp/lib": "tmp/lib", "../tmp/lib": "tmp/lib"},
}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def unescape_mount(value):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)

def assert_unmounted(workspace, mountinfo):
    """No mount at or below the staging workspace, including bind mounts."""
    workspace = Path(workspace)
    require(bool(mountinfo.strip()), "mount information unavailable")
    for line in mountinfo.splitlines():
        fields = line.split()
        require(len(fields) >= 10 and "-" in fields, "invalid mount information")
        mount = Path(unescape_mount(fields[4]))
        require(not (mount == workspace or workspace in mount.parents),
                "mounted staging workspace or nested mount refused")

def mount_check(workspace):
    with open("/proc/self/mountinfo", encoding="utf-8") as f:
        assert_unmounted(workspace, f.read())

def open_absolute(path):
    require(path.is_absolute() and path != Path("/") and ".." not in path.parts,
            "absolute dedicated staging directory required")
    require(path.parts[1] not in {"dev", "proc", "sys", "run"}, "live/device path refused")
    fd = os.open("/", DIR)
    try:
        for component in path.parts[1:]:
            next_fd = os.open(component, DIR, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise

def parts(rel):
    p = PurePosixPath(rel)
    require(not p.is_absolute() and bool(p.parts) and ".." not in p.parts, "invalid fixed relative path")
    return p.parts

@contextlib.contextmanager
def directory(root, rel=""):
    fd = os.dup(root)
    try:
        for component in parts(rel) if rel else ():
            next_fd = os.open(component, DIR, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            require(os.fstat(fd).st_dev == os.fstat(root).st_dev, "cross-device directory refused")
        yield fd
    finally:
        os.close(fd)

def split(rel):
    p = parts(rel)
    return "/".join(p[:-1]), p[-1]

def info(root, rel):
    parent, leaf = split(rel)
    try:
        with directory(root, parent) as fd:
            return os.stat(leaf, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None

def link(root, rel):
    parent, leaf = split(rel)
    with directory(root, parent) as fd:
        return os.readlink(leaf, dir_fd=fd)

def regular(root, rel, required=False):
    st = info(root, rel)
    if st is None:
        require(not required, "required stage file missing: " + rel)
        return None
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "non-regular/shared stage file refused: " + rel)
    return st

def read_regular(root, rel, limit=1 << 20, prefix_only=False):
    expected = regular(root, rel, True)
    parent, leaf = split(rel)
    with directory(root, parent) as fd:
        child = os.open(leaf, FILE, dir_fd=fd)
        with os.fdopen(child, "rb") as f:
            current = os.fstat(f.fileno())
            require((current.st_dev,current.st_ino)==(expected.st_dev,expected.st_ino)
                    and stat.S_ISREG(current.st_mode) and current.st_nlink==1, "stage file changed")
            value = f.read(limit if prefix_only else limit+1)
            require(prefix_only or len(value) <= limit, "stage metadata unexpectedly large")
            return value

def list_dir(root, rel):
    try:
        with directory(root, rel) as fd:
            return set(os.listdir(fd))
    except FileNotFoundError:
        return None

def canonical(root, rel):
    # Buildroot may link these *known* volatile parents in the rootfs. Resolve
    # only exact in-image forms, and open the resulting directories no-follow.
    for prefix, targets in ALIASES.items():
        if rel.startswith(prefix + "/"):
            st = info(root, prefix)
            if st is not None and stat.S_ISLNK(st.st_mode):
                target = link(root, prefix)
                require(target in targets, "unknown rootfs volatile alias refused: " + prefix)
                return targets[target] + rel[len(prefix):]
    return rel

def base_equal(root, factory, rel, required):
    a,b = info(root, rel), info(factory, rel)
    if a is None or b is None:
        require(not required and a is None and b is None, "missing pristine base template: " + rel)
        return
    if stat.S_ISLNK(a.st_mode) or stat.S_ISLNK(b.st_mode):
        require(rel not in {"etc/passwd","etc/shadow","etc/group","etc/gshadow"}, "base auth must be regular: "+rel)
        require(stat.S_ISLNK(a.st_mode) and stat.S_ISLNK(b.st_mode)
                and link(root, rel) == link(factory, rel), "base template differs: " + rel)
        return
    require(read_regular(root, rel)==read_regular(factory, rel), "base template differs: " + rel)

def require_elf(root, rel):
    header = read_regular(root, rel, 20, prefix_only=True)
    require(len(header)==20 and header[:6]==b"\x7fELF\x02\x01" and header[18:20]==b"\xf3\x00",
            "expected riscv64 ELF package: " + rel)

# Current common package metadata. Additional first-boot source may be
# staged separately, but enrollment inputs never belong to either package.
COMMON_PACKAGE_FILES = {"bez-gateway", "xray", "README.md", "LICENSE.xray", "acceptance.sh",
                        "protected-metadata.sha256"}
PACKAGE_SOURCE_FILES = {"firstboot-enroll-lib.sh", "firstboot-enroll.sh",
                        "protected-metadata.sh", "stock-firstboot-guard-lib.sh"}

def digest_regular(root, rel, limit=128*1024*1024):
    import hashlib
    expected = regular(root, rel, True)
    require(0 < expected.st_size <= limit, "invalid staged executable size")
    parent, leaf = split(rel)
    signature = lambda st: (st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    digest = hashlib.sha256()
    remaining = expected.st_size
    with directory(root, parent) as fd:
        child = os.open(leaf, FILE, dir_fd=fd)
        with os.fdopen(child, "rb") as stream:
            require(signature(os.fstat(stream.fileno())) == signature(expected), "stage file changed")
            while remaining:
                chunk = stream.read(min(remaining, 64*1024))
                require(bool(chunk), "staged executable truncated")
                digest.update(chunk)
                remaining -= len(chunk)
            require(not stream.read(1) and signature(os.fstat(stream.fileno())) == signature(expected)
                    and signature(regular(root, rel, True)) == signature(expected), "stage file changed")
    return digest.hexdigest().encode("ascii") + b"\n"


def verify_package_members(root, rel, names):
    for name in names:
        st = regular(root, rel + "/" + name, True)
        if name == "acceptance.sh":
            require(stat.S_IMODE(st.st_mode) == 0o755, "invalid acceptance executable mode")
        elif name == "LICENSE.xray":
            require(stat.S_IMODE(st.st_mode) == 0o644, "invalid package license mode")
        elif name == "protected-metadata.sha256":
            require(stat.S_IMODE(st.st_mode) == 0o644, "invalid metadata pin mode")
            pin = read_regular(root, rel + "/" + name, 65)
            require(pin == digest_regular(root, rel + "/bez-gateway"), "invalid staged metadata pin")
        elif name in {"protected-metadata.sh", "stock-firstboot-guard-lib.sh"}:
            require(stat.S_IMODE(st.st_mode) in {0o600,0o644}, "invalid protected source mode")

def verify_target(stage, root, boot, factory):
    require(json.loads(read_regular(stage,"stage.json",4096))==MANIFEST,"unknown staging manifest")
    for name, marker in (("S01fs",b"/dev/mmcblk0p1 /boot"),
                         ("S50sshd",b"ssh-keygen -A"),("S95nanokvm",b"> /device_key")):
        require(marker in read_regular(root,"etc/init.d/"+name), "unknown NanoKVM firmware script: " + name)
    require(bool(os.listdir(boot)), "boot partition extraction is empty")
    require(not list_dir(stage,"datafs"), "donor data partition must not be copied")
    require(not list_dir(root,"boot") and not list_dir(root,"data"),
            "nested boot/data content refused; stage bootfs separately")
    for rel in BASE_REQUIRED:
        base_equal(root,factory,rel,True)
    for rel in BASE_OPTIONAL:
        base_equal(root,factory,rel,False)
    package = "opt/bezvpn-package"
    home = HOMES[0]
    package_names=list_dir(root,package)
    home_names=list_dir(root,home)
    require(package_names is not None or home_names is not None, "verified gateway package or installed home required")
    if package_names is not None:
        require(not(package_names-(COMMON_PACKAGE_FILES|PACKAGE_SOURCE_FILES)),"unknown package content")
        if package_names & {"protected-metadata.sh", "stock-firstboot-guard-lib.sh"}:
            require("protected-metadata.sha256" in package_names, "protected helper requires staged native pin")
        verify_package_members(root,package,package_names)
        require_elf(root,package+"/bez-gateway")
        require_elf(root,package+"/xray")
    archive="root/bezvpn-nanokvm-0.1.1"
    archived=list_dir(root,archive)
    if archived is not None:
        require(not(archived-COMMON_PACKAGE_FILES),"unknown original package content")
        verify_package_members(root,archive,archived)
    if home_names is not None:
        require_elf(root,home+"/bez-gateway")
        require_elf(root,home+"/xray")
        require(b"/opt/bezvpn/bez-keeper run" in read_regular(root,home+"/service"),"unknown gateway service")
        st = info(root,home+"/bez-keeper")
        require(st is not None and stat.S_ISLNK(st.st_mode)
                and link(root,home+"/bez-keeper")=="bez-gateway","unknown gateway keeper link")

@dataclass(frozen=True)
class Action:
    scope: str
    rel: str
    kind: str
    signature: tuple

def signature(st):
    return (st.st_dev,st.st_ino,stat.S_IFMT(st.st_mode),st.st_nlink)

def plan(root,boot):
    actions={}
    def add(scope,rel,kind="file"):
        fd = root if scope=="rootfs" else boot
        rel = canonical(fd,rel) if scope=="rootfs" else rel
        s = info(fd,rel)
        if s is None:
            return
        if kind=="file":
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"unsafe generated file: "+rel)
        elif kind=="link":
            require(stat.S_ISLNK(s.st_mode) and link(fd,rel)=="/opt/bezvpn/service","unknown activation link")
        else:
            require(stat.S_ISDIR(s.st_mode),"unknown generated directory: "+rel)
        actions[(scope,rel)]=Action(scope,rel,kind,signature(s))
    for home in HOMES:
        names=list_dir(root,home)
        if names is None:
            continue
        require(not(names-APP-APP_STATE),"unknown gateway state in "+home)
        for name in sorted(names&APP):
            rel=home+"/"+name
            if name=="bez-keeper":
                st=info(root,rel)
                require(st is not None and stat.S_ISLNK(st.st_mode) and link(root,rel)=="bez-gateway","unknown gateway keeper link")
            else:
                regular(root,rel,True)
        for name in sorted(names&APP_STATE):
            add("rootfs",home+"/"+name)
        if home!=HOMES[0] and not(names-APP_STATE):
            add("rootfs",home,"directory")
    # Keep an immutable package and admin public templates. Never remove an
    # unknown private identity just because of a broad filename wildcard.
    ssh=list_dir(root,"root/.ssh") or set()
    allowed={n for n in ssh if n.endswith(".pub") or n.endswith(".example") or n.endswith(".template")}
    require(not(ssh-SSH_STATE-allowed-{"authorized_keys","authorized_keys2"}),"unknown root SSH state")
    for name in sorted(ssh-SSH_STATE):
        regular(root,"root/.ssh/"+name,True)
    for name in sorted(ssh&SSH_STATE):
        add("rootfs","root/.ssh/"+name)
    host=list_dir(root,"etc/ssh") or set()
    require(not({n for n in host if n.startswith("ssh_host_")}-HOST_STATE),"unknown SSH host key")
    for name in sorted(host&HOST_STATE):
        add("rootfs","etc/ssh/"+name)
    require(not list_dir(root,"etc/dropbear"),"unverified Dropbear state; not this OpenSSH contract")
    for folder, verified, templates in (
        ("etc/nanokvm-reverse-ssh",REVERSE,{"tunnel.conf.example","known_hosts.example"}),
        ("etc/bezvpn-enroll",ENROLL,set()),
    ):
        names=list_dir(root,folder)
        if names is None:
            continue
        require(not(names-verified-templates),"unknown or locked per-device state: "+folder)
        for name in sorted(names&templates):
            regular(root,folder+"/"+name,True)
        for name in sorted(names&verified):
            add("rootfs",folder+"/"+name)
        if not(names-verified):
            add("rootfs",folder,"directory")
    taildir=canonical(root,"var/lib/tailscale/tailscaled.state").rsplit("/",1)[0]
    require(not ((list_dir(root,taildir) or set())-{"tailscaled.state"}),"unknown Tailscale state")
    # TLS custom key locations and user data are outside this verified source
    # list. Refuse common unverified key locations instead of deleting them.
    for rel in ("etc/kvm/server.key","server.key","tmp/server/server.key","kvmapp/server/server.key"):
        require(info(root,rel) is None,"unverified device TLS key location")
    for rel in ROOT_STATE:
        add("rootfs",rel)
    for rel in BOOT_STATE:
        add("bootfs",rel)
    add("rootfs","etc/init.d/S99bezvpn","link")
    # No directory removal until all exact children have been unlinked.
    return sorted(actions.values(),key=lambda a:(a.kind=="directory",a.scope,a.rel))

def recheck(action,fd):
    current=info(fd,action.rel)
    require(current is not None and signature(current)==action.signature,"staging target changed: "+action.rel)

def apply(actions,root,boot):
    # Complete preflight before any mutation; no backup copies of credentials.
    for action in actions:
        recheck(action,root if action.scope=="rootfs" else boot)
    for action in actions:
        fd=root if action.scope=="rootfs" else boot
        parent,leaf=split(action.rel)
        with directory(fd,parent) as pfd:
            current=os.stat(leaf,dir_fd=pfd,follow_symlinks=False)
            expected=action.signature
            if action.kind=="directory":
                require((current.st_dev,current.st_ino,stat.S_IFMT(current.st_mode))==expected[:3],"directory changed")
                os.rmdir(leaf,dir_fd=pfd)
            else:
                require(signature(current)==expected,"staging target changed")
                if action.kind=="link":
                    require(os.readlink(leaf,dir_fd=pfd)=="/opt/bezvpn/service","activation link changed")
                os.unlink(leaf,dir_fd=pfd)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace",required=True,type=Path)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--apply",action="store_true",help="unlink exact planned generated files in offline stage")
    mode.add_argument("--check",action="store_true",help="exit nonzero if known generated state remains")
    args=parser.parse_args()
    applied=False
    try:
        workspace=args.workspace
        mount_check(workspace)
        stage=open_absolute(workspace)
        with contextlib.ExitStack() as stack:
            stack.callback(os.close,stage)
            require(Path(os.readlink("/proc/self/fd/"+str(stage)))==workspace,"staging directory moved")
            root=stack.enter_context(directory(stage,"rootfs"))
            boot=stack.enter_context(directory(stage,"bootfs"))
            factory=stack.enter_context(directory(stage,"factory"))
            verify_target(stage,root,boot,factory)
            actions=plan(root,boot)
            for item in actions:
                print(item.scope+"/"+item.rel)
            if args.apply:
                mount_check(workspace)
                require(Path(os.readlink("/proc/self/fd/"+str(stage)))==workspace,"staging directory moved")
                applied=True
                apply(actions,root,boot)
                require(not plan(root,boot),"known generated state remains")
            known_clean=args.apply or not actions
            installed=any(list_dir(root,home) is not None for home in HOMES)
            print(json.dumps({"mode":"apply" if args.apply else "check" if args.check else "dry-run",
                              "planned":len(actions),"known_paths_clean":known_clean,
                              "layout":"installed-home-not-firstboot-ready" if installed else "package-only-not-enrolled",
                              "whole_image_certified":False},sort_keys=True))
            return 2 if args.check and actions else 0
    except (OSError,ValueError,TypeError,json.JSONDecodeError) as error:
        # Fixed path names only; never output contents, hashes or credentials.
        message=str(error) if isinstance(error,ValueError) and not isinstance(error,json.JSONDecodeError) else "unavailable or unsafe staging path/manifest"
        print("REFUSED: "+message+("; partial staging changes possible; discard/re-extract" if applied else ""),file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
