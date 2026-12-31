
"""Offline staging-only overlay. No device I/O, network, server, or auth."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import stat
import tempfile

@dataclass(frozen=True)
class VendorPin:
    tag: str
    commit: str
    image_sha256: str
    favicon_sha256: str

PIN = VendorPin(
    "v1.4.3",
    "3b2ba7c0c1214f44da9d328f90bbdd025fac0413",
    "b03f3be9b556dd68c6175b90ae80abd04f256922580f66186befffa399c47f71",
    "0eb81193d3767d11a55a141f65069691483485554466a22a31fc460939d5c3f9",
)
LICENSE_SHA256 = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
ASSET_NAMES = ("overlay.js", "logo.svg", "LICENSE-Sipeed.txt")
OWN = Path(__file__).parent
TITLE_FROM, TITLE_TO = b"<title>NanoKVM</title>", b"<title>BezVPN</title>"
ICON_FROM, ICON_TO = b'href="/sipeed.ico"', b'href="/bezvpn/logo.svg"'
MARKER = b'<script defer src="/bezvpn/overlay.js" data-bezvpn></script>'
END_HEAD = b"</head>"
FILE_PATTERN = re.compile(r"assets/[A-Za-z0-9][A-Za-z0-9._-]*")
HASH_PATTERN = re.compile(r"[0-9a-f]{64}")
MAX_INDEX = 131072
MAX_ASSET = 64 * 1024 * 1024
MAX_FILES = 512

class Refused(ValueError):
    """Fixed diagnostic only; never quote file contents or untrusted paths."""

def require(condition, reason):
    if not condition:
        raise Refused(reason)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def directory(path: Path):
    require(stat.S_ISDIR(path.lstat().st_mode), "non-directory or symbolic link")

def read_regular(path: Path, limit: int, *, digest_only=False):
    """Require one ordinary file; reject symlink or change during observation."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        before = os.fstat(file.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "not an ordinary file")
        require(0 <= before.st_size <= limit, "file exceeds reviewed size bound")
        if digest_only:
            hashed = hashlib.sha256()
            count = 0
            while chunk := file.read(65536):
                count += len(chunk)
                require(count <= limit, "file exceeds reviewed size bound")
                hashed.update(chunk)
            value = hashed.hexdigest()
        else:
            value = file.read(limit + 1)
            count = len(value)
            require(count <= limit, "file exceeds reviewed size bound")
        after = os.fstat(file.fileno())
        actual = path.lstat()
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        require(count == before.st_size and identity(before) == identity(after) == identity(actual),
                "file changed while being checked")
        return value, before

def exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False

class StockIndex(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.root = 0
        self.modules = []
        self.refs = set()
        self.icons = []
        self.valid = True

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if len(values) != len(attrs):
            self.valid = False
        if tag == "div" and values.get("id") == "root":
            self.root += 1
        elif tag == "script":
            src = values.get("src")
            if values.get("type") != "module" or not src or not src.startswith("/assets/"):
                self.valid = False
                return
            self.modules.append(src)
            self.refs.add(src[1:])
        elif tag == "link":
            href = values.get("href")
            if values.get("rel") == "icon":
                self.icons.append(href)
            if values.get("rel") in ("stylesheet", "modulepreload"):
                if not href or not href.startswith("/assets/"):
                    self.valid = False
                    return
                self.refs.add(href[1:])

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

def stock_references(stock):
    require(stock.count(TITLE_FROM) == 1 and stock.count(ICON_FROM) == 1
            and stock.count(END_HEAD) == 1 and MARKER not in stock
            and TITLE_TO not in stock and ICON_TO not in stock,
            "stock index differs from reviewed vendor anchors")
    parser = StockIndex()
    parser.feed(stock.decode("utf-8"))
    parser.close()
    require(parser.valid and parser.root == 1 and len(parser.modules) == 1
            and parser.icons == ["/sipeed.ico"]
            and all(FILE_PATTERN.fullmatch(ref) for ref in parser.refs),
            "stock bundle references differ from reviewed vendor anchors")
    return parser.refs

def patch(stock):
    stock_references(stock)
    return (stock.replace(TITLE_FROM, TITLE_TO, 1)
                 .replace(ICON_FROM, ICON_TO, 1)
                 .replace(END_HEAD, MARKER + END_HEAD, 1))

def recover_index(current, expected):
    if sha(current) == expected:
        return current
    require(current.count(TITLE_TO) == 1 and current.count(ICON_TO) == 1
            and current.count(MARKER + END_HEAD) == 1, "index is neither stock nor our overlay")
    stock = (current.replace(TITLE_TO, TITLE_FROM, 1)
                    .replace(ICON_TO, ICON_FROM, 1)
                    .replace(MARKER + END_HEAD, END_HEAD, 1))
    require(sha(stock) == expected and patch(stock) == current,
            "index is neither stock nor our overlay")
    return stock

def checked_manifest(manifest, pin):
    require(isinstance(manifest, dict) and set(manifest) ==
            {"vendor_tag", "source_commit", "factory_image_sha256", "files"},
            "unrecognized stock manifest")
    require((manifest["vendor_tag"], manifest["source_commit"], manifest["factory_image_sha256"])
            == (pin.tag, pin.commit, pin.image_sha256), "unreviewed vendor release")
    hashes = manifest["files"]
    require(isinstance(hashes, dict) and 3 <= len(hashes) <= MAX_FILES
            and all(isinstance(name, str) and
                    (name in ("index.html", "sipeed.ico") or FILE_PATTERN.fullmatch(name))
                    and isinstance(value, str) and HASH_PATTERN.fullmatch(value)
                    for name, value in hashes.items()),
            "unrecognized stock asset manifest")
    require("index.html" in hashes and hashes.get("sipeed.ico") == pin.favicon_sha256,
            "stock index or pinned vendor icon missing")
    return hashes

def included_assets():
    items = {name: read_regular(OWN / name, MAX_INDEX)[0] for name in ASSET_NAMES}
    require(sha(items["LICENSE-Sipeed.txt"]) == LICENSE_SHA256,
            "vendor GPL license bytes differ")
    return items

def staged_replace(path, old, updated, info):
    if old == updated:
        return
    fd, temporary = tempfile.mkstemp(prefix=".bezvpn-index-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            current = os.fstat(file.fileno())
            if (current.st_uid, current.st_gid) != (info.st_uid, info.st_gid):
                os.fchown(file.fileno(), info.st_uid, info.st_gid)
            os.fchmod(file.fileno(), stat.S_IMODE(info.st_mode))
            file.write(updated)
            file.flush()
            os.fsync(file.fileno())
        observed, current = read_regular(path, MAX_INDEX)
        require(observed == old and (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino),
                "index changed before write")
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def owned_create(path, data):
    if exists(path):
        present, attributes = read_regular(path, MAX_INDEX)
        require(present == data and stat.S_IMODE(attributes.st_mode) == 0o644,
                "destination not our overlay")
        return
    fd, temporary = tempfile.mkstemp(prefix=".bezvpn-asset-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            os.fchmod(file.fileno(), 0o644)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        # Atomic create without overwriting an unrelated existing file.
        os.link(temporary, path, follow_symlinks=False)
    finally:
        os.unlink(temporary)

def overlay(root, manifest, *, action, pin=PIN):
    """Operate only on the caller's exclusive offline staging directory."""
    require(action in ("apply", "restore"), "unknown overlay operation")
    root = Path(root)
    require(not root.is_symlink() and root.absolute() != Path("/"), "not a staging directory")
    try:
        directory(root)
        directory(root / "assets")
        hashes = checked_manifest(manifest, pin)
        current, info = read_regular(root / "index.html", MAX_INDEX)
        stock = recover_index(current, hashes["index.html"])
        refs = stock_references(stock)
        require(refs <= hashes.keys(), "referenced bundle absent from stock manifest")
        actual = {"assets/" + item.name for item in (root / "assets").iterdir()}
        require(actual == set(hashes) - {"index.html", "sipeed.ico"},
                "stock bundle inventory differs")
        for name, expected in hashes.items():
            if name == "index.html":
                continue
            observed, _ = read_regular(root / name, MAX_ASSET, digest_only=True)
            require(observed == expected, "stock asset digest differs")
        items = included_assets()
        dest = root / "bezvpn"
        if exists(dest):
            directory(dest)
            for name, data in items.items():
                target = dest / name
                if exists(target):
                    present, attributes = read_regular(target, MAX_INDEX)
                    require(present == data and stat.S_IMODE(attributes.st_mode) == 0o644,
                            "destination not our overlay")
        # No writes before all stock and existing-destination checks complete.
        if action == "apply":
            if not exists(dest):
                dest.mkdir(mode=0o755)
            for name, data in items.items():
                owned_create(dest / name, data)
            staged_replace(root / "index.html", current, patch(stock), info)
        else:
            staged_replace(root / "index.html", current, stock, info)
            for name, data in items.items():
                target = dest / name
                if exists(target):
                    present, attributes = read_regular(target, MAX_INDEX)
                    require(present == data and stat.S_IMODE(attributes.st_mode) == 0o644,
                            "destination changed before restore")
                    target.unlink()
            # Leave directory and independent panel files untouched.
    except (OSError, UnicodeError) as error:
        raise Refused("staging read/write or format unavailable") from error

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("apply", "restore"))
    parser.add_argument("--web-root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    try:
        raw, _ = read_regular(args.manifest, MAX_INDEX)
        manifest = json.loads(raw)
        overlay(args.web_root, manifest, action=args.action)
    except (Refused, OSError, UnicodeError, json.JSONDecodeError):
        parser.exit(1, "Refused: stock identity or staging safety not verified.\n")
    print("BezVPN branding overlay " + args.action + " verified.")

if __name__ == "__main__":
    main()
