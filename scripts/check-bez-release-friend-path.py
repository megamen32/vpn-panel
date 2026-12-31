#!/usr/bin/env python3
"""One-shot release acceptance. Never emit account data or installer output."""
import email.message
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

ARTIFACTS = {
    "macos-x64": (".pkg", "f92331f75caf33f0356461e7528353ace46b6bfc8a1a4710c074047d08beb57b"),
}


def account_ok(value, expected_hash):
    token = value.get("configToken")
    return isinstance(token, str) and hashlib.sha256(token.encode()).hexdigest() == expected_hash


def checks(root, author, token_hash):
    required = ("native-client.json", "state", "exit-country.json", "following.json")
    account, state, country, following = (
        (root / name).read_text(encoding="utf-8") if (root / name).is_file() else ""
        for name in required
    )
    choice = json.loads(following or "{}")
    return {
        "no-invitation-problem": not (root / "invitation-problem").exists(),
        "subscription": account_ok(json.loads(account or "{}"), token_hash),
        "mode": "mode=all" in state.splitlines(),
        "country": json.loads(country or "{}").get("profiles", {}).get("all") == "us",
        "author": choice.get("author", {}).get("id", "").replace("-", "") == author.replace("-", ""),
        "author-rules": choice.get("active") is True and choice.get("policy") is not None
        and choice.get("error") is None,
    }


def download(link, platform, work):
    extension, expected_digest = ARTIFACTS[platform]
    with urllib.request.urlopen(link + "/download/" + platform, timeout=100) as response:
        header = email.message.Message()
        header["Content-Disposition"] = response.headers["Content-Disposition"]
        name = header.get_filename()
        if not name or Path(name).name != name or not name.endswith(extension):
            raise ValueError("unexpected filename")
        package = work / name
        digest = hashlib.sha256()
        with package.open("wb") as target:
            for chunk in iter(lambda: response.read(1024 * 1024), b""):
                digest.update(chunk)
                target.write(chunk)
    if digest.hexdigest() != expected_digest:
        raise ValueError("published digest mismatch")
    return package


def main(platform):
    stage = "input"
    try:
        link = os.environ.pop("BEZ_TEST_LINK").rstrip("/")
        author = os.environ.pop("BEZ_TEST_AUTHOR")
        token_hash = os.environ.pop("BEZ_TEST_TOKEN_HASH")
        url = urllib.parse.urlsplit(link)
        if url.scheme != "https" or not re.fullmatch(r"/join/[^/]+", url.path) or not author or not token_hash:
            raise ValueError("missing test input")
        stage = "console user"
        if Path("/dev/console").stat().st_uid != os.getuid() or os.getuid() < 500:
            raise ValueError("no eligible runner console user")
        root = Path.home() / "Library/Application Support/BezVPN"
        stage = "clean machine"
        if root.exists():
            raise ValueError("pre-existing install")
        with tempfile.TemporaryDirectory() as temp:
            stage = "download and published digest"
            package = download(link, platform, Path(temp))
            print("published v1.6.1 SHA-256: match", flush=True)
            stage = "desktop installer"
            installer = [
                "/usr/bin/sudo", "-n", "/usr/sbin/installer", "-pkg", str(package), "-target", "/",
            ]
            subprocess.run(installer, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=True, timeout=220)
            print("desktop installer: exit 0", flush=True)
            stage = "installed state"
            for _ in range(25):
                result = checks(root, author, token_hash)
                if all(result.values()):
                    break
                time.sleep(2)
            for name, passed in result.items():
                print(name + ": " + ("pass" if passed else "fail"))
            return 0 if all(result.values()) else 1
    except Exception as exc:
        # The exception text may include the invitation or the state directory.
        print(f"{stage}: failed ({type(exc).__name__})")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
