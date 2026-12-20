"""Pure store-manifest and receipt contract for the disposable HAOS guest."""

import re
import struct
from urllib.parse import urlsplit

PUBLIC_IMAGE = "ghcr.io/megamen32/vpn-panel-haos-smart-edge"
LAB_IMAGE = "registry.bezvpn.test/vpn-panel-haos-smart-edge"


def store_config(source, version):
    versions = re.findall(r'^version:\s*"([^"]+)"\s*$', source, re.M)
    images = re.findall(r"^image:[^\n]*", source, re.M)
    if versions != [version] or images not in ([], [f'image: "{PUBLIC_IMAGE}"']):
        raise ValueError("unexpected source version or image")
    image = f'image: "{LAB_IMAGE}"'
    return source.replace(images[0], image, 1) if images else source.rstrip() + "\n" + image + "\n"


def sandbox_options(config):
    active = config["options"]
    overrides = {"edge_ipv4": "10.0.2.15", "smartdns_sync_url": "http://127.0.0.1:1/lab-only",
                 "ai_route_enabled": False, "telegram_tproxy_enabled": False,
                 "direct_dns_host": "10.0.2.2", "direct_dns_port": 15353, "fallback_dns_enabled": False}
    return {**config, "options": {**active, **{k: v for k, v in overrides.items() if k in active}}}


def app_container_name(slug):
    """Supervisor 2026.12 uses app_* for fresh (and migrated) containers."""
    if not re.fullmatch(r"[a-z0-9_]+", slug):
        raise ValueError("invalid Supervisor app slug")
    return "app_" + slug


def fixture_dns_answer(query):
    """Respond only to example.com's A question with a TEST-NET-2 address."""
    question = bytes.fromhex("076578616d706c6503636f6d0000010001")
    if len(query) < 12 + len(question):
        return None
    txn, flags, questions, _, _, _ = struct.unpack_from("!6H", query)
    carried = query[12:12 + len(question)]
    if flags & 0xF800 or questions != 1 or carried.lower() != question:
        return None
    header = struct.pack("!6H", txn, 0x8080 | (flags & 0x0100), 1, 1, 0, 0)
    return header + carried + bytes.fromhex("c00c00010001000000140004c633641b")


def smart_git_route(method, target):
    url = urlsplit(target)
    allowed = (
        ("GET", "/store/.git/info/refs", "service=git-upload-pack"),
        ("POST", "/store/.git/git-upload-pack", ""),
    )
    if not (url.scheme or url.netloc or url.fragment) and (method, url.path, url.query) in allowed:
        return url.path, url.query
    return None


def serial_start_pattern(key):
    return rf"(?:^|[\r\n])__HAOS_BEGIN_{re.escape(key)}[\r\n]+"


def serial_result_pattern(key):
    return rf"(?:^|[\r\n])__HAOS_{re.escape(key)}_(\d+)[\r\n]"


def supervisor_current(info):
    version = info.get("version")
    return (info.get("healthy") is True and info.get("update_available") is False
            and isinstance(version, str) and bool(version) and version == info.get("version_latest"))


def check_transition(before, after, expected_revision, observed_revision, before_dns, after_dns):
    checks = [
        (before.get("version") == "0.1.40", "no exact baseline"),
        (after.get("version") == "0.1.41", "unexpected upgraded version"),
        (before.get("state") == after.get("state") == "started", "app not running"),
        (re.fullmatch(r"[a-f0-9]{40}", expected_revision) and expected_revision == observed_revision,
         "unexpected source revision"),
        (before_dns is True and after_dns is True, "DNS smoke failed"),
        (before.get("options", {}).get("dns_port") == after.get("options", {}).get("dns_port") == 1053,
         "DNS port not preserved"),
    ]
    failed = [message for ok, message in checks if not ok]
    if failed:
        raise ValueError("; ".join(failed))
