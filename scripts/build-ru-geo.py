#!/usr/bin/env python3
"""Build the RU-only geo assets the "everything except Russia" client profile needs.

The upstream Xray databases are large: the full geoip.dat is about 23 MiB and
the full geosite.dat about 2.3 MiB, and Xray keeps a large part of the parsed
geoip set in memory. A Russian client only needs the Russian part, so this
script slices the country entries out of the upstream containers and writes a
pair that is roughly 370 KiB in total.

The upstream files are protobuf messages:

    GeoIPList   { repeated GeoIP   entry = 1; }
    GeoSiteList { repeated GeoSite site  = 1; }

and every entry starts with its country code, so the RU entries can be found
without a protobuf schema and rewritten into a new container.

The same slice is written a second time as two sing-box rule sets in the
source format (plain JSON). sing-box 1.12 removed the legacy geosite/geoip
rule fields and 1.13 dropped them outright, so a sing-box client expresses
the Russian exception as a rule set instead of a geo code, and the source
format is used because it needs no sing-box compiler on the build host.

Set BEZ_RU_GEO_ENGINE to the absolute path of a reviewed bez-plan binary to
use the Rust transformation. Explicit native failures do not fall back;
downloads, destination writes and validators remain in this adapter.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

GEOIP_URLS = [
    "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
    "https://cdn.jsdelivr.net/gh/v2fly/geoip@release/geoip.dat",
]
GEOSITE_URLS = [
    "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
    "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@release/dlc.dat",
]

GEOIP_CODES = ("RU", "PRIVATE")
GEOSITE_CODES = ("CATEGORY-RU",)


def read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    value = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7


def iter_fields(buf: bytes):
    pos = 0
    size = len(buf)
    while pos < size:
        key, pos = read_varint(buf, pos)
        field, wire = key >> 3, key & 0x07
        if wire == 0:
            value, pos = read_varint(buf, pos)
            yield field, wire, value
        elif wire == 1:
            pos += 8
            yield field, wire, None
        elif wire == 2:
            length, pos = read_varint(buf, pos)
            yield field, wire, buf[pos:pos + length]
            pos += length
        elif wire == 5:
            pos += 4
            yield field, wire, None
        else:
            raise ValueError(f"unsupported wire type {wire}")


def entry_code(entry: bytes) -> str | None:
    for field, wire, payload in iter_fields(entry):
        if field == 1 and wire == 2:
            return payload.decode("utf-8", "replace")
    return None


def encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def extract(data: bytes, wanted: set[str]) -> bytes:
    kept = []
    for field, wire, payload in iter_fields(data):
        if field != 1 or wire != 2 or payload is None:
            continue
        code = entry_code(payload)
        if code and code.upper() in wanted:
            kept.append(payload)
    if not kept:
        raise ValueError(f"no entries for {sorted(wanted)}")
    out = bytearray()
    for payload in kept:
        out += encode_varint((1 << 3) | 2) + encode_varint(len(payload)) + payload
    return bytes(out)


def domain_entries(entry: bytes) -> list[tuple[int, str]]:
    """Parse one geosite entry into its (type, value) domain list.

    A geosite domain carries a type: 0 is a plain substring, 1 a regular
    expression, 2 a domain suffix and 3 an exact host.
    """
    entries: list[tuple[int, str]] = []
    for field, wire, payload in iter_fields(entry):
        if field != 2 or wire != 2 or payload is None:
            continue
        domain_type = None
        value = None
        for sub_field, sub_wire, sub_payload in iter_fields(payload):
            if sub_field == 1 and sub_wire == 0:
                domain_type = sub_payload
            elif sub_field == 2 and sub_wire == 2:
                value = sub_payload.decode("utf-8", "replace")
        if not value:
            continue
        entries.append((domain_type, value))
    return entries


def domain_rules(entry: bytes) -> list[str]:
    """Turn one geosite entry into Xray domain rules.

    Only the suffix and the exact host are safe to inline into a
    configuration, so keyword and regexp entries are reported and skipped
    instead of being embedded blindly.
    """
    rules: list[str] = []
    skipped = 0
    for domain_type, value in domain_entries(entry):
        if domain_type == 2:
            rules.append(f"domain:{value}")
        elif domain_type == 3:
            rules.append(f"full:{value}")
        else:
            skipped += 1
    if skipped:
        print(f"skipped {skipped} keyword/regexp entries", file=sys.stderr)
    return rules


def singbox_domain_rules(entry: bytes) -> dict[str, list[str]]:
    """Turn one geosite entry into the fields of a sing-box source rule set.

    The v2fly domain types map onto sing-box as follows: a plain substring
    becomes a domain keyword, a domain suffix a domain suffix and an exact
    host a domain. A regular expression is skipped, because a source rule set
    has no regexp field and the existing Xray path skips them too.
    """
    buckets: dict[str, list[str]] = {"domain": [], "domain_suffix": [], "domain_keyword": []}
    for domain_type, value in domain_entries(entry):
        if domain_type == 0:
            buckets["domain_keyword"].append(value)
        elif domain_type == 2:
            buckets["domain_suffix"].append(value)
        elif domain_type == 3:
            buckets["domain"].append(value)
    return buckets


def cidr_text(address: bytes, prefix: int) -> str:
    """Render one address range of the geoip container as a CIDR string."""
    if len(address) == 4:
        return "{}.{}.{}.{}/{}".format(address[0], address[1], address[2], address[3], prefix)
    if len(address) == 16:
        return "{}/{}".format(ipaddress.ip_address(address).compressed, prefix)
    raise ValueError(f"unexpected address length: {len(address)}")


def singbox_ip_cidrs(geoip: bytes, code: str) -> list[str]:
    """Collect the address ranges of one country entry of the geoip container.

    Every range is stored as a message with the raw address bytes and the
    prefix length, so the CIDR string is rebuilt from those two fields. Only
    the country ranges are taken: the private ranges are already matched by
    sing-box's own ip_is_private field.
    """
    for field, wire, payload in iter_fields(geoip):
        if field != 1 or wire != 2 or payload is None:
            continue
        if (entry_code(payload) or "").upper() != code:
            continue
        cidrs: list[str] = []
        for cidr_field, cidr_wire, cidr_payload in iter_fields(payload):
            if cidr_field != 2 or cidr_wire != 2 or cidr_payload is None:
                continue
            address = None
            prefix = 0
            for sub_field, sub_wire, sub_payload in iter_fields(cidr_payload):
                if sub_field == 1 and sub_wire == 2:
                    address = sub_payload
                elif sub_field == 2 and sub_wire == 0:
                    prefix = sub_payload
            if address is None:
                continue
            cidrs.append(cidr_text(address, prefix))
        return cidrs
    return []


def download(urls: list[str], target: str, proxy: str | None) -> None:
    # The configured proxy is preferred, but a broken proxy must not stop the
    # daily build while the sources are reachable directly (Dec 2026 outage).
    routes = [proxy, None] if proxy else [None]
    for route in routes:
        label = "via proxy" if route else "direct"
        for url in urls:
            request = urllib.request.Request(url, headers={"User-Agent": "vpn-panel-ru-geo/1.0"})
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": route, "https": route}) if route else urllib.request.ProxyHandler({})
            )
            try:
                with opener.open(request, timeout=120) as response:
                    body = response.read()
            except (urllib.error.URLError, OSError) as error:
                print(f"download failed {label} for {url}: {error}", file=sys.stderr)
                continue
            if len(body) < 1000:
                print(f"downloaded file {label} from {url} is too small: {len(body)}", file=sys.stderr)
                continue
            with open(target, "wb") as handle:
                handle.write(body)
            print(f"downloaded {len(body)} bytes {label} from {url}")
            return
    raise SystemExit("no usable source for the geo databases")


def validate(out_dir: str, xray: str) -> None:
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "in", "protocol": "http", "listen": "127.0.0.1", "port": 29199}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "proxy", "protocol": "freedom"}],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
                {"type": "field", "domain": ["geosite:category-ru"], "outboundTag": "direct"},
                {"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"},
            ],
        },
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
        json.dump(config, handle)
        config_path = handle.name
    try:
        environment = dict(os.environ, XRAY_LOCATION_ASSET=out_dir)
        result = subprocess.run(
            [xray, "run", "-test", "-config", config_path],
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            raise SystemExit(f"xray rejected the RU-only geo pair:\n{result.stdout}\n{result.stderr}")
    finally:
        os.unlink(config_path)


def validate_singbox_sets(out_dir: str) -> None:
    """Check that the written rule sets are usable sing-box source rule sets.

    A sing-box client that cannot parse a rule set refuses the whole
    configuration, so a broken file would turn a working profile into one
    that does not load at all. The check is deliberately simple: the source
    format is plain JSON with a version and a non-empty rule list.
    """
    for name in ("singbox-ru-domains.json", "singbox-ru-ips.json"):
        path = os.path.join(out_dir, name)
        with open(path, "r", encoding="utf-8") as handle:
            parsed = json.load(handle)
        if not isinstance(parsed, dict) or parsed.get("version") != 3:
            raise SystemExit(f"{name} is not a version 3 sing-box source rule set")
        rules = parsed.get("rules")
        if not isinstance(rules, list) or not rules:
            raise SystemExit(f"{name} carries no rules")
        for rule in rules:
            if not isinstance(rule, dict) or not any(isinstance(value, list) and value for value in rule.values()):
                raise SystemExit(f"{name} carries an empty rule")


def derived_assets(geoip_raw, geosite_raw):
    with open(geoip_raw, "rb") as handle:
        geoip = extract(handle.read(), set(GEOIP_CODES))
    with open(geosite_raw, "rb") as handle:
        geosite = extract(handle.read(), set(GEOSITE_CODES))
    rules: list[str] = []
    buckets: dict[str, list[str]] = {"domain": [], "domain_suffix": [], "domain_keyword": []}
    for payload in (body for field, wire, body in iter_fields(geosite) if field == 1 and wire == 2):
        rules.extend(domain_rules(payload))
        for name, values in singbox_domain_rules(payload).items():
            buckets[name].extend(values)
    if not rules:
        raise SystemExit("the RU geosite entry carries no usable domain rules")
    cidrs = singbox_ip_cidrs(geoip, "RU")
    if not cidrs:
        raise SystemExit("the RU geoip entry carries no usable address ranges")
    return geoip, geosite, rules, buckets, cidrs


def rust_assets(engine, geoip_raw, geosite_raw, work):
    if not os.path.isabs(engine):
        raise SystemExit("RU geo Rust engine requires an absolute path")
    # Python's ipaddress changed the spelling of IPv4-mapped IPv6 across runtimes.
    mapped = "dotted" if "." in ipaddress.IPv6Address("::ffff:192.0.2.1").compressed else "hex"
    with tempfile.TemporaryDirectory(prefix="native.", dir=work) as staging:
        try:
            result = subprocess.run(
                [engine, "ru-geo-build", geoip_raw, geosite_raw, staging, mapped],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120, check=True,
            )
            data = json.loads(result.stdout)
            rules, buckets, cidrs, skipped = (data[key] for key in ("domains", "buckets", "cidrs", "skipped"))
            if not isinstance(buckets, dict) or set(buckets) != {"domain", "domain_suffix", "domain_keyword"}:
                raise ValueError("invalid native domain buckets")
            if not rules or not cidrs or any(
                not isinstance(items, list) or not all(isinstance(item, str) for item in items)
                for items in (rules, cidrs, *buckets.values())
            ) or not isinstance(skipped, list) or any(type(count) is not int or count < 0 for count in skipped):
                raise ValueError("invalid native routing metadata")
            with open(os.path.join(staging, "geoip.dat"), "rb") as handle:
                geoip = handle.read()
            with open(os.path.join(staging, "geosite.dat"), "rb") as handle:
                geosite = handle.read()
            if not geoip or not geosite:
                raise ValueError("invalid staged native databases")
        except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
            raise SystemExit("RU geo Rust engine failed; no assets were published") from None
    for count in skipped:
        if count:
            print(f"skipped {count} keyword/regexp entries", file=sys.stderr)
    return geoip, geosite, rules, buckets, cidrs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="/etc/vpn-panel/xray-geo-ru")
    parser.add_argument("--proxy", default=os.environ.get("RU_GEO_DOWNLOAD_PROXY", ""))
    parser.add_argument("--xray", default=os.environ.get("XRAY_BIN", "/usr/local/bin/xray"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    work = tempfile.mkdtemp(prefix="ru-geo.")
    try:
        geoip_raw = os.path.join(work, "geoip.dat")
        geosite_raw = os.path.join(work, "geosite.dat")
        download(GEOIP_URLS, geoip_raw, args.proxy or None)
        download(GEOSITE_URLS, geosite_raw, args.proxy or None)

        engine = os.environ.get("BEZ_RU_GEO_ENGINE")
        if engine is None:
            assets = derived_assets(geoip_raw, geosite_raw)
        else:
            assets = rust_assets(engine, geoip_raw, geosite_raw, work)
        geoip, geosite, rules, singbox_domain_buckets, singbox_cidrs = assets
        domains = json.dumps({"built_at": "", "domains": rules}, ensure_ascii=False)

        out_dir = args.out
        if args.dry_run:
            out_dir = os.path.join(work, "out")
        os.makedirs(out_dir, exist_ok=True)
        for name, body in (("geoip.dat", geoip), ("geosite.dat", geosite)):
            path = os.path.join(out_dir, name)
            staging = path + ".pending"
            with open(staging, "wb") as handle:
                handle.write(body)
            os.replace(staging, path)
            digest = hashlib.sha256(body).hexdigest()
            print(f"{name}: {len(body)} bytes sha256={digest[:16]}")
        domains_path = os.path.join(out_dir, "ru-domains.json")
        domains_staging = domains_path + ".pending"
        with open(domains_staging, "w", encoding="utf-8") as handle:
            handle.write(domains)
        os.replace(domains_staging, domains_path)
        print(f"ru-domains.json: {len(rules)} domain rules")

        # A sing-box client has no geosite/geoip rule fields any more, so the
        # same Russian list is written as rule sets in the source format: one
        # JSON object with a version and one rule that carries the domains,
        # and one that carries the Russian address ranges. The source format
        # is used because it is read straight from the panel's own public URL
        # and needs no sing-box compiler here.
        singbox_domains = {
            "version": 3,
            "rules": [{name: singbox_domain_buckets[name] for name in ("domain", "domain_suffix", "domain_keyword")}],
        }
        singbox_ips = {"version": 3, "rules": [{"ip_cidr": singbox_cidrs}]}
        for name, payload in (
            ("singbox-ru-domains.json", json.dumps(singbox_domains, ensure_ascii=False)),
            ("singbox-ru-ips.json", json.dumps(singbox_ips, ensure_ascii=False)),
        ):
            path = os.path.join(out_dir, name)
            staging = path + ".pending"
            with open(staging, "w", encoding="utf-8") as handle:
                handle.write(payload)
            os.replace(staging, path)
        print(
            "singbox-ru-domains.json: "
            f"{len(singbox_domain_buckets['domain'])} exact hosts, "
            f"{len(singbox_domain_buckets['domain_suffix'])} suffixes, "
            f"{len(singbox_domain_buckets['domain_keyword'])} keywords"
        )
        print(f"singbox-ru-ips.json: {len(singbox_cidrs)} address ranges")

        with open(os.path.join(out_dir, "build-info.txt"), "w", encoding="utf-8") as handle:
            handle.write(f"built_at={os.popen('date -u +%Y-%m-%dT%H:%M:%SZ').read().strip()}\n")
            handle.write(f"geoip_sha256={hashlib.sha256(geoip).hexdigest()}\n")
            handle.write(f"geosite_sha256={hashlib.sha256(geosite).hexdigest()}\n")

        validate(out_dir, args.xray)
        print("xray accepted the RU-only geo pair")
        validate_singbox_sets(out_dir)
        print("the sing-box rule sets are valid source rule sets")
        if args.dry_run:
            print("dry run: nothing was written to", args.out)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
