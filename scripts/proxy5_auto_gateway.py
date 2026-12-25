#!/usr/bin/env python3
"""Loopback SOCKS5 gateway selecting verified VPS and non-RU Proxy5 exits by geography.

The VPN client is encrypted to the regional Xray ingress; this service only
handles its post-decryption TCP egress. Private destinations are denied;
Smart routing decisions for Russian domains belong to the upstream Xray.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import logging
import math
import os
import tempfile
import re
import select
import socket
import socketserver
import subprocess
import threading
import time
import urllib.request

REGISTRY = "http://127.0.0.1:18102/pool.json"
PROBE = "https://www.cloudflare.com/cdn-cgi/trace"
MAX_SOURCE_AGE = 3 * 86400
MAX_ENTRY_AGE = 8 * 86400
MAX_VERIFIED_AGE = 30 * 60
SOCKS_PORT = 21180
HEALTH_PORT = 21181
MAX_CLIENTS = 96
MAX_CHOICES = 5
ACTIVE_RECHECK_COUNT = 5
RELAY_BUFFER_SIZE = 65536
RELAY_IDLE_TIMEOUT = 120
RELAY_WRITE_TIMEOUT = 30
COUNTRIES = frozenset("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split())


class ProbeResult:
    __slots__ = ("ok", "latency_ms", "country", "exit_ip")

    def __init__(self, ok: bool, latency_ms: float | None, country: str | None, exit_ip: str | None) -> None:
        self.ok = ok
        self.latency_ms = latency_ms
        self.country = country
        self.exit_ip = exit_ip


def eligible(pool: dict, now: float | None = None, country: str = "US") -> list[tuple[str, int]]:
    """Fail closed on unknown/stale records; never trust catalog country alone."""
    now = time.time() if now is None else now
    synced = pool.get("last_sync_at")
    if not isinstance(synced, (int, float)) or isinstance(synced, bool):
        return []
    if synced > now + 300 or now - synced > MAX_SOURCE_AGE:
        return []
    candidates: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for item in pool.get("addresses", []):
        if not isinstance(item, dict) or item.get("present") is not True:
            continue
        if item.get("country") != country or item.get("protocol") != "http":
            continue
        last_seen = item.get("last_seen")
        port = item.get("port")
        host = item.get("ip")
        if (isinstance(last_seen, bool) or not isinstance(last_seen, (int, float))
            or last_seen > synced + 300 or synced - last_seen > MAX_ENTRY_AGE
            or isinstance(port, bool) or not isinstance(port, int)
            or port < 1 or port > 65535 or not isinstance(host, str)):
            continue
        try:
            if not ipaddress.ip_address(host).is_global:
                continue
        except ValueError:
            continue
        address = (host, port)
        if address not in seen:
            candidates.append(address)
            seen.add(address)
    return candidates


def destination_allowed(host: str, *, allow_ru_domains: bool = False) -> bool:
    """Deny local destinations; optionally permit Russian domains for full VPN."""
    name = host.lower().rstrip(".")
    if not name or len(name) > 253 or re.search(r"[^a-z0-9.:-]", name):
        return False
    if (name == "localhost" or name.endswith((".localhost", ".local", ".internal", ".onion"))
            or (not allow_ru_domains and name.endswith((".ru", ".xn--p1ai")))):
        return False
    try:
        return ipaddress.ip_address(name).is_global
    except ValueError:
        return all(label and not label.startswith("-") and not label.endswith("-")
                   for label in name.split("."))


def probe_us_result(address: tuple[str, int]) -> ProbeResult:
    host, port = address
    try:
        result = subprocess.run(
            ["curl", "-fsS", "--noproxy", "", "--proxy", f"http://{host}:{port}",
             "--connect-timeout", "3", "--max-time", "8",
             "-w", "\\nproxy5_latency_ms=%{time_total}\\n", PROBE],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode != 0:
            return ProbeResult(False, None, None, None)
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        # A catalog US label is NOT enough: several catalog US proxies really exit FI.
        latency_raw = fields.get("proxy5_latency_ms")
        latency_ms = None
        if latency_raw:
            value = float(latency_raw)
            latency_ms = value * 1000
        country = fields.get("loc")
        exit_ip = fields.get("ip")
        return ProbeResult(country == "US" and bool(exit_ip), latency_ms, country, exit_ip)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return ProbeResult(False, None, None, None)


def probe_us(address: tuple[str, int]) -> bool:
    """Compatibility wrapper used by older health-check callers and tests."""
    return probe_us_result(address).ok


def response_header(sock: socket.socket) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 8192:
        chunk = sock.recv(1024)
        if not chunk:
            break
        buf += chunk
    return buf


class PoolState:
    def __init__(self, *, sample_size: int = 24) -> None:
        self.sample_size = sample_size
        self._lock = threading.RLock()
        self.verified: list[tuple[str, int]] = []
        self._scores: dict[tuple[str, int], dict[str, object]] = {}
        self._eligible: set[tuple[str, int]] = set()
        self._round_checked: set[tuple[str, int]] = set()
        self.last_verification = 0.0
        self.last_error = "not_checked"
        self.cursor = 0
        self.failed: set[tuple[str, int]] = set()

    @staticmethod
    def _stability(score: dict[str, object]) -> float:
        successes = int(score.get("successes", 0))
        failures = int(score.get("failures", 0))
        attempts = successes + failures
        return successes / attempts if attempts else 0.0

    def _ranked_locked(self, now: float | None = None) -> list[tuple[str, int]]:
        now = time.time() if now is None else now
        ranked: list[tuple[str, int]] = []
        for address, score in self._scores.items():
            if address not in self._eligible and self._eligible:
                continue
            last_success = float(score.get("last_success", 0.0))
            if last_success <= 0 or now - last_success > MAX_VERIFIED_AGE:
                continue
            if score.get("country") != "US":
                continue
            ranked.append(address)
        if not ranked and not self._scores:
            ranked = list(self.verified)

        def rank_key(address: tuple[str, int]) -> tuple[float, float, int, tuple[str, int]]:
            score = self._scores.get(address)
            if not score:
                return (0.0, float("inf"), 0, address)
            latency = score.get("ewma_ms")
            return (
                -self._stability(score),
                float(latency) if isinstance(latency, (int, float)) else float("inf"),
                -int(score.get("successes", 0)),
                address,
            )

        return sorted(ranked, key=rank_key)

    def record_probe(
        self,
        address: tuple[str, int],
        *,
        ok: bool,
        latency_ms: float | None,
        country: str | None,
        now: float | None = None,
    ) -> None:
        now = time.time() if now is None else now
        with self._lock:
            score = self._scores.setdefault(address, {
                "successes": 0, "failures": 0, "ewma_ms": None,
                "last_checked": 0.0, "last_success": 0.0,
                "country": None, "consecutive_failures": 0,
            })
            score["last_checked"] = now
            if ok and country == "US":
                self.failed.discard(address)
                score["successes"] = int(score["successes"]) + 1
                score["consecutive_failures"] = 0
                score["country"] = country
                score["last_success"] = now
                if latency_ms is not None:
                    previous = score.get("ewma_ms")
                    score["ewma_ms"] = latency_ms if not isinstance(previous, (int, float)) else previous * 0.7 + latency_ms * 0.3
                self.last_verification = now
            else:
                score["failures"] = int(score["failures"]) + 1
                score["consecutive_failures"] = int(score["consecutive_failures"]) + 1
                if country:
                    score["country"] = country
            self.verified = self._ranked_locked(now)

    def _probe_sample_locked(self, candidates: list[tuple[str, int]]) -> list[tuple[str, int]]:
        if not candidates:
            return []
        unseen = [address for address in candidates if address not in self._round_checked]
        if not unseen:
            self._round_checked.clear()
            unseen = list(candidates)
        offset = self.cursor % len(unseen)
        self.cursor += self.sample_size
        discovery = (unseen[offset:] + unseen[:offset])[:self.sample_size]
        active = self._ranked_locked()[:ACTIVE_RECHECK_COUNT]
        sample = list(dict.fromkeys(active + discovery))
        self._round_checked.update(discovery)
        return sample

    def refresh(self) -> int:
        try:
            with urllib.request.urlopen(REGISTRY, timeout=5) as resp:
                snapshot = json.load(resp)
            candidates = eligible(snapshot)
            if not candidates:
                raise ValueError("no fresh US HTTP proxies in registry")
            with self._lock:
                self._eligible = set(candidates)
                self._scores = {addr: score for addr, score in self._scores.items() if addr in self._eligible}
                sample = self._probe_sample_locked(candidates)
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                checked = list(pool.map(probe_us_result, sample))
            for address, result in zip(sample, checked):
                self.record_probe(address, ok=result.ok, latency_ms=result.latency_ms, country=result.country)
            with self._lock:
                self.verified = self._ranked_locked()
                self.last_error = "" if self.verified else "no_verified_us_exits"
            logging.info("proxy5 refreshed: candidates=%s probed=%s verified=%s",
                         len(candidates), len(sample), len(self.verified))
            return len(self.verified)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            with self._lock:
                self.last_error = type(exc).__name__
            logging.warning("proxy5 refresh unavailable: %s", type(exc).__name__)
            return 0

    def choices(self) -> list[tuple[str, int]]:
        with self._lock:
            if time.time() - self.last_verification > MAX_VERIFIED_AGE:
                return []
            alive = [x for x in self._ranked_locked() if x not in self.failed]
            if not alive and not self._scores:
                alive = [x for x in self.verified if x not in self.failed]
            if not alive:
                return []
            return alive[:MAX_CHOICES]

    def mark_failed(self, address: tuple[str, int]) -> None:
        with self._lock:
            self.failed.add(address)
            score = self._scores.get(address)
            if score:
                score["failures"] = int(score["failures"]) + 1
                score["consecutive_failures"] = int(score["consecutive_failures"]) + 1
            self.verified = self._ranked_locked()

    def health(self) -> dict:
        with self._lock:
            recent = time.time() - self.last_verification < MAX_VERIFIED_AGE
            alive = [x for x in self._ranked_locked() if x not in self.failed] if recent else []
            if not alive and not self._scores and recent:
                alive = [x for x in self.verified if x not in self.failed]
            best = self._scores.get(alive[0]) if alive and self._scores else None
            return {"ready": bool(alive), "verified_us_exits": len(alive),
                    "eligible_candidates": len(self._eligible),
                    "checked_candidates": len(self._scores),
                    "best": {"ip": alive[0][0], "port": alive[0][1],
                             "latency_ms": round(float(best["ewma_ms"]), 1),
                             "stability": round(self._stability(best), 3)} if best and best.get("ewma_ms") is not None else None,
                    "last_verified_seconds_ago": round(time.time() - self.last_verification)
                    if self.last_verification else None, "error": self.last_error}


def non_ru_candidates(snapshot: dict) -> list[dict]:
    countries = {item.get("country") for item in snapshot.get("addresses", []) if isinstance(item, dict)}
    countries = sorted(x for x in countries if isinstance(x, str) and x in COUNTRIES and x != "RU")
    candidates = []
    for country in countries:
        for host, port in eligible(snapshot, country=country):
            candidates.append({"id": f"proxy5:{host}:{port}", "type": "proxy5", "country": country, "host": host, "port": port})
    return sorted(candidates, key=lambda item: item["id"])


def load_vps(path: str | None) -> list[dict]:
    if not path:
        return []
    with open(path, encoding="utf-8") as source:
        data = json.load(source)
    if not isinstance(data, dict) or not isinstance(data.get("candidates"), list):
        raise ValueError("invalid VPS config")
    if len(data["candidates"]) > 32:
        raise ValueError("too many VPS candidates")
    candidates, seen = [], set()
    for item in data["candidates"]:
        if not isinstance(item, dict):
            raise ValueError("invalid VPS candidate")
        ident, country, host, port = (item.get(k) for k in ("id", "country", "socksHost", "socksPort"))
        if (not isinstance(ident, str) or not ident or ident.startswith("proxy5:") or ident in seen
                or country not in ("US", "DE", "FI") or host not in ("127.0.0.1", "::1")
                or isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
            raise ValueError("invalid VPS candidate")
        tier = item.get("failoverTier")
        if tier is not None and (type(tier) is not int or not 0 <= tier <= 3):
            raise ValueError("invalid VPS failover tier")
        seen.add(ident)
        candidate = {"id": ident, "type": "vps", "country": country, "host": host, "port": port}
        if tier is not None:
            candidate["failoverTier"] = tier
        candidates.append(candidate)
    return candidates


def failover_tier(candidate: dict) -> int:
    """Legacy compatibility helper; active GeoState receives tiers from Rust."""
    explicit = candidate.get("failoverTier")
    if explicit is not None:
        return explicit
    ident = candidate["id"]
    if candidate["type"] == "proxy5" or ident == "to-fi-ssh-via-us":
        return 3
    if ident.endswith("-tailnet"):
        return 1
    if ident in ("to-de-httpupgrade", "to-us-cdn2", "to-fi-hysteria2", "to-us-hysteria2"):
        return 0
    # Existing unspecified candidates keep their previous neutral selection.
    return 2 if ident.startswith("to-") else 0


def probe_candidate(candidate: dict) -> ProbeResult:
    host, port = candidate["host"], candidate["port"]
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    option = "--socks5-hostname" if candidate["type"] == "vps" else "--proxy"
    if candidate["type"] == "proxy5":
        address = "http://" + address
    try:
        result = subprocess.run(["curl", "-fsS", "--noproxy", "", option, address,
                                 "--connect-timeout", "3", "--max-time", "8",
                                 "-w", "\nproxy5_latency_ms=%{time_total}\n", PROBE],
                                capture_output=True, text=True, timeout=10)
        if result.returncode:
            return ProbeResult(False, None, None, None)
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        country, ip = fields.get("loc"), fields.get("ip")
        latency = float(fields["proxy5_latency_ms"]) * 1000
        valid = bool(country in COUNTRIES and country != "RU"
                     and ip and ipaddress.ip_address(ip).is_global and 0 <= latency < 60000)
        return ProbeResult(valid, latency if valid else None, country, ip)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        return ProbeResult(False, None, None, None)



def finite_nonnegative(value) -> bool:
    """Accept only finite JSON numbers, never bools or numeric strings."""
    if type(value) not in (int, float) or value < 0:
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def native_geo_cache_health(engine, candidates, data, now, *, compact_ids=False):
    """Send only score fields for already admitted IDs, never addresses or metadata."""
    if not os.path.isabs(engine):
        return None

    def number(value):
        if value is None:
            return None
        return value if finite_nonnegative(value) else False

    ids = {ident: str(index) if compact_ids else ident for index, ident in enumerate(candidates)}
    by_wire = {wire_id: ident for ident, wire_id in ids.items()}
    score_facts = {}
    for ident in candidates:
        item = data["scores"].get(ident)
        if not isinstance(item, dict):
            continue
        history, country, ok = item.get("history"), item.get("country"), item.get("ok")
        score_facts[ids[ident]] = {
            "history": [value if type(value) is int and value in (0, 1) else None for value in history]
            if isinstance(history, list) else None,
            "last_success": number(item.get("last_success")), "last_checked": number(item.get("last_checked", 0)),
            "latency_ms": number(item.get("latency_ms")),
            "country": country if country is None or isinstance(country, str) and country in COUNTRIES else False,
            "ok": ok if type(ok) is bool else None,
        }
    stored_selected = data.get("selected")
    if not isinstance(stored_selected, dict):
        stored_selected = {}
    selected = {group: ids[ident] for group, ident in stored_selected.items()
                if group in ("US", "DE", "FI", "WORLD") and isinstance(ident, str) and ident in candidates}
    try:
        payload = json.dumps({
            "scores": score_facts, "selected": selected, "ids": list(by_wire),
            "countries": sorted(COUNTRIES), "now": now,
        }, allow_nan=False, separators=(",", ":")).encode()
        if len(payload) > 4 * 1024 * 1024:
            return None
        result = subprocess.run([engine, "proxy5-cache-health", "--json"], input=payload,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, check=True)
        if len(result.stdout) > 4 * 1024 * 1024:
            return None
        output = json.loads(result.stdout)
        scores, selected = output["scores"], output["selected"]
        fields = {"history", "last_success", "last_checked", "latency_ms", "country", "ok"}
        if (not isinstance(scores, dict) or not set(scores) <= by_wire.keys()
                or not all(isinstance(item, dict) and set(item) == fields for item in scores.values())
                or not isinstance(selected, dict) or any(
                    group not in ("US", "DE", "FI", "WORLD") or not isinstance(ident, str) or ident not in scores
                    for group, ident in selected.items()
                )):
            return None
        return ({by_wire[ident]: score for ident, score in scores.items()},
                {group: by_wire[ident] for group, ident in selected.items()})
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        return None


def restore_geo_cache(data, now, *, cache_engine=None, compact_ids=False):
    """Admit cached candidates and decode legacy health through a bounded worker."""
    empty = ({}, {}, {}, 0.0)
    if (not isinstance(data, dict) or type(data.get("version")) is not int
            or data["version"] != 1 or not isinstance(data.get("candidates"), list)
            or not isinstance(data.get("scores"), dict)
            or not finite_nonnegative(data.get("updated"))
            or data["updated"] > now):
        return empty
    candidates, duplicates = {}, set()
    for item in data["candidates"]:
        if not isinstance(item, dict):
            continue
        ident, kind, country, host, port = (item.get(key) for key in
                                          ("id", "type", "country", "host", "port"))
        tier = item.get("failoverTier")
        if (not isinstance(ident, str) or not ident or kind not in ("vps", "proxy5")
                or not isinstance(country, str) or country not in COUNTRIES or country == "RU"
                or not isinstance(host, str) or type(port) is not int or not 1 <= port <= 65535
                or (tier is not None and (type(tier) is not int or not 0 <= tier <= 3))):
            continue
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            continue
        if kind == "vps":
            if host not in ("127.0.0.1", "::1") or country not in ("US", "DE", "FI") or ident.startswith("proxy5:"):
                continue
        elif not address.is_global:
            continue
        if ident in candidates or ident in duplicates:
            candidates.pop(ident, None)
            duplicates.add(ident)
            continue
        candidate = {"id": ident, "type": kind, "country": country, "host": host, "port": port}
        if tier is not None:
            candidate["failoverTier"] = tier
        candidates[ident] = candidate
    if cache_engine is not None:
        restored = native_geo_cache_health(cache_engine, candidates, data, now, compact_ids=compact_ids)
        if restored is None:
            return candidates, {}, {}, 0.0
        scores, selected = restored
        return candidates, scores, selected, data["updated"]
    return candidates, {}, {}, 0.0


class GeoState:
    GROUPS = ("US", "DE", "FI", "WORLD")

    def __init__(self, *, state_file: str | None = None, sample_size: int = 24,
                 telegram=None, engine=None, clock=None):
        from geo_gateway_adapter import GeoGatewayAdapter, legacy_state, milliseconds, valid_state
        self.lock = threading.RLock()
        self.failure_event = threading.Event()
        self.telegram, self.clock = telegram, clock or time.time
        self.state_file, self.sample_size = state_file, sample_size
        self.candidates, self.scores, self.selected = {}, {}, {}
        self.cursor, self.updated, self.source_stale = 0, 0.0, True
        self.last_error = "not_checked"
        self.persistence_error = None
        self.refresh_error = None
        restored = None
        engine = engine or os.environ.get("BEZ_AUTOHEAL_ENGINE", "/usr/local/lib/vpn-panel/bez-autoheal")
        if state_file:
            try:
                with open(state_file, encoding="utf-8") as source:
                    # The cache is a bounded local wire record, not a second database.
                    encoded = source.read(4 * 1024 * 1024 + 1)
                if len(encoded.encode()) > 4 * 1024 * 1024:
                    raise ValueError("geographic cache exceeds limit")
                data = json.loads(encoded)
                now = self.clock()
                # The paired Rust worker owns only the old rollback cache's health.
                # A modern geo_core_state remains authoritative exactly as before.
                override = os.environ.get("BEZ_PROXY5_CACHE_ENGINE")
                legacy = isinstance(data, dict) and "geo_core_state" not in data
                cache_engine = (engine if override is None else override) if legacy else None
                self.candidates, scores, selected, updated = restore_geo_cache(
                    data, now, cache_engine=cache_engine, compact_ids=legacy and override is None)
                if not isinstance(data, dict):
                    raise ValueError("invalid geographic cache")
                if "geo_core_state" not in data:
                    restored = legacy_state(self.candidates, scores, selected, updated)
                elif valid_state(data["geo_core_state"]):
                    saved_at = data["geo_core_state"].get("updated_ms")
                    if saved_at is None or saved_at <= milliseconds(now):
                        restored = data["geo_core_state"]
            except (OSError, ValueError, TypeError, KeyError, AttributeError, json.JSONDecodeError):
                pass
        self.planner = GeoGatewayAdapter(engine, state=restored)
        self.planner.set_candidates(self.candidates)
        self._plan("view")

    def _plan(self, operation, observations=()):
        from geo_gateway_adapter import milliseconds, score_projection
        plan = self.planner.plan(operation, milliseconds(self.clock()), self.sample_size, observations)
        if plan is not None:
            self.scores = score_projection(plan["state"])
            self.selected = dict(plan["state"]["selected"])
            self.updated = (plan["state"]["updated_ms"] or 0) / 1000
            self.cursor = plan["state"]["cursor"]
        return plan

    def _view(self, now=None):
        from geo_gateway_adapter import milliseconds
        return self.planner.cached_view(milliseconds(self.clock() if now is None else now))

    def save(self):
        if not self.state_file:
            return
        directory = os.path.dirname(os.path.abspath(self.state_file))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        fd, path = tempfile.mkstemp(prefix=".autoheal-", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                # v1 is a projection for safe rollback; the shared core state is authoritative.
                json.dump({"version": 1, "scores": self.scores, "selected": self.selected,
                           "candidates": list(self.candidates.values()), "updated": self.updated,
                           "geo_core_state": self.planner.state}, output, allow_nan=False)
                output.flush()
                os.fsync(output.fileno())
            os.replace(path, self.state_file)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def set_candidates(self, candidates):
        with self.lock:
            incoming = {item["id"]: dict(item) for item in candidates}
            self.planner.set_candidates(incoming)
            self.candidates = incoming
            self._plan("view")

    def _observation(self, candidate, result, now=None, *, sample_id=None):
        from geo_gateway_adapter import fingerprint, milliseconds, finite
        return {"id": candidate["id"], "fingerprint": fingerprint(candidate),
                "ok": bool(result.ok),
                "country": result.country if isinstance(result.country, str) else None,
                "latency_ms": result.latency_ms if finite(result.latency_ms) else None,
                "observed_at_ms": milliseconds(self.clock() if now is None else now),
                "sample_id": sample_id if sample_id is not None else self.planner.next_sample_id()}

    def _record(self, observations):
        plan = self._plan("record", observations)
        if plan is None or self.planner.error:
            return False
        # A full disk must not discard the accepted in-memory Rust decision.
        try:
            self.save()
        except OSError as exc:
            error = f"{type(exc).__name__}: {exc.errno}"
            if self.persistence_error != error:
                logging.exception("Cannot persist geo gateway state; keeping live scores")
            self.persistence_error = error
        else:
            if self.persistence_error:
                logging.info("Geo gateway state persistence recovered")
            self.persistence_error = None
        return True

    def record(self, ident, result, now=None):
        with self.lock:
            if ident not in self.candidates:
                return False
            return self._record([self._observation(self.candidates[ident], result, now)])

    def _groups(self, now):
        plan = self._view(now)
        if plan is None:
            return {group: {"ready": False, "selected": None, "candidates": []} for group in self.GROUPS}
        denied = self.planner.revoked
        if not denied:
            return plan["groups"]
        return {name: {**group,
                       "ready": group["ready"] and group["selected"] not in denied,
                       "selected": group["selected"] if group["selected"] not in denied else None,
                       "candidates": [{**item, "eligible": False} if item["id"] in denied else item
                                      for item in group["candidates"]]}
                for name, group in plan["groups"].items()}

    def _admitted_candidates(self):
        # Admission can only subtract identities from an existing Rust order.
        return {ident: item for ident, item in self.candidates.items() if ident not in self.planner.revoked} \
            if self.planner.revoked else self.candidates

    def status(self):
        with self.lock:
            now = self.clock()
            plan = self._view(now)
            groups = self._groups(now)
            best = None
            if plan:
                summary = dict(plan["summary"])
                summary["ready"] = groups["US"]["ready"]
                summary["verified_us_exits"] = sum(item["eligible"] for item in groups["US"]["candidates"])
                if summary["last_verified_seconds_ago"] is not None:
                    # Presentation only; Rust's expiry controls admission and staleness.
                    elapsed = now - self.planner.planned_at_ms / 1000
                    summary["last_verified_seconds_ago"] += max(0, round(elapsed))
                if plan["best_id"] and plan["best_id"] not in self.planner.revoked:
                    candidate = self.candidates[plan["best_id"]]
                    entry = next(item for item in groups["US"]["candidates"] if item["id"] == plan["best_id"])
                    best = {"ip": candidate["host"], "port": candidate["port"],
                            "latency_ms": entry["latency_ms"], "stability": entry["stability"]}
            else:
                summary = {"schemaVersion": 1, "mode": "geo-auto", "updatedAt": self.updated or None,
                           "stale": True, "ready": False, "verified_us_exits": 0,
                           "eligible_candidates": len(self.candidates), "checked_candidates": len(self.scores),
                           "last_verified_seconds_ago": None}
            summary["stale"] = summary["stale"] or self.source_stale
            return {**summary, "groups": groups, "best": best, "error": self.last_error,
                    "persistenceError": self.persistence_error, "refreshError": self.refresh_error,
                    "geoEngine": {"engine": "bez-domain", "ready": plan is not None,
                                  "pendingDecision": bool(self.planner.pending or self.planner.revoked),
                                  "blockedCandidates": len(self.planner.revoked),
                                  "error": self.planner.error or (None if plan else "plan_expired")},
                    "telegram": self.telegram.status(self._admitted_candidates(), self.scores if plan else {})
                    if self.telegram else {"enabled": False}}

    def choices(self, group="US", *, host=None):
        with self.lock:
            plan = self._view()
            if plan is None:
                return []
            if self.telegram and host is not None and self.telegram.handles(host):
                return self.telegram.choices(self._admitted_candidates(), self.scores)
            return [self.candidates[ident] for ident in plan["choices"][group] if ident not in self.planner.revoked]

    def mark_failed(self, candidate):
        with self.lock:
            # Bind to the actual attempted endpoint, even if the catalogue changed in flight.
            queued = self.planner.queue_observations([
                self._observation(candidate, ProbeResult(False, None, None, None))])
            if queued:
                self.failure_event.set()
            return queued

    def drain_failures(self):
        """Only the existing refresh owner performs failure-driven planner I/O."""
        with self.lock:
            return self._record([]) if self.planner.pending else True

    def refresh(self, vps_config=None):
        stale = False
        try:
            vps = load_vps(vps_config)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self.last_error, stale = type(exc).__name__, True
            vps = [item for item in self.candidates.values() if item["type"] == "vps"]
        try:
            with urllib.request.urlopen(REGISTRY, timeout=5) as response:
                snapshot = json.load(response)
            synced = snapshot.get("last_sync_at")
            if not isinstance(synced, (int, float)) or isinstance(synced, bool) or not -300 <= self.clock() - synced <= MAX_SOURCE_AGE:
                raise ValueError("stale catalogue")
            proxies = non_ru_candidates(snapshot)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            proxies = [item for item in self.candidates.values() if item["type"] == "proxy5"]
            self.last_error, stale = type(exc).__name__, True
        self.source_stale = stale
        if not stale:
            self.last_error = ""
        self.set_candidates(vps + proxies)
        with self.lock:
            plan = self._plan("sample")
            if plan is None or self.planner.error:
                raise RuntimeError("Geographic Rust sample plan unavailable")
            # Capture identity and ordering before probes start. A late old endpoint
            # result cannot qualify its replacement or overwrite a newer failure.
            attempts = [(dict(self.candidates[ident]), self.planner.next_sample_id()) for ident in plan["probes"]]
        def measure(attempt):
            candidate, sample_id = attempt
            result = probe_candidate(candidate)
            return self._observation(candidate, result, sample_id=sample_id)
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            observations = list(executor.map(measure, attempts))
        with self.lock:
            if not self._record(observations):
                raise RuntimeError("Geographic Rust observation record unavailable")
        self.refresh_telegram(vps_config)
        return sum(group["ready"] for group in self.status()["groups"].values())

    def refresh_telegram(self, vps_config):
        if self.telegram is None:
            return
        from telegram_gateway_adapter import context_signature
        with self.lock:
            plan = self._view()
            if plan is None:
                raise RuntimeError("Geographic Rust admission unavailable")
            candidates = {ident: dict(candidate) for ident, candidate in self._admitted_candidates().items()}
            scores = {ident: dict(score) for ident, score in self.scores.items()}
            ranked = list(plan["telegram_probe_order"])
            tiers = {item["id"]: item["failoverTier"] for item in plan["groups"]["WORLD"]["candidates"]}
        self.telegram.refresh(candidates, scores, ranked, context=context_signature(vps_config), tiers=tiers)

class Gateway(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, addr: tuple[str, int], state: GeoState, group: str = "US") -> None:
        self.state = state
        self.group = group
        self.limiter = threading.BoundedSemaphore(MAX_CLIENTS)
        super().__init__(addr, SocksHandler)


class SocksHandler(socketserver.BaseRequestHandler):
    def recv_exact(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            chunk = self.request.recv(size - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        return data

    def reject(self, code: int = 1) -> None:
        self.request.sendall(b"\x05" + bytes([code]) + b"\x00\x01\x00\x00\x00\x00\x00\x00")

    def handle(self) -> None:
        if not self.server.limiter.acquire(blocking=False):
            return
        try:
            self._handle()
        except (OSError, EOFError, ValueError):
            pass
        finally:
            self.server.limiter.release()

    def _handle(self) -> None:
        self.request.settimeout(10)
        version, nmethods = self.recv_exact(2)
        if version != 5 or nmethods == 0 or nmethods > 16:
            return
        methods = self.recv_exact(nmethods)
        if 0 not in methods:
            self.request.sendall(b"\x05\xff")
            return
        self.request.sendall(b"\x05\x00")
        version, command, _, address_type = self.recv_exact(4)
        if version != 5:
            return
        if command != 1:  # CONNECT only; Proxy5 HTTP cannot carry UDP
            return self.reject(7)
        if address_type == 1:
            host = socket.inet_ntop(socket.AF_INET, self.recv_exact(4))
        elif address_type == 4:
            host = socket.inet_ntop(socket.AF_INET6, self.recv_exact(16))
        elif address_type == 3:
            length = self.recv_exact(1)[0]
            host = self.recv_exact(length).decode("ascii")
        else:
            return self.reject(8)
        port = int.from_bytes(self.recv_exact(2), "big")
        if port == 0 or not destination_allowed(host, allow_ru_domains=isinstance(self.server.state, GeoState)):
            return self.reject(2)
        choices = (self.server.state.choices(self.server.group, host=host)
                   if isinstance(self.server.state, GeoState)
                   else self.server.state.choices(self.server.group))
        for proxy in choices:
            upstream = None
            reply_started = False
            try:
                try:
                    upstream = socket.create_connection((proxy["host"], proxy["port"]), timeout=4)
                except OSError:
                    self.server.state.mark_failed(proxy)
                    continue
                upstream.settimeout(7)
                if proxy["type"] == "vps":
                    upstream.sendall(b"\x05\x01\x00")
                    response = b""
                    while len(response) < 2:
                        part = upstream.recv(2 - len(response))
                        if not part:
                            raise EOFError
                        response += part
                    if response != b"\x05\x00":
                        raise OSError("upstream SOCKS auth")
                    raw_host = host.encode("ascii")
                    upstream.sendall(b"\x05\x01\x00\x03" + bytes([len(raw_host)]) + raw_host + port.to_bytes(2, "big"))
                    def read_exact(size):
                        data = b""
                        while len(data) < size:
                            chunk = upstream.recv(size - len(data))
                            if not chunk:
                                raise EOFError
                            data += chunk
                        return data
                    reply = read_exact(4)
                    if reply[:2] != b"\x05\x00":
                        raise OSError("upstream SOCKS refused")
                    address_size = {1: 4, 4: 16}.get(reply[3])
                    if reply[3] == 3:
                        address_size = read_exact(1)[0]
                    if address_size is None:
                        raise OSError("upstream SOCKS address")
                    read_exact(address_size + 2)
                else:
                    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
                    upstream.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
                    header = response_header(upstream)
                    if not header.startswith(b"HTTP/1.") or b" 200 " not in header.split(b"\r\n", 1)[0]:
                        raise OSError("upstream CONNECT refused")
                # A partially written success reply already starts the tunnel.
                reply_started = True
                self.request.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                self.relay(upstream)
                return
            except (OSError, ValueError, EOFError):
                if reply_started:
                    # Application bytes cannot be replayed on another tunnel.
                    return
                # CONNECT and relay failures can be specific to the target;
                # only an independent probe can establish proxy health.
                pass
            finally:
                if upstream:
                    upstream.close()
        self.reject(4)

    def relay(self, upstream: socket.socket) -> None:
        """Bound backpressure in each direction without blocking the other."""
        sockets = (self.request, upstream)
        peers = {self.request: upstream, upstream: self.request}
        pending = {sock: bytearray() for sock in sockets}
        reading, write_closed = set(sockets), set()
        write_progress = {}
        last_activity = time.monotonic()
        for sock in sockets:
            sock.setblocking(False)
        while True:
            # Forward EOF only after all preceding bytes reached the peer.
            for source in sockets:
                target = peers[source]
                if source not in reading and not pending[target] and target not in write_closed:
                    target.shutdown(socket.SHUT_WR)
                    write_closed.add(target)
            if not reading and not any(pending.values()):
                return
            now = time.monotonic()
            remaining = RELAY_IDLE_TIMEOUT - (now - last_activity)
            for target, progress in write_progress.items():
                if pending[target]:
                    remaining = min(remaining, RELAY_WRITE_TIMEOUT - (now - progress))
            if remaining <= 0:
                return
            readers = [sock for sock in reading if len(pending[peers[sock]]) < RELAY_BUFFER_SIZE]
            writers = [sock for sock in sockets if pending[sock]]
            readable, writable, failed = select.select(readers, writers, list(sockets), remaining)
            if failed or not (readable or writable):
                return
            for target in writable:
                try:
                    sent = target.send(pending[target])
                except BlockingIOError:
                    continue
                if sent == 0:
                    return
                del pending[target][:sent]
                last_activity = time.monotonic()
                if pending[target]:
                    write_progress[target] = last_activity
                else:
                    write_progress.pop(target, None)
            for source in readable:
                target = peers[source]
                try:
                    data = source.recv(RELAY_BUFFER_SIZE - len(pending[target]))
                except BlockingIOError:
                    continue
                if not data:
                    reading.remove(source)
                    continue
                last_activity = time.monotonic()
                if not pending[target]:
                    write_progress[target] = last_activity
                pending[target].extend(data)


def notify_watchdog() -> None:
    """Report a completed refresh to systemd, not merely a listening socket."""
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return
    if address.startswith("@"):
        address = "\0" + address[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1)
            sock.connect(address)
            sock.sendall(b"WATCHDOG=1")
    except OSError:
        logging.exception("Could not notify systemd watchdog")


def refresh_forever(state: GeoState, vps_config: str | None = None) -> None:
    next_refresh = time.monotonic() + 30
    drain_allowed = True
    while True:
        state.failure_event.wait(max(0, next_refresh - time.monotonic()))
        state.failure_event.clear()
        if drain_allowed:
            try:
                # Coalesce failed connects before slow catalogue/probe I/O. This
                # is not a completed refresh and must never feed the watchdog.
                drain_allowed = state.drain_failures()
            except Exception:
                logging.exception("Geo gateway failure drain failed; retrying on periodic refresh")
                drain_allowed = False
        if time.monotonic() < next_refresh:
            continue
        try:
            state.refresh(vps_config)
        except Exception as exc:
            # Do not silently abandon the worker while listeners remain alive.
            # A persistent failure or a wedged refresh withholds the watchdog
            # heartbeat, so systemd eventually replaces the whole process.
            state.refresh_error = type(exc).__name__
            logging.exception("Geo gateway refresh failed; retrying")
        else:
            state.refresh_error = None
            notify_watchdog()
        finally:
            # Failure events do not accelerate network probes or starve their
            # existing cadence. An unavailable engine is retried by this owner.
            next_refresh = time.monotonic() + 30
            drain_allowed = True


def run(state: GeoState, vps_config: str | None = None) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    class Health(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in ("/health", "/status"):
                self.send_error(404)
                return
            status = state.status()
            body = json.dumps(status).encode()
            self.send_response(200 if self.path == "/status" or status["ready"] else 503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    health = ThreadingHTTPServer(("127.0.0.1", HEALTH_PORT), Health)
    threading.Thread(target=health.serve_forever, daemon=True).start()
    notify_watchdog()
    threading.Thread(target=refresh_forever, args=(state, vps_config), daemon=True).start()
    servers, started = [], []
    try:
        for group, port in (("US", 21180), ("WORLD", 21182), ("DE", 21184), ("FI", 21186)):
            servers.append(Gateway(("127.0.0.1", port), state, group))
        for server in servers[1:]:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            started.append(server)
        servers[0].serve_forever()
    finally:
        for server in started:
            server.shutdown()
        for server in servers:
            server.server_close()
        health.shutdown()
        health.server_close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="test registry + actual US exits, no listener")
    parser.add_argument("--sample-size", type=int, default=24)
    parser.add_argument("--vps-config")
    parser.add_argument("--state-file")
    parser.add_argument("--autoheal-engine", default=os.environ.get("BEZ_AUTOHEAL_ENGINE", "/usr/local/lib/vpn-panel/bez-autoheal"),
                        help="absolute path to the shared Rust bez engine")
    parser.add_argument("--telegram-catalog", help="canonical Telegram lane JSON address catalog")
    args = parser.parse_args()
    if not 1 <= args.sample_size <= 64:
        parser.error("--sample-size must be 1..64")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    state_file = args.state_file or (None if args.check else "/var/lib/vpn-panel-autoheal/state.json")
    telegram = None
    if args.telegram_catalog:
        from telegram_gateway_adapter import TelegramGatewayAdapter
        telegram = TelegramGatewayAdapter(args.autoheal_engine, args.telegram_catalog)
    state = GeoState(sample_size=args.sample_size, state_file=state_file, telegram=telegram, engine=args.autoheal_engine)
    state.refresh(args.vps_config)
    if args.check:
        print(json.dumps(state.status()))
        raise SystemExit(0 if state.status()["ready"] else 1)
    run(state, args.vps_config)


if __name__ == "__main__":
    main()
