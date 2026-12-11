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
    """One policy for every VPS: verified public, same-VPS Tailnet, other transport."""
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


class GeoState:
    GROUPS = ("US", "DE", "FI", "WORLD")

    def __init__(self, *, state_file: str | None = None, sample_size: int = 24):
        self.lock = threading.RLock()
        self.state_file, self.sample_size = state_file, sample_size
        self.candidates, self.scores, self.selected = {}, {}, {}
        self.cursor, self.updated, self.source_stale = 0, 0.0, True
        self.last_error = "not_checked"
        if state_file:
            try:
                with open(state_file, encoding="utf-8") as source:
                    data = json.load(source)
                if (isinstance(data, dict) and data.get("version") == 1
                        and isinstance(data.get("scores"), dict) and isinstance(data.get("selected"), dict)
                        and isinstance(data.get("candidates", []), list)):
                    self.scores = data.get("scores", {})
                    self.selected = data.get("selected", {})
                    self.candidates = {item["id"]: item for item in data.get("candidates", [])}
                    self.updated = float(data.get("updated", 0))
            except (OSError, ValueError, TypeError, KeyError, AttributeError, json.JSONDecodeError):
                pass

    def save(self):
        if not self.state_file:
            return
        directory = os.path.dirname(os.path.abspath(self.state_file))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        fd, path = tempfile.mkstemp(prefix=".autoheal-", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                json.dump({"version": 1, "scores": self.scores, "selected": self.selected,
                           "candidates": list(self.candidates.values()), "updated": self.updated}, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(path, self.state_file)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def set_candidates(self, candidates):
        with self.lock:
            incoming = {item["id"]: item for item in candidates}
            self.scores = {key: value for key, value in self.scores.items()
                           if key in incoming and self.candidates.get(key) == incoming[key]}
            self.candidates = incoming

    def record(self, ident, result, now=None):
        now = time.time() if now is None else now
        with self.lock:
            if ident not in self.candidates:
                return
            score = self.scores.setdefault(ident, {"history": [], "last_success": 0, "latency_ms": None, "country": None, "ok": False})
            ok = bool(result.ok and isinstance(result.country, str) and result.country in COUNTRIES
                      and result.country != "RU" and isinstance(result.latency_ms, (int, float))
                      and math.isfinite(result.latency_ms) and result.latency_ms >= 0)
            score["history"] = (score.get("history", []) + [1 if ok else 0])[-20:]
            score["ok"], score["last_checked"] = ok, now
            if result.country:
                score["country"] = result.country
            if ok:
                old = score.get("latency_ms")
                score["latency_ms"] = result.latency_ms if old is None or result.latency_ms is None else old * 0.7 + result.latency_ms * 0.3
                score["last_success"] = now
            self.updated = now
            self._groups(now)
            self.save()

    def _groups(self, now):
        groups = {}
        for group in self.GROUPS:
            entries = []
            for ident, candidate in sorted(self.candidates.items()):
                score = self.scores.get(ident, {})
                country, history = score.get("country"), score.get("history", [])
                stability = sum(history) / len(history) if history else 0.0
                fresh = 0 <= now - score.get("last_success", 0) <= MAX_VERIFIED_AGE
                ok = bool(score.get("ok") and fresh and country and country not in ("RU", "XX", "ZZ") and (group == "WORLD" or country == group))
                if group != "WORLD" and (country or candidate["country"]) != group:
                    continue
                entries.append({"id": ident, "type": candidate["type"], "country": country,
                                "latency_ms": score.get("latency_ms"), "stability": round(stability, 3),
                                "failoverTier": failover_tier(candidate),
                                "last_success": score.get("last_success") or None, "eligible": ok})
            available = [item for item in entries if item["eligible"] and item["latency_ms"] is not None]
            def cost(item):
                return item["latency_ms"] + 500 * (1 - item["stability"])
            available.sort(key=lambda item: (item["failoverTier"], cost(item), item["id"]))
            best = available[0] if available else None
            current = next((item for item in available if item["id"] == self.selected.get(group)), None)
            if (current and best and current["failoverTier"] == best["failoverTier"]
                    and cost(current) <= cost(best) * 1.15 + 10):
                best = current
            self.selected[group] = best["id"] if best else None
            groups[group] = {"ready": bool(best), "selected": self.selected[group], "candidates": entries}
        return groups

    def status(self):
        with self.lock:
            now = time.time()
            groups = self._groups(now)
            us = groups["US"]
            chosen = next((item for item in us["candidates"] if item["id"] == us["selected"]), None)
            best = None
            if chosen:
                candidate = self.candidates[chosen["id"]]
                best = {"ip": candidate["host"], "port": candidate["port"], "latency_ms": chosen["latency_ms"], "stability": chosen["stability"]}
            last = max((score.get("last_success", 0) for score in self.scores.values()), default=0)
            return {"schemaVersion": 1, "mode": "geo-auto", "updatedAt": self.updated or None,
                    "stale": self.source_stale or not last or now - last > MAX_VERIFIED_AGE, "groups": groups,
                    "ready": us["ready"], "verified_us_exits": sum(item["eligible"] for item in us["candidates"]),
                    "eligible_candidates": len(self.candidates), "checked_candidates": len(self.scores), "best": best,
                    "last_verified_seconds_ago": round(now - last) if last else None, "error": self.last_error}

    def choices(self, group="US"):
        with self.lock:
            selected = self._groups(time.time())[group]["selected"]
            if not selected:
                return []
            entries = self._groups(time.time())[group]["candidates"]
            reserves = sorted((item for item in entries if item["eligible"] and item["id"] != selected),
                              key=lambda item: (item["failoverTier"],
                                                item["latency_ms"] + 500 * (1 - item["stability"]), item["id"]))
            return [self.candidates[ident] for ident in [selected] + [item["id"] for item in reserves[:MAX_CHOICES - 1]]]

    def mark_failed(self, candidate):
        self.record(candidate["id"], ProbeResult(False, None, None, None))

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
            if not isinstance(synced, (int, float)) or isinstance(synced, bool) or not -300 <= time.time() - synced <= MAX_SOURCE_AGE:
                raise ValueError("stale catalogue")
            proxies = non_ru_candidates(snapshot)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            proxies = [item for item in self.candidates.values() if item["type"] == "proxy5"]
            self.last_error, stale = type(exc).__name__, True
        self.source_stale = stale
        if not stale:
            self.last_error = ""
        self.set_candidates(vps + proxies)
        candidates = sorted(self.candidates)
        if not candidates:
            return 0
        with self.lock:
            groups = self._groups(time.time())
            active = [item["id"] for item in self.candidates.values() if item["type"] == "vps"]
            for group in groups.values():
                if group["selected"]:
                    active.append(group["selected"])
                reserves = sorted((item for item in group["candidates"] if item["eligible"] and item["id"] != group["selected"]),
                                  key=lambda item: (item["failoverTier"],
                                                    item["latency_ms"] + 500 * (1 - item["stability"]), item["id"]))
                active.extend(item["id"] for item in reserves[:5])
            discovery = [ident for ident in candidates if self.candidates[ident]["type"] == "proxy5"]
            count = min(self.sample_size, len(discovery))
            sample = list(dict.fromkeys(active + [discovery[(self.cursor + i) % len(discovery)] for i in range(count)]))
            if discovery:
                self.cursor = (self.cursor + count) % len(discovery)
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            results = list(executor.map(probe_candidate, [self.candidates[ident] for ident in sample]))
        for ident, result in zip(sample, results):
            self.record(ident, result)
        return sum(group["ready"] for group in self.status()["groups"].values())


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
        for proxy in self.server.state.choices(self.server.group):
            upstream = None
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
                self.request.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                self.request.settimeout(None)
                upstream.settimeout(None)
                self.relay(upstream)
                return
            except (OSError, ValueError, EOFError):
                # CONNECT and relay failures can be specific to the target;
                # only an independent probe can establish proxy health.
                pass
            finally:
                if upstream:
                    upstream.close()
        self.reject(4)

    def relay(self, upstream: socket.socket) -> None:
        sockets = [self.request, upstream]
        while True:
            readers, _, _ = select.select(sockets, [], [], 120)
            if not readers:
                return
            for source in readers:
                data = source.recv(65536)
                if not data:
                    return
                target = upstream if source is self.request else self.request
                target.sendall(data)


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
    def updater():
        while True:
            time.sleep(30)
            state.refresh(vps_config)
    threading.Thread(target=updater, daemon=True).start()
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
    args = parser.parse_args()
    if not 1 <= args.sample_size <= 64:
        parser.error("--sample-size must be 1..64")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    state_file = args.state_file or (None if args.check else "/var/lib/vpn-panel-autoheal/state.json")
    state = GeoState(sample_size=args.sample_size, state_file=state_file)
    state.refresh(args.vps_config)
    if args.check:
        print(json.dumps(state.status()))
        raise SystemExit(0 if state.status()["ready"] else 1)
    run(state, args.vps_config)


if __name__ == "__main__":
    main()
