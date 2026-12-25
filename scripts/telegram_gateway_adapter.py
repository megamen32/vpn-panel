"""Bounded I/O adapter for the existing Rust autoheal engine.

The required, installed autoheal engine owns the pure attempt schedule.
An existing explicit absolute scheduler override is still honored; failure
never falls back to Python. The gateway still owns I/O. Ship and roll back
this adapter and the verified autoheal executable as one release revision.

The gateway keeps its existing refresh cadence and live TCP streams. Rust owns
MTProto validation and the pure route decision. Connection handlers only read
the last plan and reject evidence which has expired or changed identity.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import subprocess
import threading
import time

MAX_PROTOCOL_AGE = 180
MAX_GEO_AGE = 1800
MAX_PROBES_PER_ROUND = 8
MAX_PROBE_WORKERS = 4
MAX_RECENT_ACTIVE = 3
PROBE_TIMEOUT_MS = 8000
MAX_JSON_BYTES = 256 * 1024
MIN_SUCCESS_SPACING = 1.0


def load_telegram_networks(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    pool = data["ipSet"]
    raw = pool["ipv4"] + [item["cidr"] for item in pool.get("lanObservedIpv4", [])]
    if not raw or len(raw) > 64:
        raise ValueError("invalid Telegram address catalog")
    networks = tuple(ipaddress.ip_network(item, strict=True) for item in raw)
    if any(net.version != 4 or not net.network_address.is_global or net.prefixlen < 16
           for net in networks):
        raise ValueError("invalid Telegram address range")
    for dc in ("149.154.167.51", "91.108.56.130"):
        if not any(ipaddress.ip_address(dc) in net for net in networks):
            raise ValueError("Telegram probe target missing from catalog")
    return networks


def context_signature(vps_config):
    """Invalidate protocol observations after route/config replacement."""
    digest = hashlib.sha256()
    if vps_config:
        try:
            stat = os.stat(vps_config)
            digest.update(repr((stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size)).encode())
        except OSError:
            digest.update(b"configuration-unavailable")
    try:
        rows = []
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 9:
                # Ignore kernel usage counters; only topology changes invalidate.
                rows.append(tuple(fields[:4] + fields[6:9]))
        digest.update(repr(sorted(rows)).encode())
    except OSError:
        digest.update(b"route-table-unavailable")
    return digest.hexdigest()


def millis(value):
    if type(value) not in (int, float):
        return None
    try:
        return int(value * 1000) if math.isfinite(value) and 0 < value < (2**64 - 1) / 1000 else None
    except OverflowError:
        return None


def fresh(value, now, max_age):
    return millis(value) is not None and 0 <= now - value <= max_age


class TelegramGatewayAdapter:
    def __init__(self, engine, catalog, *, runner=subprocess.run, clock=time.time, sleeper=time.sleep):
        if not isinstance(engine, str) or not os.path.isabs(engine):
            raise ValueError("autoheal engine must use an absolute path")
        self.engine = engine
        self.schedule_override = os.environ.get("BEZ_TELEGRAM_PROBE_SCHEDULER")
        self.networks = load_telegram_networks(catalog)
        self.runner, self.clock, self.sleeper = runner, clock, sleeper
        self.lock = threading.RLock()
        self.observations = {}
        self.identities = {}
        self.recent_active = []
        self.plan = {"schema_version": 1, "selected": None, "eligible": [], "reason": "unavailable"}
        self.cursor = 0
        self.initialized = False
        self.context = None
        self.checked_at = None
        self.error = "not_checked"

    def handles(self, host):
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(address in net for net in self.networks)

    def _invoke(self, operation, payload, timeout, *, engine=None):
        encoded = json.dumps(payload, allow_nan=False, separators=(",", ":"))
        if len(encoded.encode()) > MAX_JSON_BYTES:
            raise ValueError("autoheal request exceeds limit")
        result = self.runner([self.engine if engine is None else engine, operation, "--json"], input=encoded,
                             text=True, capture_output=True, timeout=timeout,
                             env={**os.environ, "TOKIO_WORKER_THREADS": "2"})
        if result.returncode or len(result.stdout.encode()) > MAX_JSON_BYTES:
            raise ValueError("autoheal command failed")
        value = json.loads(result.stdout)
        if not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != 1:
            raise ValueError("invalid autoheal response")
        return value

    def _probe(self, candidate):
        host, port = candidate["host"], candidate["port"]
        endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        try:
            value = self._invoke("gateway-probe", {
                "schema_version": 1, "endpoint": endpoint,
                "protocol": "socks5" if candidate["type"] == "vps" else "http_connect",
                "timeout_ms": PROBE_TIMEOUT_MS,
            }, PROBE_TIMEOUT_MS / 1000 + 2)
            if value.get("kind") != "telegram_mtproto" or type(value.get("ok")) is not bool:
                raise ValueError("invalid protocol observation")
            latency = value.get("latency_ms")
            if value["ok"] and (type(latency) not in (int, float) or not math.isfinite(latency)
                                or not 0 <= latency <= 10_000):
                raise ValueError("invalid protocol latency")
            return candidate["id"], value, None
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            # Missing/failed engine is not an observed upstream protocol failure.
            return candidate["id"], None, type(exc).__name__

    @staticmethod
    def _geo_ready(score, now):
        return (score.get("ok") is True and isinstance(score.get("country"), str)
                and score["country"] != "RU" and fresh(score.get("last_success"), now, MAX_GEO_AGE))

    def _record(self, ident, result, at):
        previous = self.observations.get(ident, {})
        streak = 0
        if result["ok"]:
            streak = 1
            previous_at = previous.get("at")
            if previous.get("ok") and fresh(previous_at, at, MAX_PROTOCOL_AGE):
                # Same-round duplicate observations do not count as two checks.
                streak = previous.get("streak", 0) + int(at - previous_at >= MIN_SUCCESS_SPACING)
        self.observations[ident] = {"ok": result["ok"], "at": at,
                                    "streak": min(streak, 255), "latency_ms": result.get("latency_ms")}

    def _schedule(self, available, priority, observations, cursor):
        engine = self.engine if self.schedule_override is None else self.schedule_override
        if not os.path.isabs(engine):
            raise ValueError("Telegram scheduler engine requires an absolute path")
        # A normal geo plan admits up to 1024 unique, ordered IDs. Round-local
        # ordinals preserve their equality and order without repeating long IDs
        # in the wire payload. The older explicit override keeps its raw wire.
        if self.schedule_override is None:
            to_wire = {ident: str(index) for index, ident in enumerate(available)}
            wire_priority = [to_wire[ident] for ident in priority if ident in to_wire]
        else:
            to_wire = {ident: ident for ident in available}
            wire_priority = priority
        from_wire = {wire: ident for ident, wire in to_wire.items()}
        facts = {to_wire[ident]: {"ok": item["ok"], "at": item["at"], "streak": item.get("streak", 0)}
                 for ident, item in observations.items() if ident in to_wire}
        value = self._invoke("telegram-probe-schedule", {
            "schema_version": 1, "available": [to_wire[ident] for ident in available],
            "priority": wire_priority, "observations": facts, "cursor": cursor,
        }, 3, engine=engine)
        sample, next_cursor = value.get("sample"), value.get("cursor")
        if (not isinstance(sample, list) or len(sample) != min(len(available), MAX_PROBES_PER_ROUND)
                or not all(isinstance(ident, str) and ident in from_wire for ident in sample)
                or len(set(sample)) != len(sample) or type(next_cursor) is not int
                or not cursor <= next_cursor <= cursor + len(sample)):
            raise ValueError("invalid Telegram probe schedule")
        return [from_wire[ident] for ident in sample], next_cursor

    def refresh(self, candidates, scores, ranked_ids, *, context=None, tiers=None):
        """Called by the existing geo updater only; never from a client thread."""
        snapshot = {ident: dict(candidate) for ident, candidate in candidates.items()}
        now = self.clock()
        with self.lock:
            if self.context != context:
                self.observations.clear()
                self.recent_active.clear()
                self.plan = {"schema_version": 1, "selected": None, "eligible": [], "reason": "unavailable"}
                self.initialized = False
            self.context = context
            self.observations = {ident: result for ident, result in self.observations.items()
                                 if snapshot.get(ident) == self.identities.get(ident)
                                 and fresh(result.get("at"), now, MAX_PROTOCOL_AGE)}
            self.recent_active = [ident for ident in self.recent_active
                                  if ident in snapshot and snapshot[ident] == self.identities.get(ident)]
            self.identities = snapshot
            available = [ident for ident in ranked_ids if ident in snapshot
                         and self._geo_ready(scores.get(ident, {}), now)]
            available = list(dict.fromkeys(available))
            priority = self.plan["eligible"][:MAX_RECENT_ACTIVE] + self.recent_active
            observations, old_cursor = self.observations.copy(), self.cursor
            bootstrap = not self.initialized
        # The scheduler must not block live readers of the previous plan.
        try:
            sample, cursor = self._schedule(available, priority, observations, old_cursor)
        except (OSError, ValueError, subprocess.SubprocessError):
            with self.lock:
                if self.identities is snapshot:
                    if self.error != "scheduler_unavailable":
                        logging.error("Telegram Rust probe scheduler unavailable; skipping probe round")
                    self.error = "scheduler_unavailable"
            return
        with self.lock:
            if self.identities is not snapshot or self.cursor != old_cursor:
                return
            self.cursor = cursor
        errors = []

        def measure(ids):
            with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_PROBE_WORKERS) as executor:
                results = list(executor.map(self._probe, [snapshot[ident] for ident in ids]))
            with self.lock:
                for ident, result, error in results:
                    if error:
                        errors.append(error)
                    else:
                        self._record(ident, result, self.clock())
            return [ident for ident, result, _ in results if result and result["ok"]]

        positive = measure(sample)
        if bootstrap and positive:
            # Qualify initial routes before opening listeners, without accepting
            # two responses from one aggregate check as two successful rounds.
            self.sleeper(MIN_SUCCESS_SPACING)
            measure(positive)
        with self.lock:
            self.initialized = True
            now = self.clock()
            entries = []
            for ident, candidate in sorted(snapshot.items()):
                score, observation = scores.get(ident, {}), self.observations.get(ident, {})
                latency = observation.get("latency_ms")
                entries.append({
                    "id": ident, "tier": (tiers or {}).get(ident, candidate.get("failoverTier", 3)),
                    "geo_ok": score.get("ok") is True,
                    "country": score.get("country") if isinstance(score.get("country"), str) else None,
                    "geo_checked_at_ms": millis(score.get("last_success")),
                    "protocol_ok": observation.get("ok") is True,
                    "protocol_checked_at_ms": millis(observation.get("at")),
                    "protocol_success_streak": observation.get("streak", 0),
                    "latency_ms": latency if type(latency) in (int, float) and math.isfinite(latency) else None,
                })
            request = {"schema_version": 1, "now_ms": millis(now),
                       "current": self.plan["selected"], "candidates": entries}
        try:
            plan = self._invoke("gateway-plan", request, 3)
            eligible = plan.get("eligible")
            if (not isinstance(eligible, list) or len(eligible) > 5
                    or not all(isinstance(ident, str) and ident in snapshot for ident in eligible)
                    or len(set(eligible)) != len(eligible)
                    or plan.get("selected") != (eligible[0] if eligible else None)
                    or plan.get("reason") not in ("hold_healthy", "initial_selection", "failover", "unavailable")):
                raise ValueError("invalid Telegram route plan")
            with self.lock:
                self.plan = plan
                # Failed observations must revoke admission, not erase retry
                # priority. Keep bounded memory until identity/context changes
                # or newer verified choices replace these priority slots.
                self.recent_active = list(dict.fromkeys(
                    eligible[:MAX_RECENT_ACTIVE] + self.recent_active))[:MAX_RECENT_ACTIVE]
                self.checked_at = now
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            errors.append(type(exc).__name__)
        with self.lock:
            error = ",".join(sorted(set(errors))) or None
            if error and self.error != error:
                logging.error("Telegram Rust adapter unavailable: %s", error)
            self.error = error

    def choices(self, candidates, scores):
        """Cheap admission guard for a cached Rust decision, with no new I/O."""
        now = self.clock()
        with self.lock:
            result = []
            for ident in self.plan["eligible"]:
                observed = self.observations.get(ident, {})
                if (ident in candidates and candidates[ident] == self.identities.get(ident)
                        and self._geo_ready(scores.get(ident, {}), now)
                        and observed.get("ok") is True and observed.get("streak", 0) >= 2
                        and fresh(observed.get("at"), now, MAX_PROTOCOL_AGE)):
                    result.append(candidates[ident])
            return result

    def status(self, candidates, scores):
        choices = self.choices(candidates, scores)
        with self.lock:
            return {"enabled": True, "engine": "bez-domain", "ready": bool(choices),
                    "selected": choices[0]["id"] if choices else None,
                    "verifiedCandidates": len(choices), "checkedAt": self.checked_at,
                    "maxObservationAgeSeconds": MAX_PROTOCOL_AGE,
                    "reason": self.plan["reason"], "error": self.error}
