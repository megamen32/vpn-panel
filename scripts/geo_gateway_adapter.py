"""Bounded process/state boundary for the shared Rust geographic route core.

This module transports measured facts and projects the core's response. It has
no score, tier, failover, hysteresis or probe-scheduling implementation.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import selectors
import signal
import subprocess
import time

GROUPS = ("US", "DE", "FI", "WORLD")
CONTEXT = "geo-gateway:v1"
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_STDERR_BYTES = 16 * 1024
MAX_CANDIDATES = 1024


def fingerprint(candidate):
    encoded = json.dumps(candidate, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def uint(value):
    return type(value) is int and 0 <= value < 2**64


def finite(value):
    try:
        return type(value) in (int, float) and math.isfinite(value) and value >= 0
    except OverflowError:
        return False


def milliseconds(seconds):
    if not finite(seconds) or seconds >= (2**64 - 1) / 1000:
        raise ValueError("invalid observation time")
    return int(seconds * 1000)


def legacy_state(candidates, scores, selected, updated):
    """Convert only the gateway's already validated v1 rollback cache."""
    def at(value):
        return milliseconds(value) if value else None
    return {"context": CONTEXT,
            "bindings": {ident: fingerprint(item) for ident, item in candidates.items()},
            "scores": {ident: {"history": score["history"],
                                "last_success_ms": at(score.get("last_success")),
                                "last_checked_at_ms": at(score.get("last_checked")),
                                "latency_ms": score.get("latency_ms"),
                                "country": score.get("country"), "ok": score["ok"],
                                "last_sample_id": None}
                       for ident, score in scores.items()},
            "selected": {group: selected.get(group) for group in GROUPS},
            "cursor": 0, "updated_ms": at(updated)}


def valid_state(state):
    """Validate the persisted wire shape, leaving semantic state to Rust."""
    state_fields = {"context", "bindings", "scores", "selected", "cursor", "updated_ms"}
    if not isinstance(state, dict) or set(state) != state_fields or state.get("context") != CONTEXT:
        return False
    bindings, scores, selected = (state.get(name) for name in ("bindings", "scores", "selected"))
    if (not isinstance(bindings, dict) or len(bindings) > MAX_CANDIDATES
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in bindings.items())
            or not isinstance(scores, dict) or not set(scores) <= set(bindings)
            or not isinstance(selected, dict) or set(selected) != set(GROUPS)
            or not all(value is None or isinstance(value, str) and value in bindings
                       for value in selected.values())
            or not uint(state.get("cursor")) or state["cursor"] >= 2**32
            or state.get("updated_ms") is not None and not uint(state["updated_ms"])):
        return False
    for score in scores.values():
        score_fields = {"history", "last_success_ms", "last_checked_at_ms", "latency_ms",
                        "country", "ok", "last_sample_id"}
        if not isinstance(score, dict) or set(score) != score_fields:
            return False
        history = score.get("history")
        if (not isinstance(history, list) or len(history) > 20
                or not all(type(value) is int and value in (0, 1) for value in history)
                or type(score.get("ok")) is not bool
                or score.get("latency_ms") is not None and not finite(score["latency_ms"])
                or score.get("country") is not None and not isinstance(score["country"], str)
                or any(score.get(key) is not None and not uint(score[key])
                       for key in ("last_success_ms", "last_checked_at_ms", "last_sample_id"))):
            return False
    return True


def score_projection(state):
    """Keep the existing Telegram input and rollback cache in seconds."""
    def seconds(value):
        return value / 1000 if value is not None else 0
    return {ident: {"history": list(score["history"]),
                    "last_success": seconds(score["last_success_ms"]),
                    "last_checked": seconds(score["last_checked_at_ms"]),
                    "latency_ms": score["latency_ms"], "country": score["country"],
                    "ok": score["ok"]}
            for ident, score in state["scores"].items()}


def run_plan(engine, payload, timeout=3.0):
    """One deadline includes input, bounded output and child completion."""
    encoded = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode()
    if len(encoded) > MAX_JSON_BYTES:
        raise ValueError("geographic plan request exceeds limit")
    deadline = time.monotonic() + timeout
    process = subprocess.Popen([engine, "geo-plan", "--json"], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env={**os.environ, "TOKIO_WORKER_THREADS": "2"},
                               start_new_session=True)
    output, errors, offset, completed = bytearray(), bytearray(), 0, False
    try:
        with selectors.DefaultSelector() as selector:
            for stream, event, name in ((process.stdin, selectors.EVENT_WRITE, "input"),
                                        (process.stdout, selectors.EVENT_READ, "output"),
                                        (process.stderr, selectors.EVENT_READ, "errors")):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, event, name)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired("geo-plan", timeout)
                for key, _ in selector.select(remaining):
                    stream = key.fileobj
                    if key.data == "input":
                        try:
                            offset += os.write(stream.fileno(), encoded[offset:offset + 65536])
                        except BrokenPipeError as error:
                            raise ValueError("geographic engine input pipe closed before request completed") from error
                        if offset == len(encoded):
                            selector.unregister(stream)
                            stream.close()
                        continue
                    block = os.read(stream.fileno(), 65536)
                    if not block:
                        selector.unregister(stream)
                        stream.close()
                        continue
                    target, limit = (output, MAX_JSON_BYTES) if key.data == "output" else (errors, MAX_STDERR_BYTES)
                    if len(target) + len(block) > limit:
                        raise ValueError("geographic plan response exceeds limit")
                    target.extend(block)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired("geo-plan", timeout)
            if process.wait(timeout=remaining):
                raise ValueError("geographic engine command failed")
        result = json.loads(output)
        completed = True
        return result
    finally:
        # This command is a pure planner and owns no legitimate detached jobs.
        # A reaped PID/group may already belong to another process. Before wait(),
        # the owned leader still pins its identity even when a descendant holds pipes.
        if not completed and process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close()
        process.wait(timeout=1)


def validate_plan(plan, bindings, now_ms):
    if (not isinstance(plan, dict) or type(plan.get("schema_version")) is not int
            or plan["schema_version"] != 1 or plan.get("family") != "geo_route"
            or not valid_state(plan.get("state")) or plan["state"]["bindings"] != bindings):
        raise ValueError("invalid geographic plan envelope")
    groups, choices = plan.get("groups"), plan.get("choices")
    if (not isinstance(groups, dict) or set(groups) != set(GROUPS)
            or not isinstance(choices, dict) or set(choices) != set(GROUPS)):
        raise ValueError("invalid geographic groups")
    for group in GROUPS:
        value, ids = groups[group], choices[group]
        if (not isinstance(value, dict) or not isinstance(ids, list) or len(ids) > 5
                or not all(isinstance(ident, str) and ident in bindings for ident in ids)
                or len(ids) != len(set(ids)) or value.get("selected") != (ids[0] if ids else None)
                or type(value.get("ready")) is not bool or value["ready"] != bool(ids)):
            raise ValueError("invalid geographic choices")
        entries = value.get("candidates")
        if not isinstance(entries, list) or not all(isinstance(item, dict) for item in entries):
            raise ValueError("invalid geographic candidate projection")
        ids_in_group = [item.get("id") for item in entries]
        if (not all(isinstance(ident, str) and ident in bindings for ident in ids_in_group)
                or len(ids_in_group) != len(set(ids_in_group))
                or group == "WORLD" and set(ids_in_group) != set(bindings)):
            raise ValueError("invalid geographic candidate identity")
        for item in entries:
            if (type(item.get("eligible")) is not bool
                    or type(item.get("failoverTier")) is not int or not 0 <= item["failoverTier"] <= 3
                    or item.get("latency_ms") is not None and not finite(item["latency_ms"])
                    or not finite(item.get("stability")) or item["stability"] > 1):
                raise ValueError("invalid geographic candidate facts")
        admitted = {item["id"] for item in entries if item["eligible"]}
        if not set(ids) <= admitted:
            raise ValueError("geographic choice lacks admission")
    for field, limit in (("probes", 120), ("telegram_probe_order", MAX_CANDIDATES)):
        ids = plan.get(field)
        if (not isinstance(ids, list) or len(ids) > limit
                or not all(isinstance(ident, str) and ident in bindings for ident in ids)
                or len(ids) != len(set(ids))):
            raise ValueError("invalid geographic probe projection")
    deadline = plan.get("valid_until_ms")
    if (deadline is not None and (not uint(deadline) or deadline <= now_ms)
            or choices["WORLD"] and deadline is None):
        raise ValueError("invalid geographic plan expiry")
    summary = plan.get("summary")
    if (not isinstance(summary, dict) or summary.get("schemaVersion") != 1
            or summary.get("mode") != "geo-auto" or type(summary.get("stale")) is not bool
            or type(summary.get("ready")) is not bool or summary["ready"] != groups["US"]["ready"]
            or summary.get("eligible_candidates") != len(bindings)
            or summary.get("checked_candidates") != len(plan["state"]["scores"])
            or type(summary.get("verified_us_exits")) is not int
            or summary["verified_us_exits"] != sum(item["eligible"] for item in groups["US"]["candidates"])
            or summary.get("updatedAt") is not None and not finite(summary["updatedAt"])
            or summary.get("last_verified_seconds_ago") is not None and not uint(summary["last_verified_seconds_ago"])
            or plan.get("best_id") != groups["US"]["selected"]):
        raise ValueError("invalid geographic summary")
    return plan


class GeoGatewayAdapter:
    def __init__(self, engine, *, state=None, runner=run_plan):
        if not isinstance(engine, str) or not os.path.isabs(engine):
            raise ValueError("geographic engine must use an absolute path")
        self.engine, self.runner = engine, runner
        self.state = state if valid_state(state) else None
        self.candidates, self.bindings, self.pending, self.revoked = [], {}, {}, {}
        self.cached, self.planned_at_ms = None, None
        self.error = "not_checked"
        self.last_sample_id = max((item.get("last_sample_id") or 0
                                   for item in (self.state or {}).get("scores", {}).values()), default=0)

    def set_candidates(self, candidates):
        if len(candidates) > MAX_CANDIDATES:
            raise ValueError("too many geographic candidates")
        wire = [{"id": ident, "kind": item["type"], "catalog_country": item["country"],
                 "failover_tier": item.get("failoverTier"), "fingerprint": fingerprint(item)}
                for ident, item in sorted(candidates.items())]
        bindings = {item["id"]: item["fingerprint"] for item in wire}
        if bindings != self.bindings:
            self.cached = None
        self.candidates, self.bindings = wire, bindings
        self.pending = {ident: item for ident, item in self.pending.items() if ident in bindings}
        self.revoked = {ident: item for ident, item in self.revoked.items()
                        if bindings.get(ident) == item["fingerprint"]}

    def next_sample_id(self):
        self.last_sample_id = max(time.time_ns(), self.last_sample_id + 1)
        if not uint(self.last_sample_id):
            raise ValueError("observation sequence exceeds limit")
        return self.last_sample_id

    def cached_view(self, now_ms):
        if self.cached is None or now_ms < self.planned_at_ms:
            return None
        deadline = self.cached["valid_until_ms"]
        return self.cached if deadline is None or now_ms < deadline else None

    def queue_observations(self, observations):
        """Record identity-bound facts without process or persistence I/O."""
        changed = False
        for observation in observations:
            ident = observation["id"]
            if (self.bindings.get(ident) == observation["fingerprint"]
                    and observation["sample_id"] > self.pending.get(ident, {}).get("sample_id", -1)):
                self.pending[ident] = dict(observation)
                if observation["ok"] is False:
                    self.revoked[ident] = dict(observation)
                changed = True
        return changed

    def plan(self, operation, now_ms, sample_size, observations=()):
        self.queue_observations(observations)
        if operation == "view" and not self.pending:
            cached = self.cached_view(now_ms)
            if cached is not None:
                return cached
        try:
            if self.pending:
                self._request("record", now_ms, sample_size, list(self.pending.values()))
                self.pending.clear()
                if operation != "sample":
                    return self.cached
            return self._request(operation, now_ms, sample_size, [])
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
            name = type(error).__name__
            if self.error != name:
                logging.error("Geographic Rust adapter unavailable: %s", name)
            self.error = name
            return self.cached_view(now_ms)

    def _request(self, operation, now_ms, sample_size, observations):
        request = {"schema_version": 1, "family": "geo_route", "operation": operation,
                   "now_ms": now_ms, "context": CONTEXT, "candidates": self.candidates,
                   "sample_size": sample_size, "state": self.state, "observations": observations}
        response = validate_plan(self.runner(self.engine, request), self.bindings, now_ms)
        self.state, self.cached, self.planned_at_ms = response["state"], response, now_ms
        # A later unaccepted positive must not erase a known negative. Clear its
        # admission revocation only after Rust has processed newer evidence or
        # already withholds this endpoint. Never add, rank or extend a route here.
        self.revoked = {ident: item for ident, item in self.revoked.items()
                        if self.state["scores"].get(ident, {}).get("ok") is True
                        and (self.state["scores"][ident].get("last_sample_id") or 0) < item["sample_id"]}
        self.error = None
        return response
