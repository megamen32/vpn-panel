"""Validate actual GPTAdmin handoff outputs before a phase-bound edge change."""
from __future__ import annotations

import datetime
import hashlib
import re
from urllib.parse import urlsplit
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from operator_config import text as operator_text, value as operator_value

SOURCE100 = operator_text("gptadminEdge.source100Id", "00000000000000000000000000000001", env="GPTADMIN_EDGE_SOURCE100_ID", required=True)
WRITER44 = operator_text("gptadminEdge.writer44Id", "00000000000000000000000000000002", env="GPTADMIN_EDGE_WRITER44_ID", required=True)
READER44 = operator_text("gptadminEdge.reader44Id", "00000000000000000000000000000003", env="GPTADMIN_EDGE_READER44_ID", required=True)
READER88 = operator_text("gptadminEdge.reader88Id", "00000000000000000000000000000004", env="GPTADMIN_EDGE_READER88_ID", required=True)
PUBLIC_ORIGIN = operator_text("gptadminEdge.publicOrigin", "https://mcp.example.com",
                              env="GPTADMIN_EDGE_PUBLIC_ORIGIN", required=True)


def configured_listeners(key, defaults):
    values = operator_value("gptadminEdge." + key, defaults)
    if not isinstance(values, list) or not values or any(not isinstance(item, str) or not item for item in values):
        raise ValueError("invalid_configured_listener_set")
    return set(values)


READER44_LISTENERS = configured_listeners("reader44Listeners", [":9001", "0.0.0.0:9001"])
READER88_LISTENERS = configured_listeners("reader88Listeners", ["0.0.0.0:9088"])
HELPER_COMMIT = "e05013f4149587ba86cda59d9c28f91668f309a8"
HELPER_SHA = "2f70bf71363dfd2619aef7779641f1060cfb3646cda3370a92dc29fef1249737"
EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()
NANOSECONDS_PER_SECOND = 1_000_000_000
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
RFC3339_NANO = re.compile(
    r"(?P<whole>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.(?P<fraction>[0-9]{1,9}))?"
    r"(?P<zone>Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?"
)


def require(value, code):
    if not value:
        raise ValueError(code)


def digest(value, code):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), code)
    return value


def positive_int(value, code):
    require(type(value) is int and value > 0, code)
    return value


def public_origin(value, code):
    require(isinstance(value, str), code)
    parsed = urlsplit(value)
    expected = urlsplit(PUBLIC_ORIGIN)
    require(expected.scheme == "https" and expected.hostname and expected.username is None
            and expected.path in ("", "/") and not expected.query and not expected.fragment,
            "configured_public_origin_invalid")
    require(parsed.scheme == "https" and parsed.netloc == expected.netloc
            and parsed.path in ("", "/") and not parsed.query and not parsed.fragment,
            code)
    return value


def datetime_nanoseconds(value):
    require(value.utcoffset() is not None, "preflight_time_has_no_zone")
    elapsed = value - EPOCH
    return ((elapsed.days * 86400 + elapsed.seconds) * NANOSECONDS_PER_SECOND
            + elapsed.microseconds * 1000)


def rfc3339_nanoseconds(value):
    """Read Go RFC3339Nano on Python 3.10 without rounding the freshness gate."""
    match = RFC3339_NANO.fullmatch(value)
    require(match is not None, "preflight_time_invalid")
    zone = match["zone"]
    require(zone is not None, "preflight_time_has_no_zone")
    try:
        whole = datetime.datetime.fromisoformat(
            match["whole"] + ("+00:00" if zone == "Z" else zone))
    except ValueError:
        raise ValueError("preflight_time_invalid") from None
    fraction = int((match["fraction"] or "").ljust(9, "0"))
    return datetime_nanoseconds(whole) + fraction


def recent_preflight(preflight, now):
    require(isinstance(preflight.get("at"), str), "preflight_time_missing")
    age = datetime_nanoseconds(now) - rfc3339_nanoseconds(preflight["at"])
    require(-30 * NANOSECONDS_PER_SECOND <= age <= 600 * NANOSECONDS_PER_SECOND,
            "preflight_is_not_recent")


def service_ready(runtime):
    require(runtime.get("health_status") == 200, "node_health_not_ready")
    service = runtime["service"]
    pid = service.get("pid")
    require((type(pid) is int or isinstance(pid, str) and pid.isdigit())
            and int(pid) > 0, "node_service_pid_missing")


def validate_contract(contract):
    require(contract.get("schema") == "gptadmin.edge-contract/v1", "contract_schema")
    require(contract.get("helper_commit") == HELPER_COMMIT, "contract_helper_commit")
    require(contract.get("helper_linux_amd64_sha256") == HELPER_SHA, "contract_helper_sha")
    return HELPER_SHA


def validate_ready(ready, contract, direction, now=None):
    """Return only verified metadata; never accept a caller's 'verified' boolean."""
    require(direction in ("forward", "reverse"), "unsupported_direction")
    helper_sha = validate_contract(contract)
    require(ready.get("helper", {}).get("commit") == HELPER_COMMIT, "ready_helper_commit")
    require(ready["helper"].get("linux_amd64_sha256") == helper_sha, "ready_helper_sha")
    operation = ready.get("operation_id")
    require(isinstance(operation, str) and 0 < len(operation) <= 200,
            "operation_id_missing")

    reverse = direction == "reverse"
    source_id = WRITER44 if reverse else SOURCE100
    writer_id = SOURCE100 if reverse else WRITER44
    schema = ("gptadmin.authority-cutover-reverse-ready/v1" if reverse
              else "gptadmin.authority-cutover-ready/v1")
    phase = "writer100_ready_reverse_edge_pending" if reverse else "writer44_ready_edge_pending"
    require(ready.get("schema") == schema and ready.get("phase") == phase,
            "controller_phase_mismatch")
    exported = ready["source_export"]
    require(exported.get("source_writer") == source_id, "source_writer_mismatch")
    require(exported.get("domains") == 11, "source_domain_export_incomplete")
    bundle_digest = digest(exported.get("bundle_digest"), "source_bundle_digest")
    source = ready["source_preflight"]
    signer = digest(source.get("signer_fingerprint"), "source_signer_fingerprint")
    require(signer != EMPTY_DIGEST, "source_signer_is_empty")
    origin = public_origin(source.get("public_origin"), "source_public_origin")
    require(isinstance(source.get("oauth_key_id"), str), "source_key_id_missing")
    require(isinstance(source.get("mcp_resource"), str) and source["mcp_resource"],
            "source_resource_missing")

    prepared = ready["writer_prepare"]
    require(prepared.get("writer_id") == writer_id, "writer_prepare_identity")
    prepared_generation = positive_int(prepared.get("auth_generation"), "writer_prepare_generation")
    plan_digest = digest(prepared.get("plan_digest"), "writer_plan_digest")
    transition_digest = digest(prepared.get("transition_digest"), "writer_transition_digest")
    runtime = ready["writer_runtime"]
    service_ready(runtime)
    writer = runtime["preflight"]
    require(writer.get("auth_mode") == "writer", "writer_mode")
    require(writer.get("auth_writer_id") == writer_id, "writer_runtime_identity")
    generation = positive_int(writer.get("auth_generation"), "writer_runtime_generation")
    require(generation >= prepared_generation, "writer_generation_regressed")
    require(writer.get("auth_pending") is False, "writer_auth_pending")
    require(writer.get("validated_writer_domains") == 11, "writer_domains_incomplete")
    require(writer.get("quorum_configured") is False, "writer_quorum_still_enabled")
    require(writer.get("auth_state_stable_during_read") is True, "writer_snapshot_unstable")
    require(writer.get("signer_fingerprint") == signer, "writer_signer_changed")
    require(writer.get("oauth_key_id") == source["oauth_key_id"], "writer_key_id_changed")
    require(writer.get("mcp_resource") == source["mcp_resource"], "writer_resource_changed")
    require(public_origin(writer.get("public_origin"), "writer_public_origin") == origin,
            "writer_origin_changed")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    recent_preflight(writer, now)

    readers = [("reader88", READER88, READER88_LISTENERS)]
    if reverse:
        readers.append(("reader44", READER44, READER44_LISTENERS))
    reader_metadata = {}
    for name, node_id, listeners in readers:
        preparation = ready[name + "_prepare"]
        require(preparation.get("writer_id") == writer_id, name + "_prepare_writer")
        positive_int(preparation.get("auth_generation"), name + "_prepare_generation")
        digest(preparation.get("plan_digest"), name + "_plan_digest")
        reader_transition = digest(preparation.get("transition_digest"), name + "_transition_digest")
        require(reader_transition == transition_digest, name + "_transition_mismatch")
        node_runtime = ready[name + "_runtime"]
        service_ready(node_runtime)
        reader = node_runtime["preflight"]
        require(reader.get("auth_mode") == "reader", name + "_mode")
        for field in ("auth_source_id", "auth_writer_id", "identity_writer_id"):
            require(reader.get(field) == writer_id, name + "_" + field)
        require(reader.get("node_id") == node_id, name + "_node_id")
        require(reader.get("auth_generation") == generation, name + "_generation_mismatch")
        require(reader.get("auth_pending") is False, name + "_auth_pending")
        require(reader.get("auth_state_stable_during_read") is True, name + "_snapshot_unstable")
        require(reader.get("quorum_configured") is False, name + "_quorum_still_enabled")
        require(reader.get("listener") in listeners, name + "_listener")
        require(reader.get("signer_fingerprint") == signer, name + "_signer_changed")
        public_origin(reader.get("node_seed_url"), name + "_writer_origin")
        require(reader.get("writer_connect_to") == "", name + "_legacy_writer_pin")
        recent_preflight(reader, now)
        reader_metadata[name] = {"node_id": node_id, "auth_generation": generation,
                                 "listener": reader["listener"],
                                 "pid": int(node_runtime["service"]["pid"])}

    return {"schema": schema, "phase": phase, "operation_id": operation,
            "direction": direction, "helper": ready["helper"],
            "source_writer": source_id, "source_bundle_digest": bundle_digest,
            "writer_id": writer_id, "auth_generation": generation,
            "writer_plan_digest": plan_digest, "writer_transition_digest": transition_digest,
            "writer_pid": int(runtime["service"]["pid"]),
            "signer_fingerprint": signer, "oauth_key_id": source["oauth_key_id"],
            "public_origin": origin, "readers": reader_metadata}
