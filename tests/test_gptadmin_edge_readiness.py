"""Fast offline regressions for the phase-bound edge gate.

Expected runtime: under one second; maximum budget: ten seconds.
No SSH, services, credentials, or model calls.
"""
import copy
import datetime
import hashlib
import json
import unittest
from unittest import mock

import importlib.util
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "scripts/gptadmin-edge-readiness.py"
SPEC = importlib.util.spec_from_file_location("gptadmin_edge_readiness", SOURCE)
edge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(edge)

NOW = datetime.datetime(2026, 11, 17, 7, tzinfo=datetime.timezone.utc)
CONTRACT = {"schema": "gptadmin.edge-contract/v1", "helper_commit": edge.HELPER_COMMIT,
            "helper_linux_amd64_sha256": edge.HELPER_SHA}


def fixture(reverse=False):
    writer_id = edge.SOURCE100 if reverse else edge.WRITER44
    source_id = edge.WRITER44 if reverse else edge.SOURCE100
    signer = hashlib.sha256(b"offline test fixture signer").hexdigest()
    source = {"signer_fingerprint": signer, "oauth_key_id": "fixture-key-id",
              "public_origin": "https://mcp.example.com",
              "mcp_resource": "https://mcp.example.com/mcp"}
    def prepare():
        return {"writer_id": writer_id, "auth_generation": 12,
                "plan_digest": "3" * 64, "transition_digest": "4" * 64}
    writer = dict(source, auth_mode="writer", auth_writer_id=writer_id,
                  auth_generation=13, auth_pending=False, validated_writer_domains=11,
                  quorum_configured=False, auth_state_stable_during_read=True,
                  at=NOW.isoformat())
    ready = {
        "schema": ("gptadmin.authority-cutover-reverse-ready/v1" if reverse
                   else "gptadmin.authority-cutover-ready/v1"),
        "phase": ("writer100_ready_reverse_edge_pending" if reverse
                  else "writer44_ready_edge_pending"),
        "operation_id": "offline-unit-fixture-only",
        "helper": {"commit": edge.HELPER_COMMIT, "linux_amd64_sha256": edge.HELPER_SHA},
        "source_export": {"source_writer": source_id, "domains": 11, "bundle_digest": "2" * 64},
        "source_preflight": source,
        "writer_prepare": prepare(),
        "writer_runtime": {"service": {"pid": 1001}, "health_status": 200, "preflight": writer},
    }
    def reader(node_id, listener):
        result = dict(source, auth_mode="reader", auth_source_id=writer_id,
                      auth_writer_id=writer_id, identity_writer_id=writer_id,
                      node_id=node_id, auth_generation=13, auth_pending=False,
                      auth_state_stable_during_read=True, quorum_configured=False,
                      listener=listener, node_seed_url="https://mcp.example.com",
                      writer_connect_to="", at=NOW.isoformat())
        return {"service": {"pid": 1002}, "health_status": 200, "preflight": result}
    ready["reader88_prepare"] = prepare()
    ready["reader88_runtime"] = reader(edge.READER88, "0.0.0.0:9088")
    if reverse:
        ready["reader44_prepare"] = prepare()
        ready["reader44_runtime"] = reader(edge.READER44, ":9001")
    return ready


class ReadinessTests(unittest.TestCase):
    def check(self, ready, reverse=False):
        return edge.validate_ready(ready, CONTRACT, "reverse" if reverse else "forward", NOW)

    def test_forward_actual_shape(self):
        result = self.check(fixture())
        self.assertEqual(result["writer_id"], edge.WRITER44)
        self.assertEqual(result["auth_generation"], 13)

    def test_reverse_actual_shape_keeps_readers(self):
        result = self.check(fixture(True), True)
        self.assertEqual(result["writer_id"], edge.SOURCE100)
        self.assertEqual(set(result["readers"]), {"reader44", "reader88"})

    def test_enrolled44_is_not_promoted_writer44(self):
        ready = fixture()
        ready["writer_prepare"]["writer_id"] = edge.READER44
        with self.assertRaisesRegex(ValueError, "writer_prepare_identity"):
            self.check(ready)

    def test_source_signer_change_rejected(self):
        ready = fixture()
        ready["writer_runtime"]["preflight"]["signer_fingerprint"] = "5" * 64
        with self.assertRaisesRegex(ValueError, "writer_signer_changed"):
            self.check(ready)

    def test_empty_signer_hash_rejected(self):
        ready = fixture()
        ready["source_preflight"]["signer_fingerprint"] = edge.EMPTY_DIGEST
        with self.assertRaisesRegex(ValueError, "source_signer_is_empty"):
            self.check(ready)

    def test_reader_behind_writer_rejected(self):
        ready = fixture()
        ready["reader88_runtime"]["preflight"]["auth_generation"] = 12
        with self.assertRaisesRegex(ValueError, "reader88_generation_mismatch"):
            self.check(ready)

    def test_legacy100_pin_rejected(self):
        ready = fixture()
        ready["reader88_runtime"]["preflight"]["writer_connect_to"] = "10.77.0.11"
        with self.assertRaisesRegex(ValueError, "reader88_legacy_writer_pin"):
            self.check(ready)

    def test_reverse_requires_demoted44_snapshot(self):
        ready = fixture(True)
        del ready["reader44_runtime"]
        with self.assertRaises(KeyError):
            self.check(ready, True)

    def test_forward_receipt_not_usable_for_reverse(self):
        with self.assertRaisesRegex(ValueError, "controller_phase_mismatch"):
            self.check(fixture(), True)

    def test_stale_writer_proof_rejected(self):
        ready = fixture()
        ready["writer_runtime"]["preflight"]["at"] = (NOW - datetime.timedelta(minutes=11)).isoformat()
        with self.assertRaisesRegex(ValueError, "preflight_is_not_recent"):
            self.check(ready)

    def test_unpinned_producer_rejected(self):
        ready = fixture()
        ready["helper"]["linux_amd64_sha256"] = "7" * 64
        with self.assertRaisesRegex(ValueError, "ready_helper_sha"):
            self.check(ready)

    def test_reader_transition_must_bind_to_the_writer_transition(self):
        for reverse, name in ((False, "reader88"), (True, "reader88"), (True, "reader44")):
            with self.subTest(reverse=reverse, reader=name):
                ready = fixture(reverse)
                # A valid-looking digest from another transition is insufficient.
                ready[name + "_prepare"]["transition_digest"] = "f" * 64
                with self.assertRaisesRegex(ValueError, name + "_transition_mismatch"):
                    self.check(ready, reverse)

    def test_real_go_prepared_receipts_cross_the_python_boundary(self):
        path = Path(__file__).parent / "fixtures/gptadmin-edge-prepared-receipts.json"
        raw = path.read_bytes()
        wire = json.loads(raw)
        self.assertEqual(wire["schema"], "gptadmin.synthetic-prepared-wire/v1")
        inputs = wire["expected_input"]
        receipts = wire["receipts"]
        original = copy.deepcopy(wire)
        # IDs come from the independent Go fixture inputs. Only this test module
        # gets synthetic policy; production constants and helper pins stay strict.
        with mock.patch.multiple(edge, SOURCE100=inputs["writer100_id"],
                                 WRITER44=inputs["writer44_id"],
                                 READER44=inputs["reader44_node_id"],
                                 READER88=inputs["reader88_node_id"]):
            for reverse, generation in ((False, 3), (True, 6)):
                direction = "reverse" if reverse else "forward"
                with self.subTest(direction=direction):
                    writer = receipts[direction + "_writer"]
                    # Exercise all six genuine outputs, including the retained
                    # physical100 reader which is not an edge-admission input.
                    for key, prepared in receipts.items():
                        if key.startswith(direction + "_"):
                            self.assertEqual(prepared["transition_digest"], writer["transition_digest"])
                            self.assertEqual(prepared["writer_id"], writer["writer_id"])
                            self.assertEqual(prepared["auth_generation"], generation)
                    ready = fixture(reverse)
                    ready["writer_prepare"] = copy.deepcopy(writer)
                    ready["writer_runtime"]["preflight"]["auth_generation"] = generation
                    reader_names = {"reader88": inputs["reader88_target"]}
                    if reverse:
                        reader_names["reader44"] = inputs["writer44_target"]
                    for name, target in reader_names.items():
                        # Keep the entire Go receipt, with no inserted digest.
                        ready[name + "_prepare"] = copy.deepcopy(receipts[direction + "_" + target])
                        ready[name + "_runtime"]["preflight"]["auth_generation"] = generation
                    before = copy.deepcopy(ready)
                    result = self.check(ready, reverse)
                    self.assertEqual(result["auth_generation"], generation)
                    self.assertEqual(ready, before)
        self.assertEqual(wire, original)
        self.assertEqual(path.read_bytes(), raw)


class RFC3339NanoTests(unittest.TestCase):
    def test_every_go_fraction_length_and_equivalent_offsets(self):
        whole = int(NOW.timestamp()) * 1_000_000_000
        for digits in range(10):
            fraction = "123456789"[:digits]
            suffix = "." + fraction if fraction else ""
            expected = whole + int(fraction.ljust(9, "0"))
            for clock, zone in (("07:00:00", "Z"), ("07:00:00", "+00:00"),
                                ("10:30:00", "+03:30"), ("03:00:00", "-04:00")):
                stamp = "2026-11-17T" + clock + suffix + zone
                with self.subTest(stamp=stamp):
                    self.assertEqual(edge.rfc3339_nanoseconds(stamp), expected)
                    edge.recent_preflight({"at": stamp}, NOW)

    def test_exact_freshness_boundaries_plus_or_minus_one_nanosecond(self):
        cases = (
            ("2026-11-17T06:49:59.999999999Z", False),
            ("2026-11-17T06:50:00.000000000Z", True),
            ("2026-11-17T06:50:00.000000001Z", True),
            ("2026-11-17T07:00:29.999999999Z", True),
            ("2026-11-17T07:00:30.000000000Z", True),
            ("2026-11-17T07:00:30.000000001Z", False),
        )
        for stamp, accepted in cases:
            with self.subTest(stamp=stamp):
                if accepted:
                    edge.recent_preflight({"at": stamp}, NOW)
                else:
                    with self.assertRaisesRegex(ValueError, "preflight_is_not_recent"):
                        edge.recent_preflight({"at": stamp}, NOW)

    def test_fractional_reference_time_does_not_widen_boundaries(self):
        now = NOW.replace(microsecond=999999)
        for stamp in ("2026-11-17T06:50:00.999999000Z",
                      "2026-11-17T07:00:30.999999000Z"):
            edge.recent_preflight({"at": stamp}, now)
        for stamp in ("2026-11-17T06:50:00.999998999Z",
                      "2026-11-17T07:00:30.999999001Z"):
            with self.subTest(stamp=stamp):
                with self.assertRaisesRegex(ValueError, "preflight_is_not_recent"):
                    edge.recent_preflight({"at": stamp}, now)

    def test_missing_timezone_is_rejected(self):
        for suffix in ("", ".123", ".123456789"):
            with self.subTest(suffix=suffix):
                with self.assertRaisesRegex(ValueError, "preflight_time_has_no_zone"):
                    edge.recent_preflight({"at": "2026-11-17T07:00:00" + suffix}, NOW)
        with self.assertRaisesRegex(ValueError, "preflight_time_has_no_zone"):
            edge.recent_preflight({"at": "2026-11-17T07:00:00Z"}, NOW.replace(tzinfo=None))

    def test_malformed_calendar_fraction_and_zone_are_rejected(self):
        stamps = (
            "2026-11-17T07:00:00.Z", "2026-11-17T07:00:00.1234567890Z",
            "2026-11-17T07:00:00,123Z", "2026-11-17 07:00:00Z",
            "2026-11-17T07:00:00Z\n", " 2026-11-17T07:00:00Z",
            "2026-11-17T07:00:00+24:00", "2026-11-17T07:00:00+01:60",
            "2026-11-17T07:00:00+0100", "2026-11-17T07:00:00Z+00:00",
            "2026-02-30T07:00:00Z", "2026-13-17T07:00:00Z",
            "2026-11-17T24:00:00Z", "2026-11-17T07:00:60Z",
            "0000-11-17T07:00:00Z", "2026-11-17T07:00:00.１２３Z", "",
        )
        for stamp in stamps:
            with self.subTest(stamp=stamp):
                with self.assertRaisesRegex(ValueError, "preflight_time_invalid"):
                    edge.recent_preflight({"at": stamp}, NOW)

    def test_missing_or_nonstring_timestamp_is_rejected(self):
        for proof in ({}, {"at": None}, {"at": 123}, {"at": True}):
            with self.subTest(proof=proof):
                with self.assertRaisesRegex(ValueError, "preflight_time_missing"):
                    edge.recent_preflight(proof, NOW)

    def test_actual_forward_and_reverse_timestamps_without_input_mutation(self):
        # These are the public `at` strings from the failed 1330 operation.
        # All other authority fields and credentials below are synthetic.
        cases = (
            (False, ("2026-11-17T14:19:29.03096059Z",
                     "2026-11-17T14:19:30.401771108Z"),
             datetime.datetime(2026, 11, 17, 14, 19, 31, tzinfo=datetime.timezone.utc)),
            (True, ("2026-11-17T14:22:15.523375467Z",
                    "2026-11-17T14:22:16.751445679Z",
                    "2026-11-17T14:22:18.893766678Z"),
             datetime.datetime(2026, 11, 17, 14, 22, 19, tzinfo=datetime.timezone.utc)),
        )
        for reverse, stamps, at_original_observation in cases:
            with self.subTest(reverse=reverse):
                proof = fixture(reverse)
                keys = ["writer_runtime", "reader88_runtime"]
                if reverse:
                    keys.append("reader44_runtime")
                for key, stamp in zip(keys, stamps):
                    proof[key]["preflight"]["at"] = stamp
                original_bytes = json.dumps(proof, separators=(",", ":")).encode()
                original = copy.deepcopy(proof)
                direction = "reverse" if reverse else "forward"
                result = edge.validate_ready(proof, CONTRACT, direction, at_original_observation)
                self.assertEqual(result["direction"], direction)
                self.assertEqual(proof, original)
                self.assertEqual(json.dumps(proof, separators=(",", ":")).encode(), original_bytes)
                # A historical test is not permission to use these stale receipts again.
                with self.assertRaisesRegex(ValueError, "preflight_is_not_recent"):
                    edge.validate_ready(proof, CONTRACT, direction,
                                        at_original_observation + datetime.timedelta(seconds=601))


if __name__ == "__main__":
    unittest.main()
