import contextlib
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

path = Path(__file__).resolve().parents[1] / "scripts/build-ru-geo.py"
spec = importlib.util.spec_from_file_location("build_ru_geo_native", path)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def varint(value):
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out) + bytes([value])


def message(field, payload):
    return varint(field * 8 + 2) + varint(len(payload)) + payload


def integer(field, value):
    return varint(field * 8) + varint(value)


def fixture_database():
    def country(code, rows):
        return message(1, message(1, code.encode()) + b"".join(message(2, row) for row in rows))

    def cidr(ip, prefix):
        return message(1, ipaddress.ip_address(ip).packed) + integer(2, prefix)

    def domain(kind, value):
        return integer(1, kind) + message(2, value.encode())

    ip = country("OTHER", [cidr("192.0.2.1", 32)])
    ip += country("ru", [cidr("10.13.0.0", 16), cidr("::ffff:192.0.2.1", 128), cidr("2001:db8:0:1::", 64)])
    ip += country("PRIVATE", [cidr("10.0.0.0", 8)])
    site = country("OTHER", [domain(3, "unused.example")])
    site += country("category-ru", [domain(3, "п.рф"), domain(2, "suffix.example"),
                                    domain(0, "marker"), domain(1, "^skipped*"), domain(3, "")])
    site += country("CATEGORY-RU", [domain(2, "second.example")])
    return ip, site


def run_builder(destination, *, classifier=None, corrupt=False):
    ip, site = fixture_database()
    if corrupt:
        ip += b"\x0a\x7f\x00"
    fixture = dict(zip((tuple(builder.GEOIP_URLS), tuple(builder.GEOSITE_URLS)), (ip, site), strict=True))
    def fake_download(urls, target, _proxy):
        Path(target).write_bytes(fixture[tuple(urls)])
    environment = {} if classifier is None else {"BEZ_RU_GEO_ENGINE": str(classifier)}
    with (
        mock.patch.dict(builder.os.environ, environment, clear=True),
        mock.patch.object(builder.sys, "argv", [str(path), "--out", str(destination)]),
        mock.patch.object(builder, "download", side_effect=fake_download),
        mock.patch.object(builder, "validate") as validate,
        mock.patch.object(builder.os, "popen", return_value=io.StringIO("2026-01-02T03:04:05Z\n")),
        contextlib.redirect_stdout(io.StringIO()),
        contextlib.redirect_stderr(io.StringIO()),
    ):
        result = builder.main()
        validate.assert_called_once()
        return result


class RuGeoNativeTest(unittest.TestCase):
    def test_explicit_missing_native_engine_fails_without_writing_assets(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            with self.assertRaisesRegex(SystemExit, "RU geo Rust engine"):
                run_builder(output, classifier=Path(directory) / "missing")
            self.assertFalse(output.exists())


    @unittest.skipUnless(os.environ.get("BEZ_RU_GEO_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_native_entry_point_publishes_the_same_bytes_as_python(self):
        engine = os.environ["BEZ_RU_GEO_TEST_PLANNER_BIN"]
        with tempfile.TemporaryDirectory() as directory:
            legacy, native = (Path(directory) / name for name in ("legacy", "native"))
            self.assertEqual(run_builder(legacy), 0)
            self.assertEqual(run_builder(native, classifier=engine), 0)
            names = {"geoip.dat", "geosite.dat", "ru-domains.json", "singbox-ru-domains.json",
                     "singbox-ru-ips.json", "build-info.txt"}
            self.assertEqual({path.name for path in native.iterdir()}, names)
            for name in names:
                self.assertEqual((native / name).read_bytes(), (legacy / name).read_bytes(), name)
            ips = json.loads((native / "singbox-ru-ips.json").read_bytes())["rules"][0]["ip_cidr"]
            mapped = ipaddress.IPv6Address("::ffff:192.0.2.1").compressed
            self.assertEqual(ips, ["10.13.0.0/16", f"{mapped}/128", "2001:db8:0:1::/64"])

    @unittest.skipUnless(os.environ.get("BEZ_RU_GEO_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_native_rejects_truncation_before_replacing_existing_output(self):
        engine = os.environ["BEZ_RU_GEO_TEST_PLANNER_BIN"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "existing"
            output.mkdir()
            existing = output / "geoip.dat"
            existing.write_bytes(b"keep prior asset")
            with self.assertRaisesRegex(SystemExit, "RU geo Rust engine"):
                run_builder(output, classifier=engine, corrupt=True)
            self.assertEqual(existing.read_bytes(), b"keep prior asset")
            self.assertEqual(sorted(path.name for path in output.iterdir()), ["geoip.dat"])


if __name__ == "__main__":
    unittest.main()
