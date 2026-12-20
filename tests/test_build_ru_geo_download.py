import importlib.util
import pathlib
import urllib.error

import pytest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "build-ru-geo.py"


def load_module():
    spec = importlib.util.spec_from_file_location("build_ru_geo", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeResponse:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self.body


def fake_build_opener(attempts, proxy_works):
    def build_opener(handler):
        proxied = bool(handler.proxies)

        class Opener:
            def open(self, request, timeout):
                attempts.append((request.full_url, proxied))
                if proxied and not proxy_works:
                    raise urllib.error.URLError(ConnectionResetError(104, "reset"))
                return FakeResponse(b"x" * 2000)

        return Opener()

    return build_opener


def test_falls_back_to_direct_when_proxy_fails(tmp_path, monkeypatch):
    module = load_module()
    attempts = []
    monkeypatch.setattr(module.urllib.request, "build_opener", fake_build_opener(attempts, proxy_works=False))
    target = tmp_path / "geo.dat"
    module.download(["https://a.example/geo.dat", "https://b.example/geo.dat"], str(target), "http://proxy:3127")
    assert attempts == [
        ("https://a.example/geo.dat", True),
        ("https://b.example/geo.dat", True),
        ("https://a.example/geo.dat", False),
    ]
    assert target.read_bytes() == b"x" * 2000


def test_uses_proxy_first_when_it_works(tmp_path, monkeypatch):
    module = load_module()
    attempts = []
    monkeypatch.setattr(module.urllib.request, "build_opener", fake_build_opener(attempts, proxy_works=True))
    module.download(["https://a.example/geo.dat"], str(tmp_path / "geo.dat"), "http://proxy:3127")
    assert attempts == [("https://a.example/geo.dat", True)]


def test_without_proxy_goes_direct_only(tmp_path, monkeypatch):
    module = load_module()
    attempts = []
    monkeypatch.setattr(module.urllib.request, "build_opener", fake_build_opener(attempts, proxy_works=False))
    module.download(["https://a.example/geo.dat"], str(tmp_path / "geo.dat"), None)
    assert attempts == [("https://a.example/geo.dat", False)]


def test_all_routes_failing_exits(tmp_path, monkeypatch):
    module = load_module()

    def build_opener(handler):
        class Opener:
            def open(self, request, timeout):
                raise urllib.error.URLError(ConnectionResetError(104, "reset"))

        return Opener()

    monkeypatch.setattr(module.urllib.request, "build_opener", build_opener)
    with pytest.raises(SystemExit):
        module.download(["https://a.example/geo.dat"], str(tmp_path / "geo.dat"), "http://proxy:3127")
