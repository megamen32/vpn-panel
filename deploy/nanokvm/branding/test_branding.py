
import hashlib
import importlib.util
import sys
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("branding", Path(__file__).with_name("prepare.py"))
branding = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = branding
SPEC.loader.exec_module(branding)

def digest(data):
    return hashlib.sha256(data).hexdigest()

STOCK_ICON = b"synthetic immutable vendor icon"
STOCK_INDEX = (
    b'<!doctype html>\n<html><head>\n'
    b'<link rel="icon" type="image/svg+xml" href="/sipeed.ico" />\n'
    b'<title>NanoKVM</title>\n'
    b'<script type="module" crossorigin src="/assets/index-test.js"></script>\n'
    b'<link rel="stylesheet" crossorigin href="/assets/index-test.css">\n'
    b'</head><body><div id="root"></div></body></html>\n'
)
FILES = {"index.html": STOCK_INDEX, "sipeed.ico": STOCK_ICON,
         "assets/index-test.js": b"synthetic bundle", "assets/index-test.css": b"synthetic style"}
FIXTURE_PIN = branding.VendorPin(
    branding.PIN.tag, branding.PIN.commit, branding.PIN.image_sha256, digest(STOCK_ICON)
)

class BrandingTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "web"
        self.root.mkdir()
        (self.root / "assets").mkdir()
        for name, body in FILES.items():
            (self.root / name).write_bytes(body)
        self.manifest = {
            "vendor_tag": FIXTURE_PIN.tag,
            "source_commit": FIXTURE_PIN.commit,
            "factory_image_sha256": FIXTURE_PIN.image_sha256,
            "files": {name: digest(body) for name, body in FILES.items()},
        }

    def tearDown(self):
        self.temp.cleanup()

    def run_overlay(self, action="apply"):
        return branding.overlay(self.root, self.manifest, action=action, pin=FIXTURE_PIN)

    def test_apply_brand_login_about_and_restore_exact_bytes(self):
        (self.root / "bezvpn").mkdir()
        panel = self.root / "bezvpn/index.html"
        panel.write_bytes(b"independent panel")
        self.run_overlay()
        replaced = (self.root / "index.html").read_bytes()
        self.assertIn(b"<title>BezVPN</title>", replaced)
        self.assertIn(b'href="/bezvpn/logo.svg"', replaced)
        self.assertEqual(replaced.count(b"/bezvpn/overlay.js"), 1)
        overlay = (self.root / "bezvpn/overlay.js").read_text()
        self.assertIn('getElementById("logo")', overlay)
        self.assertIn("на основе Sipeed NanoKVM", overlay)
        self.assertIn("/bezvpn/LICENSE-Sipeed.txt", overlay)
        license = (self.root / "bezvpn/LICENSE-Sipeed.txt").read_bytes()
        self.assertEqual(digest(license), branding.LICENSE_SHA256)
        self.assertEqual((self.root / "sipeed.ico").read_bytes(), STOCK_ICON)
        self.assertEqual((self.root / "assets/index-test.js").read_bytes(), FILES["assets/index-test.js"])
        self.assertEqual(panel.read_bytes(), b"independent panel")
        self.run_overlay("restore")
        self.assertEqual((self.root / "index.html").read_bytes(), STOCK_INDEX)
        self.assertEqual(panel.read_bytes(), b"independent panel")
        self.assertFalse((self.root / "bezvpn/overlay.js").exists())
        self.run_overlay("restore")

    def test_idempotent_apply_does_not_rewrite(self):
        self.run_overlay()
        paths = [self.root / name for name in ("index.html", "bezvpn/overlay.js", "bezvpn/logo.svg", "bezvpn/LICENSE-Sipeed.txt")]
        before = [(item.read_bytes(), item.stat().st_ino, item.stat().st_mtime_ns) for item in paths]
        self.run_overlay()
        self.assertEqual(before, [(item.read_bytes(), item.stat().st_ino, item.stat().st_mtime_ns) for item in paths])

    def test_wrong_version_missing_bundle_or_digest_refuse_without_changes(self):
        for key in ("vendor_tag", "source_commit", "factory_image_sha256"):
            actual = self.manifest[key]
            self.manifest[key] = "wrong"
            with self.assertRaises(branding.Refused):
                self.run_overlay()
            self.manifest[key] = actual
            self.assertEqual((self.root / "index.html").read_bytes(), STOCK_INDEX)
            self.assertFalse((self.root / "bezvpn").exists())
        bundle = self.root / "assets/index-test.js"
        bundle.unlink()
        with self.assertRaises(branding.Refused):
            self.run_overlay()
        bundle.write_bytes(b"changed")
        with self.assertRaises(branding.Refused):
            self.run_overlay()
        bundle.write_bytes(FILES["assets/index-test.js"])
        del self.manifest["files"]["assets/index-test.js"]
        with self.assertRaises(branding.Refused):
            self.run_overlay()
        self.assertEqual((self.root / "index.html").read_bytes(), STOCK_INDEX)
        self.assertFalse((self.root / "bezvpn").exists())

    def test_unknown_existing_destination_and_tampered_restore_are_never_overwritten(self):
        (self.root / "bezvpn").mkdir()
        owned = self.root / "bezvpn/overlay.js"
        owned.write_text("unrelated file")
        with self.assertRaises(branding.Refused):
            self.run_overlay()
        self.assertEqual(owned.read_text(), "unrelated file")
        self.assertEqual((self.root / "index.html").read_bytes(), STOCK_INDEX)
        owned.unlink()
        self.run_overlay()
        patched = (self.root / "index.html").read_bytes()
        owned.write_text("modified after installation")
        with self.assertRaises(branding.Refused):
            self.run_overlay("restore")
        self.assertEqual(owned.read_text(), "modified after installation")
        self.assertEqual((self.root / "index.html").read_bytes(), patched)

    def test_symlink_and_unknown_stock_index_refuse(self):
        path = self.root / "assets/index-test.js"
        external = Path(self.temp.name) / "outside"
        external.write_bytes(FILES["assets/index-test.js"])
        path.unlink()
        path.symlink_to(external)
        with self.assertRaises(branding.Refused):
            self.run_overlay()
        path.unlink()
        path.write_bytes(FILES["assets/index-test.js"])
        bad_index = STOCK_INDEX.replace(b"NanoKVM", b"unreviewed vendor title")
        (self.root / "index.html").write_bytes(bad_index)
        self.manifest["files"]["index.html"] = digest(bad_index)
        with self.assertRaises(branding.Refused):
            self.run_overlay()
        self.assertEqual((self.root / "index.html").read_bytes(), bad_index)
        self.assertFalse((self.root / "bezvpn").exists())

if __name__ == "__main__":
    unittest.main()
