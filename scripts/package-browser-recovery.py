#!/usr/bin/env python3
"""Build a reproducible Chrome extension archive without runtime credentials."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tempfile
import zipfile

HOST_NAME = "com.bezrabotnyi.bez.recovery"
ALLOWED_PERMISSIONS = {
    "nativeMessaging", "webRequest", "webNavigation", "storage", "tabs", "alarms", "proxy", "scripting",
}
ASSET_SUFFIXES = {".json", ".js", ".mjs", ".html", ".css", ".svg", ".png"}
EXCLUDED_PARTS = {"test", "tests", "node_modules", "__pycache__"}
MAX_ASSET_BYTES = 1024 * 1024
MAX_PACKAGE_BYTES = 4 * 1024 * 1024


def extension_id(public_key):
    try:
        der = base64.b64decode(public_key, validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError("Invalid extension identity public key") from error
    if not der:
        raise ValueError("Empty extension identity public key")
    digest = hashlib.sha256(der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(char, 16)) for char in digest)


def local_entry(value):
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("Invalid extension entry point")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or ":" in value:
        raise ValueError("Extension entry point must be a local relative path")
    return str(path)


def validate_manifest(manifest, identity):
    if manifest.get("manifest_version") != 3:
        raise ValueError("Only Manifest V3 is supported")
    if identity.get("host_name") != HOST_NAME or identity.get("protocol_version") != 1:
        raise ValueError("Native host identity or protocol mismatch")
    key = manifest.get("key")
    if key != identity.get("public_key") or extension_id(key) != identity.get("extension_id"):
        raise ValueError("Chrome extension identity does not match the native host")
    permissions = manifest.get("permissions", [])
    if not isinstance(permissions, list) or not all(isinstance(item, str) for item in permissions):
        raise ValueError("Invalid extension permissions")
    if not set(permissions) <= ALLOWED_PERMISSIONS:
        raise ValueError("Unexpected extension permission")
    if not {"nativeMessaging", "webRequest", "storage"} <= set(permissions):
        raise ValueError("Required extension permissions are missing")
    if manifest.get("host_permissions") != ["https://*/*"]:
        raise ValueError("Host permissions must be limited to HTTPS")
    if manifest.get("externally_connectable") or manifest.get("optional_permissions"):
        raise ValueError("External messaging and optional permissions are not part of this package")
    background = manifest.get("background", {})
    if not isinstance(background, dict) or background.get("type") != "module":
        raise ValueError("A local module service worker is required")
    entries = [local_entry(background.get("service_worker"))]
    action = manifest.get("action", {})
    if isinstance(action, dict) and action.get("default_popup"):
        entries.append(local_entry(action["default_popup"]))
    if manifest.get("options_page"):
        entries.append(local_entry(manifest["options_page"]))
    for icon in manifest.get("icons", {}).values():
        entries.append(local_entry(icon))
    return entries


def collect_assets(source):
    assets = {}
    total = 0
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source)
        if any(part.startswith(".") or part in EXCLUDED_PARTS for part in relative.parts):
            continue
        if path.is_symlink():
            raise ValueError("Symbolic links are not allowed in an extension package")
        if not path.is_file() or path.suffix not in ASSET_SUFFIXES:
            continue
        size = path.stat().st_size
        if size > MAX_ASSET_BYTES:
            raise ValueError("Extension asset exceeds the size limit")
        body = path.read_bytes()
        total += len(body)
        if total > MAX_PACKAGE_BYTES or len(assets) >= 128:
            raise ValueError("Extension package exceeds the size limit")
        assets[relative.as_posix()] = body
    for required in ("manifest.json", "identity.json"):
        if required not in assets:
            raise ValueError("Missing required extension entry: " + required)
    manifest = json.loads(assets["manifest.json"])
    identity = json.loads(assets["identity.json"])
    for entry in validate_manifest(manifest, identity):
        if entry not in assets:
            raise ValueError("Missing extension entry point: " + entry)
    return assets, identity


def build_archive(assets):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, body in sorted(assets.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, body, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return output.getvalue()


def write_atomic(destination, body):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        raise ValueError("Output must not be a symbolic link")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".bez-browser-", dir=destination.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path,
                        default=Path(__file__).resolve().parents[1] / "browser" / "bez-recovery")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve()
    destination = args.output.absolute()
    if not source.is_dir():
        raise ValueError("Extension source directory is missing")
    if destination.resolve().is_relative_to(source):
        raise ValueError("Package output must be outside the extension source")
    assets, identity = collect_assets(source)
    body = build_archive(assets)
    write_atomic(destination, body)
    print(json.dumps({
        "output": str(destination),
        "extension_id": identity["extension_id"],
        "native_host": HOST_NAME,
        "files": len(assets),
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("Browser package validation failed: " + str(error), file=sys.stderr)
        sys.exit(1)
