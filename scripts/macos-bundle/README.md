# Portable macOS proxy bundle

This folder is no longer an installer. On macOS install the signed `BezVPN.pkg` package. `./setup install` only prints that advice.

If you installed the old bundle from this folder, run `./setup status` to see its state and `./setup uninstall` to remove its runtime files. Your servers.txt and the system network settings stay as they are. Keep servers.txt, generated configs/, and .runtime/ private.
