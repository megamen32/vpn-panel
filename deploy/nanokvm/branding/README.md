# BezVPN branding for stock NanoKVM v1.4.3

This is an offline static overlay, not a fork, server, or authentication implementation.
It leaves the Sipeed JavaScript bundles, KVM video/HID and login code untouched.
Only the stock HTML index, a local logo and a small independent deferred script
are involved. The Sipeed source/license remain available from the About panel.

Reviewed public vendor anchors:

- release [v1.4.3](https://github.com/sipeed/NanoKVM/releases/tag/v1.4.3),
  source commit `3b2ba7c0c1214f44da9d328f90bbdd025fac0413`;
- stock image `20260610_NanoKVM_Rev1_4_3.img`, official SHA-256
  `b03f3be9b556dd68c6175b90ae80abd04f256922580f66186befffa399c47f71`;
- source `web/index.html`, `web/src/components/head.tsx`,
  `web/src/pages/auth/login/index.tsx`, desktop `menu/index.tsx`,
  settings About `community.tsx`. Login uses img id=logo, vendor favicon
  `/sipeed.ico`, the menu grip uses `lucide-grip-vertical`, and the About
  modal contains the original GitHub project link;
- vendor ICO git blob `4a768a2b5b99ac57aa0585c69084e0631f4c9a51`,
  SHA-256 `0eb81193d3767d11a55a141f65069691483485554466a22a31fc460939d5c3f9`;
- original GPLv3 license file, git blob
  `f288702d2fa16d3cdf0035b15a9fcbc552cd88e7`, SHA-256
  `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`.

The official release contains only a full image, not a separately authenticated
compiled web-dist manifest. The image builder must verify the official image
digest, extract its public stock web directory, and record independently
verified SHA-256 values for the original `index.html`, `sipeed.ico` and every
regular file immediately in `assets/`. Do not create the manifest from an
already modified or personal device. The overlay checks that exact inventory and
digests, source anchors, single module script, and fixed release identifiers.
A supplied manifest is **not itself proof** of factory image origin.

Manifest shape (replace each example digest with a measured original digest):

```json
{
  "vendor_tag": "v1.4.3",
  "source_commit": "3b2ba7c0c1214f44da9d328f90bbdd025fac0413",
  "factory_image_sha256": "b03f3be9b556dd68c6175b90ae80abd04f256922580f66186befffa399c47f71",
  "files": {
    "index.html": "<sha256>",
    "sipeed.ico": "0eb81193d3767d11a55a141f65069691483485554466a22a31fc460939d5c3f9",
    "assets/index-EXAMPLE.js": "<sha256>"
  }
}
```

On an **exclusive ordinary directory of an offline image builder**, never on a
running board:

```sh
python3 deploy/nanokvm/branding/prepare.py apply --web-root "$STAGING_WEB" --manifest "$STOCK_MANIFEST"
python3 deploy/nanokvm/branding/prepare.py restore --web-root "$STAGING_WEB" --manifest "$STOCK_MANIFEST"
```

The overlay assets occupy `/bezvpn/{overlay.js,logo.svg,LICENSE-Sipeed.txt}`.
The separate BezVPN panel may occupy other files in the same directory.
An unknown existing file, unreviewed index, changed stock asset, symlink,
or incomplete manifest is a refusal without replacing existing files.
A repeated apply is a no-op. Restore only reconstructs byte-identical verified
stock index and unlinks the three exact overlay-owned files; the separate panel
and original vendor assets remain untouched. If interrupted after asset creation
but before index replacement, rerun with the same exact manifest.

Before distributing the gift image, retain the vendor's copyright/license
notices and provide the complete corresponding stock source and all exact
modification/build source under the applicable license terms. The About overlay
links the pinned upstream source and local original GPLv3 text. This source
candidate alone is not distribution or licensing acceptance.

Checks:

```sh
python3 -m unittest -q deploy/nanokvm/branding/test_branding.py
node deploy/nanokvm/branding/test_overlay.cjs
```

Synthetic staging and DOM fixtures only. No actual compiled image, vendor login,
or live browser has been verified here.
