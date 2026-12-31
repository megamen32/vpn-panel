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

The canonical measured manifest is [`stock-v1.4.3.json`](stock-v1.4.3.json).
Its file SHA-256 is `7aca931d1aa0266b1a316cfd7a9a48b92687f5bd1255dbe3c429cba3986668ac`.
It uses the original manifest schema directly: the file map contains only
paths and SHA-256 digests. The measured byte counts are recorded below rather
than introducing a second manifest format.

| Web-root relative path | Bytes |
| --- | ---: |
| `assets/CheckOutlined-BvKkjXFD.js` | 480 |
| `assets/LockOutlined-79Ns4cnv.js` | 174136 |
| `assets/auth-FaPQC8R8.js` | 92300 |
| `assets/direct.worker-D52O-8Xl.js` | 2065 |
| `assets/encrypt-BiP12_0f.js` | 70128 |
| `assets/head-CPMjkkIF.js` | 50632 |
| `assets/index-0EAb4aKi.js` | 4351 |
| `assets/index-B-SPelWm.css` | 4827 |
| `assets/index-BlYkK3zg.css` | 34439 |
| `assets/index-C9c0nyB2.js` | 1000330 |
| `assets/index-C_EGeJg1.js` | 53839 |
| `assets/index-Co8xUkiq.js` | 3255 |
| `assets/index-CwDgxTOQ.js` | 24327 |
| `assets/index-DEjtCCTj.js` | 942018 |
| `assets/index-DrlLKa8f.css` | 3012 |
| `assets/index-aWFbNy-m.js` | 2453 |
| `assets/index-ntyEuQBX.js` | 295001 |
| `assets/network-zCe-6ha4.js` | 1900 |
| `index.html` | 456 |
| `sipeed.ico` | 16958 |
| **Total (20 files)** | **2776907** |

### Reproduce the factory observation

Use the official image as an ordinary **read-only input file**, not a block
device or a mounted volume. The observation used Linux `debugfs` 1.47.0
(5-Feb-2023), from an already running Linux environment. It opened the exact
ext4 root partition at byte offset 16777728 in the original 1627390464-byte
image; no partition copy or filesystem mount was required.

From this repository root, set `FACTORY_IMAGE` to the absolute path of the official downloaded
file, verify it is an ordinary non-symlink file and run:

```sh
set -eu
test -f "$FACTORY_IMAGE"
test ! -L "$FACTORY_IMAGE"
test "$(wc -c < "$FACTORY_IMAGE" | tr -d '[:space:]')" = 1627390464
test "$(sha256sum "$FACTORY_IMAGE" | cut -d' ' -f1)" = b03f3be9b556dd68c6175b90ae80abd04f256922580f66186befffa399c47f71
ROOTFS="$FACTORY_IMAGE?offset=16777728"
STOCK_MANIFEST=deploy/nanokvm/branding/stock-v1.4.3.json
WORK=$(mktemp -d /tmp/nanokvm-web.XXXXXX)
STAGING_WEB="$WORK/stock"
mkdir -m 700 "$STAGING_WEB" "$STAGING_WEB/assets"
debugfs -R 'ls -l /kvmapp/server/web/assets' "$ROOTFS"
python3 -c 'import json,sys; print(*sorted(json.load(open(sys.argv[1]))["files"]),sep=chr(10))' "$STOCK_MANIFEST" > "$WORK/members"
while IFS= read -r name; do
    debugfs -R "stat /kvmapp/server/web/$name" "$ROOTFS"
    debugfs -R "dump /kvmapp/server/web/$name $STAGING_WEB/$name" "$ROOTFS"
done < "$WORK/members"
test "$(sha256sum "$FACTORY_IMAGE" | cut -d' ' -f1)" = b03f3be9b556dd68c6175b90ae80abd04f256922580f66186befffa399c47f71
```

Never use `debugfs -w`. Check the directory listing against the 18 asset
paths in the manifest and confirm that all 20 listed files are regular,
have a single link, and have factory UID/GID 0, mode 0644 and the sizes
above. Run the existing overlay verifier only on a separate, exclusive
copy of these extracted public files. It checks every content digest and
inventory before any mutation.

```sh
cp -R "$STAGING_WEB" "$WORK/overlay-test"
python3 deploy/nanokvm/branding/prepare.py apply --web-root "$WORK/overlay-test" --manifest "$STOCK_MANIFEST"
python3 deploy/nanokvm/branding/prepare.py apply --web-root "$WORK/overlay-test" --manifest "$STOCK_MANIFEST"
python3 deploy/nanokvm/branding/prepare.py restore --web-root "$WORK/overlay-test" --manifest "$STOCK_MANIFEST"
while IFS= read -r name; do
    cmp "$STAGING_WEB/$name" "$WORK/overlay-test/$name"
done < "$WORK/members"
```

### Actual offline result

On 2026-12-31 the official file's SHA-256 matched the pin before and after
extraction. The actual separately extracted public copy passed apply,
repeated apply, and restore (exit 0 each) with branding source commit
`5b32748095b859b579811ba322fbb85c24c1c73b`. The stock index SHA-256
`ba7231d3f0320edaffec6c4881d8e6713e82dd62a599e17ee3bff843013de936`
became
`97af49ee0e7b8453f2bd880012979f680c8db28ecf10dd210b0028c2c82ea52c`
after apply. The original bundle hashes remained unchanged; all 20 original
hashes and the index mode were restored. After a fictional modification
to one copied asset, apply refused with exit 1 before writing an overlay.
The vendor icon and GPL text also matched their pinned digests.

This is actual offline public-file acceptance, not a physical board boot,
browser/login, network or personalized gift-image acceptance. No vendor
web bundle or image is stored in this repository.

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

The automated tests use synthetic staging and DOM fixtures. The measured
offline factory-file result is above; no vendor login or live browser has
been verified here.
