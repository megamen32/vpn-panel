# BezVPN for Android

The application is a window around the page that every BezVPN shows, and the
place where Android opens the tunnel. Everything else is the common client:

| Part | What it does |
| --- | --- |
| `android/Main.java` | the window: opens the page, shows the question of Android, saves a report |
| `android/Tunnel.java` | the VPN service: keeps the client running, opens and closes the tunnel, the notification |
| `android/Client.java` | starts the common client and presses the buttons of its page |
| `android/PastVpn.java` | the applications that go past the VPN |
| `android/Network.java` | writes down which network the phone is on |
| `libbezvpn.so` | `bezvpn serve` from `rust/bez-autoheal`, the same as on a computer |
| `libbezvpn-engine.so` | keeps Xray running and hands the tunnel to it |
| `libxray.so`, `libcurl.so` | Xray, the only engine, and curl, which Android does not have |

They are programs. Android agrees to run only files that came with the
application and are named like libraries.

## How it works

The service starts the client, and the client answers on 127.0.0.1:28110. Other
applications can reach that address too, so it answers only to a request with
the key that the service made up at the start.

The client asks the application through the socket `files/bezvpn/application.sock`,
one word at a time: `permit` (may we be a VPN?), `open` (the answer comes with
the open tunnel) and `close`. Xray reads the tunnel itself. The application is
outside its own tunnel, so nothing goes in circles.

Names get an address from 198.18.0.0/15 at once, and Xray decides by the name:
through the VPN or directly. Home addresses always go directly.

Other applications cannot use the engine either. Its SOCKS and HTTP addresses ask
for a password that the client makes up at every start and gives to its own
programs, its control is the file `files/bezvpn/engine-api.sock`, and the
entrances that only a computer needs do not exist (`policy/own_entrances.rs`).

An application that must not go through the VPN at all, such as a phone line over
UDP, is named in the file `files/bezvpn/past-vpn-apps`, one package a line. Android
then gives it the ordinary network and the names of that network. Updates keep the
file. It is read when the VPN is switched on. The page has no button for it yet,
so the file needs root or `run-as` in a debuggable build.

The parts of the client that only Android needs are
`native_cli/android.rs`, `native_cli/android_tunnel.rs`, `runtime_cli/android.rs`,
`bin/native_xray/android_tun.rs`, `policy/android_tunnel.rs`,
`policy/own_entrances.rs` and `adapters/android_network.rs`.

## Known limits

- Subscriptions with TUIC servers work without those servers, Xray has no TUIC.

## Build on Linux x86_64

You need JDK 17, Rust 1.82.0 with the targets `aarch64-linux-android`
(phone) and `x86_64-linux-android` (x64 emulator), and the Android SDK with
`platforms;android-35`, `build-tools;35.0.0` and `ndk;27.2.12479018`.
Install only the target for the architecture you build. The rest is downloaded
and compared with `dependencies.sh`.

    ANDROID_HOME=/opt/android BEZ_RELEASE_VERSION=1.6.0 ./build.sh /tmp/out
    ANDROID_HOME=/opt/android BEZ_MOBILE_ARCH=x64 BEZ_RELEASE_VERSION=1.6.0 ./build.sh /tmp/out

| Variable | Meaning |
| --- | --- |
| `BEZ_MOBILE_ARCH=x64` | for the emulator |
| `BEZ_HOME_SITE` | the site whose sign-in the page offers |
| `BEZ_KEYSTORE`, `BEZ_KEYSTORE_PASSWORD_FILE` | the key of a release; a test key otherwise |
| `BEZ_DEBUGGABLE=1` | lets `adb shell run-as` look inside |

Android updates an application only with the same key. Losing the key of
a release means that nobody can update any more, so it lies on the owner's computer
with a copy elsewhere, never on a server or here, and the file is signed there:

    apksigner sign --ks android-release.keystore --ks-pass env:PASSWORD BezVPN.apk

The certificate of a release has the SHA-256
`ccda3e1a69d07ed4dccb518dfb231be420f24551e12bf8b83c2eb1808ae0dcfb`.

A phone with a build signed for tests moves to the release key without losing its
settings, once, through a file signed with both. Do not give such a file to other
people.

    apksigner rotate --out lineage --old-signer --ks test.keystore \
      --new-signer --ks android-release.keystore
    apksigner sign --ks test.keystore --next-signer --ks android-release.keystore \
      --lineage lineage --rotation-min-sdk-version 28 BezVPN.apk

## Reboot and update smoke test (Android 15 emulator)

Use an isolated emulator, the `x64` build and the default **test** signing key.
Build two APKs with increasing `BEZ_RELEASE_VERSION` (or `BEZ_VERSION_CODE`).
The output name contains the release version and architecture. If changing
only `BEZ_VERSION_CODE`, use separate output directories so the second build
does not overwrite the first:

    ANDROID_HOME=/opt/android BEZ_MOBILE_ARCH=x64 BEZ_RELEASE_VERSION=1.6.0 BEZ_VERSION_CODE=1060000 ./build.sh /tmp/bez-old
    ANDROID_HOME=/opt/android BEZ_MOBILE_ARCH=x64 BEZ_RELEASE_VERSION=1.6.0 BEZ_VERSION_CODE=1060001 ./build.sh /tmp/bez-new

Install the lower version, import an emulator test subscription, change a
setting and connect the VPN. To confirm that the HTTPS probe did not go
direct, use Full routing and check the test exit's access log for the probe
host. Do not use a physical device.

1. With Android's Always-on VPN off, run the reboot check below in `normal`
   mode. The test only dismisses the swipe lock: it does not open BezVPN.
2. In Android **Settings → Network & internet → VPN → BezVPN**, enable
   **Always-on VPN**, then repeat in `always-on` mode. Both runs must report
   the new boot count, the active BezVPN and an HTTPS 2xx.
3. Put the higher version in the emulator's Downloads. In BezVPN go to
   **Расширенные → Приложение → Установить обновление из APK**. Allow installs
   from this source in Android if asked, select the APK and confirm
   **Update** in Android's installer. Do not use `adb install` for this step.
   Confirm that the installed version increased, the changed setting and
   subscription are still there, and the VPN can carry the same HTTPS probe.

For the reboot check, push the x64 `curl` built by `build-curl.sh` and a test
CA bundle to `/data/local/tmp` (`chmod 755` the curl). The probe runs as the
emulator shell UID, outside the BezVPN app:

    mobile/check-emulator-reboot.sh emulator-5554 normal \
      /data/local/tmp/bez-smoke-curl /data/local/tmp/bez-smoke-ca.pem https://example.com

Updates from the page are user-confirmed APK installs, not desktop-style
automatic component updates. Android enforces signing identity; the update
APK must be signed with the same key as the installed app. A test build
cannot update a release build.
