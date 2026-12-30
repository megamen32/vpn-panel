#!/bin/bash
# Packs the archive people download for Linux: programs, engine and one command
# that installs them. Usage: pack-linux-client.sh RUNTIME ENGINE_DIR OUT_DIR
set -euo pipefail
export LC_ALL=C.UTF-8
runtime=$1 engine=$2 out=$3
source=$(cd "$(dirname "$0")/.." && pwd)
field() { node -p 'JSON.parse(require("fs").readFileSync(process.argv[1]))[process.argv[2]]' "$runtime/runtime-manifest.json" "$1"; }
name="BezVPN-$(field version)-$(field platform)"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$name/engine" "$out"
cp -R "$runtime" "$stage/$name/client"
install -m 755 "$engine/xray" "$stage/$name/engine/"
install -m 644 "$engine/geoip.dat" "$engine/geosite.dat" "$engine/LICENSE" "$stage/$name/engine/"
install -m 644 "$source/rust/bez-autoheal/assets/icon/app-256.png" "$stage/$name/bezvpn.png"
cat > "$stage/$name/setup" <<'SETUP'
#!/bin/sh
exec "$(dirname "$0")/client/bezvpn" setup "$@"
SETUP
chmod 755 "$stage/$name/setup"
cat > "$stage/$name/ПРОЧТИ.txt" <<'TEXT'
BezVPN для Linux

Установить:              ./setup
Сразу со своей подпиской: ./setup 'https://адрес-подписки'
Страница управления:     http://127.0.0.1:28110/
В терминале:             bezvpn on, bezvpn off, bezvpn status
Всё о командах:          bezvpn help full        (и для ИИ-агентов)
Удалить:                 bezvpn remove          (настройки останутся)
                         bezvpn remove --settings

Права администратора не нужны. Нужны systemd и curl.

Весь компьютер через VPN: bezvpn vpn setup    (один раз, спросит пароль)
                         bezvpn connection vpn
Для этого нужны sudo, nftables и iproute2.
TEXT
tar --create --gzip --owner=0 --group=0 --numeric-owner --sort=name \
  --mtime="@${SOURCE_DATE_EPOCH:-0}" --file "$out/$name.tar.gz" --directory "$stage" "$name"
(cd "$out" && sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256")
# The panel publishes the archive only with a receipt of what it was built from.
node --input-type=module - "$out/$name.tar.gz" "$runtime/runtime-manifest.json" <<'NODE'
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { basename } from "node:path";
const [file, manifest] = process.argv.slice(2), bytes = readFileSync(file);
const { sourceCommit, version, platform } = JSON.parse(readFileSync(manifest));
writeFileSync(file + ".json", JSON.stringify({ schema: "bez.desktop.installer.v1", sourceCommit, version, platform, file: basename(file), size: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex"), ...(process.env.BEZ_TEST_RELEASE_KEY ? { testBuild: true } : {}) }, null, 2) + "\n");
NODE
