#!/usr/bin/env bash
# GitHub-hosted runner only. Nothing here writes a public registry or Store.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "$(uname -m)" = aarch64
test "${GITHUB_REF:-}" = refs/heads/acceptance/haos-supervisor-lab-20261220

lab="${RUNNER_TEMP:?}/haos-lab"
mkdir -p "$lab/tls" "$lab/auth" "$lab/http" "$lab/docker"
chmod 700 "$lab" "$lab/docker"
export DOCKER_CONFIG="$lab/docker"
umask 077
registry=registry.bezvpn.test
public=ghcr.io/megamen32/vpn-panel-haos-smart-edge
baseline="$public@sha256:5f18d23e496ce3dcbf9ce8f303618d3d2d19da29ecbc11bdd3c88881543ef272"
candidate=ghcr.io/megamen32/aarch64-vpn-panel-haos-smart-edge:lab
stage="$registry/vpn-panel-haos-smart-edge"

sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends qemu-system-arm qemu-utils qemu-efi-aarch64 dnsutils   python3-pexpect python3-yaml apache2-utils

curl --proto '=https' --retry 3 -fsSL -o "$lab/haos.qcow2.xz" \
  https://github.com/home-assistant/operating-system/releases/download/17.3/haos_generic-aarch64-17.3.qcow2.xz
printf '%s  %s\n' f5b2f350557cfff91b4d2e33777b623c0203858d94a116b29962c8147ab456e5 \
  "$lab/haos.qcow2.xz" | sha256sum -c
xz -d "$lab/haos.qcow2.xz"
qemu-img resize "$lab/haos.qcow2" 32G

curl --proto '=https' --retry 3 -fsSL -o "$lab/baseline-config.yaml" \
  https://raw.githubusercontent.com/megamen32/haos-smart-edge-addons/69b2577dd487b7aafe1744a7375a24f96547ca91/transparent-smart-edge/config.yaml
cp "$1" "$lab/candidate-config.yaml"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=BezVPN disposable CI registry CA' \
  -keyout "$lab/ca.key" -out "$lab/tls/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=BezVPN disposable CI registry' \
  -keyout "$lab/tls/server.key" -out "$lab/server.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$registry" > "$lab/leaf.cnf"
openssl x509 -req -days 1 -in "$lab/server.csr" -CA "$lab/tls/ca.crt" -CAkey "$lab/ca.key" \
  -CAcreateserial -out "$lab/tls/server.crt" -extfile "$lab/leaf.cnf" >/dev/null 2>&1

openssl rand -hex 24 > "$lab/registry-password"
htpasswd -nBi bezvpn-fixture < "$lab/registry-password" > "$lab/auth/htpasswd"
sudo install -d "/etc/docker/certs.d/$registry"
sudo install -m 0644 "$lab/tls/ca.crt" "/etc/docker/certs.d/$registry/ca.crt"
sudo cp /etc/hosts "$lab/original-hosts"
trap 'docker rm -f bezvpn-disposable-registry >/dev/null 2>&1 || true; sudo rm -f "/etc/docker/certs.d/$registry/ca.crt"; sudo sh -c '\''cat "$1" > /etc/hosts'\'' sh "$lab/original-hosts"' EXIT
printf '\n127.0.0.1 %s # bezvpn-supervisor-lab\n' "$registry" | sudo tee -a /etc/hosts >/dev/null
test "$(getent ahostsv4 "$registry" | awk 'NR==1 {print $1}')" = 127.0.0.1
docker run --name bezvpn-disposable-registry -d -p 127.0.0.1:443:5000 \
  -e REGISTRY_HTTP_TLS_CERTIFICATE=/tls/server.crt -e REGISTRY_HTTP_TLS_KEY=/tls/server.key \
  -e REGISTRY_AUTH=htpasswd -e REGISTRY_AUTH_HTPASSWD_REALM=BezVPN-Lab \
  -e REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd \
  -v "$lab/tls:/tls:ro" -v "$lab/auth:/auth:ro" registry:2 >/dev/null

for retry in {1..15}; do
  code="$(curl --silent --noproxy "$registry" --cacert "$lab/tls/ca.crt" --output /dev/null --write-out '%{http_code}' "https://$registry/v2/" || true)"
  if [[ "$code" == 401 ]]; then break; fi
  sleep 2
done
test "$code" = 401
docker login "$registry" -u bezvpn-fixture --password-stdin < "$lab/registry-password"
docker pull --platform linux/arm64 "$baseline"
for pair in "$baseline 0.1.40 baseline" "$candidate 0.1.41 candidate"; do
  read -r image version key <<< "$pair"
  test "$(docker image inspect --format '{{.Architecture}}' "$image")" = arm64
  docker image inspect --format '{{.Id}}' "$image" > "$lab/$key-image-id"
  docker tag "$image" "$stage:$version"
  docker push "$stage:$version"
done
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$candidate")" = "$CANDIDATE_SHA"
/usr/bin/python3 -B scripts/acceptance/haos_supervisor_guest.py
