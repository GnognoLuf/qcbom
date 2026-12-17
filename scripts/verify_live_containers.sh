#!/usr/bin/env bash
# Copyright 2026 GnognoLuf
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CTX_DIR="${REPO_ROOT}/testdata/containers"
WORK_DIR="$(mktemp -d /tmp/qcbom-containers-XXXXXX)"
DEFAULT_QCBOM="${WORK_DIR}/qcbom"
[[ -x /tmp/qcbom-live ]] && DEFAULT_QCBOM="/tmp/qcbom-live"
DEFAULT_ASSERT="${WORK_DIR}/qcbom-container-assert.test"
[[ -x /tmp/qcbom-container-assert.test ]] && DEFAULT_ASSERT="/tmp/qcbom-container-assert.test"
QCBOM_BIN="${QCBOM_BIN:-${DEFAULT_QCBOM}}"
ASSERT_BIN="${ASSERT_BIN:-${DEFAULT_ASSERT}}"

RUNTIME="${CONTAINER_RUNTIME:-podman}"
if ! command -v "$RUNTIME" >/dev/null 2>&1; then
  RUNTIME="docker"
fi

CONTAINERS=(
  qcbom-c1-deb13-default
  qcbom-c2-deb13-p256
  qcbom-c3-ubu2404-nginx
  qcbom-c4-ubu2604-sshd
  qcbom-c5-ubu2404-sshd
  qcbom-live-tls
  qcbom-live-ssh
)

cleanup_containers() {
  for c in "${CONTAINERS[@]}"; do
    "$RUNTIME" rm -f "$c" >/dev/null 2>&1 || true
  done
}

cleanup() {
  cleanup_containers
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cleanup_containers
mkdir -p "$WORK_DIR"

if [[ ! -x "$QCBOM_BIN" ]]; then
  CGO_ENABLED=0 go -C "$REPO_ROOT" build -trimpath -o "$QCBOM_BIN" ./cmd/qcbom
fi
if [[ ! -x "$ASSERT_BIN" ]]; then
  CGO_ENABLED=0 go -C "$REPO_ROOT" test -c -tags=containers -o "$ASSERT_BIN" ./internal/probe
fi

echo "==> Building 4 test container images with ${RUNTIME}..."
"$RUNTIME" build -q -t qcbom-img-deb13-nginx \
  --build-arg BASE_IMAGE=docker.io/library/debian:13 \
  -f "${CTX_DIR}/Containerfile.nginx" "$CTX_DIR"

"$RUNTIME" build -q -t qcbom-img-ubu2404-nginx \
  --build-arg BASE_IMAGE=docker.io/library/ubuntu:24.04 \
  -f "${CTX_DIR}/Containerfile.nginx" "$CTX_DIR"

"$RUNTIME" build -q -t qcbom-img-ubu2604-sshd \
  --build-arg BASE_IMAGE=docker.io/library/ubuntu:26.04 \
  -f "${CTX_DIR}/Containerfile.sshd" "$CTX_DIR"

"$RUNTIME" build -q -t qcbom-img-ubu2404-sshd \
  --build-arg BASE_IMAGE=docker.io/library/ubuntu:24.04 \
  -f "${CTX_DIR}/Containerfile.sshd" "$CTX_DIR"

wait_tcp() {
  local port="$1"
  for _ in $(seq 1 50); do
    if (echo >/dev/tcp/127.0.0.1/"$port") >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: timed out waiting for localhost:${port}" >&2
  return 1
}

echo "==> Starting all 5 containers simultaneously for exact finding assertions..."
"$RUNTIME" run -d --name qcbom-c1-deb13-default -p 127.0.0.1:18441:8443 qcbom-img-deb13-nginx >/dev/null
"$RUNTIME" run -d --name qcbom-c2-deb13-p256 -p 127.0.0.1:18442:8443 qcbom-img-deb13-nginx \
  nginx -c /etc/nginx/qcbom-p256.conf -g "daemon off;" >/dev/null
"$RUNTIME" run -d --name qcbom-c3-ubu2404-nginx -p 127.0.0.1:18443:8443 qcbom-img-ubu2404-nginx >/dev/null
"$RUNTIME" run -d --name qcbom-c4-ubu2604-sshd -p 127.0.0.1:12221:2222 qcbom-img-ubu2604-sshd >/dev/null
"$RUNTIME" run -d --name qcbom-c5-ubu2404-sshd -p 127.0.0.1:12222:2222 qcbom-img-ubu2404-sshd >/dev/null

for p in 18441 18442 18443 12221 12222; do
  wait_tcp "$p"
done
sleep 0.4

echo "==> Running Go probe outcome assertions against all 5 live containers..."
"$ASSERT_BIN" -test.v -test.run TestLiveContainersExactOutcomes

for c in qcbom-c1-deb13-default qcbom-c2-deb13-p256 qcbom-c3-ubu2404-nginx qcbom-c4-ubu2604-sshd qcbom-c5-ubu2404-sshd; do
  "$RUNTIME" rm -f "$c" >/dev/null 2>&1 || true
done

run_cli_pair_on_standard_ports() {
  local label="$1"
  local tls_img="$2"
  local tls_conf="$3"
  local ssh_img="$4"
  local expected_hndl_rc="$5"
  local out_file="${WORK_DIR}/out.cbom.json"
  local sarif_file="${WORK_DIR}/out.sarif"

  echo "==> Acceptance CLI check [${label}] on localhost:8443 + localhost:2222..."
  "$RUNTIME" run -d --name qcbom-live-tls -p 127.0.0.1:8443:8443 "$tls_img" \
    nginx -c "$tls_conf" -g "daemon off;" >/dev/null
  "$RUNTIME" run -d --name qcbom-live-ssh -p 127.0.0.1:2222:2222 "$ssh_img" >/dev/null

  wait_tcp 8443
  wait_tcp 2222
  sleep 0.3

  "$QCBOM_BIN" probe --tls localhost:8443 --ssh localhost:2222 -o "$out_file"
  "$QCBOM_BIN" validate "$out_file"

  set +e
  "$QCBOM_BIN" check --cbom "$out_file" --pack hndl-baseline-2027 --format sarif > "$sarif_file"
  local actual_rc=$?
  set -e

  if [[ "$actual_rc" -ne "$expected_hndl_rc" ]]; then
    echo "ERROR: expected qcbom check exit code ${expected_hndl_rc}, got ${actual_rc}" >&2
    cat "$sarif_file" >&2
    exit 1
  fi

  python3 - "$out_file" "$sarif_file" "$expected_hndl_rc" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
sarif = json.load(open(sys.argv[2]))
expected_rc = int(sys.argv[3])
refs = {c["bom-ref"]: c for c in doc.get("components", [])}
assert "proto:tls:1.3:localhost:8443" in refs, f"missing proto:tls:1.3:localhost:8443 in {list(refs)}"
assert "proto:ssh:2.0:localhost:2222" in refs, f"missing proto:ssh:2.0:localhost:2222 in {list(refs)}"
assert sarif["version"] == "2.1.0", f"unexpected SARIF version: {sarif['version']}"
results = sarif["runs"][0]["results"]
if expected_rc == 0:
    assert len(results) == 0, f"expected 0 SARIF violations, got {results}"
else:
    assert len(results) > 0, "expected SARIF violations when exit code is 1"
print(f"   Verified {len(refs)} CBOM components & SARIF 2.1.0 ({len(results)} result(s), exit={expected_rc})")
PY

  "$RUNTIME" rm -f qcbom-live-tls qcbom-live-ssh >/dev/null 2>&1 || true
}

run_cli_pair_on_standard_ports \
  "Pair 1/3: debian:13 default + ubuntu:26.04 OpenSSH 10.2 (expect exit 0)" \
  "qcbom-img-deb13-nginx" "/etc/nginx/qcbom-default.conf" "qcbom-img-ubu2604-sshd" 0

run_cli_pair_on_standard_ports \
  "Pair 2/3: debian:13 prime256v1 + ubuntu:24.04 OpenSSH 9.6 (expect exit 1)" \
  "qcbom-img-deb13-nginx" "/etc/nginx/qcbom-p256.conf" "qcbom-img-ubu2404-sshd" 1

run_cli_pair_on_standard_ports \
  "Pair 3/3: ubuntu:24.04 OpenSSL 3.0 + ubuntu:26.04 OpenSSH 10.2 (expect exit 1)" \
  "qcbom-img-ubu2404-nginx" "/etc/nginx/qcbom-default.conf" "qcbom-img-ubu2604-sshd" 1

echo "==> ALL 5 LIVE CONTAINERS PASSED EXACT PROBE ASSERTIONS AND CYCLONEDX 1.7.2 DRAFT 7 VALIDATION!"
