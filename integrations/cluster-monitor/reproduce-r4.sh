#!/usr/bin/env bash
# Evaluation permission required for executing proprietary source. No production access.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
test "$(git rev-parse HEAD)" = "${CODEBUILD_RESOLVED_SOURCE_VERSION:-$(git rev-parse HEAD)}"
OUT="$(realpath -m "${1:?usage: reproduce-r4.sh new-output-directory}")"
mkdir "$OUT"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/logs" "$WORK/vectors"
python3 -m venv "$WORK/venv"
P="$WORK/venv/bin/python"
"$P" -m pip install --disable-pip-version-check --no-input -e '.[dev]' 'z3-solver==4.13.3.0' -r integrations/cluster-monitor/requirements-acvp.txt
git clone --quiet https://github.com/tdealer01-crypto/tdealer01-crypto-dsg-control-plane.git "$WORK/verifier"
git -C "$WORK/verifier" checkout --quiet --detach c3b4104289d9e039b0a15bca4842868af4f2707f
test "$(git -C "$WORK/verifier" rev-parse HEAD)" = c3b4104289d9e039b0a15bca4842868af4f2707f
export PYTHONPATH="$WORK/verifier/plugins/dsg-local-verification"
"$P" -m unittest discover -s "$PYTHONPATH/tests" -v 2>&1 | tee "$WORK/logs/standalone.log"
"$P" -m unittest discover -s integrations/cluster-monitor -p 'test_*.py' -v 2>&1 | tee "$WORK/logs/cluster.log"
"$P" -m unittest discover -s integrations/mesh-monitor/tests -v 2>&1 | tee "$WORK/logs/mesh.log"
DSG_QA_EVIDENCE_DIR="$OUT" "$P" -m pytest -q -rs -s tests 2>&1 | tee "$WORK/logs/runtime.log"
for name in ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204; do
  mkdir "$WORK/vectors/$name"
  curl --fail --silent --show-error --location --retry 2 --max-time 60 "https://raw.githubusercontent.com/usnistgov/ACVP-Server/65370b861b96efd30dfe0daae607bde26a78a5c8/gen-val/json-files/$name/internalProjection.json" -o "$WORK/vectors/$name/internalProjection.json"
done
"$P" integrations/cluster-monitor/acvp_verify.py --vectors "$WORK/vectors" --output "$OUT/acvp-report.json"
args=()
if [[ "${DSG_QA_EMIT_ARTIFACTS:-0}" == 1 ]]; then args+=(--emit); fi
"$P" integrations/cluster-monitor/pack_evidence.py "$OUT" --logs "$WORK/logs" "${args[@]}"
