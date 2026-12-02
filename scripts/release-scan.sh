#!/usr/bin/env bash
set -euo pipefail
[[ $# == 3 ]] || { echo 'Usage: release-scan.sh IMAGE ARCH OUTPUT_DIR' >&2; exit 2; }
image=$1 arch=$2 output=$3
version=0.77.0
case "$arch" in
  amd64) platform=64bit ;;
  arm64) platform=ARM64 ;;
  *) exit 2 ;;
esac
mkdir -p "$output"
output=$(realpath "$output")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
asset="trivy_${version}_Linux-${platform}.tar.gz"
checksums="trivy_${version}_checksums.txt"
base="https://github.com/aquasecurity/trivy/releases/download/v${version}"
(
  cd "$work"
  curl --fail --silent --show-error --location --retry 3 -O "$base/$asset" -O "$base/$checksums"
  awk -v file="$asset" '$2 == file || $2 == "*" file {print; n++} END {if(n != 1) exit 1}' "$checksums" > selected.sha256
  sha256sum --check selected.sha256
  tar -xzf "$asset" trivy
)
"$work/trivy" --version
# Use the local image only; never silently scan a remote tag instead.
"$work/trivy" image --image-src docker --scanners vuln --format json \
  --output "$output/vulnerabilities-$arch.json" --exit-code 0 "$image"
"$work/trivy" image --image-src docker --scanners vuln --format cyclonedx \
  --output "$output/sbom-$arch.cdx.json" "$image"
# Fail closed on all HIGH/CRITICAL findings, including those without a fix.
jq -e '(.Results // []) | any(.[]; (.Vulnerabilities // []) | any(.[]; .Severity == "HIGH" or .Severity == "CRITICAL")) | not' \
  "$output/vulnerabilities-$arch.json"
# Reject an empty scan or SBOM: the scratch image must contain Go modules.
jq -e 'any(.Results[]?; .Type == "gobinary")' "$output/vulnerabilities-$arch.json"
jq -e '.bomFormat == "CycloneDX" and (.components | length > 0)' "$output/sbom-$arch.cdx.json"
