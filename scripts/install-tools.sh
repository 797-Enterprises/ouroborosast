#!/usr/bin/env bash
# Install pinned, checksum-verified OpenGrep and OPA binaries into ./.tools/bin.
# Used identically by local dev and CI so both run the same scanner and policy engine.
set -euo pipefail

OPENGREP_VERSION="${OPENGREP_VERSION:-v2.1.0}"
OPA_VERSION="${OPA_VERSION:-v1.23.0}"
SNYK_VERSION="${SNYK_VERSION:-v1.1308.4}"
INSTALL_SNYK="${INSTALL_SNYK:-0}"   # 1 = also install the Snyk CLI (needed for snyk-code / snyk-sca scanners)
DEST="${TOOLS_DIR:-$(cd "$(dirname "$0")/.." && pwd)/.tools/bin}"

os="$(uname -s)"
arch="$(uname -m)"
case "${os}/${arch}" in
  Linux/x86_64)  og_asset="opengrep_linux_x86";     opa_asset="opa_linux_amd64_static"; snyk_asset="snyk-linux" ;;
  Linux/aarch64) og_asset="opengrep_linux_aarch64"; opa_asset="opa_linux_arm64_static"; snyk_asset="snyk-linux-arm64" ;;
  Darwin/arm64)  og_asset="opengrep_osx_arm64";     opa_asset="opa_darwin_arm64";       snyk_asset="snyk-macos-arm64" ;;
  Darwin/x86_64) og_asset="opengrep_osx_x86";       opa_asset="opa_darwin_amd64";       snyk_asset="snyk-macos" ;;
  *) echo "unsupported platform ${os}/${arch}" >&2; exit 1 ;;
esac

# sha256 digests published on the GitHub releases (pinned; bump together with the version).
expected_sha() { # bash 3.2 compatible (macOS): no associative arrays
  case "$1" in
    opengrep_linux_x86) echo d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 ;;
    opengrep_linux_aarch64) echo 3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092 ;;
    opengrep_osx_arm64) echo 0beb60121c3f1702c0aee34c0a7ca02599902f16676f54e4a95f317838f19bdd ;;
    opengrep_osx_x86) echo 4009b6fa5c45e027835b54837eedf7aa5ea7d778c77a9f98f27cfbc463b2a0da ;;
    opa_linux_amd64_static) echo 5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a ;;
    opa_linux_arm64_static) echo 488a597d39a09eb2909663f75d6ab918bcf38cd31a67c4475eb73313938fbd6b ;;
    opa_darwin_arm64) echo d20ed65d9aefffa419eb59a270f95f00104d98177649c292eb2761eaa1e03651 ;;
    opa_darwin_amd64) echo d62067007a9473aa9d7efc5936e901d7ef49afffdbcdadf23f5daa95045f9903 ;;
    snyk-linux) echo 979172ee128903f50e43fff221f22a0689579f22c086dabaa0d1a5416485b9ba ;;
    snyk-linux-arm64) echo 9cf3e55e4bd216138a86a08f6d4235d5a014459cf0df7150818421fd8e044d48 ;;
    snyk-macos-arm64) echo dfb90210c5fb7d22e163b6518ed35c3634f6e5903932ef51096c3d768cac8f74 ;;
    snyk-macos) echo a5dd98a899b2843d4add974682ccb2cc2420d758edb2ac98ff17dde547ae5412 ;;
    *) echo "no pinned digest for $1" >&2; exit 1 ;;
  esac
}

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

fetch() { # url asset target
  local url="$1" asset="$2" target="$3" tmp
  if [[ -x "${target}" ]] && [[ "$(sha256 "${target}")" == "$(expected_sha "${asset}")" ]]; then
    echo "ok   ${target##*/} (cached)"; return
  fi
  tmp="$(mktemp)"
  curl -fsSL --retry 3 -o "${tmp}" "${url}"
  local got; got="$(sha256 "${tmp}")"
  if [[ "${got}" != "$(expected_sha "${asset}")" ]]; then
    echo "checksum mismatch for ${asset}: got ${got}" >&2; rm -f "${tmp}"; exit 1
  fi
  install -m 0755 "${tmp}" "${target}"; rm -f "${tmp}"
  echo "ok   ${target##*/} (${asset})"
}

mkdir -p "${DEST}"
fetch "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/${og_asset}" "${og_asset}" "${DEST}/opengrep"
fetch "https://github.com/open-policy-agent/opa/releases/download/${OPA_VERSION}/${opa_asset}" "${opa_asset}" "${DEST}/opa"
if [[ "${INSTALL_SNYK}" == "1" ]]; then
  fetch "https://static.snyk.io/cli/${SNYK_VERSION}/${snyk_asset}" "${snyk_asset}" "${DEST}/snyk"
fi

if [[ -n "${GITHUB_PATH:-}" ]]; then echo "${DEST}" >> "${GITHUB_PATH}"; fi
echo "tools installed in ${DEST}"
