#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OPENWRT_VERSION="${OPENWRT_VERSION:-25.12.6}"
OPENWRT_TARGET="${OPENWRT_TARGET:-x86}"
OPENWRT_SUBTARGET="${OPENWRT_SUBTARGET:-64}"
OPENWRT_FEED_OUTPUT_DIR="${OPENWRT_FEED_OUTPUT_DIR:-$ROOT_DIR/bin/openwrt-customfeed}"
OPENWRT_WORK_DIR_SET=0
if [[ -n "${OPENWRT_WORK_DIR:-}" ]]; then OPENWRT_WORK_DIR_SET=1; fi
OPENWRT_WORK_DIR="${OPENWRT_WORK_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/tlsvpn-rs-openwrt-customfeed/$OPENWRT_VERSION-$OPENWRT_TARGET-$OPENWRT_SUBTARGET}"
OPENWRT_FEED_SIGNING_KEY_FILE="${OPENWRT_FEED_SIGNING_KEY_FILE:-}"
OPENWRT_FEED_PUBLIC_KEY_FILE="${OPENWRT_FEED_PUBLIC_KEY_FILE:-}"
TLSVPN_SOURCE_VERSION="${TLSVPN_SOURCE_VERSION:-$(git rev-parse HEAD)}"
TLSVPN_PKG_VERSION="${TLSVPN_PKG_VERSION:-$(git describe --tags --long --always 2>/dev/null || true)}"
JOBS="${JOBS:-2}"
OPENWRT_APK_BUILD_SCRIPT="${OPENWRT_APK_BUILD_SCRIPT:-$ROOT_DIR/scripts/build_openwrt_apk.sh}"

BUILD_STAGE="startup"
log_debug() {
  printf '[openwrt-rs-feed][%s][%s/%s] %s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$OPENWRT_TARGET" "$OPENWRT_SUBTARGET" "$*"
}

fail_with_context() {
  local status=$?
  local line="${BASH_LINENO[0]:-${LINENO}}"
  local command="${BASH_COMMAND:-unknown}"
  trap - ERR
  printf 'error: OpenWrt RS custom feed failed: stage=%s line=%s exit=%s command=%q\n' \
    "$BUILD_STAGE" "$line" "$status" "$command" >&2
  printf 'error: context: version=%s target=%s/%s source=%s package_version=%s work_dir=%s output_dir=%s\n' \
    "$OPENWRT_VERSION" "$OPENWRT_TARGET" "$OPENWRT_SUBTARGET" \
    "$TLSVPN_SOURCE_VERSION" "${TLSVPN_PKG_VERSION:-<empty>}" \
    "$OPENWRT_WORK_DIR" "$OPENWRT_FEED_OUTPUT_DIR" >&2
  exit "$status"
}
trap fail_with_context ERR

set_stage() {
  BUILD_STAGE="$1"
  shift
  log_debug "stage=$BUILD_STAGE $*"
}

set_stage validate-inputs \
  "version=$OPENWRT_VERSION source=$TLSVPN_SOURCE_VERSION package_version=${TLSVPN_PKG_VERSION:-<empty>} jobs=$JOBS"

if [[ "${GITHUB_EVENT_NAME:-}" == "pull_request" ]]; then
  checkout_sha="$(git rev-parse HEAD)"
  if [[ "$TLSVPN_SOURCE_VERSION" == "$checkout_sha" ]]; then
    if pr_head_sha="$(git rev-parse HEAD^2 2>/dev/null)" && [[ -n "$pr_head_sha" ]]; then
      printf 'Pull request merge SHA %s is not a stable source ref; using PR head %s\n' \
        "$TLSVPN_SOURCE_VERSION" "$pr_head_sha"
      TLSVPN_SOURCE_VERSION="$pr_head_sha"
    fi
  fi
fi

[[ -n "$OPENWRT_FEED_SIGNING_KEY_FILE" && -s "$OPENWRT_FEED_SIGNING_KEY_FILE" ]] || {
  echo "error: OPENWRT_FEED_SIGNING_KEY_FILE is required" >&2
  exit 2
}
[[ -n "$OPENWRT_FEED_PUBLIC_KEY_FILE" && -s "$OPENWRT_FEED_PUBLIC_KEY_FILE" ]] || {
  echo "error: OPENWRT_FEED_PUBLIC_KEY_FILE is required" >&2
  exit 2
}

case "$OPENWRT_VERSION" in
  25.12*|SNAPSHOT) ;;
  *) echo "error: custom APK feeds require OpenWrt 25.12+" >&2; exit 2 ;;
esac

case "$OPENWRT_TARGET/$OPENWRT_SUBTARGET" in
  airoha/an7581|airoha/an7583) OPENWRT_VERSION=SNAPSHOT ;;
esac

if [[ "$OPENWRT_WORK_DIR_SET" == "0" ]]; then
  OPENWRT_WORK_DIR="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/tlsvpn-rs-openwrt-customfeed/$OPENWRT_VERSION-$OPENWRT_TARGET-$OPENWRT_SUBTARGET"
fi

[[ -x "$OPENWRT_APK_BUILD_SCRIPT" ]] || {
  echo "error: OpenWrt APK build script is not executable: $OPENWRT_APK_BUILD_SCRIPT" >&2
  exit 2
}

set_stage build-sdk "builder=$OPENWRT_APK_BUILD_SCRIPT"
OPENWRT_INCLUDE_ARCH_INDEPENDENT=1 \
OPENWRT_WORK_DIR="$OPENWRT_WORK_DIR" \
OPENWRT_OUTPUT_DIR="$ROOT_DIR/bin/openwrt-customfeed-release/$OPENWRT_TARGET-$OPENWRT_SUBTARGET" \
OPENWRT_VERSION="$OPENWRT_VERSION" \
OPENWRT_TARGET="$OPENWRT_TARGET" \
OPENWRT_SUBTARGET="$OPENWRT_SUBTARGET" \
TLSVPN_SOURCE_VERSION="$TLSVPN_SOURCE_VERSION" \
TLSVPN_PKG_VERSION="$TLSVPN_PKG_VERSION" \
JOBS="$JOBS" \
  bash "$OPENWRT_APK_BUILD_SCRIPT"

SDK_DIR="$OPENWRT_WORK_DIR/sdk"
APK_TOOL="$SDK_DIR/staging_dir/host/bin/apk"
OPENSSL_TOOL="$SDK_DIR/staging_dir/host/bin/openssl"
[[ -x "$OPENSSL_TOOL" ]] || OPENSSL_TOOL="$(command -v openssl)"
[[ -x "$APK_TOOL" ]] || { echo "error: SDK apk tool not found: $APK_TOOL" >&2; exit 1; }

set_stage validate-signing-keys "openssl=$OPENSSL_TOOL"
derived_pub="$(mktemp)"
configured_pub="$(mktemp)"
trap 'rm -f "$derived_pub" "$configured_pub"; fail_with_context' ERR
"$OPENSSL_TOOL" ec -in "$OPENWRT_FEED_SIGNING_KEY_FILE" -pubout -outform DER > "$derived_pub" 2>/dev/null
"$OPENSSL_TOOL" ec -pubin -in "$OPENWRT_FEED_PUBLIC_KEY_FILE" -pubout -outform DER > "$configured_pub" 2>/dev/null
cmp -s "$derived_pub" "$configured_pub" || {
  echo 'error: configured OpenWrt feed public key does not match the signing private key' >&2
  exit 1
}
log_debug "derived_public_key_sha256=$(sha256sum "$derived_pub" | awk '{print $1}')"
rm -f "$derived_pub" "$configured_pub"

FEED_DIR="$OPENWRT_FEED_OUTPUT_DIR/releases/$OPENWRT_VERSION/$OPENWRT_TARGET/$OPENWRT_SUBTARGET"
rm -rf "$FEED_DIR"
mkdir -p "$FEED_DIR"

set_stage collect-apks "dest=$FEED_DIR"
declare -A seen_names=()
while IFS= read -r apk; do
  base="$(basename "$apk")"
  case "$base" in
    tlsvpn-rs-*.apk|tlsvpn-rs-proto-*.apk|luci-proto-tlsvpn-rs-*.apk|luci-i18n-tlsvpn-rs-*.apk) ;;
    *) continue ;;
  esac
  if [[ -n "${seen_names[$base]:-}" ]]; then
    echo "error: conflicting APKs with the same canonical filename: $base" >&2
    exit 1
  fi
  seen_names["$base"]="$apk"
  cp -f "$apk" "$FEED_DIR/$base"
done < <(find "$SDK_DIR/bin" -type f -name '*.apk' | sort)

[[ "${#seen_names[@]}" -gt 0 ]] || { echo "error: no tlsvpn-rs APKs found under $SDK_DIR/bin" >&2; exit 1; }

cp -f "$OPENWRT_FEED_PUBLIC_KEY_FILE" "$FEED_DIR/tlsvpn-rs-feed.pem"

set_stage build-index "apk=$APK_TOOL"
(
  cd "$FEED_DIR"
  "$APK_TOOL" mkndx \
    --allow-untrusted \
    --output packages.adb \
    --sign "$OPENWRT_FEED_SIGNING_KEY_FILE" \
    ./*.apk
  "$APK_TOOL" adbdump --format json packages.adb > index.json
  "$APK_TOOL" verify --keys-dir "$FEED_DIR" "$FEED_DIR/packages.adb"
  sha256sum ./*.apk packages.adb index.json tlsvpn-rs-feed.pem > SHA256SUMS
)

cat > "$FEED_DIR/feed-info.json" <<EOF
{
  "package": "tlsvpn-rs",
  "openwrt_version": "$OPENWRT_VERSION",
  "target": "$OPENWRT_TARGET",
  "subtarget": "$OPENWRT_SUBTARGET",
  "source_version": "$TLSVPN_SOURCE_VERSION",
  "package_version": "${TLSVPN_PKG_VERSION:-dev}",
  "public_key_file": "tlsvpn-rs-feed.pem"
}
EOF

set_stage complete "feed_dir=$FEED_DIR count=${#seen_names[@]}"
