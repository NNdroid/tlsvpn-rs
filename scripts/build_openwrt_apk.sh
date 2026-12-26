#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OPENWRT_VERSION="${OPENWRT_VERSION:-25.12.6}"
OPENWRT_TARGET="${OPENWRT_TARGET:-x86}"
OPENWRT_SUBTARGET="${OPENWRT_SUBTARGET:-64}"
OPENWRT_INCLUDE_ARCH_INDEPENDENT="${OPENWRT_INCLUDE_ARCH_INDEPENDENT:-0}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"

case "$OPENWRT_VERSION" in
  25.12*|SNAPSHOT) ;;
  *) echo "error: OpenWrt APK builds require 25.12+" >&2; exit 2 ;;
esac

# Airoha AN758x targets exist only in the rolling SNAPSHOT tree.
case "$OPENWRT_TARGET/$OPENWRT_SUBTARGET" in
  airoha/an7581|airoha/an7583) OPENWRT_VERSION=SNAPSHOT ;;
esac

rust_target_for_openwrt() {
  case "$1/$2" in
    x86/64) printf 'x86_64-unknown-linux-musl\n' ;;
    armsr/armv8|rockchip/armv8|mediatek/filogic|qualcommax/ipq50xx|airoha/an7581|airoha/an7583)
      printf 'aarch64-unknown-linux-musl\n'
      ;;
    armsr/armv7) printf 'armv7-unknown-linux-musleabihf\n' ;;
    *)
      printf 'error: unsupported OpenWrt target for tlsvpn-rs tier-1/2 build: %s/%s\n' "$1" "$2" >&2
      return 2
      ;;
  esac
}

RUST_TARGET="$(rust_target_for_openwrt "$OPENWRT_TARGET" "$OPENWRT_SUBTARGET")"

for tool in curl sha256sum tar zstd git make; do
  command -v "$tool" >/dev/null || { echo "error: missing required tool: $tool" >&2; exit 2; }
done

SOURCE_VERSION="${TLSVPN_SOURCE_VERSION:-$(git rev-parse HEAD)}"
SOURCE_DATE="${TLSVPN_SOURCE_DATE:-$(git show -s --format=%cs "$SOURCE_VERSION" 2>/dev/null || date -u +%Y-%m-%d)}"
SOURCE_EPOCH="$(git show -s --format=%ct "$SOURCE_VERSION")"
[[ "$SOURCE_EPOCH" =~ ^[0-9]+$ ]] || { echo 'error: invalid source commit timestamp' >&2; exit 1; }
PACKAGE_RELEASE="$SOURCE_EPOCH"
source_day="$(printf '%s' "$SOURCE_DATE" | tr -d '-')"

normalize_apk_version() {
  local raw="${1#v}"
  if [[ "$raw" =~ ^[0-9]+([.][0-9]+)*(_(alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]+)?$ ]]; then
    printf '%s\n' "$raw"
  elif [[ "$raw" =~ ^([0-9]+([.][0-9]+)*)-([0-9]+)-g[0-9A-Fa-f]+$ ]]; then
    printf '%s_p%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[3]}"
  else
    printf '0.0.%s_git%s\n' "$source_day" "$SOURCE_EPOCH"
  fi
}

PACKAGE_VERSION="$(normalize_apk_version "${TLSVPN_PKG_VERSION:-0.0.${source_day}_git${SOURCE_EPOCH}}")"

if [[ "$OPENWRT_VERSION" == "SNAPSHOT" ]]; then
  SDK_BASE_URL="${OPENWRT_SDK_BASE_URL:-https://downloads.openwrt.org/snapshots/targets/$OPENWRT_TARGET/$OPENWRT_SUBTARGET}"
else
  SDK_BASE_URL="${OPENWRT_SDK_BASE_URL:-https://downloads.openwrt.org/releases/$OPENWRT_VERSION/targets/$OPENWRT_TARGET/$OPENWRT_SUBTARGET}"
fi

CACHE_HOME="${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}"
WORK_DIR="${OPENWRT_WORK_DIR:-${RUNNER_TEMP:-$CACHE_HOME}/tlsvpn-rs-openwrt-sdk/$OPENWRT_VERSION-$OPENWRT_TARGET-$OPENWRT_SUBTARGET}"
DOWNLOAD_DIR="$WORK_DIR/download"
SDK_DIR="$WORK_DIR/sdk"
OUTPUT_DIR="${OPENWRT_OUTPUT_DIR:-$ROOT_DIR/bin/openwrt/$OPENWRT_TARGET-$OPENWRT_SUBTARGET}"
mkdir -p "$DOWNLOAD_DIR" "$OUTPUT_DIR"

# Build the Rust binary with the pinned rust-toolchain.toml compiler unless a
# prebuilt artifact was injected explicitly by CI.
PREBUILT_BIN="${TLSVPN_RS_PREBUILT_BIN:-}"
if [[ -z "$PREBUILT_BIN" ]]; then
  rustup target add "$RUST_TARGET" >/dev/null
  if command -v cargo-zigbuild >/dev/null 2>&1; then
    cargo zigbuild --release --locked --target "$RUST_TARGET"
  else
    cargo build --release --locked --target "$RUST_TARGET"
  fi
  PREBUILT_BIN="$ROOT_DIR/target/$RUST_TARGET/release/tlsvpn"
fi
[[ -s "$PREBUILT_BIN" ]] || { echo "error: tlsvpn-rs binary not found: $PREBUILT_BIN" >&2; exit 1; }

index_html="$(curl --retry 4 --retry-all-errors --fail -sSL "$SDK_BASE_URL/")"
sdk_name="$(printf '%s' "$index_html" | grep -oE 'openwrt-sdk-[^"<> ]+\.Linux-x86_64\.tar\.zst' | sort -u | head -1)"
[[ -n "$sdk_name" ]] || { echo "error: SDK archive not found at $SDK_BASE_URL" >&2; exit 1; }

archive="$DOWNLOAD_DIR/$sdk_name"
sums="$DOWNLOAD_DIR/sha256sums"
[[ -s "$archive" ]] || curl --retry 4 --retry-all-errors --fail -L "$SDK_BASE_URL/$sdk_name" -o "$archive"
curl --fail -sSL "$SDK_BASE_URL/sha256sums" -o "$sums"
checksum_line="$(awk -v name="$sdk_name" '$2 == name || $2 == "*" name {print;exit}' "$sums")"
(cd "$DOWNLOAD_DIR"; printf '%s\n' "$checksum_line" | sha256sum -c -)

rm -rf "$SDK_DIR"
mkdir -p "$SDK_DIR"
tar --zstd -xf "$archive" -C "$SDK_DIR" --strip-components=1

(cd "$SDK_DIR"; ./scripts/feeds update packages luci; ./scripts/feeds install -p luci luci-base)

rm -rf "$SDK_DIR/package/tlsvpn-rs" "$SDK_DIR/package/luci-proto-tlsvpn-rs"
cp -a openwrt/package/tlsvpn-rs "$SDK_DIR/package/tlsvpn-rs"
cp -a openwrt/luci-proto-tlsvpn-rs "$SDK_DIR/package/luci-proto-tlsvpn-rs"

luci_i18n_packages=()
while IFS= read -r lang_dir; do
  lang="$(basename "$lang_dir")"
  case "$lang" in
    zh_Hans) suffix="zh-cn" ;;
    zh_Hant) suffix="zh-tw" ;;
    *) suffix="${lang//_/-}"; suffix="${suffix,,}" ;;
  esac
  luci_i18n_packages+=("luci-i18n-tlsvpn-rs-$suffix")
done < <(find openwrt/luci-proto-tlsvpn-rs/po -mindepth 1 -maxdepth 1 -type d | sort)
[[ "${#luci_i18n_packages[@]}" -gt 0 ]] || { echo 'error: no LuCI translation directories found' >&2; exit 1; }

cat >>"$SDK_DIR/.config" <<'EOF'
CONFIG_PACKAGE_tlsvpn-rs=m
CONFIG_PACKAGE_tlsvpn-rs-proto=m
CONFIG_PACKAGE_luci-proto-tlsvpn-rs=m
EOF
for pkg in "${luci_i18n_packages[@]}"; do
  printf 'CONFIG_PACKAGE_%s=m\n' "$pkg" >>"$SDK_DIR/.config"
done

make_args=(
  "TLSVPN_PKG_VERSION=$PACKAGE_VERSION"
  "TLSVPN_PKG_RELEASE=$PACKAGE_RELEASE"
  "TLSVPN_RS_PREBUILT_BIN=$PREBUILT_BIN"
)
make -C "$SDK_DIR" "${make_args[@]}" defconfig
make -C "$SDK_DIR" -j"$JOBS" "${make_args[@]}" package/tlsvpn-rs/compile V=sc
make -C "$SDK_DIR" -j"$JOBS" "${make_args[@]}" package/luci-proto-tlsvpn-rs/compile V=sc

rm -f "$OUTPUT_DIR"/*.apk "$OUTPUT_DIR"/SHA256SUMS-*.txt 2>/dev/null || true
main_count=0
while IFS= read -r apk; do
  base="$(basename "$apk")"
  case "$base" in
    luci-i18n-tlsvpn-rs-*.apk|tlsvpn-rs-proto-*.apk|luci-proto-tlsvpn-rs-*.apk)
      [[ "$OPENWRT_INCLUDE_ARCH_INDEPENDENT" = 1 ]] || continue
      dest="${base%.apk}-openwrt-$OPENWRT_VERSION-all.apk"
      ;;
    tlsvpn-rs-*.apk)
      dest="${base%.apk}-openwrt-$OPENWRT_VERSION-$OPENWRT_TARGET-$OPENWRT_SUBTARGET.apk"
      main_count=$((main_count + 1))
      ;;
    *) continue ;;
  esac
  cp -f "$apk" "$OUTPUT_DIR/$dest"
done < <(find "$SDK_DIR/bin" -type f -name '*.apk' | sort)

[[ "$main_count" -ge 1 ]] || { echo 'error: tlsvpn-rs APK was not produced' >&2; exit 1; }
if [[ "$OPENWRT_INCLUDE_ARCH_INDEPENDENT" = 1 ]]; then
  required_independent=(tlsvpn-rs-proto luci-proto-tlsvpn-rs "${luci_i18n_packages[@]}")
  missing=()
  for pkg in "${required_independent[@]}"; do
    if ! find "$OUTPUT_DIR" -maxdepth 1 -type f -name "${pkg}-*-openwrt-$OPENWRT_VERSION-all.apk" -print -quit | grep -q .; then
      missing+=("$pkg")
    fi
  done
  if [[ "${#missing[@]}" -ne 0 ]]; then
    printf 'error: missing architecture-independent OpenWrt APK(s): %s\n' "${missing[*]}" >&2
    exit 1
  fi
fi

checksum_file="$OUTPUT_DIR/SHA256SUMS-openwrt-$OPENWRT_VERSION-$OPENWRT_TARGET-$OPENWRT_SUBTARGET.txt"
(cd "$OUTPUT_DIR"; sha256sum ./*.apk >"$(basename "$checksum_file")")
ls -lh "$OUTPUT_DIR"
