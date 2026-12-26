#!/usr/bin/env bash
set -Eeuo pipefail
trap 'if [[ $- == *e* ]]; then echo "RS custom feed contract failed at line $LINENO: $BASH_COMMAND" >&2; fi' ERR

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

script="scripts/build_openwrt_customfeed.sh"
apk_script="scripts/build_openwrt_apk.sh"
key_script="scripts/prepare_openwrt_feed_keys.sh"
workflow=".github/workflows/openwrt_customfeed.yml"
proto_sh="openwrt/package/tlsvpn-rs/files/lib/netifd/proto/tlsvpn_rs.sh"
luci_js="openwrt/luci-proto-tlsvpn-rs/htdocs/luci-static/resources/protocol/tlsvpn_rs.js"
pkg_make="openwrt/package/tlsvpn-rs/Makefile"
luci_make="openwrt/luci-proto-tlsvpn-rs/Makefile"
doc="docs/openwrt-customfeed.md"

bash -n "$script"
bash -n "$apk_script"
bash -n "$key_script"
sh -n "$proto_sh"
sh -n "openwrt/package/tlsvpn-rs/files/lib/netifd/tlsvpn-rs-up"
sh -n "openwrt/package/tlsvpn-rs/files/lib/netifd/tlsvpn-rs-down"

# Verify RS naming isolation (must coexist cleanly with Go tlsvpn).
grep -Fq 'PKG_NAME:=tlsvpn-rs' "$pkg_make"
grep -Fq '/usr/bin/tlsvpn-rs' "$pkg_make"
grep -Fq 'PKG_NAME:=luci-proto-tlsvpn-rs' "$luci_make"
grep -Fq 'LUCI_DEPENDS:=+tlsvpn-rs-proto' "$luci_make"
grep -Fq 'add_protocol tlsvpn_rs' "$proto_sh"
grep -Fq '/usr/bin/tlsvpn-rs -c "$config"' "$proto_sh"
grep -Fq '/etc/tlsvpn-rs/tlsvpn-rs-$interface-traffic.json' "$proto_sh"
grep -Fq '/var/etc/tlsvpn-rs-$interface.json' "$proto_sh"
grep -Fq 'tvpnr-$interface' "$proto_sh"
grep -Fq "registerProtocol('tlsvpn_rs'" "$luci_js"
grep -Fq "return 'tlsvpn-rs-proto';" "$luci_js"
grep -Fq 'tlsvpn-rs-feed.pem' "$script"
grep -Fq 'tlsvpn-rs.list' "$doc"

# Verify ECMP options and dashboard link are wired in both proto handler and LuCI.
grep -Fq 'json_add_object ecmp' "$proto_sh"
grep -Fq 'json_add_double auto_redial_ratio' "$proto_sh"
grep -Fq 'ecmp_enabled' "$luci_js"
grep -Fq 'ecmp_auto_redial' "$luci_js"
grep -Fq 'web_dashboard_link' "$luci_js"

# Verify all 5 translation files exist and are non-empty.
for lang in de fr ja zh_Hans zh_Hant; do
  po="openwrt/luci-proto-tlsvpn-rs/po/$lang/tlsvpn_rs.po"
  test -s "$po"
  grep -Fq "LUCI_LANG.$lang:=" "$luci_make"
done

# Verify workflow covers the 8 tier-1/2 targets with pinned rustc + zigbuild.
for target in \
  'target: x86' \
  'target: armsr' \
  'target: rockchip' \
  'target: mediatek' \
  'target: qualcommax' \
  'target: airoha'; do
  grep -Fq "$target" "$workflow"
done
grep -Fq 'cargo zigbuild --release --locked' "$workflow"
grep -Fq 'expected 8 feed public keys' "$workflow"

# Verify netifd mode forbids self-managed routing keys.
for banned in fwmark extra_routes source_rules; do
  if grep -Fq "$banned" "$proto_sh"; then
    echo "error: proto handler must not reference $banned under netifd mode" >&2
    exit 1
  fi
done

echo 'OpenWrt RS custom feed contract: OK'
