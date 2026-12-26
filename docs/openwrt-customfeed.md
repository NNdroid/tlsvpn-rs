# TLSVPN (Rust) OpenWrt APK Feed

This repository builds OpenWrt 25.12+ APK packages for **tlsvpn-rs** using the
pinned compiler from `rust-toolchain.toml` (`rustc 1.95.0`) + `cargo-zigbuild`,
then packages them with the OpenWrt SDK.

## Coexistence with Go `tlsvpn`

All package names, binaries, netifd protocols, helper paths, and runtime state
are isolated so **Go `tlsvpn`** and **Rust `tlsvpn-rs`** can be installed on
the same router simultaneously:

- Packages: `tlsvpn-rs`, `tlsvpn-rs-proto`, `luci-proto-tlsvpn-rs`, `luci-i18n-tlsvpn-rs-*`
- Binary: `/usr/bin/tlsvpn-rs`
- netifd protocol: `tlsvpn_rs` (`/lib/netifd/proto/tlsvpn_rs.sh`)
- Helpers: `/lib/netifd/tlsvpn-rs-up`, `/lib/netifd/tlsvpn-rs-down`
- Default TAP prefix: `tvpnr-<iface>` (truncated to 15 chars)
- State / config: `/var/run/tlsvpn-rs/`, `/var/etc/tlsvpn-rs-<iface>.json`, `/etc/tlsvpn-rs/`
- Feed key / repo: `/etc/apk/keys/tlsvpn-rs-feed.pem`, `/etc/apk/repositories.d/tlsvpn-rs.list`

## Supported targets (tier-1/2 musl)

- `x86/64` (`x86_64-unknown-linux-musl`)
- `armsr/armv8`, `rockchip/armv8`, `mediatek/filogic`, `qualcommax/ipq50xx`, `airoha/an7581` (SNAPSHOT), `airoha/an7583` (SNAPSHOT) (`aarch64-unknown-linux-musl`)
- `armsr/armv7` (`armv7-unknown-linux-musleabihf`)

MIPS targets (`ramips/mt7621`, `ath79/generic`) are Rust tier-3 targets and are
deferred from this initial feed matrix.

## Install on OpenWrt

```sh
. /etc/openwrt_release
BASE="https://raw.githubusercontent.com/NNdroid/tlsvpn-rs/openwrt-feed/releases/${DISTRIB_RELEASE}/${DISTRIB_TARGET}"
mkdir -p /etc/apk/keys /etc/apk/repositories.d
wget -O /etc/apk/keys/tlsvpn-rs-feed.pem \
  https://raw.githubusercontent.com/NNdroid/tlsvpn-rs/openwrt-feed/tlsvpn-rs-feed.pem
echo "$BASE/packages.adb" > /etc/apk/repositories.d/tlsvpn-rs.list
apk update
apk add luci-proto-tlsvpn-rs luci-i18n-tlsvpn-rs-zh-cn
```

## Maintainer signing setup

To publish signed feeds to the `openwrt-feed` branch, configure an unencrypted
EC P-256 (`prime256v1`) key pair in repository settings:

- Actions Secret: `OPENWRT_FEED_SIGNING_KEY_B64` (base64-encoded private key PEM)
- Actions Variable: `OPENWRT_FEED_PUBLIC_KEY_B64` (base64-encoded public key PEM)

Do **not** use `minisign -G` keys; OpenWrt APK signing requires EC P-256.
Without the secret configured, CI builds still run with an ephemeral key pair
and skip publishing.
