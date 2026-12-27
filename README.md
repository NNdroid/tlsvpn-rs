# TLSVPN (Rust) OpenWrt APK feed

Coexists cleanly with Go `tlsvpn`: installs `/usr/bin/tlsvpn-rs`, netifd proto `tlsvpn_rs`, and LuCI package `luci-proto-tlsvpn-rs`.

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
