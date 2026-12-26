# SPDX-License-Identifier: AGPL-3.0-or-later

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-proto-tlsvpn-rs
# Share the version passed by the APK build script with tlsvpn-rs and tlsvpn-rs-proto.
TLSVPN_PKG_VERSION?=0.1.0
TLSVPN_PKG_RELEASE?=1
PKG_VERSION:=$(TLSVPN_PKG_VERSION)
PKG_RELEASE:=$(TLSVPN_PKG_RELEASE)
PKGARCH:=all

LUCI_TITLE:=LuCI support for the TLSVPN (Rust) netifd protocol
LUCI_DEPENDS:=+tlsvpn-rs-proto
LUCI_PKGARCH:=all
# English is LuCI's source language and has no separate i18n package.
LUCI_LANG.fr:=Français
LUCI_LANG.de:=Deutsch
LUCI_LANG.zh_Hans:=简体中文
LUCI_LANG.zh_Hant:=繁體中文
LUCI_LANG.ja:=日本語

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
