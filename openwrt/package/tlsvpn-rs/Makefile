# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=tlsvpn-rs

# Release builds inject the prebuilt rustc 1.95.0 cross-compiled binary via
# TLSVPN_RS_PREBUILT_BIN so OpenWrt APKs stay reproducible and avoid the
# rustc 1.99.x AVX2/BMI2 SIGILL regression.
TLSVPN_PKG_VERSION?=0.1.0
TLSVPN_PKG_RELEASE?=1
TLSVPN_RS_PREBUILT_BIN?=

PKG_VERSION:=$(TLSVPN_PKG_VERSION)
PKG_RELEASE:=$(TLSVPN_PKG_RELEASE)
PKG_LICENSE:=GPL-3.0
PKG_MAINTAINER:=NNdroid
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

include $(INCLUDE_DIR)/package.mk

define Package/tlsvpn-rs
  SECTION:=net
  CATEGORY:=Network
  TITLE:=TLS-based Layer-2 VPN (Rust implementation)
  URL:=https://github.com/NNdroid/tlsvpn-rs
  # Runtime requirements only (avoids rebuilding kernel kmod-tun in SDK builds).
  EXTRA_DEPENDS:=kmod-tun (>=0), ca-bundle (>=0)
endef

define Package/tlsvpn-rs/description
 Rust port of TLSVPN: high-performance Layer-2 VPN over TCP+TLS with inner AEAD,
 XOR FEC, multipath scheduling, protocol v7 directional delay measurement and
 optional client-side ECMP source-port dialing. Coexists cleanly with Go tlsvpn.
endef

define Package/tlsvpn-rs-proto
  SECTION:=net
  CATEGORY:=Network
  TITLE:=netifd protocol support for TLSVPN (Rust)
  DEPENDS:=+tlsvpn-rs
  EXTRA_DEPENDS:=resolveip (>=0)
  PKGARCH:=all
endef

define Package/tlsvpn-rs-proto/description
 Native OpenWrt netifd protocol integration (proto tlsvpn_rs) for TLSVPN (Rust)
 client interfaces. TLSVPN owns the TAP/data plane; netifd owns addresses,
 routes and firewall lifecycle.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
	test -s "$(TLSVPN_RS_PREBUILT_BIN)" || { echo "error: TLSVPN_RS_PREBUILT_BIN is required and missing: $(TLSVPN_RS_PREBUILT_BIN)" >&2; exit 1; }
	$(INSTALL_BIN) "$(TLSVPN_RS_PREBUILT_BIN)" $(PKG_BUILD_DIR)/tlsvpn-rs
endef

define Package/tlsvpn-rs/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/tlsvpn-rs $(1)/usr/bin/tlsvpn-rs
endef

define Package/tlsvpn-rs-proto/install
	$(INSTALL_DIR) $(1)/lib/netifd/proto
	$(INSTALL_BIN) ./files/lib/netifd/proto/tlsvpn_rs.sh $(1)/lib/netifd/proto/tlsvpn_rs.sh
	$(INSTALL_DIR) $(1)/lib/netifd
	$(INSTALL_BIN) ./files/lib/netifd/tlsvpn-rs-up $(1)/lib/netifd/tlsvpn-rs-up
	$(INSTALL_BIN) ./files/lib/netifd/tlsvpn-rs-down $(1)/lib/netifd/tlsvpn-rs-down
endef

$(eval $(call BuildPackage,tlsvpn-rs))
$(eval $(call BuildPackage,tlsvpn-rs-proto))
