# SPDX-License-Identifier: GPL-2.0-or-later
#
# LuCI interface for Broadcom BCM685xx IPTV multicast, unicast proxy, and Runner Core 6 M2U offload.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-bcm685xx-iptv
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)
PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=BCM685xx Open Source Enablement

LUCI_TITLE:=LuCI BCM685xx IPTV
LUCI_DESCRIPTION:=Broadcom BCM685xx IPTV control: routed/bridge/single-wire modes, carrier presets, Error-1302 anti-MAC-flap guard, 4 unicast proxy engines, batch M3U converter, omcproxy/igmpproxy orchestration, DHCP Option 60/61/121/249, and Runner Core 6 M2U offload
LUCI_DEPENDS:=@TARGET_bcmbca +luci-base +luci-lib-bcm685xx-ui +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-ubus +bcm6856-rnr-offload +bcm685xx-iptv-msd +bcm685xx-iptv-m2u-joiner +ip-bridge
LUCI_PKGARCH:=all
LUCI_MAINTAINER:=BCM685xx Open Source Enablement
CONFIG_LUCI_CSSTIDY:=

define Package/luci-app-bcm685xx-iptv/conffiles
/etc/config/bcm685xx_iptv
endef

define Package/luci-app-bcm685xx-iptv/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null || true
	/etc/init.d/bcm685xx-iptv enable 2>/dev/null || true
}
exit 0
endef

define Package/luci-app-bcm685xx-iptv/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null || true
}
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
