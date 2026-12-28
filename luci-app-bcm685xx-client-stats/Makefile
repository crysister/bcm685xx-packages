# SPDX-License-Identifier: GPL-2.0-or-later
#
# Per-client IPv4/IPv6, live rate, active flow, and BCM6856 NATC offload
# telemetry for LuCI Status Overview and Client Traffic view.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-bcm685xx-client-stats
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)
PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=BCM685xx Open Source Enablement

LUCI_TITLE:=BCM685xx per-client IPv4/IPv6, rate, flow and NATC offload telemetry
LUCI_DESCRIPTION:=Adds an Active Clients card (41_bcm685xx_client_stats) to the \
  LuCI Status Overview page and a dedicated Status -> Client Traffic view \
  (admin/status/bcm685xx_client_stats) showing per-client hostnames, IPv4/IPv6 \
  addresses, active flow counts, live upload/download rates, session totals, \
  and BCM6856 NATC hardware-offload badges backed by nf_conntrack + \
  bcm6856_natc CACHE_FLUSH counters and /sys/kernel/debug/bcm6856_rnr/flows.
LUCI_DEPENDS:=@TARGET_bcmbca +luci-base +luci-mod-status +luci-lib-bcm685xx-ui +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-ubus +ucode-mod-rtnl
LUCI_PKGARCH:=all
LUCI_MAINTAINER:=BCM685xx Open Source Enablement
# CSSTidy 1.3 predates CSS custom properties and responsive grid rules.
CONFIG_LUCI_CSSTIDY:=

define Package/luci-app-bcm685xx-client-stats/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null 2>&1 || true
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null || true
}
exit 0
endef

define Package/luci-app-bcm685xx-client-stats/postrm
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
