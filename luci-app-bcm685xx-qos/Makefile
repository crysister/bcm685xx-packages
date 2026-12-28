# SPDX-License-Identifier: GPL-2.0-or-later
#
# LuCI cockpit for Broadcom BCM685xx Smart Hardware SQM, L7 DPI, and XRDP/Runner Offload.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-bcm685xx-qos
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)
PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=Broadcom BCM685xx Open SoC Enablement Stack

LUCI_TITLE:=LuCI BCM685xx Smart Hardware SQM, L7 DPI & Live Cockpit
LUCI_DESCRIPTION:=Broadcom BCM685xx (BCM68560) Smart Hardware SQM & L7 DPI cockpit integrating Runner Core 1 (tx_qos_engine + 96 CNPL trTCM policers + 160 QM queues), Runner Core 2 (l7_dpi SNI/HTTP/DNS/QUIC/SSH/P2P + 378-app catalog & OpenAppFilter), Runner Core 0 (NATC IPv4/IPv6 fastpath + Fake-IP guard), Runner Core 5 (DoS Shield) & Core 6 (M2U/Tunnel), Linux CAKE/ETS/FQ-CoDel/IFB shaping, RTT autorate, per-device & per-app policies, and RAM-spooled WebDAV NAS / Syslog behavior audit exporters.
LUCI_DEPENDS:=@TARGET_bcmbca +luci-base +luci-lib-bcm685xx-ui +luci-app-bcm6856-rnr +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-ubus +ucode-mod-socket +ucode-mod-rtnl +bcm6856-rnr-offload +tc-tiny +kmod-sched-cake +kmod-sched-core +kmod-sched-ets +kmod-sched-flower +kmod-sched-act-police +kmod-ifb +kmod-nft-bridge +nftables-json +curl +ethtool
LUCI_PKGARCH:=all
LUCI_MAINTAINER:=Broadcom BCM685xx Open SoC Enablement Stack

# CSSTidy 1.3 predates CSS custom properties, color-mix(), :is()/:has(), and grid rules.
CONFIG_LUCI_CSSTIDY:=

define Package/luci-app-bcm685xx-qos/conffiles
/etc/config/bcm685xx_qos
/etc/config/bcm685xx_audit_syslog
/etc/config/bcm685xx_audit_nas
endef

define Package/luci-app-bcm685xx-qos/postinst
#!/bin/sh
[ -f "$${IPKG_INSTROOT}/etc/config/bcm685xx_audit_nas" ] && chmod 0600 "$${IPKG_INSTROOT}/etc/config/bcm685xx_audit_nas"
if [ -z "$${IPKG_INSTROOT}" ]; then
	for f in /usr/bin/bcm685xx-qos-probe \
		 /usr/share/rpcd/ucode/luci.bcm685xx-qos \
		 /usr/libexec/bcm685xx-qos-apply \
		 /usr/libexec/bcm685xx-qos-scheduler \
		 /usr/libexec/bcm685xx-qos-autorate \
		 /usr/libexec/bcm685xx-qos-fw4-include \
		 /usr/libexec/bcm685xx-audit-logger \
		 /usr/libexec/bcm685xx-audit-syslog \
		 /etc/init.d/bcm685xx-audit-syslog \
		 /usr/libexec/bcm685xx-audit-nas \
		 /etc/init.d/bcm685xx-audit-nas \
		 /etc/init.d/bcm685xx-qos \
		 /etc/init.d/bcm685xx-qos-sched \
		 /etc/hotplug.d/iface/90-bcm685xx-qos \
		 /etc/hotplug.d/firewall/90-bcm685xx-qos; do
		[ -f "$$f" ] && chmod 0755 "$$f"
	done
	for f in qos.uc qos_hw.uc qos_probe.uc audit_event.uc qos_syslog.uc qos_nas.uc; do
		[ -f "/usr/share/ucode/bcm685xx/$$f" ] && chmod 0644 "/usr/share/ucode/bcm685xx/$$f"
	done
	[ -f /usr/share/bcm685xx-qos/app_signatures.json ] && chmod 0644 /usr/share/bcm685xx-qos/app_signatures.json
	[ -f /usr/share/bcm685xx-qos/custom_oaf.cfg ] && chmod 0644 /usr/share/bcm685xx-qos/custom_oaf.cfg
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null || true
	/etc/init.d/bcm685xx-qos enable 2>/dev/null || true
	/etc/init.d/bcm685xx-qos reload 2>/dev/null || true
fi
exit 0
endef

define Package/luci-app-bcm685xx-qos/prerm
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
if [ "$${PKG_UPGRADE}" = "1" ] || [ "$$1" = "upgrade" ]; then
	exit 0
fi
/etc/init.d/bcm685xx-qos stop 2>/dev/null || true
rm -f /etc/nftables.d/90-bcm685xx-qos.nft
uci -q delete firewall.bcm685xx_qos && uci commit firewall 2>/dev/null || true
/etc/init.d/firewall reload 2>/dev/null || true
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
