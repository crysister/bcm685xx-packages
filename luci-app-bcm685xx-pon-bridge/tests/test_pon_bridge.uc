#!/usr/bin/env ucode
// SPDX-License-Identifier: GPL-2.0-or-later
// Host unit tests for luci-app-bcm685xx-pon-bridge (bcm685xx.pon_bridge).
'use strict';

import * as pb from 'bcm685xx.pon_bridge';

let total = 0;
let passed = 0;
let failed = 0;

function check(cond, msg) {
	total++;
	if (cond) {
		passed++;
	} else {
		failed++;
		warn(sprintf('FAIL: %s\n', msg));
	}
}

function has_code(list, code) {
	for (let it in (list || [])) {
		if (it.code == code)
			return true;
	}
	return false;
}

function find_by_id(list, id) {
	for (let it in (list || [])) {
		if (it.id == id)
			return it;
	}
	return null;
}

function mock_uci(store) {
	return {
		load: function(pkg) {
			return exists(store, pkg);
		},
		get_all: function(pkg, sec) {
			if (!exists(store, pkg))
				return null;
			for (let s in store[pkg]) {
				if (s['.name'] == sec)
					return s;
			}
			return null;
		},
		foreach: function(pkg, stype, cb) {
			if (!exists(store, pkg))
				return;
			for (let s in store[pkg]) {
				if (stype == null || s['.type'] == stype)
					cb(s);
			}
		}
	};
}

/* 1. BCM6856 PON status & datapath parsers */
{
	let ps = pb.parse_pon_status_raw(
		'enabled=1 active_mode=xgpon onu_state=O5 onu_id=12 link_up=1 registered=1 service_ready=1 los=0 laser_tx_enabled=1\n',
		'present=1 temperature_mc=45200 voltage_uv=3310000 tx_power_mdbm=2450 rx_power_mdbm=-18600 los=0\n',
		'xgpon\n'
	);
	check(ps.driver_loaded && ps.link_up && ps.registered && ps.service_ready, 'parse_pon_status_raw link_up O5');
	check(ps.active_mode === 'xgpon' && ps.onu_id === 12 && ps.rx_power_dbm === -18.6, 'parse_pon_status_raw optical rx power');

	let dp_obj = pb.parse_pon_datapath({
		ok: true,
		kernel_available: true,
		tconts: [{ alloc_id: 256 }],
		gems: [{ gem: 1024, vid: 41, multicast: 0 }, { gem: 4095, vid: 51, multicast: 1 }],
		vlans: [41, 45],
		oam_vlans: [3964],
		mcast_vlans: [51]
	});
	check(dp_obj.available && dp_obj.configured && dp_obj.tcont_count === 1 && dp_obj.gem_count === 2, 'parse_pon_datapath structured object');
	check(dp_obj.unicast_paths === 1 && dp_obj.mcast_paths === 1, 'parse_pon_datapath unicast/mcast counts');
	check(length(dp_obj.vlans) === 4 && dp_obj.vlans[0] === 41 && dp_obj.vlans[3] === 3964, 'parse_pon_datapath merges OMCI + OAM + Mcast VLANs');

	let dp_txt = pb.parse_pon_datapath('tcont alloc=256\ngem id=1024 vid=43 mcast=1\nvlan vid=45\n');
	check(dp_txt.available && dp_txt.tcont_count === 1 && dp_txt.mcast_paths === 1 && length(dp_txt.vlans) === 2, 'parse_pon_datapath kernel text format with mcast=');
}

/* 2. BCM6856 Runner Core 4 HASH L2 FDB & NATC Flows parsers */
{
	let rnr_st = pb.parse_rnr_state(
		'1\n',
		'0x00000019\n',
		'mapped=1 enabled=1 hw_en=1 ddr_en=1 tables_ready=1 ft_bindings=3 ft_bound_mask=0x27 active_flows=28 active_v4=24 active_v6=4\n',
		'core0 present=1 powered=1 en=1 role=core0\ncore4 present=1 powered=1 en=1 role=hash_l2_fdb role_id=4\n'
	);
	check(rnr_st.available && rnr_st.enabled && rnr_st.natc_l3, 'parse_rnr_state decodes enabled & natc_l3');
	check(rnr_st.vlan_rewrite && rnr_st.pppoe_offload && rnr_st.core4_active, 'parse_rnr_state decodes vlan_rewrite, pppoe_offload & Core 4 hash_l2_fdb');
	check(rnr_st.ft_bindings === 3 && length(rnr_st.ft_interfaces) === 4 && rnr_st.ft_interfaces[0] === 'eth0', 'parse_rnr_state decodes ft_bound_mask 0x27 -> eth0..eth3');

	let fdb = pb.parse_rnr_fdb(
		'active=1 pkts=5000 lookups=4800 hits=4750 learned=12 moves=1 spoof_alerts=0 spoof_lock=0 cam_used=2\n' +
		'fdb slot=0 mac=aa:bb:cc:dd:ee:01 vid=41 port=5 ifname=eth0 hits=3200 moves=0\n' +
		'fdb slot=1 mac=aa:bb:cc:dd:ee:02 vid=43 port=2 ifname=eth1 hits=1550 moves=1\n'
	);
	check(fdb.active && fdb.hits === 4750 && length(fdb.entries) === 2, 'parse_rnr_fdb parses header & entries');
	check(fdb.entries[0].ifname === 'eth0' && fdb.entries[0].hits === 3200, 'parse_rnr_fdb sorts by hits desc');

	let fl = pb.parse_rnr_flows(
		'cookie=0001 tbl=0 idx=10 proto=6 192.168.1.10:50000->1.1.1.1:443 port=5 if=2 dmac=aa:bb:cc:dd:ee:01 vlan=41 vpop=0 pppoe=12 pkts=900 bytes=120000\n'
	);
	check(fl.available && fl.total === 1 && fl.entries[0].egress_iface === 'eth0' && fl.entries[0].vlan === 41, 'parse_rnr_flows parses tuple & port->eth0');
}

/* 3. parse_flowtables & detect_bridge_hw_offload */
{
	let rnr_ok = { available: true, enabled: true, ft_bindings: 2, ft_interfaces: ['eth0', 'eth1'], core4_active: true };
	let pon_ok = { driver_loaded: true, link_up: true };
	let ft_ok = pb.parse_flowtables(
		'{"nftables":[{"flowtable":{"table":"fw4","name":"ft","flags":["offload"],"dev":["eth0","pon0"]}}]}',
		rnr_ok, ''
	);
	let meta = { uplink_dev: 'pon0.41', physical_ports: ['eth0'] };

	let d1 = pb.detect_bridge_hw_offload(rnr_ok, ft_ok, meta, pon_ok);
	check(d1.supported === true && d1.reason === 'flowtable_bound' && d1.hash_fdb_active === true, 'hw offload ready with flowtable + Core 4 HASH L2 FDB');

	let d_fdb_idle = pb.detect_bridge_hw_offload({ available: true, enabled: true, ft_bindings: 2, ft_interfaces: ['eth0'], core4_active: false }, ft_ok, meta, pon_ok);
	check(d_fdb_idle.supported === true && d_fdb_idle.reason === 'flowtable_bound' && d_fdb_idle.hash_fdb_active === false, 'reports flowtable_bound with Core 4 FDB standby without false natc_l2b failure');

	let d_rnr_off = pb.detect_bridge_hw_offload({ available: true, enabled: false, ft_bindings: 0, ft_interfaces: [] }, ft_ok, meta, pon_ok);
	check(!d_rnr_off.supported && d_rnr_off.reason === 'rnr_disabled', 'detects rnr_disabled');

	let d_pon_down = pb.detect_bridge_hw_offload(rnr_ok, ft_ok, meta, { driver_loaded: true, link_up: false });
	check(!d_pon_down.supported && d_pon_down.reason === 'pon_link_down', 'detects pon_link_down');

	let d_miss = pb.detect_bridge_hw_offload(
		{ available: true, enabled: true, ft_bindings: 1, ft_interfaces: [] },
		{ hw_offload: true, devices: ['pon0'] },
		meta,
		pon_ok
	);
	check(!d_miss.supported && d_miss.reason === 'ports_not_in_flowtable' && d_miss.missing_ports[0] === 'eth0', 'detects missing eth0 in flowtable');
}

/* 4. Deterministic VLAN MAC derivation & BCM6856 port validation */
{
	let m1 = pb.derive_vlan_mac('aa:bb:cc:dd:ee:ff', 41);
	let m2 = pb.derive_vlan_mac('aa:bb:cc:dd:ee:ff', 43);
	check(m1 !== 'aa:bb:cc:dd:ee:ff' && m1 !== m2, 'derive_vlan_mac produces distinct deterministic MACs');

	for (let p in ['eth0', 'eth1', 'eth2', 'eth3', 'lan1', 'lan4', 'lan8'])
		check(pb.is_lan_port(p) === true, 'is_lan_port accepts ' + p);
	for (let bad in ['', 'pon0', 'br-lan', 'wan', 'eth8', 'lan0', 'lan9', 'eth0.41'])
		check(pb.is_lan_port(bad) === false, 'is_lan_port rejects ' + bad);
}

/* 5. UCI inspection helpers */
{
	let u = mock_uci({
		bcm685xx_pon_bridge: [
			{ '.name': 'global', '.type': 'global', enabled: '1', manage_firewall: '1', ensure_hw_offload: '1', disable_native_wan: '1', allow_lan_lockout: '0' },
			{ '.name': 'internet', '.type': 'bridge', enabled: '1', name: 'Broadband', service_type: 'internet', uplink_dev: 'pon0', vid: '41', pcp: '0', untagged_ports: ['eth0'], isolate: '1', igmp_snooping: '0' }
		],
		bcm685xx_multiwan: [
			{ '.name': 'global', '.type': 'global', enabled: '0' }
		],
		bcm685xx_iptv: [
			{ '.name': 'global', '.type': 'global', enabled: '1', mode: 'bridge', service_vlan: '43', mcast_vlan: '51', service_port: 'eth2' }
		],
		network: [
			{ '.name': 'cfg01', '.type': 'device', type: 'bridge', name: 'br-lan', ports: ['eth0', 'eth1', 'eth2', 'eth3'] },
			{ '.name': 'iptv_v', '.type': 'device', type: '8021q', ifname: 'pon0', vid: '3964', name: 'pon0.3964' },
			{ '.name': 'wan', '.type': 'interface', proto: 'pppoe', device: 'pon0.3961' },
			{ '.name': 'wan6', '.type': 'interface', proto: 'dhcpv6', device: 'pon0' }
		],
		firewall: [
			{ '.name': 'cfg01', '.type': 'defaults', flow_offloading: '1', flow_offloading_hw: '1' },
			{ '.name': 'cfg02', '.type': 'zone', name: 'wan', network: ['wan', 'wan6'] }
		]
	});

	let cfg = pb.load_config(u);
	check(cfg.global.enabled && cfg.global.ensure_hw_offload && length(cfg.bridges) === 1 && cfg.bridges[0].service_type === 'internet', 'load_config parses global & bridges');
	let mw = pb.inspect_multiwan(u);
	check(mw.installed === true && mw.enabled === false, 'inspect_multiwan');
	let iptv = pb.inspect_iptv(u);
	check(iptv.active === true && iptv.upstream_vid === 43 && iptv.mcast_vid === 51 && iptv.downstream_ports[0] === 'eth2', 'inspect_iptv');
	let u_empty_vid = mock_uci({
		bcm685xx_iptv: [
			{ '.name': 'global', '.type': 'global', enabled: '1', mode: 'routed', service_vlan: '', mcast_vlan: '' },
			{ '.name': 'uplink', '.type': 'uplink', upstream_vid: '45', mcast_vid: '51' }
		]
	});
	let iptv_fb = pb.inspect_iptv(u_empty_vid);
	check(iptv_fb.upstream_vid === 45 && iptv_fb.mcast_vid === 51, 'inspect_iptv falls back when service_vlan/mcast_vlan are empty strings');

	let net = pb.inspect_network(u);
	check(net.br_lan_section === 'cfg01' && length(net.br_lan_ports) === 4 && net.pon_vlans[0] === 3961 && net.pon_vlans[1] === 3964, 'inspect_network');
	let fw = pb.inspect_firewall(u);
	check(fw.available && fw.flow_offloading && fw.flow_offloading_hw && fw.wan_zone_section === 'cfg02', 'inspect_firewall');
}

/* 6. compile_plan: BCM6856 2.5G eth0 Broadband Pure Bridge */
{
	let cfg = {
		global: { enabled: true, manage_firewall: true, ensure_hw_offload: true, disable_native_wan: true, allow_lan_lockout: false },
		bridges: [{
			id: 'internet', enabled: true, name: 'Broadband', service_type: 'internet', uplink_dev: 'pon0', vid: '41', pcp: '0',
			untagged_ports: ['eth0'], tagged_ports: [], isolate: true, igmp_snooping: false
		}]
	};
	let r = pb.compile_plan(cfg, { present_ports: ['eth0', 'eth1', 'eth2', 'eth3'] });
	check(r.ok === true && length(r.errors) === 0, 'pure bridge compiles cleanly');
	let vdev = find_by_id(r.plan.devices, 'pb_v_pon0_41');
	check(vdev != null && vdev.type === '8021q' && vdev.name === 'pon0.41' && vdev.egress_qos_mapping[0] === '0:0', '8021q uplink device with PCP');
	let bdev = find_by_id(r.plan.devices, 'pb_br_internet');
	check(bdev != null && bdev.name === 'br-pb_internet' && bdev.vlan_filtering === '0' && bdev.ports[1] === 'eth0', 'bridge device br-pb_internet with eth0');
	check(length(r.plan.lan_ports) === 3 && index(r.plan.lan_ports, 'eth0') < 0, 'eth0 detached from br-lan, eth1..eth3 retained');
	check(r.plan.ensure_hw_offload === true && r.plan.wan_zone_ifaces[0] === 'pb_internet', 'plan enables hw_offload and binds wan zone');
}

/* 7. compile_plan: Full Transparent Passthrough disables native wan/wan6 */
{
	let cfg = {
		global: { enabled: true, manage_firewall: true, ensure_hw_offload: true, disable_native_wan: true, allow_lan_lockout: false },
		bridges: [{
			id: 'allpass', enabled: true, name: 'Transparent', service_type: 'transparent', uplink_dev: 'pon0', vid: '',
			untagged_ports: ['eth0'], tagged_ports: [], isolate: true, igmp_snooping: false
		}]
	};
	let env = {
		present_ports: ['eth0', 'eth1', 'eth2', 'eth3'],
		network: {
			br_lan_ports: ['eth0', 'eth1', 'eth2', 'eth3'],
			bridged_ports: {}, vlan_by_key: {}, managed_bridges: {},
			native_wans: [
				{ iface: 'wan', proto: 'pppoe', device: 'pon0.3961', disabled: false },
				{ iface: 'wan6', proto: 'dhcpv6', device: 'pon0', disabled: false }
			]
		}
	};
	let r = pb.compile_plan(cfg, env);
	check(r.ok && length(r.plan.devices) === 1 && r.plan.devices[0].ports[0] === 'pon0', 'transparent bridge uses raw pon0');
	check(length(r.plan.disable_ifaces) === 2, 'auto-disables conflicting native wan & wan6');

	/* Second-apply stability: already-disabled native wans tracked in snapshot MUST stay disabled (no oscillation) */
	let env2 = {
		present_ports: ['eth0', 'eth1', 'eth2', 'eth3'],
		managed_disabled_ifaces: { wan: { prev_disabled: null }, wan6: { prev_disabled: null } },
		network: {
			br_lan_ports: ['eth1', 'eth2', 'eth3'],
			bridged_ports: {}, vlan_by_key: {}, managed_bridges: {},
			native_wans: [
				{ iface: 'wan', proto: 'pppoe', device: 'pon0.3961', disabled: true },
				{ iface: 'wan6', proto: 'dhcpv6', device: 'pon0', disabled: true }
			]
		}
	};
	let r2 = pb.compile_plan(cfg, env2);
	check(r2.ok && length(r2.plan.disable_ifaces) === 2, 'second-apply keeps snapshot-disabled native wan & wan6 disabled');
}

/* 8. compile_plan: Multi-Service Quad-Play (Internet + IPTV + VoIP + TR069) */
{
	let cfg = {
		global: { enabled: true, manage_firewall: true, ensure_hw_offload: true, disable_native_wan: true, allow_lan_lockout: false },
		bridges: [
			{ id: 'internet', enabled: true, name: 'Internet', service_type: 'internet', uplink_dev: 'pon0', vid: '41', pcp: '0', untagged_ports: ['eth0'], tagged_ports: [], isolate: true, igmp_snooping: false },
			{ id: 'iptv', enabled: true, name: 'IPTV', service_type: 'iptv', uplink_dev: 'pon0', vid: '43', pcp: '4', untagged_ports: [], tagged_ports: ['eth0:43'], isolate: true, igmp_snooping: true },
			{ id: 'voip', enabled: true, name: 'VoIP', service_type: 'voip', uplink_dev: 'pon0', vid: '46', pcp: '5', untagged_ports: [], tagged_ports: ['eth0:46'], isolate: true, igmp_snooping: false },
			{ id: 'tr069', enabled: true, name: 'TR069', service_type: 'tr069', uplink_dev: 'pon0', vid: '48', pcp: '0', untagged_ports: [], tagged_ports: ['eth0:48'], isolate: true, igmp_snooping: false }
		]
	};
	let r = pb.compile_plan(cfg, { present_ports: ['eth0', 'eth1', 'eth2', 'eth3'] });
	check(r.ok && r.active_bridges === 4, 'quad-play multi-service compiles cleanly');
	check(find_by_id(r.plan.devices, 'pb_dv_eth0_43') != null && find_by_id(r.plan.devices, 'pb_dv_eth0_46') != null && find_by_id(r.plan.devices, 'pb_dv_eth0_48') != null, 'creates tagged VLAN sub-devices on eth0');
	check(length(r.plan.wan_zone_ifaces) === 4 && r.plan.need_mcast_hw === true, 'all 4 services enrolled in wan zone');
	check(length(r.plan.lan_ports) === 3 && index(r.plan.lan_ports, 'eth1') >= 0, 'management ports eth1..eth3 remain in br-lan');
}

/* 9. Validation guards & dynamic eth0 uplink */
{
	/* LAN_LOCKOUT */
	let rl = pb.compile_plan(
		{ global: { enabled: true, allow_lan_lockout: false }, bridges: [{ id: 'b1', enabled: true, uplink_dev: 'pon0', vid: '41', untagged_ports: ['eth0', 'eth1'] }] },
		{ present_ports: ['eth0', 'eth1'] }
	);
	check(!rl.ok && has_code(rl.errors, 'LAN_LOCKOUT'), 'blocks LAN_LOCKOUT');

	/* MULTIWAN_ACTIVE */
	let rmw = pb.compile_plan(
		{ global: { enabled: true }, bridges: [{ id: 'b1', enabled: true, uplink_dev: 'pon0', vid: '41', untagged_ports: ['eth0'] }] },
		{ present_ports: ['eth0', 'eth1'], multiwan: { installed: true, enabled: true } }
	);
	check(!rmw.ok && has_code(rmw.errors, 'MULTIWAN_ACTIVE'), 'blocks when Multi-WAN active');

	/* IPTV_CONFLICT */
	let riptv = pb.compile_plan(
		{ global: { enabled: true }, bridges: [{ id: 'b1', enabled: true, uplink_dev: 'pon0', vid: '43', untagged_ports: ['eth2'] }] },
		{ present_ports: ['eth0', 'eth1', 'eth2', 'eth3'], iptv: { installed: true, active: true, upstream_vid: 43, mcast_vid: 51, downstream_ports: ['eth2'] } }
	);
	check(!riptv.ok && has_code(riptv.errors, 'IPTV_CONFLICT'), 'blocks BCM685xx IPTV conflict');

	/* Dynamic eth0 default uplink when pon0 absent + UPLINK_PORT_CONFLICT guard */
	let reth = pb.compile_plan(
		{ global: { enabled: true }, bridges: [{ id: 'b1', enabled: true, uplink_dev: '', vid: '41', untagged_ports: ['eth1'] }] },
		{ default_uplink: 'eth0', present_ports: ['eth0', 'eth1', 'eth2', 'eth3'] }
	);
	check(reth.ok && find_by_id(reth.plan.devices, 'pb_v_eth0_41') != null && index(reth.plan.lan_ports, 'eth0') < 0, 'uses default_uplink eth0 and excludes eth0 from br-lan');

	let rconf = pb.compile_plan(
		{ global: { enabled: true }, bridges: [{ id: 'b1', enabled: true, uplink_dev: 'eth0', vid: '41', untagged_ports: ['eth0'] }] },
		{ default_uplink: 'eth0', present_ports: ['eth0', 'eth1', 'eth2', 'eth3'] }
	);
	check(!rconf.ok && has_code(rconf.errors, 'UPLINK_PORT_CONFLICT'), 'blocks using uplink port as downstream LAN port');

	/* Transparent bridge on eth0 must reject tagged port eth0:43 */
	let rtrans_conf = pb.compile_plan(
		{ global: { enabled: true }, bridges: [{ id: 'b1', enabled: true, uplink_dev: 'eth0', vid: '', untagged_ports: [], tagged_ports: ['eth0:43'] }] },
		{ default_uplink: 'eth0', present_ports: ['eth0', 'eth1', 'eth2', 'eth3'] }
	);
	check(!rtrans_conf.ok && has_code(rtrans_conf.errors, 'UPLINK_PORT_CONFLICT'), 'blocks transparent bridge on eth0 enslaving eth0:43');

	/* Unmanaged Ethernet WAN eth0 must never be stolen into br-lan */
	let runm = pb.compile_plan(
		{ global: { enabled: true }, bridges: [{ id: 'b1', enabled: true, uplink_dev: 'pon0', vid: '41', untagged_ports: ['eth1'] }] },
		{
			default_uplink: 'pon0',
			present_ports: ['eth0', 'eth1', 'eth2', 'eth3'],
			network: {
				br_lan_ports: ['eth1', 'eth2', 'eth3'],
				bridged_ports: {}, vlan_by_key: {}, managed_bridges: {},
				native_wans: [{ iface: 'wan', proto: 'dhcp', device: 'eth0', disabled: false }]
			}
		}
	);
	check(runm.ok && index(runm.plan.lan_ports, 'eth0') < 0 && index(runm.plan.lan_ports, 'eth2') >= 0, 'does not steal unmanaged Ethernet WAN eth0 into br-lan');

	/* P2-4 checks: valid_id max 9 chars, canonical pon0.<vid> conflict, untagged+tagged same-port overlap */
	check(pb.valid_id('abcdefghi') === 'abcdefghi' && pb.valid_id('abcdefghij') === null, 'valid_id enforces max 9 chars for IFNAMSIZ');
	let u_canon = mock_uci({
		network: [
			{ '.name': 'cfg01', '.type': 'device', type: 'bridge', name: 'br-lan', ports: ['eth0', 'eth1'] },
			{ '.name': 'unm_v41', '.type': 'device', type: '8021q', ifname: 'pon0', vid: '41', name: 'pon0.41' }
		]
	});
	let net_canon = pb.inspect_network(u_canon, 'pon0');
	check(net_canon.vlan_by_key['pon0:41'] === 'pon0.41', 'inspect_network records canonical pon0.41 in vlan_by_key');
	let r_ovl = pb.compile_plan(
		{ global: { enabled: true }, bridges: [{ id: 'b1', enabled: true, uplink_dev: 'pon0', vid: '41', untagged_ports: ['eth0'], tagged_ports: ['eth0:41'] }] },
		{ present_ports: ['eth0', 'eth1'] }
	);
	check(!r_ovl.ok && has_code(r_ovl.errors, 'PORT_UNTAGGED_TAGGED_OVERLAP'), 'rejects untagged+tagged overlap on same physical port');
}

printf('bcm685xx pon_bridge tests: %d/%d passed\n', passed, total);
if (failed > 0)
	exit(1);
exit(0);
