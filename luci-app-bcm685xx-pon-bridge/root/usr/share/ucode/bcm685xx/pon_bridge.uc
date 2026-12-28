// SPDX-License-Identifier: GPL-2.0-or-later
// Pure topology compiler, validator & BCM6856 PON / Runner Core 4 HASH L2 FDB / NATC
// telemetry parser for Broadcom BCM685xx PON L2 Bridge.
'use strict';

import { access, readfile, writefile } from 'fs';

export const MANAGED_TAG         = '_bcm685xx_pb';
export const MANAGED_PREFIX      = 'pb_';
export const BACKUP_DIR          = '/etc/bcm685xx-pon-bridge';
export const SNAPSHOT_PATH       = '/etc/bcm685xx-pon-bridge/snapshot.json';
export const BRIDGE_PPPOE_SYSCTL = '/proc/sys/net/bridge/bridge-nf-filter-pppoe-tagged';
export const SYS_PON             = '/sys/kernel/bcm6856_pon';
export const SYS_RNR             = '/sys/kernel/bcm6856_rnr';
export const SYS_PLAT            = '/sys/kernel/bcm6856_sys';
export const DBG_RNR             = '/sys/kernel/debug/bcm6856_rnr';

export const NATC_FEAT_L3_BIT    = 0;
export const NATC_FEAT_VLAN_BIT  = 3;
export const NATC_FEAT_PPPOE_BIT = 4;

export const PORT_TO_IFACE = {
	'0': 'eth3',
	'1': 'eth2',
	'2': 'eth1',
	'5': 'eth0'
};

export const VALID_SERVICE_TYPES = ['internet', 'iptv', 'voip', 'tr069', 'transparent', 'custom'];

function parse_hex_int(s) {
	if (type(s) != 'string')
		return null;
	let clean = lc(trim(s));
	if (!match(clean, /^(0x)?[0-9a-f]+$/))
		return null;
	let digits = replace(clean, /^0x/, '');
	let val = 0;
	for (let i = 0; i < length(digits); i++) {
		let c = ord(digits, i);
		let d = 0;
		if (c >= 48 && c <= 57)
			d = c - 48;
		else if (c >= 97 && c <= 102)
			d = c - 87;
		else
			return null;
		val = val * 16 + d;
	}
	return val;
}

function parse_num(v) {
	if (v == null)
		return 0;
	if (type(v) == 'int' || type(v) == 'double')
		return int(v);
	let s = trim('' + v);
	if (match(s, /^0[xX][0-9a-fA-F]+$/))
		return parse_hex_int(s) ?? 0;
	if (match(s, /^-?[0-9]+$/))
		return int(s);
	return 0;
}

function parse_kv(text) {
	let out = {};
	if (!text)
		return out;
	for (let tok in split(replace(text, /[\r\n]+/g, ' '), /\s+/)) {
		let idx = index(tok, '=');
		if (idx <= 0)
			continue;
		let k = substr(tok, 0, idx);
		let v = substr(tok, idx + 1);
		if (match(v, /^[0-9]+$/))
			out[k] = int(v);
		else
			out[k] = v;
	}
	return out;
}

function read_sys_trim(path) {
	try {
		let s = readfile(path);
		return s != null ? trim(s) : null;
	} catch (e) {
		return null;
	}
}

export function apply_bridge_sysctl(enable) {
	if (!enable)
		return false;
	try {
		let cur = read_sys_trim(BRIDGE_PPPOE_SYSCTL);
		if (cur == '1')
			return true;
		if (access(BRIDGE_PPPOE_SYSCTL, 'w')) {
			writefile(BRIDGE_PPPOE_SYSCTL, '1\n');
			return true;
		}
	} catch (e) {}
	return false;
}

/**
 * Derive a deterministic, distinct locally-administered unicast MAC for a
 * bridged pon0.<vid> 802.1Q interface so Runner Core 4 HASH L2 FDB isolates entries cleanly.
 */
export function derive_vlan_mac(base_mac, vid) {
	let b = [0x02, 0xbc, 0x68, 0x56, 0x00, 0x00];
	let m = match(lc(trim('' + (base_mac || ''))),
		      /^([0-9a-f]{2}):([0-9a-f]{2}):([0-9a-f]{2}):([0-9a-f]{2}):([0-9a-f]{2}):([0-9a-f]{2})$/);
	let orig = null;
	if (m) {
		orig = [];
		for (let i = 0; i < 6; i++) {
			let v = parse_hex_int(m[i + 1]);
			b[i] = v != null ? v : b[i];
			push(orig, b[i]);
		}
	}
	let vnum = int(vid || 0);
	b[0] = (b[0] | 0x02) & 0xfe;
	b[4] = (b[4] ^ ((vnum >> 8) & 0xff) ^ 0x5a) & 0xff;
	b[5] = (b[5] ^ (vnum & 0xff) ^ 0xa5) & 0xff;
	if (orig && b[0] == orig[0] && b[4] == orig[4] && b[5] == orig[5])
		b[5] = (b[5] ^ 0x01) & 0xff;
	return sprintf('%02x:%02x:%02x:%02x:%02x:%02x', b[0], b[1], b[2], b[3], b[4], b[5]);
}

export function as_list(v) {
	if (type(v) == 'array')
		return v;
	if (type(v) == 'string' && trim(v) != '')
		return [trim(v)];
	return [];
}

export function is_truthy(v) {
	if (v === true || v === 1)
		return true;
	let s = lc(trim('' + (v ?? '')));
	return s == '1' || s == 'true' || s == 'yes' || s == 'on';
}

export function valid_id(val) {
	let s = trim('' + (val ?? ''));
	return match(s, /^[a-z][a-z0-9_]{0,8}$/) ? s : null;
}

export function valid_vid(val) {
	let s = trim('' + (val ?? ''));
	if (s == '' || !match(s, /^[0-9]+$/))
		return null;
	let n = int(s);
	return (n >= 1 && n <= 4094) ? n : null;
}

export function valid_pcp(val) {
	let s = trim('' + (val ?? ''));
	if (s == '')
		return '';
	return match(s, /^[0-7]$/) ? s : null;
}

export function valid_iface_name(val) {
	let s = trim('' + (val ?? ''));
	return match(s, /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$/) ? s : null;
}

export function valid_service_type(val) {
	let s = lc(trim('' + (val ?? '')));
	return (index(VALID_SERVICE_TYPES, s) >= 0) ? s : 'custom';
}

/**
 * Accept both Broadcom BCM6856 native Ethernet port names (eth0..eth7) and
 * DSA/board-renamed LAN ports (lan1..lan8).
 */
export function is_lan_port(val) {
	let s = trim('' + (val ?? ''));
	return match(s, /^(eth[0-7]|lan[1-8])$/) != null;
}

/**
 * Parse a tagged port token like "eth0:43", "lan1:43", or "eth0" (falling back to default_vid).
 */
export function parse_tagged_port(raw, default_vid) {
	let s = trim('' + (raw ?? ''));
	if (s == '')
		return null;
	let parts = split(s, ':');
	if (length(parts) == 1) {
		let p = trim(parts[0]);
		if (!is_lan_port(p))
			return null;
		return { port: p, vid: default_vid };
	}
	if (length(parts) == 2) {
		let p = trim(parts[0]);
		let v = valid_vid(parts[1]);
		if (!is_lan_port(p) || v == null)
			return null;
		return { port: p, vid: v };
	}
	return null;
}

/**
 * Extract VLAN ID from either a scalar or a structured OMCI/OAM entry.
 */
function extract_vid(item) {
	if (type(item) == 'int' || type(item) == 'double' || type(item) == 'string')
		return valid_vid(item);
	if (type(item) == 'object' && item != null) {
		for (let k in ['vid', 'vlan', 'vlan_id', 'outer_vid', 'cvid', 'svid']) {
			let v = valid_vid(item[k]);
			if (v != null)
				return v;
		}
	}
	return null;
}

/**
 * Parse BCM6856 PON datapath / OMCI / EPON OAM VLAN provisioning from either:
 *  - structured object returned by bcm6856.pon.datapath() / bcm6856-pon-ctl status --json, or
 *  - raw /sys/kernel/bcm6856_pon/datapath JSON or key-value text.
 */
export function parse_pon_datapath(input) {
	let res = {
		available: false,
		configured: false,
		tcont_count: 0,
		gem_count: 0,
		unicast_paths: 0,
		mcast_paths: 0,
		vlans: [],
		vlan_items: [],
		entries: []
	};
	let seen = {};

	function record_vid(v, source) {
		let vid = extract_vid(v);
		if (vid != null && !exists(seen, '' + vid)) {
			seen['' + vid] = true;
			push(res.vlans, vid);
			push(res.vlan_items, { vid: vid, source: source, iface: '' });
		}
	}

	let obj = null;
	if (type(input) == 'object' && input != null) {
		obj = input;
	} else if (type(input) == 'string' && trim(input) != '') {
		let s = trim(input);
		if (substr(s, 0, 1) == '{') {
			try { obj = json(s); } catch (e) { obj = null; }
		}
		if (obj == null) {
			res.available = true;
			for (let raw_line in split(s, /[\r\n]+/)) {
				let line = trim(raw_line);
				if (line == '' || substr(line, 0, 1) == '#')
					continue;
				let kv = parse_kv(line);
				if (match(line, /^tcont\b/i)) {
					res.tcont_count++;
					res.configured = true;
				} else if (match(line, /^gem\b/i)) {
					res.gem_count++;
					res.configured = true;
					let is_mc = is_truthy(kv.mcast ?? kv.multicast ?? '0');
					if (is_mc) res.mcast_paths++;
					else res.unicast_paths++;
					record_vid(kv.vlan ?? kv.vid ?? kv.outer_vid, is_mc ? 'omci_mcast' : 'omci');
					push(res.entries, kv);
				} else if (match(line, /^vlan\b/i)) {
					res.configured = true;
					record_vid(kv.vid ?? kv.vlan ?? kv.outer_vid, 'omci');
				}
			}
			sort(res.vlans, (a, b) => a - b);
			return res;
		}
	}

	if (type(obj) != 'object' || obj == null)
		return res;

	res.available = !!(obj.kernel_available || obj.ok || type(obj.tconts) == 'array' || type(obj.gems) == 'array' || type(obj.vlans) == 'array');
	let tconts = type(obj.tconts) == 'array' ? obj.tconts : [];
	let gems = type(obj.gems) == 'array' ? obj.gems : [];
	let vlans = type(obj.vlans) == 'array' ? obj.vlans : [];
	let oam_vlans = type(obj.oam_vlans) == 'array' ? obj.oam_vlans : [];
	let mcast_vlans = type(obj.mcast_vlans) == 'array' ? obj.mcast_vlans : [];

	res.tcont_count = length(tconts);
	res.gem_count = length(gems);

	for (let g in gems) {
		res.configured = true;
		let is_mc = type(g) == 'object' && g != null && is_truthy(g.mcast ?? g.multicast ?? '0');
		if (is_mc) res.mcast_paths++;
		else res.unicast_paths++;
		record_vid(g, is_mc ? 'omci_mcast' : 'omci');
		push(res.entries, g);
	}
	for (let v in vlans) {
		res.configured = true;
		record_vid(v, 'omci');
	}
	for (let v in oam_vlans) {
		res.configured = true;
		record_vid(v, 'epon_oam');
	}
	for (let v in mcast_vlans) {
		res.configured = true;
		record_vid(v, 'omci_mcast');
	}
	if (res.tcont_count > 0)
		res.configured = true;

	sort(res.vlans, (a, b) => a - b);
	return res;
}

/**
 * Parse /sys/kernel/bcm6856_pon/{status,optical,active_mode} raw text into a
 * normalized PON link/ONU status object (matching bcm6856.pon.status()).
 */
export function parse_pon_status_raw(status_raw, optical_raw, active_mode_raw) {
	let st_kv = parse_kv(status_raw);
	let opt_kv = parse_kv(optical_raw);
	let available = (status_raw != null && trim(status_raw) != '') || (optical_raw != null && trim(optical_raw) != '');
	let onu_state = '' + (st_kv.onu_state || st_kv.state || 'O1');
	let los = st_kv.los != null ? is_truthy(st_kv.los) : (opt_kv.los != null ? is_truthy(opt_kv.los) : true);
	let link_up = st_kv.link_up != null ? is_truthy(st_kv.link_up) : (!los && (onu_state == 'O5' || onu_state == 'E3'));
	let registered = st_kv.registered != null ? is_truthy(st_kv.registered) : link_up;
	let service_ready = st_kv.service_ready != null ? is_truthy(st_kv.service_ready) : false;
	let active_mode = (active_mode_raw != null && trim(active_mode_raw) != '')
		? trim(active_mode_raw)
		: ('' + (st_kv.active_mode || 'none'));
	let rx_mdbm = opt_kv.rx_power_mdbm != null ? int(opt_kv.rx_power_mdbm) : null;
	let tx_mdbm = opt_kv.tx_power_mdbm != null ? int(opt_kv.tx_power_mdbm) : null;
	return {
		driver_loaded: available,
		active_mode: active_mode,
		onu_state: onu_state,
		onu_id: st_kv.onu_id != null ? int(st_kv.onu_id) : null,
		link_up: link_up,
		registered: registered,
		service_ready: service_ready,
		los: los,
		laser_tx_enabled: is_truthy(st_kv.laser_tx_enabled ?? '0'),
		rx_power_dbm: (rx_mdbm != null && rx_mdbm > -90000) ? (rx_mdbm / 1000.0) : null,
		tx_power_dbm: (tx_mdbm != null && tx_mdbm > -90000) ? (tx_mdbm / 1000.0) : null
	};
}

/**
 * Parse BCM6856 Runner/NATC offload & Core 4 HASH L2 FDB state from sysfs files:
 *  - /sys/kernel/bcm6856_rnr/enable
 *  - /sys/kernel/bcm6856_rnr/features (bit 0 = natc_l3, bit 3 = vlan_rewrite, bit 4 = pppoe_offload)
 *  - /sys/kernel/bcm6856_rnr/natc_status
 *  - /sys/kernel/bcm6856_rnr/cores_detail (Core 4 = hash_l2_fdb, driving /sys/kernel/bcm6856_rnr/fdb_table)
 */
export function parse_rnr_state(enable_raw, features_raw, natc_raw, cores_raw) {
	let nkv = parse_kv(natc_raw);
	let avail = (enable_raw != null && trim(enable_raw) != '') || (natc_raw != null && trim(natc_raw) != '');
	let en = enable_raw != null ? (trim(enable_raw) == '1') : (int(nkv.enabled ?? 0) == 1);
	let fmask = parse_num(features_raw ?? '0x0');
	let bound_mask = parse_num(nkv.ft_bound_mask ?? '0x0');
	let ft_ifaces = [];
	for (let p in [5, 2, 1, 0]) {
		if (bound_mask & (1 << p))
			push(ft_ifaces, PORT_TO_IFACE['' + p]);
	}

	let core4_online = false;
	let core4_powered = false;
	let core4_active = false;
	if (cores_raw && !match(trim(cores_raw), /^mapped=0/)) {
		for (let line in split(cores_raw, /\n/)) {
			let m = match(trim(line), /^core4\s+(.*)$/);
			if (!m)
				continue;
			let ckv = parse_kv(m[1]);
			core4_online = int(ckv.en ?? 0) == 1;
			core4_powered = ckv.powered != null ? (int(ckv.powered) == 1) : core4_online;
			core4_active = core4_online && (ckv.role == 'hash_l2_fdb');
		}
	}

	return {
		available: avail,
		enabled: en,
		feature_mask: sprintf('0x%08x', fmask),
		natc_l3: !!(fmask & (1 << NATC_FEAT_L3_BIT)),
		vlan_rewrite: !!(fmask & (1 << NATC_FEAT_VLAN_BIT)),
		pppoe_offload: !!(fmask & (1 << NATC_FEAT_PPPOE_BIT)),
		ft_bindings: int(nkv.ft_bindings ?? 0),
		ft_bound_mask: sprintf('0x%x', bound_mask),
		ft_interfaces: ft_ifaces,
		active_flows: int(nkv.active_flows ?? 0),
		active_v4: int(nkv.active_v4 ?? 0),
		active_v6: int(nkv.active_v6 ?? 0),
		core4_online: core4_online,
		core4_powered: core4_powered,
		core4_active: core4_active
	};
}

/**
 * Parse /sys/kernel/bcm6856_rnr/fdb_table (Runner Core 4 hash_l2_fdb hardware table).
 */
export function parse_rnr_fdb(raw) {
	if (type(raw) == 'object' && raw != null)
		return raw;
	if (!raw || trim(raw) == '')
		return { available: false, active: false, entries: [] };
	let lines = split(trim(raw), /\n/);
	let hdr = parse_kv(lines[0] || '');
	if (int(hdr.active ?? 0) != 1)
		return { available: true, active: false, entries: [] };
	let entries = [];
	for (let i = 1; i < length(lines); i++) {
		let line = trim(lines[i]);
		if (substr(line, 0, 4) != 'fdb ')
			continue;
		let kv = parse_kv(substr(line, 4));
		let port = int(kv.port ?? 0);
		push(entries, {
			slot: int(kv.slot ?? 0),
			mac: kv.mac || '00:00:00:00:00:00',
			vid: int(kv.vid ?? 0),
			port: port,
			ifname: kv.ifname || PORT_TO_IFACE['' + port] || ('port' + port),
			hits: int(kv.hits ?? 0),
			moves: int(kv.moves ?? 0)
		});
	}
	entries = sort(entries, (a, b) => (b.hits - a.hits));
	return {
		available: true,
		active: true,
		pkts: int(hdr.pkts ?? 0),
		lookups: int(hdr.lookups ?? 0),
		hits: int(hdr.hits ?? 0),
		learned: int(hdr.learned ?? 0),
		moves: int(hdr.moves ?? 0),
		spoof_alerts: int(hdr.spoof_alerts ?? 0),
		spoof_lock: int(hdr.spoof_lock ?? 0) == 1,
		cam_used: int(hdr.cam_used ?? 0),
		entries: entries
	};
}

/**
 * Parse /sys/kernel/debug/bcm6856_rnr/flows into normalized flow entries.
 */
export function parse_rnr_flows(raw) {
	let res = { available: false, total: 0, entries: [] };
	if (type(raw) == 'array') {
		res.available = true;
		res.total = length(raw);
		res.entries = slice(raw, 0, 64);
		return res;
	}
	if (raw == null)
		return res;
	res.available = true;
	for (let line in split(raw, /\n/)) {
		line = trim(line);
		if (line == '')
			continue;
		res.total++;
		if (length(res.entries) >= 64)
			continue;
		let kv = parse_kv(line);
		for (let tok in split(line, /\s+/)) {
			if (index(tok, '->') > 0 && index(tok, '=') < 0) {
				kv.tuple = tok;
				break;
			}
		}
		if (kv.port != null && PORT_TO_IFACE['' + kv.port])
			kv.egress_iface = PORT_TO_IFACE['' + kv.port];
		push(res.entries, kv);
	}
	return res;
}

/**
 * Parse `nft --terse --json list flowtables inet` with fallback detection for nftables 1.1.x
 * JSON omission of "flags": ["offload"].
 */
export function parse_flowtables(json_raw, rnr_state, text_raw) {
	let res = {
		available: false,
		hw_offload: false,
		devices: [],
		flowtables: []
	};
	if (json_raw && trim(json_raw) != '') {
		try {
			let parsed = json(json_raw);
			if (parsed && type(parsed.nftables) == 'array') {
				res.available = true;
				let seen = {};
				for (let item in parsed.nftables) {
					if (!item || type(item.flowtable) != 'object')
						continue;
					let ft = item.flowtable;
					let flags = as_list(ft.flags);
					let hw = index(flags, 'offload') >= 0;
					if (hw)
						res.hw_offload = true;
					let devs = as_list(ft.dev);
					for (let d in devs) {
						if (!exists(seen, d)) {
							seen[d] = true;
							push(res.devices, d);
						}
					}
					push(res.flowtables, {
						table: ft.table || '',
						name: ft.name || '',
						hw_offload: hw,
						devices: devs
					});
				}
			}
		} catch (e) {}
	}
	if (res.available && !res.hw_offload) {
		if ((rnr_state && rnr_state.ft_bindings > 0) || (text_raw && index(text_raw, 'flags offload') >= 0)) {
			res.hw_offload = true;
			for (let f in res.flowtables)
				f.hw_offload = true;
		}
	}
	return res;
}

/**
 * Verify all kernel/Runner prerequisites for BCM6856 L2 bridge hardware fastpath on a bridge rule:
 *  - BCM6856 Runner NATC engine enabled
 *  - firewall4 hardware flowtable active (or NATC FT bindings active)
 *  - PON link up when pon0 is involved
 *  - Physical ports enrolled in hardware flowtable / NATC FT mask
 *  - Also reports live Runner Core 4 HASH L2 FDB state (hash_fdb_active)
 */
export function detect_bridge_hw_offload(rnr_state, ft, meta, pon_state) {
	let req_ports = [];
	let seen = {};
	function add_phys(dev) {
		if (!dev || dev == '')
			return;
		let phys = replace(trim('' + dev), /(\.[0-9]+)+$/, '');
		if (phys != '' && !exists(seen, phys)) {
			seen[phys] = true;
			push(req_ports, phys);
		}
	}
	if (meta) {
		add_phys(meta.uplink_dev);
		for (let m in (meta.physical_ports || []))
			add_phys(m);
	}

	let hash_fdb_active = !!(rnr_state && rnr_state.core4_active);

	if (rnr_state && rnr_state.available && !rnr_state.enabled) {
		return {
			supported: false,
			reason: 'rnr_disabled',
			required_ports: req_ports,
			missing_ports: req_ports,
			hash_fdb_active: hash_fdb_active
		};
	}
	let hw_ft_ok = (ft && ft.hw_offload) || (rnr_state && rnr_state.ft_bindings > 0);
	if (!hw_ft_ok) {
		return {
			supported: false,
			reason: 'hw_flowtable_inactive',
			required_ports: req_ports,
			missing_ports: req_ports,
			hash_fdb_active: hash_fdb_active
		};
	}
	if (pon_state && pon_state.driver_loaded && index(req_ports, 'pon0') >= 0 && !pon_state.link_up) {
		return {
			supported: false,
			reason: 'pon_link_down',
			required_ports: req_ports,
			missing_ports: ['pon0'],
			hash_fdb_active: hash_fdb_active
		};
	}

	let bound = {};
	for (let d in ((ft && ft.devices) || []))
		bound[d] = true;
	for (let d in ((rnr_state && rnr_state.ft_interfaces) || []))
		bound[d] = true;

	let missing = [];
	for (let p in req_ports) {
		if (!exists(bound, p))
			push(missing, p);
	}
	if (length(missing) > 0) {
		return {
			supported: false,
			reason: 'ports_not_in_flowtable',
			required_ports: req_ports,
			missing_ports: missing,
			hash_fdb_active: hash_fdb_active
		};
	}
	return {
		supported: true,
		reason: 'flowtable_bound',
		required_ports: req_ports,
		missing_ports: [],
		hash_fdb_active: hash_fdb_active
	};
}

/**
 * Load /etc/config/bcm685xx_pon_bridge via UCI cursor.
 */
export function load_config(u, default_uplink) {
	let def_up = valid_iface_name(default_uplink) || 'pon0';
	let cfg = {
		global: {
			enabled: false,
			manage_firewall: true,
			ensure_hw_offload: true,
			disable_native_wan: true,
			allow_lan_lockout: false
		},
		bridges: []
	};
	if (!u || !u.load('bcm685xx_pon_bridge'))
		return cfg;

	let g = u.get_all('bcm685xx_pon_bridge', 'global') || {};
	cfg.global.enabled = is_truthy(g.enabled ?? '0');
	cfg.global.manage_firewall = is_truthy(g.manage_firewall ?? '1');
	cfg.global.ensure_hw_offload = is_truthy(g.ensure_hw_offload ?? '1');
	cfg.global.disable_native_wan = is_truthy(g.disable_native_wan ?? '1');
	cfg.global.allow_lan_lockout = is_truthy(g.allow_lan_lockout ?? '0');

	u.foreach('bcm685xx_pon_bridge', 'bridge', function(s) {
		let id = s['.name'] || '';
		if (id == '')
			return;
		let b_en = is_truthy(s.enabled ?? '1');
		push(cfg.bridges, {
			id: id,
			enabled: b_en,
			name: trim('' + (s.name || id)),
			service_type: valid_service_type(s.service_type || (trim('' + (s.vid ?? '')) == '' ? 'transparent' : 'custom')),
			uplink_dev: trim('' + (s.uplink_dev || def_up)),
			vid: trim('' + (s.vid ?? '')),
			pcp: trim('' + (s.pcp ?? '')),
			untagged_ports: as_list(s.untagged_ports),
			tagged_ports: as_list(s.tagged_ports),
			isolate: is_truthy(s.isolate ?? '1'),
			igmp_snooping: is_truthy(s.igmp_snooping ?? '0')
		});
	});
	return cfg;
}

export function inspect_multiwan(u) {
	let res = { installed: false, enabled: false };
	if (!u || !u.load('bcm685xx_multiwan'))
		return res;
	res.installed = true;
	let g = u.get_all('bcm685xx_multiwan', 'global') || {};
	res.enabled = is_truthy(g.enabled ?? '0');
	return res;
}

export function inspect_iptv(u) {
	let res = { installed: false, active: false, upstream_vid: null, mcast_vid: null, downstream_ports: [] };
	if (!u || !u.load('bcm685xx_iptv'))
		return res;
	res.installed = true;
	let g = u.get_all('bcm685xx_iptv', 'global') || {};
	let up = u.get_all('bcm685xx_iptv', 'uplink') || {};
	let mode = trim('' + (g.mode || 'off'));
	res.active = is_truthy(g.enabled ?? '0') && mode != 'off';
	res.upstream_vid = valid_vid(g.service_vlan) ?? valid_vid(up.upstream_vid);
	res.mcast_vid = valid_vid(g.mcast_vlan) ?? valid_vid(up.mcast_vid);
	let ports = [];
	for (let p in [g.service_port, g.mcast_port]) {
		let ps = trim('' + (p ?? ''));
		if (ps != '' && is_lan_port(ps) && index(ports, ps) < 0)
			push(ports, ps);
	}
	for (let p in as_list(up.lan_ports || up.downstream_ports)) {
		let ps = trim('' + p);
		if (ps != '' && index(ports, ps) < 0)
			push(ports, ps);
	}
	res.downstream_ports = ports;
	return res;
}

export function inspect_network(u, default_uplink) {
	let def_up = valid_iface_name(default_uplink) || 'pon0';
	let res = {
		br_lan_section: null,
		br_lan_ports: [],
		bridged_ports: {},
		vlan_by_key: {},
		managed_bridges: {},
		managed_bridge_ports: [],
		native_wans: [],
		pon_vlans: [],
		pon_vlan_items: []
	};
	let seen_pon_vid = {};
	let dev_pon_vlans = [];
	function record_pon_vid(dev, iface) {
		let s = trim('' + (dev || ''));
		let dot = rindex(s, '.');
		if (dot > 0) {
			let parent = substr(s, 0, dot);
			let vstr = substr(s, dot + 1);
			if (parent == 'pon0' || parent == def_up) {
				let v = valid_vid(vstr);
				if (v != null && !exists(seen_pon_vid, '' + v)) {
					seen_pon_vid['' + v] = true;
					push(res.pon_vlans, v);
					push(res.pon_vlan_items, { vid: v, source: 'uci_iface', iface: iface || '' });
				}
			}
		}
	}
	if (!u || !u.load('network'))
		return res;

	u.foreach('network', 'device', function(s) {
		let sec = s['.name'] || '';
		let is_managed = (s[MANAGED_TAG] == '1' || substr(sec, 0, length(MANAGED_PREFIX)) == MANAGED_PREFIX);
		let dname = trim('' + (s.name || ''));
		if (is_managed) {
			if (s.type == 'bridge' && dname != '') {
				res.managed_bridges[dname] = true;
				for (let p in as_list(s.ports)) {
					let phys = replace(trim('' + p), /(\.[0-9]+)+$/, '');
					if (is_lan_port(phys) && index(res.managed_bridge_ports, phys) < 0)
						push(res.managed_bridge_ports, phys);
				}
			}
			return;
		}
		if (s.type == 'bridge' && dname == 'br-lan') {
			res.br_lan_section = sec;
			res.br_lan_ports = as_list(s.ports);
			for (let p in res.br_lan_ports) {
				let pn = trim('' + p);
				if (pn != '' && !is_lan_port(pn))
					res.bridged_ports[pn] = dname;
			}
			return;
		}
		if (s.type == 'bridge' && dname != '') {
			for (let p in as_list(s.ports)) {
				let pn = trim('' + p);
				if (pn != '')
					res.bridged_ports[pn] = dname;
			}
		} else if (s.type == '8021q' && dname != '') {
			let parent = trim('' + (s.ifname || ''));
			let vid = valid_vid(s.vid);
			if ((parent == 'pon0' || parent == def_up) && vid != null)
				push(dev_pon_vlans, vid);
			if (parent != '' && vid != null)
				res.vlan_by_key[sprintf('%s:%d', parent, vid)] = dname;
		}
	});

	u.foreach('network', 'interface', function(s) {
		let sec = s['.name'] || '';
		if (sec == '' || sec == 'loopback' || sec == 'lan')
			return;
		if (s[MANAGED_TAG] == '1' || substr(sec, 0, length(MANAGED_PREFIX)) == MANAGED_PREFIX)
			return;
		let dev = trim('' + (s.device || s.ifname || ''));
		if (dev == '' || dev == 'lo' || dev == 'br-lan' || substr(dev, 0, 1) == '@')
			return;
		record_pon_vid(dev, sec);
		push(res.native_wans, {
			iface: sec,
			proto: lc(trim('' + (s.proto || ''))),
			device: dev,
			disabled: is_truthy(s.disabled ?? '0')
		});
	});
	for (let dv in dev_pon_vlans) {
		if (!exists(seen_pon_vid, '' + dv)) {
			seen_pon_vid['' + dv] = true;
			push(res.pon_vlans, dv);
			push(res.pon_vlan_items, { vid: dv, source: 'uci_dev', iface: '' });
		}
	}
	return res;
}

export function inspect_firewall(u) {
	let res = {
		available: false,
		defaults_section: null,
		flow_offloading: false,
		flow_offloading_hw: false,
		wan_zone_section: null,
		wan_zone_networks: []
	};
	if (!u || !u.load('firewall'))
		return res;
	res.available = true;
	u.foreach('firewall', 'defaults', function(s) {
		if (!res.defaults_section) {
			res.defaults_section = s['.name'];
			res.flow_offloading = is_truthy(s.flow_offloading ?? '0');
			res.flow_offloading_hw = is_truthy(s.flow_offloading_hw ?? '0');
		}
	});
	u.foreach('firewall', 'zone', function(s) {
		if (!res.wan_zone_section && s.name == 'wan') {
			res.wan_zone_section = s['.name'];
			res.wan_zone_networks = as_list(s.network);
		}
	});
	return res;
}

/**
 * Compile validated UCI device / interface / firewall / sysfs plan
 * from config + environment.
 */
export function compile_plan(raw_cfg, env) {
	let errors = [];
	let warnings = [];
	let g = (raw_cfg && raw_cfg.global) || {};
	let enabled = is_truthy(g.enabled ?? '0');
	let manage_fw = is_truthy(g.manage_firewall ?? '1');
	let ensure_hw = is_truthy(g.ensure_hw_offload ?? '1');
	let disable_native = is_truthy(g.disable_native_wan ?? '1');
	let allow_lockout = is_truthy(g.allow_lan_lockout ?? '0');

	let e = env || {};
	let default_uplink = valid_iface_name(e.default_uplink) || 'pon0';
	let present_ports = e.present_ports || ['eth0', 'eth1', 'eth2', 'eth3'];
	let net_info = e.network || { br_lan_ports: [], bridged_ports: {}, vlan_by_key: {}, managed_bridges: {}, native_wans: [] };
	let fw_info = e.firewall || { available: true, flow_offloading: true, flow_offloading_hw: true };
	let mwan_info = e.multiwan || { installed: false, enabled: false };
	let iptv_info = e.iptv || { installed: false, active: false, upstream_vid: null, mcast_vid: null, downstream_ports: [] };
	let managed_disabled = (e.managed_disabled_ifaces && type(e.managed_disabled_ifaces) == 'object')
		? e.managed_disabled_ifaces : {};

	if (enabled && mwan_info.enabled) {
		push(errors, {
			code: 'MULTIWAN_ACTIVE',
			message: 'luci-app-bcm685xx-multiwan is currently enabled; disable Multi-WAN or configure L2 bridging inside Multi-WAN to avoid conflicting br-lan / uplink management'
		});
	}

	let devices = [];
	let interfaces = [];
	let wan_zone_ifaces = [];
	let isolated_ports = [];
	let disable_ifaces = [];
	let disable_seen = {};
	let created_devs = {};
	let bridge_meta = {};

	let seen_ids = {};
	let used_br_names = {};
	let seen_uplinks = {};
	let transparent_uplinks = {};
	let tagged_uplinks = {};
	let claimed_untagged = {};
	let claimed_transparent_untagged = {};
	let claimed_tagged = {};
	let claimed_tagged_phys = {};
	let claimed_uplink_phys = {};
	let active_bridges = 0;
	let need_mcast_hw = false;

	function add_device(sec_id, opts) {
		if (exists(created_devs, sec_id))
			return;
		created_devs[sec_id] = true;
		let d = { id: sec_id };
		for (let k in opts)
			d[k] = opts[k];
		d[MANAGED_TAG] = '1';
		push(devices, d);
	}

	for (let raw_b in ((raw_cfg && raw_cfg.bridges) || [])) {
		let bid = valid_id(raw_b.id);
		if (!bid) {
			push(errors, {
				code: 'BAD_BRIDGE_ID',
				message: sprintf('Invalid bridge ID "%s" (use 1-9 lowercase letters, digits, or underscore starting with a letter)', '' + (raw_b.id ?? ''))
			});
			continue;
		}
		if (exists(seen_ids, bid)) {
			push(errors, { code: 'DUP_BRIDGE_ID', bridge: bid, message: sprintf('Duplicate bridge ID "%s"', bid) });
			continue;
		}
		seen_ids[bid] = true;

		let cand_br_name = sprintf('br-pb_%s', bid);
		if (exists(used_br_names, cand_br_name)) {
			push(errors, { code: 'DUP_BRIDGE_ID', bridge: bid, message: sprintf('Duplicate bridge device name "%s"', cand_br_name) });
			continue;
		}
		used_br_names[cand_br_name] = bid;

		let b_en = is_truthy(raw_b.enabled ?? '1');
		if (!b_en)
			continue;
		active_bridges++;

		let uplink = valid_iface_name(raw_b.uplink_dev || default_uplink);
		if (!uplink) {
			push(errors, { code: 'BAD_UPLINK', bridge: bid, message: sprintf('Bridge %s has invalid uplink device', bid) });
			continue;
		}
		if (is_lan_port(uplink))
			claimed_uplink_phys[uplink] = bid;
		let raw_vid = trim('' + (raw_b.vid ?? ''));
		let vid = (raw_vid == '') ? null : valid_vid(raw_vid);
		if (raw_vid != '' && vid == null) {
			push(errors, { code: 'BAD_VID', bridge: bid, message: sprintf('Bridge %s has invalid VLAN ID "%s" (expected 1-4094 or blank)', bid, raw_vid) });
			continue;
		}
		let pcp = valid_pcp(raw_b.pcp ?? '');
		if (pcp == null) {
			push(errors, { code: 'BAD_PCP', bridge: bid, message: sprintf('Bridge %s has invalid 802.1p PCP "%s" (expected 0-7 or blank)', bid, '' + raw_b.pcp) });
			continue;
		}

		let up_key = sprintf('%s:%s', uplink, vid != null ? ('' + vid) : 'raw');
		if (exists(seen_uplinks, up_key)) {
			push(errors, {
				code: 'DUP_UPLINK_BRIDGE',
				bridge: bid,
				uplink: up_key,
				message: sprintf('Bridges %s and %s share the same uplink %s; combine their LAN ports into a single bridge rule to avoid kernel -EBUSY', seen_uplinks[up_key], bid, up_key)
			});
			continue;
		}
		seen_uplinks[up_key] = bid;
		if (vid == null)
			transparent_uplinks[uplink] = bid;
		else
			tagged_uplinks[uplink] = bid;

		if (iptv_info.active && vid != null && (vid == iptv_info.upstream_vid || vid == iptv_info.mcast_vid)) {
			push(errors, {
				code: 'IPTV_CONFLICT',
				bridge: bid,
				vid: vid,
				message: sprintf('Bridge %s uses VLAN %d which is managed by active BCM685xx IPTV', bid, vid)
			});
		}

		let dev_slug = replace(uplink, /[^a-zA-Z0-9]/g, '_');
		let base_dev = (vid != null) ? sprintf('%s.%d', uplink, vid) : uplink;

		if (vid != null) {
			let vk = sprintf('%s:%d', uplink, vid);
			if (net_info.vlan_by_key && exists(net_info.vlan_by_key, vk)) {
				push(errors, {
					code: 'UNMANAGED_VLAN_CONFLICT',
					bridge: bid,
					device: net_info.vlan_by_key[vk],
					message: sprintf('Unmanaged 802.1Q device %s already uses %s VLAN %d; remove it in Network -> Interfaces -> Devices first', net_info.vlan_by_key[vk], uplink, vid)
				});
			}
			let vopts = {
				type: '8021q',
				ifname: uplink,
				vid: '' + vid,
				name: base_dev
			};
			if (uplink == 'pon0') {
				let base_mac = e.pon_mac || read_sys_trim('/sys/class/net/' + uplink + '/address');
				vopts.macaddr = derive_vlan_mac(base_mac, vid);
			}
			if (pcp != '')
				vopts.egress_qos_mapping = [sprintf('0:%s', pcp)];
			add_device(sprintf('%sv_%s_%d', MANAGED_PREFIX, dev_slug, vid), vopts);
		}

		if (net_info.bridged_ports && exists(net_info.bridged_ports, base_dev)) {
			push(errors, {
				code: 'UNMANAGED_BRIDGE_CONFLICT',
				bridge: bid,
				device: base_dev,
				owner: net_info.bridged_ports[base_dev],
				message: sprintf('Uplink device %s is already enslaved in unmanaged bridge %s; remove %s from %s first', base_dev, net_info.bridged_ports[base_dev], base_dev, net_info.bridged_ports[base_dev])
			});
		}

		let up_dot = uplink + '.';
		for (let nw in (net_info.native_wans || [])) {
			if (nw.disabled && !exists(managed_disabled, nw.iface))
				continue;
			let shares = (nw.device == base_dev)
				|| (vid == null && (nw.device == uplink || substr(nw.device, 0, length(up_dot)) == up_dot));
			if (!shares)
				continue;
			if (disable_native) {
				if (!exists(disable_seen, nw.iface)) {
					disable_seen[nw.iface] = true;
					push(disable_ifaces, nw.iface);
				}
			} else {
				push(warnings, {
					code: 'NATIVE_WAN_CONFLICT',
					bridge: bid,
					iface: nw.iface,
					device: nw.device,
					message: sprintf('Active OpenWrt interface "%s" still uses %s; enable "Auto-disable conflicting native WAN" or disable it manually to avoid DHCP/PPPoE interference', nw.iface, nw.device)
				});
			}
		}

		let down_devs = [];
		let down_seen = {};
		let phys_ports = [];
		let phys_seen = {};
		let b_untagged = [];
		let b_tagged = [];

		for (let raw_p in as_list(raw_b.untagged_ports)) {
			let p = trim('' + raw_p);
			if (p == '')
				continue;
			if (p == uplink) {
				push(errors, { code: 'UPLINK_PORT_CONFLICT', bridge: bid, port: p, message: sprintf('Bridge %s cannot use uplink %s as a downstream LAN port', bid, p) });
				continue;
			}
			if (index(present_ports, p) < 0) {
				push(errors, { code: 'BAD_PORT', bridge: bid, port: p, message: sprintf('Bridge %s references unavailable LAN port "%s"', bid, p) });
				continue;
			}
			if (exists(claimed_untagged, p)) {
				push(errors, { code: 'DUP_PORT_UNTAGGED', bridge: bid, port: p, message: sprintf('LAN port %s is assigned untagged to both %s and %s', p, claimed_untagged[p], bid) });
				continue;
			}
			if (iptv_info.active && index(iptv_info.downstream_ports, p) >= 0) {
				push(errors, { code: 'IPTV_CONFLICT', bridge: bid, port: p, message: sprintf('LAN port %s is already used by active BCM685xx IPTV', p) });
				continue;
			}
			if (net_info.bridged_ports && exists(net_info.bridged_ports, p)) {
				push(errors, {
					code: 'UNMANAGED_BRIDGE_CONFLICT',
					bridge: bid,
					device: p,
					owner: net_info.bridged_ports[p],
					message: sprintf('LAN port %s is already enslaved in unmanaged bridge %s; remove it from %s first', p, net_info.bridged_ports[p], net_info.bridged_ports[p])
				});
				continue;
			}
			if (vid == null && exists(claimed_tagged_phys, p)) {
				push(errors, {
					code: 'PORT_UNTAGGED_TAGGED_OVERLAP',
					bridge: bid,
					port: p,
					message: sprintf('LAN port %s cannot be untagged on transparent bridge %s while also carrying tagged VLAN traffic on %s', p, bid, claimed_tagged_phys[p])
				});
				continue;
			}
			claimed_untagged[p] = bid;
			if (vid == null)
				claimed_transparent_untagged[p] = bid;
			push(b_untagged, p);
			if (!exists(down_seen, p)) {
				down_seen[p] = true;
				push(down_devs, p);
			}
			if (!exists(phys_seen, p)) {
				phys_seen[p] = true;
				push(phys_ports, p);
			}
		}

		for (let raw_t in as_list(raw_b.tagged_ports)) {
			let parsed = parse_tagged_port(raw_t, vid);
			if (!parsed) {
				push(errors, { code: 'BAD_TAGGED_PORT', bridge: bid, token: '' + raw_t, message: sprintf('Bridge %s has invalid tagged port entry "%s" (use <port>:<vid>)', bid, '' + raw_t) });
				continue;
			}
			if (parsed.vid == null) {
				push(errors, { code: 'TAGGED_NEEDS_VID', bridge: bid, port: parsed.port, message: sprintf('Bridge %s tagged port %s requires an explicit VLAN ID when uplink is transparent', bid, parsed.port) });
				continue;
			}
			if (parsed.port == uplink && (vid == null || parsed.vid == vid)) {
				push(errors, { code: 'UPLINK_PORT_CONFLICT', bridge: bid, port: parsed.port, message: sprintf('Bridge %s cannot use uplink %s as a downstream LAN port', bid, parsed.port) });
				continue;
			}
			if (index(present_ports, parsed.port) < 0) {
				push(errors, { code: 'BAD_PORT', bridge: bid, port: parsed.port, message: sprintf('Bridge %s references unavailable LAN port "%s"', bid, parsed.port) });
				continue;
			}
			if (index(b_untagged, parsed.port) >= 0) {
				push(errors, {
					code: 'PORT_UNTAGGED_TAGGED_OVERLAP',
					bridge: bid,
					port: parsed.port,
					token: sprintf('%s:%d', parsed.port, parsed.vid),
					message: sprintf('Bridge %s cannot assign LAN port %s as both untagged and tagged (%s:%d)', bid, parsed.port, parsed.port, parsed.vid)
				});
				continue;
			}
			if (exists(claimed_transparent_untagged, parsed.port)) {
				push(errors, {
					code: 'PORT_UNTAGGED_TAGGED_OVERLAP',
					bridge: bid,
					port: parsed.port,
					token: sprintf('%s:%d', parsed.port, parsed.vid),
					message: sprintf('LAN port %s cannot carry tagged VLAN %s:%d while assigned untagged to transparent bridge %s', parsed.port, parsed.port, parsed.vid, claimed_transparent_untagged[parsed.port])
				});
				continue;
			}
			let tk = sprintf('%s:%d', parsed.port, parsed.vid);
			if (exists(claimed_tagged, tk)) {
				push(errors, { code: 'DUP_PORT_TAGGED', bridge: bid, token: tk, message: sprintf('Tagged VLAN %s is assigned to both %s and %s', tk, claimed_tagged[tk], bid) });
				continue;
			}
			claimed_tagged[tk] = bid;
			claimed_tagged_phys[parsed.port] = bid;
			let tdev = sprintf('%s.%d', parsed.port, parsed.vid);
			if (net_info.vlan_by_key && exists(net_info.vlan_by_key, tk)) {
				push(errors, {
					code: 'UNMANAGED_VLAN_CONFLICT',
					bridge: bid,
					device: net_info.vlan_by_key[tk],
					message: sprintf('Unmanaged 802.1Q device %s already uses %s VLAN %d; remove it first', net_info.vlan_by_key[tk], parsed.port, parsed.vid)
				});
			}
			if (net_info.bridged_ports && exists(net_info.bridged_ports, tdev)) {
				push(errors, {
					code: 'UNMANAGED_BRIDGE_CONFLICT',
					bridge: bid,
					device: tdev,
					owner: net_info.bridged_ports[tdev],
					message: sprintf('Tagged device %s is already enslaved in unmanaged bridge %s; remove it first', tdev, net_info.bridged_ports[tdev])
				});
			}
			push(b_tagged, tk);
			add_device(sprintf('%sdv_%s_%d', MANAGED_PREFIX, parsed.port, parsed.vid), {
				type: '8021q',
				ifname: parsed.port,
				vid: '' + parsed.vid,
				name: tdev
			});
			if (!exists(down_seen, tdev)) {
				down_seen[tdev] = true;
				push(down_devs, tdev);
			}
			if (!exists(phys_seen, parsed.port)) {
				phys_seen[parsed.port] = true;
				push(phys_ports, parsed.port);
			}
		}

		if (length(down_devs) == 0) {
			push(errors, {
				code: 'BRIDGE_NO_PORTS',
				bridge: bid,
				message: sprintf('Bridge %s (%s) must have at least one downstream LAN port selected', bid, raw_b.name || bid)
			});
			continue;
		}

		let br_name = cand_br_name;
		let iface_id = sprintf('%s%s', MANAGED_PREFIX, bid);
		let igmp = is_truthy(raw_b.igmp_snooping ?? '0');
		let iso = is_truthy(raw_b.isolate ?? '1');
		if (igmp)
			need_mcast_hw = true;

		let br_opts = {
			type: 'bridge',
			name: br_name,
			ports: [base_dev, ...down_devs],
			vlan_filtering: '0',
			igmp_snooping: igmp ? '1' : '0'
		};
		if (igmp)
			br_opts.multicast_querier = '1';
		add_device(sprintf('%sbr_%s', MANAGED_PREFIX, bid), br_opts);
		push(interfaces, {
			id: iface_id,
			proto: 'none',
			device: br_name,
			auto: '1',
			[MANAGED_TAG]: '1'
		});
		push(wan_zone_ifaces, iface_id);

		if (iso && length(down_devs) >= 2) {
			for (let dd in down_devs)
				push(isolated_ports, dd);
		}

		bridge_meta[bid] = {
			id: bid,
			name: raw_b.name || bid,
			service_type: valid_service_type(raw_b.service_type || (vid == null ? 'transparent' : 'custom')),
			uplink_dev: uplink,
			base_dev: base_dev,
			vid: vid,
			pcp: pcp,
			bridge_dev: br_name,
			iface_id: iface_id,
			untagged_ports: b_untagged,
			tagged_ports: b_tagged,
			down_devs: down_devs,
			physical_ports: phys_ports,
			isolate: iso,
			igmp_snooping: igmp
		};
	}

	for (let up in keys(transparent_uplinks)) {
		if (exists(tagged_uplinks, up)) {
			push(warnings, {
				code: 'UPLINK_TRANSPARENT_MIX',
				uplink: up,
				message: sprintf('Uplink %s mixes a transparent bridge (%s) with a VLAN-tagged bridge (%s); prefer separate VLAN bridges when possible', up, transparent_uplinks[up], tagged_uplinks[up])
			});
		}
	}

	let orig_br_lan = {};
	for (let bp in (net_info.br_lan_ports || [])) {
		let pn = trim('' + bp);
		if (is_lan_port(pn))
			orig_br_lan[pn] = true;
	}
	let unmanaged_wan_phys = {};
	for (let nw in (net_info.native_wans || [])) {
		let phys = replace(trim('' + (nw.device || '')), /(\.[0-9]+)+$/, '');
		if (is_lan_port(phys) && !exists(orig_br_lan, phys))
			unmanaged_wan_phys[phys] = true;
	}

	let lan_ports = [];
	for (let p in present_ports) {
		if (!exists(claimed_untagged, p)
			&& !exists(claimed_uplink_phys, p)
			&& !exists(unmanaged_wan_phys, p)
			&& !(net_info.bridged_ports && exists(net_info.bridged_ports, p)))
			push(lan_ports, p);
	}

	if (enabled && active_bridges == 0) {
		push(warnings, {
			code: 'NO_ACTIVE_BRIDGES',
			message: 'PON L2 Bridge is enabled but no bridge rules are enabled yet'
		});
	}

	if (enabled && active_bridges > 0 && length(lan_ports) == 0 && !allow_lockout) {
		push(errors, {
			code: 'LAN_LOCKOUT',
			message: 'At least one LAN port must stay in br-lan so you are not locked out of LuCI/SSH (leave one port free or enable "Allow removing all management ports")'
		});
	}

	if (enabled && active_bridges > 0 && !manage_fw) {
		push(warnings, {
			code: 'BRIDGE_FW_ZONE_UNMANAGED',
			message: 'Firewall wan-zone auto-binding is off; make sure every pb_* bridge interface is in a firewall zone with Hardware Flow Offloading enabled, otherwise L2 bridging falls back to CPU'
		});
	}

	if (enabled && active_bridges > 0 && !ensure_hw && fw_info.available && (!fw_info.flow_offloading || !fw_info.flow_offloading_hw)) {
		push(warnings, {
			code: 'HW_OFFLOAD_DISABLED',
			message: 'Firewall Software/Hardware Flow Offloading is currently disabled; enable it (or check "Auto-enable Firewall HW Flow Offloading") for hardware L2 bridging'
		});
	}

	return {
		ok: length(errors) == 0,
		errors: errors,
		warnings: warnings,
		active_bridges: active_bridges,
		bridge_meta: bridge_meta,
		plan: {
			devices: devices,
			interfaces: interfaces,
			wan_zone_ifaces: wan_zone_ifaces,
			lan_ports: lan_ports,
			disable_ifaces: disable_ifaces,
			isolated_ports: isolated_ports,
			need_mcast_hw: need_mcast_hw,
			bridge_nf_filter_pppoe_tagged: (enabled && active_bridges > 0) ? '1' : '0',
			manage_firewall: manage_fw,
			ensure_hw_offload: ensure_hw
		}
	};
}
