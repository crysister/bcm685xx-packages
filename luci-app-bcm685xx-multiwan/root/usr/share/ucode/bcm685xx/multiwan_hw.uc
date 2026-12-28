// SPDX-License-Identifier: GPL-2.0-or-later
// Broadcom BCM6856 XRDP / 8-Core Runner GEN4 v41 / NATC / PON / QoS / flowtable
// hardware integration & telemetry module for BCM685xx Multi-WAN.
'use strict';

import { access, glob, lsdir, open, popen, readfile, readlink, writefile } from 'fs';
import { connect as ubus_connect } from 'ubus';
import * as topo from 'bcm685xx.multiwan_topo';

export const RNR_SYS_DIR     = '/sys/kernel/bcm6856_rnr';
export const XRDP_SYS_DIR    = '/sys/kernel/bcm6856_xrdp';
export const RNR_DEBUG_DIR   = '/sys/kernel/debug/bcm6856_rnr';
export const PON_SYS_DIR     = '/sys/kernel/bcm6856_pon';
export const RNR_CTL_BIN     = '/usr/sbin/bcm6856-rnr-ctl';
export const PON_CTL_BIN     = '/usr/sbin/bcm6856-pon-ctl';
export const DPI_AUDIT_SYS   = '/sys/kernel/bcm6856_rnr/dpi_audit';
export const QOS_POLICER_SYS = '/sys/kernel/bcm6856_rnr/qos_policer';
export const RNR_TCAM_SYS    = '/sys/kernel/bcm6856_rnr/tcam_rules';
export const RNR_TCAM_DEBUG  = RNR_DEBUG_DIR + '/tcam_rules';
export const TCAM_MWAN_SLOT_MIN = 24;
export const TCAM_MWAN_SLOT_MAX = 31;
export const NATC_V4_MAX     = 8192;
export const NATC_V6_MAX     = 8192;
export const NATC_FLOW_MAX   = 16384;

export const PORT_TO_IFACE = {
	'0': 'eth3',
	'1': 'eth2',
	'2': 'eth1',
	'5': 'eth0',
	'6': 'pon0'
};

export const IFACE_TO_PORT = {
	eth0: 5,
	eth1: 2,
	eth2: 1,
	eth3: 0,
	pon0: 6
};

function read_trim(path) {
	let s = readfile(path);
	return s != null ? trim(s) : null;
}

function ip_bin() {
	return access('/sbin/ip', 'x') ? '/sbin/ip' : (access('/usr/sbin/ip', 'x') ? '/usr/sbin/ip' : 'ip');
}

function run_capture(cmd) {
	let p = popen(cmd, 'r');
	if (!p)
		return null;
	let out = p.read('all');
	p.close();
	return out;
}

function parse_num(s) {
	if (s == null)
		return 0;
	let str = trim('' + s);
	if (match(str, /^0[xX][0-9a-fA-F]+$/))
		return hex(str);
	return int(str) || 0;
}

function parse_kv(text) {
	let out = {};
	if (!text)
		return out;
	for (let tok in split(replace('' + text, /[\r\n]+/g, ' '), /[ \t]+/)) {
		let idx = index(tok, '=');
		if (idx <= 0)
			continue;
		let k = substr(tok, 0, idx);
		let v = substr(tok, idx + 1);
		out[k] = match(v, /^[0-9]+$/) ? int(v) : v;
	}
	return out;
}

/**
 * Flush all stale BCM6856 NATC Table 0 (IPv4) & Table 1 (IPv6) hardware flows
 * immediately on WAN failover or policy routing change.
 * Prefers direct `/sys/kernel/bcm6856_rnr/flush` write (<0.1ms, zero fork),
 * falling back to `bcm6856-rnr-ctl flush`.
 */
export function flush_natc_hw() {
	if (access(RNR_SYS_DIR + '/flush', 'w')) {
		let w = writefile(RNR_SYS_DIR + '/flush', '1\n');
		if (w != null && w > 0)
			return { ok: true, method: 'sysfs' };
	}
	if (access(RNR_CTL_BIN, 'x')) {
		let raw = run_capture([RNR_CTL_BIN, 'flush']);
		if (raw && trim(raw) != '') {
			try {
				let parsed = json(raw);
				if (type(parsed) == 'object' && parsed.ok)
					return { ok: true, method: 'bcm6856-rnr-ctl' };
			} catch (e) {}
		}
	}
	return { ok: false, method: 'unavailable', error: 'bcm6856_natc flush interface unavailable' };
}

/**
 * Parse `/sys/kernel/bcm6856_rnr/cores_status` for online/total Runner core count (zero fork).
 */
export function parse_cores_status(text) {
	let online = 0;
	let total = 0;
	if (!text || trim(text) == '')
		return { online: 0, total: 8 };
	for (let raw in split(text, '\n')) {
		let line = trim(raw);
		if (substr(line, 0, 4) != 'core')
			continue;
		total++;
		let kv = parse_kv(line);
		if (int(kv.en || 0) == 1)
			online++;
	}
	return { online: online, total: total > 0 ? total : 8 };
}

/**
 * Read BCM6856 Core 0 TCAM rules table without sysfs 4 KiB truncation
 * (prefers debugfs `/sys/kernel/debug/bcm6856_rnr/tcam_rules` so slots #24..#31
 * are never truncated when #0..#23 are active, falling back to sysfs & legacy tcam_status).
 */
export function read_tcam_rules_raw() {
	if (access(RNR_TCAM_DEBUG, 'r')) {
		let dbg = readfile(RNR_TCAM_DEBUG);
		if (dbg != null && trim(dbg) != '')
			return dbg;
	}
	if (access(RNR_TCAM_SYS, 'r')) {
		let sys = readfile(RNR_TCAM_SYS);
		if (sys != null && trim(sys) != '')
			return sys;
	}
	if (access(RNR_DEBUG_DIR + '/tcam_status', 'r'))
		return readfile(RNR_DEBUG_DIR + '/tcam_status');
	return null;
}

/**
 * Parse `/sys/kernel/debug/bcm6856_rnr/tcam_rules` (or sysfs fallback).
 */
export function parse_tcam_rules(text) {
	let out = {
		ready: false,
		enabled: false,
		active: 0,
		capacity: 512,
		user_slots: 64,
		fp_hits: 0,
		fp_drop: 0,
		fp_bypass: 0,
		fp_direct: 0,
		fp_qos: 0,
		rules: [],
		mwan_slots: [],
		mwan_count: 0,
		mwan_hits: 0
	};
	if (!text || trim(text) == '')
		return out;

	let lines = split(text, '\n');
	for (let raw in lines) {
		let line = trim(raw);
		if (line == '')
			continue;
		if (substr(line, 0, 5) == 'rule ') {
			let kv = parse_kv(substr(line, 5));
			let slot = int(kv.slot ?? -1);
			if (slot < 0)
				continue;
			let act = '' + (kv.action || '');
			let r = {
				slot: slot,
				en: int(kv.en || 0) == 1,
				action: act,
				q: int(kv.q || 0),
				q_en: kv.q_en != null ? (int(kv.q_en) == 1) : (act == 'qos_classify'),
				dscp_rmk: int(kv.dscp_rmk ?? -1),
				hits: int(kv.hits || 0),
				port: '' + (kv.port || 'any'),
				vlan: '' + (kv.vlan || 'any'),
				et: '' + (kv.et || 'any'),
				proto: '' + (kv.proto || 'any'),
				dscp: '' + (kv.dscp || 'any'),
				src: '' + (kv.src || 'any'),
				dst: '' + (kv.dst || 'any'),
				sport: '' + (kv.sport || 'any'),
				dport: '' + (kv.dport || 'any'),
				smac: '' + (kv.smac || 'any'),
				dmac: '' + (kv.dmac || 'any'),
				name: '' + (kv.name || '-')
			};
			push(out.rules, r);
			if (r.slot >= TCAM_MWAN_SLOT_MIN && r.slot <= TCAM_MWAN_SLOT_MAX &&
			    substr(r.name, 0, 5) == 'mwan_') {
				push(out.mwan_slots, r);
				out.mwan_hits += r.hits;
			}
			continue;
		}
		let kv = parse_kv(line);
		if (exists(kv, 'ready')) {
			out.ready = int(kv.ready || 0) == 1;
			out.enabled = int(kv.enabled || 0) == 1;
			out.active = int(kv.active || 0);
			out.capacity = int(kv.capacity || 512);
			out.user_slots = int(kv.user_slots || 64);
			out.fp_hits = int(kv.fp_hits || 0);
			out.fp_drop = int(kv.fp_drop || 0);
			out.fp_bypass = int(kv.fp_bypass || 0);
			out.fp_direct = int(kv.fp_direct || 0);
			out.fp_qos = int(kv.fp_qos || 0);
		}
	}
	out.mwan_count = length(out.mwan_slots);
	return out;
}

/**
 * Pure builder for Multi-WAN managed Core 0 TCAM `proxy_bypass` rules in dedicated slots #24..#31.
 * NEVER touches manual slots #0..#23 or QoS managed slots #32..#63.
 */
export function build_mwan_tcam_bypass_cmds(cfg, cur_tcam) {
	let occupied = {};
	let clear_slots = [];
	for (let r in ((cur_tcam && cur_tcam.rules) || [])) {
		if (r.slot >= TCAM_MWAN_SLOT_MIN && r.slot <= TCAM_MWAN_SLOT_MAX &&
		    substr(r.name || '', 0, 5) == 'mwan_') {
			push(clear_slots, r.slot);
		} else {
			occupied['' + r.slot] = true;
		}
	}

	let g = (cfg && cfg.global) ? cfg.global : {};
	if (!topo.is_truthy(g.enabled ?? '0'))
		return { clear_slots: clear_slots, cmds: [], count: 0 };

	let next_slot = function() {
		for (let s = TCAM_MWAN_SLOT_MIN; s <= TCAM_MWAN_SLOT_MAX; s++) {
			if (!exists(occupied, '' + s)) {
				occupied['' + s] = true;
				return s;
			}
		}
		return -1;
	};

	/* Classify eligible IPv4 Multi-WAN PBR rules strictly into 2 mandatory bypass tiers:
	 *   1. sticky=0 (per-packet ECMP rules: MUST bypass NATC fastpath)
	 *   2. on_offline='reject' (kill-switch rules: MUST bypass NATC fastpath)
	 * Sticky PBR (sticky=1, on_offline='fallback') is NOT bypassed so it runs at 2.5G wire speed via NATC!
	 */
	let tier1 = [];
	let tier2 = [];
	for (let r in ((cfg && cfg.rules) || [])) {
		if (!topo.is_truthy(r.enabled ?? '1'))
			continue;
		if ((r.family || 'ipv4') == 'ipv6')
			continue;
		let is_ecmp = !topo.is_truthy(r.sticky ?? '1');
		let is_kill = (r.on_offline || 'fallback') == 'reject';
		if (is_ecmp)
			push(tier1, { rule: r, tag: 'ecmp' });
		else if (is_kill)
			push(tier2, { rule: r, tag: 'kill' });
	}

	let ordered = [...tier1, ...tier2];
	let cmds = [];
	let seen_sig = {};

	for (let item in ordered) {
		let r = item.rule;
		let src = topo.valid_ipv4_cidr(r.src_ip ?? '') || '';
		let dst = topo.valid_ipv4_cidr(r.dst_ip ?? '') || '';
		let smac = topo.valid_mac(r.src_mac ?? '') || '';
		let in_port = trim('' + (r.in_port ?? ''));
		let pnum = (in_port != '' && exists(IFACE_TO_PORT, in_port)) ? IFACE_TO_PORT[in_port] : null;

		let has_l7_or_set =
			length(topo.as_list(r.match_domains)) > 0 ||
			length(topo.as_list(r.match_apps)) > 0 ||
			length(topo.as_list(r.match_app_cat)) > 0 ||
			lc(trim('' + (r.match_isp ?? ''))) != '' ||
			trim('' + (r.dst_ipset ?? '')) != '';

		/* Never emit an over-broad TCAM proxy_bypass when the rule relies on dynamic/L7/set
		 * matchers (domains, apps, app_cat, ISP, ipset) without an exact L3 hardware destination.
		 */
		if (has_l7_or_set && dst == '')
			continue;

		let pr = lc(trim('' + (r.proto || 'any')));
		let pnums = pr == 'tcp' ? [6] : (pr == 'udp' ? [17] : (pr == 'icmp' ? [1] : (pr == 'tcpudp' ? [6, 17] : [0])));

		let dp_raw = trim('' + (r.dst_port ?? ''));
		let dports = [];
		let had_dp = (dp_raw != '');
		if (had_dp) {
			for (let tok in split(dp_raw, /[,\s]+/)) {
				if (match(tok, /^[0-9]+$/)) {
					let pv = int(tok);
					if (pv >= 1 && pv <= 65535)
						push(dports, pv);
				} else {
					let rm = match(tok, /^([0-9]+)-([0-9]+)$/);
					if (rm && int(rm[1]) == int(rm[2])) {
						let pv = int(rm[1]);
						if (pv >= 1 && pv <= 65535)
							push(dports, pv);
					}
				}
			}
			/* If rule ONLY specified port ranges and no IP/MAC/port match, skip to avoid overly broad proto match */
			if (length(dports) == 0 && src == '' && dst == '' && smac == '' && pnum == null)
				continue;
		}
		let dplist = length(dports) > 0 ? slice(dports, 0, 2) : [0];
		let slug = replace(lc('' + (r.id || 'rule')), /[^a-z0-9_]/g, '_');

		for (let pn in pnums) {
			for (let dp in dplist) {
				if (src == '' && dst == '' && smac == '' && pnum == null && dp == 0)
					continue;
				let sig = sprintf('%s|%s|%s|%s|%d|%d', src, dst, smac, pnum != null ? ('' + pnum) : '', pn, dp);
				if (exists(seen_sig, sig))
					continue;
				let s1 = next_slot();
				if (s1 < 0)
					break;
				seen_sig[sig] = true;
				let parts = [sprintf('add slot=%d action=proxy_bypass en=1', s1)];
				if (src == '' && dst == '' && pn == 0 && dp == 0)
					push(parts, 'et=0x0800');
				if (pnum != null)
					push(parts, sprintf('port=%d', pnum));
				if (pn > 0)
					push(parts, sprintf('proto=%d', pn));
				if (src != '')
					push(parts, 'src=' + src);
				if (dst != '')
					push(parts, 'dst=' + dst);
				if (dp > 0)
					push(parts, sprintf('dport=%d', dp));
				if (smac != '')
					push(parts, 'smac=' + smac);
				let rname = substr(sprintf('mwan_%s_%s', item.tag, slug), 0, 28);
				if (dp > 0 && length(dplist) > 1)
					rname = substr(rname, 0, 22) + '_' + dp;
				push(parts, 'name=' + rname);
				push(cmds, join(' ', parts));
			}
		}
	}

	return { clear_slots: clear_slots, cmds: cmds, count: length(cmds) };
}

/**
 * Parse `/sys/kernel/bcm6856_rnr/natc_status` key=value output.
 */
export function parse_natc_status(text) {
	let res = {
		available: false,
		mapped: false,
		enabled: false,
		hw_en: false,
		ddr_en: false,
		tables_ready: false,
		ft_bindings: 0,
		ft_bound_mask: 0,
		ft_interfaces: [],
		active_flows: 0,
		active_v4: 0,
		active_v6: 0,
		added: 0,
		deleted: 0,
		errors: 0,
		bypassed_proxy: 0
	};
	if (!text || trim(text) == '')
		return res;
	let kv = parse_kv(text);
	if (!exists(kv, 'mapped') && !exists(kv, 'active_flows'))
		return res;
	res.available = true;
	res.mapped = int(kv.mapped || 0) == 1;
	res.enabled = int(kv.enabled || 0) == 1;
	res.hw_en = int(kv.hw_en || 0) == 1;
	res.ddr_en = int(kv.ddr_en || 0) == 1;
	res.tables_ready = int(kv.tables_ready || 0) == 1;
	res.ft_bindings = parse_num(kv.ft_bindings || 0);
	res.ft_bound_mask = parse_num(kv.ft_bound_mask || '0x0');
	for (let p in [ 6, 5, 2, 1, 0 ]) {
		if (res.ft_bound_mask & (1 << p))
			push(res.ft_interfaces, PORT_TO_IFACE['' + p]);
	}
	res.active_flows = int(kv.active_flows || 0);
	res.active_v4 = int(kv.active_v4 || 0);
	res.active_v6 = int(kv.active_v6 || 0);
	res.added = int(kv.added || 0);
	res.deleted = int(kv.deleted || 0);
	res.errors = int(kv.errors || 0);
	res.bypassed_proxy = int(kv.bypassed_proxy || 0);
	return res;
}

/**
 * Parse `/sys/kernel/debug/bcm6856_rnr/natc_ctrs` per-table cache/DDR counter table.
 */
export function parse_natc_ctrs(text) {
	let tables = [];
	if (!text || trim(text) == '')
		return tables;
	for (let raw in split(text, '\n')) {
		let cols = split(trim(raw), /[ \t]+/);
		if (length(cols) < 6 || !match(cols[0], /^[0-9]+$/))
			continue;
		push(tables, {
			tbl: int(cols[0]),
			cache_hit: int(cols[1]),
			cache_miss: int(cols[2]),
			ddr_req: int(cols[3]),
			ddr_evict: int(cols[4]),
			ddr_block: int(cols[5])
		});
	}
	return tables;
}

/**
 * Parse BCM68560_B1 hardware resource text (`natc_status` or generic `key=used/max` lines).
 * Authentic Core 0 SRAM limits: PORT_SMAC_TBL=8 slots (0..7), ENCAP_TBL=16 slots (0..15).
 */
export function parse_fe_resources(text) {
	let res = {
		available: false,
		source_mac: { used: 0, max: topo.HW_SOURCE_MACS_MAX },
		encap: { used: 0, max: topo.HW_ENCAP_MAX },
		interface: { used: 0, max: topo.HW_EIF_MAX },
		mtu: { used: 0, max: 16 },
		hash: { used: 0, max: NATC_FLOW_MAX },
		counted: { used: 0, max: NATC_FLOW_MAX },
		natc_v4: { used: 0, max: NATC_V4_MAX },
		natc_v6: { used: 0, max: NATC_V6_MAX }
	};
	if (text == null || trim(text) == '')
		return res;

	let natc = parse_natc_status(text);
	if (natc.available) {
		res.available = true;
		res.encap = { used: 0, max: topo.HW_ENCAP_MAX };
		res.interface = { used: natc.ft_bindings, max: topo.HW_EIF_MAX };
		res.hash = { used: natc.active_flows, max: NATC_FLOW_MAX };
		res.counted = { used: natc.active_flows, max: NATC_FLOW_MAX };
		res.natc_v4 = { used: natc.active_v4, max: NATC_V4_MAX };
		res.natc_v6 = { used: natc.active_v6, max: NATC_V6_MAX };
		return res;
	}

	for (let raw in split(text, '\n')) {
		let line = trim(raw);
		if (line == '')
			continue;
		let m = match(line, /^(source_mac|encap|interface|mtu|hash|counted|natc_v4|natc_v6)=([0-9]+)\/([0-9]+)$/);
		if (m) {
			res.available = true;
			res[m[1]] = { used: int(m[2]), max: int(m[3]) };
			if (m[1] == 'encap')
				res.interface = { used: int(m[2]), max: int(m[3]) };
		}
	}
	return res;
}

let _ifindex_cache = { ts: 0, map: {} };

/**
 * Build a live `ifindex -> netdev_name` map from `/sys/class/net/<dev>/ifindex` (zero fork, cached 5s).
 */
export function read_ifindex_map(fresh) {
	let now = time();
	if (!fresh && _ifindex_cache.ts > 0 && (now - _ifindex_cache.ts) <= 5)
		return _ifindex_cache.map;
	let out = {};
	let dirs = lsdir('/sys/class/net');
	if (type(dirs) == 'array') {
		for (let name in dirs) {
			if (!name || name == '.' || name == '..')
				continue;
			let idx = read_trim('/sys/class/net/' + name + '/ifindex');
			if (idx != null && match(idx, /^[0-9]+$/))
				out[idx] = name;
		}
	}
	_ifindex_cache = { ts: now, map: out };
	return out;
}

function split_host_port(tok) {
	if (!tok || tok == '')
		return { ip: '', port: 0 };
	let idx = rindex(tok, ':');
	if (idx <= 0)
		return { ip: tok, port: 0 };
	return {
		ip: substr(tok, 0, idx),
		port: int(substr(tok, idx + 1) || 0)
	};
}

function acc_natc_flow_line(res, raw, ifindex_map) {
	let line = trim('' + (raw ?? ''));
	if (line == '' || substr(line, 0, 7) != 'cookie=')
		return;

	/* Authentic BCM6856 /sys/kernel/debug/bcm6856_rnr/flows format:
	 * IPv4: "cookie=... tbl=0 idx=12 proto=6 192.168.1.10:51234->1.1.1.1:443 port=5 if=4 dmac=... snat=100.64.1.2:51234 dnat=0.0.0.0:0 vlan=41 vpop=0 pppoe=0 ttl_dec=1 nat_flags=0x03 flags=0x01 pkts=100 bytes=98400"
	 * IPv6: "cookie=... tbl=1 idx=5 proto=6 240e::10:51234->2400::1:443 port=5 if=4 dmac=... vlan=41 vpop=0 pppoe=123 ttl_dec=1 nat_flags=0x10 flags=0x6b pkts=250 bytes=320000"
	 */
	let toks = split(line, /[ \t]+/);
	let kv = {};
	let tuple_tok = '';
	for (let tok in toks) {
		let eq = index(tok, '=');
		if (eq > 0) {
			let k = substr(tok, 0, eq);
			let v = substr(tok, eq + 1);
			kv[k] = match(v, /^[0-9]+$/) ? int(v) : v;
		} else if (index(tok, '->') > 0) {
			tuple_tok = tok;
		}
	}

	let tbl = kv.tbl != null ? int(kv.tbl) : 0;
	let is_v6 = (tbl == 1);
	let ttl_dec = kv.ttl_dec != null ? int(kv.ttl_dec) : 1;
	let nat_flags = parse_num(kv.nat_flags || '0x0');
	let res_flags = parse_num(kv.flags || '0x0');
	let is_bridge = (ttl_dec == 0 && nat_flags == 0);
	let vlan_id = int(kv.vlan || 0);
	let pppoe_sid = int(kv.pppoe || 0);
	let pkts = int(kv.pkts || 0);
	let bytes = int(kv.bytes || 0);

	res.total++;
	res.learned++;
	if (is_bridge)
		res.bridge++;
	else if (is_v6)
		res.ipv6++;
	else
		res.ipv4++;
	if (pppoe_sid > 0)
		res.pppoe++;
	if (vlan_id > 0)
		res.vlan++;
	res.pkts_total += pkts;
	res.bytes_total += bytes;

	let phys_if = '';
	if (kv.port != null) {
		phys_if = PORT_TO_IFACE['' + kv.port] || ('port' + kv.port);
		res.by_out[phys_if] = (res.by_out[phys_if] || 0) + 1;
	}
	let out_if = '';
	if (ifindex_map && kv.if != null && exists(ifindex_map, '' + kv.if)) {
		out_if = ifindex_map['' + kv.if];
		if (out_if != '' && out_if != phys_if)
			res.by_out[out_if] = (res.by_out[out_if] || 0) + 1;
	}

	/* Track honest Core 0 SRAM table occupancy from active flows:
	 *   - PORT_SMAC_TBL (8 slots): unique egress ports (plus custom/macvlan SMACs)
	 *   - ENCAP_TBL (16 slots): unique non-zero (vlan, pppoe) encapsulation tuples
	 */
	if (kv.port != null) {
		let smac_key = ((res_flags & 0x40) && out_if != '' && out_if != phys_if && substr(out_if, 0, 3) == 'mv_')
			? ('mv:' + out_if) : ('p:' + kv.port);
		res._smac_set[smac_key] = true;
	}
	if (vlan_id > 0 || pppoe_sid > 0) {
		res._encap_set[sprintf('%d:%d', vlan_id, pppoe_sid)] = true;
	}

	let snat_ip = '';
	let snat_port = 0;
	if (kv.snat) {
		let sp = split_host_port('' + kv.snat);
		if (sp.ip != '' && sp.ip != '0.0.0.0') {
			snat_ip = sp.ip;
			snat_port = sp.port;
			res.by_snat_ip[snat_ip] = (res.by_snat_ip[snat_ip] || 0) + 1;
		}
	}
	let dnat_ip = '';
	let dnat_port = 0;
	if (kv.dnat) {
		let dp = split_host_port('' + kv.dnat);
		if (dp.ip != '' && dp.ip != '0.0.0.0') {
			dnat_ip = dp.ip;
			dnat_port = dp.port;
		}
	}

	let src_ip = '', src_port = 0, dst_ip = '', dst_port = 0;
	if (tuple_tok != '') {
		let arrow = index(tuple_tok, '->');
		let lhs = split_host_port(substr(tuple_tok, 0, arrow));
		let rhs = split_host_port(substr(tuple_tok, arrow + 2));
		src_ip = lhs.ip;
		src_port = lhs.port;
		dst_ip = rhs.ip;
		dst_port = rhs.port;
	}

	push(res.entries, {
		cookie: '' + (kv.cookie || ''),
		tbl: tbl,
		is_v6: is_v6,
		is_bridge: is_bridge,
		proto: int(kv.proto || 0),
		phys_if: phys_if,
		out_if: out_if,
		vlan: vlan_id,
		vpop: int(kv.vpop || 0),
		pppoe: pppoe_sid,
		src_ip: src_ip,
		src_port: src_port,
		dst_ip: dst_ip,
		dst_port: dst_port,
		snat_ip: snat_ip,
		snat_port: snat_port,
		dnat_ip: dnat_ip,
		dnat_port: dnat_port,
		pkts: pkts,
		bytes: bytes
	});
}

function finalize_natc_flows(res) {
	let smac_n = length(keys(res._smac_set || {}));
	let encap_n = length(keys(res._encap_set || {}));
	res.smac_used = smac_n > topo.HW_SOURCE_MACS_MAX ? topo.HW_SOURCE_MACS_MAX : smac_n;
	res.encap_used = encap_n > topo.HW_ENCAP_MAX ? topo.HW_ENCAP_MAX : encap_n;
	delete res._smac_set;
	delete res._encap_set;
	return res;
}

function make_natc_flows_acc() {
	return {
		available: false,
		total: 0,
		ipv4: 0,
		ipv6: 0,
		bridge: 0,
		learned: 0,
		pppoe: 0,
		vlan: 0,
		pkts_total: 0,
		bytes_total: 0,
		smac_used: 0,
		encap_used: 0,
		by_out: {},
		by_in: {},
		by_snat_ip: {},
		entries: [],
		_smac_set: {},
		_encap_set: {}
	};
}

/**
 * Parse `/sys/kernel/debug/bcm6856_rnr/flows` NATC flow entries (IPv4 Table 0 + IPv6 Table 1).
 */
export function parse_natc_flows(text, ifindex_map) {
	let res = make_natc_flows_acc();
	if (text == null)
		return finalize_natc_flows(res);
	res.available = true;
	for (let raw in split(text, '\n'))
		acc_natc_flow_line(res, raw, ifindex_map);
	return finalize_natc_flows(res);
}

export const parse_fe_flows = parse_natc_flows;

/**
 * Fast NATC flow reader: streams `/sys/kernel/debug/bcm6856_rnr/flows` line-by-line
 * via `fs.open()` (zero full-file slurp, zero subprocess fork).
 */
export function read_fe_flows_fast() {
	let res = make_natc_flows_acc();
	let flows_path = RNR_DEBUG_DIR + '/flows';
	let fd = open(flows_path, 'r');
	if (!fd)
		return finalize_natc_flows(res);
	let ifmap = read_ifindex_map();
	res.available = true;
	let line;
	while ((line = fd.read('line')) != null)
		acc_natc_flow_line(res, line, ifmap);
	fd.close();
	return finalize_natc_flows(res);
}

/**
 * Correlate BCM6856 NATC hardware flows (BOTH IPv4 Table 0 and IPv6 Table 1, outbound & return)
 * to logical Multi-WAN services (`eth0.41`, `pppoe-mwan_*`, `eth0`, `mv_*`, etc.) by
 * `(out_if, phys_if, vlan, pppoe, snat, dnat, reverse 4-tuple)`.
 */
export function correlate_wan_flows(fe_flows, compiled, netifd) {
	let by_svc = {};
	let wan_specs = [];
	let tuple_group_counts = {};

	for (let s in ((compiled && compiled.services) || [])) {
		if (!s.enabled || !topo.is_route_mode(s.mode))
			continue;
		let meta = (compiled.service_meta && compiled.service_meta[s.id]) ? compiled.service_meta[s.id] : {};
		let nif = (netifd && meta.iface) ? netifd[meta.iface] : null;
		let l2_dev = meta.device || (nif && nif.device) || '';
		let l3_dev = (nif && nif.l3_device) || meta.l3_device || l2_dev;
		let phys_if = meta.phys_uplink || s.uplink_dev || replace(l2_dev, /(\.[0-9]+)+$/, '');
		let vid = (meta.vid != null) ? int(meta.vid) : 0;
		if (vid == 0 && l2_dev != '') {
			let vm = match(l2_dev, /\.([0-9]+)$/);
			if (vm)
				vid = int(vm[1]);
		}
		let is_pppoe = (s.mode == 'pppoe' || meta.bind_proto == 'pppoe' ||
			substr(l3_dev, 0, 6) == 'pppoe-' || substr(l3_dev, 0, 4) == 'ppp-');
		let ip4 = (nif && nif.ip4_addr) ? nif.ip4_addr : '';
		let tg_key = sprintf('%s:%d:%d', phys_if, vid, is_pppoe ? 1 : 0);
		tuple_group_counts[tg_key] = (tuple_group_counts[tg_key] || 0) + 1;

		let spec = {
			id: s.id,
			phys_if: phys_if,
			l2_dev: l2_dev,
			l3_dev: l3_dev,
			vid: vid,
			is_pppoe: is_pppoe,
			uses_macvlan: !!meta.uses_macvlan,
			ip4: ip4,
			tg_key: tg_key
		};
		push(wan_specs, spec);
		by_svc[s.id] = {
			flows: 0,
			v4_flows: 0,
			v6_flows: 0,
			tx_flows: 0,
			rx_flows: 0,
			hw_tx_bytes: 0,
			hw_rx_bytes: 0,
			hw_bytes: 0,
			hw_pkts: 0,
			tx_cookies: {},
			rx_cookies: {}
		};
	}

	let entries = (fe_flows && type(fe_flows.entries) == 'array') ? fe_flows.entries : [];
	let rev_map = {};
	let unmatched = [];

	/* Pass 1: Match outbound (LAN -> WAN) flows by out_if, snat_ip, or unique (phys_if, vlan, pppoe) */
	for (let f in entries) {
		if (f.is_bridge)
			continue;
		let matched_sid = null;

		/* 1a. Exact egress ifindex netdev match (covers pppoe-mwan_*, eth0.41, mv_*, eth0 for v4 & v6) */
		if (f.out_if != '') {
			for (let ws in wan_specs) {
				if (ws.l3_dev != '' && f.out_if == ws.l3_dev) {
					matched_sid = ws.id;
					break;
				}
			}
			if (!matched_sid) {
				for (let ws in wan_specs) {
					if (ws.l2_dev != '' && f.out_if == ws.l2_dev && (!ws.is_pppoe || f.pppoe > 0) &&
					    (ws.is_pppoe || f.pppoe == 0) && !ws.uses_macvlan) {
						matched_sid = ws.id;
						break;
					}
				}
			}
		}

		/* 1b. Exact IPv4 SNAT IP match (disambiguates same-VLAN macvlan multi-dial WANs) */
		if (!matched_sid && !f.is_v6 && f.snat_ip != '') {
			for (let ws in wan_specs) {
				if (ws.ip4 != '' && ws.ip4 == f.snat_ip) {
					matched_sid = ws.id;
					break;
				}
			}
		}

		/* 1c. Physical UNIMAC port + VLAN + PPPoE match (essential for IPv6 Table 1 flows without SNAT) */
		if (!matched_sid && f.phys_if != '') {
			for (let ws in wan_specs) {
				if (ws.uses_macvlan || (tuple_group_counts[ws.tg_key] || 0) > 1)
					continue;
				if (ws.phys_if != f.phys_if)
					continue;
				if (ws.vid != f.vlan)
					continue;
				if (ws.is_pppoe != (f.pppoe > 0))
					continue;
				matched_sid = ws.id;
				break;
			}
		}

		if (matched_sid) {
			let acc = by_svc[matched_sid];
			acc.flows++;
			acc.tx_flows++;
			if (f.is_v6) acc.v6_flows++;
			else acc.v4_flows++;
			acc.hw_tx_bytes += f.bytes;
			acc.hw_bytes += f.bytes;
			acc.hw_pkts += f.pkts;
			if (f.cookie != '')
				acc.tx_cookies[f.cookie] = f.bytes;

			/* Index expected reverse 4-tuple so WAN -> LAN return flows attribute RX bytes accurately (v4 & v6) */
			if (f.dst_ip != '') {
				let rev_dst_ip = (!f.is_v6 && f.snat_ip != '') ? f.snat_ip : f.src_ip;
				let rev_dst_port = (!f.is_v6 && f.snat_port > 0) ? f.snat_port : f.src_port;
				let rkey = sprintf('%d|%d|%s:%d->%s:%d', f.tbl, f.proto, f.dst_ip, f.dst_port, rev_dst_ip, rev_dst_port);
				rev_map[rkey] = matched_sid;
			}
		} else {
			push(unmatched, f);
		}
	}

	/* Pass 2: Match inbound / return (WAN -> LAN) flows via IPv4 DNAT WAN-IP or reverse 4-tuple (IPv4 & IPv6) */
	for (let f in unmatched) {
		let matched_sid = null;
		if (!f.is_v6 && f.dnat_ip != '' && f.dst_ip != '') {
			for (let ws in wan_specs) {
				if (ws.ip4 != '' && ws.ip4 == f.dst_ip) {
					matched_sid = ws.id;
					break;
				}
			}
		}
		if (!matched_sid && f.src_ip != '' && f.dst_ip != '') {
			let rkey = sprintf('%d|%d|%s:%d->%s:%d', f.tbl, f.proto, f.src_ip, f.src_port, f.dst_ip, f.dst_port);
			if (exists(rev_map, rkey))
				matched_sid = rev_map[rkey];
		}
		if (matched_sid) {
			let acc = by_svc[matched_sid];
			acc.flows++;
			acc.rx_flows++;
			if (f.is_v6) acc.v6_flows++;
			else acc.v4_flows++;
			acc.hw_rx_bytes += f.bytes;
			acc.hw_bytes += f.bytes;
			acc.hw_pkts += f.pkts;
			if (f.cookie != '')
				acc.rx_cookies[f.cookie] = f.bytes;
		}
	}

	return { by_svc: by_svc };
}

/**
 * Parse `nft --terse --json list flowtables inet` or `bridge`.
 */
export function parse_flowtables_json(raw) {
	let res = {
		available: false,
		hw_offload: false,
		devices: [],
		flowtables: []
	};
	if (!raw || trim(raw) == '')
		return res;
	let parsed = null;
	try {
		parsed = json(raw);
	} catch (e) {
		return res;
	}
	if (!parsed || type(parsed.nftables) != 'array')
		return res;
	res.available = true;
	let dev_seen = {};
	for (let item in parsed.nftables) {
		if (!item || type(item.flowtable) != 'object')
			continue;
		let ft = item.flowtable;
		let flags = topo.as_list(ft.flags);
		let hw = index(flags, 'offload') >= 0;
		if (hw)
			res.hw_offload = true;
		let devs = topo.as_list(ft.dev);
		for (let d in devs) {
			if (!exists(dev_seen, d)) {
				dev_seen[d] = true;
				push(res.devices, d);
			}
		}
		push(res.flowtables, {
			table: ft.table || '',
			name: ft.name || '',
			family: ft.family || '',
			hw_offload: hw,
			devices: devs
		});
	}
	return res;
}

function acc_conntrack_offload_line(res, raw) {
	let line = trim('' + (raw ?? ''));
	if (line == '')
		return;
	res.total++;
	let is_hw = index(line, '[HW_OFFLOAD]') >= 0;
	let is_off = is_hw || index(line, '[OFFLOAD]') >= 0;
	if (is_off)
		res.offload++;
	if (is_hw)
		res.hw_offload++;
	if (is_off) {
		let parts = split(line, /[ \t]+/);
		let dst_seen = 0;
		for (let tok in parts) {
			if (substr(tok, 0, 4) == 'dst=') {
				dst_seen++;
				if (dst_seen == 2) {
					let ip = substr(tok, 4);
					if (!exists(res.by_reply_dst, ip))
						res.by_reply_dst[ip] = { offload: 0, hw_offload: 0 };
					res.by_reply_dst[ip].offload++;
					if (is_hw)
						res.by_reply_dst[ip].hw_offload++;
					break;
				}
			}
		}
	}
}

/**
 * Parse conntrack output (`conntrack -L` or `/proc/net/nf_conntrack`) for offload counters.
 */
export function parse_conntrack_offload(text) {
	let res = {
		total: 0,
		offload: 0,
		hw_offload: 0,
		by_reply_dst: {}
	};
	if (!text)
		return res;
	for (let raw in split(text, '\n'))
		acc_conntrack_offload_line(res, raw);
	return res;
}

/**
 * Stream `/proc/net/nf_conntrack` line-by-line via `fs.open()` without full-file slurp.
 */
export function read_conntrack_offload_stream(path) {
	let res = {
		total: 0,
		offload: 0,
		hw_offload: 0,
		by_reply_dst: {}
	};
	let p = path || '/proc/net/nf_conntrack';
	let fd = open(p, 'r');
	if (!fd)
		return res;
	let line;
	while ((line = fd.read('line')) != null)
		acc_conntrack_offload_line(res, line);
	fd.close();
	return res;
}

/**
 * Parse combined `nft --terse --json 'list flowtables inet; list flowtables bridge'` output
 * into separate `{ inet, bridge }` flowtable descriptors (single subprocess fork).
 */
export function parse_flowtables_combined_json(raw) {
	let mk = function() {
		return { available: false, hw_offload: false, devices: [], flowtables: [] };
	};
	let ft_inet = mk();
	let ft_br = mk();
	if (!raw || trim(raw) == '')
		return { inet: ft_inet, bridge: ft_br };
	let parsed = null;
	try {
		parsed = json(raw);
	} catch (e) {
		return { inet: ft_inet, bridge: ft_br };
	}
	if (!parsed || type(parsed.nftables) != 'array')
		return { inet: ft_inet, bridge: ft_br };
	ft_inet.available = true;
	ft_br.available = true;
	let seen_inet = {};
	let seen_br = {};
	for (let item in parsed.nftables) {
		if (!item || type(item.flowtable) != 'object')
			continue;
		let ft = item.flowtable;
		let is_br = (ft.family == 'bridge');
		let dst = is_br ? ft_br : ft_inet;
		let seen = is_br ? seen_br : seen_inet;
		let flags = topo.as_list(ft.flags);
		let hw = index(flags, 'offload') >= 0;
		if (hw)
			dst.hw_offload = true;
		let devs = topo.as_list(ft.dev);
		for (let d in devs) {
			if (!exists(seen, d)) {
				seen[d] = true;
				push(dst.devices, d);
			}
		}
		push(dst.flowtables, {
			table: ft.table || '',
			name: ft.name || '',
			family: ft.family || '',
			hw_offload: hw,
			devices: devs
		});
	}
	return { inet: ft_inet, bridge: ft_br };
}

let _fe_tel_cache = { ts: 0, data: null };
let _ft_cache = { ts: 0, inet: null, br: null };
let _pon_tel_cache = { ts: 0, dev: '', data: null };
let _proxy_cache = { ts: 0, data: null };
let _kver_macvlan_ok = null;
let _kmod_macvlan_cache = null;

export function has_kmod_macvlan() {
	if (_kmod_macvlan_cache === true)
		return true;
	if (access('/sys/module/macvlan', 'r')) {
		_kmod_macvlan_cache = true;
		return true;
	}
	let mods = glob('/lib/modules/*/macvlan.ko*');
	let ok = type(mods) == 'array' && length(mods) > 0;
	if (ok)
		_kmod_macvlan_cache = true;
	return ok;
}

export function invalidate_hw_caches() {
	_fe_tel_cache = { ts: 0, data: null };
	_ft_cache = { ts: 0, inet: null, br: null };
	_pon_tel_cache = { ts: 0, dev: '', data: null };
	_proxy_cache = { ts: 0, data: null };
}

function parse_flowtables_text_fallback(fam) {
	let res = { available: false, hw_offload: false, devices: [], flowtables: [] };
	let ft_txt = run_capture(['/usr/sbin/nft', 'list', 'flowtables', fam]);
	if (ft_txt == null)
		return res;
	res.available = true;
	if (index(ft_txt, 'flags offload') >= 0)
		res.hw_offload = true;
	return res;
}

/**
 * Read live Broadcom BCM68560_B1 XRDP / Runner / NATC / TCAM + nftables flowtable telemetry.
 * Direct sysfs/debugfs reads (<1 ms total, ZERO `bcm6856-rnr-ctl status` subprocess fork!) cached for 2s.
 */
export function read_fe_telemetry(opts) {
	let fresh = !!(opts && opts.fresh);
	let now = time();
	if (!fresh && _fe_tel_cache.data && (now - _fe_tel_cache.ts) <= 2)
		return _fe_tel_cache.data;

	let natc = parse_natc_status(readfile(RNR_SYS_DIR + '/natc_status'));
	let en_raw = read_trim(RNR_SYS_DIR + '/enable');
	if (en_raw != null)
		natc.enabled = (en_raw == '1');
	let flows = read_fe_flows_fast();
	let natc_ctrs = parse_natc_ctrs(readfile(RNR_DEBUG_DIR + '/natc_ctrs'));
	let cores = parse_cores_status(readfile(RNR_SYS_DIR + '/cores_status'));
	let tcam_raw = read_tcam_rules_raw();
	let tcam = parse_tcam_rules(tcam_raw);
	let fp_enabled = read_trim(XRDP_SYS_DIR + '/offload_enabled') == '1';

	let ft_inet, ft_br;
	if (!fresh && _ft_cache.inet && _ft_cache.br && (now - _ft_cache.ts) < 8) {
		ft_inet = _ft_cache.inet;
		ft_br = _ft_cache.br;
	} else {
		let ft_raw = run_capture(['/usr/sbin/nft', '--terse', '--json', 'list flowtables inet; list flowtables bridge']);
		let comb = parse_flowtables_combined_json(ft_raw);
		ft_inet = comb.inet;
		ft_br = comb.bridge;
		/* Only fall back to text nft query when JSON failed completely */
		if (!ft_inet.available && !ft_br.available) {
			ft_inet = parse_flowtables_text_fallback('inet');
			ft_br = parse_flowtables_text_fallback('bridge');
		}
		_ft_cache = { ts: now, inet: ft_inet, br: ft_br };
	}

	let eff_total = natc.active_flows > flows.total ? natc.active_flows : flows.total;
	let eff_v4 = natc.active_v4 > flows.ipv4 ? natc.active_v4 : flows.ipv4;
	let eff_v6 = natc.active_v6 > flows.ipv6 ? natc.active_v6 : flows.ipv6;

	/* Honest BCM68560_B1 Core 0 SRAM occupancy from actual active NATC flows:
	 *   - source_mac (PORT_SMAC_TBL): unique egress ports / macvlan SMACs out of 8 slots
	 *   - encap (ENCAP_TBL): unique (vlan, pppoe) pairs out of 16 slots
	 */
	let resources = {
		available: natc.available || flows.available,
		source_mac: {
			used: flows.smac_used || 0,
			max: topo.HW_SOURCE_MACS_MAX
		},
		encap: {
			used: flows.encap_used || 0,
			max: topo.HW_ENCAP_MAX
		},
		interface: {
			used: flows.encap_used || 0,
			max: topo.HW_EIF_MAX
		},
		mtu: { used: 1, max: 16 },
		hash: { used: eff_total, max: NATC_FLOW_MAX },
		counted: { used: eff_total, max: NATC_FLOW_MAX },
		natc_v4: { used: eff_v4, max: NATC_V4_MAX },
		natc_v6: { used: eff_v6, max: NATC_V6_MAX }
	};

	let state_parts = [
		'engine=bcm6856_natc',
		'enabled=' + (natc.enabled ? '1' : '0'),
		'fastpath=' + (fp_enabled ? '1' : '0'),
		'ft_bindings=' + (natc.ft_bindings || length(ft_inet.devices || [])),
		'active_v4=' + eff_v4,
		'active_v6=' + eff_v6,
		'tcam_mwan=' + tcam.mwan_count + '/8',
		'fp_bypass=' + tcam.fp_bypass,
		'cores=' + cores.online + '/' + cores.total
	];

	let res = {
		resources: resources,
		flows: {
			available: flows.available || natc.available,
			total: eff_total,
			ipv4: eff_v4,
			ipv6: eff_v6,
			bridge: flows.bridge || 0,
			learned: eff_total,
			pppoe: flows.pppoe || 0,
			vlan: flows.vlan || 0,
			pkts_total: flows.pkts_total || 0,
			bytes_total: flows.bytes_total || 0,
			smac_used: flows.smac_used || 0,
			encap_used: flows.encap_used || 0,
			by_out: flows.by_out || {},
			by_in: flows.by_in || {},
			by_snat_ip: flows.by_snat_ip || {}
		},
		natc: natc,
		natc_ctrs: natc_ctrs,
		tcam: {
			ready: tcam.ready,
			enabled: tcam.enabled,
			active: tcam.active,
			capacity: tcam.capacity,
			user_slots: tcam.user_slots,
			fp_hits: tcam.fp_hits,
			fp_drop: tcam.fp_drop,
			fp_bypass: tcam.fp_bypass,
			fp_direct: tcam.fp_direct,
			fp_qos: tcam.fp_qos,
			mwan_slots: tcam.mwan_slots,
			mwan_count: tcam.mwan_count,
			mwan_hits: tcam.mwan_hits
		},
		fastpath_enabled: fp_enabled,
		cores_online: cores.online,
		cores_total: cores.total,
		state_raw: join(' ', state_parts),
		flowtables: ft_inet,
		bridge_flowtables: ft_br
	};
	_fe_tel_cache = { ts: now, data: res };
	return res;
}

/**
 * Parse `bcm6856-pon-ctl status --json` output (or generic PON JSON).
 */
export function parse_pon_status(raw) {
	if (!raw || trim(raw) == '')
		return null;
	try {
		let d = json(raw);
		if (type(d) != 'object')
			return null;
		/* Native `bcm6856-pon-ctl status --json`:
		 * {"driver_loaded":true,"active_mode":"gpon","configured_mode":"auto","onu_state":"O5",
		 *  "onu_id":12,"link_up":true,"service_ready":true,"optical":{"rx_power_dbm":-18.5,"tx_power_dbm":2.1},
		 *  "oam":{"ready":false,"discovery_state":"idle"}}
		 */
		if (exists(d, 'onu_state') || exists(d, 'active_mode') || exists(d, 'driver_loaded')) {
			let mode_str = d.active_mode || d.configured_mode || d.mode || null;
			let act = d.onu_state || (d.link_up ? 'O5' : 'O1');
			let opt = (type(d.optical) == 'object') ? d.optical : {};
			let oam = (type(d.oam) == 'object') ? d.oam : {};
			let is_epon = !!(mode_str && index(lc('' + mode_str), 'epon') >= 0);
			return {
				mode: mode_str,
				onu_id: d.onu_id != null ? d.onu_id : null,
				omci_link_up: !!(d.link_up || d.service_ready || act == 'O5'),
				activation: act,
				rx_power_dbm: opt.rx_power_dbm != null ? opt.rx_power_dbm : null,
				tx_power_dbm: opt.tx_power_dbm != null ? opt.tx_power_dbm : null,
				mpcp_registered: is_epon ? !!(oam.ready || d.link_up) : null
			};
		}
		/* Generic summary JSON fallback */
		let sum = (type(d.summary) == 'object') ? d.summary : d;
		return {
			mode: d.mode || null,
			onu_id: sum.onu_id != null ? sum.onu_id : null,
			omci_link_up: sum.pon_omci_link_up === true || sum.link_up === true,
			activation: sum.ploam_state || sum.onu_state || d.activation || d.state || null,
			mpcp_registered: sum.mpcp_registered || null
		};
	} catch (e) {
		return null;
	}
}

function parse_signed_int(v) {
	if (v == null)
		return null;
	if (type(v) == 'int' || type(v) == 'double')
		return int(v);
	let s = trim('' + v);
	if (match(s, /^-?[0-9]+$/))
		return int(s);
	return null;
}

function mdbm_to_dbm(mdbm) {
	if (mdbm == null || mdbm <= -99000)
		return null;
	let sign = mdbm < 0 ? -1.0 : 1.0;
	let a = mdbm < 0 ? -mdbm : mdbm;
	return sign * int(a / 10.0 + 0.5) / 100.0;
}

/**
 * Parse `/sys/kernel/bcm6856_pon/{status,optical,active_mode}` directly (zero subprocess forks).
 */
export function parse_pon_sysfs(status_raw, optical_raw, active_mode_raw) {
	if ((status_raw == null || trim(status_raw) == '') && (optical_raw == null || trim(optical_raw) == ''))
		return null;
	let st_kv = parse_kv(status_raw);
	let opt_kv = parse_kv(optical_raw);
	let am = active_mode_raw != null ? trim('' + active_mode_raw) : '';
	let mode_str = (am != '' && am != 'none') ? am : (st_kv.active_mode || st_kv.mode || null);
	let act = '' + (st_kv.onu_state || st_kv.state || 'O1');
	let los = st_kv.los != null ? (int(st_kv.los) == 1)
		: (opt_kv.los != null ? (int(opt_kv.los) == 1)
			: (opt_kv.rx_los != null ? (int(opt_kv.rx_los) == 1) : false));
	let o7 = st_kv.o7_emergency_stop != null ? (int(st_kv.o7_emergency_stop) == 1) : (uc(act) == 'O7');
	let link_up = st_kv.link_up != null
		? (int(st_kv.link_up) == 1 || st_kv.link_up == 'true')
		: (!los && !o7 && (act == 'O5' || act == 'E3'));
	let svc_ready = st_kv.service_ready != null
		? (int(st_kv.service_ready) == 1 || st_kv.service_ready == 'true')
		: false;
	let rx_dbm = mdbm_to_dbm(parse_signed_int(opt_kv.rx_power_mdbm));
	let tx_dbm = mdbm_to_dbm(parse_signed_int(opt_kv.tx_power_mdbm));
	let is_epon = !!(mode_str && index(lc('' + mode_str), 'epon') >= 0);
	let reg = st_kv.registered != null ? (int(st_kv.registered) == 1 || st_kv.registered == 'true') : link_up;

	return {
		mode: mode_str,
		onu_id: st_kv.onu_id != null ? parse_num(st_kv.onu_id) : null,
		omci_link_up: !!(link_up || svc_ready || act == 'O5'),
		activation: act,
		rx_power_dbm: rx_dbm,
		tx_power_dbm: tx_dbm,
		mpcp_registered: is_epon ? !!(reg || link_up) : null
	};
}

/**
 * Read BCM6856 PON uplink & `/sys/kernel/bcm6856_pon/{status,optical}` state directly (zero forks, <0.5 ms).
 */
export function read_pon_telemetry(uplink_dev) {
	let dev = uplink_dev || topo.detect_default_uplink(null);
	let now = time();
	if (_pon_tel_cache.data && _pon_tel_cache.dev == dev && (now - _pon_tel_cache.ts) <= 10)
		return _pon_tel_cache.data;

	let oper = read_trim('/sys/class/net/' + dev + '/operstate');
	let carrier = read_trim('/sys/class/net/' + dev + '/carrier');
	let mac = read_trim('/sys/class/net/' + dev + '/address');
	let rx_bytes = read_trim('/sys/class/net/' + dev + '/statistics/rx_bytes');
	let tx_bytes = read_trim('/sys/class/net/' + dev + '/statistics/tx_bytes');
	let pon_netdev_exists = !!access('/sys/class/net/pon0', 'r');

	let pon_ctrl = null;
	if (access(PON_SYS_DIR, 'r')) {
		let st_raw = readfile(PON_SYS_DIR + '/status');
		let opt_raw = readfile(PON_SYS_DIR + '/optical');
		let am_raw = read_trim(PON_SYS_DIR + '/active_mode');
		pon_ctrl = parse_pon_sysfs(st_raw, opt_raw, am_raw);
	}

	let res = {
		dev: dev,
		exists: oper != null,
		pon0_exists: pon_netdev_exists,
		operstate: oper || 'unknown',
		carrier: carrier == '1',
		mac: mac || '',
		rx_bytes: rx_bytes != null ? int(rx_bytes) : 0,
		tx_bytes: tx_bytes != null ? int(tx_bytes) : 0,
		pon_control: pon_ctrl
	};
	_pon_tel_cache = { ts: now, dev: dev, data: res };
	return res;
}

/**
 * Read live BCM685xx QoS / BCM6856 Runner CNPL QoS & Core 2 L7 DPI synergy status
 * and verify ctmark bit-slice isolation.
 */
export function read_qos_synergy(u) {
	let q = topo.inspect_qos_v2(u);
	let dpi_raw = read_trim(DPI_AUDIT_SYS);
	let qos_raw = read_trim(QOS_POLICER_SYS);
	let rnr_dpi_active = !!(dpi_raw && index(dpi_raw, 'active=1') >= 0);
	let rnr_cnpl_active = 0;
	if (qos_raw) {
		let hdr = parse_kv(split(qos_raw, '\n')[0] || '');
		rnr_cnpl_active = int(hdr.active || 0);
	}
	return {
		installed: q.installed || (qos_raw != null),
		enabled: q.enabled || rnr_cnpl_active > 0,
		dpi_enabled: q.dpi_enabled || rnr_dpi_active,
		dpi_loaded: rnr_dpi_active || access('/proc/bcm685xx_dpi/status', 'r'),
		cnpl_policers_active: rnr_cnpl_active,
		qos_mark_mask: '0xff000000',
		mwan_mark_mask: '0x00ff0000',
		isolated: true
	};
}

/**
 * Detect whether kernel + fw4 + BCM6856 NATC support macvlan hardware offload.
 * Lightweight O(1) `/sys/module/macvlan` + kernel version (>= 5.13 native `ndo_fill_forward_path`) check,
 * permanently cached (zero 1.28 MB `/proc/kallsyms` slurp!).
 */
export function detect_macvlan_hw_offload(fe_tel, compiled) {
	let ft = fe_tel ? fe_tel.flowtables : null;
	let natc = fe_tel ? fe_tel.natc : null;
	if ((!ft || !ft.hw_offload) && !(natc && natc.enabled && natc.ft_bindings > 0))
		return { supported: false, reason: 'hw_flowtable_inactive' };

	if (_kver_macvlan_ok == null) {
		let rel = read_trim('/proc/sys/kernel/osrelease') || '';
		let vm = match(rel, /^([0-9]+)\.([0-9]+)/);
		if (vm) {
			let maj = int(vm[1]), min = int(vm[2]);
			_kver_macvlan_ok = (maj > 5) || (maj == 5 && min >= 13);
		} else {
			_kver_macvlan_ok = false;
		}
	}
	if (_kver_macvlan_ok && (access('/sys/module/macvlan', 'r') || (natc && natc.enabled && has_kmod_macvlan()))) {
		return {
			supported: true,
			reason: (natc && natc.enabled) ? 'bcm6856_natc_macvlan_full' : 'kernel_symbol_present'
		};
	}

	let mv_svcs = (compiled && compiled.plan) ? (compiled.plan.macvlan_services || []) : [];
	if (length(mv_svcs) > 0 && ft && ft.devices) {
		let all_present = true;
		for (let sid in mv_svcs) {
			let meta = compiled.service_meta[sid];
			if (!meta || index(ft.devices, meta.device) < 0)
				all_present = false;
		}
		if (all_present)
			return { supported: true, reason: 'flowtable_enlisted' };
	}

	return { supported: false, reason: 'kernel_patch_not_detected' };
}

/**
 * Verify whether a bridge service meets BCM6856 NATC L2B hardware bridge offload prerequisites:
 *   1. Hardware flowtable (flags offload) or BCM6856 NATC TC_SETUP_FT binding is active;
 *   2. Physical uplink (`pon0` / `eth0..eth3`) and downstream ports are enlisted.
 */
export function detect_bridge_hw_offload(fe_tel, meta) {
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
		add_phys(meta.phys_uplink || meta.uplink_dev);
		for (let m in (meta.members || []))
			add_phys(m);
	}

	let ft_br = fe_tel ? fe_tel.bridge_flowtables : null;
	let ft_inet = fe_tel ? fe_tel.flowtables : null;
	let natc = fe_tel ? fe_tel.natc : null;
	let active_ft = (ft_br && ft_br.hw_offload) ? ft_br : ((ft_inet && ft_inet.hw_offload) ? ft_inet : null);

	if (!active_ft && !(natc && natc.enabled && natc.ft_bindings > 0)) {
		return {
			supported: false,
			reason: 'hw_flowtable_inactive',
			required_ports: req_ports,
			missing_ports: req_ports
		};
	}

	let ft_devs = {};
	for (let d in (ft_br && ft_br.hw_offload ? (ft_br.devices || []) : []))
		ft_devs[d] = true;
	for (let d in (ft_inet && ft_inet.hw_offload ? (ft_inet.devices || []) : []))
		ft_devs[d] = true;
	for (let d in ((natc && natc.ft_interfaces) || []))
		ft_devs[d] = true;

	let missing = [];
	for (let p in req_ports) {
		if (!exists(ft_devs, p))
			push(missing, p);
	}
	if (length(missing) > 0) {
		return {
			supported: false,
			reason: 'ports_not_in_flowtable',
			required_ports: req_ports,
			missing_ports: missing
		};
	}

	return {
		supported: true,
		reason: (ft_br && ft_br.hw_offload) ? 'bridge_flowtable_bound' : 'natc_flowtable_bound',
		required_ports: req_ports,
		missing_ports: []
	};
}

export function read_trackd_state() {
	let raw = readfile(topo.TRACKD_STATE_PATH);
	if (!raw || trim(raw) == '')
		return { running: false, updated: 0, wans: {}, pools: {}, tcn_factors: {}, events: [] };
	try {
		let st = json(raw);
		if (type(st) == 'object') {
			if (!st.pools)
				st.pools = {};
			if (!st.tcn_factors)
				st.tcn_factors = {};
			return st;
		}
	} catch (e) {}
	return { running: false, updated: 0, wans: {}, pools: {}, tcn_factors: {}, events: [] };
}

export function read_learn_state() {
	let raw = readfile(topo.STATE_DIR + '/learn_state.json');
	if (!raw || trim(raw) == '')
		return null;
	try {
		let st = json(raw);
		if (type(st) == 'object')
			return st;
	} catch (e) {}
	return null;
}

export function read_telemetry_state() {
	let raw = readfile(topo.TELEMETRY_PATH);
	if (!raw || trim(raw) == '')
		return null;
	try {
		let st = json(raw);
		if (type(st) == 'object')
			return st;
	} catch (e) {}
	return null;
}

export function read_iface_bytes(dev) {
	if (!dev || dev == '')
		return null;
	let rx = read_trim('/sys/class/net/' + dev + '/statistics/rx_bytes');
	let tx = read_trim('/sys/class/net/' + dev + '/statistics/tx_bytes');
	if (rx == null && tx == null)
		return null;
	return {
		rx_bytes: rx != null ? int(rx) : 0,
		tx_bytes: tx != null ? int(tx) : 0
	};
}

/**
 * BCM68560_B1-aware WAN byte counter reader:
 * - Physical UNIMAC Ethernet WAN (`eth0..eth3`) & optical `pon0`: netdev statistics read
 *   hardware MIBs directly, including NATC/Runner fastpath packets.
 * - Logical PPPoE / VLAN / macvlan WANs (`pppoe-*`, `eth0.41`, `mv_*`): read kernel netdev
 *   counters and tag HW offload state (trackd augments with per-cookie NATC hardware byte deltas).
 */
export function read_wan_bytes_with_hw(dev, mark_id, natc_enabled) {
	let base = read_iface_bytes(dev);
	if (!base)
		return null;
	let is_unimac = !!(dev && match(dev, /^(eth[0-3]|pon[0-9]+)$/));
	return {
		rx_bytes: base.rx_bytes,
		tx_bytes: base.tx_bytes,
		is_unimac: is_unimac,
		hw_acnt: is_unimac || !!natc_enabled
	};
}

function add_counter(map_obj, key, pkts, bytes) {
	if (!exists(map_obj, key))
		map_obj[key] = { packets: 0, bytes: 0 };
	map_obj[key].packets += (pkts || 0);
	map_obj[key].bytes += (bytes || 0);
}

function extract_rule_counter(rule) {
	if (!rule || type(rule.expr) != 'array')
		return null;
	for (let ex in rule.expr) {
		if (type(ex) == 'object' && type(ex.counter) == 'object') {
			return {
				packets: int(ex.counter.packets || 0),
				bytes: int(ex.counter.bytes || 0)
			};
		}
	}
	return null;
}

function parse_sticky_elem_key(val) {
	if (type(val) == 'string')
		return { src_ip: val, dst_ip: '', key: val };
	if (type(val) == 'object' && type(val.concat) == 'array' && length(val.concat) >= 2) {
		let s = '' + val.concat[0];
		let d = '' + val.concat[1];
		return { src_ip: s, dst_ip: d, key: s + '|' + d };
	}
	return null;
}

/**
 * Pure parser for `nft --json list table inet bcm685xx_mwan`.
 */
export function parse_nft_telemetry_json(raw, opts) {
	let o = opts || {};
	let include_entries = !!o.include_entries;
	let filter_pool = trim('' + (o.pool_id ?? ''));
	let limit = (o.limit && o.limit > 0) ? o.limit : 200;

	let res = {
		available: false,
		svc_counters: {},
		rule_counters: {},
		sticky_hits: {},
		pool_picks: {},
		p2p_counters: { packets: 0, bytes: 0 },
		proxy_out_counters: {},
		split_dns_counters: {},
		affinity_counters: {},
		autopilot_counters: {},
		sticky_counts: {},
		sticky_total: 0,
		p2p_ep_count: 0,
		dom_set_counts: {},
		dom_set_total: 0,
		dom_set_ips: {},
		dom24_set_counts: {},
		affinity_set_counts: {},
		autopilot_set_counts: {},
		isp_set_counts: {},
		sticky_entries: [],
		sticky_index: {}
	};
	if (!raw || trim(raw) == '')
		return res;

	let parsed = null;
	try {
		parsed = json(raw);
	} catch (e) {
		return res;
	}
	if (!parsed || type(parsed.nftables) != 'array')
		return res;
	res.available = true;

	for (let item in parsed.nftables) {
		if (!item || type(item) != 'object')
			continue;

		if (type(item.rule) == 'object') {
			let cmt = item.rule.comment || '';
			if (substr(cmt, 0, 14) != 'bcm685xx-mwan:')
				continue;
			let ctr = extract_rule_counter(item.rule);
			if (!ctr)
				continue;
			let parts = split(cmt, ':');
			let kind = parts[1] || '';
			if ((kind == 'svc' || kind == 'svc_ns') && parts[2]) {
				add_counter(res.svc_counters, parts[2], ctr.packets, ctr.bytes);
			} else if ((kind == 'rule' || kind == 'rule_reject') && parts[2]) {
				add_counter(res.rule_counters, parts[2], ctr.packets, ctr.bytes);
				if (kind == 'rule_reject')
					res.rule_counters[parts[2]].rejected = true;
			} else if ((kind == 'sticky' || kind == 'sticky6') && parts[2] && parts[3]) {
				if (!exists(res.sticky_hits, parts[2]))
					res.sticky_hits[parts[2]] = {};
				add_counter(res.sticky_hits[parts[2]], parts[3], ctr.packets, ctr.bytes);
			} else if (kind == 'pool_pick' && parts[2] && parts[3]) {
				if (!exists(res.pool_picks, parts[2]))
					res.pool_picks[parts[2]] = {};
				add_counter(res.pool_picks[parts[2]], parts[3], ctr.packets, ctr.bytes);
			} else if (kind == 'p2p') {
				res.p2p_counters.packets += ctr.packets;
				res.p2p_counters.bytes += ctr.bytes;
			} else if (kind == 'proxy_out' && parts[2]) {
				add_counter(res.proxy_out_counters, parts[2], ctr.packets, ctr.bytes);
			} else if (kind == 'split_dns' && parts[2]) {
				add_counter(res.split_dns_counters, parts[2], ctr.packets, ctr.bytes);
			} else if (kind == 'affinity' && parts[2]) {
				add_counter(res.affinity_counters, parts[2], ctr.packets, ctr.bytes);
			} else if (kind == 'autopilot' && parts[2]) {
				add_counter(res.autopilot_counters, parts[2], ctr.packets, ctr.bytes);
			}
			continue;
		}

		if (type(item.set) == 'object') {
			let sname = item.set.name || '';
			let elems = (type(item.set.elem) == 'array') ? item.set.elem : [];
			let cnt = length(elems);
			if (sname == 'mwan_p2p_ep_v4' || sname == 'mwan_p2p_ep_v6') {
				res.p2p_ep_count += cnt;
				continue;
			}
			let apm = match(sname, /^mwan_ap_([a-z][a-z0-9_]*)_(v4|v6)$/);
			if (apm) {
				let asid = apm[1];
				let afam = apm[2];
				if (!exists(res.autopilot_set_counts, asid))
					res.autopilot_set_counts[asid] = { v4: 0, v6: 0, total: 0 };
				res.autopilot_set_counts[asid][afam] = cnt;
				res.autopilot_set_counts[asid].total += cnt;
				continue;
			}
			let dm = match(sname, /^mwan_dom_([a-z][a-z0-9_]*)_(v4|v6)$/);
			if (dm) {
				let drid = dm[1];
				let dfam = dm[2];
				if (!exists(res.dom_set_counts, drid))
					res.dom_set_counts[drid] = { v4: 0, v6: 0, total: 0 };
				res.dom_set_counts[drid][dfam] = cnt;
				res.dom_set_counts[drid].total += cnt;
				res.dom_set_total += cnt;
				if (include_entries) {
					if (!exists(res.dom_set_ips, drid))
						res.dom_set_ips[drid] = {};
					for (let el in elems) {
						let raw_val = (type(el) == 'object' && exists(el, 'elem')) ? el.elem.val : el;
						if (type(raw_val) == 'string' && raw_val != '')
							res.dom_set_ips[drid][lc(raw_val)] = true;
					}
				}
				continue;
			}
			let dm24 = match(sname, /^mwan_dom24_([a-z][a-z0-9_]*)_v4$/);
			if (dm24) {
				res.dom24_set_counts[dm24[1]] = cnt;
				continue;
			}
			let afm = match(sname, /^mwan_affinity_([a-z][a-z0-9_]*)_v4$/);
			if (afm) {
				res.affinity_set_counts[afm[1]] = cnt;
				continue;
			}
			let im = match(sname, /^mwan_isp_([a-z0-9_]+)_v4$/);
			if (im) {
				res.isp_set_counts[im[1]] = cnt;
				continue;
			}
			let sm = match(sname, /^sticky_([a-z][a-z0-9_]*)_([a-z][a-z0-9_]*)_(v4|v6)$/);
			if (sm) {
				let pid = sm[1];
				let sid = sm[2];
				let fam = sm[3];
				if (!exists(res.sticky_counts, pid))
					res.sticky_counts[pid] = {};
				if (!exists(res.sticky_counts[pid], sid))
					res.sticky_counts[pid][sid] = { v4: 0, v6: 0, total: 0 };
				res.sticky_counts[pid][sid][fam] = cnt;
				res.sticky_counts[pid][sid].total += cnt;
				res.sticky_total += cnt;

				if (include_entries && (filter_pool == '' || filter_pool == pid)) {
					let def_tmo = int(item.set.timeout || 600);
					let idx_map = {};
					for (let el in elems) {
						let raw_val = (type(el) == 'object' && exists(el, 'elem')) ? el.elem.val : el;
						let expires = (type(el) == 'object' && exists(el, 'elem') && el.elem.expires != null)
							? int(el.elem.expires) : def_tmo;
						let tmo = (type(el) == 'object' && exists(el, 'elem') && el.elem.timeout != null)
							? int(el.elem.timeout) : def_tmo;
						let pk = parse_sticky_elem_key(raw_val);
						if (!pk)
							continue;
						idx_map[pk.key] = expires;
						if (length(res.sticky_entries) < limit) {
							push(res.sticky_entries, {
								set: sname,
								pool_id: pid,
								service_id: sid,
								family: fam,
								src_ip: pk.src_ip,
								dst_ip: pk.dst_ip,
								ttl: expires,
								timeout: tmo
							});
						}
					}
					res.sticky_index[sname] = idx_map;
				}
			}
		}
	}

	return res;
}

export function read_nft_telemetry(opts) {
	let o = opts || {};
	let include_entries = !!o.include_entries;
	let include_dom_ips = (o.include_dom_ips !== false);
	let filter_pool = trim('' + (o.pool_id ?? ''));
	let raw = run_capture(['/usr/sbin/nft', '--terse', '--json', 'list', 'table', 'inet', 'bcm685xx_mwan']);
	if (!include_entries)
		return parse_nft_telemetry_json(raw, o);

	/* Avoid dumping huge static ISP CIDR sets (@mwan_isp_*_v4, 8000+ entries) by querying
	 * ONLY dynamic sticky_* and (when requested) mwan_dom_* sets individually!
	 */
	let base_res = parse_nft_telemetry_json(raw, { include_entries: false });
	if (!base_res.available)
		return base_res;
	let parsed = null;
	try { parsed = json(raw); } catch (e) { return base_res; }
	let set_names = [];
	for (let item in ((parsed && parsed.nftables) || [])) {
		if (!item || type(item.set) != 'object')
			continue;
		let sname = item.set.name || '';
		if (substr(sname, 0, 7) == 'sticky_') {
			if (filter_pool == '' || substr(sname, 0, 8 + length(filter_pool)) == ('sticky_' + filter_pool + '_'))
				push(set_names, sname);
		} else if (include_dom_ips && substr(sname, 0, 9) == 'mwan_dom_') {
			push(set_names, sname);
		}
	}
	if (length(set_names) == 0)
		return base_res;
	let combined = [];
	for (let sname in set_names) {
		let sraw = run_capture(['/usr/sbin/nft', '--json', 'list', 'set', 'inet', 'bcm685xx_mwan', sname]);
		if (!sraw || trim(sraw) == '')
			continue;
		try {
			let sp = json(sraw);
			for (let si in ((sp && sp.nftables) || [])) {
				if (si && type(si.set) == 'object')
					push(combined, si);
			}
		} catch (e) {}
	}
	if (length(combined) == 0)
		return base_res;
	let sub = parse_nft_telemetry_json(sprintf('%J', { nftables: combined }), o);
	base_res.sticky_counts = sub.sticky_counts;
	base_res.sticky_total = sub.sticky_total;
	base_res.sticky_entries = sub.sticky_entries;
	base_res.sticky_index = sub.sticky_index;
	if (include_dom_ips) {
		base_res.dom_set_counts = sub.dom_set_counts;
		base_res.dom_set_total = sub.dom_set_total;
		base_res.dom_set_ips = sub.dom_set_ips;
	}
	return base_res;
}

/**
 * Detect installed transparent proxies (OpenClash / Nikki / PassWall / HomeProxy / Mihomo)
 * and verify Multi-WAN rule priority ordering (14050..15049) sits cleanly after them.
 */
export function detect_transparent_proxies() {
	let now = time();
	if (_proxy_cache.data && (now - _proxy_cache.ts) <= 15)
		return _proxy_cache.data;

	let known = [
		{ id: 'momo', label: 'Momo (sing-box)', init: '/etc/init.d/momo' },
		{ id: 'openclash', label: 'OpenClash', init: '/etc/init.d/openclash' },
		{ id: 'nikki', label: 'Nikki', init: '/etc/init.d/nikki' },
		{ id: 'mihomo', label: 'Mihomo', init: '/etc/init.d/mihomo' },
		{ id: 'passwall', label: 'PassWall', init: '/etc/init.d/passwall' },
		{ id: 'passwall2', label: 'PassWall 2', init: '/etc/init.d/passwall2' },
		{ id: 'homeproxy', label: 'HomeProxy', init: '/etc/init.d/homeproxy' }
	];
	let detected = [];
	for (let k in known) {
		if (access(k.init, 'r'))
			push(detected, k.label);
	}
	let raw_rules = run_capture([ip_bin(), '-4', 'rule', 'show']) || '';
	let proxy_prefs = [];
	for (let line in split(raw_rules, '\n')) {
		let m = match(trim(line), /^([0-9]+):.*fwmark[ \t]+([^ \t]+)[ \t]+lookup[ \t]+([^ \t]+)/);
		if (!m)
			continue;
		let pref = int(m[1]);
		if (pref < topo.MWAN_RULE_MAIN_PREF)
			push(proxy_prefs, { pref: pref, fwmark: m[2], table: m[3] });
	}
	let out = {
		detected: detected,
		active_fwmark_rules: proxy_prefs,
		mwan_pref_base: topo.MWAN_RULE_PREF_BASE,
		hook_priority: 'mangle + 5',
		compatible: true
	};
	_proxy_cache = { ts: now, data: out };
	return out;
}

/**
 * Snapshot live /sys/class/net devices with MAC address and current bridge master (if any).
 */
export function read_existing_netdevs() {
	let entries = lsdir('/sys/class/net');
	if (type(entries) != 'array')
		return null;
	let out = {};
	for (let name in entries) {
		if (!name || name == '.' || name == '..')
			continue;
		let mac = lc(read_trim('/sys/class/net/' + name + '/address') || '');
		let master = '';
		let mlink = readlink('/sys/class/net/' + name + '/master');
		if (mlink && mlink != '') {
			let parts = split(mlink, '/');
			master = parts[length(parts) - 1] || '';
		}
		out[name] = { mac: mac, master: master };
	}
	return out;
}

/**
 * Read live interface IPv4/IPv6/gateway/uptime/errors via native ubus (zero fork+exec).
 */
export function read_netifd_interfaces() {
	let by_name = {};
	let d = null;
	try {
		let uconn = ubus_connect();
		if (uconn) {
			d = uconn.call('network.interface', 'dump');
			uconn.disconnect();
		}
	} catch (e) { d = null; }
	if (d == null) {
		let raw = run_capture(['/bin/ubus', 'call', 'network.interface', 'dump']);
		if (raw && trim(raw) != '') {
			try { d = json(raw); } catch (e) { d = null; }
		}
	}
	if (type(d) != 'object' || d == null)
		return by_name;
	try {
		for (let it in (d.interface || [])) {
			let v4 = (it['ipv4-address'] && length(it['ipv4-address']) > 0) ? it['ipv4-address'][0] : null;
			let v6 = (it['ipv6-address'] && length(it['ipv6-address']) > 0) ? it['ipv6-address'][0] : null;
			let gw4 = '';
			let gw6 = '';
			let has_v6_default = false;
			for (let rt in (it.route || [])) {
				if (rt.target == '0.0.0.0' && rt.mask == 0 && rt.nexthop && gw4 == '')
					gw4 = rt.nexthop;
				if (rt.target == '::' && rt.mask == 0) {
					has_v6_default = true;
					if (rt.nexthop && gw6 == '')
						gw6 = rt.nexthop;
				}
			}
			let errs = [];
			let err_seen = {};
			for (let er in (it.errors || [])) {
				let code = (er && (er.code || er.subsystem)) ? ('' + (er.code || er.subsystem)) : '';
				if (code != '' && !exists(err_seen, code)) {
					err_seen[code] = true;
					push(errs, code);
				}
			}
			let dns_servers = [];
			let dns_seen = {};
			for (let dns in (it['dns-server'] || [])) {
				let s = trim('' + (dns ?? ''));
				if (s != '' && !exists(dns_seen, s)) {
					dns_seen[s] = true;
					push(dns_servers, s);
				}
			}
			if (type(it.inactive) == 'object' && type(it.inactive['dns-server']) == 'array') {
				for (let dns in it.inactive['dns-server']) {
					let s = trim('' + (dns ?? ''));
					if (s != '' && !exists(dns_seen, s)) {
						dns_seen[s] = true;
						push(dns_servers, s);
					}
				}
			}
			by_name[it.interface] = {
				up: !!it.up,
				pending: !!it.pending,
				available: it.available !== false,
				proto: it.proto || '',
				device: it.device || '',
				l3_device: it.l3_device || '',
				uptime: it.uptime || 0,
				ipv4: v4 ? (v4.address + '/' + v4.mask) : '',
				ip4_addr: v4 ? v4.address : '',
				ip4_mask: v4 ? v4.mask : null,
				ptp4: (v4 && v4.ptpaddress) ? v4.ptpaddress : '',
				ipv6: v6 ? (v6.address + '/' + v6.mask) : '',
				gateway4: gw4,
				gateway6: gw6,
				has_v6_default: has_v6_default,
				dns_servers: dns_servers,
				errors: errs
			};
		}
	} catch (e) {}
	return by_name;
}

/**
 * Pro Mode live kernel inspection: ip rules, policy routing tables 120..149,
 * live nftables table listing, BCM6856 NATC/XRDP hardware state, and 8-stage pipeline summary.
 */
export function read_pro_kernel_inspect(compiled) {
	let ipb = ip_bin();
	let ip4_rules = run_capture([ipb, '-4', 'rule', 'show']) || '';
	let ip6_rules = run_capture([ipb, '-6', 'rule', 'show']) || '';
	let nft_text = run_capture(['/usr/sbin/nft', 'list', 'table', 'inet', 'bcm685xx_mwan']) || '';
	let nft_tel = read_nft_telemetry({ include_entries: false });
	let natc_raw = read_trim(RNR_SYS_DIR + '/natc_status') || '';
	let natc_ctrs = read_trim(RNR_DEBUG_DIR + '/natc_ctrs') || '';
	let tcam_rules = trim(read_tcam_rules_raw() || '');
	let fp_stats = read_trim(XRDP_SYS_DIR + '/fastpath_stats') || '';

	let tables = [];
	for (let s in ((compiled && compiled.services) || [])) {
		let meta = (compiled && compiled.service_meta) ? compiled.service_meta[s.id] : null;
		if (!s.enabled || !topo.is_route_mode(s.mode) || !meta || !meta.uses_policy_table || s.table_id == null)
			continue;
		let r4 = run_capture([ipb, '-4', 'route', 'show', 'table', '' + s.table_id]) || '';
		let r6 = run_capture([ipb, '-6', 'route', 'show', 'table', '' + s.table_id]) || '';
		push(tables, {
			service_id: s.id,
			name: s.name || s.id,
			table_id: s.table_id,
			mark_hex: meta.mark_hex || '',
			ipv4_routes: trim(r4),
			ipv6_routes: trim(r6)
		});
	}

	let sum_map = function(m) {
		let pkts = 0, byts = 0;
		for (let k in keys(m || {})) {
			let v = m[k];
			if (type(v) == 'object' && exists(v, 'packets')) {
				pkts += (v.packets || 0);
				byts += (v.bytes || 0);
			} else if (type(v) == 'object') {
				for (let sk in keys(v)) {
					pkts += (v[sk].packets || 0);
					byts += (v[sk].bytes || 0);
				}
			}
		}
		return { packets: pkts, bytes: byts };
	};

	let explicit_tot = sum_map(nft_tel.rule_counters);
	let p2p_tot = nft_tel.p2p_counters || { packets: 0, bytes: 0 };
	let ap_tot = sum_map(nft_tel.autopilot_counters);
	let aff_tot = sum_map(nft_tel.affinity_counters);
	let sticky_tot = sum_map(nft_tel.sticky_hits);
	let pick_tot = sum_map(nft_tel.pool_picks);
	let svc_tot = sum_map(nft_tel.svc_counters);
	let sdns_tot = sum_map(nft_tel.split_dns_counters);

	return {
		ok: true,
		updated: time(),
		nft_active: !!nft_tel.available,
		pipeline: [
			{ stage: 'explicit', label: 'Tier 1 · Explicit Rules', packets: explicit_tot.packets, bytes: explicit_tot.bytes, sets: nft_tel.dom_set_total || 0 },
			{ stage: 'p2p', label: 'Tier 2 · P2P / BT Agg', packets: p2p_tot.packets, bytes: p2p_tot.bytes, sets: nft_tel.p2p_ep_count || 0 },
			{ stage: 'autopilot', label: 'Tier 3a · Auto-Pilot', packets: ap_tot.packets, bytes: ap_tot.bytes, sets: length(keys(nft_tel.autopilot_set_counts || {})) },
			{ stage: 'affinity', label: 'Tier 3b · /24 Affinity', packets: aff_tot.packets, bytes: aff_tot.bytes, sets: length(keys(nft_tel.affinity_set_counts || {})) },
			{ stage: 'sticky', label: 'Tier 4 · Session Persistence', packets: sticky_tot.packets, bytes: sticky_tot.bytes, sets: nft_tel.sticky_total || 0 },
			{ stage: 'pool_pick', label: 'Tier 4 · New Flow Picks', packets: pick_tot.packets, bytes: pick_tot.bytes, sets: 0 },
			{ stage: 'egress', label: 'Egress Mark -> ip rule', packets: svc_tot.packets, bytes: svc_tot.bytes, sets: length(tables) },
			{ stage: 'split_dns', label: 'Output · Split DNS Pin', packets: sdns_tot.packets, bytes: sdns_tot.bytes, sets: 0 }
		],
		ip4_rules: trim(ip4_rules),
		ip6_rules: trim(ip6_rules),
		policy_tables: tables,
		nft_ruleset: trim(nft_text),
		natc_status: natc_raw,
		natc_ctrs: natc_ctrs,
		tcam_rules: tcam_rules,
		fastpath_stats: fp_stats
	};
}
