// SPDX-License-Identifier: GPL-2.0-or-later
// Core ucode library for Broadcom BCM685xx IPTV (validators, BCM6856 hardware parsers,
// interface classification, proxy/joiner argument builders, omcproxy/igmpproxy helpers,
// and batch M3U/TXT playlist conversion).
'use strict';

import { access, lsdir, readfile } from 'fs';

export const STATE_DIR           = '/var/run/bcm685xx-iptv';
export const MSD_STATE_DIR       = '/var/run/bcm685xx-iptv-msd';
export const MSD_STATUS_FILE     = MSD_STATE_DIR + '/status.json';
export const PLAYLIST_M3U_PATH   = STATE_DIR + '/playlist.m3u';
export const PLAYLIST_TXT_PATH   = STATE_DIR + '/playlist.txt';
export const PLAYLIST_MCAST_PATH = STATE_DIR + '/playlist-mcast.m3u';
export const PLAYLIST_MAX_BYTES  = 2 * 1024 * 1024;

export const SYS_RNR             = '/sys/kernel/bcm6856_rnr';
export const DBG_RNR             = '/sys/kernel/debug/bcm6856_rnr';
export const SYS_XRDP            = '/sys/kernel/bcm6856_xrdp';
export const SYS_PLAT            = '/sys/kernel/bcm6856_sys';
export const SYS_PON             = '/sys/kernel/bcm6856_pon';
export const OMCI_STATUS_PATH    = '/var/run/bcm6856-pon-omci.json';

export const VALID_MODES         = ['off', 'routed', 'bridge', 'single_wire'];
export const VALID_ENGINES       = ['bcm685xx-iptv-msd', 'rtp2httpd', 'msd_lite', 'udpxy'];

export const ENGINE_BINS = {
	'bcm685xx-iptv-msd': ['/usr/sbin/bcm685xx-iptv-msd', '/usr/bin/bcm685xx-iptv-msd'],
	'rtp2httpd': ['/usr/bin/rtp2httpd', '/usr/sbin/rtp2httpd'],
	'msd_lite': ['/usr/bin/msd_lite', '/usr/sbin/msd_lite'],
	'udpxy': ['/usr/bin/udpxy', '/usr/sbin/udpxy'],
	'omcproxy': ['/usr/sbin/omcproxy', '/usr/bin/omcproxy'],
	'igmpproxy': ['/usr/sbin/igmpproxy', '/usr/bin/igmpproxy'],
	'bcm685xx-iptv-m2u-joiner': ['/usr/sbin/bcm685xx-iptv-m2u-joiner', '/usr/bin/bcm685xx-iptv-m2u-joiner']
};

export const BCM6856_PORT_MAP = [
	{ port: 5, ifname: 'eth0', role: '2.5G HSGMII (YT8821C)' },
	{ port: 2, ifname: 'eth1', role: '1G EGPHY' },
	{ port: 1, ifname: 'eth2', role: '1G EGPHY' },
	{ port: 0, ifname: 'eth3', role: '1G EGPHY' }
];

export const PORT_TO_IFACE = {
	'0': 'eth3',
	'1': 'eth2',
	'2': 'eth1',
	'5': 'eth0',
	'6': 'pon0'
};

export function clamp_int(v, lo, hi, def) {
	if (v == null || v == '' || !match('' + v, /^-?[0-9]+$/))
		return def;
	let n = int(v);
	if (n < lo) return lo;
	if (n > hi) return hi;
	return n;
}

export function valid_ifname(s) {
	if (s == null || s == '')
		return false;
	let str = '' + s;
	if (index(str, '..') >= 0)
		return false;
	return match(str, /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/) != null;
}

export function has_ctrl_char(s) {
	if (type(s) != 'string')
		return false;
	for (let i = 0; i < length(s); i++) {
		let c = ord(s, i);
		if (c < 32 || c == 127)
			return true;
	}
	return false;
}

export function valid_vendorid(s) {
	if (type(s) != 'string' || length(s) < 1 || length(s) > 128 || has_ctrl_char(s))
		return false;
	return match(s, /^[]A-Za-z0-9 ._:@\/+=,()[-]{1,128}$/) != null;
}

export function valid_clientid_hex(s) {
	if (type(s) != 'string' || length(s) < 2 || length(s) > 128)
		return false;
	return match(s, /^([0-9a-fA-F]{2}){1,64}$/) != null;
}

export function valid_vid(val) {
	let s = trim('' + (val ?? ''));
	if (!match(s, /^[0-9]+$/))
		return null;
	let n = int(s);
	return (n >= 1 && n <= 4094) ? n : null;
}

export function valid_ipv4(s) {
	if (s == null)
		return false;
	let m = match(trim('' + s), /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/);
	if (!m)
		return false;
	for (let i = 1; i <= 4; i++) {
		if (length(m[i]) > 1 && substr(m[i], 0, 1) == '0')
			return false;
		let v = int(m[i]);
		if (v < 0 || v > 255)
			return false;
	}
	return true;
}

export function valid_ip_port(s) {
	if (s == null)
		return false;
	let m = match(trim('' + s), /^([0-9.]+):([0-9]{1,5})$/);
	if (!m || !valid_ipv4(m[1]))
		return false;
	let p = int(m[2]);
	return p >= 1 && p <= 65535;
}

export function valid_mac(s) {
	if (s == null)
		return false;
	let m = lc(trim('' + s));
	if (!match(m, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
		return false;
	return m != '00:00:00:00:00:00';
}

export function valid_token(s) {
	return s != null && s != '' && match('' + s, /^[A-Za-z0-9._-]{1,64}$/) != null;
}

export function valid_mcast_ipv4(s) {
	if (!valid_ipv4(s))
		return false;
	let parts = split(trim('' + s), '.');
	let a = int(parts[0]), b = int(parts[1]), c = int(parts[2]);
	if (a < 224 || a > 239)
		return false;
	if (a == 224 && b == 0 && c == 0)
		return false;
	return true;
}

export function parse_kv(text) {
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

function parse_num(s) {
	if (s == null)
		return 0;
	let str = trim('' + s);
	if (match(str, /^0[xX][0-9a-fA-F]+$/))
		return hex(str);
	return int(str) || 0;
}

/**
 * Classify Broadcom BCM6856 physical & bridge interfaces:
 *  - WAN / PON optical uplink: pon0 (and eth0 2.5G YT8821C HSGMII)
 *  - LAN Ethernet ports: eth0..eth3 (or lan1..lan8 on DSA-renamed setups)
 *  - Bridges: br-lan, br-iptv, br-pb_*
 */
export function classify_bcm_ifaces(dev_names, info_map) {
	let pon = [];
	let wan_candidates = [];
	let lan_ports = [];
	let bridges = [];
	let all = [];
	let info = info_map || {};

	for (let raw_name in sort(dev_names || [])) {
		let name = trim('' + raw_name);
		if (name == '' || name == 'lo')
			continue;
		let meta = info[name] || {};
		let entry = {
			name: name,
			carrier: !!meta.carrier,
			operstate: meta.operstate || 'unknown',
			speed_mbps: meta.speed_mbps ?? null,
			role: 'other'
		};

		if (match(name, /^pon[0-9]+$/)) {
			entry.role = 'pon_wan';
			push(pon, entry);
			push(wan_candidates, entry);
			push(all, entry);
		} else if (match(name, /^eth[0-7]$/)) {
			entry.role = (name == 'eth0') ? 'eth_2g5' : 'eth_lan';
			if (name == 'eth0')
				push(wan_candidates, entry);
			push(lan_ports, entry);
			push(all, entry);
		} else if (match(name, /^lan[1-8]$/)) {
			entry.role = 'dsa_lan';
			push(lan_ports, entry);
			push(all, entry);
		} else if (match(name, /^br-/)) {
			entry.role = 'bridge';
			push(bridges, entry);
			push(all, entry);
		}
	}

	return {
		pon: pon,
		wan_candidates: wan_candidates,
		lan_ports: lan_ports,
		bridges: bridges,
		all: all,
		default_uplink: length(pon) > 0 ? pon[0].name : 'eth0'
	};
}

export function detect_bcm_ifaces() {
	let dirs = lsdir('/sys/class/net') || [];
	let info = {};
	for (let name in dirs) {
		if (!match(name, /^(pon[0-9]+|eth[0-7]|lan[1-8]|br-)/))
			continue;
		let base = '/sys/class/net/' + name;
		let op = readfile(base + '/operstate');
		let car = readfile(base + '/carrier');
		let spd = readfile(base + '/speed');
		let spd_t = spd != null ? trim(spd) : null;
		info[name] = {
			operstate: op != null ? trim(op) : 'unknown',
			carrier: car != null && trim(car) == '1',
			speed_mbps: (spd_t != null && match(spd_t, /^[0-9]+$/)) ? int(spd_t) : null
		};
	}
	return classify_bcm_ifaces(dirs, info);
}

/**
 * Parse /sys/kernel/bcm6856_rnr/cores_detail into normalized Runner core objects.
 */
export function parse_cores_detail_raw(raw) {
	let cores = [];
	if (!raw || match(trim(raw), /^mapped=0/))
		return cores;
	for (let line in split(raw, /\n/)) {
		let m = match(trim(line), /^core([0-9]+)\s+(.*)$/);
		if (!m)
			continue;
		let kv = parse_kv(m[2]);
		let id = int(m[1]);
		let en = int(kv.en ?? 0) == 1;
		let powered = kv.powered != null ? (int(kv.powered) == 1) : en;
		let hw_cyc = int(kv.prof_cyc ?? 0);
		let util_pct = (en && hw_cyc > 0 && kv.hw_util_pm != null)
			? (int(kv.hw_util_pm) / 10.0)
			: (en && kv.util_pm != null ? (int(kv.util_pm) / 10.0) : 0.0);
		push(cores, {
			id: id,
			present: kv.present != null ? (int(kv.present) == 1) : true,
			powered: powered,
			online: en,
			clock_on: powered && en,
			role: kv.role || (id == 0 ? 'core0' : 'idle'),
			role_id: int(kv.role_id ?? 0),
			pkts: int(kv.pkts ?? kv.hb ?? 0),
			heartbeat: int(kv.hb ?? kv.pkts ?? 0),
			ops: int(kv.ops ?? 0),
			faults: int(kv.faults ?? 0),
			util_pct: util_pct,
			pc: kv.pc || '0x0000',
			stalls: int(kv.stalls ?? 0)
		});
	}
	return cores;
}

/**
 * Parse /sys/kernel/bcm6856_rnr/m2u_status (Runner Core 6 m2u_tunnel telemetry).
 */
export function parse_m2u_status_raw(raw) {
	if (!raw)
		return { ok: true, active: false };
	let kv = parse_kv(raw);
	if (int(kv.active ?? 0) != 1)
		return { ok: true, active: false };
	return {
		ok: true,
		active: true,
		pkts: int(kv.pkts ?? 0),
		ops: int(kv.ops ?? 0),
		mcast_v4: int(kv.mcast_v4 ?? 0),
		m2u_replicas: int(kv.m2u_replicas ?? 0),
		igmp: int(kv.igmp ?? 0),
		vxlan: int(kv.vxlan ?? 0),
		gre: int(kv.gre ?? 0),
		mapt_6in4: int(kv.mapt_6in4 ?? 0),
		mcast_v6: int(kv.mcast_v6 ?? 0),
		last_vni: int(kv.last_vni ?? 0),
		bytes: int(kv.bytes ?? 0),
		subs: int(kv.subs ?? 0),
		last_grp: kv.last_grp || '0.0.0.0',
		last_proto: int(kv.last_proto ?? 0),
		last_port: int(kv.last_port ?? 0)
	};
}

/**
 * Parse /sys/kernel/bcm6856_rnr/natc_status.
 */
export function parse_natc_status_raw(raw) {
	if (!raw)
		return { mapped: false, enabled: false, active_flows: 0 };
	let kv = parse_kv(raw);
	let mask = parse_num(kv.ft_bound_mask ?? '0x0');
	let bound_ifaces = [];
	for (let p in [6, 5, 2, 1, 0]) {
		if (mask & (1 << p))
			push(bound_ifaces, PORT_TO_IFACE['' + p]);
	}
	return {
		mapped: int(kv.mapped ?? 0) == 1,
		enabled: int(kv.enabled ?? 0) == 1,
		hw_en: int(kv.hw_en ?? 0) == 1,
		ddr_en: int(kv.ddr_en ?? 0) == 1,
		tables_ready: int(kv.tables_ready ?? 0) == 1,
		ft_bindings: int(kv.ft_bindings ?? 0),
		ft_bound_mask: sprintf('0x%x', mask),
		ft_interfaces: bound_ifaces,
		active_flows: int(kv.active_flows ?? 0),
		active_v4: int(kv.active_v4 ?? 0),
		active_v6: int(kv.active_v6 ?? 0),
		added: int(kv.added ?? 0),
		deleted: int(kv.deleted ?? 0),
		errors: int(kv.errors ?? 0),
		bypassed_proxy: int(kv.bypassed_proxy ?? 0)
	};
}

/**
 * Parse /sys/kernel/debug/bcm6856_rnr/natc_ctrs directly (zero fork).
 */
export function parse_natc_ctrs_raw(raw) {
	let out = { tbl0_hits: 0, tbl0_miss: 0, tbl1_hits: 0 };
	if (!raw || raw == '')
		return out;
	for (let line in split(raw, '\n')) {
		let cols = split(trim(line), /[ \t]+/);
		if (length(cols) < 3 || !match(cols[0], /^[0-9]+$/))
			continue;
		let tbl = int(cols[0]);
		if (tbl == 0) {
			out.tbl0_hits = int(cols[1]);
			out.tbl0_miss = int(cols[2]);
		} else if (tbl == 1) {
			out.tbl1_hits = int(cols[1]);
		}
	}
	return out;
}

/**
 * Parse /sys/kernel/bcm6856_xrdp/fastpath_stats directly (zero fork).
 */
export function parse_fastpath_stats_raw(raw, avail) {
	let is_avail = avail != null ? !!avail : (raw != null && trim(raw) != '');
	let kv = parse_kv(raw);
	return {
		available: is_avail,
		hits: int(kv.hits ?? 0),
		v6_hits: int(kv.v6_hits ?? 0),
		vlan: int(kv.vlan ?? 0),
		pppoe: int(kv.pppoe ?? 0)
	};
}

/**
 * Parse header line of /sys/kernel/bcm6856_rnr/fdb_table directly (zero row parsing/sorting).
 */
export function parse_fdb_header_raw(raw) {
	if (!raw || raw == '')
		return { ok: true, active: false };
	let nl = index(raw, '\n');
	let first = nl >= 0 ? substr(raw, 0, nl) : raw;
	let hdr = parse_kv(first);
	if (int(hdr.active ?? 0) != 1)
		return { ok: true, active: false };
	return {
		ok: true,
		active: true,
		hits: int(hdr.hits ?? 0),
		learned: int(hdr.learned ?? 0),
		moves: int(hdr.moves ?? 0),
		cam_used: int(hdr.cam_used ?? 0)
	};
}

/**
 * Parse /sys/kernel/bcm6856_pon/{status,optical,active_mode} + omci JSON directly (zero fork).
 */
export function parse_pon_hints_raw(status_raw, optical_raw, active_mode_raw, omci_raw, drv_loaded) {
	let st_kv = parse_kv(status_raw);
	let opt_kv = parse_kv(optical_raw);
	let am = active_mode_raw != null ? trim('' + active_mode_raw) : '';
	let active_mode = (am != '' && am != 'none') ? am : ('' + (st_kv.active_mode || 'none'));
	let onu_state = '' + (st_kv.onu_state || st_kv.state || (drv_loaded ? 'O1' : 'unknown'));
	let los = st_kv.los != null ? (int(st_kv.los) == 1)
		: (opt_kv.los != null ? (int(opt_kv.los) == 1) : (opt_kv.rx_los != null ? (int(opt_kv.rx_los) == 1) : true));
	let o7 = st_kv.o7_emergency_stop != null ? (int(st_kv.o7_emergency_stop) == 1) : (uc(onu_state) == 'O7');
	let link_up = st_kv.link_up != null
		? (int(st_kv.link_up) == 1 || st_kv.link_up == 'true')
		: (!los && !o7 && (onu_state == 'O5' || onu_state == 'E3'));

	let rx_dbm = null;
	if (opt_kv.rx_power_mdbm != null) {
		let s = trim('' + opt_kv.rx_power_mdbm);
		if (match(s, /^-?[0-9]+$/)) {
			let mdbm = int(s);
			if (mdbm > -99000) {
				let sign = mdbm < 0 ? -1.0 : 1.0;
				let a = mdbm < 0 ? -mdbm : mdbm;
				rx_dbm = sign * int(a / 10.0 + 0.5) / 100.0;
			}
		}
	}

	let mcast_vlans = [];
	if (omci_raw && trim(omci_raw) != '') {
		try {
			let omci = json(omci_raw);
			if (type(omci) == 'object' && type(omci.mcast_vlans) == 'array')
				mcast_vlans = omci.mcast_vlans;
		} catch (e) {}
	}

	return {
		available: !!drv_loaded,
		link_up: !!drv_loaded && link_up,
		onu_state: drv_loaded ? onu_state : 'unknown',
		active_mode: drv_loaded ? active_mode : 'none',
		rx_power_dbm: drv_loaded ? rx_dbm : null,
		mcast_vlans: mcast_vlans
	};
}

/**
 * Build a validated sysfs command string for /sys/kernel/bcm6856_rnr/m2u_status
 * (consumed by bcm6856.rnr.set_m2u_ctrl).
 */
export function build_m2u_sub_cmd(action, port, ip, mac) {
	let act = lc(trim('' + (action ?? '')));
	if (act == 'clear')
		return { ok: true, cmd: 'clear' };
	if (act != 'add')
		return { ok: false, error: 'action must be add or clear' };
	let pid = clamp_int(port, -1, 6, -1);
	if (pid < 0 || pid > 5)
		return { ok: false, error: 'port must be between 0 and 5 (5=eth0, 2=eth1, 1=eth2, 0=eth3)' };
	let sip = trim('' + (ip ?? ''));
	if (!valid_ipv4(sip))
		return { ok: false, error: 'invalid subscriber IPv4 address' };
	let smac = lc(trim('' + (mac ?? '')));
	if (!valid_mac(smac))
		return { ok: false, error: 'invalid subscriber MAC address' };
	return { ok: true, cmd: sprintf('add %d %s %s', pid, sip, smac) };
}

export function parse_lease_and_opt121_raw(lease_raw, opt121_raw) {
	let lease = null;
	if (lease_raw != null && trim(lease_raw) != '') {
		lease = {};
		for (let line in split(lease_raw, '\n')) {
			let eq = index(line, '=');
			if (eq > 0)
				lease[substr(line, 0, eq)] = trim(substr(line, eq + 1));
		}
	}
	let routes = [];
	if (opt121_raw != null && trim(opt121_raw) != '') {
		for (let line in split(opt121_raw, '\n')) {
			let p = split(trim(line), /[ \t]+/);
			if (length(p) >= 2 && p[0] != '')
				push(routes, { dest: p[0], gw: p[1] });
		}
	}
	return { lease: lease, routes: routes };
}

export function parse_msd_status_raw(raw) {
	if (!raw || trim(raw) == '')
		return null;
	try {
		let obj = json(raw);
		return type(obj) == 'object' ? obj : null;
	} catch (e) {
		return null;
	}
}

export function build_msd_lite_conf(bind_ip, port, mcast_if, ring_kb, precache_kb, rcvbuf_kb, max_cli, rejoin_sec) {
	return '<?xml version="1.0" encoding="utf-8"?>\n' +
		'<msd>\n' +
		'  <log><level>4</level></log>\n' +
		'  <threadPool><threadsCountMax>2</threadsCountMax></threadPool>\n' +
		'  <HTTP>\n' +
		'    <bindList><bind><address>' + bind_ip + ':' + port + '</address></bind></bindList>\n' +
		'    <hostnameList><hostname><name>*</name></hostname></hostnameList>\n' +
		'  </HTTP>\n' +
		'  <hubProfileList><hubProfile>\n' +
		'    <fDropSlowClients>yes</fDropSlowClients>\n' +
		'    <fSocketHalfClosed>no</fSocketHalfClosed>\n' +
		'    <fSocketTCPNoDelay>yes</fSocketTCPNoDelay>\n' +
		'    <precache>' + precache_kb + '</precache>\n' +
		'    <ringBufSize>' + ring_kb + '</ringBufSize>\n' +
		'    <sndBufSize>' + rcvbuf_kb + '</sndBufSize>\n' +
		'    <rcvBufSize>' + rcvbuf_kb + '</rcvBufSize>\n' +
		'    <rcvTimeout>5</rcvTimeout>\n' +
		'    <rejoinTime>' + rejoin_sec + '</rejoinTime>\n' +
		(mcast_if != '' ? '    <ifName>' + mcast_if + '</ifName>\n' : '') +
		'    <clientsMax>' + max_cli + '</clientsMax>\n' +
		'  </hubProfile></hubProfileList>\n' +
		'</msd>\n';
}

export function build_proxy_args(eng, bin, msd, devs, conf_path) {
	if (!bin)
		return [];
	let bind_ip = valid_ipv4(msd.bind_ip) ? trim('' + msd.bind_ip) : '0.0.0.0';
	let port = '' + clamp_int(msd.port, 1024, 65535, 4088);
	let ring_kb = clamp_int(msd.ring_kb, 256, 32768, 2048);
	let precache_kb = clamp_int(msd.precache_kb, 0, 8192, 512);
	let rcvbuf_kb = clamp_int(msd.rcvbuf_kb, 128, 16384, 1024);
	let max_cli = clamp_int(msd.max_clients, 1, 128, 32);
	let rejoin_sec = clamp_int(msd.rejoin_sec, 0, 3600, 60);
	let fcc_timeout = clamp_int(msd.fcc_timeout_ms, 1000, 15000, 4000);
	let d = devs || {};
	let mcast = d.mcast || '';
	let igmp = d.igmp || '';
	let ucast = d.ucast || '';

	if (eng == 'bcm685xx-iptv-msd') {
		let args = [bin, '-b', bind_ip, '-p', port,
			'-R', '' + ring_kb, '-P', '' + precache_kb, '-B', '' + rcvbuf_kb,
			'-c', '' + max_cli, '-j', '' + rejoin_sec, '-T', '' + fcc_timeout,
			'-s', MSD_STATUS_FILE];
		if (mcast != '') { push(args, '-m'); push(args, mcast); }
		if (igmp != '' && igmp != mcast) { push(args, '-g'); push(args, igmp); }
		if (ucast != '') { push(args, '-u'); push(args, ucast); }
		if ((msd.drop_slow ?? '1') == '1' || msd.drop_slow === true) push(args, '-D');
		if ((msd.fcc_enabled ?? '1') != '1' && msd.fcc_enabled !== true) push(args, '-N');
		if (msd.fcc_addr && valid_ip_port(msd.fcc_addr)) { push(args, '-F'); push(args, trim('' + msd.fcc_addr)); }
		if ((msd.rtsp_enabled ?? '1') != '1' && msd.rtsp_enabled !== true) push(args, '-X');
		if (msd.rtsp_ua && match('' + msd.rtsp_ua, /^[A-Za-z0-9._\/-]+$/)) { push(args, '-U'); push(args, '' + msd.rtsp_ua); }
		if (msd.token && valid_token(msd.token)) { push(args, '-k'); push(args, '' + msd.token); }
		return args;
	}
	if (eng == 'rtp2httpd') {
		let args = [bin, '-l', bind_ip + ':' + port, '-c', '' + max_cli, '-B', '' + (rcvbuf_kb * 1024)];
		if (ucast != '') { push(args, '-i'); push(args, ucast); }
		if (mcast != '' && mcast != ucast) { push(args, '-m'); push(args, mcast); }
		if (msd.token && valid_token(msd.token)) { push(args, '-T'); push(args, '' + msd.token); }
		return args;
	}
	if (eng == 'msd_lite') {
		return conf_path ? [bin, '-c', conf_path] : [];
	}
	if (eng == 'udpxy') {
		let args = [bin, '-T', '-a', bind_ip, '-p', port, '-c', '' + max_cli, '-B', '' + (rcvbuf_kb * 1024)];
		if (mcast != '') { push(args, '-m'); push(args, mcast); }
		return args;
	}
	return [];
}

export function build_joiner_args(m2u, devs) {
	if (!m2u)
		return null;
	let d = devs || {};
	let ifn = (m2u.ifname && valid_ifname(m2u.ifname))
		? trim('' + m2u.ifname)
		: (d.mcast != '' && d.mcast != null ? d.mcast : (d.ucast || ''));
	let grps = m2u.groups;
	if (!ifn || !grps)
		return null;
	if (type(grps) == 'string')
		grps = split(trim(grps), /[\s,;]+/);
	if (type(grps) != 'array')
		return null;
	let valid = [];
	let seen = {};
	for (let grp in grps) {
		let s = trim('' + grp);
		if (valid_mcast_ipv4(s) && !(s in seen) && length(valid) < 32) {
			seen[s] = true;
			push(valid, s);
		}
	}
	if (length(valid) == 0)
		return null;
	return {
		ifname: ifn,
		rejoin_sec: clamp_int(m2u.rejoin_sec, 0, 3600, 60),
		groups: valid
	};
}

/**
 * Detect OpenWrt stock omcproxy placeholder sections (anonymous wan/wan6 -> lan).
 */
export function is_stock_omcproxy_section(sec) {
	if (type(sec) != 'object' || sec == null)
		return false;
	if (!sec['.anonymous'])
		return false;
	if (sec.scope != 'global')
		return false;
	if (sec.uplink != 'wan' && sec.uplink != 'wan6')
		return false;
	let dl = type(sec.downlink) == 'array' ? sec.downlink : (sec.downlink ? [sec.downlink] : []);
	if (length(dl) != 1 || dl[0] != 'lan')
		return false;
	for (let k in keys(sec)) {
		if (substr(k, 0, 1) == '.')
			continue;
		if (k != 'scope' && k != 'uplink' && k != 'downlink')
			return false;
	}
	return true;
}

export function prune_stock_omcproxy(u) {
	let removed = 0;
	let remaining = 0;
	let to_del = [];
	u.foreach('omcproxy', 'proxy', function(s) {
		if (is_stock_omcproxy_section(s))
			push(to_del, s['.name']);
		else
			remaining++;
	});
	for (let name in to_del) {
		u.delete('omcproxy', name);
		removed++;
	}
	return { removed: removed, remaining: remaining };
}

/**
 * Build proxy HTTP URL for a single multicast channel.
 */
export function build_proxy_url(host, port, proto, ip, udp_port, engine, token, fcc) {
	let prefix = (engine == 'msd_lite') ? 'udp' : (proto == 'udp' ? 'udp' : 'rtp');
	let safe_ip = trim('' + (ip || '239.45.3.209'));
	let safe_port = trim('' + (udp_port || '5140'));
	let q = [];
	if (fcc && trim('' + fcc) != '' && (engine == 'bcm685xx-iptv-msd' || engine == 'rtp2httpd'))
		push(q, 'fcc=' + trim('' + fcc));
	if (token && trim('' + token) != '' && engine != 'msd_lite' && engine != 'udpxy')
		push(q, (engine == 'rtp2httpd' ? 'r2h-token=' : 'token=') + trim('' + token));
	return 'http://' + (host || '192.168.1.1') + ':' + (port || 4088) + '/' + prefix + '/' + safe_ip + ':' + safe_port +
		(length(q) ? ('?' + join('&', q)) : '');
}

/**
 * Batch convert M3U / TXT multicast playlist into HTTP unicast M3U + TXT + raw multicast M3U.
 */
export function convert_playlist(raw_text, opts) {
	let o = opts || {};
	let host = o.host || '192.168.1.1';
	let port = o.port || 4088;
	let engine = o.engine || 'bcm685xx-iptv-msd';
	let route_mode = o.route_mode || 'rtp';
	let fcc = trim('' + (o.fcc ?? ''));
	let token = trim('' + (o.token ?? ''));
	let norm = replace(replace('' + (raw_text ?? ''), /\r\n/g, '\n'), /\r/g, '\n');

	let m3u_out = ['#EXTM3U'];
	let mcast_out = ['#EXTM3U'];
	let txt_out = [];
	let converted = 0;
	let pending_title = '';
	let pending_extinf = '';

	for (let raw_line in split(norm, '\n')) {
		let line = trim(raw_line);
		if (line == '' || substr(line, 0, 7) == '#EXTM3U')
			continue;
		if (substr(line, 0, 8) == '#EXTINF:') {
			pending_extinf = line;
			let comma = rindex(line, ',');
			pending_title = comma >= 0 ? trim(substr(line, comma + 1)) : 'Channel';
			continue;
		}
		if (substr(line, 0, 1) == '#')
			continue;

		let name = pending_title;
		let url = line;
		let cidx = index(line, ',');
		let sidx = index(line, '://');
		if (cidx > 0 && sidx > cidx) {
			name = trim(substr(line, 0, cidx));
			url = trim(substr(line, cidx + 1));
		}

		let m = match(url, /^(rtp|udp):\/\/@?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):([0-9]{1,5})(\?.*)?$/i);
		if (m && valid_mcast_ipv4(m[2])) {
			let http_url = build_proxy_url(host, port, route_mode, m[2], m[3], engine, token, fcc);
			let ch_name = name != '' ? name : (m[2] + ':' + m[3]);
			let ext = pending_extinf != '' ? pending_extinf : ('#EXTINF:-1,' + ch_name);
			push(m3u_out, ext);
			push(m3u_out, http_url);
			push(mcast_out, ext);
			push(mcast_out, url);
			push(txt_out, ch_name + ',' + http_url);
			converted++;
		} else {
			if (pending_extinf != '')
				push(m3u_out, pending_extinf);
			push(m3u_out, url);
			if (name != '')
				push(txt_out, name + ',' + url);
		}
		pending_extinf = '';
		pending_title = '';
	}

	return {
		count: converted,
		m3u: join('\n', m3u_out) + '\n',
		txt: length(txt_out) ? (join('\n', txt_out) + '\n') : '',
		mcast_m3u: join('\n', mcast_out) + '\n'
	};
}

/**
 * Scan /proc to check which IPTV daemon binaries are running.
 * Uses /proc/<pid>/cmdline argv[0] basename first so long names sharing a 15-char
 * comm prefix (e.g. bcm685xx-iptv-msd vs bcm685xx-iptv-m2u-joiner) never collide.
 */
export function scan_running_procs(names) {
	let want = {};
	for (let n in (names || []))
		want[n] = false;
	let dirs = lsdir('/proc') || [];
	for (let d in dirs) {
		if (!match(d, /^[0-9]+$/))
			continue;
		let cmdraw = readfile('/proc/' + d + '/cmdline');
		if (cmdraw && length(cmdraw) > 0) {
			let nul = index(cmdraw, '\x00');
			let arg0 = nul >= 0 ? substr(cmdraw, 0, nul) : cmdraw;
			let parts = split(arg0, '/');
			let base = length(parts) ? parts[length(parts) - 1] : arg0;
			if (base in want) {
				want[base] = true;
				continue;
			}
		}
		let comm = trim(readfile('/proc/' + d + '/comm') ?? '');
		if (comm != '' && length(comm) < 15 && (comm in want))
			want[comm] = true;
	}
	return want;
}

export function find_bin(name) {
	let paths = ENGINE_BINS[name] || [];
	for (let p in paths)
		if (access(p, 'x'))
			return p;
	return null;
}
