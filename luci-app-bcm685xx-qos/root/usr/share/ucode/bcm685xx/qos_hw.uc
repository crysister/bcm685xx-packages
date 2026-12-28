// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';

import { lsdir, readfile, readlink, stat } from 'fs';

export const HOSTPOL_MAX_ENTRIES = 128;
export const HOSTPOL_MAX_VMETERS = 128;
export const HOSTPOL_RATE_MAX_KBPS = 32767999;
export const HOST_BLOCK_MAX_ENTRIES = 64;

export const TBF_MIN_BURST = 16384;
export const TBF_MAX_BURST = 1048320;
export const TBF_DEFAULT_BURST = 65536;
export const INGRESS_MIN_BURST = 4096;
export const VOQ_COUNT = 8;
export const COS_MAX = 7;
export const QOS_POL_BURST_MAX = 4095;
export const FLOW_SLOTS_MAX = 160;
export const GROUP_SLOTS_MAX = 64;

export const DOS_DEFAULT_ICMP_TH = 1000;
export const DOS_DEFAULT_FIN_TH = 2000;
export const DOS_DEFAULT_SYN_TH = 2000;

export const NFT_INCLUDE_PATH = '/etc/nftables.d/90-bcm685xx-qos.nft';
export const APP_CATALOG_PATH = '/usr/share/bcm685xx-qos/app_signatures.json';
export const APP_CATALOG_CUSTOM_PATH = '/etc/bcm685xx-qos/app_signatures.json';
export const APP_CATALOG_MAX_APPS = 16384;

export const DEFAULT_APP_CATEGORIES = [
	{ id: 'mobile_game', name: 'Mobile Games', default_cos: 6, desc: 'Honor of Kings, Peacekeeper Elite, Genshin Impact, TFT Mobile, etc.', count: 0 },
	{ id: 'pc_game', name: 'PC Games', default_cos: 6, desc: 'League of Legends, Steam, WeGame, DNF, World of Warcraft, etc.', count: 0 },
	{ id: 'voice_meeting', name: 'Meetings & Voice', default_cos: 6, desc: 'Tencent Meeting, WeChat/QQ/DingTalk/WeCom voice & video calls', count: 0 },
	{ id: 'remote_desk', name: 'Remote Desktop', default_cos: 5, desc: 'Sunlogin, TeamViewer, Microsoft Remote Desktop', count: 0 },
	{ id: 'education', name: 'Online Education', default_cos: 5, desc: 'Online classroom and live course platforms', count: 0 },
	{ id: 'im_chat', name: 'Messaging', default_cos: 5, desc: 'WeChat, QQ, TIM, DingTalk messaging', count: 0 },
	{ id: 'video_live', name: 'Video & Live', default_cos: 4, desc: 'Video streaming and live broadcast platforms', count: 0 },
	{ id: 'finance', name: 'Finance & Banking', default_cos: 5, desc: 'Stock quotes, trading, and banking payments', count: 0 },
	{ id: 'download_bulk', name: 'Downloads & Cloud (Low)', default_cos: 0, desc: 'Xunlei, app stores, bulk downloads, and cloud drives (deprioritized)', count: 0 },
	{ id: 'custom', name: 'Custom Apps', default_cos: 5, desc: 'User-defined or batch-imported app signatures', count: 0 }
];

export function app_catalog_custom_path() {
	return getenv('BCM685XX_APP_CATALOG_CUSTOM') || APP_CATALOG_CUSTOM_PATH;
};

export const DSCP_MAP = {
	cs0: 0, df: 0, le: 1,
	cs1: 8, af11: 10, af12: 12, af13: 14,
	cs2: 16, af21: 18, af22: 20, af23: 22,
	cs3: 24, af31: 26, af32: 28, af33: 30,
	cs4: 32, af41: 34, af42: 36, af43: 38,
	cs5: 40, va: 44, nqb: 45, ef: 46,
	cs6: 48, cs7: 56
};

const NETDEV_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$/;
const MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;
const IPV4_PART_RE = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(\/([0-9]{1,2}))?$/;
const IPV6_PART_RE = /^([0-9a-fA-F:]+)(\/([0-9]{1,3}))?$/;
const DOMAIN_CHARS_RE = /^[a-z0-9.-]+$/;

export function te_dir() {
	return getenv('BCM685XX_TE_DEBUGFS') || '/sys/kernel/debug/bcm685xx_te';
};

export function te_file(name) {
	return te_dir() + '/' + name;
};

export function sys_net_dir() {
	return getenv('BCM685XX_SYS_NET') || '/sys/class/net';
};

export function is_truthy(v) {
	return v === true || v === 1 || v === '1' || v === 'true' || v === 'on' || v === 'yes';
};

export function parse_uint(v, min_val, max_val) {
	if (v == null)
		return null;
	let s = trim('' + v);
	if (!match(s, /^[0-9]+$/))
		return null;
	let n = +s;
	if (min_val != null && n < min_val)
		return null;
	if (max_val != null && n > max_val)
		return null;
	return n;
};

/**
 * Normalize a unicast MAC address to lowercase xx:xx:xx:xx:xx:xx.
 * Rejects all-zero, broadcast, and multicast addresses.
 */
export function normalize_mac(v) {
	if (v == null)
		return null;
	let s = lc(trim('' + v));
	if (!match(s, MAC_RE))
		return null;
	if (s == '00:00:00:00:00:00' || s == 'ff:ff:ff:ff:ff:ff')
		return null;
	let first_byte = hex(substr(s, 0, 2));
	if (first_byte & 1)
		return null;
	return s;
};

export function valid_netdev_name(name) {
	if (name == null)
		return false;
	let s = '' + name;
	if (s == 'lo' || index(s, '..') >= 0)
		return false;
	return match(s, NETDEV_RE) != null;
};

export function discover_ni_ports() {
	let ports = [];
	let seen = {};
	let base = sys_net_dir();
	let entries = lsdir(base) || [];
	let order_score = (n) => {
		if (n == 'eth0') return 10;
		if (n == 'eth1') return 11;
		if (n == 'eth2') return 12;
		if (n == 'eth3') return 13;
		if (n == 'eth4') return 14;
		if (n == 'eth5') return 15;
		if (n == 'wan') return 20;
		if (match(n, /^lan[0-9]+$/)) return 30 + (+substr(n, 3));
		if (n == 'pon0') return 40;
		if (n == 'pppoe-wan') return 50;
		return 100;
	};
	for (let name in entries) {
		if (!valid_netdev_name(name))
			continue;
		if (!match(name, /^(eth[0-5]|lan[1-4]|wan|pon0|pppoe-wan)$/))
			continue;
		if (exists(seen, name))
			continue;
		seen[name] = true;
		push(ports, name);
	}
	sort(ports, (a, b) => {
		let sa = order_score(a), sb = order_score(b);
		return sa != sb ? (sa - sb) : (a < b ? -1 : (a > b ? 1 : 0));
	});
	return ports;
};

/**
 * Canonicalize an IPv4/IPv6 literal string (compressing %pI6 to RFC 5952 lowercase form).
 */
export function canon_ip(ip) {
	if (ip == null)
		return '';
	let s = lc(trim('' + ip));
	if (s == '' || index(s, ':') < 0)
		return s;
	let a = iptoarr(s);
	return a ? lc(arrtoip(a)) : s;
};

/**
 * Validate IPv4 or IPv6 address/CIDR literal. Returns { family: 'ip'|'ip6', value: str } or null.
 */
export function normalize_ip(v) {
	if (v == null)
		return null;
	let s = trim('' + v);
	if (s == '')
		return null;
	let m4 = match(s, IPV4_PART_RE);
	if (m4 != null) {
		for (let i = 1; i <= 4; i++) {
			if (+m4[i] > 255)
				return null;
		}
		if (m4[6] != null && +m4[6] > 32)
			return null;
		return { family: 'ip', value: s };
	}
	let m6 = match(s, IPV6_PART_RE);
	if (m6 != null && index(m6[1], ':') >= 0 && index(m6[1], ':::') < 0) {
		let colons = split(m6[1], '::');
		if (length(colons) > 2)
			return null;
		let groups = 0;
		for (let half in colons) {
			if (half == '')
				continue;
			let parts = split(half, ':');
			for (let g in parts) {
				if (!match(g, /^[0-9a-fA-F]{1,4}$/))
					return null;
			}
			groups += length(parts);
		}
		if (length(colons) == 1 && groups != 8)
			return null;
		if (length(colons) == 2 && groups > 7)
			return null;
		if (m6[3] != null && +m6[3] > 128)
			return null;
		return { family: 'ip6', value: lc(s) };
	}
	return null;
};

/**
 * Parse a port, port range ("start-end"), or comma-separated list thereof.
 * Returns normalized nft expression (e.g. "3074", "3074-3080", or "{ 80, 443 }"), else null.
 */
export function format_port_expr(v) {
	if (v == null)
		return null;
	let raw = trim('' + v);
	if (raw == '')
		return null;
	let tokens = [];
	for (let item in split(raw, ',')) {
		let tok = trim(item);
		if (tok == '')
			return null;
		let range_m = match(tok, /^([0-9]+)-([0-9]+)$/);
		if (range_m != null) {
			let a = parse_uint(range_m[1], 1, 65535);
			let b = parse_uint(range_m[2], 1, 65535);
			if (a == null || b == null || a > b)
				return null;
			push(tokens, a == b ? ('' + a) : (a + '-' + b));
		} else {
			let p = parse_uint(tok, 1, 65535);
			if (p == null)
				return null;
			push(tokens, '' + p);
		}
	}
	if (!length(tokens))
		return null;
	return length(tokens) == 1 ? tokens[0] : ('{ ' + join(', ', tokens) + ' }');
};

export function parse_dscp(v) {
	if (v == null)
		return null;
	let s = lc(trim('' + v));
	if (s == '')
		return null;
	if (exists(DSCP_MAP, s))
		return DSCP_MAP[s];
	return parse_uint(s, 0, 63);
};

/* --- Unified Weekly / Time-Window Schedule Engine (Shared by App Limit & Host Rules) --- */
const SCHED_DAY_MAP = {
	'1': 1, 'mon': 1, 'monday': 1,
	'2': 2, 'tue': 2, 'tuesday': 2,
	'3': 3, 'wed': 3, 'wednesday': 3,
	'4': 4, 'thu': 4, 'thursday': 4,
	'5': 5, 'fri': 5, 'friday': 5,
	'6': 6, 'sat': 6, 'saturday': 6,
	'7': 7, '0': 7, 'sun': 7, 'sunday': 7
};

export function parse_schedule_time(raw) {
	if (raw == null)
		return null;
	let s = trim('' + raw);
	let m = match(s, /^([0-9]{1,2}):([0-9]{2})$/);
	if (m == null)
		return null;
	let h = +m[1];
	let mn = +m[2];
	if (h < 0 || h > 23 || mn < 0 || mn > 59)
		return null;
	return {
		text: sprintf('%02d:%02d', h, mn),
		minutes: h * 60 + mn
	};
};

export function parse_schedule_days(raw) {
	let seen = {};
	let days = [];
	let mask = 0;
	let toks = (type(raw) == 'array')
		? raw
		: split(trim('' + (raw ?? '')), /[[:space:],;]+/);
	for (let t in toks) {
		let k = lc(trim('' + (t ?? '')));
		if (k == '')
			continue;
		if (exists(SCHED_DAY_MAP, k)) {
			let d = SCHED_DAY_MAP[k];
			if (!exists(seen, '' + d)) {
				seen['' + d] = true;
				push(days, d);
				mask |= (1 << d);
			}
		}
	}
	sort(days, (a, b) => a - b);
	return {
		days,
		mask,
		text: join(',', map(days, (d) => '' + d))
	};
};

export function normalize_schedule(sec) {
	sec = sec || {};
	let enabled = is_truthy(sec.schedule_enabled ?? '0');
	let raw_days = sec.schedule_days;
	let parsed_days = (raw_days != null && trim('' + raw_days) != '')
		? parse_schedule_days(raw_days)
		: parse_schedule_days('1,2,3,4,5,6,7');
	let st = parse_schedule_time(sec.schedule_start ?? '22:00');
	let en = parse_schedule_time(sec.schedule_end ?? '07:00');
	let valid = !enabled || (length(parsed_days.days) > 0 && st != null && en != null);
	let start_t = st || { text: '22:00', minutes: 22 * 60 };
	let end_t = en || { text: '07:00', minutes: 7 * 60 };
	return {
		enabled,
		days: parsed_days.days,
		days_mask: parsed_days.mask,
		days_text: parsed_days.text || '1,2,3,4,5,6,7',
		start: start_t.text,
		end: end_t.text,
		start_min: start_t.minutes,
		end_min: end_t.minutes,
		overnight: start_t.minutes > end_t.minutes,
		all_day: start_t.minutes == end_t.minutes,
		valid
	};
};

export function validate_schedule_input(args) {
	args = args || {};
	let enabled = is_truthy(args.schedule_enabled ?? '0');
	if (!enabled) {
		return {
			ok: true,
			schedule: {
				enabled: false,
				days: [1, 2, 3, 4, 5, 6, 7],
				days_mask: 0xfe,
				days_text: '1,2,3,4,5,6,7',
				start: '22:00',
				end: '07:00',
				start_min: 22 * 60,
				end_min: 7 * 60,
				overnight: true,
				all_day: false,
				valid: true
			}
		};
	}
	let d = parse_schedule_days(args.schedule_days ?? '');
	if (length(d.days) == 0)
		return { ok: false, error: 'Please select at least one day of the week for the schedule' };
	let st = parse_schedule_time(args.schedule_start);
	let en = parse_schedule_time(args.schedule_end);
	if (st == null || en == null)
		return { ok: false, error: 'Schedule start and end times must be in HH:MM format (00:00-23:59)' };
	return {
		ok: true,
		schedule: {
			enabled: true,
			days: d.days,
			days_mask: d.mask,
			days_text: d.text,
			start: st.text,
			end: en.text,
			start_min: st.minutes,
			end_min: en.minutes,
			overnight: st.minutes > en.minutes,
			all_day: st.minutes == en.minutes,
			valid: true
		}
	};
};

export function is_schedule_active(sched, now_tm) {
	if (!sched || !sched.enabled)
		return true;
	if (!sched.valid || !sched.days_mask)
		return false;
	let tm = now_tm || localtime();
	if (!tm)
		return true;
	let today = (tm.iso_wday != null) ? tm.iso_wday : ((tm.wday == 0) ? 7 : tm.wday);
	let yesterday = (today == 1) ? 7 : (today - 1);
	let now_min = ((tm.hour || 0) * 60) + (tm.min || 0);
	if (sched.start_min == sched.end_min)
		return !!(sched.days_mask & (1 << today));
	if (sched.start_min < sched.end_min)
		return !!(sched.days_mask & (1 << today)) && now_min >= sched.start_min && now_min < sched.end_min;
	/* Overnight cross-midnight window (e.g. 22:00 -> 07:00):
	 *   >= start_min checks today's day mask; < end_min checks yesterday's day mask. */
	if (now_min >= sched.start_min)
		return !!(sched.days_mask & (1 << today));
	if (now_min < sched.end_min)
		return !!(sched.days_mask & (1 << yesterday));
	return false;
};

export function has_any_scheduled_rules(app_limits, hosts) {
	for (let s in (app_limits || [])) {
		if (is_truthy(s.enabled ?? '1') && is_truthy(s.schedule_enabled ?? '0'))
			return true;
	}
	for (let s in (hosts || [])) {
		if (is_truthy(s.enabled ?? '1') && is_truthy(s.schedule_enabled ?? '0'))
			return true;
	}
	return false;
};

export function compute_schedule_fingerprint(enabled, app_limits, hosts, now_tm) {
	if (!enabled)
		return { app_sig: 'off', host_sig: 'off' };
	let tm = now_tm || localtime();
	let ap = [];
	for (let i = 0; i < length(app_limits || []); i++) {
		let s = app_limits[i];
		if (!is_truthy(s.enabled ?? '1'))
			continue;
		let sc = normalize_schedule(s);
		if (!sc.enabled)
			continue;
		let act = is_schedule_active(sc, tm) ? '1' : '0';
		push(ap, `${s['.name'] || i}:${act}`);
	}
	let hp = [];
	for (let i = 0; i < length(hosts || []); i++) {
		let s = hosts[i];
		if (!is_truthy(s.enabled ?? '1'))
			continue;
		let sc = normalize_schedule(s);
		if (!sc.enabled)
			continue;
		let act = is_schedule_active(sc, tm) ? '1' : '0';
		push(hp, `${s['.name'] || i}:${trim('' + (s.action ?? 'limit'))}:${act}`);
	}
	return {
		app_sig: join('|', ap),
		host_sig: join('|', hp)
	};
};

export function normalize_host_rule(sec, now_tm) {
	sec = sec || {};
	let id = trim('' + (sec['.name'] ?? sec.id ?? ''));
	let enabled = is_truthy(sec.enabled ?? '1');
	let mac = normalize_mac(sec.mac) || '';
	let name = trim(replace('' + (sec.name ?? ''), /[[:cntrl:]]+/g, ' '));
	let action = trim('' + (sec.action ?? 'limit')) == 'block' ? 'block' : 'limit';
	let ingress_kbps = action == 'block' ? 0 : (parse_uint(sec.ingress_kbps ?? '0', 0, HOSTPOL_RATE_MAX_KBPS) ?? 0);
	let egress_kbps = action == 'block' ? 0 : (parse_uint(sec.egress_kbps ?? '0', 0, HOSTPOL_RATE_MAX_KBPS) ?? 0);
	let schedule = normalize_schedule(sec);
	let schedule_active = is_schedule_active(schedule, now_tm);
	let effective_active = enabled && schedule_active;
	return {
		id,
		enabled,
		name,
		mac,
		action,
		ingress_kbps,
		egress_kbps,
		schedule,
		schedule_enabled: schedule.enabled,
		schedule_days: schedule.days_text,
		schedule_start: schedule.start,
		schedule_end: schedule.end,
		schedule_active,
		effective_active
	};
};

/**
 * Validate and normalize active rate-limit UCI 'host' entries for per-host policing.
 * Skips disabled entries, silent-block entries (action='block'), and scheduled entries
 * currently outside their active time window.
 * Enforces capacity caps (128 MAC slots, 128 bidirectional host-limit slots) and unique MACs.
 */
export function build_host_desired(sections, now_tm) {
	let desired = {};
	let ordered = [];
	let warnings = [];
	let vmeters = 0;

	for (let sec in (sections || [])) {
		if (!is_truthy(sec.enabled ?? '1'))
			continue;
		let action = trim('' + (sec.action ?? 'limit')) == 'block' ? 'block' : 'limit';
		if (action == 'block')
			continue;
		let sched = normalize_schedule(sec);
		if (!is_schedule_active(sched, now_tm))
			continue;
		let mac = normalize_mac(sec.mac);
		if (mac == null) {
			push(warnings, `Host rule '${sec['.name'] || '?'}' skipped: invalid unicast MAC '${sec.mac || ''}'`);
			continue;
		}
		if (exists(desired, mac)) {
			push(warnings, `Duplicate Host Policing MAC '${mac}' skipped`);
			continue;
		}
		if (length(ordered) >= HOSTPOL_MAX_ENTRIES) {
			push(warnings, `Host Policing entry limit (${HOSTPOL_MAX_ENTRIES}) exceeded; '${mac}' skipped`);
			continue;
		}
		let ingress_kbps = parse_uint(sec.ingress_kbps ?? '0', 0, HOSTPOL_RATE_MAX_KBPS);
		let egress_kbps = parse_uint(sec.egress_kbps ?? '0', 0, HOSTPOL_RATE_MAX_KBPS);
		if (ingress_kbps == null || egress_kbps == null) {
			push(warnings, `Host '${mac}' skipped: invalid kbps rate`);
			continue;
		}
		let need_vm = (ingress_kbps > 0 || egress_kbps > 0) ? 1 : 0;
		if (vmeters + need_vm > HOSTPOL_MAX_VMETERS) {
			push(warnings, `Host '${mac}' skipped: host rate-limit slot limit (${HOSTPOL_MAX_VMETERS}) exceeded`);
			continue;
		}
		vmeters += need_vm;
		let entry = {
			name: sec['.name'] || mac,
			mac: mac,
			ingress_kbps: ingress_kbps,
			egress_kbps: egress_kbps
		};
		desired[mac] = entry;
		push(ordered, entry);
	}

	return { desired, ordered, warnings, vmeters_used: vmeters };
};

/**
 * Compile active per-device silent-blackhole (action='block') rules into:
 *   1. inet fw4 prerouting -160 chain (drops all upload packets before proxy/routing/offload,
 *      exempting DHCPv4/v6 & ICMPv6 ND so Wi-Fi/LAN link stays connected with zero RST/reject),
 *   2. bridge postrouting chain (drops all return/download frames by ether daddr regardless of IP
 *      rotation, exempting ARP/DHCP/RA-ND),
 *   3. MAC list for instant /proc/bcm685xx_dpi/blocked_macs kernel flow teardown & offload block.
 */
export function build_host_block_plan(enabled, sections, now_tm) {
	let macs = [];
	let by_mac = {};
	let warnings = [];

	if (enabled) {
		for (let sec in (sections || [])) {
			if (!is_truthy(sec.enabled ?? '1'))
				continue;
			if (trim('' + (sec.action ?? 'limit')) != 'block')
				continue;
			let sched = normalize_schedule(sec);
			if (!is_schedule_active(sched, now_tm))
				continue;
			let mac = normalize_mac(sec.mac);
			if (mac == null) {
				push(warnings, `Blocked host rule '${sec['.name'] || '?'}' skipped: invalid unicast MAC '${sec.mac || ''}'`);
				continue;
			}
			if (exists(by_mac, mac))
				continue;
			if (length(macs) >= HOST_BLOCK_MAX_ENTRIES) {
				push(warnings, `Blocked host limit (${HOST_BLOCK_MAX_ENTRIES}) exceeded; '${mac}' skipped`);
				continue;
			}
			by_mac[mac] = { id: sec['.name'] || mac, mac, name: trim('' + (sec.name ?? '')) };
			push(macs, mac);
		}
	}

	if (length(macs) == 0) {
		return {
			macs,
			by_mac,
			count: 0,
			warnings,
			inet_chain: '',
			bridge_table: ''
		};
	}

	let mac_expr = length(macs) == 1 ? macs[0] : ('{ ' + join(', ', macs) + ' }');
	let inet_lines = [
		'\tchain bcm685xx_qos_host_block {',
		'\t\ttype filter hook prerouting priority -160; policy accept;',
		`\t\tether saddr ${mac_expr} udp sport 68 udp dport 67 return`,
		`\t\tether saddr ${mac_expr} udp sport 546 udp dport 547 return`,
		`\t\tether saddr ${mac_expr} icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } return`
	];
	let br_lines = [
		'table bridge bcm685xx_qos_br {',
		'\tchain host_block_egress {',
		'\t\ttype filter hook postrouting priority 0; policy accept;',
		'\t\tether type arp return',
		`\t\tether daddr ${mac_expr} ether type ip udp sport 67 udp dport 68 return`,
		`\t\tether daddr ${mac_expr} ether type ip6 udp sport 547 udp dport 546 return`,
		`\t\tether daddr ${mac_expr} ether type ip6 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } return`
	];
	for (let m in macs) {
		push(inet_lines, `\t\tether saddr ${m} counter drop comment "bcm685xx-qos:__host_blk_rx_${m}"`);
		push(br_lines, `\t\tether daddr ${m} counter drop comment "bcm685xx-qos:__host_blk_tx_${m}"`);
	}
	push(inet_lines, '\t}');
	push(br_lines, '\t}');
	push(br_lines, '}');

	return {
		macs,
		by_mac,
		count: length(macs),
		warnings,
		inet_chain: join('\n', inet_lines) + '\n',
		bridge_table: join('\n', br_lines) + '\n'
	};
};

export function parse_host_block_counters(inet_txt, bridge_txt, dpi_bmac_txt) {
	let by_mac = {};
	let ensure = (m) => {
		if (!exists(by_mac, m)) {
			by_mac[m] = {
				mac: m,
				rx_pkts: 0, rx_bytes: 0,
				tx_pkts: 0, tx_bytes: 0,
				dpi_pkts: 0, dpi_bytes: 0,
				total_pkts: 0, total_bytes: 0
			};
		}
		return by_mac[m];
	};

	for (let line in split(inet_txt || '', '\n')) {
		let m = match(line, /counter packets ([0-9]+) bytes ([0-9]+).*comment "bcm685xx-qos:__host_blk_rx_([0-9a-fA-F:]{17})"/);
		if (m != null) {
			let rec = ensure(lc(m[3]));
			rec.rx_pkts += +m[1];
			rec.rx_bytes += +m[2];
		}
	}
	for (let line in split(bridge_txt || '', '\n')) {
		let m = match(line, /counter packets ([0-9]+) bytes ([0-9]+).*comment "bcm685xx-qos:__host_blk_tx_([0-9a-fA-F:]{17})"/);
		if (m != null) {
			let rec = ensure(lc(m[3]));
			rec.tx_pkts += +m[1];
			rec.tx_bytes += +m[2];
		}
	}
	for (let line in split(dpi_bmac_txt || '', '\n')) {
		let s = trim(line);
		if (s == '') continue;
		let f = split(s, '\t');
		if (length(f) >= 3) {
			let mac = normalize_mac(f[0]);
			if (mac != null) {
				let rec = ensure(mac);
				rec.dpi_pkts += +(f[1] || 0);
				rec.dpi_bytes += +(f[2] || 0);
			}
		}
	}

	let total_pkts = 0, total_bytes = 0;
	for (let k in keys(by_mac)) {
		let r = by_mac[k];
		r.total_pkts = r.rx_pkts + r.tx_pkts + r.dpi_pkts;
		r.total_bytes = r.rx_bytes + r.tx_bytes + r.dpi_bytes;
		total_pkts += r.total_pkts;
		total_bytes += r.total_bytes;
	}
	return { by_mac, total_pkts, total_bytes };
};

export function sanitize_comment(text) {
	let raw = '' + (text ?? '');
	let clean = replace(raw, /[^a-zA-Z0-9_.:-]/g, '_');
	return substr(clean != '' ? clean : 'rule', 0, 48);
};

export function normalize_domain(raw) {
	if (raw == null)
		return null;
	let s = lc(trim('' + raw));
	if (s == '' || index(s, '\x00') >= 0 || match(s, /[[:cntrl:]]/))
		return null;
	if (index(s, ',') >= 0) {
		let rule_m = match(s, /^(domain-suffix|domain|host-suffix|host)\s*,\s*([^, \t\r\n#]+)/);
		if (rule_m != null)
			s = trim(rule_m[2]);
	}
	if (index(s, '://') >= 0)
		s = replace(s, /^[a-z][a-z0-9+.-]*:\/\//, '');
	let slash = index(s, '/');
	if (slash >= 0)
		s = substr(s, 0, slash);
	let colon = index(s, ':');
	if (colon >= 0)
		s = substr(s, 0, colon);
	let c0 = substr(s, 0, 1);
	if (c0 == '+' || c0 == '*' || c0 == '.')
		s = replace(s, /^(\+\.|\*\.|\.+)/, '');
	if (substr(s, -1) == '.')
		s = replace(s, /\.+$/, '');
	let slen = length(s);
	if (slen < 3 || slen > 253 || index(s, '.') < 0 || index(s, '..') >= 0)
		return null;
	if (!match(s, DOMAIN_CHARS_RE))
		return null;
	let labels = split(s, '.');
	if (length(labels) < 2)
		return null;
	for (let lbl in labels) {
		let l = length(lbl);
		if (l < 1 || l > 63 || substr(lbl, 0, 1) == '-' || substr(lbl, -1) == '-')
			return null;
	}
	return s;
};

export function normalize_port_list(raw) {
	let items = [];
	if (raw == null)
		return { ports: [], invalid: [] };
	if (type(raw) == 'array') {
		for (let el in raw) {
			for (let tok in split('' + el, /[,; \t\r\n]+/)) {
				let t = trim(tok);
				if (t != '')
					push(items, t);
			}
		}
	} else {
		for (let tok in split('' + raw, /[,; \t\r\n]+/)) {
			let t = trim(tok);
			if (t != '')
				push(items, t);
		}
	}
	let seen = {};
	let ports = [];
	let invalid = [];
	for (let tok in items) {
		let rm = match(tok, /^([0-9]+)-([0-9]+)$/);
		if (rm != null) {
			let a = parse_uint(rm[1], 1, 65535);
			let b = parse_uint(rm[2], 1, 65535);
			if (a == null || b == null || a > b) {
				push(invalid, tok);
				continue;
			}
			let norm = (a == b) ? ('' + a) : (a + '-' + b);
			if (!exists(seen, norm)) {
				seen[norm] = true;
				push(ports, norm);
			}
		} else {
			let p = parse_uint(tok, 1, 65535);
			if (p == null) {
				push(invalid, tok);
				continue;
			}
			let norm = '' + p;
			if (!exists(seen, norm)) {
				seen[norm] = true;
				push(ports, norm);
			}
		}
	}
	sort(ports, (a, b) => {
		let na = +(split(a, '-')[0]);
		let nb = +(split(b, '-')[0]);
		return na != nb ? (na - nb) : (a < b ? -1 : (a > b ? 1 : 0));
	});
	return { ports, invalid };
};

function sanitize_app_id(raw) {
	if (raw == null)
		return null;
	let s = trim('' + raw);
	if (s == '')
		return null;
	s = replace(s, /[^a-zA-Z0-9._-]/g, '_');
	s = substr(s, 0, 48);
	return match(s, /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/) ? s : null;
}

function qos_class_for_cat(cat_id) {
	if (cat_id == 'mobile_game' || cat_id == 'pc_game' || cat_id == 'voice_meeting')
		return 1;
	if (cat_id == 'download_bulk')
		return 4;
	if (cat_id == 'video_live')
		return 3;
	return 2;
}

function normalize_domain_list(raw) {
	let items = [];
	if (raw == null)
		return { domains: [], invalid: [] };
	if (type(raw) == 'array') {
		for (let el in raw) {
			let s = trim('' + el);
			if (s != '')
				push(items, s);
		}
	} else {
		for (let line in split('' + raw, /[\r\n;]+/)) {
			let trimmed = trim(line);
			if (trimmed == '' || substr(trimmed, 0, 1) == '#')
				continue;
			if (match(lc(trimmed), /^(domain-suffix|domain|host-suffix|host)\s*,/)) {
				push(items, trimmed);
			} else {
				for (let tok in split(trimmed, /[, \t]+/)) {
					let t = trim(tok);
					if (t != '')
						push(items, t);
				}
			}
		}
	}
	let seen = {};
	let domains = [];
	let invalid = [];
	for (let item in items) {
		let d = normalize_domain(item);
		if (d == null) {
			push(invalid, item);
			continue;
		}
		if (!exists(seen, d)) {
			seen[d] = true;
			push(domains, d);
		}
	}
	sort(domains);
	return { domains, invalid };
}

function build_category_map(base_categories) {
	let list = [];
	let by_id = {};
	for (let c in (base_categories || [])) {
		if (type(c) != 'object' || !c.id)
			continue;
		let cid = '' + c.id;
		let copy = {
			id: cid,
			name: '' + (c.name || cid),
			default_cos: parse_uint(c.default_cos, 0, COS_MAX) ?? 5,
			desc: '' + (c.desc || ''),
			count: 0
		};
		by_id[cid] = copy;
		push(list, copy);
	}
	for (let def in DEFAULT_APP_CATEGORIES) {
		if (!exists(by_id, def.id)) {
			let copy = {
				id: def.id,
				name: def.name,
				default_cos: def.default_cos,
				desc: def.desc,
				count: 0
			};
			by_id[def.id] = copy;
			push(list, copy);
		}
	}
	return { list, by_id };
}

export function rebuild_catalog_doc(base_catalog, apps_list, meta) {
	meta = meta || {};
	let cat_info = build_category_map(base_catalog ? base_catalog.categories : []);
	let cleaned = [];
	let seen_id = {};

	for (let app in (apps_list || [])) {
		if (type(app) != 'object' || !app.id)
			continue;
		let id = '' + app.id;
		if (exists(seen_id, id))
			continue;
		seen_id[id] = true;
		let cat = '' + (app.cat || 'custom');
		if (!exists(cat_info.by_id, cat)) {
			let extra = { id: cat, name: cat, default_cos: 5, desc: '', count: 0 };
			cat_info.by_id[cat] = extra;
			push(cat_info.list, extra);
		}
		cat_info.by_id[cat].count++;
		let entry = {
			id,
			name: '' + (app.name || id),
			cat,
			qos_class: parse_uint(app.qos_class, 1, 4) ?? qos_class_for_cat(cat)
		};
		if (length(app.domains || []) > 0)
			entry.domains = app.domains;
		if (length(app.tcp || []) > 0)
			entry.tcp = app.tcp;
		if (length(app.udp || []) > 0)
			entry.udp = app.udp;
		push(cleaned, entry);
	}

	sort(cleaned, (a, b) => {
		if (a.cat != b.cat)
			return a.cat < b.cat ? -1 : 1;
		return a.id < b.id ? -1 : (a.id > b.id ? 1 : 0);
	});

	let out_cats = [];
	for (let c in cat_info.list) {
		if (c.count > 0 || c.id != 'custom')
			push(out_cats, c);
	}
	if (exists(cat_info.by_id, 'custom') && cat_info.by_id['custom'].count == 0)
		push(out_cats, cat_info.by_id['custom']);

	return {
		version: '' + (meta.version || (base_catalog && base_catalog.version) || 'custom-v1'),
		source: '' + (meta.source || (base_catalog && base_catalog.source) || 'Broadcom BCM685xx Custom App Signature Catalog'),
		categories: out_cats,
		apps: cleaned
	};
};

export function load_app_catalog(path) {
	let target = path || getenv('BCM685XX_APP_CATALOG');
	let custom = false;
	if (!target) {
		let custom_path = app_catalog_custom_path();
		let st = stat(custom_path);
		if (st != null && st.size > 0) {
			target = custom_path;
			custom = true;
		} else {
			target = APP_CATALOG_PATH;
		}
	}
	let empty = { version: '', source: '', custom, path: target, categories: [], apps: [], by_id: {}, by_cat: {} };
	let raw = readfile(target);
	if (raw == null || raw == '')
		return empty;
	let parsed;
	try { parsed = json(raw); }
	catch (e) { return empty; }
	if (type(parsed) != 'object' || type(parsed.apps) != 'array')
		return empty;

	let cat_info = build_category_map(type(parsed.categories) == 'array' ? parsed.categories : []);
	let by_id = {};
	let by_cat = {};
	let apps = [];
	for (let app in parsed.apps) {
		if (type(app) != 'object' || !app.id)
			continue;
		let id = '' + app.id;
		let cat = '' + (app.cat || 'custom');
		if (!exists(cat_info.by_id, cat)) {
			let extra = { id: cat, name: cat, default_cos: 5, desc: '', count: 0 };
			cat_info.by_id[cat] = extra;
			push(cat_info.list, extra);
		}
		cat_info.by_id[cat].count++;
		by_id[id] = app;
		if (!exists(by_cat, cat))
			by_cat[cat] = [];
		push(by_cat[cat], app);
		push(apps, app);
	}

	let categories = [];
	for (let c in cat_info.list) {
		if (c.count > 0 || c.id != 'custom')
			push(categories, c);
	}
	if (exists(cat_info.by_id, 'custom') && cat_info.by_id['custom'].count == 0)
		push(categories, cat_info.by_id['custom']);

	return {
		version: '' + (parsed.version || ''),
		source: '' + (parsed.source || ''),
		custom,
		path: target,
		categories,
		apps,
		by_id,
		by_cat
	};
};

export function normalize_app_entry(raw, valid_cats, fallback_cat, auto_id_fn) {
	if (type(raw) != 'object')
		return { error: 'Invalid app entry object' };

	let name = trim(replace('' + (raw.name ?? ''), /[[:cntrl:]]/g, ' '));
	if (name == '')
		return { error: 'App name cannot be empty' };
	if (length(name) > 80)
		name = substr(name, 0, 80);

	let cat = trim('' + (raw.cat ?? raw.category ?? fallback_cat ?? 'custom'));
	if (cat == '' || (valid_cats && !exists(valid_cats, cat)))
		cat = (fallback_cat && (!valid_cats || exists(valid_cats, fallback_cat))) ? fallback_cat : 'custom';

	let id = sanitize_app_id(raw.id);
	if (id == null) {
		if (trim('' + (raw.id ?? '')) != '')
			return { error: `Invalid app ID '${raw.id}' (only letters, digits, and ._- are allowed)` };
		id = auto_id_fn ? auto_id_fn(name, cat) : ('custom_' + substr(replace(lc(name), /[^a-z0-9]+/g, '_'), 0, 24));
		id = sanitize_app_id(id) || 'custom_app';
	}

	let dom_res = normalize_domain_list(raw.domains);
	let tcp_res = normalize_port_list(raw.tcp);
	let udp_res = normalize_port_list(raw.udp);

	let warnings = [];
	if (length(dom_res.invalid) > 0)
		push(warnings, `App "${name}": ignored invalid domains: ${join(', ', slice(dom_res.invalid, 0, 5))}`);
	if (length(tcp_res.invalid) > 0)
		push(warnings, `App "${name}": ignored invalid TCP ports: ${join(', ', slice(tcp_res.invalid, 0, 5))}`);
	if (length(udp_res.invalid) > 0)
		push(warnings, `App "${name}": ignored invalid UDP ports: ${join(', ', slice(udp_res.invalid, 0, 5))}`);

	if (!length(dom_res.domains) && !length(tcp_res.ports) && !length(udp_res.ports))
		return { error: `App "${name}" requires at least 1 valid domain or 1 valid TCP/UDP port` };

	let entry = {
		id,
		name,
		cat,
		qos_class: parse_uint(raw.qos_class, 1, 4) ?? qos_class_for_cat(cat)
	};
	if (length(dom_res.domains) > 0)
		entry.domains = dom_res.domains;
	if (length(tcp_res.ports) > 0)
		entry.tcp = tcp_res.ports;
	if (length(udp_res.ports) > 0)
		entry.udp = udp_res.ports;

	return { entry, warnings };
};

function make_id_allocator(existing_ids) {
	let used = {};
	for (let k in keys(existing_ids || {}))
		used[k] = true;
	let seq = 1;
	return function(name, cat) {
		let slug = replace(lc('' + (name || '')), /[^a-z0-9]+/g, '_');
		slug = replace(slug, /^_+|_+$/g, '');
		if (length(slug) > 20)
			slug = substr(slug, 0, 20);
		if (slug != '' && !exists(used, 'c_' + slug)) {
			let cid = 'c_' + slug;
			used[cid] = true;
			return cid;
		}
		while (true) {
			let cid = sprintf('c_%04d', seq++);
			if (!exists(used, cid)) {
				used[cid] = true;
				return cid;
			}
		}
	};
}

export function upsert_catalog_app(catalog, app_input, orig_id) {
	catalog = catalog || { categories: [], apps: [], by_id: {} };
	let cat_info = build_category_map(catalog.categories);
	let existing_ids = {};
	for (let a in (catalog.apps || [])) {
		if (a && a.id)
			existing_ids['' + a.id] = true;
	}
	let alloc_id = make_id_allocator(existing_ids);
	let res = normalize_app_entry(app_input, cat_info.by_id, 'custom', alloc_id);
	if (res.error)
		return { ok: false, error: res.error };

	let entry = res.entry;
	let old_id = trim('' + (orig_id ?? ''));
	if (old_id != '' && old_id != entry.id && exists(existing_ids, entry.id))
		return { ok: false, error: `App ID '${entry.id}' already exists; please choose a different ID` };

	let next_apps = [];
	let updated = false;
	for (let a in (catalog.apps || [])) {
		if (!a || !a.id)
			continue;
		let aid = '' + a.id;
		if ((old_id != '' && aid == old_id) || (old_id == '' && aid == entry.id)) {
			push(next_apps, entry);
			updated = true;
		} else {
			push(next_apps, a);
		}
	}
	if (!updated) {
		if (length(next_apps) >= APP_CATALOG_MAX_APPS)
			return { ok: false, error: `Catalog app limit (${APP_CATALOG_MAX_APPS}) reached` };
		push(next_apps, entry);
	}

	let doc = rebuild_catalog_doc(catalog, next_apps, {
		version: (catalog.version || 'custom')
	});
	return {
		ok: true,
		updated,
		entry,
		warnings: res.warnings || [],
		catalog_doc: doc
	};
};

export function delete_catalog_app(catalog, app_id) {
	catalog = catalog || { categories: [], apps: [] };
	let target = trim('' + (app_id ?? ''));
	if (target == '')
		return { ok: false, error: 'No app ID specified for deletion' };
	let next_apps = [];
	let removed = false;
	for (let a in (catalog.apps || [])) {
		if (a && ('' + a.id) == target) {
			removed = true;
			continue;
		}
		push(next_apps, a);
	}
	if (!removed)
		return { ok: false, error: `App ID '${target}' not found` };
	let doc = rebuild_catalog_doc(catalog, next_apps);
	return { ok: true, removed_id: target, catalog_doc: doc };
};

function merge_unique_sorted(a, b, is_port) {
	let seen = {};
	let out = [];
	for (let arr in [a || [], b || []]) {
		for (let item in arr) {
			let s = '' + item;
			if (!exists(seen, s)) {
				seen[s] = true;
				push(out, s);
			}
		}
	}
	if (is_port) {
		sort(out, (x, y) => {
			let nx = +(split(x, '-')[0]);
			let ny = +(split(y, '-')[0]);
			return nx != ny ? (nx - ny) : (x < y ? -1 : (x > y ? 1 : 0));
		});
	} else {
		sort(out);
	}
	return out;
}

/* ucode's index() starts at the beginning of its input. Consume each block. */
export function split_oaf_blocks(text) {
	let blocks = [];
	while (length(text)) {
		let start = index(text, '[');
		if (start < 0)
			break;
		text = substr(text, start + 1);
		let end = index(text, ']');
		if (end < 0)
			return { blocks, unclosed: true };
		push(blocks, substr(text, 0, end));
		text = substr(text, end + 1);
	}
	return { blocks, unclosed: false };
};

export function parse_batch_import(payload, opts, existing_catalog) {
	opts = opts || {};
	existing_catalog = existing_catalog || { categories: [], apps: [], by_id: {} };
	let raw = '' + (payload ?? '');
	if (trim(raw) == '')
		return { ok: false, error: 'Import payload is empty' };
	if (length(raw) > 4194304)
		return { ok: false, error: 'Import payload is too large (4 MB limit per import)' };

	let mode = (opts.mode == 'replace') ? 'replace' : 'merge';
	let fmt = opts.format || 'auto';
	let trimmed = trim(raw);
	if (fmt == 'auto') {
		let first = substr(trimmed, 0, 1);
		if (first == '{' || first == '[')
			fmt = 'json';
		else
			fmt = 'lines';
	}

	let cat_info = build_category_map(existing_catalog.categories);
	let default_cat = trim('' + (opts.default_cat ?? 'custom'));
	if (!exists(cat_info.by_id, default_cat))
		default_cat = 'custom';

	let warnings = [];
	let imported_items = [];
	let loose_domains = [];
	let skipped = 0;
	let meta_version = null;

	if (fmt == 'json') {
		let parsed;
		try { parsed = json(trimmed); }
		catch (e) { return { ok: false, error: 'Failed to parse JSON: please check syntax' }; }

		let raw_apps = [];
		if (type(parsed) == 'array') {
			raw_apps = parsed;
		} else if (type(parsed) == 'object') {
			if (type(parsed.categories) == 'array') {
				for (let c in parsed.categories) {
					if (type(c) == 'object' && c.id && !exists(cat_info.by_id, '' + c.id)) {
						let extra = {
							id: '' + c.id,
							name: '' + (c.name || c.id),
							default_cos: parse_uint(c.default_cos, 0, COS_MAX) ?? 5,
							desc: '' + (c.desc || ''),
							count: 0
						};
						cat_info.by_id[extra.id] = extra;
						push(cat_info.list, extra);
					}
				}
			}
			if (parsed.version)
				meta_version = '' + parsed.version;
			if (type(parsed.apps) == 'array')
				raw_apps = parsed.apps;
			else if (parsed.name || parsed.domains || parsed.tcp || parsed.udp)
				raw_apps = [parsed];
			else
				return { ok: false, error: 'No apps array or valid app object found in JSON' };
		} else {
			return { ok: false, error: 'JSON root must be an object or an array of apps' };
		}

		for (let item in raw_apps)
			push(imported_items, item);
	} else if (fmt == 'domains') {
		let dom_res = normalize_domain_list(trimmed);
		loose_domains = dom_res.domains;
		skipped += length(dom_res.invalid);
		for (let bad in slice(dom_res.invalid, 0, 8))
			push(warnings, `Skipped invalid domain: ${bad}`);
	} else {
		let cur_oaf_cat = default_cat;
		let map_oaf_cat = (raw_cls) => {
			let low_c = lc(trim('' + (raw_cls ?? '')));
			if (match(low_c, /voice|meet|call|语音|会议/)) return exists(cat_info.by_id, 'voice_meeting') ? 'voice_meeting' : default_cat;
			if (match(low_c, /remote|远程/)) return exists(cat_info.by_id, 'remote_desk') ? 'remote_desk' : default_cat;
			if (match(low_c, /game|游戏/)) return exists(cat_info.by_id, 'mobile_game') ? 'mobile_game' : default_cat;
			if (match(low_c, /video|stream|live|media|music|视频|直播|音乐/)) return exists(cat_info.by_id, 'video_live') ? 'video_live' : default_cat;
			if (match(low_c, /chat|im|社交|聊天/)) return exists(cat_info.by_id, 'im_chat') ? 'im_chat' : default_cat;
			if (match(low_c, /download|bulk|p2p|cloud|下载|网盘/)) return exists(cat_info.by_id, 'download_bulk') ? 'download_bulk' : default_cat;
			if (match(low_c, /finance|bank|stock|金融|银行/)) return exists(cat_info.by_id, 'finance') ? 'finance' : default_cat;
			if (match(low_c, /learn|edu|教育|学习/)) return exists(cat_info.by_id, 'education') ? 'education' : default_cat;
			return default_cat;
		};
		let is_common_port = (p) => (p == '53' || p == '80' || p == '443' || p == '853');
		let has_rx = (s) => index(s, '*') >= 0 || index(s, '?') >= 0 || index(s, '$') >= 0 || index(s, '(') >= 0 || index(s, '[') >= 0;

		let lines = split(trimmed, /\r?\n/);
		for (let i = 0; i < length(lines); i++) {
			let line = trim(lines[i]);
			if (line == '' || substr(line, 0, 2) == '//')
				continue;
			if (substr(line, 0, 1) == '#') {
				let cm = match(line, /^#\s*class\s+(.+)$/i);
				if (cm != null)
					cur_oaf_cat = map_oaf_cat(cm[1]);
				continue;
			}
			let low = lc(line);
			if (match(low, /^(id\s*[,|\t]\s*)?(cat|category)\s*[,|\t]\s*name\b/))
				continue;

			// OpenAppFilter or Broadcom BCM685xx native feature.cfg line: <id>[~| |:]<name>:[...]
			let colon_br = index(line, ':[');
			if (colon_br > 0) {
				let clean_ln = replace(line, /\s*(@Q[0-7]|@cos=[0-7])\s*$/i, '');
				clean_ln = replace(clean_ln, /\]\s*(HIDE:[0-9]+|:[0-9:]+)\s*$/i, ']');
				let head = trim(substr(clean_ln, 0, colon_br));
				let rest = trim(substr(clean_ln, colon_br + 1));
				let hm = match(head, /^([^~\s]+)~(.+)$/) ||
					match(head, /^([^:\s]+):(.+)$/) ||
					match(head, /^([0-9a-zA-Z._-]+)\s+(.+)$/);
				let spec = split_oaf_blocks(rest);
				if (hm != null && length(spec.blocks)) {
					let oaf_id = sanitize_app_id('oaf_' + trim(hm[1]));
					let oaf_name = trim(hm[2]);
					let oaf_doms = [], oaf_tcp = [], oaf_udp = [];
					for (let blk in spec.blocks) {
						let is_sc = index(blk, ';') >= 0;
						let subs = is_sc ? split(blk, ',') : [blk];
						for (let sub in subs) {
							let sp = trim(sub);
							if (sp == '') continue;
							let proto_s = '', port_s = '', host_s = '';
							if (is_sc) {
								let sf = split(sp, ';');
								if (trim(sf[7] ?? '') == '1') continue;
								proto_s = lc(trim(sf[0] ?? ''));
								port_s = trim(sf[2] ?? '') != '' ? trim(sf[2] ?? '') : trim(sf[1] ?? '');
								host_s = replace(trim(sf[3] ?? ''), /^\^/, '');
								if (has_rx(host_s)) host_s = '';
							} else {
								let cf = split(sp, ':');
								proto_s = lc(trim(cf[0] ?? ''));
								port_s = trim(cf[1] ?? '');
								host_s = trim(cf[3] ?? '');
							}
							if (host_s != '') {
								for (let dt in split(host_s, /[|,]+/)) {
									let nd = normalize_domain(dt);
									if (nd != null)
										push(oaf_doms, nd);
								}
							}
							if (port_s != '' && port_s != '0' && !is_common_port(port_s)) {
								let pr = normalize_port_list(port_s);
								for (let pt in pr.ports) {
									if (is_common_port(pt)) continue;
									if (proto_s == 'udp') push(oaf_udp, pt);
									else if (proto_s == 'tcp') push(oaf_tcp, pt);
								}
							}
						}
					}
					if (length(oaf_doms) || length(oaf_tcp) || length(oaf_udp)) {
						push(imported_items, {
							id: oaf_id,
							name: oaf_name,
							cat: cur_oaf_cat,
							domains: oaf_doms,
							tcp: oaf_tcp,
							udp: oaf_udp,
							_merge_union: true
						});
					} else {
						skipped++;
					}
					continue;
				}
			}

			// Clash/Surge single-domain rule line
			if (match(low, /^(domain-suffix|domain|host-suffix|host)\s*,/)) {
				let d = normalize_domain(line);
				if (d != null)
					push(loose_domains, d);
				else {
					skipped++;
					if (length(warnings) < 20)
						push(warnings, `Line ${i + 1}: skipped invalid domain rule: ${line}`);
				}
				continue;
			}

			let delim = null;
			if (index(line, '|') >= 0)
				delim = '|';
			else if (index(line, '\t') >= 0)
				delim = '\t';
			else if (index(line, ',') >= 0)
				delim = ',';

			if (delim == null) {
				let d = normalize_domain(line);
				if (d != null)
					push(loose_domains, d);
				else {
					skipped++;
					if (length(warnings) < 20)
						push(warnings, `Line ${i + 1}: unrecognized entry: ${line}`);
				}
				continue;
			}

			let cols = map(split(line, delim), c => trim(c));
			let obj = null;
			if (length(cols) >= 6 || (length(cols) >= 3 && exists(cat_info.by_id, cols[1]) && !exists(cat_info.by_id, cols[0]))) {
				obj = {
					id: cols[0],
					cat: cols[1],
					name: cols[2],
					domains: cols[3] ?? '',
					tcp: cols[4] ?? '',
					udp: cols[5] ?? ''
				};
			} else if (exists(cat_info.by_id, cols[0])) {
				obj = {
					cat: cols[0],
					name: cols[1] ?? '',
					domains: cols[2] ?? '',
					tcp: cols[3] ?? '',
					udp: cols[4] ?? ''
				};
			} else {
				obj = {
					cat: default_cat,
					name: cols[0],
					domains: cols[1] ?? '',
					tcp: cols[2] ?? '',
					udp: cols[3] ?? ''
				};
			}
			push(imported_items, obj);
		}
	}

	let base_apps = (mode == 'replace') ? [] : [...(existing_catalog.apps || [])];
	let by_id = {};
	let by_name_cat = {};
	let by_name_any = {};
	let idx_by_id = {};
	for (let i = 0; i < length(base_apps); i++) {
		let a = base_apps[i];
		if (a && a.id) {
			let aid = '' + a.id;
			by_id[aid] = a;
			idx_by_id[aid] = i;
			let lname = lc('' + (a.name || ''));
			by_name_cat[lc('' + (a.cat || '')) + '\n' + lname] = aid;
			if (lname != '' && !exists(by_name_any, lname))
				by_name_any[lname] = aid;
		}
	}

	let alloc_id = make_id_allocator(by_id);
	let added = 0;
	let updated = 0;

	if (length(loose_domains) > 0) {
		let uniq_doms = merge_unique_sorted(loose_domains, [], false);
		let target_id = trim('' + (opts.target_app_id ?? ''));
		if (mode == 'merge' && target_id != '' && exists(by_id, target_id)) {
			let cur = by_id[target_id];
			let merged = {
				id: cur.id,
				name: cur.name,
				cat: cur.cat,
				qos_class: cur.qos_class,
				domains: merge_unique_sorted(cur.domains, uniq_doms, false)
			};
			if (length(cur.tcp || []) > 0)
				merged.tcp = cur.tcp;
			if (length(cur.udp || []) > 0)
				merged.udp = cur.udp;
			base_apps[idx_by_id[target_id]] = merged;
			by_id[target_id] = merged;
			updated++;
		} else {
			let tname = trim('' + (opts.target_app_name ?? '')) || 'Batch-Imported Domain Group';
			push(imported_items, {
				id: (target_id != '' && !exists(by_id, target_id)) ? target_id : null,
				name: tname,
				cat: default_cat,
				domains: uniq_doms
			});
		}
	}

	for (let item in imported_items) {
		let merge_union = !!item._merge_union;
		let has_explicit_id = trim('' + (item.id ?? '')) != '';
		let res = normalize_app_entry(item, cat_info.by_id, default_cat, alloc_id);
		if (res.error) {
			skipped++;
			if (length(warnings) < 20)
				push(warnings, res.error);
			continue;
		}
		for (let w in (res.warnings || [])) {
			if (length(warnings) < 20)
				push(warnings, w);
		}
		let entry = res.entry;
		let match_id = null;
		if (exists(by_id, entry.id)) {
			match_id = entry.id;
		} else if (merge_union && exists(by_name_any, lc(entry.name))) {
			match_id = by_name_any[lc(entry.name)];
			entry.id = match_id;
		} else if (!has_explicit_id) {
			let nk = lc(entry.cat) + '\n' + lc(entry.name);
			if (exists(by_name_cat, nk)) {
				match_id = by_name_cat[nk];
				entry.id = match_id;
			}
		}

		if (match_id != null) {
			if (merge_union && mode == 'merge') {
				let prev = by_id[match_id];
				let merged_doms = merge_unique_sorted(prev.domains, entry.domains, false);
				let merged_tcp = merge_unique_sorted(prev.tcp, entry.tcp, true);
				let merged_udp = merge_unique_sorted(prev.udp, entry.udp, true);
				let merged = {
					id: prev.id,
					name: prev.name,
					cat: prev.cat,
					qos_class: prev.qos_class
				};
				if (length(merged_doms) > 0) merged.domains = merged_doms;
				if (length(merged_tcp) > 0) merged.tcp = merged_tcp;
				if (length(merged_udp) > 0) merged.udp = merged_udp;
				entry = merged;
			}
			base_apps[idx_by_id[match_id]] = entry;
			by_id[match_id] = entry;
			by_name_cat[lc(entry.cat) + '\n' + lc(entry.name)] = match_id;
			by_name_any[lc(entry.name)] = match_id;
			updated++;
		} else {
			if (length(base_apps) >= APP_CATALOG_MAX_APPS) {
				skipped++;
				if (length(warnings) < 20)
					push(warnings, `Catalog limit (${APP_CATALOG_MAX_APPS}) exceeded; skipped "${entry.name}"`);
				continue;
			}
			idx_by_id[entry.id] = length(base_apps);
			by_id[entry.id] = entry;
			by_name_cat[lc(entry.cat) + '\n' + lc(entry.name)] = entry.id;
			if (!exists(by_name_any, lc(entry.name)))
				by_name_any[lc(entry.name)] = entry.id;
			push(base_apps, entry);
			added++;
		}
	}

	if (added == 0 && updated == 0)
		return { ok: false, error: length(warnings) ? warnings[0] : 'No valid app signatures parsed', warnings, skipped };
	if (mode == 'replace' && length(base_apps) == 0)
		return { ok: false, error: 'Replace import produced an empty result; cancelled to avoid clearing the catalog' };

	let doc = rebuild_catalog_doc({
		version: meta_version || existing_catalog.version,
		source: existing_catalog.source,
		categories: cat_info.list
	}, base_apps);

	let dom_seen = {};
	for (let a in doc.apps) {
		for (let d in (a.domains || []))
			dom_seen[d] = true;
	}

	return {
		ok: true,
		format: fmt,
		mode,
		added,
		updated,
		skipped,
		warnings,
		total_apps: length(doc.apps),
		total_domains: length(keys(dom_seen)),
		catalog_doc: doc
	};
};

function chunk_array(arr, size) {
	let out = [];
	for (let i = 0; i < length(arr); i += size)
		push(out, slice(arr, i, i + size));
	return out;
}

export function build_app_plan(enabled, app_sections, catalog) {
	let empty = {
		sets_nft: [],
		rule_stmts: [],
		dnsmasq_conf: '',
		active_cos_sets: [],
		domain_count: 0,
		port_count: 0,
		rule_count: 0,
		warnings: []
	};
	if (!enabled || type(app_sections) != 'array' || !length(app_sections))
		return empty;
	if (catalog == null)
		catalog = load_app_catalog();
	if (!length(catalog.apps))
		return empty;

	let warnings = [];
	let app_rule_stmts = [];
	let cat_rule_stmts = [];
	let seen_stmt = {};
	let domain_winner = {};
	let total_ports = 0;

	for (let sec in app_sections) {
		if (!is_truthy(sec.enabled ?? '1'))
			continue;

		let sec_name = sanitize_comment(sec['.name'] || 'app');
		let cos = parse_uint(sec.cos, 0, COS_MAX);
		if (cos == null) {
			push(warnings, `App rule '${sec_name}' skipped: invalid CoS '${sec.cos || ''}'`);
			continue;
		}
		let dscp_set = null;
		if (trim('' + (sec.dscp_set ?? '')) != '') {
			dscp_set = parse_dscp(sec.dscp_set);
			if (dscp_set == null) {
				push(warnings, `App rule '${sec_name}' skipped: invalid dscp_set`);
				continue;
			}
		}

		let mtype = sec.match_type == 'app' ? 'app' : 'category';
		let matched_apps = [];
		if (mtype == 'app') {
			let aid = trim('' + (sec.app_id ?? ''));
			if (aid != '' && exists(catalog.by_id, aid))
				push(matched_apps, catalog.by_id[aid]);
		} else {
			let cid = trim('' + (sec.category ?? ''));
			if (cid != '' && exists(catalog.by_cat, cid))
				matched_apps = catalog.by_cat[cid];
		}
		if (!length(matched_apps)) {
			push(warnings, `App rule '${sec_name}' skipped: unknown target`);
			continue;
		}

		let tcp_set = {};
		let udp_set = {};
		let is_app = (mtype == 'app');

		for (let app in matched_apps) {
			for (let p in (app.tcp || []))
				tcp_set['' + p] = true;
			for (let p in (app.udp || []))
				udp_set['' + p] = true;
			for (let dom in (app.domains || [])) {
				let d = normalize_domain(dom);
				if (d == null)
					continue;
				let prev = domain_winner[d];
				if (prev == null ||
				    (is_app && !prev.is_app) ||
				    (is_app == prev.is_app && cos > prev.cos)) {
					domain_winner[d] = { cos, dscp_set, is_app };
				}
			}
		}

		let tag = 'bcm685xx-qos:__app_' + sec_name;
		let tcp_list = sort(keys(tcp_set));
		let udp_list = sort(keys(udp_set));
		total_ports += length(tcp_list) + length(udp_list);

		let ctm_hex = sprintf('0x%08x', 0x08000000 | ((cos & 7) << 24));
		let ctm_stmt = `ct mark set ct mark & 0xf0ffffff | ${ctm_hex}`;
		for (let pair in [['tcp', tcp_list], ['udp', udp_list]]) {
			let l4 = pair[0];
			let plist = pair[1];
			for (let chunk in chunk_array(plist, 48)) {
				let expr = format_port_expr(join(',', chunk));
				if (expr == null)
					continue;
				for (let dir_key in ['dport', 'sport']) {
					let target_stmts = is_app ? app_rule_stmts : cat_rule_stmts;
					if (dscp_set != null) {
						for (let fam in ['ip', 'ip6']) {
							let s = `\t\tmeta nfproto ${fam == 'ip' ? 'ipv4' : 'ipv6'} ${l4} ${dir_key} ${expr} ${fam} dscp set ${dscp_set} ${ctm_stmt} counter meta priority set 0:${cos} return comment "${tag}"`;
							if (!exists(seen_stmt, s)) {
								seen_stmt[s] = true;
								push(target_stmts, s);
							}
						}
					} else {
						let s = `\t\t${l4} ${dir_key} ${expr} ${ctm_stmt} counter meta priority set 0:${cos} return comment "${tag}"`;
						if (!exists(seen_stmt, s)) {
							seen_stmt[s] = true;
							push(target_stmts, s);
						}
					}
				}
			}
		}
	}

	let doms_by_cos = {};
	let dscp_by_cos = {};
	let all_doms = sort(keys(domain_winner));
	for (let d in all_doms) {
		let info = domain_winner[d];
		let ck = '' + info.cos;
		if (!exists(doms_by_cos, ck))
			doms_by_cos[ck] = [];
		push(doms_by_cos[ck], d);
		if (info.dscp_set != null && !exists(dscp_by_cos, ck))
			dscp_by_cos[ck] = info.dscp_set;
	}

	let sets_nft = [];
	let dom_stmts = [];
	let dns_lines = [];
	let active_cos_sets = [];
	let cos_keys = sort(keys(doms_by_cos), (a, b) => (+b) - (+a));

	for (let ck in cos_keys) {
		let cos = +ck;
		let dlist = doms_by_cos[ck];
		let set4 = `bcm685xx_qos_app_c${cos}_v4`;
		let set6 = `bcm685xx_qos_app_c${cos}_v6`;
		let dscp_set = exists(dscp_by_cos, ck) ? dscp_by_cos[ck] : null;
		let tag = `bcm685xx-qos:__app_dom_c${cos}`;
		push(active_cos_sets, cos);

		push(sets_nft, [
			`set ${set4} {`,
			'\ttype ipv4_addr',
			'\tflags timeout',
			'\ttimeout 12h',
			'}',
			`set ${set6} {`,
			'\ttype ipv6_addr',
			'\tflags timeout',
			'\ttimeout 12h',
			'}'
		]);

		let d4 = dscp_set != null ? ` ip dscp set ${dscp_set}` : '';
		let d6 = dscp_set != null ? ` ip6 dscp set ${dscp_set}` : '';
		let ctm_hex = sprintf('0x%08x', 0x08000000 | ((cos & 7) << 24));
		let ctm_stmt = `ct mark set ct mark & 0xf0ffffff | ${ctm_hex}`;
		push(dom_stmts, `\t\tip daddr @${set4}${d4} ${ctm_stmt} counter meta priority set 0:${cos} return comment "${tag}"`);
		push(dom_stmts, `\t\tip saddr @${set4}${d4} ${ctm_stmt} counter meta priority set 0:${cos} return comment "${tag}"`);
		push(dom_stmts, `\t\tip6 daddr @${set6}${d6} ${ctm_stmt} counter meta priority set 0:${cos} return comment "${tag}"`);
		push(dom_stmts, `\t\tip6 saddr @${set6}${d6} ${ctm_stmt} counter meta priority set 0:${cos} return comment "${tag}"`);

		for (let chunk in chunk_array(dlist, 10))
			push(dns_lines, `nftset=/${join('/', chunk)}/4#inet#fw4#${set4},6#inet#fw4#${set6}`);
	}

	let all_stmts = [...dom_stmts, ...app_rule_stmts, ...cat_rule_stmts];
	let flat_sets = [];
	for (let blk in sets_nft)
		push(flat_sets, join('\n', blk));

	let dnsmasq_conf = length(dns_lines)
		? ('# Managed by luci-app-bcm685xx-qos — do not edit manually\n' + join('\n', dns_lines) + '\n')
		: '';

	return {
		sets_nft: flat_sets,
		rule_stmts: all_stmts,
		dnsmasq_conf,
		active_cos_sets,
		domain_count: length(all_doms),
		port_count: total_ports,
		rule_count: length(all_stmts),
		warnings
	};
};

const ETS_PRIOMAP_LIST = ['7', '6', '5', '4', '3', '2', '1', '0', '7', '6', '5', '4', '3', '2', '1', '0'];
const ETS_PRIOMAP_STR = join(' ', ETS_PRIOMAP_LIST);

export function parse_tc_rate_kbps(str) {
	if (str == null)
		return null;
	let s = lc(trim('' + str));
	let m = match(s, /^([0-9]+(\.[0-9]+)?)(bit|kbit|mbit|gbit|tbit|bps|kbps|mbps|gbps)$/);
	if (m == null)
		return null;
	let val = +m[1];
	let unit = m[3];
	let kbps;
	if (unit == 'bit')
		kbps = val / 1000.0;
	else if (unit == 'kbit')
		kbps = val;
	else if (unit == 'mbit')
		kbps = val * 1000.0;
	else if (unit == 'gbit')
		kbps = val * 1000000.0;
	else if (unit == 'tbit')
		kbps = val * 1000000000.0;
	else if (unit == 'bps')
		kbps = val * 8.0 / 1000.0;
	else if (unit == 'kbps')
		kbps = val * 8.0;
	else if (unit == 'mbps')
		kbps = val * 8000.0;
	else if (unit == 'gbps')
		kbps = val * 8000000.0;
	else
		return null;
	return int(kbps + 0.5);
};

export function parse_tc_size_bytes(str) {
	if (str == null)
		return null;
	let s = lc(trim('' + str));
	let m = match(s, /^([0-9]+(\.[0-9]+)?)(b|kb|kib|k|mb|mib|m|gb|gib|g)?$/);
	if (m == null)
		return null;
	let val = +m[1];
	let unit = m[3] || 'b';
	let bytes;
	if (unit == 'b')
		bytes = val;
	else if (unit == 'kb' || unit == 'kib' || unit == 'k')
		bytes = val * 1024.0;
	else if (unit == 'mb' || unit == 'mib' || unit == 'm')
		bytes = val * 1048576.0;
	else if (unit == 'gb' || unit == 'gib' || unit == 'g')
		bytes = val * 1073741824.0;
	else
		return null;
	return int(bytes + 0.5);
};

/**
 * Parse `tc [-s] qdisc show dev <dev>` output, extracting both outer TBF
 * port shaper and inner (or root) 8-VoQ ETS/SP scheduler so coexisting
 * `root 1: tbf` + `parent 1:1 10: ets` is accurately represented.
 */
export function parse_tc_qdisc(qdisc_raw) {
	let out = {
		mode: 'none',
		sched_mode: 'none',
		has_tbf: false,
		has_ets: false,
		has_mqprio: false,
		has_cake: false,
		has_fq_codel: false,
		tbf_handle: null,
		tbf_is_root: false,
		cake_handle: null,
		cake_is_root: false,
		cake_diffserv: null,
		cake_bandwidth_kbps: null,
		rate: null,
		rate_kbps: null,
		burst: null,
		burst_bytes: null,
		ets_handle: null,
		ets_parent: null,
		bands: 0,
		strict: 0,
		quanta: [],
		priomap: null,
		shaper: null
	};
	if (qdisc_raw == null || trim('' + qdisc_raw) == '')
		return out;

	for (let raw_line in split('' + qdisc_raw, '\n')) {
		let line = trim(raw_line);
		if (substr(line, 0, 6) != 'qdisc ')
			continue;

		let cake_m = match(line, /^qdisc cake ([0-9a-fA-F]+:)[ \t]+(root|parent[ \t]+[0-9a-fA-F:]+)([ \t]|$)/);
		if (cake_m != null) {
			out.has_cake = true;
			out.cake_handle = cake_m[1];
			out.cake_is_root = (cake_m[2] == 'root');
			let bw_m = match(line, /[ \t]bandwidth[ \t]+([^ \t\n]+)/);
			if (bw_m != null && bw_m[1] != 'unlimited') {
				out.cake_bandwidth_kbps = parse_tc_rate_kbps(bw_m[1]);
				out.rate = bw_m[1];
				out.rate_kbps = out.cake_bandwidth_kbps;
				out.shaper = {
					rate: out.rate,
					rate_kbps: out.rate_kbps,
					burst: null,
					burst_bytes: null
				};
			}
			let ds_m = match(line, /\b(diffserv8|diffserv4|diffserv3|besteffort|precedence)\b/);
			if (ds_m != null)
				out.cake_diffserv = ds_m[1];
			continue;
		}

		let fq_m = match(line, /^qdisc fq_codel ([0-9a-fA-F]+:)[ \t]+(root|parent[ \t]+[0-9a-fA-F:]+)([ \t]|$)/);
		if (fq_m != null) {
			out.has_fq_codel = true;
			continue;
		}

		let tbf_m = match(line, /^qdisc tbf ([0-9a-fA-F]+:)[ \t]+(root|parent[ \t]+[0-9a-fA-F:]+)([ \t]|$)/);
		if (tbf_m != null) {
			let rate_m = match(line, /[ \t]rate[ \t]+([^ \t\n]+)/);
			let burst_m = match(line, /[ \t]burst[ \t]+([^ \t\n]+)/);
			if (rate_m != null && burst_m != null) {
				out.has_tbf = true;
				out.tbf_handle = tbf_m[1];
				out.tbf_is_root = (tbf_m[2] == 'root');
				out.rate = rate_m[1];
				out.rate_kbps = parse_tc_rate_kbps(rate_m[1]);
				out.burst = burst_m[1];
				out.burst_bytes = parse_tc_size_bytes(burst_m[1]);
				out.shaper = {
					rate: out.rate,
					rate_kbps: out.rate_kbps,
					burst: out.burst,
					burst_bytes: out.burst_bytes
				};
				continue;
			}
		}

		let ets_m = match(line, /^qdisc ets ([0-9a-fA-F]+:)[ \t]+(root|parent[ \t]+([0-9a-fA-F:]+))([ \t]|$)/);
		if (ets_m != null) {
			let bands_m = match(line, /[ \t]bands[ \t]+([0-9]+)/);
			if (bands_m != null) {
				let strict_m = match(line, /[ \t]strict[ \t]+([0-9]+)/);
				let quanta_m = match(line, /[ \t]quanta[ \t]+([0-9]+([ \t]+[0-9]+)*)/);
				let prio_m = match(line, /[ \t]priomap[ \t]+([0-9]+([ \t]+[0-9]+)*)/);
				out.has_ets = true;
				out.ets_handle = ets_m[1];
				out.ets_parent = (ets_m[2] == 'root') ? 'root' : ets_m[3];
				out.bands = +bands_m[1];
				out.strict = strict_m != null ? +strict_m[1] : 0;
				out.quanta = quanta_m != null ? map(split(trim(quanta_m[1]), /[ \t]+/), x => +x) : [];
				out.priomap = prio_m != null ? join(' ', split(trim(prio_m[1]), /[ \t]+/)) : null;
				continue;
			}
		}

		if (!out.has_ets && match(line, /^qdisc mqprio[ \t]+/) != null) {
			out.has_mqprio = true;
			out.bands = VOQ_COUNT;
			out.strict = VOQ_COUNT;
		}
	}

	if (out.has_cake && out.cake_is_root)
		out.sched_mode = 'cake';
	else if (out.has_ets)
		out.sched_mode = (out.strict == VOQ_COUNT) ? 'sp' : 'ets';
	else if (out.has_mqprio)
		out.sched_mode = 'sp';
	else if (out.has_fq_codel)
		out.sched_mode = 'fq_codel';

	if (out.has_cake && out.cake_is_root)
		out.mode = 'cake';
	else if (out.has_tbf && out.sched_mode == 'sp')
		out.mode = 'tbf+sp';
	else if (out.has_tbf && out.sched_mode == 'ets')
		out.mode = 'tbf+ets';
	else if (out.has_tbf && out.sched_mode == 'fq_codel')
		out.mode = 'tbf+fq_codel';
	else if (out.has_tbf)
		out.mode = 'tbf';
	else
		out.mode = out.sched_mode;

	return out;
};

/**
 * Build validated tc argv arrays for a single BCM685xx port section.
 * Supports:
 *   - 'cake'     : Linux CAKE DiffServ8/DiffServ4 SQM with optional bandwidth cap
 *   - 'ets'      : 8-VoQ SP+WRR (optional root 1: tbf + parent 1:1 10: ets)
 *   - 'sp'       : 8-VoQ Strict Priority
 *   - 'fq_codel' : FQ-CoDel AQM (optional root 1: tbf + child fq_codel)
 *   - 'none'     : default kernel qdisc (or root TBF if shaper_kbps > 0)
 * Plus optional IFB CAKE or flower police ingress shaping and CNPL hardware policer metadata.
 */
export function build_port_tc_plan(sec) {
	sec = sec || {};
	let dev = trim('' + (sec.device ?? ''));
	if (!valid_netdev_name(dev))
		return { error: `Invalid device name '${dev}'` };

	let missing_fields = [];
	let enabled_missing = (sec.enabled == null || trim('' + sec.enabled) == '');
	if (enabled_missing)
		push(missing_fields, 'enabled');

	let enabled = is_truthy(sec.enabled ?? '1');
	let mode_missing = enabled && (sec.egress_mode == null || trim('' + sec.egress_mode) == '');
	if (mode_missing)
		push(missing_fields, 'egress_mode');

	let raw_mode = enabled ? lc(trim('' + (sec.egress_mode ?? 'none'))) : 'none';
	let legacy_tbf = false;
	let egress_mode = raw_mode;
	if (egress_mode == 'mqprio') {
		egress_mode = 'sp';
	} else if (egress_mode == 'tbf') {
		egress_mode = 'none';
		legacy_tbf = true;
	} else if (egress_mode == 'default') {
		egress_mode = 'none';
	} else if (egress_mode != 'none' && egress_mode != 'ets' && egress_mode != 'sp' && egress_mode != 'cake' && egress_mode != 'fq_codel') {
		return { error: `Unsupported egress_mode '${raw_mode}' on ${dev}` };
	}

	let shaper_kbps = 0;
	let shaper_burst = 0;
	let cake_diffserv = lc(trim('' + (sec.cake_diffserv ?? 'diffserv8')));
	if (cake_diffserv != 'diffserv8' && cake_diffserv != 'diffserv4' && cake_diffserv != 'diffserv3' && cake_diffserv != 'besteffort')
		cake_diffserv = 'diffserv8';
	let cake_overhead = parse_uint(sec.cake_overhead ?? '0', 0, 128) ?? 0;
	let cake_nat = is_truthy(sec.cake_nat ?? '1');
	let cake_wash = is_truthy(sec.cake_wash ?? '0');

	if (enabled) {
		let rate_raw = sec.shaper_kbps;
		let rate_str = rate_raw == null ? '' : trim('' + rate_raw);
		if (rate_str != '') {
			let parsed = parse_uint(rate_str, 0, HOSTPOL_RATE_MAX_KBPS);
			if (parsed == null)
				return { error: `Invalid shaper parameters on ${dev}` };
			shaper_kbps = parsed;
		}
		if (legacy_tbf && shaper_kbps == 0)
			return { error: `Invalid TBF shaper parameters on ${dev}` };

		if (shaper_kbps > 0 && egress_mode != 'cake') {
			let burst_raw = sec.shaper_burst;
			let burst_str = (burst_raw == null || trim('' + burst_raw) == '')
				? ('' + TBF_DEFAULT_BURST)
				: trim('' + burst_raw);
			let burst = parse_uint(burst_str, INGRESS_MIN_BURST, TBF_MAX_BURST);
			if (burst == null)
				return { error: `Invalid TBF burst on ${dev}` };
			if (burst < TBF_MIN_BURST)
				burst = TBF_MIN_BURST;
			shaper_burst = burst;
		}
	}

	let strict_bands = 0;
	let quanta = [];
	if (egress_mode == 'sp') {
		strict_bands = VOQ_COUNT;
	} else if (egress_mode == 'ets') {
		let sb_raw = sec.strict_bands;
		if (sb_raw == null || trim('' + sb_raw) == '')
			push(missing_fields, 'strict_bands');
		let sb = parse_uint(sb_raw ?? '2', 0, VOQ_COUNT);
		if (sb == null)
			return { error: `Invalid strict_bands on ${dev}` };
		strict_bands = sb;
		if (strict_bands < VOQ_COUNT) {
			for (let q = VOQ_COUNT - 1 - strict_bands; q >= 0; q--) {
				let qv = parse_uint(sec['quantum_' + q] ?? '1500', 256, 65535);
				if (qv == null)
					return { error: `Invalid quantum_${q} on ${dev}` };
				push(quanta, qv);
			}
		}
	}

	let egress_cmds = [];
	let tbf_cmd = null;
	let tbf_change_cmd = null;
	let tbf_fifo_cmd = null;
	let ets_cmd = null;
	let cake_cmd = null;
	let cake_change_cmd = null;

	if (enabled && egress_mode == 'cake') {
		cake_cmd = ['tc', 'qdisc', 'replace', 'dev', dev, 'root', 'handle', '1:', 'cake'];
		cake_change_cmd = ['tc', 'qdisc', 'change', 'dev', dev, 'root', 'handle', '1:', 'cake'];
		let add_opts = (cmd) => {
			if (shaper_kbps > 0) push(cmd, 'bandwidth', shaper_kbps + 'kbit');
			else push(cmd, 'unlimited');
			push(cmd, cake_diffserv, 'dual-srchost');
			if (cake_nat) push(cmd, 'nat');
			if (cake_wash) push(cmd, 'wash');
			if (cake_overhead > 0) push(cmd, 'overhead', '' + cake_overhead);
			else push(cmd, 'ethernet');
		};
		add_opts(cake_cmd);
		add_opts(cake_change_cmd);
		push(egress_cmds, cake_cmd);
	} else if (enabled) {
		if (shaper_kbps > 0) {
			let tbf_limit = int((shaper_kbps * 25) / 4) + shaper_burst;
			if (tbf_limit < shaper_burst * 2) tbf_limit = shaper_burst * 2;
			if (tbf_limit > 1073741824) tbf_limit = 1073741824;
			tbf_cmd = [
				'tc', 'qdisc', 'replace', 'dev', dev, 'root', 'handle', '1:', 'tbf',
				'rate', shaper_kbps + 'kbit', 'burst', '' + shaper_burst, 'latency', '50ms'
			];
			tbf_change_cmd = [
				'tc', 'qdisc', 'change', 'dev', dev, 'root', 'handle', '1:', 'tbf',
				'rate', shaper_kbps + 'kbit', 'burst', '' + shaper_burst, 'latency', '50ms'
			];
			tbf_fifo_cmd = [
				'tc', 'qdisc', 'replace', 'dev', dev, 'parent', '1:1', 'bfifo',
				'limit', '' + tbf_limit
			];
			push(egress_cmds, tbf_cmd);
		}
		if (egress_mode == 'sp' || egress_mode == 'ets') {
			let cmd = (shaper_kbps > 0)
				? ['tc', 'qdisc', 'replace', 'dev', dev, 'parent', '1:1', 'handle', '10:', 'ets', 'bands', '8', 'strict', '' + strict_bands]
				: ['tc', 'qdisc', 'replace', 'dev', dev, 'root', 'handle', '1:', 'ets', 'bands', '8', 'strict', '' + strict_bands];
			if (length(quanta) > 0) {
				push(cmd, 'quanta');
				for (let qv in quanta) push(cmd, '' + qv);
			}
			push(cmd, 'priomap', ...ETS_PRIOMAP_LIST);
			ets_cmd = cmd;
			push(egress_cmds, ets_cmd);
		} else if (egress_mode == 'fq_codel') {
			let fq_cmd = (shaper_kbps > 0)
				? ['tc', 'qdisc', 'replace', 'dev', dev, 'parent', '1:1', 'handle', '10:', 'fq_codel', 'ecn']
				: ['tc', 'qdisc', 'replace', 'dev', dev, 'root', 'handle', '1:', 'fq_codel', 'ecn'];
			push(egress_cmds, fq_cmd);
		}
	}

	let ingress_cmds = [];
	let ingress_enable = enabled && is_truthy(sec.ingress_enable ?? '0');
	let ingress_mode = lc(trim('' + (sec.ingress_mode ?? 'ifb_cake')));
	if (ingress_mode != 'ifb_cake' && ingress_mode != 'police')
		ingress_mode = 'ifb_cake';
	let ifb_dev = 'ifb4' + substr(replace(dev, /[^a-zA-Z0-9]/g, ''), 0, 10);
	if (ingress_enable) {
		let cir = parse_uint(sec.ingress_cir_kbps, 1, HOSTPOL_RATE_MAX_KBPS);
		let pir = parse_uint(sec.ingress_pir_kbps ?? sec.ingress_cir_kbps, 1, HOSTPOL_RATE_MAX_KBPS);
		let burst = parse_uint(sec.ingress_burst ?? ('' + TBF_DEFAULT_BURST), INGRESS_MIN_BURST, TBF_MAX_BURST);
		if (cir == null || pir == null || burst == null)
			return { error: `Invalid ingress policer parameters on ${dev}` };
		if (pir < cir) pir = cir;
		if (ingress_mode == 'ifb_cake') {
			push(ingress_cmds, ['ip', 'link', 'add', 'name', ifb_dev, 'type', 'ifb']);
			push(ingress_cmds, ['ip', 'link', 'set', 'dev', ifb_dev, 'up']);
			push(ingress_cmds, ['tc', 'qdisc', 'replace', 'dev', dev, 'handle', 'ffff:', 'ingress']);
			push(ingress_cmds, ['tc', 'filter', 'replace', 'dev', dev, 'parent', 'ffff:', 'protocol', 'all', 'pref', '10', 'matchall', 'action', 'mirred', 'egress', 'redirect', 'dev', ifb_dev]);
			let icake = ['tc', 'qdisc', 'replace', 'dev', ifb_dev, 'root', 'cake', 'bandwidth', cir + 'kbit', cake_diffserv, 'dual-dsthost', 'ingress'];
			if (cake_nat) push(icake, 'nat');
			if (cake_wash) push(icake, 'wash');
			push(ingress_cmds, icake);
		} else {
			push(ingress_cmds, ['tc', 'qdisc', 'replace', 'dev', dev, 'clsact']);
			let filter_cmd = [
				'tc', 'filter', 'replace', 'dev', dev, 'ingress',
				'protocol', 'all', 'pref', '10', 'flower',
				'action', 'police', 'rate', cir + 'kbit'
			];
			if (pir > cir)
				push(filter_cmd, 'peakrate', pir + 'kbit', 'mtu', '16384');
			push(filter_cmd, 'burst', '' + burst, 'conform-exceed', 'drop/ok');
			push(ingress_cmds, filter_cmd);
		}
	}

	let cnpl_enable = enabled && is_truthy(sec.cnpl_enable ?? '0');
	let cnpl_cir_kbps = parse_uint(sec.cnpl_cir_kbps ?? '0', 0, HOSTPOL_RATE_MAX_KBPS) ?? 0;
	let cnpl_pir_kbps = parse_uint(sec.cnpl_pir_kbps ?? '0', 0, HOSTPOL_RATE_MAX_KBPS) ?? 0;
	let cnpl_burst_kb = parse_uint(sec.cnpl_burst_kb ?? '64', 1, 4096) ?? 64;

	return {
		device: dev,
		enabled,
		missing_fields,
		egress_mode,
		shaper_kbps,
		shaper_burst,
		cake_diffserv,
		cake_overhead,
		cake_nat,
		cake_wash,
		strict_bands,
		quanta,
		tbf_cmd,
		tbf_change_cmd,
		tbf_fifo_cmd,
		ets_cmd,
		cake_cmd,
		cake_change_cmd,
		egress_cmds,
		root_cmd: length(egress_cmds) > 0 ? egress_cmds[0] : null,
		ingress_enable,
		ingress_mode,
		ifb_dev,
		ingress_cmds,
		cnpl_enable,
		cnpl_cir_kbps,
		cnpl_pir_kbps,
		cnpl_burst_kb
	};
};

export function check_port_preflight(plan, st, live_only) {
	if (live_only || !plan || !plan.enabled)
		return { ok: true, missing: [], reason: null };

	let missing = plan.missing_fields || [];
	let critical = [];
	for (let f in missing) {
		if (f == 'egress_mode' || f == 'strict_bands')
			push(critical, f);
	}
	if (length(critical) == 0)
		return { ok: true, missing: [], reason: null };

	return {
		ok: false,
		missing,
		reason: `port ${plan.device}: refusing incomplete port UCI section (missing: ${join(', ', missing)}); preserving existing live qdisc`
	};
};

export function build_port_rollback_cmds(dev, live) {
	let cmds = [];
	if (!valid_netdev_name(dev))
		return cmds;

	if (live != null && live.has_cake && live.cake_is_root) {
		let c = ['tc', 'qdisc', 'replace', 'dev', dev, 'root', 'handle', '1:', 'cake'];
		if ((live.cake_bandwidth_kbps || 0) > 0)
			push(c, 'bandwidth', live.cake_bandwidth_kbps + 'kbit');
		else
			push(c, 'unlimited');
		push(c, live.cake_diffserv || 'diffserv8', 'dual-srchost', 'nat');
		push(cmds, c);
		return cmds;
	}

	let has_tbf = (live != null && live.has_tbf && live.tbf_is_root && (live.rate_kbps || 0) > 0);
	let has_ets = (live != null && live.has_ets && live.bands == VOQ_COUNT);
	if (!has_tbf && !has_ets) {
		push(cmds, ['tc', 'qdisc', 'del', 'dev', dev, 'root']);
		return cmds;
	}

	if (has_tbf) {
		let burst = live.burst_bytes || TBF_DEFAULT_BURST;
		if (burst < TBF_MIN_BURST) burst = TBF_MIN_BURST;
		if (burst > TBF_MAX_BURST) burst = TBF_MAX_BURST;
		push(cmds, [
			'tc', 'qdisc', 'replace', 'dev', dev, 'root', 'handle', '1:', 'tbf',
			'rate', live.rate_kbps + 'kbit', 'burst', '' + burst, 'latency', '50ms'
		]);
	}

	if (has_ets) {
		let strict = live.strict ?? 0;
		let cmd = has_tbf
			? ['tc', 'qdisc', 'replace', 'dev', dev, 'parent', '1:1', 'handle', '10:', 'ets', 'bands', '8', 'strict', '' + strict]
			: ['tc', 'qdisc', 'replace', 'dev', dev, 'root', 'handle', '1:', 'ets', 'bands', '8', 'strict', '' + strict];
		if (strict < VOQ_COUNT && length(live.quanta || []) == VOQ_COUNT - strict) {
			push(cmd, 'quanta');
			for (let qv in live.quanta) push(cmd, '' + qv);
		}
		if (live.priomap) {
			push(cmd, 'priomap');
			for (let p in split(trim(live.priomap), /[ \t]+/))
				if (p != '') push(cmd, p);
		} else {
			push(cmd, 'priomap', ...ETS_PRIOMAP_LIST);
		}
		push(cmds, cmd);
	}

	return cmds;
};

export function match_port_tc_live(qdisc_out, plan) {
	let live = parse_tc_qdisc(qdisc_out);
	let want_cake = (plan != null && plan.egress_mode == 'cake');
	let want_fq = (plan != null && plan.egress_mode == 'fq_codel');
	let want_tbf = (plan != null && !want_cake && (plan.shaper_kbps || 0) > 0);
	let want_ets = (plan != null && (plan.egress_mode == 'ets' || plan.egress_mode == 'sp'));

	if (want_cake) {
		let cake_root = (live.has_cake && live.cake_is_root && live.cake_handle == '1:');
		let want_bw = plan.shaper_kbps || 0;
		let live_bw = live.cake_bandwidth_kbps || 0;
		let bw_ok = want_bw == 0 ? live_bw == 0 : (live_bw >= want_bw - 2 && live_bw <= want_bw + 2);
		let ds_ok = (live.cake_diffserv == (plan.cake_diffserv || 'diffserv8'));
		return {
			live,
			want_cake: true,
			want_tbf: false,
			want_ets: false,
			tbf_root_present: false,
			tbf_ok: false,
			ets_ok: false,
			cake_ok: cake_root && bw_ok && ds_ok,
			full_match: cake_root && bw_ok && ds_ok,
			can_hot_change_tbf: false,
			can_hot_change_cake: cake_root && !(bw_ok && ds_ok)
		};
	}

	let tbf_root_present = (live.has_tbf && live.tbf_is_root && live.tbf_handle == '1:');
	let expect_rate = (want_tbf && plan.shaper_kbps >= 1000000)
		? (int(plan.shaper_kbps / 1000) * 1000)
		: (plan ? plan.shaper_kbps : 0);
	let tbf_ok = !want_tbf ? !live.has_tbf : (
		tbf_root_present &&
		live.rate_kbps != null &&
		(live.rate_kbps >= expect_rate - 1 && live.rate_kbps <= expect_rate + 1) &&
		live.burst_bytes != null &&
		(live.burst_bytes >= plan.shaper_burst - 1024 && live.burst_bytes <= plan.shaper_burst + 1024)
	);

	let ets_ok = false;
	if (want_fq) {
		ets_ok = live.has_fq_codel && !live.has_ets && !live.has_cake;
	} else if (!want_ets) {
		ets_ok = (!live.has_ets && !live.has_mqprio && !live.has_cake);
	} else {
		let expect_parent = want_tbf ? '1:1' : 'root';
		let expect_handle = want_tbf ? '10:' : '1:';
		let q_match = (length(live.quanta) == length(plan.quanta || []));
		if (q_match) {
			for (let i = 0; i < length(live.quanta); i++) {
				if (live.quanta[i] != plan.quanta[i]) {
					q_match = false;
					break;
				}
			}
		}
		ets_ok = (
			live.has_ets &&
			live.ets_parent == expect_parent &&
			live.ets_handle == expect_handle &&
			live.bands == VOQ_COUNT &&
			live.strict == (plan.strict_bands || 0) &&
			q_match &&
			live.priomap == ETS_PRIOMAP_STR
		);
	}

	return {
		live,
		want_cake: false,
		want_tbf,
		want_ets,
		tbf_root_present,
		tbf_ok,
		ets_ok,
		cake_ok: false,
		full_match: tbf_ok && ets_ok,
		can_hot_change_tbf: want_tbf && tbf_root_present && !tbf_ok,
		can_hot_change_cake: false
	};
};

/* =========================================================================
 * Broadcom BCM68560_B1 (BCM685xx) Hardware Runner / CNPL / QM / DPI / DoS
 * & ARMv8 Crypto / nftables Native Telemetry Parsers
 * ========================================================================= */

export const BCM6856_UNIMAC_PORTS = [
	{ port: 0, ifname: 'eth3', label: 'LAN1 (EGPHY 1G)', role: 'lan' },
	{ port: 1, ifname: 'eth2', label: 'LAN2 (EGPHY 1G)', role: 'lan' },
	{ port: 2, ifname: 'eth1', label: 'LAN3 (EGPHY 1G)', role: 'lan' },
	{ port: 3, ifname: 'port3', label: 'UNIMAC Port 3', role: 'internal' },
	{ port: 4, ifname: 'port4', label: 'UNIMAC Port 4', role: 'internal' },
	{ port: 5, ifname: 'eth0', label: 'WAN / 2.5G YT8821C', role: 'wan' },
	{ port: 6, ifname: 'pon0', label: 'PON / Optical (WAN)', role: 'pon' }
];

function is_uint_fast(s) {
	let len = length(s);
	if (len == 0)
		return false;
	for (let i = 0; i < len; i++) {
		let c = ord(s, i);
		if (c < 48 || c > 57)
			return false;
	}
	return true;
}

function is_int_fast(s) {
	let len = length(s);
	if (len == 0)
		return false;
	let i = (ord(s, 0) == 45) ? 1 : 0; /* '-' */
	if (i >= len)
		return false;
	for (; i < len; i++) {
		let c = ord(s, i);
		if (c < 48 || c > 57)
			return false;
	}
	return true;
}

export function parse_natc_ctrs(text) {
	let out = {
		available: false,
		hits: 0,
		misses: 0,
		cache_hit: 0,
		cache_miss: 0,
		ddr_req: 0,
		ddr_evict: 0,
		ddr_block: 0,
		tables: [],
		tbl0: null,
		tbl1: null
	};
	if (text == null || trim('' + text) == '')
		return out;
	for (let raw in split('' + text, '\n')) {
		let s = trim(raw);
		if (s == '')
			continue;
		let cols = [];
		for (let tok in split(s, ' ')) {
			if (tok != '')
				push(cols, tok);
		}
		if (length(cols) < 6 || !is_uint_fast(cols[0]))
			continue;
		let row = {
			tbl: +cols[0],
			cache_hit: +cols[1],
			cache_miss: +cols[2],
			ddr_req: +cols[3],
			ddr_evict: +cols[4],
			ddr_block: +cols[5]
		};
		out.available = true;
		out.cache_hit += row.cache_hit;
		out.cache_miss += row.cache_miss;
		out.ddr_req += row.ddr_req;
		out.ddr_evict += row.ddr_evict;
		out.ddr_block += row.ddr_block;
		push(out.tables, row);
		if (row.tbl == 0) out.tbl0 = row;
		else if (row.tbl == 1) out.tbl1 = row;
	}
	out.hits = out.cache_hit;
	out.misses = out.cache_miss;
	return out;
};

export function parse_rnr_qos_policer(text) {
	let out = {
		available: false,
		ready: false,
		mode: 'trTCM',
		total_policers: 96,
		active_count: 0,
		green_total: 0,
		yellow_total: 0,
		red_total: 0,
		ports: [],
		by_port: {},
		by_ifname: {}
	};
	if (text == null || trim('' + text) == '')
		return out;

	for (let raw in split('' + text, '\n')) {
		let s = trim(raw);
		if (s == '') continue;
		if (substr(s, 0, 6) == 'ready=') {
			out.available = true;
			for (let tok in split(s, ' ')) {
				if (tok == '') continue;
				let eq = index(tok, '=');
				if (eq <= 0) continue;
				let k = substr(tok, 0, eq);
				let v = substr(tok, eq + 1);
				if (k == 'ready') out.ready = (v == '1');
				else if (k == 'mode') out.mode = v;
				else if (k == 'total_policers') out.total_policers = +v;
				else if (k == 'active') out.active_count = +v;
				else if (k == 'green') out.green_total = +v;
				else if (k == 'yellow') out.yellow_total = +v;
				else if (k == 'red') out.red_total = +v;
			}
			continue;
		}
		if (substr(s, 0, 4) == 'port') {
			let sp = index(s, ' ');
			if (sp <= 4) continue;
			let pidx_s = substr(s, 4, sp - 4);
			if (!is_uint_fast(pidx_s)) continue;
			out.available = true;
			let pidx = +pidx_s;
			let rec = {
				port: pidx,
				ifname: 'port' + pidx,
				enabled: false,
				cir_kbps: 0,
				pir_kbps: 0,
				burst_kb: 0,
				bk_c: 0,
				bk_p: 0,
				cbs_bits: 0,
				pbs_bits: 0,
				green: 0,
				yellow: 0,
				red: 0
			};
			for (let tok in split(substr(s, sp + 1), ' ')) {
				if (tok == '') continue;
				let eq = index(tok, '=');
				if (eq <= 0) continue;
				let k = substr(tok, 0, eq);
				let v = substr(tok, eq + 1);
				if (k == 'ifname') rec.ifname = v;
				else if (k == 'en') rec.enabled = (v == '1');
				else if (k == 'cir_kbps') rec.cir_kbps = +v;
				else if (k == 'pir_kbps') rec.pir_kbps = +v;
				else if (k == 'burst_kb') rec.burst_kb = +v;
				else if (k == 'bk_c') rec.bk_c = +v;
				else if (k == 'bk_p') rec.bk_p = +v;
				else if (k == 'cbs_bits') rec.cbs_bits = +v;
				else if (k == 'pbs_bits') rec.pbs_bits = +v;
				else if (k == 'green') rec.green = +v;
				else if (k == 'yellow') rec.yellow = +v;
				else if (k == 'red') rec.red = +v;
			}
			push(out.ports, rec);
			out.by_port['' + pidx] = rec;
			out.by_ifname[rec.ifname] = rec;
		}
	}
	return out;
};

export function parse_rnr_cores_detail(text) {
	let out = {
		available: false,
		cores: [],
		by_id: {},
		tx_qos: {
			active: false,
			pkts: 0,
			drops: 0,
			q0: 0, q1: 0, q2: 0, q3: 0, q4: 0, q5: 0, q6: 0, q7: 0,
			quanta: [1, 2, 6, 8, 12, 20, 32, 32],
			sp_mask: 0xc0,
			cnpl_green: 0, cnpl_yellow: 0, cnpl_red: 0,
			tx_bytes: 0
		}
	};
	if (text == null || trim('' + text) == '')
		return out;

	let roles = [
		'natc_fastpath', 'tx_qos_engine', 'l7_dpi', 'rx_dma_engine',
		'hash_l2_fdb', 'dos_shield', 'm2u_tunnel', 'rx_dma_rss'
	];

	for (let raw in split('' + text, '\n')) {
		let s = trim(raw);
		if (length(s) < 7 || substr(s, 0, 4) != 'core')
			continue;
		let cid_c = ord(s, 4);
		if (cid_c < 48 || cid_c > 55) /* '0'..'7' */
			continue;
		let sp_c = ord(s, 5);
		if (sp_c != 32 && sp_c != 9)
			continue;
		out.available = true;
		let cid = cid_c - 48;
		let rec = {
			id: cid,
			role: roles[cid] || ('core' + cid),
			powered: false,
			active: false,
			pkts: 0,
			drops: 0,
			s: [0, 0, 0, 0, 0, 0, 0, 0, 0],
			q: null,
			quanta: null,
			sp_mask: null
		};
		for (let tok in split(substr(s, 6), ' ')) {
			if (tok == '') continue;
			let eq = index(tok, '=');
			if (eq <= 0) continue;
			let k = substr(tok, 0, eq);
			let v = substr(tok, eq + 1);
			let klen = length(k);
			if (klen == 2) {
				let c0 = ord(k, 0);
				let c1 = ord(k, 1);
				if (c0 == 115 && c1 >= 48 && c1 <= 56) { /* 's0'..'s8' */
					rec.s[c1 - 48] = (+v) || 0;
					continue;
				}
				if (c0 == 113 && c1 >= 48 && c1 <= 55) { /* 'q0'..'q7' */
					if (rec.q == null) rec.q = [0, 0, 0, 0, 0, 0, 0, 0];
					rec.q[c1 - 48] = (+v) || 0;
					continue;
				}
				if (k == 'en') {
					rec.active = (v == '1');
					continue;
				}
			}
			if (k == 'role' && v != '') rec.role = v;
			else if (k == 'powered') rec.powered = (v == '1');
			else if (k == 'active') rec.active = (v == '1');
			else if (k == 'pkts') rec.pkts = (+v) || 0;
			else if (k == 'faults' || k == 'drops') rec.drops = (+v) || 0;
			else if (k == 'quanta') {
				let parts = split(v, ',');
				if (length(parts) == 8) {
					rec.quanta = [];
					for (let qv in parts) {
						let qn = (+qv) || 1;
						if (qn < 1) qn = 1;
						push(rec.quanta, qn);
					}
				}
			} else if (k == 'sp_mask') {
				if (length(v) > 2 && ord(v, 0) == 48 && (ord(v, 1) == 120 || ord(v, 1) == 88))
					rec.sp_mask = hex(v);
				else if (is_uint_fast(v))
					rec.sp_mask = +v;
				else
					rec.sp_mask = 0;
			}
		}
		push(out.cores, rec);
		out.by_id['' + cid] = rec;
		if (cid == 1) {
			let qarr = rec.q || [rec.s[3] || 0, 0, rec.s[2] || 0, 0, 0, rec.s[1] || 0, 0, rec.s[0] || 0];
			out.tx_qos = {
				active: rec.active,
				pkts: rec.pkts,
				drops: rec.drops,
				q0: qarr[0] || 0, q1: qarr[1] || 0, q2: qarr[2] || 0, q3: qarr[3] || 0,
				q4: qarr[4] || 0, q5: qarr[5] || 0, q6: qarr[6] || 0, q7: qarr[7] || 0,
				quanta: rec.quanta || [1, 2, 6, 8, 12, 20, 32, 32],
				sp_mask: rec.sp_mask != null ? rec.sp_mask : 0xc0,
				cnpl_green: rec.s[4] || 0,
				cnpl_yellow: rec.s[5] || 0,
				cnpl_red: rec.s[6] || 0,
				tx_bytes: (rec.s[7] || 0) + ((rec.s[8] || 0) * 4294967296)
			};
		}
	}
	return out;
};

export function parse_rnr_dpi_audit(text) {
	let out = {
		available: false,
		active: false,
		pkts: 0,
		ops: 0,
		tls_sni: 0,
		http_host: 0,
		dns: 0,
		quic: 0,
		ssh: 0,
		p2p: 0,
		fakeip: 0,
		rule_hits: 0,
		audit_seq: 0,
		bytes: 0,
		events: [],
		rules: []
	};
	if (text == null || trim('' + text) == '')
		return out;

	let now_ts = time();
	for (let raw in split('' + text, '\n')) {
		let s = trim(raw);
		if (s == '') continue;
		if (substr(s, 0, 7) == 'active=') {
			out.available = true;
			for (let tok in split(s, /\s+/)) {
				let eq = index(tok, '=');
				if (eq <= 0) continue;
				let k = substr(tok, 0, eq);
				let v = substr(tok, eq + 1);
				if (k == 'active') out.active = (v == '1');
				else if (exists(out, k)) out[k] = +v;
			}
		} else if (substr(s, 0, 6) == 'audit ') {
			out.available = true;
			let rec = {
				seq: 0,
				ts: now_ts,
				family: 4,
				proto: 6,
				src: '',
				sport: 0,
				dst: '',
				dport: 0,
				mac: '',
				cos: 2,
				audit_grp: 31,
				source: 'tls_sni',
				app_id: '',
				app_name: '',
				host: '',
				bytes: 0
			};
			let rtype = '';
			for (let tok in split(substr(s, 6), /\s+/)) {
				let eq = index(tok, '=');
				if (eq <= 0) continue;
				let k = substr(tok, 0, eq);
				let v = substr(tok, eq + 1);
				if (k == 'seq') rec.seq = +v;
				else if (k == 'type') rtype = v;
				else if (k == 'dport') rec.dport = +v;
				else if (k == 'sport') rec.sport = +v;
				else if (k == 'src') rec.src = canon_ip(v);
				else if (k == 'dst') rec.dst = canon_ip(v);
				else if (k == 'host') rec.host = (v == '-' ? '' : v);
				else if (k == 'bytes') rec.bytes = +v;
				else if (k == 'ts' && +v > 0) rec.ts = +v;
			}
			if (index(rec.src, ':') >= 0 || index(rec.dst, ':') >= 0)
				rec.family = 6;
			if (rtype == 'quic') { rec.source = 'quic_sni'; rec.proto = 17; }
			else if (rtype == 'dns') { rec.source = 'audit_dns'; rec.proto = 17; }
			else if (rtype == 'http_host' || rtype == 'http') { rec.source = 'http_host'; rec.proto = 6; }
			else if (rtype == 'p2p_stun' || rtype == 'p2p') { rec.source = 'bt_dpi'; rec.proto = 17; rec.audit_grp = 25; rec.app_name = 'P2P / STUN'; }
			else if (rtype == 'ssh') { rec.source = 'port_sig'; rec.proto = 6; rec.app_name = 'SSH'; rec.cos = 7; }
			else { rec.source = 'tls_sni'; rec.proto = 6; }
			push(out.events, rec);
		} else if (substr(s, 0, 5) == 'rule ') {
			out.available = true;
			let r = { idx: 0, hits: 0, pattern: '' };
			for (let tok in split(substr(s, 5), /\s+/)) {
				let eq = index(tok, '=');
				if (eq <= 0) continue;
				let k = substr(tok, 0, eq);
				let v = substr(tok, eq + 1);
				if (k == 'idx') r.idx = +v;
				else if (k == 'hits') r.hits = +v;
				else if (k == 'pat') r.pattern = v;
			}
			if (r.pattern != '')
				push(out.rules, r);
		}
	}
	sort(out.events, (a, b) => (b.seq || 0) - (a.seq || 0));
	return out;
};

export function parse_rnr_dos_status(text) {
	let out = {
		available: false,
		active: false,
		pkts: 0,
		checks: 0,
		alerts: 0,
		syn_seen: 0,
		land_blat: 0,
		xmas_null: 0,
		syn_fin_rst: 0,
		bad_frag_ihl: 0,
		icmp_pod: 0,
		bogon_src: 0,
		scan_alerts: 0,
		smurf_fraggle: 0,
		ipv6_anom: 0,
		last_code: 0,
		last_src: '',
		last_dst: '',
		last_sport: 0,
		last_dport: 0
	};
	if (text == null || trim('' + text) == '')
		return out;
	for (let raw in split('' + text, '\n')) {
		let s = trim(raw);
		if (s == '') continue;
		out.available = true;
		for (let tok in split(s, /\s+/)) {
			let eq = index(tok, '=');
			if (eq <= 0) continue;
			let k = substr(tok, 0, eq);
			let v = substr(tok, eq + 1);
			if (k == 'active') out.active = (v == '1');
			else if (k == 'last_src' || k == 'last_dst') out[k] = v;
			else if (exists(out, k)) out[k] = +v;
		}
	}
	return out;
};

export function parse_rnr_m2u_status(text) {
	let out = {
		available: false,
		active: false,
		pkts: 0,
		ops: 0,
		mcast_v4: 0,
		m2u_replicas: 0,
		igmp: 0,
		vxlan: 0,
		gre: 0,
		mapt_6in4: 0,
		mcast_v6: 0,
		last_vni: 0,
		bytes: 0,
		subs: 0,
		last_grp: '',
		last_proto: 0,
		last_port: 0
	};
	if (text == null || trim('' + text) == '')
		return out;
	for (let raw in split('' + text, '\n')) {
		let s = trim(raw);
		if (s == '') continue;
		out.available = true;
		for (let tok in split(s, /\s+/)) {
			let eq = index(tok, '=');
			if (eq <= 0) continue;
			let k = substr(tok, 0, eq);
			let v = substr(tok, eq + 1);
			if (k == 'active') out.active = (v == '1');
			else if (k == 'last_grp') out.last_grp = v;
			else if (exists(out, k)) out[k] = +v;
		}
	}
	return out;
};

export function parse_rnr_fdb_table(text) {
	let out = {
		available: false,
		active: false,
		pkts: 0,
		lookups: 0,
		hits: 0,
		learned: 0,
		moves: 0,
		spoof_alerts: 0,
		spoof_lock: false,
		bcast: 0,
		mcast: 0,
		ucast: 0,
		cam_used: 0,
		entries: []
	};
	if (text == null || trim('' + text) == '')
		return out;
	for (let raw in split('' + text, '\n')) {
		let s = trim(raw);
		if (s == '') continue;
		out.available = true;
		if (substr(s, 0, 4) == 'fdb ') {
			let row = { slot: 0, mac: '', vid: 0, port: 0, ifname: '', hits: 0, moves: 0 };
			for (let tok in split(substr(s, 4), /\s+/)) {
				let eq = index(tok, '=');
				if (eq <= 0) continue;
				let k = substr(tok, 0, eq);
				let v = substr(tok, eq + 1);
				if (k == 'mac' || k == 'ifname') row[k] = v;
				else if (exists(row, k)) row[k] = +v;
			}
			if (row.mac != '')
				push(out.entries, row);
			continue;
		}
		for (let tok in split(s, /\s+/)) {
			let eq = index(tok, '=');
			if (eq <= 0) continue;
			let k = substr(tok, 0, eq);
			let v = substr(tok, eq + 1);
			if (k == 'active') out.active = (v == '1');
			else if (k == 'spoof_lock') out.spoof_lock = (v == '1');
			else if (exists(out, k)) out[k] = +v;
		}
	}
	sort(out.entries, (a, b) => (b.hits - a.hits) || (a.slot - b.slot));
	return out;
};

export function parse_rnr_hash_status(text) {
	let out = {
		available: false,
		ready: false,
		ram_cap: 2048,
		cam_cap: 64,
		total_cap: 2112,
		cam_used: 0,
		verify_hits: 0,
		verify_miss: 0,
		pm_hits: 0,
		pm_srchs: 0,
		pm_miss: 0,
		hit_1st: 0,
		hit_2nd: 0,
		hit_3rd: 0,
		hit_4th: 0,
		mult_hit_err: 0,
		pwr_sav: false
	};
	if (text == null || trim('' + text) == '')
		return out;
	out.available = true;
	for (let tok in split(trim('' + text), /\s+/)) {
		let eq = index(tok, '=');
		if (eq <= 0) continue;
		let k = substr(tok, 0, eq);
		let v = substr(tok, eq + 1);
		if (k == 'ready') out.ready = (v == '1');
		else if (k == 'pwr_sav') out.pwr_sav = (v == '1');
		else if (exists(out, k)) out[k] = +v;
	}
	return out;
};

export function parse_rnr_tcam_rules(text) {
	let out = {
		available: false,
		ready: false,
		enabled: false,
		active: 0,
		capacity: 512,
		user_slots: 64,
		bank_en: '0x00',
		srch256: 0,
		hit256: 0,
		srch512: 0,
		hit512: 0,
		fp_hits: 0,
		fp_drop: 0,
		fp_bypass: 0,
		fp_direct: 0,
		fp_qos: 0,
		rules: []
	};
	if (text == null || trim('' + text) == '')
		return out;
	let lines = split('' + text, '\n');
	for (let raw in lines) {
		let s = trim(raw);
		if (s == '') continue;
		out.available = true;
		if (substr(s, 0, 5) == 'rule ') {
			let r = {
				slot: 0, enabled: false, action: 'none', q: 0, q_en: null, dscp_rmk: -1, hits: 0,
				port: 'any', vlan: 'any', et: 'any', proto: 'any', dscp: 'any',
				src: 'any', dst: 'any', sport: 'any', dport: 'any',
				smac: 'any', dmac: 'any', name: ''
			};
			for (let tok in split(substr(s, 5), /\s+/)) {
				let eq = index(tok, '=');
				if (eq <= 0) continue;
				let k = substr(tok, 0, eq);
				let v = substr(tok, eq + 1);
				if (k == 'en') r.enabled = (v == '1');
				else if (k == 'q_en') r.q_en = (v == '1');
				else if (k == 'slot' || k == 'q' || k == 'dscp_rmk' || k == 'hits') {
					if (match(v, /^-?[0-9]+$/)) r[k] = +v;
				}
				else if (k == 'name') r.name = (v == '-') ? '' : v;
				else if (exists(r, k)) r[k] = v;
			}
			if (r.q_en == null)
				r.q_en = (r.action == 'qos_classify');
			push(out.rules, r);
			continue;
		}
		for (let tok in split(s, /\s+/)) {
			let eq = index(tok, '=');
			if (eq <= 0) continue;
			let k = substr(tok, 0, eq);
			let v = substr(tok, eq + 1);
			if (k == 'ready') out.ready = (v == '1');
			else if (k == 'enabled') out.enabled = (v == '1');
			else if (k == 'bank_en') out.bank_en = v;
			else if (k == 'srch_256') out.srch256 = +v;
			else if (k == 'hit_256') out.hit256 = +v;
			else if (k == 'srch_512') out.srch512 = +v;
			else if (k == 'hit_512') out.hit512 = +v;
			else if (exists(out, k)) out[k] = +v;
		}
	}
	return out;
};

const NATC_PORT_IFACE = { '0': 'eth3', '1': 'eth2', '2': 'eth1', '5': 'eth0', '6': 'pon0' };

export function parse_rnr_natc_flows(text) {
	let out = { available: text != null, total: 0, v4: 0, v6: 0, items: [], by_tuple: {} };
	if (text == null || trim('' + text) == '')
		return out;
	for (let raw in split('' + text, '\n')) {
		let s = trim(raw);
		if (s == '') continue;
		let kv = {};
		let tuple = '';
		for (let tok in split(s, ' ')) {
			if (tok == '') continue;
			let eq = index(tok, '=');
			if (eq > 0)
				kv[substr(tok, 0, eq)] = substr(tok, eq + 1);
			else if (index(tok, '->') > 0)
				tuple = tok;
		}
		if (tuple == '' || kv.proto == null) continue;
		let arrow = index(tuple, '->');
		let lhs = substr(tuple, 0, arrow);
		let rhs = substr(tuple, arrow + 2);
		let split_ep = (ep) => {
			let col = rindex(ep, ':');
			if (col <= 0) return { ip: canon_ip(ep), port: 0 };
			let ip = substr(ep, 0, col);
			if (substr(ip, 0, 1) == '[' && substr(ip, length(ip) - 1) == ']')
				ip = substr(ip, 1, length(ip) - 2);
			return { ip: index(ip, ':') >= 0 ? canon_ip(ip) : ip, port: +(substr(ep, col + 1) || 0) };
		};
		let a = split_ep(lhs);
		let b = split_ep(rhs);
		let tbl = +(kv.tbl || 0);
		let is_v6 = (tbl == 1) || (index(a.ip, ':') >= 0);
		let port_num = +(kv.port || 0);
		let rec = {
			tbl,
			idx: +(kv.idx || 0),
			family: is_v6 ? 6 : 4,
			proto: +(kv.proto || 0),
			src: a.ip,
			sport: a.port,
			dst: b.ip,
			dport: b.port,
			egress_port: port_num,
			egress_iface: NATC_PORT_IFACE['' + port_num] || ('port' + port_num),
			vlan: +(kv.vlan || 0),
			pppoe: +(kv.pppoe || 0),
			pkts: +(kv.pkts || 0),
			bytes: +(kv.bytes || 0)
		};
		out.total++;
		if (is_v6) out.v6++; else out.v4++;
		push(out.items, rec);
		let k1 = `${rec.family}|${rec.proto}|${rec.src}|${rec.sport}|${rec.dst}|${rec.dport}`;
		let k2 = `${rec.family}|${rec.proto}|${rec.dst}|${rec.dport}|${rec.src}|${rec.sport}`;
		out.by_tuple[k1] = rec;
		if (!exists(out.by_tuple, k2)) out.by_tuple[k2] = rec;
	}
	return out;
};

export function parse_bcm6856_crypto(proc_crypto_text, proc_cpuinfo_text, rng_current_text, proc_irq_text, entropy_avail_text) {
	let features = { aes: false, pmull: false, sha1: false, sha2: false, crc32: false, asimd: false };
	if (proc_cpuinfo_text != null) {
		for (let raw in split('' + proc_cpuinfo_text, '\n')) {
			if (substr(raw, 0, 8) != 'Features')
				continue;
			let col = index(raw, ':');
			if (col < 0) continue;
			for (let tok in split(lc(trim(substr(raw, col + 1))), ' ')) {
				if (tok != '' && exists(features, tok))
					features[tok] = true;
			}
			break;
		}
	}

	let algos = [];
	let hw_algos = [];
	let sw_algos = [];
	if (proc_crypto_text != null) {
		let cur = null;
		let push_cur = () => {
			if (cur == null || !cur.driver) return;
			let d = lc(cur.driver);
			let is_ce = index(d, '-ce') >= 0 || index(d, 'aes-ce') >= 0 || index(d, 'ghash-ce') >= 0 || index(d, 'sha2-ce') >= 0 || index(d, 'sha1-ce') >= 0 || index(d, 'pmull') >= 0;
			let is_neon = !is_ce && (index(d, 'neon') >= 0 || index(d, 'arm64') >= 0);
			if (!is_ce && !is_neon) return;
			let rec = {
				name: cur.name || cur.driver,
				driver: cur.driver,
				type: cur.type || '',
				priority: cur.priority || 0,
				selftest: cur.selftest || '',
				hw_engine: is_ce
			};
			push(algos, rec);
			if (is_ce) push(hw_algos, rec);
			else push(sw_algos, rec);
		};
		for (let raw in split('' + proc_crypto_text, '\n')) {
			let s = trim(raw);
			if (s == '') {
				push_cur();
				cur = null;
				continue;
			}
			let col = index(s, ':');
			if (col <= 0) continue;
			let k = trim(substr(s, 0, col));
			let v = trim(substr(s, col + 1));
			if (cur == null) cur = {};
			if (k == 'name') cur.name = v;
			else if (k == 'driver') cur.driver = v;
			else if (k == 'type') cur.type = v;
			else if (k == 'priority') cur.priority = +(v || 0);
			else if (k == 'selftest') cur.selftest = v;
		}
		push_cur();
	}

	let rng_current = trim('' + (rng_current_text ?? ''));
	let has_trng = rng_current != '' && rng_current != 'none';
	let entropy_avail = entropy_avail_text != null ? +(trim('' + entropy_avail_text) || 0) : 0;
	let irqs = [];
	let irq_total = 0;
	if (proc_irq_text != null) {
		for (let raw in split('' + proc_irq_text, '\n')) {
			let l = lc(raw);
			if (index(l, 'rng') < 0 && index(l, 'crypto') < 0)
				continue;
			let s = trim(raw);
			let parts = [];
			for (let tok in split(s, ' ')) {
				if (tok != '') push(parts, tok);
			}
			if (length(parts) < 2) continue;
			let irq_id = parts[0];
			if (length(irq_id) > 0 && substr(irq_id, length(irq_id) - 1) == ':')
				irq_id = substr(irq_id, 0, length(irq_id) - 1);
			let sum = 0;
			for (let i = 1; i < length(parts); i++) {
				if (is_uint_fast(parts[i])) sum += +parts[i];
				else break;
			}
			irq_total += sum;
			push(irqs, { irq: irq_id, count: sum, line: s });
		}
	}

	let available = features.aes || length(hw_algos) > 0;
	return {
		available,
		supported: available,
		engine: available ? 'armv8_ce_bcm6856' : 'armv8_neon',
		device: 'Broadcom Brahma-B53 ARMv8 Crypto Extensions',
		mode: available ? 'hw' : 'sw',
		kat: available ? 'pass' : 'sw',
		kat_passed: available,
		features,
		trng: rng_current || 'none',
		has_trng,
		entropy_avail,
		irq_total,
		irqs,
		algorithms: algos,
		hw_algos,
		sw_algos
	};
};

function fmt_nft_rate_limit(kbps) {
	if (kbps <= 0)
		return null;
	if (kbps >= 8) {
		let kbytes = kbps >> 3;
		let burst = kbytes * 2;
		if (burst < 16) burst = 16;
		return `limit rate over ${kbytes} kbytes/second burst ${burst} kbytes`;
	}
	let bps = kbps * 125;
	return `limit rate over ${bps} bytes/second burst 4096 bytes`;
}

export function build_host_limit_nft_chain(enabled, host_sections, now_tm, ip_map) {
	if (!enabled || type(host_sections) != 'array')
		return [];
	let lines = [];
	for (let sec in host_sections) {
		let norm = normalize_host_rule(sec, now_tm);
		if (norm == null || !norm.effective_active || norm.action == 'block' || norm.mac == '')
			continue;
		push(lines, `\t\tether saddr ${norm.mac} counter comment "bcm685xx-qos:hmon:in:${norm.mac}"`);
		if (norm.ingress_kbps > 0) {
			let lim = fmt_nft_rate_limit(norm.ingress_kbps);
			if (lim != null)
				push(lines, `\t\tether saddr ${norm.mac} ${lim} counter drop comment "bcm685xx-qos:hlim:in:${norm.mac}"`);
		}
		if (type(ip_map) == 'object') {
			let ips = ip_map[norm.mac];
			if (type(ips) == 'array') {
				let lim = norm.egress_kbps > 0 ? fmt_nft_rate_limit(norm.egress_kbps) : null;
				for (let raw_ip in ips) {
					let nip = normalize_ip(raw_ip);
					if (nip == null) continue;
					let expr = nip.family == 'ip6' ? `ip6 daddr ${nip.value}` : `ip daddr ${nip.value}`;
					push(lines, `\t\t${expr} counter comment "bcm685xx-qos:hmon:out:${norm.mac}"`);
					if (lim != null)
						push(lines, `\t\t${expr} ${lim} counter drop comment "bcm685xx-qos:hlim:out:${norm.mac}"`);
				}
			}
		}
	}
	return lines;
};

export function parse_host_limit_nft_status(nft_dump, host_sections, now_tm) {
	let by_mac = {};
	let order = [];
	for (let sec in (host_sections || [])) {
		let norm = normalize_host_rule(sec, now_tm);
		if (norm == null || !norm.effective_active || norm.action == 'block' || norm.mac == '')
			continue;
		if (!exists(by_mac, norm.mac)) {
			by_mac[norm.mac] = {
				idx: length(order),
				mac: norm.mac,
				ingress_kbps: norm.ingress_kbps,
				egress_kbps: norm.egress_kbps,
				ingress_pkts: 0, ingress_bytes: 0, ingress_drops: 0,
				egress_pkts: 0, egress_bytes: 0, egress_drops: 0,
				tx_packets: 0, tx_bytes: 0, tx_drops: 0,
				rx_packets: 0, rx_bytes: 0, rx_drops: 0
			};
			push(order, norm.mac);
		}
	}

	for (let line in split('' + (nft_dump ?? ''), '\n')) {
		let m = match(line, /counter packets ([0-9]+) bytes ([0-9]+).*comment "bcm685xx-qos:(hmon|hlim):(in|out):([0-9a-fA-F:]+)"/);
		if (m == null) continue;
		let pkts = +m[1], bytes = +m[2], kind = m[3], dir = m[4], mac = lc(m[5]);
		if (!exists(by_mac, mac)) {
			by_mac[mac] = {
				idx: length(order),
				mac,
				ingress_kbps: 0, egress_kbps: 0,
				ingress_pkts: 0, ingress_bytes: 0, ingress_drops: 0,
				egress_pkts: 0, egress_bytes: 0, egress_drops: 0,
				tx_packets: 0, tx_bytes: 0, tx_drops: 0,
				rx_packets: 0, rx_bytes: 0, rx_drops: 0
			};
			push(order, mac);
		}
		let r = by_mac[mac];
		if (kind == 'hmon') {
			if (dir == 'in') { r.ingress_pkts += pkts; r.ingress_bytes += bytes; r.tx_packets += pkts; r.tx_bytes += bytes; }
			else { r.egress_pkts += pkts; r.egress_bytes += bytes; r.rx_packets += pkts; r.rx_bytes += bytes; }
		} else {
			if (dir == 'in') { r.ingress_drops += pkts; r.tx_drops += pkts; }
			else { r.egress_drops += pkts; r.rx_drops += pkts; }
		}
	}

	let items = [];
	for (let mac in order)
		push(items, by_mac[mac]);

	return {
		available: true,
		backend: 'bcm685xx_nft_host_limit',
		entries_used: length(items),
		entries_max: HOSTPOL_MAX_ENTRIES,
		vmeters_used: length(items),
		vmeters_max: HOSTPOL_MAX_VMETERS,
		items
	};
};

export function build_dos_nft_chain(enabled, global_sec) {
	global_sec = global_sec || {};
	if (!enabled || !is_truthy(global_sec.dos_enabled ?? '0'))
		return [];
	let disabled_raw = global_sec.dos_disabled_types;
	let disabled_set = {};
	if (type(disabled_raw) == 'array') {
		for (let item in disabled_raw)
			disabled_set[trim('' + item)] = true;
	} else if (type(disabled_raw) == 'string' && trim(disabled_raw) != '') {
		for (let item in split(trim(disabled_raw), /[ ,\t]+/)) {
			if (item != '')
				disabled_set[item] = true;
		}
	}
	let icmp_th = parse_uint(global_sec.dos_icmp_th, 1, 65535) ?? DOS_DEFAULT_ICMP_TH;
	let fin_th = parse_uint(global_sec.dos_fin_th, 1, 65535) ?? DOS_DEFAULT_FIN_TH;
	let syn_th = parse_uint(global_sec.dos_syn_th, 1, 65535) ?? DOS_DEFAULT_SYN_TH;
	let lines = [];

	if (!exists(disabled_set, 'null_scan'))
		push(lines, `\t\ttcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter drop comment "bcm685xx-qos:dos:null_scan"`);
	if (!exists(disabled_set, 'xma_scan'))
		push(lines, `\t\ttcp flags & (fin|psh|urg) == (fin|psh|urg) counter drop comment "bcm685xx-qos:dos:xma_scan"`);
	if (!exists(disabled_set, 'syn_fin_scan'))
		push(lines, `\t\ttcp flags & (syn|fin) == (syn|fin) counter drop comment "bcm685xx-qos:dos:syn_fin_scan"`);
	if (!exists(disabled_set, 'blat_attacks'))
		push(lines, `\t\ttcp flags & (syn|rst) == (syn|rst) counter drop comment "bcm685xx-qos:dos:blat_attacks"`);
	if (!exists(disabled_set, 'icmp_fragment'))
		push(lines, `\t\tip protocol icmp ip frag-off & 0x1fff != 0 counter drop comment "bcm685xx-qos:dos:icmp_fragment"`);
	if (!exists(disabled_set, 'syn_flood'))
		push(lines, `\t\ttcp flags & (fin|syn|rst|ack) == syn ct state new limit rate over ${syn_th}/second burst ${syn_th} packets counter drop comment "bcm685xx-qos:dos:syn_flood"`);
	if (!exists(disabled_set, 'fin_flood'))
		push(lines, `\t\ttcp flags & (fin|syn|rst|ack) == fin limit rate over ${fin_th}/second burst ${fin_th} packets counter drop comment "bcm685xx-qos:dos:fin_flood"`);
	if (!exists(disabled_set, 'icmp_flood'))
		push(lines, `\t\tip protocol icmp icmp type echo-request limit rate over ${icmp_th}/second burst ${icmp_th} packets counter drop comment "bcm685xx-qos:dos:icmp_flood"`);
	if (!exists(disabled_set, 'icmp_flood'))
		push(lines, `\t\tip6 nexthdr icmpv6 icmpv6 type echo-request limit rate over ${icmp_th}/second burst ${icmp_th} packets counter drop comment "bcm685xx-qos:dos:icmpv6_flood"`);
	return lines;
};

export function normalize_mirror_config(global_sec) {
	global_sec = global_sec || {};
	let enabled = is_truthy(global_sec.mirror_enabled ?? '0');
	let raw_dir = lc(trim('' + (global_sec.mirror_dir ?? 'both')));
	let dir = (raw_dir == 'ingress' || raw_dir == 'egress' || raw_dir == 'both') ? raw_dir : 'both';
	let raw_port = lc(trim('' + (global_sec.mirror_port ?? '')));
	let monitor_port = match(raw_port, /^eth[0-3]$/) ? raw_port : '';
	let raw_src = global_sec.mirror_src;
	let toks = (type(raw_src) == 'array')
		? raw_src
		: split(trim('' + (raw_src ?? '')), /[[:space:],;]+/);
	let seen = {};
	let sources = [];
	for (let t in toks) {
		let d = lc(trim('' + (t ?? '')));
		if (!match(d, /^eth[0-3]$/) || d == monitor_port || exists(seen, d))
			continue;
		seen[d] = true;
		push(sources, d);
	}
	return {
		enabled: enabled && monitor_port != '' && length(sources) > 0,
		dir,
		monitor_port,
		sources
	};
};

export function parse_tc_mirror_filters(dev, ingress_out, egress_out) {
	let res = {
		dev,
		ingress: false,
		egress: false,
		target: null,
		in_hw: false,
		filters: []
	};

	let scan_dir = (dir, raw) => {
		if (raw == null || trim('' + raw) == '')
			return;
		let cur = null;
		let flush = () => {
			if (cur != null && cur.target != null) {
				push(res.filters, cur);
				if (dir == 'ingress') res.ingress = true;
				else res.egress = true;
				if (res.target == null) res.target = cur.target;
				if (cur.in_hw) res.in_hw = true;
			}
			cur = null;
		};
		for (let line in split('' + raw, '\n')) {
			let s = trim(line);
			if (s == '') continue;
			if (substr(s, 0, 7) == 'filter ') {
				let fm = match(s, /^filter\s+protocol\s+(\S+)\s+pref\s+([0-9]+)\s+(\S+)/);
				let hm = match(s, /\bhandle\s+(\S+)/);
				if (fm != null) {
					let proto = fm[1], pref = +fm[2], kind = fm[3];
					let handle = hm ? hm[1] : null;
					if (cur != null && cur.kind == kind && cur.pref == pref && cur.proto == proto &&
					    cur.handle == null && handle != null) {
						cur.handle = handle;
					} else {
						flush();
						cur = { dir, proto, pref, kind, handle, target: null, in_hw: false };
					}
					if (match(s, /\bin_hw\b/) != null)
						cur.in_hw = true;
				}
				continue;
			}
			if (cur == null) continue;
			if (match(s, /\bin_hw\b/) != null)
				cur.in_hw = true;
			let mm = match(s, /mirred\s*\([^)]*Egress Mirror to device\s+((eth|lan)[0-9]+)/i);
			if (mm != null)
				cur.target = mm[1];
		}
		flush();
	};

	scan_dir('ingress', ingress_out);
	scan_dir('egress', egress_out);
	return res;
};

export function parse_port_mirror(devs, read_cmd_fn) {
	let sources = [];
	let monitor_port = '';
	for (let dev in (devs || [])) {
		if (!match('' + dev, /^eth[0-3]$/))
			continue;
		let ing = read_cmd_fn ? read_cmd_fn(dev, 'ingress') : '';
		let egr = read_cmd_fn ? read_cmd_fn(dev, 'egress') : '';
		let parsed = parse_tc_mirror_filters(dev, ing, egr);
		if (!parsed.ingress && !parsed.egress)
			continue;
		if (monitor_port == '' && parsed.target != null)
			monitor_port = parsed.target;
		push(sources, {
			dev,
			ingress: parsed.ingress,
			egress: parsed.egress,
			target: parsed.target || '',
			in_hw: parsed.in_hw
		});
	}
	return {
		available: true,
		backend: 'bcm6856_tc_mirred',
		enabled: length(sources) > 0,
		monitor_port,
		sources
	};
};

const DOS_NFT_DEFS = [
	{ id: 'null_scan', label: 'TCP NULL Scan' },
	{ id: 'xma_scan', label: 'TCP Xmas Scan' },
	{ id: 'syn_fin_scan', label: 'TCP SYN+FIN Scan' },
	{ id: 'blat_attacks', label: 'Blat (SYN+RST)' },
	{ id: 'icmp_fragment', label: 'ICMP Fragment' },
	{ id: 'syn_flood', label: 'SYN Flood' },
	{ id: 'fin_flood', label: 'FIN Flood' },
	{ id: 'icmp_flood', label: 'ICMP / ICMPv6 Flood' }
];

export function parse_dos_nft_status(nft_chain_dump, global_sec) {
	global_sec = global_sec || {};
	let enabled = is_truthy(global_sec.enabled ?? '1') && is_truthy(global_sec.dos_enabled ?? '0');
	let icmp_th = parse_uint(global_sec.dos_icmp_th, 1, 65535) ?? DOS_DEFAULT_ICMP_TH;
	let syn_th = parse_uint(global_sec.dos_syn_th, 1, 65535) ?? DOS_DEFAULT_SYN_TH;
	let fin_th = parse_uint(global_sec.dos_fin_th, 1, 65535) ?? DOS_DEFAULT_FIN_TH;

	let disabled_raw = global_sec.dos_disabled_types;
	let disabled_set = {};
	let disabled_types = [];
	let add_dis = (item) => {
		let k = trim('' + (item ?? ''));
		if (k != '' && !exists(disabled_set, k)) {
			disabled_set[k] = true;
			push(disabled_types, k);
		}
	};
	if (type(disabled_raw) == 'array') {
		for (let item in disabled_raw) add_dis(item);
	} else if (type(disabled_raw) == 'string' && trim(disabled_raw) != '') {
		for (let item in split(trim(disabled_raw), /[ ,\t]+/)) add_dis(item);
	}

	let stats = {};
	let saw_rule = false;
	for (let line in split('' + (nft_chain_dump ?? ''), '\n')) {
		let m = match(line, /counter packets ([0-9]+) bytes ([0-9]+).*comment "bcm685xx-qos:dos:([a-z0-9_]+)"/);
		if (m == null) continue;
		saw_rule = true;
		let pkts = +m[1], bytes = +m[2];
		let id = m[3] == 'icmpv6_flood' ? 'icmp_flood' : m[3];
		if (!exists(stats, id)) stats[id] = { drops: 0, bytes: 0 };
		stats[id].drops += pkts;
		stats[id].bytes += bytes;
	}

	let types = [];
	let total_drops = 0;
	for (let def in DOS_NFT_DEFS) {
		let st = stats[def.id] || { drops: 0, bytes: 0 };
		total_drops += st.drops;
		push(types, {
			id: def.id,
			label: def.label,
			enabled: enabled && !exists(disabled_set, def.id),
			drops: st.drops,
			bytes: st.bytes
		});
	}

	return {
		available: true,
		backend: 'nftables',
		enabled,
		icmp_th,
		syn_th,
		fin_th,
		disabled_types,
		types,
		total_drops,
		nft_dos_enabled: saw_rule || (enabled && nft_chain_dump != null && index('' + nft_chain_dump, 'bcm685xx_qos_dos') >= 0)
	};
};
