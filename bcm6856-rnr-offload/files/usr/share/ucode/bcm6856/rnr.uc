/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shared ucode library for BCM6856 XRDP/Runner/NATC/SBPM/UNIMAC/YT8821C/GN28L97B status. */

import * as fs from 'fs';
import * as uci from 'uci';

const SYS_ROOT = '/sys/kernel/bcm6856_rnr';
const SYS_XRDP = '/sys/kernel/bcm6856_xrdp';
const SYS_PLAT = '/sys/kernel/bcm6856_sys';
const SYS_PON = '/sys/kernel/bcm6856_pon';
const DBG_ROOT = '/sys/kernel/debug/bcm6856_rnr';
const DBG_XRDP = '/sys/kernel/debug/xrdp';
const SYS_NET = '/sys/class/net';
const SYS_MDIO = '/sys/bus/mdio_bus/devices';
const SYS_SFP_DBG = '/sys/kernel/debug/sfp';
const BOB_CAL_PATH = '/etc/bcm6856/bob/GN2XL95_datas';
const VOICE_DT_PATH = '/proc/device-tree/bus@ff800000/spi@1000/fxs@7';
const SYS_FXS = '/sys/class/fxs/fxs0';
const RUN_DIR = '/var/run/bcm6856-rnr';
const PREV_SAMPLE_PATH = RUN_DIR + '/core0_sample.json';
const CORE_BOUND_ROLE = {
	'1': 'tx_qos_engine',
	'2': 'l7_dpi',
	'3': 'rx_dma_engine',
	'4': 'hash_l2_fdb',
	'5': 'dos_shield',
	'6': 'm2u_tunnel',
	'7': 'rx_dma_rss'
};
const LEGACY_ROLE_MAP = {
	heartbeat: 'tx_qos_engine',
	flow_telemetry: 'tx_qos_engine',
	cnpl_qos: 'tx_qos_engine',
	alu_probe: 'l7_dpi',
	sram_scrub: 'l7_dpi',
	proxy_guard: 'l7_dpi',
	geoip_dpi: 'l7_dpi',
	natc_shadow: 'rx_dma_engine',
	natc_audit: 'rx_dma_engine',
	hash_fdb: 'hash_l2_fdb',
	pktgen_bench: 'idle',
	silicon_bench: 'idle'
};
const CORE0_ROLES = [ 'natc_fastpath', 'host_bridge', 'telemetry' ];

export const FEATURES = [
	{
		id: 'natc_l3',
		bit: 0,
		name: 'NATC L3 IPv4 5-Tuple Offload',
		desc: 'Offloads routed/NAT IPv4 5-tuple flows into BCM6856 NATC Table 0 (16-byte key) hardware cache & DDR'
	},
	{
		id: 'natc_l2b',
		bit: 1,
		name: 'NATC L2 Bridge Fastpath',
		desc: 'Hardware L2 bridging lookup via NATC + XRDP TCAM classification'
	},
	{
		id: 'ipv6_offload',
		bit: 2,
		name: 'IPv6 Dual-Stack Offload (Tbl 1)',
		desc: '32-byte key native IPv6 TCP/UDP forwarding offload in NATC Table 1 (8,192 flows, zero checksum overhead)'
	},
	{
		id: 'vlan_rewrite',
		bit: 3,
		name: 'Hardware VLAN Push/Pop',
		desc: '802.1Q VLAN tag insertion and stripping via TC_SETUP_FT flow actions'
	},
	{
		id: 'pppoe_offload',
		bit: 4,
		name: 'PPPoE Encapsulation Offload',
		desc: 'Hardware PPPoE session framing for WAN acceleration'
	},
	{
		id: 'hw_counters',
		bit: 5,
		name: 'Hardware 28b/36b Flow Counters',
		desc: 'Periodic CACHE_FLUSH readback of 28-bit packet and 36-bit byte counters from NATC DDR results'
	},
	{
		id: 'fakeip_guard',
		bit: 6,
		name: 'Fake-IP & DNS Protection Lock',
		desc: 'Blocks mihomo Fake-IP (198.18.0.0/15) and DNS (:53) from entering NATC so transparent proxy never breaks'
	}
];

function is_dir(path) {
	let st = fs.stat(path);
	return !!(st && st.type == 'directory');
}

function read_str(path) {
	let s = fs.readfile(path);
	return s != null ? trim(s) : null;
}

function base_name(path) {
	if (!path)
		return null;
	let parts = split(path, '/');
	return length(parts) ? parts[length(parts) - 1] : path;
}

function write_str(path, val) {
	let n = fs.writefile(path, sprintf('%s\n', val));
	return n != null && n > 0;
}

function is_uint_str(s) {
	let n = length(s);
	if (n == 0)
		return false;
	for (let i = 0; i < n; i++) {
		let c = ord(s, i);
		if (c < 48 || c > 57)
			return false;
	}
	return true;
}

function is_int_str(s) {
	let n = length(s);
	if (n == 0)
		return false;
	let i = 0;
	if (ord(s, 0) == 45) {
		if (n == 1)
			return false;
		i = 1;
	}
	for (; i < n; i++) {
		let c = ord(s, i);
		if (c < 48 || c > 57)
			return false;
	}
	return true;
}

function split_ws(line) {
	let out = [];
	if (!line)
		return out;
	let n = length(line);
	let i = 0;
	while (i < n) {
		while (i < n) {
			let c = ord(line, i);
			if (c != 32 && c != 9 && c != 13 && c != 10)
				break;
			i++;
		}
		if (i >= n)
			break;
		let start = i;
		while (i < n) {
			let c = ord(line, i);
			if (c == 32 || c == 9 || c == 13 || c == 10)
				break;
			i++;
		}
		push(out, substr(line, start, i - start));
	}
	return out;
}

let static_caps_cache = null;
function get_static_caps() {
	if (static_caps_cache)
		return static_caps_cache;
	let cpuinfo = read_str('/proc/cpuinfo') || '';
	let crypto = read_str('/proc/crypto') || '';
	let krel = read_str('/proc/sys/kernel/osrelease') || '';
	let mod_dir = length(krel) ? ('/lib/modules/' + krel) : null;
	let has_aes_ce = index(cpuinfo, 'aes') >= 0 && index(cpuinfo, 'pmull') >= 0;
	let has_chacha = index(crypto, 'chacha20poly1305') >= 0 ||
		index(crypto, 'chacha20') >= 0 ||
		!!fs.stat('/sys/module/libchacha20poly1305');
	let pmu_avail = !!fs.stat('/sys/bus/event_source/devices/armv8_cortex_a53');
	let urngd_present = !!fs.stat('/sbin/urngd');
	let mihomo_bin = !!fs.stat('/usr/bin/mihomo') || !!fs.stat('/usr/sbin/mihomo');
	let dt_present = is_dir(VOICE_DT_PATH);
	let compat = dt_present ? fs.readfile(VOICE_DT_PATH + '/compatible') : null;
	if (compat) {
		let parts = filter(split(compat, '\x00'), x => length(x) > 0);
		compat = join(', ', parts);
	}
	let dt_status = dt_present ? read_str(VOICE_DT_PATH + '/status') : null;
	if (dt_status) {
		let zpos = index(dt_status, '\x00');
		if (zpos >= 0)
			dt_status = substr(dt_status, 0, zpos);
	}
	let spi_ctrl = is_dir('/sys/bus/platform/devices/ff801000.spi') || is_dir('/sys/class/spi_master/spi0');
	let cal_present = !!fs.stat(BOB_CAL_PATH);
	static_caps_cache = {
		has_aes_ce,
		has_chacha,
		pmu_avail,
		urngd_present,
		mihomo_bin,
		mod_dir,
		dt_present,
		compat: compat || 'brcm,bcm6856-fxs, silabs,si32192',
		dt_status: dt_status || 'absent',
		spi_ctrl: spi_ctrl ? 'ff801000.spi (HSSPI)' : 'unavailable',
		cal_present,
		fw_size_cache: {}
	};
	return static_caps_cache;
}

function parse_num(s) {
	if (s == null)
		return 0;
	if (type(s) == 'int')
		return s;
	let str = trim('' + s);
	if (length(str) > 2 && ord(str, 0) == 48 && (ord(str, 1) == 120 || ord(str, 1) == 88))
		return hex(str);
	return int(str) || 0;
}

export function parse_int_range(v, min_v, max_v) {
	if (v == null || type(v) == 'bool')
		return null;
	let n;
	if (type(v) == 'int') {
		n = v;
	} else {
		let s = trim('' + v);
		if (!is_int_str(s))
			return null;
		n = int(s);
	}
	if (n == null || n != n)
		return null;
	if (min_v != null && n < min_v)
		return null;
	if (max_v != null && n > max_v)
		return null;
	return n;
};

function parse_kv(text) {
	let out = {};
	if (!text)
		return out;
	let n = length(text);
	let i = 0;
	while (i < n) {
		while (i < n) {
			let c = ord(text, i);
			if (c != 32 && c != 9 && c != 13 && c != 10)
				break;
			i++;
		}
		if (i >= n)
			break;
		let start = i;
		let eq = -1;
		while (i < n) {
			let c = ord(text, i);
			if (c == 32 || c == 9 || c == 13 || c == 10)
				break;
			if (c == 61 && eq < 0)
				eq = i;
			i++;
		}
		if (eq <= start)
			continue;
		let k = substr(text, start, eq - start);
		let v = substr(text, eq + 1, i - eq - 1);
		out[k] = is_uint_str(v) ? int(v) : v;
	}
	return out;
}

function read_debug(name) {
	let raw = read_str(DBG_ROOT + '/' + name);
	return raw != null ? raw : null;
}

function find_feature(id) {
	for (let f in FEATURES) {
		if (f.id == id)
			return f;
	}
	return null;
}

function read_net_ports() {
	let ports = [];
	let dirs = fs.lsdir(SYS_NET);
	if (!dirs)
		return ports;

	for (let name in sort(dirs)) {
		let pfx = substr(name, 0, 3);
		if (pfx != 'eth' && pfx != 'lan' && pfx != 'wan' && pfx != 'pon')
			continue;
		let p = SYS_NET + '/' + name;
		let oper = read_str(p + '/operstate');
		let speed = read_str(p + '/speed');
		let duplex = read_str(p + '/duplex');
		let carrier = read_str(p + '/carrier');
		let rx_bytes = read_str(p + '/statistics/rx_bytes');
		let tx_bytes = read_str(p + '/statistics/tx_bytes');
		let rx_pkts = read_str(p + '/statistics/rx_packets');
		let tx_pkts = read_str(p + '/statistics/tx_packets');
		let rx_drop = read_str(p + '/statistics/rx_dropped');
		let tx_drop = read_str(p + '/statistics/tx_dropped');
		push(ports, {
			name,
			operstate: oper || 'unknown',
			carrier: carrier == '1',
			speed_mbps: speed != null && is_uint_str(speed) ? int(speed) : null,
			duplex: duplex || null,
			rx_bytes: rx_bytes != null ? int(rx_bytes) : 0,
			tx_bytes: tx_bytes != null ? int(tx_bytes) : 0,
			rx_packets: rx_pkts != null ? int(rx_pkts) : 0,
			tx_packets: tx_pkts != null ? int(tx_pkts) : 0,
			rx_dropped: rx_drop != null ? int(rx_drop) : 0,
			tx_dropped: tx_drop != null ? int(tx_drop) : 0
		});
	}
	return ports;
}

export function phy_status() {
	let phys = [];
	let entries = fs.lsdir(SYS_MDIO);
	if (entries) {
		for (let id in sort(entries)) {
			let base = SYS_MDIO + '/' + id;
			let drv = fs.readlink(base + '/driver');
			let phy_id = read_str(base + '/phy_id');
			let attached = fs.readlink(base + '/attached_dev');
			let is_yt8821 = !!(match(id, /:07$/) || (phy_id && match(lc(phy_id), /4f51ea19/)) || (drv && match(lc(drv), /yt8821|motorcomm/)));
			push(phys, {
				bus_id: id,
				phy_id: phy_id || null,
				driver: drv ? base_name(drv) : null,
				netdev: attached ? base_name(attached) : null,
				role: is_yt8821 ? 'YT8821C (HSGMII 2.5G, MDIO 7, GPIO23)' : (match(id, /:06$/) ? 'SGMII SerDes (MDIO 6)' : (match(id, /:0[123]$/) ? 'EGPHY (GMII-direct)' : 'MDIO device'))
			});
		}
	}
	return {
		available: length(phys) > 0,
		yt8821c_expected: {
			mdio_addr: 7,
			reset_gpio: 23,
			serdes_addr: 6,
			mac_port: 5
		},
		devices: phys
	};
};

function mw_to_dbm(mw) {
	if (mw == null || mw <= 0.0)
		return null;
	let x = mw;
	let k = 0;
	while (x >= 2.0) {
		x /= 2.0;
		k++;
	}
	while (x < 1.0) {
		x *= 2.0;
		k--;
	}
	let t = (x - 1.0) / (x + 1.0);
	let t2 = t * t;
	let lnx = 2.0 * t * (1.0 + t2 / 3.0 + (t2 * t2) / 5.0 + (t2 * t2 * t2) / 7.0 + (t2 * t2 * t2 * t2) / 9.0);
	let dbm = 10.0 * (lnx + k * 0.6931471805599453) / 2.302585092994046;
	let sign = dbm < 0 ? -1.0 : 1.0;
	return sign * int(sign * dbm * 100.0 + 0.5) / 100.0;
}

export function fastpath_status(include_raw) {
	let avail = is_dir(SYS_XRDP);
	let fw_source = avail ? (read_str(SYS_XRDP + '/fw_source') || 'none') : 'unavailable';
	let offload_en = avail ? (read_str(SYS_XRDP + '/offload_enabled') == '1') : false;
	let stats_raw = avail ? read_str(SYS_XRDP + '/fastpath_stats') : null;
	let stats_kv = parse_kv(stats_raw);
	let policy_raw = avail ? read_str(SYS_XRDP + '/fp_policy') : null;
	let policy = policy_raw != null ? parse_num(policy_raw) : parse_num(stats_kv.policy || '0x5');
	let out = {
		available: avail,
		enabled: offload_en,
		fw_source,
		core0_ctrl: avail ? read_str(SYS_XRDP + '/core0_ctrl') : null,
		core0_pc: avail ? read_str(SYS_XRDP + '/core0_pc') : null,
		enable: stats_kv.enable ?? 0,
		init_done: stats_kv.init_done ?? 0,
		policy,
		policy_hex: sprintf('0x%x', policy),
		fakeip_bypass: !!(policy & 1),
		drop_quic: !!(policy & 2),
		ipv6_fastpath: !!(policy & 4),
		hits: stats_kv.hits ?? 0,
		v6_hits: stats_kv.v6_hits ?? 0,
		freed: stats_kv.freed ?? 0,
		miss: stats_kv.miss ?? 0,
		v6_miss: stats_kv.v6_miss ?? 0,
		nonip: stats_kv.nonip ?? 0,
		fakeip: stats_kv.fakeip ?? 0,
		quic_drop: stats_kv.quic_drop ?? 0,
		vlan: stats_kv.vlan ?? 0,
		pppoe: stats_kv.pppoe ?? 0,
		txfull: stats_kv.txfull ?? 0,
		tcam_hits: stats_kv.tcam_hits ?? 0,
		tcam_drop: stats_kv.tcam_drop ?? 0,
		tcam_bypass: stats_kv.tcam_bypass ?? 0,
		tcam_direct: stats_kv.tcam_direct ?? 0,
		tcam_qos: stats_kv.tcam_qos ?? 0
	};
	if (include_raw !== false)
		out.raw = stats_raw;
	return out;
};

function find_xrdp_irq_affinity() {
	let intr = read_str('/proc/interrupts');
	if (intr) {
		for (let line in split(intr, '\n')) {
			if (index(line, 'xrdp') < 0)
				continue;
			let colon = index(line, ':');
			if (colon > 0) {
				let irq = trim(substr(line, 0, colon));
				if (is_uint_str(irq)) {
					let aff = read_str('/proc/irq/' + irq + '/smp_affinity_list');
					if (aff)
						return aff;
				}
			}
		}
	}
	return '0-1';
}

export function proxy_status(fp_in, natc_kv_in) {
	let fp = fp_in || fastpath_status(false);
	let natc_kv = natc_kv_in || (is_dir(SYS_ROOT) ? parse_kv(read_str(SYS_ROOT + '/natc_status')) : {});
	let caps = get_static_caps();
	let mods = read_str('/proc/modules') || '';
	let cc = read_str('/proc/sys/net/ipv4/tcp_congestion_control') || 'cubic';
	let rmem = int(read_str('/proc/sys/net/core/rmem_max') || 0);
	let irq_aff = find_xrdp_irq_affinity();
	let mod_dir = caps.mod_dir;
	let tproxy_ready = index(mods, 'nft_tproxy') >= 0 || (mod_dir != null && !!fs.stat(mod_dir + '/nft_tproxy.ko'));
	let socket_ready = index(mods, 'nft_socket') >= 0 || (mod_dir != null && !!fs.stat(mod_dir + '/nft_socket.ko'));
	let direct_pkts = (fp.hits || 0) + (fp.v6_hits || 0);
	let proxy_pkts = (fp.fakeip || 0) + (fp.quic_drop || 0);
	let total_cls = direct_pkts + proxy_pkts;
	return {
		fakeip_cidr: '198.18.0.0/15',
		fakeip_bypass: !!fp.fakeip_bypass,
		drop_quic: !!fp.drop_quic,
		ipv6_fastpath: !!fp.ipv6_fastpath,
		fakeip_pkts: fp.fakeip || 0,
		quic_dropped: fp.quic_drop || 0,
		direct_v4_pkts: fp.hits || 0,
		direct_v6_pkts: fp.v6_hits || 0,
		bypassed_flows: natc_kv.bypassed_proxy ?? 0,
		direct_ratio_pct: total_cls > 0 ? (int((direct_pkts * 1000.0) / total_cls + 0.5) / 10.0) : null,
		tproxy_kmod: tproxy_ready && socket_ready,
		tcp_cc: cc,
		rmem_max: rmem,
		rx_irq_affinity: irq_aff,
		arm_aes_ce: caps.has_aes_ce,
		mihomo_installed: caps.mihomo_bin
	};
};

export function voice_status() {
	let caps = get_static_caps();
	let bound = is_dir(SYS_FXS);
	return {
		part: 'Si32192-FM1 (1-ch FXS ProSLIC)',
		dt_present: caps.dt_present,
		dt_compatible: caps.compat,
		dt_status: caps.dt_status,
		spi_controller: caps.spi_ctrl,
		hsspi_cs: 'CS7 (ISI)',
		reset_gpio: 24,
		pcm_isi_gpios: [ 45, 46, 47, 75 ],
		irq_spi: 114,
		architecture: 'Pure-source ROM DSP (ISI/PCM, zero PRAM binary blobs)',
		driver_bound: bound,
		chip_id: bound ? trim(read_str(SYS_FXS + '/chip_id') || '') : null,
		vbat_mv: bound ? int(trim(read_str(SYS_FXS + '/vbat_mv') || '0')) : null,
		state: bound ? trim(read_str(SYS_FXS + '/state') || '') : null,
		hook: bound ? (trim(read_str(SYS_FXS + '/hook') || '0') == '1') : null
	};
};

let i2c_optical_cache = null;
let i2c_optical_ts = 0;

export function optical_status(pon_opt_in, allow_i2c_fallback) {
	let caps = get_static_caps();
	let bob = {
		part: 'GN28L97B (28L97B_XXPON)',
		i2c_bus: 'i2c0 (0xff802100)',
		i2c_addr: '0x51',
		los_gpio: 8,
		tx_power_gpio: 12,
		pon_led_gpio: 17,
		alarm_led_gpio: 13,
		present: false,
		calibration_present: caps.cal_present,
		temperature_c: null,
		vcc_v: null,
		bias_ma: null,
		tx_power_mw: null,
		tx_power_dbm: null,
		rx_power_mw: null,
		rx_power_dbm: null,
		tx_disabled: null,
		soft_tx_disable: null,
		tx_fault: null,
		los: null,
		reg_6e: null,
		source: 'unavailable'
	};

	/* Fast-path: read kernel sysfs /sys/kernel/bcm6856_pon/optical when available (no fork) */
	let pon_opt = (pon_opt_in != null) ? pon_opt_in : read_str(SYS_PON + '/optical');
	if (pon_opt) {
		let okv = parse_kv(pon_opt);
		if (int(okv.present || 0) == 1) {
			bob.present = true;
			bob.source = 'sysfs:bcm6856_pon';
			if (okv.temperature_mc != null)
				bob.temperature_c = int(int(okv.temperature_mc) / 10.0 + 0.5) / 100.0;
			if (okv.voltage_uv != null)
				bob.vcc_v = int(int(okv.voltage_uv) / 1000.0 + 0.5) / 1000.0;
			if (okv.tx_bias_ua != null)
				bob.bias_ma = int(int(okv.tx_bias_ua) / 10.0 + 0.5) / 100.0;
			if (okv.tx_power_0p1uw != null)
				bob.tx_power_mw = int(okv.tx_power_0p1uw) / 10000.0;
			if (okv.tx_power_mdbm != null && int(okv.tx_power_mdbm) > -90000)
				bob.tx_power_dbm = int(okv.tx_power_mdbm) / 1000.0;
			if (okv.rx_power_0p1uw != null)
				bob.rx_power_mw = int(okv.rx_power_0p1uw) / 10000.0;
			if (okv.rx_power_mdbm != null && int(okv.rx_power_mdbm) > -90000)
				bob.rx_power_dbm = int(okv.rx_power_mdbm) / 1000.0;
			bob.reg_6e = okv.status_reg || null;
			bob.soft_tx_disable = int(okv.soft_tx_disable || 0) == 1;
			bob.tx_disabled = int(okv.tx_disable || 0) == 1 || int(okv.laser_tx_enabled || 0) == 0;
			bob.tx_fault = int(okv.tx_fault || 0) == 1;
			bob.los = int(okv.los || 0) == 1;
			bob.calibration_present = int(okv.calibrated || 0) == 1 || bob.calibration_present;
		}
	}

	/* Fallback: Read live SFF-8472 A2h DDM block (0x60..0x6f) directly from /dev/i2c-0 0x51.
	 * Avoid spawning i2cdump on every poll when bcm6856_pon sysfs is absent by caching for 60s. */
	if (!bob.present && allow_i2c_fallback !== false && fs.stat('/dev/i2c-0')) {
		let now = time();
		if (i2c_optical_ts > 0 && (now - i2c_optical_ts) < 60) {
			if (i2c_optical_cache) {
				for (let k in keys(i2c_optical_cache))
					bob[k] = i2c_optical_cache[k];
			}
		} else {
			i2c_optical_ts = now;
			i2c_optical_cache = null;
			let p = fs.popen('i2cdump -y -f -r 0x60-0x6f 0 0x51 b 2>/dev/null', 'r');
			if (p) {
				let out = p.read('all') || '';
				let rc = p.close();
				if (rc == 0) {
					for (let line in split(out, '\n')) {
						if (substr(line, 0, 3) != '60:')
							continue;
						let hexpart = trim(substr(line, 3, 48));
						let toks = split(hexpart, /[ \t]+/);
						if (length(toks) < 16)
							break;
						let valid = true;
						let b = [];
						for (let i = 0; i < 16; i++) {
							if (!match(toks[i], /^[0-9a-fA-F]{2}$/)) {
								valid = false;
								break;
							}
							push(b, hex('0x' + toks[i]));
						}
						if (!valid)
							break;
						let t_raw = (b[0] << 8) | b[1];
						if (t_raw >= 32768)
							t_raw -= 65536;
						let vcc_raw = (b[2] << 8) | b[3];
						let bias_raw = (b[4] << 8) | b[5];
						let tx_raw = (b[6] << 8) | b[7];
						let rx_raw = (b[8] << 8) | b[9];
						let st = b[14];

						bob.present = true;
						bob.source = 'i2c0:0x51';
						bob.temperature_c = int((t_raw * 100.0) / 256.0 + (t_raw >= 0 ? 0.5 : -0.5)) / 100.0;
						bob.vcc_v = int(vcc_raw / 10.0 + 0.5) / 1000.0;
						bob.bias_ma = int(bias_raw * 2.0 + 0.5) / 1000.0;
						bob.tx_power_mw = tx_raw / 10000.0;
						bob.tx_power_dbm = mw_to_dbm(bob.tx_power_mw);
						bob.rx_power_mw = rx_raw / 10000.0;
						bob.rx_power_dbm = mw_to_dbm(bob.rx_power_mw);
						bob.reg_6e = sprintf('0x%02x', st);
						bob.soft_tx_disable = !!(st & 0x40);
						bob.tx_disabled = !!(st & 0xc0);
						bob.tx_fault = !!(st & 0x04);
						bob.los = !!(st & 0x02);
						i2c_optical_cache = {
							present: bob.present,
							source: bob.source,
							temperature_c: bob.temperature_c,
							vcc_v: bob.vcc_v,
							bias_ma: bob.bias_ma,
							tx_power_mw: bob.tx_power_mw,
							tx_power_dbm: bob.tx_power_dbm,
							rx_power_mw: bob.rx_power_mw,
							rx_power_dbm: bob.rx_power_dbm,
							reg_6e: bob.reg_6e,
							soft_tx_disable: bob.soft_tx_disable,
							tx_disabled: bob.tx_disabled,
							tx_fault: bob.tx_fault,
							los: bob.los
						};
						break;
					}
				}
			}
		}
	}

	if (!bob.present) {
		let sfp_raw = read_str(SYS_SFP_DBG + '/state');
		if (sfp_raw) {
			bob.source = 'debugfs:sfp';
			bob.raw_state = sfp_raw;
			let m_los = match(sfp_raw, /LOS:\s*([01])/);
			if (m_los)
				bob.los = (m_los[1] == '1');
		}
	}

	/* Check GPIO LOS state directly if exported */
	let los_val = read_str('/sys/class/gpio/gpio8/value');
	if (los_val != null)
		bob.los = (los_val == '1');

	return bob;
};

export function block_status(name, include_raw) {
	let raw = read_debug(name);
	let out = {
		available: raw != null,
		parsed: raw != null ? parse_kv(raw) : {}
	};
	if (include_raw !== false)
		out.raw = raw;
	return out;
};

function ensure_run_dir() {
	let st = fs.lstat(RUN_DIR);
	if (st == null) {
		fs.mkdir(RUN_DIR, 0700);
		st = fs.lstat(RUN_DIR);
	}
	if (!st || st.type != 'directory')
		return false;
	fs.chmod(RUN_DIR, 0700);
	return true;
}

function compute_core0_util(en, total_pkts) {
	if (!en)
		return 0.0;
	let now_ms = clock(true);
	let now_sec = (now_ms && length(now_ms) >= 2) ? (now_ms[0] + now_ms[1] / 1000000000.0) : time();
	let prev_raw = read_str(PREV_SAMPLE_PATH);
	let util = 0.2;
	if (prev_raw) {
		try {
			let prev = json(prev_raw);
			if (prev && prev.ts != null && prev.pkts != null) {
				let dt = now_sec - prev.ts;
				let dp = total_pkts - prev.pkts;
				if (dt > 0.1 && dp >= 0) {
					let pps = dp / dt;
					/* 2.5G + 1G Runner line-rate budget ~1.5 Mpps -> smooth real load % */
					let pct = (pps / 1500000.0) * 100.0;
					if (pct < 0.2) pct = 0.2;
					if (pct > 99.9) pct = 99.9;
					util = int(pct * 10.0 + 0.5) / 10.0;
				}
			}
		} catch (e) {}
	}
	if (ensure_run_dir()) {
		let pid = fs.readlink('/proc/self') || ('' + time());
		let tmp = PREV_SAMPLE_PATH + '.tmp.' + pid;
		let payload = sprintf('{"ts":%.3f,"pkts":%d}\n', now_sec, total_pkts);
		let fd = fs.open(tmp, 'w', 0600);
		if (fd) {
			let n = fd.write(payload);
			fd.close();
			if (n == length(payload)) {
				fs.chmod(tmp, 0600);
				if (!fs.rename(tmp, PREV_SAMPLE_PATH))
					fs.unlink(tmp);
			} else {
				fs.unlink(tmp);
			}
		}
	}
	return util;
}

function parse_cores_detail() {
	let det = read_debug('cores_detail') || read_str(SYS_ROOT + '/cores_detail');
	let map = {};
	if (!det || substr(det, 0, 8) == 'mapped=0')
		return map;
	for (let line in split(det, '\n')) {
		if (substr(line, 0, 4) != 'core')
			continue;
		let sp = index(line, ' ');
		if (sp <= 4)
			continue;
		let cid = substr(line, 4, sp - 4);
		if (!is_uint_str(cid))
			continue;
		let kv = parse_kv(substr(line, sp + 1));
		kv.id = int(cid);
		map[cid] = kv;
	}
	return map;
}

export function core_status(fp_in, natc_en_in) {
	let det_map = parse_cores_detail();
	let fp = fp_in || fastpath_status(false);
	let natc_en = (natc_en_in != null) ? natc_en_in : (read_str(SYS_ROOT + '/enable') == '1');
	let base_map = {};

	/* Skip redundant cores_status/rnr_cores reads when cores_detail is available */
	if (length(keys(det_map)) == 0) {
		let dbg = read_debug('rnr_cores');
		if (dbg) {
			for (let line in split(dbg, '\n')) {
				if (substr(line, 0, 4) != 'core')
					continue;
				let colon = index(line, ':');
				if (colon <= 4)
					continue;
				let cid = substr(line, 4, colon - 4);
				if (!is_uint_str(cid))
					continue;
				let kv = parse_kv(substr(line, colon + 1));
				kv.id = int(cid);
				base_map[cid] = kv;
			}
		} else {
			let raw = read_str(SYS_ROOT + '/cores_status');
			if (raw && substr(raw, 0, 8) != 'mapped=0') {
				for (let line in split(raw, '\n')) {
					if (substr(line, 0, 4) != 'core')
						continue;
					let sp = index(line, ' ');
					if (sp <= 4)
						continue;
					let cid = substr(line, 4, sp - 4);
					if (!is_uint_str(cid))
						continue;
					let kv = parse_kv(substr(line, sp + 1));
					kv.id = int(cid);
					base_map[cid] = kv;
				}
			}
		}
	}

	let cores = [];
	let fp_total = (fp.hits || 0) + (fp.v6_hits || 0) + (fp.miss || 0) + (fp.v6_miss || 0) +
		(fp.nonip || 0) + (fp.fakeip || 0) + (fp.quic_drop || 0) + (fp.freed || 0);
	const SCH_NAMES = [ '2SP+14RR', '4SP+12RR', '8SP+8RR', '16RR', '16SP' ];
	function popcount16(v) {
		let n = int(v) & 0xffff;
		let c = 0;
		while (n) { c += n & 1; n >>= 1; }
		return c;
	}
	for (let i = 0; i < 8; i++) {
		let key = '' + i;
		let d = det_map[key];
		let b = base_map[key];
		if (!d && !b)
			continue;
		let src = d || b;
		let en_val = (src.en != null) ? int(src.en) : 0;
		let is_on = en_val == 1;
		let quad = i < 4 ? 0 : 1;
		let stalls = d && d.stalls != null
			? int(d.stalls)
			: ((b ? ((b.ld_stall || 0) + (b.acc_stall || 0) + (b.ldio_stall || 0) + (b.st_stall || 0)) : 0));

		if (i == 0) {
			let c0_role = fp.enabled ? 'natc_fastpath' : (natc_en ? 'host_bridge' : 'telemetry');
			let hw_cyc0 = (d && d.prof_cyc != null) ? int(d.prof_cyc) : 0;
			let c0_util = (hw_cyc0 > 0 && d.hw_util_pm != null)
				? (int(d.hw_util_pm) / 10.0)
				: compute_core0_util(is_on, fp_total);
			let tmask0 = (d && d.tmask != null) ? parse_num(d.tmask) : (is_on ? 3 : 0);
			let sch0 = src.sch ?? 4;
			push(cores, {
				id: 0,
				quad: 0,
				present: true,
				powered: true,
				en: en_val,
				online: is_on,
				clock_on: is_on,
				protected: true,
				role: c0_role,
				role_id: 10,
				app: c0_role,
				app_state: is_on ? 'active' : 'halted',
				util_pct: c0_util,
				hw_profiler: hw_cyc0 > 0,
				hw_idle_cnt: (d && d.idle_cnt != null) ? int(d.idle_cnt) : 0,
				hw_prof_cyc: hw_cyc0,
				ld_stall: (d && d.ld_stall != null) ? int(d.ld_stall) : 0,
				acc_stall: (d && d.acc_stall != null) ? int(d.acc_stall) : 0,
				ldio_stall: (d && d.ldio_stall != null) ? int(d.ldio_stall) : 0,
				st_stall: (d && d.st_stall != null) ? int(d.st_stall) : 0,
				jmp_miss: (d && d.jmp_miss != null) ? int(d.jmp_miss) : 0,
				heartbeat: fp_total,
				ops: (fp.hits || 0) + (fp.v6_hits || 0),
				faults: fp.txfull || 0,
				stalls,
				csum: '0x00000000',
				aux0: fp.hits || 0,
				aux1: fp.v6_hits || 0,
				aux2: sprintf('0x%08x', fp.fakeip || 0),
				exec_us: 0,
				pc: src.pc || '0x0000',
				ret: src.ret || '0x0000',
				thr: src.thr ?? 0,
				tmask: tmask0,
				threads_bound: popcount16(tmask0),
				idle_nt: src.idle_nt ?? 0,
				usec_val: src.usec_val ?? 699,
				sch: sch0,
				sch_name: SCH_NAMES[sch0] || '16SP',
				detail: sprintf('v4 %d · v6 %d · vlan %d · pppoe %d · fakeip %d · freed %d',
					fp.hits || 0, fp.v6_hits || 0, fp.vlan || 0, fp.pppoe || 0, fp.fakeip || 0, fp.freed || 0)
			});
		} else {
			let rname = (d && d.role) ? d.role : 'idle';
			let rid = (d && d.role_id != null) ? int(d.role_id) : 0;
			let present = d ? (int(d.present || 0) == 1) : true;
			let powered = (d && d.powered != null) ? (int(d.powered) == 1) : is_on;
			let hw_cyc = (d && d.prof_cyc != null) ? int(d.prof_cyc) : 0;
			let util_pct = (is_on && d)
				? ((hw_cyc > 0 && d.hw_util_pm != null) ? (int(d.hw_util_pm) / 10.0) : ((d.util_pm != null) ? (int(d.util_pm) / 10.0) : 0.0))
				: 0.0;
			let hb = (d && d.pkts != null) ? int(d.pkts) : ((d && d.hb != null) ? int(d.hb) : 0);
			let ops = (d && d.ops != null) ? int(d.ops) : 0;
			let faults = (d && d.faults != null) ? int(d.faults) : 0;
			let exec_us = (d && d.exec_us != null) ? int(d.exec_us) : 0;
			let magic = (d && d.magic) ? d.magic : '0x00000000';
			let tmask = (d && d.tmask != null) ? parse_num(d.tmask) : (is_on ? 1 : 0);
			let sch_v = src.sch ?? (powered ? 4 : 0);
			let s = [];
			for (let k = 0; k < 10; k++)
				push(s, (d && d['s' + k] != null) ? int(d['s' + k]) : 0);
			let aux0 = s[0];
			let aux1 = s[1];
			let aux2 = (d && d.aux2) ? d.aux2 : '0x00000000';
			let csum = (d && d.csum) ? d.csum : '0x00000000';
			let tx_queues = null;
			let tx_quanta = null;
			let tx_sp_mask = 0;
			if (rname == 'tx_qos_engine' && d) {
				if (d.q0 != null || d.q7 != null) {
					tx_queues = [];
					for (let q = 0; q < 8; q++)
						push(tx_queues, int(d['q' + q]) || 0);
				}
				if (d.quanta != null) {
					let parts = split('' + d.quanta, ',');
					if (length(parts) == 8) {
						tx_quanta = [];
						for (let qv in parts) {
							let v = int(qv) || 1;
							if (v < 1)
								v = 1;
							push(tx_quanta, v);
						}
					}
				}
				if (d.sp_mask != null)
					tx_sp_mask = parse_num(d.sp_mask);
			}
			let detail;
			if (!powered) {
				detail = 'BPCM power-gated OFF (zero leakage)';
			} else if (!is_on) {
				detail = sprintf('halted · PC %s · ready for pure-source worker', src.pc || '0x0001');
			} else if (rname == 'tx_qos_engine') {
				let tx_bytes = s[7] + s[8] * 4294967296.0;
				if (tx_queues) {
					detail = sprintf('Q7 %d · Q6 %d · Q5 %d · Q4 %d · Q3 %d · Q2 %d · Q1 %d · Q0 %d · CNPL G:%d Y:%d R:%d · %.1f MB',
						tx_queues[7], tx_queues[6], tx_queues[5], tx_queues[4],
						tx_queues[3], tx_queues[2], tx_queues[1], tx_queues[0],
						s[4], s[5], s[6], tx_bytes / 1048576.0);
				} else {
					detail = sprintf('Q0 %d · Q1 %d · Q2 %d · Q3 %d · CNPL G:%d Y:%d R:%d · %.1f MB',
						s[0], s[1], s[2], s[3], s[4], s[5], s[6], tx_bytes / 1048576.0);
				}
			} else if (rname == 'l7_dpi' || rname == 'geoip_dpi') {
				detail = sprintf('SNI %d · HTTP %d · DNS %d · QUIC %d · SSH %d · P2P %d · Rules %d',
					s[0], s[1], s[2], s[3], s[4], s[5], s[7]);
			} else if (rname == 'rx_dma_engine') {
				detail = sprintf('RX Q0 %d · SBPM blks %d · Freed %d · IRQs %d · MaxChain %d',
					s[0], s[1], s[2], s[6], s[7]);
			} else if (rname == 'rx_dma_rss') {
				detail = sprintf('RX Q1 %d · SBPM blks %d · Freed %d · IRQs %d · MaxChain %d',
					s[0], s[1], s[2], s[6], s[7]);
			} else if (rname == 'hash_l2_fdb') {
				detail = sprintf('HASH Hits %d · Learned %d · Moves %d · Spoof %d · CAM %d/48',
					s[0], s[1], s[2], s[3], s[6]);
			} else if (rname == 'dos_shield') {
				detail = sprintf('SYN %d · Land %d · Xmas/Null %d · BadFrag %d · Scan %d · Bogon %d',
					s[0], s[1], s[2], s[4], s[7], s[6]);
			} else if (rname == 'm2u_tunnel') {
				detail = sprintf('Mcast %d · M2U %d · IGMP %d · VXLAN %d (VNI %d) · GRE %d',
					s[0], s[1], s[2], s[3], s[7], s[4]);
			} else if (rname == 'silicon_bench' || rname == 'pktgen_bench') {
				detail = sprintf('On-Demand ALU + Dual-Stack NATC Verification · PC %s', src.pc || '0x0000');
			} else {
				detail = sprintf('pkts %d · ops %d · PC %s', hb, ops, src.pc || '0x0000');
			}
			push(cores, {
				id: i,
				quad,
				present,
				powered,
				en: en_val,
				online: is_on,
				clock_on: powered && is_on,
				protected: false,
				packet_driven: true,
				role: rname,
				role_id: rid,
				app: rname,
				app_state: !powered ? 'bpcm_off' : (is_on ? 'active' : 'halted'),
				magic,
				util_pct,
				hw_profiler: hw_cyc > 0,
				hw_idle_cnt: (d && d.idle_cnt != null) ? int(d.idle_cnt) : 0,
				hw_prof_cyc: hw_cyc,
				ld_stall: (d && d.ld_stall != null) ? int(d.ld_stall) : 0,
				acc_stall: (d && d.acc_stall != null) ? int(d.acc_stall) : 0,
				ldio_stall: (d && d.ldio_stall != null) ? int(d.ldio_stall) : 0,
				st_stall: (d && d.st_stall != null) ? int(d.st_stall) : 0,
				jmp_miss: (d && d.jmp_miss != null) ? int(d.jmp_miss) : 0,
				pkts: hb,
				heartbeat: hb,
				ops,
				faults,
				tx_queues,
				tx_quanta,
				tx_sp_mask,
				stalls,
				stats: s,
				csum,
				aux0,
				aux1,
				aux2,
				exec_us,
				pc: src.pc || '0x0000',
				ret: src.ret || '0x0000',
				thr: src.thr ?? 0,
				tmask,
				threads_bound: popcount16(tmask),
				idle_nt: src.idle_nt ?? 1,
				usec_val: src.usec_val ?? 699,
				sch: sch_v,
				sch_name: powered ? (SCH_NAMES[sch_v] || '16SP') : 'BPCM_OFF',
				test_pass: d && d.test_pass != null ? int(d.test_pass) : null,
				test_csum: d ? d.test_csum : null,
				test_us: d && d.test_us != null ? int(d.test_us) : null,
				test_hb: d && d.test_hb != null ? int(d.test_hb) : null,
				detail
			});
		}
	}

	return {
		available: length(cores) > 0,
		cores
	};
};

export function unimac_status() {
	let ports = read_net_ports();
	return {
		available: length(ports) > 0,
		unimac_base: '0x82da0000',
		top_base: '0x82daa000',
		mib_base: '0x82da8000',
		port_map: [
			{ port: 0, label: 'eth3', phy: 'EGPHY:1', mode: 'gmii-direct' },
			{ port: 1, label: 'eth2', phy: 'EGPHY:2', mode: 'gmii-direct' },
			{ port: 2, label: 'eth1', phy: 'EGPHY:3', mode: 'gmii-direct' },
			{ port: 5, label: 'eth0', phy: 'SGMII:6 -> YT8821C:7', mode: 'hsgmii' },
			{ port: 6, label: 'pon0', phy: 'PON MAC/SerDes', mode: 'pon' }
		],
		interfaces: ports
	};
};

const PORT_TO_IFACE = {
	'0': 'eth3',
	'1': 'eth2',
	'2': 'eth1',
	'5': 'eth0',
	'6': 'pon0'
};

function parse_natc_ctrs(raw) {
	let tables = [];
	if (!raw)
		return tables;
	for (let line in split(raw, '\n')) {
		let cols = split_ws(line);
		if (length(cols) < 6 || !is_uint_str(cols[0]))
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

function parse_flows(raw) {
	let list = [];
	if (!raw)
		return list;
	for (let line in split(raw, '\n')) {
		line = trim(line);
		if (!line)
			continue;
		let kv = parse_kv(line);
		for (let tok in split_ws(line)) {
			if (index(tok, '->') > 0 && index(tok, '=') < 0) {
				kv.tuple = tok;
				break;
			}
		}
		if (kv.port != null && PORT_TO_IFACE['' + kv.port])
			kv.egress_iface = PORT_TO_IFACE['' + kv.port];
		push(list, kv);
	}
	return list;
}

function parse_ft_status(natc_kv) {
	let bindings = natc_kv.ft_bindings != null ? parse_num(natc_kv.ft_bindings) : 0;
	let mask_raw = natc_kv.ft_bound_mask != null ? natc_kv.ft_bound_mask : '0x0';
	let mask = parse_num(mask_raw);
	let ifaces = [];
	for (let p in [ 6, 5, 2, 1, 0 ]) {
		if (mask & (1 << p))
			push(ifaces, PORT_TO_IFACE['' + p]);
	}
	return {
		bound: bindings > 0,
		bindings,
		mask: sprintf('0x%x', mask),
		interfaces: ifaces
	};
}

export function flows() {
	let raw = read_debug('flows');
	return {
		ok: true,
		available: raw != null,
		raw,
		flows: parse_flows(raw)
	};
};

export function qos_status() {
	let raw = is_dir(SYS_ROOT) ? read_str(SYS_ROOT + '/qos_policer') : null;
	if (!raw)
		return { ok: true, ready: false, ports: [] };
	let lines = split(raw, '\n');
	let hdr = parse_kv(lines[0] || '');
	let ports = [];
	for (let i = 1; i < length(lines); i++) {
		let ln = lines[i];
		if (substr(ln, 0, 4) != 'port')
			continue;
		let sp = index(ln, ' ');
		if (sp <= 4)
			continue;
		let pid_s = substr(ln, 4, sp - 4);
		if (!is_uint_str(pid_s))
			continue;
		let kv = parse_kv(substr(ln, sp + 1));
		push(ports, {
			port: int(pid_s),
			ifname: kv.ifname || ('port' + pid_s),
			enabled: int(kv.en || 0) == 1,
			cir_kbps: int(kv.cir_kbps || 0),
			pir_kbps: int(kv.pir_kbps || 0),
			burst_kb: int(kv.burst_kb || 0),
			bk_c: int(kv.bk_c || 0),
			bk_p: int(kv.bk_p || 0),
			cbs_bits: int(kv.cbs_bits || 0),
			pbs_bits: int(kv.pbs_bits || 0),
			green: int(kv.green || 0),
			yellow: int(kv.yellow || 0),
			red: int(kv.red || 0)
		});
	}
	return {
		ok: true,
		ready: int(hdr.ready || 0) == 1,
		mode: hdr.mode || 'trTCM',
		total_policers: int(hdr.total_policers || 96),
		active: int(hdr.active || 0),
		mask: hdr.mask || '0x00',
		per_up_en: int(hdr.per_up_en || 0) == 1,
		per_up_n: int(hdr.per_up_n || 244),
		period_us: int(hdr.period_us || 3998),
		pl_up_err: int(hdr.pl_up_err || 0),
		green: int(hdr.green || 0),
		yellow: int(hdr.yellow || 0),
		red: int(hdr.red || 0),
		ports
	};
};

export function set_qos_policer(port, cir_kbps, pir_kbps, burst_kb) {
	let pid = parse_int_range(port, 0, 6);
	if (pid == null)
		return { ok: false, error: 'port out of range (0..6)' };
	let cir = (cir_kbps == null || cir_kbps === '') ? 0 : parse_int_range(cir_kbps, 0, 10000000);
	if (cir == null)
		return { ok: false, error: 'cir_kbps out of range (0..10000000)' };
	let pir = (pir_kbps == null || pir_kbps === '') ? 0 : parse_int_range(pir_kbps, 0, 10000000);
	if (pir == null)
		return { ok: false, error: 'pir_kbps out of range (0..10000000)' };
	if (pir > 0 && cir > 0 && pir < cir)
		return { ok: false, error: 'pir_kbps must be >= cir_kbps' };
	let burst = (burst_kb == null || burst_kb === '') ? 0 : parse_int_range(burst_kb, 0, 65535);
	if (burst == null)
		return { ok: false, error: 'burst_kb out of range (0..65535)' };
	if (!fs.stat(SYS_ROOT + '/qos_policer'))
		return { ok: false, error: 'qos_policer sysfs unavailable' };
	let cmd = sprintf('%d %d %d %d', pid, cir, pir, burst);
	let ok = write_str(SYS_ROOT + '/qos_policer', cmd);
	if (ok) {
		let cur = uci.cursor();
		if (!cur.get('bcm6856_rnr', 'qos'))
			cur.set('bcm6856_rnr', 'qos', 'qos');
		cur.set('bcm6856_rnr', 'qos', 'port' + pid + '_cir', '' + cir);
		cur.set('bcm6856_rnr', 'qos', 'port' + pid + '_pir', '' + pir);
		cur.set('bcm6856_rnr', 'qos', 'port' + pid + '_burst', '' + burst);
		cur.commit('bcm6856_rnr');
	}
	return { ok, port: pid, cir_kbps: cir, pir_kbps: pir, burst_kb: burst, qos: qos_status() };
};

export function cnpl_selftest() {
	let raw = read_debug('cnpl_selftest');
	if (raw == null)
		return { ok: false, passed: false, output: 'cnpl_selftest debugfs unavailable' };
	let passed = substr(raw, 0, 4) == 'PASS';
	return { ok: passed, passed, output: raw };
};

export function hash_status() {
	let raw = is_dir(SYS_ROOT) ? read_str(SYS_ROOT + '/hash_status') : null;
	if (!raw)
		return { ok: true, ready: false };
	let kv = parse_kv(raw);
	return {
		ok: true,
		ready: int(kv.ready || 0) == 1,
		ram_cap: int(kv.ram_cap || 2048),
		cam_cap: int(kv.cam_cap || 64),
		total_cap: int(kv.total_cap || 2112),
		cam_used: int(kv.cam_used || 0),
		verify_hits: int(kv.verify_hits || 0),
		verify_miss: int(kv.verify_miss || 0),
		pm_hits: int(kv.pm_hits || 0),
		pm_srchs: int(kv.pm_srchs || 0),
		pm_miss: int(kv.pm_miss || 0),
		hit_1st: int(kv.hit_1st || 0),
		hit_2nd: int(kv.hit_2nd || 0),
		hit_3rd: int(kv.hit_3rd || 0),
		hit_4th: int(kv.hit_4th || 0),
		mult_hit_err: int(kv.mult_hit_err || 0),
		pwr_sav: int(kv.pwr_sav || 0) == 1
	};
};

export function hash_selftest() {
	let raw = read_debug('hash_selftest');
	if (raw == null)
		return { ok: false, passed: false, output: 'hash_selftest debugfs unavailable' };
	let passed = substr(raw, 0, 4) == 'PASS';
	return { ok: passed, passed, output: raw };
};

export function stats() {
	let sys_present = is_dir(SYS_ROOT);
	let natc_kv = sys_present ? parse_kv(read_str(SYS_ROOT + '/natc_status')) : {};
	let ctrs_raw = read_debug('natc_ctrs');
	let ctrs = parse_natc_ctrs(ctrs_raw);
	return {
		ok: true,
		natc: natc_kv,
		ft: parse_ft_status(natc_kv),
		natc_ctrs: ctrs_raw,
		natc_ctrs_parsed: ctrs,
		natc_ctrs_tbl0: length(ctrs) ? ctrs[0] : null,
		natc_ctrs_tbl1: length(ctrs) > 1 ? ctrs[1] : null,
		proxy: proxy_status(null, natc_kv),
		qm: block_status('qm_status'),
		fpm: block_status('fpm_status'),
		cnpl: block_status('cnpl_status'),
		qos: qos_status(),
		hash: hash_status(),
		sbpm: block_status('sbpm_status'),
		tcam: block_status('tcam_status')
	};
};

export function selftest() {
	let raw = read_debug('selftest');
	if (raw == null)
		return { ok: false, passed: false, skipped: false, output: 'selftest debugfs unavailable' };
	let passed = !!match(raw, /^PASS\b/);
	let skipped = !!match(raw, /^SKIP\b/);
	return {
		ok: passed || skipped,
		passed,
		skipped,
		output: raw
	};
};

export function flush() {
	if (!is_dir(SYS_ROOT))
		return { ok: false, error: 'bcm6856_natc kernel module not loaded' };
	let ok = write_str(SYS_ROOT + '/flush', '1');
	return { ok };
};

export function host_path_status(fpm_raw_in) {
	let ports_raw = read_str(DBG_XRDP + '/ports_status') || '';
	let rnr_raw = read_str(DBG_XRDP + '/runner_status') || '';
	let fpm_raw = (fpm_raw_in != null) ? fpm_raw_in : (read_debug('fpm_status') || '');
	let sbpm_raw = read_str(DBG_XRDP + '/sbpm_status') || '';

	let hp = {
		available: length(ports_raw) > 0,
		use_rx_irq: false,
		rx_irq: 0,
		rx_irq_count: 0,
		rx_irq1: 0,
		rx_irq1_count: 0,
		rx_c3_pkts: 0,
		rx_c7_pkts: 0,
		ubus_slv_ier: '0x00000000',
		ubus_slv_isr: '0x00000000',
		tx_ring_active: false,
		tx_ring_slots: 64,
		tx_prod: 0,
		tx_cons: '0x0c00',
		fpm_tx_ready: false,
		fpm_phys: '0x0',
		fpm_size_mb: 32,
		fpm_pkts: 0,
		fpm_fail: 0,
		sbpm_pkts: 0,
		bbh_ddrbyte: 0,
		fpm_tokens_avail: 0,
		fpm_low_wtmk: 0,
		fpm_errors: 0,
		sbpm_gl_bac: '0x0'
	};

	for (let line in split(ports_raw, '\n')) {
		if (index(line, 'use_rx_irq=') >= 0) {
			let kv = parse_kv(line);
			hp.use_rx_irq = int(kv.use_rx_irq || 0) == 1;
			hp.rx_irq = int(kv.irq || 0);
			hp.rx_irq_count = int(kv.irq_cnt || 0);
			hp.rx_irq1 = int(kv.irq1 || 0);
			hp.rx_irq1_count = int(kv.irq1_cnt || 0);
			hp.rx_c3_pkts = int(kv.rx_c3_pkts || 0);
			hp.rx_c7_pkts = int(kv.rx_c7_pkts || 0);
		} else if (index(line, 'tx_ring_active=') >= 0) {
			let kv = parse_kv(line);
			hp.tx_ring_active = int(kv.tx_ring_active || 0) == 1;
			hp.tx_prod = int(kv.tx_prod || 0);
			hp.tx_cons = kv.tx_cons || '0x0c00';
			hp.fpm_tx_ready = int(kv.fpm_tx_ready || 0) == 1;
			hp.fpm_phys = kv.fpm_phys || '0x0';
			hp.fpm_pkts = int(kv.fpm_pkts || 0);
			hp.fpm_fail = int(kv.fpm_fail || 0);
			hp.sbpm_pkts = int(kv.sbpm_pkts || 0);
			hp.bbh_ddrbyte = int(kv.bbh_ddrbyte || 0);
		}
	}

	let u_idx = index(rnr_raw, 'UBUS_SLV');
	if (u_idx >= 0) {
		let u_end = index(rnr_raw, '\n', u_idx);
		let u_line = u_end >= 0 ? substr(rnr_raw, u_idx, u_end - u_idx) : substr(rnr_raw, u_idx);
		let ukv = parse_kv(u_line);
		if (ukv.ISR) hp.ubus_slv_isr = '' + ukv.ISR;
		if (ukv.IER) hp.ubus_slv_ier = '' + ukv.IER;
	}

	if (length(fpm_raw) > 0) {
		let fkv = parse_kv(fpm_raw);
		hp.fpm_tokens_avail = int(fkv.pool1_tokens_avail || 0);
		hp.fpm_low_wtmk = int(fkv.low_wtmk || 0);
		hp.fpm_errors = int(fkv.ovrfl || 0) + int(fkv.undrfl || 0) +
			int(fkv.invalid_free || 0) + int(fkv.invalid_multi || 0);
	}

	let b_idx = index(sbpm_raw, 'GL_BAC:');
	if (b_idx >= 0) {
		let b_toks = split_ws(substr(sbpm_raw, b_idx + 7, 24));
		if (length(b_toks) > 0)
			hp.sbpm_gl_bac = b_toks[0];
	}

	return hp;
};

function read_die_temp_c() {
	let tz_temp = read_str('/sys/class/thermal/thermal_zone0/temp');
	if (tz_temp != null && is_int_str(tz_temp))
		return int(int(tz_temp) / 100.0 + 0.5) / 10.0;
	return null;
}

export function sys_status(pon_opt_in) {
	let sys_ok = is_dir(SYS_PLAT);
	let caps = get_static_caps();
	let pvt_raw = sys_ok ? (read_str(SYS_PLAT + '/pvt_status') || '') : '';
	let bpcm_raw = sys_ok ? (read_str(SYS_PLAT + '/bpcm_status') || '') : '';
	let cci_raw = sys_ok ? (read_str(SYS_PLAT + '/cci_status') || '') : '';
	let rst_raw = sys_ok ? (read_str(SYS_PLAT + '/reset_reason') || '') : '';
	let dg_raw = sys_ok ? (read_str(SYS_PLAT + '/dying_gasp') || '') : '';
	let slic_raw = sys_ok ? read_str(SYS_PLAT + '/slic_reset') : null;
	let led_raw = sys_ok ? (read_str(SYS_PLAT + '/hw_lan_leds') || '') : '';
	let clk_raw = sys_ok ? (read_str(SYS_PLAT + '/cpu_clk_status') || '') : '';

	/* 1. Thermals & voltage rails (zero-regex fast parser) */
	let die_mc = null;
	let die_adc = null;
	let rails = [];
	let zones = [];

	let tz_temp = read_str('/sys/class/thermal/thermal_zone0/temp');
	let tz_type = read_str('/sys/class/thermal/thermal_zone0/type');
	let tz_gov = read_str('/sys/class/thermal/thermal_zone0/policy');
	if (tz_temp != null && is_int_str(tz_temp))
		die_mc = int(tz_temp);

	for (let line in split(pvt_raw, '\n')) {
		let toks = split_ws(line);
		let nt = length(toks);
		if (nt < 3)
			continue;
		let adc_pos = index(line, 'adc=');
		if (adc_pos < 0)
			continue;
		let adc_end = index(line, ')', adc_pos + 4);
		let adc_s = adc_end > adc_pos ? substr(line, adc_pos + 4, adc_end - adc_pos - 4) : substr(line, adc_pos + 4);
		let adc = is_uint_str(adc_s) ? int(adc_s) : 0;
		if (toks[0] == 'DieTemp:') {
			let tval = toks[1];
			let dot = index(tval, '.');
			if (dot > 0) {
				let whole_s = substr(tval, 0, dot);
				let frac_s = substr(tval, dot + 1);
				if (is_int_str(whole_s) && is_uint_str(frac_s)) {
					let sgn = ord(whole_s, 0) == 45 ? -1 : 1;
					let frac = int(substr(frac_s + '000', 0, 3));
					die_mc = int(whole_s) * 1000 + sgn * frac;
					die_adc = adc;
				}
			}
		} else if (is_uint_str(toks[1]) && (toks[2] == 'mV' || substr(toks[2], 0, 2) == 'mV')) {
			if (adc >= 32) {
				let mv = int(toks[1]);
				push(rails, {
					name: toks[0],
					mv,
					v: int(mv / 10.0 + 0.5) / 100.0,
					adc
				});
			}
		}
	}

	if (die_mc != null) {
		push(zones, {
			name: 'SoC Die',
			chip: tz_type || 'bcm6856_pvt',
			source: 'thermal',
			temp_mC: die_mc
		});
	}

	/* Optical BOSA temperature from fast bcm6856_pon sysfs */
	let bosa_mc = null;
	let pon_opt = (pon_opt_in != null) ? pon_opt_in : read_str(SYS_PON + '/optical');
	if (pon_opt) {
		let okv = parse_kv(pon_opt);
		if (int(okv.present || 0) == 1 && okv.temperature_mc != null) {
			bosa_mc = int(okv.temperature_mc);
			push(zones, {
				name: 'Optical BOSA',
				chip: okv.part || 'GN28L97B',
				source: 'i2c0:0x51',
				temp_mC: bosa_mc
			});
		}
	}

	let max_mc = die_mc;
	if (bosa_mc != null && (max_mc == null || bosa_mc > max_mc))
		max_mc = bosa_mc;

	/* 2. 19-Domain BPCM Power Gating Table (zero-regex fast parser) */
	let bpcm = [];
	let dom_off = 0;
	let gateable_total = 0;
	let gateable_off = 0;

	for (let line in split(bpcm_raw, '\n')) {
		let toks = split_ws(line);
		if (length(toks) < 6 || substr(toks[1], 0, 2) != '0x')
			continue;
		let kv = parse_kv(line);
		if (kv.zones == null || kv.on == null || kv.gateable == null)
			continue;
		let z_cnt = int(kv.zones);
		let on_s = '' + kv.on;
		let sl = index(on_s, '/');
		let on_cnt = sl > 0 ? int(substr(on_s, 0, sl)) : int(on_s);
		let gateable = int(kv.gateable) == 1;
		let is_on = (z_cnt == 0) ? true : (on_cnt > 0);
		if (!is_on)
			dom_off++;
		if (gateable) {
			gateable_total++;
			if (!is_on)
				gateable_off++;
		}
		push(bpcm, {
			name: toks[0],
			dev: toks[1],
			zones: z_cnt,
			on_zones: on_cnt,
			on: is_on,
			z0: '' + (kv.z0 || '0x0'),
			gateable,
			rnr_en: kv.rnr_en != null ? (int(kv.rnr_en) == 1) : null
		});
	}

	/* 3. CCI-400, Reset Reason, Dying Gasp, SLIC, HW LAN LEDs, PMUv3, RNG */
	let cci_kv = parse_kv(cci_raw);
	let rst_kv = parse_kv(rst_raw);
	let dg_kv = parse_kv(dg_raw);
	let led_kv = parse_kv(led_raw);

	let hwrng_name = read_str('/sys/class/misc/hw_random/rng_current') || '';
	let has_wdt0 = !!fs.stat('/dev/watchdog0');
	let has_wdt1 = !!fs.stat('/dev/watchdog1');

	/* 4. CPU BIU_PLL (0x0026), PMCCNTR_EL0 measured clock, Maestro PMC v3.1 & SWREG 0 (1.0D) AVS */
	let cpu_clock = {
		available: false,
		measured_khz: null,
		vco_khz: null,
		ch0_khz: null,
		ch0_mdiv: null,
		ch2_khz: null,
		ch2_mdiv: null,
		lock: false,
		bypass: false,
		active_mhz: 1500,
		user_mhz: 1500,
		therm_throttled: false,
		avail_mhz: [ 1500, 1000, 750, 500 ],
		maestro_enabled: false,
		maestro_state: 0,
		maestro_alive: false,
		swreg_1p0d_dac: null,
		swreg_1p0d_mv: null,
		biucfg_perm: null
	};
	if (length(clk_raw) > 0) {
		cpu_clock.available = true;
		for (let line in split(clk_raw, '\n')) {
			if (!length(line))
				continue;
			let kv = parse_kv(line);
			if (substr(line, 0, 17) == 'measured_cpu_khz=') {
				cpu_clock.measured_khz = int(kv.measured_cpu_khz || 0);
			} else if (substr(line, 0, 11) == 'biu_pll id=') {
				cpu_clock.lock = (int(kv.lock || 0) == 1);
				cpu_clock.bypass = (int(kv.byp || 0) == 1);
			} else if (substr(line, 0, 16) == 'biu_pll vco_khz=') {
				cpu_clock.vco_khz = int(kv.vco_khz || 0);
			} else if (substr(line, 0, 12) == 'biu_pll_ch0 ') {
				cpu_clock.ch0_mdiv = int(kv.mdiv || 0);
				cpu_clock.ch0_khz = int(kv.freq_khz || 0);
				cpu_clock.active_mhz = int(cpu_clock.ch0_khz / 1000);
			} else if (substr(line, 0, 12) == 'biu_pll_ch2 ') {
				cpu_clock.ch2_mdiv = int(kv.mdiv || 0);
				cpu_clock.ch2_khz = int(kv.freq_khz || 0);
			} else if (substr(line, 0, 11) == 'biucfg_aux ') {
				cpu_clock.biucfg_perm = kv.perm ? ('' + kv.perm) : null;
			} else if (substr(line, 0, 12) == 'pmc_maestro ') {
				cpu_clock.maestro_enabled = (parse_num(kv.core_en) != 0);
				cpu_clock.maestro_state = int(kv.state || 0);
				cpu_clock.maestro_alive = cpu_clock.maestro_enabled && (cpu_clock.maestro_state == 6);
			} else if (substr(line, 0, 12) == 'swreg0_1.0D ') {
				if (kv.dac != null)
					cpu_clock.swreg_1p0d_dac = int(kv.dac);
				if (kv.target_mv != null) {
					let tm = '' + kv.target_mv;
					let dot = index(tm, '.');
					if (dot > 0)
						cpu_clock.swreg_1p0d_mv = int(substr(tm, 0, dot)) + int(substr(substr(tm, dot + 1) + '000', 0, 3)) / 1000.0;
					else
						cpu_clock.swreg_1p0d_mv = int(tm);
				}
			} else if (substr(line, 0, 14) == 'cpu_freq_ctrl ') {
				let um = int(kv.user_mdiv0 || 0);
				if (um > 0 && cpu_clock.vco_khz)
					cpu_clock.user_mhz = int(cpu_clock.vco_khz / (um * 1000));
				cpu_clock.therm_throttled = (int(kv.therm_throttled || 0) == 1);
			}
		}
	}

	return {
		ok: true,
		available: sys_ok,
		temperature_mC: max_mc,
		die_temp_mC: die_mc,
		bosa_temp_mC: bosa_mc,
		zones,
		thermals: {
			die_temp_mc: die_mc,
			die_temp_c: die_mc != null ? (int(die_mc / 100.0 + 0.5) / 10.0) : null,
			die_adc,
			bosa_temp_c: bosa_mc != null ? (int(bosa_mc / 100.0 + 0.5) / 10.0) : null,
			hot_mc: 105000,
			crit_mc: 130000,
			governor: tz_gov || 'step_wise',
			rails
		},
		bpcm,
		bpcm_summary: {
			total: length(bpcm),
			off: dom_off,
			gateable_total,
			gateable_off
		},
		cci: {
			s3_snoop: int(cci_kv.s3_snoop || 0) == 1,
			sec_access: cci_kv.sec_access || '0x00000000',
			status: cci_kv.status || '0x00000000',
			s3_ctrl: cci_kv.s3_ctrl || '0x00000000'
		},
		reset: {
			cause: rst_kv.cause || 'UNKNOWN',
			reset_status: rst_kv.reset_status || '0x00000000',
			sw_reason: rst_kv.sw_reason || '0x00000',
			wdt_aux: rst_kv.wdt_aux || '0x00000000'
		},
		dying_gasp: {
			armed: int(dg_kv.armed || 0) == 1,
			irq: int(dg_kv.irq || 0),
			dg_ctrl: dg_kv.dg_ctrl || '0x00000000',
			count: int(dg_kv.count || 0)
		},
		slic: {
			held_reset: slic_raw != null ? (int(slic_raw) == 1) : null,
			gpio: 24
		},
		hw_lan_leds: {
			enabled: int(led_kv.enabled || 0) == 1,
			hw_en: led_kv.hw_en || '0x00000000',
			hw_pol: led_kv.hw_pol || '0x00000000',
			par_pol: led_kv.par_pol || '0x00000000',
			gpios: [ 53, 51, 48 ]
		},
		pmu: {
			available: caps.pmu_avail,
			device: caps.pmu_avail ? 'armv8_cortex_a53' : null,
			counters: caps.pmu_avail ? 7 : 0
		},
		rng: {
			current: hwrng_name || 'iproc-rng200',
			urngd_installed: caps.urngd_present
		},
		crypto: {
			aes_ce: caps.has_aes_ce,
			chacha20poly1305: caps.has_chacha
		},
		watchdogs: {
			wdt0: has_wdt0,
			wdt1: has_wdt1,
			count: (has_wdt0 ? 1 : 0) + (has_wdt1 ? 1 : 0)
		},
		cpu_clock
	};
};

const SAFE_BPCM_DOMAINS = [
	'usb30', 'pcie0', 'pcie1', 'pcie2',
	'xrdp_rc1', 'xrdp_rc2', 'xrdp_rc3', 'xrdp_rc4',
	'xrdp_rc5', 'xrdp_rc6', 'xrdp_rc7'
];

export function set_bpcm_gate(domain, on) {
	let dom = trim('' + (domain || ''));
	if (index(SAFE_BPCM_DOMAINS, dom) < 0)
		return { ok: false, error: 'domain is protected or unknown: ' + dom };
	if (!fs.stat(SYS_PLAT + '/bpcm_gate'))
		return { ok: false, error: 'bcm6856_sys kernel module not loaded' };
	let power_on = (on === true || on == '1' || on == 'on' || on == 'true');
	let ok = write_str(SYS_PLAT + '/bpcm_gate', sprintf('%s %s', dom, power_on ? 'on' : 'off'));
	return {
		ok,
		domain: dom,
		on: power_on,
		error: ok ? null : 'kernel rejected BPCM transition (ensure Runner core is halted first)'
	};
};

export function set_slic_reset(hold) {
	if (!fs.stat(SYS_PLAT + '/slic_reset'))
		return { ok: false, error: 'bcm6856_sys kernel module not loaded' };
	let flag = (hold === true || hold == '1' || hold == 'true');
	let ok = write_str(SYS_PLAT + '/slic_reset', flag ? '1' : '0');
	return { ok, held_reset: flag };
};

export function set_cpu_freq(mhz) {
	let f = int(mhz);
	if (index([ 1650, 1625, 1600, 1575, 1550, 1525, 1500, 1000, 750, 500 ], f) < 0)
		return { ok: false, error: 'unsupported CPU frequency (allowed: 500..1650 MHz)' };
	if (!fs.stat(SYS_PLAT + '/cpu_freq_mhz'))
		return { ok: false, error: 'bcm6856_sys cpu_freq_mhz sysfs unavailable' };
	let ok = write_str(SYS_PLAT + '/cpu_freq_mhz', '' + f);
	if (!ok)
		return { ok: false, mhz: f, error: 'kernel rejected CPU clock change (possibly thermally throttled)' };
	if (f <= 1500) {
		let cur = uci.cursor();
		if (!cur.get('bcm6856_rnr', 'sys'))
			cur.set('bcm6856_rnr', 'sys', 'sys');
		cur.set('bcm6856_rnr', 'sys', 'cpu_freq_mhz', '' + f);
		cur.commit('bcm6856_rnr');
	}
	return { ok: true, mhz: f };
};

export function bench_status() {
	let raw = is_dir(SYS_ROOT) ? read_str(SYS_ROOT + '/bench_result') : null;
	if (!raw)
		return { valid: false };
	let kv = parse_kv(raw);
	if (int(kv.valid || 0) != 1)
		return { valid: false };
	return {
		valid: true,
		pass: int(kv.pass || 0) == 1,
		core: int(kv.core || 7),
		alu_ops: int(kv.alu_ops || 0),
		alu_us: int(kv.alu_us || 0),
		alu_mips: int(kv.alu_mips || 0),
		alu_csum: kv.alu_csum || '0x00000000',
		natc_lookups: int(kv.natc_lookups || 0),
		natc_v4_hits: int(kv.natc_v4_hits || 0),
		natc_v6_hits: int(kv.natc_v6_hits || 0),
		natc_us: int(kv.natc_us || 0),
		natc_ns: int(kv.natc_ns || 0),
		natc_kpps_1c: int(kv.natc_kpps_1c || 0),
		faults: int(kv.faults || 0),
		ts_ms: int(kv.ts_ms || 0)
	};
};

export function run_bench(core) {
	let cid = (core != null && int(core) >= 1 && int(core) <= 7) ? int(core) : 7;
	if (!fs.stat(SYS_ROOT + '/core_ctrl'))
		return { ok: false, error: 'core_ctrl sysfs unavailable' };
	let ok = write_str(SYS_ROOT + '/core_ctrl', sprintf('bench %d', cid));
	let res = bench_status();
	return {
		ok: ok && res.valid && res.pass,
		core: cid,
		bench: res,
		error: (ok && res.valid && res.pass) ? null : 'Silicon benchmark failed on Core ' + cid
	};
};

export function pktgen_status() {
	let raw = is_dir(SYS_ROOT) ? read_str(SYS_ROOT + '/pktgen_result') : null;
	if (!raw)
		return { valid: false };
	let kv = parse_kv(raw);
	if (int(kv.valid || 0) != 1)
		return { valid: false };
	let port_num = (kv.port != null) ? int(kv.port) : 5;
	return {
		valid: true,
		pass: int(kv.pass || 0) == 1,
		core: int(kv.core || 7),
		port: port_num,
		ifname: PORT_TO_IFACE['' + port_num] || ('port' + port_num),
		pkt_len: int(kv.pkt_len || 0),
		requested: int(kv.requested || 0),
		sent_rnr: int(kv.sent_rnr || 0),
		umac_tx_delta: int(kv.umac_tx_delta || 0),
		elapsed_us: int(kv.elapsed_us || 0),
		kpps: int(kv.kpps || 0),
		mbps: int(kv.mbps || 0),
		ts_ms: int(kv.ts_ms || 0)
	};
};

export function run_pktgen(core, port, pkt_len, count) {
	let cid = (core != null && int(core) >= 1 && int(core) <= 7) ? int(core) : 7;
	let pid = (port != null && (int(port) == 0 || int(port) == 1 || int(port) == 2 || int(port) == 5)) ? int(port) : 5;
	let plen = (pkt_len != null && int(pkt_len) >= 64 && int(pkt_len) <= 1500) ? int(pkt_len) : 1024;
	let cnt = (count != null && int(count) >= 64 && int(count) <= 65535) ? int(count) : 4096;
	if (!fs.stat(SYS_ROOT + '/core_ctrl'))
		return { ok: false, error: 'core_ctrl sysfs unavailable' };
	let ok = write_str(SYS_ROOT + '/core_ctrl', sprintf('pktgen %d %d %d %d', cid, pid, plen, cnt));
	let res = pktgen_status();
	return {
		ok: ok && res.valid && res.pass,
		core: cid,
		pktgen: res,
		error: (ok && res.valid && res.pass) ? null : 'Core ' + cid + ' wire-speed pktgen failed'
	};
};

export function dpi_status() {
	let raw = is_dir(SYS_ROOT) ? read_str(SYS_ROOT + '/dpi_audit') : null;
	if (!raw)
		return { ok: true, active: false, audits: [], rules: [] };
	let lines = split(raw, /\n/);
	let hdr = parse_kv(lines[0] || '');
	if (int(hdr.active || 0) != 1)
		return { ok: true, active: false, audits: [], rules: [] };
	let audits = [];
	let rules = [];
	for (let i = 1; i < length(lines); i++) {
		let line = trim(lines[i]);
		if (substr(line, 0, 6) == 'audit ') {
			let kv = parse_kv(substr(line, 6));
			push(audits, {
				seq: int(kv.seq || 0),
				type: kv.type || 'l7',
				dport: int(kv.dport || 0),
				src: kv.src || '-',
				dst: kv.dst || '-',
				host: kv.host || '-'
			});
		} else if (substr(line, 0, 5) == 'rule ') {
			let kv = parse_kv(substr(line, 5));
			push(rules, {
				idx: int(kv.idx || 0),
				hits: int(kv.hits || 0),
				pat: kv.pat || ''
			});
		}
	}
	audits = sort(audits, (a, b) => (b.seq - a.seq));
	return {
		ok: true,
		active: true,
		pkts: int(hdr.pkts || 0),
		ops: int(hdr.ops || 0),
		tls_sni: int(hdr.tls_sni || 0),
		http_host: int(hdr.http_host || 0),
		dns: int(hdr.dns || 0),
		quic: int(hdr.quic || 0),
		ssh: int(hdr.ssh || 0),
		p2p: int(hdr.p2p || 0),
		fakeip: int(hdr.fakeip || 0),
		rule_hits: int(hdr.rule_hits || 0),
		audit_seq: int(hdr.audit_seq || 0),
		bytes: int(hdr.bytes || 0),
		audits,
		rules
	};
};

export function set_dpi_rule(action, domain) {
	let act = trim('' + (action || ''));
	if (!fs.stat(SYS_ROOT + '/dpi_audit'))
		return { ok: false, error: 'dpi_audit sysfs unavailable' };
	let cmd;
	if (act == 'clear') {
		cmd = 'clear';
	} else if (act == 'add') {
		let dom = trim('' + (domain || ''));
		if (!length(dom) || length(dom) > 58 || match(dom, /\s/))
			return { ok: false, error: 'invalid domain pattern' };
		cmd = 'add ' + dom;
	} else {
		return { ok: false, error: 'unsupported action: ' + act };
	}
	let ok = write_str(SYS_ROOT + '/dpi_audit', cmd);
	return { ok, dpi: dpi_status() };
};

export function fdb_status() {
	let raw = is_dir(SYS_ROOT) ? read_str(SYS_ROOT + '/fdb_table') : null;
	if (!raw)
		return { ok: true, active: false, entries: [] };
	let lines = split(raw, /\n/);
	let hdr = parse_kv(lines[0] || '');
	if (int(hdr.active || 0) != 1)
		return { ok: true, active: false, entries: [] };
	let entries = [];
	for (let i = 1; i < length(lines); i++) {
		let line = trim(lines[i]);
		if (substr(line, 0, 4) != 'fdb ')
			continue;
		let kv = parse_kv(substr(line, 4));
		push(entries, {
			slot: int(kv.slot || 0),
			mac: kv.mac || '00:00:00:00:00:00',
			vid: int(kv.vid || 0),
			port: int(kv.port || 0),
			ifname: kv.ifname || ('port' + int(kv.port || 0)),
			hits: int(kv.hits || 0),
			moves: int(kv.moves || 0)
		});
	}
	entries = sort(entries, (a, b) => (b.hits - a.hits));
	return {
		ok: true,
		active: true,
		pkts: int(hdr.pkts || 0),
		lookups: int(hdr.lookups || 0),
		hits: int(hdr.hits || 0),
		learned: int(hdr.learned || 0),
		moves: int(hdr.moves || 0),
		spoof_alerts: int(hdr.spoof_alerts || 0),
		spoof_lock: int(hdr.spoof_lock || 0) == 1,
		bcast: int(hdr.bcast || 0),
		mcast: int(hdr.mcast || 0),
		ucast: int(hdr.ucast || 0),
		cam_used: int(hdr.cam_used || 0),
		entries
	};
};

export function set_fdb_ctrl(cmd) {
	let c = trim('' + (cmd || ''));
	if (!fs.stat(SYS_ROOT + '/fdb_table'))
		return { ok: false, error: 'fdb_table sysfs unavailable' };
	if (c != 'flush' && c != 'spoof_lock 0' && c != 'spoof_lock 1')
		return { ok: false, error: 'unsupported FDB command: ' + c };
	let ok = write_str(SYS_ROOT + '/fdb_table', c);
	return { ok, fdb: fdb_status() };
};

export function dos_status() {
	let raw = is_dir(SYS_ROOT) ? read_str(SYS_ROOT + '/dos_status') : null;
	if (!raw)
		return { ok: true, active: false };
	let kv = parse_kv(raw);
	if (int(kv.active || 0) != 1)
		return { ok: true, active: false };
	return {
		ok: true,
		active: true,
		pkts: int(kv.pkts || 0),
		checks: int(kv.checks || 0),
		alerts: int(kv.alerts || 0),
		syn_seen: int(kv.syn_seen || 0),
		land_blat: int(kv.land_blat || 0),
		xmas_null: int(kv.xmas_null || 0),
		syn_fin_rst: int(kv.syn_fin_rst || 0),
		bad_frag_ihl: int(kv.bad_frag_ihl || 0),
		icmp_pod: int(kv.icmp_pod || 0),
		bogon_src: int(kv.bogon_src || 0),
		scan_alerts: int(kv.scan_alerts || 0),
		smurf_fraggle: int(kv.smurf_fraggle || 0),
		ipv6_anom: int(kv.ipv6_anom || 0),
		last_code: int(kv.last_code || 0),
		last_src: kv.last_src || '0.0.0.0',
		last_dst: kv.last_dst || '0.0.0.0',
		last_sport: int(kv.last_sport || 0),
		last_dport: int(kv.last_dport || 0)
	};
};

export function m2u_status() {
	let raw = is_dir(SYS_ROOT) ? read_str(SYS_ROOT + '/m2u_status') : null;
	if (!raw)
		return { ok: true, active: false };
	let kv = parse_kv(raw);
	if (int(kv.active || 0) != 1)
		return { ok: true, active: false };
	return {
		ok: true,
		active: true,
		pkts: int(kv.pkts || 0),
		ops: int(kv.ops || 0),
		mcast_v4: int(kv.mcast_v4 || 0),
		m2u_replicas: int(kv.m2u_replicas || 0),
		igmp: int(kv.igmp || 0),
		vxlan: int(kv.vxlan || 0),
		gre: int(kv.gre || 0),
		mapt_6in4: int(kv.mapt_6in4 || 0),
		mcast_v6: int(kv.mcast_v6 || 0),
		last_vni: int(kv.last_vni || 0),
		bytes: int(kv.bytes || 0),
		subs: int(kv.subs || 0),
		last_grp: kv.last_grp || '0.0.0.0',
		last_proto: int(kv.last_proto || 0),
		last_port: int(kv.last_port || 0)
	};
};

export function set_m2u_ctrl(cmd) {
	let c = trim('' + (cmd || ''));
	if (!fs.stat(SYS_ROOT + '/m2u_status'))
		return { ok: false, error: 'm2u_status sysfs unavailable' };
	if (c != 'clear') {
		let m = match(c, /^add[ \t]+([0-6])[ \t]+([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})[ \t]+([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})$/);
		if (!m)
			return { ok: false, error: 'invalid M2U command' };
		for (let i = 2; i <= 5; i++) {
			let oct = int(m[i]);
			if (oct < 0 || oct > 255)
				return { ok: false, error: 'invalid IPv4 address in M2U command' };
		}
		c = sprintf('add %d %d.%d.%d.%d %s', int(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]), lc(m[6]));
	}
	let ok = write_str(SYS_ROOT + '/m2u_status', c);
	return { ok, m2u: m2u_status() };
};

function sanitize_tcam_token(s) {
	let v = trim('' + (s ?? ''));
	v = replace(v, /[^A-Za-z0-9_.:\/-]/g, '');
	return v;
}

function is_managed_tcam_rule(r) {
	if (!r)
		return false;
	let slot = parse_int_range(r.slot, 0, 63);
	let name = '' + (r.name || '');
	if (slot != null && slot >= 24 && slot <= 63)
		return true;
	if (substr(name, 0, 4) == 'qos_' || substr(name, 0, 5) == 'mwan_')
		return true;
	return false;
}

function build_tcam_add_cmd(r) {
	let parts = [ 'add' ];
	let slot_n = parse_int_range(r.slot, 0, 63);
	if (slot_n != null)
		push(parts, 'slot=' + slot_n);
	let act = sanitize_tcam_token(r.action || 'qos_classify');
	push(parts, 'action=' + act);
	if (r.enabled != null)
		push(parts, 'en=' + ((r.enabled === true || r.enabled == '1' || r.enabled == 'true') ? '1' : '0'));
	let q_n = parse_int_range(r.q, 0, 7);
	if (q_n != null)
		push(parts, 'q=' + q_n);
	let dscp_n = parse_int_range(r.dscp_rmk, 0, 63);
	if (dscp_n != null)
		push(parts, 'dscp_rmk=' + dscp_n);
	for (let k in [ 'port', 'vlan', 'et', 'proto', 'dscp', 'src', 'dst', 'sport', 'dport', 'smac', 'dmac', 'name' ]) {
		let val = sanitize_tcam_token(r[k]);
		if (val && val != 'any' && val != '-')
			push(parts, k + '=' + val);
	}
	return join(' ', parts);
}

export function tcam_status() {
	let raw = read_debug('tcam_rules') || read_str(SYS_ROOT + '/tcam_rules');
	if (!raw)
		return { ok: true, ready: false, enabled: false, active: 0, capacity: 512, user_slots: 64, rules: [] };
	let lines = split(raw, /\n/);
	let hdr = length(lines) ? parse_kv(lines[0]) : {};
	let ready = int(hdr.ready || 0) == 1;
	let rules = [];
	for (let i = 1; i < length(lines); i++) {
		let line = trim(lines[i]);
		if (substr(line, 0, 5) != 'rule ')
			continue;
		let kv = parse_kv(substr(line, 5));
		let act = kv.action || 'qos_classify';
		push(rules, {
			slot: int(kv.slot || 0),
			enabled: int(kv.en || 0) == 1,
			action: act,
			q: int(kv.q || 0),
			q_en: kv.q_en != null ? (int(kv.q_en) == 1) : (act == 'qos_classify'),
			dscp_rmk: kv.dscp_rmk != null ? int(kv.dscp_rmk) : -1,
			hits: int(kv.hits || 0),
			port: kv.port != null ? ('' + kv.port) : 'any',
			vlan: kv.vlan != null ? ('' + kv.vlan) : 'any',
			et: kv.et != null ? ('' + kv.et) : 'any',
			proto: kv.proto != null ? ('' + kv.proto) : 'any',
			dscp: kv.dscp != null ? ('' + kv.dscp) : 'any',
			src: kv.src || 'any',
			dst: kv.dst || 'any',
			sport: kv.sport != null ? ('' + kv.sport) : 'any',
			dport: kv.dport != null ? ('' + kv.dport) : 'any',
			smac: kv.smac || 'any',
			dmac: kv.dmac || 'any',
			name: (kv.name && kv.name != '-') ? ('' + kv.name) : ''
		});
	}
	return {
		ok: true,
		ready,
		enabled: int(hdr.enabled || 0) == 1,
		active: int(hdr.active || 0),
		capacity: int(hdr.capacity || 512),
		user_slots: int(hdr.user_slots || 64),
		bank_en: hdr.bank_en || '0xff',
		srch256: int(hdr.srch256 || 0),
		hit256: int(hdr.hit256 || 0),
		srch512: int(hdr.srch512 || 0),
		hit512: int(hdr.hit512 || 0),
		fp_hits: int(hdr.fp_hits || 0),
		fp_drop: int(hdr.fp_drop || 0),
		fp_bypass: int(hdr.fp_bypass || 0),
		fp_direct: int(hdr.fp_direct || 0),
		fp_qos: int(hdr.fp_qos || 0),
		rules
	};
};

export function tcam_set_enabled(enabled) {
	if (!fs.stat(SYS_ROOT + '/tcam_rules'))
		return { ok: false, error: 'tcam_rules sysfs unavailable' };
	let on = (enabled === true || enabled == '1' || enabled == 'true');
	let cur = uci.cursor();
	if (!cur.get('bcm6856_rnr', 'tcam'))
		cur.set('bcm6856_rnr', 'tcam', 'tcam');
	cur.set('bcm6856_rnr', 'tcam', 'enabled', on ? '1' : '0');
	cur.commit('bcm6856_rnr');
	let ok = write_str(SYS_ROOT + '/tcam_rules', 'enable ' + (on ? '1' : '0'));
	return { ok, enabled: on, tcam: tcam_status() };
};

export function tcam_add_rule(rule) {
	if (!fs.stat(SYS_ROOT + '/tcam_rules'))
		return { ok: false, error: 'tcam_rules sysfs unavailable' };
	if (!rule || type(rule) != 'object')
		return { ok: false, error: 'missing rule payload' };
	let act = sanitize_tcam_token(rule.action || 'qos_classify');
	if (index([ 'hw_drop', 'proxy_bypass', 'direct_fastpath', 'qos_classify' ], act) < 0)
		return { ok: false, error: 'invalid TCAM action: ' + act };
	let q_omitted = (rule.q == null || rule.q === '' || rule.q === -1 || trim('' + rule.q) == '-1');
	let q_val = null;
	if (!q_omitted) {
		q_val = parse_int_range(rule.q, 0, 7);
		if (q_val == null)
			return { ok: false, error: 'q out of range (0..7)' };
	} else if (act == 'qos_classify') {
		q_val = 6;
	}
	let dscp_omitted = (rule.dscp_rmk == null || rule.dscp_rmk === '' || rule.dscp_rmk === -1 || trim('' + rule.dscp_rmk) == '-1');
	let dscp_rmk_val = -1;
	if (!dscp_omitted) {
		dscp_rmk_val = parse_int_range(rule.dscp_rmk, 0, 63);
		if (dscp_rmk_val == null)
			return { ok: false, error: 'dscp_rmk out of range (-1..63)' };
	}
	let slot = -1;
	let slot_omitted = (rule.slot == null || rule.slot === '' || rule.slot === -1 || trim('' + rule.slot) == '-1');
	if (!slot_omitted) {
		slot = parse_int_range(rule.slot, 0, 23);
		if (slot == null)
			return { ok: false, error: 'slot out of range (manual slots 0..23; 24..63 reserved for Multi-WAN/QoS)' };
	}
	let before = tcam_status();
	let used = {};
	for (let r in before.rules)
		used['' + r.slot] = true;
	if (slot < 0) {
		/* Auto-allocate strictly within manual slots #0..#23 (preserve #24..#31 Multi-WAN & #32..#63 QoS) */
		for (let i = 0; i < 24; i++) {
			if (!used['' + i]) {
				slot = i;
				break;
			}
		}
		if (slot < 0)
			return { ok: false, error: 'all 24 manual TCAM slots (0..23) are full' };
	}
	let rcopy = {
		slot,
		enabled: rule.enabled == null ? true : (rule.enabled === true || rule.enabled == '1' || rule.enabled == 'true'),
		action: act,
		q: q_val,
		dscp_rmk: dscp_rmk_val,
		port: rule.port ?? '',
		vlan: rule.vlan ?? '',
		et: rule.et ?? '',
		proto: rule.proto ?? '',
		dscp: rule.dscp ?? '',
		src: rule.src ?? '',
		dst: rule.dst ?? '',
		sport: rule.sport ?? '',
		dport: rule.dport ?? '',
		smac: rule.smac ?? '',
		dmac: rule.dmac ?? '',
		name: rule.name ?? ''
	};
	let cmd = build_tcam_add_cmd(rcopy);
	let ok = write_str(SYS_ROOT + '/tcam_rules', cmd);
	if (!ok)
		return { ok: false, error: 'kernel rejected TCAM rule (require at least one valid match field)', cmd };

	let cur = uci.cursor();
	let sec = 'tcam_s' + slot;
	cur.delete('bcm6856_rnr', sec);
	cur.set('bcm6856_rnr', sec, 'tcam_rule');
	cur.set('bcm6856_rnr', sec, 'slot', '' + slot);
	cur.set('bcm6856_rnr', sec, 'enabled', rcopy.enabled ? '1' : '0');
	cur.set('bcm6856_rnr', sec, 'action', sanitize_tcam_token(rcopy.action));
	if (rcopy.q != null)
		cur.set('bcm6856_rnr', sec, 'q', '' + rcopy.q);
	if (rcopy.dscp_rmk >= 0)
		cur.set('bcm6856_rnr', sec, 'dscp_rmk', '' + rcopy.dscp_rmk);
	for (let k in [ 'port', 'vlan', 'et', 'proto', 'dscp', 'src', 'dst', 'sport', 'dport', 'smac', 'dmac', 'name' ]) {
		let val = sanitize_tcam_token(rcopy[k]);
		if (val && val != 'any' && val != '-')
			cur.set('bcm6856_rnr', sec, k, val);
	}
	cur.commit('bcm6856_rnr');
	return { ok: true, slot, cmd, tcam: tcam_status() };
};

export function tcam_del_rule(slot) {
	if (!fs.stat(SYS_ROOT + '/tcam_rules'))
		return { ok: false, error: 'tcam_rules sysfs unavailable' };
	let s = parse_int_range(slot, 0, 23);
	if (s == null)
		return { ok: false, error: 'slot out of range (manual slots 0..23; 24..63 managed by Multi-WAN/QoS)' };
	let ok = write_str(SYS_ROOT + '/tcam_rules', 'del ' + s);
	let cur = uci.cursor();
	cur.delete('bcm6856_rnr', 'tcam_s' + s);
	cur.commit('bcm6856_rnr');
	return { ok, slot: s, tcam: tcam_status() };
};

export function tcam_toggle_rule(slot, enabled) {
	if (!fs.stat(SYS_ROOT + '/tcam_rules'))
		return { ok: false, error: 'tcam_rules sysfs unavailable' };
	let s = parse_int_range(slot, 0, 23);
	if (s == null)
		return { ok: false, error: 'slot out of range (manual slots 0..23; 24..63 managed by Multi-WAN/QoS)' };
	let on = (enabled === true || enabled == '1' || enabled == 'true');
	let ok = write_str(SYS_ROOT + '/tcam_rules', sprintf('toggle %d %d', s, on ? 1 : 0));
	let cur = uci.cursor();
	if (cur.get('bcm6856_rnr', 'tcam_s' + s)) {
		cur.set('bcm6856_rnr', 'tcam_s' + s, 'enabled', on ? '1' : '0');
		cur.commit('bcm6856_rnr');
	}
	return { ok, slot: s, enabled: on, tcam: tcam_status() };
};

export function tcam_flush() {
	if (!fs.stat(SYS_ROOT + '/tcam_rules'))
		return { ok: false, error: 'tcam_rules sysfs unavailable' };
	let ok = true;
	let cur_st = tcam_status();
	for (let r in (cur_st.rules || [])) {
		if (is_managed_tcam_rule(r))
			continue;
		if (!write_str(SYS_ROOT + '/tcam_rules', 'del ' + r.slot))
			ok = false;
	}
	let cur = uci.cursor();
	let secs = [];
	cur.foreach('bcm6856_rnr', 'tcam_rule', function(s) {
		if (!is_managed_tcam_rule(s))
			push(secs, s['.name']);
	});
	for (let name in secs)
		cur.delete('bcm6856_rnr', name);
	cur.commit('bcm6856_rnr');
	return { ok, tcam: tcam_status() };
};

export function tcam_clear_hits() {
	if (!fs.stat(SYS_ROOT + '/tcam_rules'))
		return { ok: false, error: 'tcam_rules sysfs unavailable' };
	let ok = write_str(SYS_ROOT + '/tcam_rules', 'clear_hits');
	return { ok, tcam: tcam_status() };
};

export function tcam_selftest() {
	let raw = read_debug('tcam_selftest');
	if (!raw)
		return { ok: false, passed: false, output: 'tcam_selftest debugfs unavailable' };
	let passed = substr(raw, 0, 4) == 'PASS';
	return { ok: passed, passed, output: raw, parsed: parse_kv(raw) };
};

const CLUSTER_PROFILES = {
	balanced: {
		cores: [ 'tx_qos_engine', 'l7_dpi', 'rx_dma_engine', 'hash_l2_fdb', 'idle', 'idle', 'idle' ],
		drop_quic: false,
		slic_hold: true
	},
	performance: {
		cores: [ 'tx_qos_engine', 'l7_dpi', 'rx_dma_engine', 'hash_l2_fdb', 'dos_shield', 'm2u_tunnel', 'rx_dma_rss' ],
		drop_quic: true,
		slic_hold: true
	},
	eco: {
		cores: [ 'idle', 'idle', 'idle', 'idle', 'idle', 'idle', 'idle' ],
		drop_quic: false,
		slic_hold: true
	}
};

/* Detach datapath-coupled worker cores (7 RX RSS -> 3 RX DMA -> 1 TX QoS)
 * BEFORE disabling offload_enabled / NATC enable so Core 0 host_bridge RX never bricks. */
function detach_datapath_workers() {
	if (!fs.stat(SYS_ROOT + '/core_ctrl'))
		return;
	for (let cid in [ 7, 3, 1 ])
		write_str(SYS_ROOT + '/core_ctrl', sprintf('role %d idle', cid));
}

export function set_profile(name) {
	let p = trim('' + (name || ''));
	let spec = CLUSTER_PROFILES[p];
	if (!spec)
		return { ok: false, error: 'unknown profile: ' + p };
	if (!is_dir(SYS_ROOT))
		return { ok: false, error: 'bcm6856_natc kernel module not loaded' };

	let cur = uci.cursor();
	cur.set('bcm6856_rnr', 'global', 'profile', p);
	cur.set('bcm6856_rnr', 'global', 'enabled', '1');
	cur.set('bcm6856_rnr', 'global', 'mode', 'natc_fastpath');
	if (!cur.get('bcm6856_rnr', 'cores'))
		cur.set('bcm6856_rnr', 'cores', 'cores');
	for (let i = 0; i < 7; i++)
		cur.set('bcm6856_rnr', 'cores', 'core' + (i + 1), spec.cores[i]);
	if (!cur.get('bcm6856_rnr', 'proxy'))
		cur.set('bcm6856_rnr', 'proxy', 'proxy');
	cur.set('bcm6856_rnr', 'proxy', 'fakeip_bypass', '1');
	cur.set('bcm6856_rnr', 'proxy', 'ipv6_fastpath', '1');
	cur.set('bcm6856_rnr', 'proxy', 'drop_quic', spec.drop_quic ? '1' : '0');
	cur.commit('bcm6856_rnr');

	/* Kernel manages BPCM power under rnr->lock; idle in reverse (7..1) then start (1..7) */
	for (let i = 6; i >= 0; i--) {
		if (spec.cores[i] == 'idle')
			write_str(SYS_ROOT + '/core_ctrl', sprintf('role %d idle', i + 1));
	}
	for (let i = 0; i < 7; i++) {
		if (spec.cores[i] != 'idle')
			write_str(SYS_ROOT + '/core_ctrl', sprintf('role %d %s', i + 1, spec.cores[i]));
	}

	if (is_dir(SYS_XRDP) && fs.stat(SYS_XRDP + '/fp_policy')) {
		let pol = 1 | 4 | (spec.drop_quic ? 2 : 0);
		write_str(SYS_XRDP + '/fp_policy', sprintf('0x%x', pol));
	}
	if (fs.stat(SYS_PLAT + '/slic_reset'))
		write_str(SYS_PLAT + '/slic_reset', spec.slic_hold ? '1' : '0');

	return { ok: true, profile: p, cores: spec.cores, drop_quic: spec.drop_quic };
};

function build_cluster_summary(rnr_st, fp) {
	let online_cnt = 0;
	let util_sum = 0.0;
	let clock_mhz = 1400;
	let threads_bound = 0;
	let threads_ready = 0;
	let threads_gated = 0;
	let q0_online = 0, q1_online = 0, q0_bound = 0, q1_bound = 0;
	for (let c in rnr_st.cores) {
		let tb = int(c.threads_bound || 0);
		if (c.online) {
			online_cnt++;
			util_sum += (c.util_pct || 0.0);
			if (c.quad == 0) q0_online++;
			else q1_online++;
		}
		if (c.quad == 0) q0_bound += tb;
		else q1_bound += tb;
		if (!c.powered) {
			threads_gated += 16;
		} else {
			threads_bound += tb;
			threads_ready += (16 - tb);
		}
		if (c.id == 0 && c.usec_val != null && c.usec_val > 0)
			clock_mhz = (int(c.usec_val) + 1) * 2;
	}
	let avg_util = online_cnt > 0 ? (int((util_sum / online_cnt) * 10.0 + 0.5) / 10.0) : 0.0;

	let fw_name = 'rnr_natc_fastpath.bin';
	if (fp.fw_source && index(fp.fw_source, '.bin') > 0)
		fw_name = base_name(fp.fw_source);
	let caps = get_static_caps();
	let fw_bytes = caps.fw_size_cache[fw_name];
	if (fw_bytes == null) {
		let fw_stat = fs.stat('/lib/firmware/bcm6856/' + fw_name);
		fw_bytes = (fw_stat && fw_stat.size) ? fw_stat.size : 4976;
		caps.fw_size_cache[fw_name] = fw_bytes;
	}

	return {
		soc: 'BCM68560_B1',
		arch: 'Runner GEN4 v41',
		quads_total: 2,
		cores_total: length(rnr_st.cores) || 8,
		cores_online: online_cnt,
		threads_per_core: 16,
		threads_total: (length(rnr_st.cores) || 8) * 16,
		threads_bound,
		threads_ready,
		threads_gated,
		quads: [
			{ id: 0, base: '0x82d08400', cores_online: q0_online, cores_total: 4, threads_bound: q0_bound, threads_total: 64, sram_kb: 202 },
			{ id: 1, base: '0x82d09400', cores_online: q1_online, cores_total: 4, threads_bound: q1_bound, threads_total: 64, sram_kb: 202 }
		],
		clock_mhz,
		fw_name,
		fw_bytes,
		fw_words: int(fw_bytes / 4),
		sram_psram_kb: 256,
		sram_imem_kb: 256,
		sram_dmem_kb: 128,
		sram_ctx_kb: 20,
		sram_total_kb: 660,
		ddr_fpm_mb: 32,
		avg_util_pct: avg_util,
		worker_ctrl_available: !!fs.stat(SYS_ROOT + '/core_ctrl')
	};
}

export function status(scope) {
	let sc = (scope != null && trim('' + scope) != '') ? trim('' + scope) : 'all';
	let sys_present = is_dir(SYS_ROOT);

	if (sc == 'sys') {
		return {
			ok: true,
			driver_loaded: sys_present,
			sys: sys_status()
		};
	}

	if (sc == 'tcam') {
		return {
			ok: true,
			driver_loaded: sys_present,
			tcam: tcam_status()
		};
	}

	let en = sys_present ? (read_str(SYS_ROOT + '/enable') == '1') : false;
	let natc_raw = sys_present ? read_str(SYS_ROOT + '/natc_status') : null;
	let natc_kv = parse_kv(natc_raw);
	let ctrs_raw = read_debug('natc_ctrs');
	let ctrs = parse_natc_ctrs(ctrs_raw);

	if (sc == 'dashboard') {
		let cur = uci.cursor();
		let mode = cur.get('bcm6856_rnr', 'global', 'mode') || 'natc_fastpath';
		let profile = cur.get('bcm6856_rnr', 'global', 'profile') || 'balanced';
		let fp = fastpath_status(false);
		let rnr_st = core_status(fp, en);
		let die_c = read_die_temp_c();
		return {
			ok: true,
			driver_loaded: sys_present,
			enabled: en,
			mode,
			profile,
			bench: bench_status(),
			cluster: build_cluster_summary(rnr_st, fp),
			fastpath: fp,
			natc: natc_kv,
			natc_ctrs_tbl0: length(ctrs) ? ctrs[0] : null,
			runner: rnr_st,
			qm: block_status('qm_status', false),
			sbpm: block_status('sbpm_status', false),
			unimac: { interfaces: read_net_ports() },
			sys: { thermals: { die_temp_c: die_c } }
		};
	}

	if (sc == 'offload') {
		let feat_str = sys_present ? read_str(SYS_ROOT + '/features') : '0x0';
		let feat_mask = parse_num(feat_str);
		let feats = [];
		for (let f in FEATURES) {
			push(feats, {
				id: f.id,
				bit: f.bit,
				name: f.name,
				desc: f.desc,
				enabled: !!(feat_mask & (1 << f.bit))
			});
		}
		let fp = fastpath_status(false);
		let flows_raw = read_debug('flows');
		return {
			ok: true,
			driver_loaded: sys_present,
			enabled: en,
			feature_mask: sprintf('0x%08x', feat_mask),
			features: feats,
			fastpath: fp,
			natc: natc_kv,
			ft: parse_ft_status(natc_kv),
			natc_ctrs_tbl0: length(ctrs) ? ctrs[0] : null,
			natc_ctrs_tbl1: length(ctrs) > 1 ? ctrs[1] : null,
			proxy: proxy_status(fp, natc_kv),
			flows_parsed: parse_flows(flows_raw),
			host_path: host_path_status()
		};
	}

	if (sc == 'pipeline') {
		let fpm_raw = read_debug('fpm_status');
		let fpm_st = {
			available: fpm_raw != null,
			parsed: fpm_raw != null ? parse_kv(fpm_raw) : {}
		};
		let pon_opt_shared = read_str(SYS_PON + '/optical');
		return {
			ok: true,
			driver_loaded: sys_present,
			enabled: en,
			natc: natc_kv,
			ft: parse_ft_status(natc_kv),
			natc_ctrs_tbl0: length(ctrs) ? ctrs[0] : null,
			natc_ctrs_tbl1: length(ctrs) > 1 ? ctrs[1] : null,
			qm: block_status('qm_status', false),
			fpm: fpm_st,
			cnpl: block_status('cnpl_status', false),
			qos: qos_status(),
			hash: hash_status(),
			sbpm: block_status('sbpm_status', false),
			tcam: block_status('tcam_status', false),
			unimac: unimac_status(),
			optical: optical_status(pon_opt_shared, pon_opt_shared == null),
			voice: voice_status(),
			host_path: host_path_status(fpm_raw || '')
		};
	}

	/* Full status payload ('all' or unspecified) */
	let feat_str = sys_present ? read_str(SYS_ROOT + '/features') : '0x0';
	let feat_mask = parse_num(feat_str);
	let flows_raw = read_debug('flows');
	let feats = [];
	for (let f in FEATURES) {
		push(feats, {
			id: f.id,
			bit: f.bit,
			name: f.name,
			desc: f.desc,
			enabled: !!(feat_mask & (1 << f.bit))
		});
	}

	let cur = uci.cursor();
	let mode = cur.get('bcm6856_rnr', 'global', 'mode') || 'natc_fastpath';
	let profile = cur.get('bcm6856_rnr', 'global', 'profile') || 'balanced';
	let fp = fastpath_status(true);
	let rnr_st = core_status(fp, en);
	let pon_opt_shared = read_str(SYS_PON + '/optical');
	let fpm_st = block_status('fpm_status', true);

	return {
		ok: true,
		driver_loaded: sys_present,
		enabled: en,
		mode,
		profile,
		bench: bench_status(),
		dpi: dpi_status(),
		fdb: fdb_status(),
		dos: dos_status(),
		m2u: m2u_status(),
		feature_mask: sprintf('0x%08x', feat_mask),
		features: feats,
		cluster: build_cluster_summary(rnr_st, fp),
		fastpath: fp,
		natc: natc_kv,
		ft: parse_ft_status(natc_kv),
		natc_ctrs: ctrs_raw,
		natc_ctrs_parsed: ctrs,
		natc_ctrs_tbl0: length(ctrs) ? ctrs[0] : null,
		natc_ctrs_tbl1: length(ctrs) > 1 ? ctrs[1] : null,
		proxy: proxy_status(fp, natc_kv),
		runner: rnr_st,
		qm: block_status('qm_status', true),
		fpm: fpm_st,
		cnpl: block_status('cnpl_status', true),
		qos: qos_status(),
		hash: hash_status(),
		sbpm: block_status('sbpm_status', true),
		tcam: block_status('tcam_status', true),
		flows: flows_raw,
		flows_parsed: parse_flows(flows_raw),
		unimac: unimac_status(),
		phy: phy_status(),
		optical: optical_status(pon_opt_shared, pon_opt_shared == null),
		voice: voice_status(),
		host_path: host_path_status(fpm_st.raw),
		sys: sys_status(pon_opt_shared)
	};
};

export function apply() {
	if (!is_dir(SYS_ROOT))
		return { ok: false, error: 'bcm6856_natc kernel module not loaded' };

	let cur = uci.cursor();
	let en = (cur.get('bcm6856_rnr', 'global', 'enabled') == '1');
	let mode = cur.get('bcm6856_rnr', 'global', 'mode') || 'natc_fastpath';
	let mask = 0;

	for (let f in FEATURES) {
		if (cur.get('bcm6856_rnr', f.id, 'enabled') == '1')
			mask |= (1 << f.bit);
	}

	write_str(SYS_ROOT + '/features', sprintf('0x%08x', mask));

	let fp_want = en && (mode != 'telemetry') && (mode != 'bridge') && (mode != 'host_bridge');
	let fp_ok = false;

	if (!fp_want) {
		/* Safe disable order: detach workers (7->3->1) -> offload_enabled=0 -> enable */
		detach_datapath_workers();
		if (is_dir(SYS_XRDP))
			fp_ok = write_str(SYS_XRDP + '/offload_enabled', '0');
		write_str(SYS_ROOT + '/enable', en ? '1' : '0');
	} else {
		/* Safe enable order: enable=1 -> offload_enabled=1 */
		write_str(SYS_ROOT + '/enable', '1');
		if (is_dir(SYS_XRDP))
			fp_ok = write_str(SYS_XRDP + '/offload_enabled', '1');
	}

	/* Apply Phase B Core 0 proxy/IPv6 policy flags */
	if (is_dir(SYS_XRDP) && fs.stat(SYS_XRDP + '/fp_policy')) {
		let fb = cur.get('bcm6856_rnr', 'proxy', 'fakeip_bypass');
		let dq = cur.get('bcm6856_rnr', 'proxy', 'drop_quic');
		let v6 = cur.get('bcm6856_rnr', 'proxy', 'ipv6_fastpath');
		let pval = 0;
		if (fb == null || fb == '1') pval |= 1;
		if (dq == '1') pval |= 2;
		if (v6 == null || v6 == '1') pval |= 4;
		write_str(SYS_XRDP + '/fp_policy', sprintf('0x%x', pval));
	}

	/* Restore persisted worker roles (kernel manages BPCM under rnr->lock) */
	if (fs.stat(SYS_ROOT + '/core_ctrl')) {
		let desired = {};
		for (let c = 1; c < 8; c++) {
			let r = cur.get('bcm6856_rnr', 'cores', 'core' + c) || 'idle';
			let bound = CORE_BOUND_ROLE['' + c] || 'idle';
			if (r != 'idle') {
				if (LEGACY_ROLE_MAP[r] || r != bound)
					r = bound;
			}
			/* Keep datapath-coupled cores (1, 3, 7) idle when Core 0 fastpath is off */
			if (!fp_want && (c == 1 || c == 3 || c == 7))
				r = 'idle';
			desired['' + c] = r;
		}
		for (let c = 7; c >= 1; c--) {
			if (desired['' + c] == 'idle')
				write_str(SYS_ROOT + '/core_ctrl', sprintf('role %d idle', c));
		}
		for (let c = 1; c < 8; c++) {
			if (desired['' + c] != 'idle')
				write_str(SYS_ROOT + '/core_ctrl', sprintf('role %d %s', c, desired['' + c]));
		}
	}

	/* Restore persisted CNPL hardware QoS port policers (ports 0..6 including pon0) */
	if (fs.stat(SYS_ROOT + '/qos_policer')) {
		for (let p = 0; p < 7; p++) {
			let cir = int(cur.get('bcm6856_rnr', 'qos', 'port' + p + '_cir') || 0);
			let pir = int(cur.get('bcm6856_rnr', 'qos', 'port' + p + '_pir') || 0);
			let burst = int(cur.get('bcm6856_rnr', 'qos', 'port' + p + '_burst') || 0);
			if (cir > 0)
				write_str(SYS_ROOT + '/qos_policer', sprintf('%d %d %d %d', p, cir, pir, burst));
		}
	}

	/* Restore persisted 512x256b hardware TCAM classifier rules (preserve QoS #32..#63 & Multi-WAN #24..#31) */
	if (fs.stat(SYS_ROOT + '/tcam_rules')) {
		let tcam_en = cur.get('bcm6856_rnr', 'tcam', 'enabled');
		let cur_tcam = tcam_status();
		for (let r in (cur_tcam.rules || [])) {
			if (!is_managed_tcam_rule(r))
				write_str(SYS_ROOT + '/tcam_rules', 'del ' + r.slot);
		}
		write_str(SYS_ROOT + '/tcam_rules', 'enable ' + ((tcam_en == null || tcam_en == '1') ? '1' : '0'));
		cur.foreach('bcm6856_rnr', 'tcam_rule', function(s) {
			if (is_managed_tcam_rule(s))
				return;
			let cmd = build_tcam_add_cmd(s);
			write_str(SYS_ROOT + '/tcam_rules', cmd);
		});
	}

	/* Restore persisted CPU BIU_PLL Ch0 clock target unless luci-app-bcm685xx-oc owns boot persistence */
	if (fs.stat(SYS_PLAT + '/cpu_freq_mhz') && cur.get('bcm685xx_oc', 'global', 'persist') != '1') {
		let f_cfg = int(cur.get('bcm6856_rnr', 'sys', 'cpu_freq_mhz') || 0);
		if (index([ 1500, 1000, 750, 500 ], f_cfg) >= 0)
			write_str(SYS_PLAT + '/cpu_freq_mhz', '' + f_cfg);
	}

	return { ok: true, enabled: en, fastpath_enabled: fp_want && fp_ok, feature_mask: sprintf('0x%08x', mask) };
};

export function set_fp_policy(flag, enabled) {
	const MAP = {
		fakeip_bypass: 1,
		drop_quic: 2,
		ipv6_fastpath: 4
	};
	let key = trim('' + (flag || ''));
	if (!MAP[key])
		return { ok: false, error: 'unknown policy flag: ' + key };
	let on = (enabled === true || enabled == '1' || enabled == 'true');
	let cur = uci.cursor();
	if (!cur.get('bcm6856_rnr', 'proxy'))
		cur.set('bcm6856_rnr', 'proxy', 'proxy');
	cur.set('bcm6856_rnr', 'proxy', key, on ? '1' : '0');
	cur.commit('bcm6856_rnr');

	if (!is_dir(SYS_XRDP) || !fs.stat(SYS_XRDP + '/fp_policy'))
		return { ok: false, error: 'fp_policy sysfs unavailable' };
	let cur_val = parse_num(read_str(SYS_XRDP + '/fp_policy') || '0x5');
	if (on) cur_val |= MAP[key];
	else cur_val &= ~MAP[key];
	let ok = write_str(SYS_XRDP + '/fp_policy', sprintf('0x%x', cur_val));
	return { ok, flag: key, enabled: on, policy: cur_val, policy_hex: sprintf('0x%x', cur_val) };
};

export function set_core_role(core, role) {
	let cid = int(core);
	let rstr = trim('' + (role || ''));
	if (!is_dir(SYS_ROOT))
		return { ok: false, error: 'bcm6856_natc kernel module not loaded' };

	let cur = uci.cursor();
	if (cid == 0) {
		if (index(CORE0_ROLES, rstr) < 0)
			return { ok: false, error: 'invalid Core 0 role: ' + rstr };
		cur.set('bcm6856_rnr', 'global', 'mode', rstr);
		let natc_en = (rstr != 'telemetry');
		let fp_en = (rstr == 'natc_fastpath');
		cur.set('bcm6856_rnr', 'global', 'enabled', natc_en ? '1' : '0');
		cur.commit('bcm6856_rnr');
		if (!fp_en) {
			detach_datapath_workers();
			if (is_dir(SYS_XRDP))
				write_str(SYS_XRDP + '/offload_enabled', '0');
			write_str(SYS_ROOT + '/enable', natc_en ? '1' : '0');
		} else {
			write_str(SYS_ROOT + '/enable', '1');
			if (is_dir(SYS_XRDP))
				write_str(SYS_XRDP + '/offload_enabled', '1');
		}
		return { ok: true, core: 0, role: rstr, message: 'Core 0 mode switched to ' + rstr };
	}

	if (cid < 1 || cid >= 8)
		return { ok: false, error: 'core out of range (0..7)' };
	if (LEGACY_ROLE_MAP[rstr])
		rstr = CORE_BOUND_ROLE['' + cid] || LEGACY_ROLE_MAP[rstr];
	if (rstr != 'idle' && rstr != CORE_BOUND_ROLE['' + cid])
		return { ok: false, error: sprintf('Core %d is hardware-bound to %s or idle', cid, CORE_BOUND_ROLE['' + cid]) };
	if (!fs.stat(SYS_ROOT + '/core_ctrl'))
		return { ok: false, error: 'core_ctrl sysfs unavailable' };

	let ok = write_str(SYS_ROOT + '/core_ctrl', sprintf('role %d %s', cid, rstr));
	if (!ok)
		return { ok: false, core: cid, role: rstr, error: 'kernel rejected role assignment on Core ' + cid };

	if (!cur.get('bcm6856_rnr', 'cores'))
		cur.set('bcm6856_rnr', 'cores', 'cores');
	cur.set('bcm6856_rnr', 'cores', 'core' + cid, rstr);
	cur.commit('bcm6856_rnr');
	return { ok: true, core: cid, role: rstr, message: sprintf('Core %d role set to %s', cid, rstr) };
};

export function core_action(core, action) {
	let cid = int(core);
	let act = trim('' + (action || ''));
	if (cid == 0)
		return { ok: false, core: 0, action: act, error: 'Core 0 is protected (serves live Ethernet & NATC fastpath)' };
	if (cid < 1 || cid >= 8)
		return { ok: false, core: cid, action: act, error: 'core out of range (1..7)' };
	if (index([ 'start', 'halt', 'reset', 'selftest' ], act) < 0)
		return { ok: false, core: cid, action: act, error: 'unsupported action: ' + act };
	if (!fs.stat(SYS_ROOT + '/core_ctrl'))
		return { ok: false, core: cid, action: act, error: 'core_ctrl sysfs unavailable' };

	let ok = write_str(SYS_ROOT + '/core_ctrl', sprintf('%s %d', act, cid));
	if (act == 'selftest') {
		let det = parse_cores_detail()['' + cid];
		let passed = ok && det && int(det.test_pass || 0) == 1;
		let exec_us = det && det.test_us != null ? int(det.test_us) : 0;
		let csum = det && det.test_csum ? det.test_csum : '0x00000000';
		let hb_delta = det && det.test_hb != null ? int(det.test_hb) : 0;
		return {
			ok: passed,
			passed,
			core: cid,
			action: act,
			exec_us,
			csum,
			hb_delta,
			output: sprintf('%s core=%d csum=%s exec=%d us hb_delta=%d',
				passed ? 'PASS' : 'FAIL', cid, csum, exec_us, hb_delta),
			error: passed ? null : 'Runner Core ' + cid + ' ISA/SRAM self-test failed'
		};
	}

	if (!ok)
		return { ok: false, core: cid, action: act, error: sprintf('Action %s failed on Core %d', act, cid) };

	if (act == 'halt' || act == 'start') {
		let det = parse_cores_detail()['' + cid];
		if (det && det.role) {
			let cur = uci.cursor();
			if (!cur.get('bcm6856_rnr', 'cores'))
				cur.set('bcm6856_rnr', 'cores', 'cores');
			cur.set('bcm6856_rnr', 'cores', 'core' + cid, act == 'halt' ? 'idle' : det.role);
			cur.commit('bcm6856_rnr');
		}
	}
	return { ok: true, core: cid, action: act };
};

export function sleep_idle_cores() {
	if (!fs.stat(SYS_ROOT + '/core_ctrl'))
		return { ok: false, count: 0, halted: [], error: 'core_ctrl sysfs unavailable' };

	let det = parse_cores_detail();
	let halted = [];
	for (let c = 7; c >= 1; c--) {
		let d = det['' + c];
		if (d && d.role == 'idle' && int(d.en || 0) == 1) {
			write_str(SYS_ROOT + '/core_ctrl', sprintf('halt %d', c));
			push(halted, c);
		}
	}
	write_str(SYS_ROOT + '/core_ctrl', 'sleep_idle');
	return { ok: true, count: length(halted), halted };
};

export function set_enabled(en) {
	if (!is_dir(SYS_ROOT))
		return { ok: false, error: 'bcm6856_natc kernel module not loaded' };

	let flag = (en === true || en == '1' || en == 'true');
	let cur = uci.cursor();
	cur.set('bcm6856_rnr', 'global', 'enabled', flag ? '1' : '0');
	cur.commit('bcm6856_rnr');

	let ok, fp_ok;
	if (!flag) {
		detach_datapath_workers();
		fp_ok = is_dir(SYS_XRDP) ? write_str(SYS_XRDP + '/offload_enabled', '0') : true;
		ok = write_str(SYS_ROOT + '/enable', '0');
	} else {
		ok = write_str(SYS_ROOT + '/enable', '1');
		fp_ok = is_dir(SYS_XRDP) ? write_str(SYS_XRDP + '/offload_enabled', '1') : true;
	}
	return { ok: ok && fp_ok, enabled: flag, fastpath_enabled: flag && fp_ok };
};

export function set_feature(id, enabled) {
	let f = find_feature(id);
	if (!f)
		return { ok: false, error: 'unknown feature: ' + id };

	let flag = (enabled === true || enabled == '1' || enabled == 'true');
	let cur = uci.cursor();
	cur.set('bcm6856_rnr', id, 'enabled', flag ? '1' : '0');
	cur.commit('bcm6856_rnr');

	if (!is_dir(SYS_ROOT))
		return { ok: false, error: 'bcm6856_natc kernel module not loaded' };

	let cur_mask = parse_num(read_str(SYS_ROOT + '/features') || '0');
	if (flag)
		cur_mask |= (1 << f.bit);
	else
		cur_mask &= ~(1 << f.bit);

	let ok = write_str(SYS_ROOT + '/features', sprintf('0x%08x', cur_mask));
	return { ok, id, enabled: flag, feature_mask: sprintf('0x%08x', cur_mask) };
};

export function set_tx_quanta(args) {
	if (!fs.stat(SYS_ROOT + '/core_ctrl'))
		return { ok: false, error: 'core_ctrl sysfs unavailable' };
	let toks = [];
	if (type(args) == 'array') {
		for (let a in args) {
			let t = trim('' + (a ?? ''));
			if (t != '')
				push(toks, t);
		}
	} else if (args != null) {
		for (let t in split(trim('' + args), /\s+/)) {
			if (t != '')
				push(toks, t);
		}
	}
	if (length(toks) == 1 && lc(toks[0]) == 'default') {
		let ok = write_str(SYS_ROOT + '/core_ctrl', 'tx_quanta default');
		return { ok, cmd: 'tx_quanta default', error: ok ? null : 'kernel rejected tx_quanta default' };
	}
	if (length(toks) != 8)
		return { ok: false, error: 'tx_quanta requires "default" or 8 queue values (q0..q7, e.g. 1 2 6 8 12 20 S32 S32)' };
	let norm = [];
	for (let t in toks) {
		if (lc(t) == 'sp') {
			push(norm, 'sp');
			continue;
		}
		let m = match(t, /^([sS])?([0-9]+)$/);
		if (!m)
			return { ok: false, error: 'invalid tx_quanta token: ' + t };
		let qn = parse_int_range(m[2], 1, 64);
		if (qn == null)
			return { ok: false, error: 'tx_quanta value out of range (1..64): ' + t };
		push(norm, (m[1] ? 'S' : '') + qn);
	}
	let cmd = 'tx_quanta ' + join(' ', norm);
	let ok = write_str(SYS_ROOT + '/core_ctrl', cmd);
	return { ok, cmd, quanta: norm, error: ok ? null : 'kernel rejected tx_quanta command' };
};
