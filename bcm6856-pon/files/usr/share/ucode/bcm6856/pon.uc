/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Shared ucode backend for Broadcom BCM685xx PON control,
 * SFF-8472 optical DDM telemetry, eye-safety laser interlock, OMCI/OAM status,
 * LED state machine, UCI config application, L0-L4 diagnostics, MIB dump, and
 * redacted support bundle collection.
 */
'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

export const SYS_PON = '/sys/kernel/bcm6856_pon';
export const OMCI_STATUS_PATH = '/var/run/bcm6856-pon-omci.json';
export const MIB_DUMP_PATH = '/var/run/bcm6856-pon-mib-dump.json';
export const EVENT_LOG_PATH = '/var/run/bcm6856-pon-events.log';
export const EVENT_LOCK_PATH = '/var/lock/bcm6856-pon-events.lock';
function detect_led_path(candidates) {
	for (let p in candidates) {
		let st = fs.stat(p);
		if (st && st.type == 'directory')
			return p;
	}
	return candidates[0];
}

export const LED_PON_PATH = detect_led_path([ '/sys/class/leds/green:pon', '/sys/class/leds/green:line' ]);
export const LED_LOS_PATH = detect_led_path([ '/sys/class/leds/red:los', '/sys/class/leds/red:alarm' ]);
export const LED_WAN_PATH = '/sys/class/leds/green:wan';
export const OMCID_BIN = '/usr/sbin/bcm6856-omcid';
export const RUN_DIR = '/var/run/bcm6856-pon';
export const SUPPORT_BUNDLE_PATH = RUN_DIR + '/bcm6856-pon-support.json';

const MAX_EVENTS = 200;

const BOARD_DEFAULTS = {
	vendor_id: 'TYGC',
	oam_model: 'BCM685xx',
	equipment_id: 'BCM685xx',
	hardware_version: 'V1.0',
	software_version: 'ImmortalWrt618',
	operator_id: 'CTC',
	omcc_version: '0xa0',
	modes: [ 'auto', 'xgpon', 'epon-d10g', 'gpon', 'epon' ]
};

const SECRET_FIELDS = {
	ploam_password: true,
	registration_id: true,
	loid_password: true,
	omci_psk: true,
	oam_auth_info: true
};

const STRING_KV_KEYS = {
	mode: true,
	active_mode: true,
	onu_state: true,
	state: true,
	tx_block_reason: true,
	ploam_deactivate_reason: true,
	pon_tag: true,
	tx_hw_cap: true,
	optical_wavelength: true,
	supported_modes: true,
	part: true,
	gpon_sn: true,
	serial_number: true,
	device_sn: true,
	epon_mac: true,
	onu_mac: true,
	base_mac: true,
	board_id: true,
	vendor_id: true,
	oam_model: true,
	equipment_id: true,
	hardware_version: true,
	software_version: true,
	operator_id: true,
	omcc_version: true,
	bob_chiptype: true,
	bob_chip_type: true,
	bob_fcsn: true,
	cal_source: true,
	hw_mode: true,
	last_hw_lpbk_detail: true,
	result: true,
	detail: true,
	operstate: true,
	address: true,
	laser_inhibit_mask: true,
	llid_registered_mask: true,
	pmi_pll0_sts: true,
	pmi_pll1_sts: true,
	pmi_cdr_sts: true
};

const SFF8472_FLAGS = [
	{ bit: 0x8000, name: 'temp_high' },
	{ bit: 0x4000, name: 'temp_low' },
	{ bit: 0x2000, name: 'vcc_high' },
	{ bit: 0x1000, name: 'vcc_low' },
	{ bit: 0x0800, name: 'bias_high' },
	{ bit: 0x0400, name: 'bias_low' },
	{ bit: 0x0200, name: 'tx_power_high' },
	{ bit: 0x0100, name: 'tx_power_low' },
	{ bit: 0x0080, name: 'rx_power_high' },
	{ bit: 0x0040, name: 'rx_power_low' }
];

function is_dir(path) {
	let st = fs.stat(path);
	return !!(st && st.type == 'directory');
}

function read_str(path) {
	let s = fs.readfile(path);
	return s != null ? trim(s) : null;
}

function write_str(path, val) {
	let text = sprintf('%s\n', val != null ? ('' + val) : '');
	let n = fs.writefile(path, text);
	return n != null && n == length(text);
}

function to_bool(v) {
	return v === true || v === 1 || v == '1' || v == 'true' || v == 'on';
}

function parse_num(v) {
	if (v == null)
		return null;
	let t = type(v);
	if (t == 'int' || t == 'double')
		return v;
	let s = trim('' + v);
	let len = length(s);
	if (len == 0)
		return null;
	let c0 = ord(s, 0);
	if (len > 2 && c0 == 48 && (ord(s, 1) == 120 || ord(s, 1) == 88)) {
		for (let i = 2; i < len; i++) {
			let c = ord(s, i);
			if (!((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)))
				return null;
		}
		return hex(s);
	}
	let start = (c0 == 45) ? 1 : 0;
	if (start >= len)
		return null;
	for (let i = start; i < len; i++) {
		let c = ord(s, i);
		if (c < 48 || c > 57)
			return null;
	}
	return int(s);
}

function normalize_omcc_version(v) {
	if (v == null)
		return '';
	let s = trim('' + v);
	if (s == '')
		return '';
	let n = parse_num(s);
	if (n == null && match(s, /^[0-9a-fA-F]{2}$/))
		n = hex('0x' + s);
	if (n == null || n < 0x80 || n > 0xb4)
		return s;
	return sprintf('0x%02x', n);
}

function round_dec(val, factor) {
	if (val == null)
		return null;
	let sign = val < 0 ? -1.0 : 1.0;
	return sign * int(sign * val * factor + 0.5) / factor;
}

function format_ts(sec) {
	let lt = localtime(sec);
	if (!lt)
		return '' + sec;
	return sprintf('%04d-%02d-%02d %02d:%02d:%02d',
		lt.year, lt.mon, lt.mday, lt.hour, lt.min, lt.sec);
}

function is_secret_key(k) {
	let l = lc('' + k);
	if (SECRET_FIELDS[l])
		return true;
	if (l == 'password' || l == 'passwd' || l == 'secret' || l == 'psk' ||
	    l == 'reg_id' || l == 'regid' || l == 'ploam_pass' ||
	    l == 'loid_pass' || l == 'auth_info')
		return true;
	return false;
}

export function redact_deep(val) {
	let t = type(val);
	if (t == 'array') {
		let out = [];
		for (let item in val)
			push(out, redact_deep(item));
		return out;
	}
	if (t == 'object') {
		let out = {};
		for (let k, v in val) {
			if (is_secret_key(k))
				out[k] = (v != null && '' + v != '') ? '[REDACTED]' : '';
			else
				out[k] = redact_deep(v);
		}
		return out;
	}
	return val;
};

function kv_assign(out, k, v) {
	if (STRING_KV_KEYS[k]) {
		out[k] = v;
	} else {
		let num = parse_num(v);
		out[k] = num != null ? num : v;
	}
}

export function parse_kv(text) {
	let out = {};
	if (!text)
		return out;
	let lines = split(text, '\n');
	for (let raw_line in lines) {
		let line = trim(raw_line);
		let llen = length(line);
		if (llen == 0 || ord(line, 0) == 35)
			continue;
		let first_eq = index(line, '=');
		if (first_eq <= 0)
			continue;
		let first_key = trim(substr(line, 0, first_eq));
		if (first_key == 'last_hw_lpbk_detail' || first_key == 'detail') {
			out[first_key] = trim(substr(line, first_eq + 1));
			continue;
		}
		/* Fast path: single key=value per line (no whitespace or single '=' in line) */
		if (index(line, '=', first_eq + 1) < 0) {
			kv_assign(out, first_key, trim(substr(line, first_eq + 1)));
			continue;
		}
		/* Multi-token line: scan whitespace-delimited k=v tokens without regex */
		let i = 0;
		while (i < llen) {
			while (i < llen) {
				let ch = ord(line, i);
				if (ch != 32 && ch != 9)
					break;
				i++;
			}
			if (i >= llen)
				break;
			let start = i;
			while (i < llen) {
				let ch = ord(line, i);
				if (ch == 32 || ch == 9)
					break;
				i++;
			}
			let tok = substr(line, start, i - start);
			let idx = index(tok, '=');
			if (idx > 0)
				kv_assign(out, substr(tok, 0, idx), substr(tok, idx + 1));
		}
	}
	return out;
};

export function decode_sff8472_flags(mask) {
	let m = parse_num(mask) || 0;
	let list = [];
	for (let f in SFF8472_FLAGS) {
		if (m & f.bit)
			push(list, f.name);
	}
	return list;
};

function decode_sff8472_map(mask) {
	let m = parse_num(mask) || 0;
	let obj = {};
	for (let f in SFF8472_FLAGS)
		obj[f.name] = !!(m & f.bit);
	return obj;
}

function vendor_from_serial(sn) {
	if (type(sn) != 'string')
		return '';
	if (length(sn) == 12 && match(sn, /^[\x21-\x7e]{4}[0-9A-Fa-f]{8}$/))
		return substr(sn, 0, 4);
	if (length(sn) == 16 && match(sn, /^[0-9A-Fa-f]{16}$/)) {
		let out = '';
		for (let i = 0; i < 4; i++) {
			let b = hex('0x' + substr(sn, i * 2, 2));
			if (b < 0x21 || b > 0x7e)
				return '';
			out += chr(b);
		}
		return out;
	}
	return '';
}

function uci_str(sec, key, defval) {
	if (sec[key] == null)
		return defval;
	return '' + sec[key];
}

function is_hg5382a3_board(equip_hint) {
	let compat = fs.readfile('/proc/device-tree/compatible');
	if (compat && index(compat, 'fiberhome,hg5382a3') >= 0)
		return true;
	let board = read_str('/tmp/sysinfo/board_name') || '';
	if (index(lc(board), 'hg5382a3') >= 0)
		return true;
	if (equip_hint && uc(trim('' + equip_hint)) == 'HG5382A3')
		return true;
	if (is_dir(SYS_PON)) {
		let raw = read_str(SYS_PON + '/factory_identity');
		if (raw) {
			let kv = parse_kv(raw);
			if (kv.equipment_id && uc(trim('' + kv.equipment_id)) == 'HG5382A3')
				return true;
		}
	}
	return false;
}

function default_veip_entity_id(equip_hint) {
	return is_hg5382a3_board(equip_hint) ? '0x0701' : '0x0a01';
}

function read_uci_pon() {
	let cur = uci.cursor();
	let sec = cur.get_all('pon', 'pon') || {};
	let equip_uci = uci_str(sec, 'equipment_id', '');
	let def_veip = default_veip_entity_id(equip_uci);
	return {
		enabled: uci_str(sec, 'enabled', '1'),
		mode: uci_str(sec, 'mode', 'auto') || 'auto',
		laser_tx_enable: uci_str(sec, 'laser_tx_enable', '0'),
		olt_profile: uci_str(sec, 'olt_profile', 'auto') || 'auto',
		auth_mode: uci_str(sec, 'auth_mode', 'auto') || 'auto',
		carrier: uci_str(sec, 'carrier', 'auto') || 'auto',
		onu_type: uci_str(sec, 'onu_type', 'hgu') || 'hgu',
		onu_mac: uci_str(sec, 'onu_mac', ''),
		serial_number: uci_str(sec, 'serial_number', ''),
		ploam_password: uci_str(sec, 'ploam_password', ''),
		registration_id: uci_str(sec, 'registration_id', ''),
		loid: uci_str(sec, 'loid', ''),
		loid_password: uci_str(sec, 'loid_password', ''),
		loid_pad_omci: uci_str(sec, 'loid_pad_omci', 'trailing') || 'trailing',
		loid_pad_oam: uci_str(sec, 'loid_pad_oam', 'leading') || 'leading',
		omci_psk: uci_str(sec, 'omci_psk', ''),
		zero_psk_mode: uci_str(sec, 'zero_psk_mode', 'zero16') || 'zero16',
		oam_auth_info: uci_str(sec, 'oam_auth_info', ''),
		/* Identity fields stay empty when unset so factory NVMEM / board defaults win */
		vendor_id: uci_str(sec, 'vendor_id', ''),
		oam_model: uci_str(sec, 'oam_model', ''),
		equipment_id: equip_uci,
		hardware_version: uci_str(sec, 'hardware_version', ''),
		software_version: uci_str(sec, 'software_version', ''),
		software_version_1: uci_str(sec, 'software_version_1', ''),
		operator_id: uci_str(sec, 'operator_id', ''),
		omcc_version: normalize_omcc_version(uci_str(sec, 'omcc_version', '')),
		omci_extended: uci_str(sec, 'omci_extended', '1'),
		disable_enhanced_security: uci_str(sec, 'disable_enhanced_security', '0'),
		veip_entity_id: uci_str(sec, 'veip_entity_id', def_veip) || def_veip,
		vendor_product_code: uci_str(sec, 'vendor_product_code', '0x0000') || '0x0000',
		huawei_compat: uci_str(sec, 'huawei_compat', '0'),
		epon_sn_format: uci_str(sec, 'epon_sn_format', 'auto') || 'auto',
		oam_oui: uci_str(sec, 'oam_oui', '11:11:11') || '11:11:11',
		llid_count: uci_str(sec, 'llid_count', '1') || '1',
		force_service_ready: uci_str(sec, 'force_service_ready', '0'),
		disable_fraglist_gro: uci_str(sec, 'disable_fraglist_gro', '1')
	};
}

export function redact_config(cfg) {
	let out = {};
	for (let k, v in cfg) {
		if (is_secret_key(k))
			out[k] = (v != null && '' + v != '') ? '[REDACTED]' : '';
		else
			out[k] = v;
	}
	return out;
};

function my_pid() {
	return fs.readlink('/proc/self') || ('' + time());
}

function ensure_dir_mode(dir, mode) {
	let st = fs.lstat(dir);
	if (st == null) {
		fs.mkdir(dir, mode);
		st = fs.lstat(dir);
	}
	if (!st || st.type != 'directory')
		return false;
	fs.chmod(dir, mode);
	return true;
}

function with_event_lock(fn) {
	ensure_dir_mode('/var/lock', 0755);
	let lfd = fs.open(EVENT_LOCK_PATH, 'w', 0600);
	let locked = false;
	if (lfd) {
		fs.chmod(EVENT_LOCK_PATH, 0600);
		locked = !!lfd.lock('x');
	}
	let res = fn();
	if (lfd) {
		if (locked)
			lfd.lock('u');
		lfd.close();
	}
	return res;
}

export function log_event(event, detail, level, source) {
	let now = time();
	let ev = event || 'event';
	let det = detail != null ? ('' + detail) : '';
	let entry = sprintf('%J\n', {
		ts_ms: now * 1000,
		ts: format_ts(now),
		level: level || 'info',
		source: source || 'pon-ctl',
		event: ev,
		detail: det,
		message: det != '' ? (ev + ': ' + det) : ev
	});
	with_event_lock(function() {
		let existing = fs.readfile(EVENT_LOG_PATH) || '';
		let lines = [];
		for (let l in split(existing, /\n/)) {
			if (trim(l) != '')
				push(lines, l);
		}
		push(lines, trim(entry));
		if (length(lines) > MAX_EVENTS)
			lines = slice(lines, length(lines) - MAX_EVENTS);
		let tmp = EVENT_LOG_PATH + '.tmp.' + my_pid();
		let data = join('\n', lines) + '\n';
		if (fs.writefile(tmp, data) == length(data)) {
			if (!fs.rename(tmp, EVENT_LOG_PATH))
				fs.unlink(tmp);
		} else {
			fs.unlink(tmp);
		}
	});
};

export function get_events() {
	let raw = fs.readfile(EVENT_LOG_PATH);
	let items = [];
	if (raw) {
		for (let line in split(raw, /\n/)) {
			let t = trim(line);
			if (!t)
				continue;
			let obj = null;
			try { obj = json(t); } catch (e) { obj = null; }
			if (type(obj) == 'object') {
				if (!obj.ts && obj.ts_ms)
					obj.ts = format_ts(int(obj.ts_ms / 1000));
				if (!obj.message) {
					let det = obj.detail != null ? ('' + obj.detail) : '';
					obj.message = det != '' ? ((obj.event || 'event') + ': ' + det) : (obj.event || 'event');
				}
				push(items, obj);
			} else {
				push(items, { ts_ms: 0, ts: '', level: 'info', source: 'raw', event: 'log', detail: t, message: t });
			}
		}
	}
	let rev = [];
	for (let i = length(items) - 1; i >= 0; i--)
		push(rev, items[i]);
	return {
		ok: true,
		path: EVENT_LOG_PATH,
		count: length(rev),
		events: rev
	};
};

export function clear_events() {
	let ok = with_event_lock(function() {
		let tmp = EVENT_LOG_PATH + '.tmp.' + my_pid();
		if (fs.writefile(tmp, '') != null) {
			if (fs.rename(tmp, EVENT_LOG_PATH))
				return true;
			fs.unlink(tmp);
		}
		return fs.writefile(EVENT_LOG_PATH, '') != null;
	});
	return { ok, cleared: ok };
};

export function optical() {
	let drv = is_dir(SYS_PON);
	let raw = drv ? read_str(SYS_PON + '/optical') : null;
	let kv = parse_kv(raw);

	let temp_mc = parse_num(kv.temperature_mc);
	let volt_uv = parse_num(kv.voltage_uv);
	let bias_ua = parse_num(kv.tx_bias_ua);
	let tx_mdbm = parse_num(kv.tx_power_mdbm);
	let rx_mdbm = parse_num(kv.rx_power_mdbm);
	let alarm_mask = parse_num(kv.alarm_flags) ?? 0;
	let warn_mask = parse_num(kv.warning_flags) ?? 0;

	let tx_dbm = (tx_mdbm != null && tx_mdbm > -99000) ? round_dec(tx_mdbm / 1000.0, 100.0) : null;
	let rx_dbm = (rx_mdbm != null && rx_mdbm > -99000) ? round_dec(rx_mdbm / 1000.0, 100.0) : null;
	let present = kv.present != null ? to_bool(kv.present) : (raw != null && (temp_mc != null || volt_uv != null));
	let tx_dis = kv.tx_disable != null ? to_bool(kv.tx_disable) :
		(kv.tx_disabled != null ? to_bool(kv.tx_disabled) :
			(kv.soft_tx_disable != null ? to_bool(kv.soft_tx_disable) : true));

	let trx_part = kv.part ? trim('' + kv.part) : '';
	let trx_vendor = kv.trx_vendor ? trim('' + kv.trx_vendor) : '';
	let trx_type = kv.trx_type ? trim('' + kv.trx_type) : '';
	let trx_rev = kv.trx_rev ? trim('' + kv.trx_rev) : '';
	let trx_sn = kv.trx_sn ? trim('' + kv.trx_sn) : '';
	let trx_model = (trx_vendor != '' && trx_part != '' && index(lc(trx_part), lc(trx_vendor)) < 0)
		? sprintf('%s %s', trx_vendor, trx_part)
		: (trx_part || 'Optical Transceiver');

	return {
		ok: true,
		available: raw != null,
		present,
		part: trx_part || 'Optical Transceiver',
		model: trx_model,
		trx_type,
		trx_vendor,
		trx_rev,
		trx_sn,
		i2c_addr: type(kv.i2c_addr) == 'int' ? sprintf('0x%02x', kv.i2c_addr) : (kv.i2c_addr || '0x51'),
		temperature_mc: temp_mc,
		temperature_c: temp_mc != null ? round_dec(temp_mc / 1000.0, 10.0) : null,
		voltage_uv: volt_uv,
		voltage_v: volt_uv != null ? round_dec(volt_uv / 1000000.0, 1000.0) : null,
		tx_bias_ua: bias_ua,
		tx_bias_ma: bias_ua != null ? round_dec(bias_ua / 1000.0, 100.0) : null,
		tx_power_mdbm: tx_mdbm,
		tx_power_dbm: tx_dbm,
		rx_power_mdbm: rx_mdbm,
		rx_power_dbm: rx_dbm,
		los: kv.los != null ? to_bool(kv.los) : (kv.rx_los != null ? to_bool(kv.rx_los) : null),
		los_gpio: kv.los_gpio != null ? to_bool(kv.los_gpio) : null,
		i2c_rx_los: kv.i2c_rx_los != null ? to_bool(kv.i2c_rx_los) : null,
		los_gpio_is_sd: kv.los_gpio_is_sd != null ? to_bool(kv.los_gpio_is_sd) : null,
		i2c_rx_los_is_sd: kv.i2c_rx_los_is_sd != null ? to_bool(kv.i2c_rx_los_is_sd) : null,
		lbe_active_low: kv.lbe_active_low != null ? to_bool(kv.lbe_active_low) : null,
		status_reg: type(kv.status_reg) == 'int' ? sprintf('0x%02x', kv.status_reg) : (kv.status_reg || null),
		tx_fault: kv.tx_fault != null ? to_bool(kv.tx_fault) : false,
		tx_disable: tx_dis,
		soft_tx_disable: kv.soft_tx_disable != null ? to_bool(kv.soft_tx_disable) : tx_dis,
		alarm_flags: sprintf('0x%04x', alarm_mask),
		warning_flags: sprintf('0x%04x', warn_mask),
		alarms: decode_sff8472_flags(alarm_mask),
		warnings: decode_sff8472_flags(warn_mask),
		alarm_map: decode_sff8472_map(alarm_mask),
		warning_map: decode_sff8472_map(warn_mask),
		raw
	};
};

function parse_supported_modes(raw) {
	if (type(raw) == 'array')
		raw = join(',', raw);
	if (type(raw) != 'string' || trim(raw) == '')
		return null;
	let out = [];
	for (let tok in split(raw, /[, \t]+/)) {
		let m = lc(trim(tok));
		if (m == 'auto' || m == 'xgspon' || m == 'xgpon' || m == 'epon-d10g' || m == 'gpon' || m == 'epon') {
			if (index(out, m) == -1)
				push(out, m);
		}
	}
	return length(out) > 0 ? out : null;
}

function detect_optical_caps(chip, kv) {
	kv = kv || {};
	let modes = parse_supported_modes(kv.supported_modes);
	let wavelength = kv.optical_wavelength ? ('' + kv.optical_wavelength) : '';
	let tx_cap = kv.tx_hw_cap ? ('' + kv.tx_hw_cap) : '';
	let c = uc('' + (chip || ''));
	let opt_class = '';

	if (!modes) {
		if (c != '' && match(c, /COMBO|DUAL|WDM|MULTI/)) {
			opt_class = 'combo';
			modes = [ 'auto', 'xgpon', 'epon-d10g', 'gpon', 'epon' ];
			if (wavelength == '') wavelength = '1577/1270+1490/1310nm';
			if (tx_cap == '') tx_cap = '2.5g_asym_combo';
		} else if (c != '' && match(c, /28L97|28L96|28L95|28L|XXPON|XGPON|NGPON|10G/)) {
			opt_class = '10g_asym_1577_1270';
			modes = [ 'auto', 'xgpon', 'epon-d10g' ];
			if (wavelength == '') wavelength = '1577/1270nm';
			if (tx_cap == '') tx_cap = '2.5g_asym_1577_1270nm';
		} else if (c != '' && match(c, /25L|3320|3361|3363|7570|5177|GPON|EPON|2\.5G|2G5|1G/)) {
			opt_class = '2p5g_1490_1310';
			modes = [ 'auto', 'gpon', 'epon' ];
			if (wavelength == '') wavelength = '1490/1310nm';
			if (tx_cap == '') tx_cap = '1.25g_1490_1310nm';
		} else {
			opt_class = 'combo';
			modes = [ 'auto', 'xgpon', 'epon-d10g', 'gpon', 'epon' ];
			if (wavelength == '') wavelength = '1577/1270+1490/1310nm';
			if (tx_cap == '') tx_cap = '2.5g_asym_combo';
		}
	} else {
		let has_xgs = (index(modes, 'xgspon') != -1);
		let has10g = (has_xgs || index(modes, 'xgpon') != -1 || index(modes, 'epon-d10g') != -1);
		let has1g = (index(modes, 'gpon') != -1 || index(modes, 'epon') != -1);
		if (has_xgs) {
			opt_class = has1g ? 'combo_xgs' : '10g_sym_1577_1270';
			if (wavelength == '') wavelength = has1g ? '1577/1270+1490/1310nm' : '1577/1270nm';
			if (tx_cap == '') tx_cap = '10g_sym_1577_1270nm';
		} else if (has10g && has1g) {
			opt_class = 'combo';
			if (wavelength == '') wavelength = '1577/1270+1490/1310nm';
			if (tx_cap == '') tx_cap = '2.5g_asym_combo';
		} else if (has10g) {
			opt_class = '10g_asym_1577_1270';
			if (wavelength == '') wavelength = '1577/1270nm';
			if (tx_cap == '') tx_cap = '2.5g_asym_1577_1270nm';
		} else {
			opt_class = '2p5g_1490_1310';
			if (wavelength == '') wavelength = '1490/1310nm';
			if (tx_cap == '') tx_cap = '1.25g_1490_1310nm';
		}
	}

	return {
		optical_class: opt_class,
		supported_modes: modes,
		optical_wavelength: wavelength,
		tx_hw_cap: tx_cap
	};
}

export function factory_identity(cfg_in) {
	let drv = is_dir(SYS_PON);
	let raw = drv ? read_str(SYS_PON + '/factory_identity') : null;
	let kv = parse_kv(raw);
	let cfg = cfg_in || read_uci_pon();
	let board = read_str('/tmp/sysinfo/board_name') || 'broadcom,bcm685xx';

	let sn = '' + (kv.gpon_sn || kv.serial_number || '');
	let mac = '' + (kv.epon_mac || kv.onu_mac || kv.base_mac || '');
	let vendor = '' + (kv.vendor_id || vendor_from_serial(sn) || '');
	let equip = '' + (kv.equipment_id || kv.board_id || '');
	let chip = '' + (kv.bob_chiptype || kv.bob_chip_type || '');
	let fcsn = '' + (kv.bob_fcsn || '');
	let tx_gpio_pin = kv.tx_power_gpio_pin != null ? parse_num(kv.tx_power_gpio_pin) : null;
	if (tx_gpio_pin != null && tx_gpio_pin < 0)
		tx_gpio_pin = null;
	let caps = detect_optical_caps(chip, kv);
	let fmt_crc = function(x) { return x == null ? '' : (type(x) == 'int' ? sprintf('0x%08x', x) : ('' + x)); };
	let pri_crc = fmt_crc(kv.bosa_cal_crc ?? kv.cal_primary_crc32 ?? kv.primary_crc32);
	let bak_crc = fmt_crc(kv.cal_backup_crc32 ?? kv.backup_crc32);
	let cal_valid = kv.bosa_cal_valid != null ? to_bool(kv.bosa_cal_valid) :
		(kv.cal_valid != null ? to_bool(kv.cal_valid) : null);

	let factory = {
		onu_mac: mac,
		base_mac: '' + (kv.base_mac || ''),
		epon_mac: mac,
		serial_number: sn,
		gpon_sn: sn,
		device_sn: '' + (kv.device_sn || ''),
		board_id: '' + (kv.board_id || 'Broadcom BCM685xx'),
		vendor_id: vendor,
		oam_model: '' + (kv.oam_model || ''),
		equipment_id: equip,
		hardware_version: '' + (kv.hardware_version || ''),
		software_version: '' + (kv.software_version || ''),
		operator_id: '' + (kv.operator_id || ''),
		omcc_version: '' + (kv.omcc_version || ''),
		bob_chiptype: chip,
		bob_chip_type: chip,
		bob_fcsn: fcsn,
		bosa_cal_valid: cal_valid
	};

	let eff_vendor = cfg.vendor_id != '' ? cfg.vendor_id : (factory.vendor_id != '' ? factory.vendor_id : BOARD_DEFAULTS.vendor_id);
	let eff_oam_model = cfg.oam_model != '' ? cfg.oam_model : (factory.oam_model != '' ? factory.oam_model : BOARD_DEFAULTS.oam_model);
	let eff_equip = cfg.equipment_id != '' ? cfg.equipment_id : (factory.equipment_id != '' ? factory.equipment_id : BOARD_DEFAULTS.equipment_id);
	let eff_hwver = cfg.hardware_version != '' ? cfg.hardware_version : (factory.hardware_version != '' ? factory.hardware_version : BOARD_DEFAULTS.hardware_version);
	let eff_swver = cfg.software_version != '' ? cfg.software_version : (factory.software_version != '' ? factory.software_version : BOARD_DEFAULTS.software_version);
	let eff_op = cfg.operator_id != '' ? cfg.operator_id : (factory.operator_id != '' ? factory.operator_id : BOARD_DEFAULTS.operator_id);
	let eff_omcc = cfg.omcc_version != '' ? cfg.omcc_version : (factory.omcc_version != '' ? factory.omcc_version : BOARD_DEFAULTS.omcc_version);

	let runtime = {
		board_id: factory.board_id,
		device_sn: factory.device_sn,
		gpon_sn: cfg.serial_number != '' ? cfg.serial_number : factory.gpon_sn,
		serial_number: cfg.serial_number != '' ? cfg.serial_number : factory.serial_number,
		epon_mac: cfg.onu_mac != '' ? cfg.onu_mac : factory.epon_mac,
		onu_mac: cfg.onu_mac != '' ? cfg.onu_mac : factory.onu_mac,
		vendor_id: eff_vendor,
		oam_model: eff_oam_model,
		equipment_id: eff_equip,
		hardware_version: eff_hwver,
		software_version: eff_swver,
		software_version_1: cfg.software_version_1 != '' ? cfg.software_version_1 : eff_swver,
		operator_id: eff_op,
		omcc_version: eff_omcc,
		bob_chip_type: chip || 'Optical Transceiver',
		bob_fcsn: fcsn
	};

	let sources = {
		serial_number: cfg.serial_number != '' ? 'uci' : (factory.gpon_sn != '' ? 'factory' : 'unset'),
		onu_mac: cfg.onu_mac != '' ? 'uci' : (factory.epon_mac != '' ? 'factory' : 'unset'),
		vendor_id: cfg.vendor_id != '' ? 'uci' : (factory.vendor_id != '' ? 'factory' : 'default'),
		oam_model: cfg.oam_model != '' ? 'uci' : (factory.oam_model != '' ? 'factory' : 'default'),
		equipment_id: cfg.equipment_id != '' ? 'uci' : (factory.equipment_id != '' ? 'factory' : 'default'),
		hardware_version: cfg.hardware_version != '' ? 'uci' : (factory.hardware_version != '' ? 'factory' : 'default'),
		software_version: cfg.software_version != '' ? 'uci' : (factory.software_version != '' ? 'factory' : 'default')
	};

	let calibration = {
		source: '' + (kv.cal_source || 'ubi_factory Primary'),
		crc_valid: cal_valid,
		primary_valid: cal_valid,
		primary_crc32: pri_crc,
		backup_crc32: bak_crc,
		backup_valid: kv.cal_backup_valid != null ? to_bool(kv.cal_backup_valid) : (bak_crc != '' ? true : null)
	};

	let defaults_out = {
		vendor_id: BOARD_DEFAULTS.vendor_id,
		oam_model: BOARD_DEFAULTS.oam_model,
		equipment_id: BOARD_DEFAULTS.equipment_id,
		hardware_version: BOARD_DEFAULTS.hardware_version,
		software_version: BOARD_DEFAULTS.software_version,
		operator_id: BOARD_DEFAULTS.operator_id,
		omcc_version: BOARD_DEFAULTS.omcc_version,
		veip_entity_id: default_veip_entity_id(eff_equip),
		modes: caps.supported_modes
	};

	return {
		ok: true,
		available: raw != null,
		board,
		onu_mac: factory.onu_mac,
		serial_number: factory.serial_number,
		vendor_id: factory.vendor_id || BOARD_DEFAULTS.vendor_id,
		equipment_id: factory.equipment_id || BOARD_DEFAULTS.equipment_id,
		bob_chiptype: chip,
		bob_chip_type: chip,
		bob_fcsn: fcsn,
		tx_power_gpio_pin: tx_gpio_pin,
		bosa_cal_valid: cal_valid,
		optical_class: caps.optical_class,
		optical_wavelength: caps.optical_wavelength,
		tx_hw_cap: caps.tx_hw_cap,
		supported_modes: caps.supported_modes,
		factory,
		runtime,
		sources,
		calibration,
		defaults: defaults_out,
		raw
	};
};

function pid_alive(pid) {
	if (type(pid) != 'int' || pid <= 0)
		return false;
	let comm = read_str('/proc/' + pid + '/comm');
	return comm != null && index(comm, 'bcm6856-omcid') == 0;
}

function default_oam_status(cfg) {
	return {
		ready: false,
		device: '/dev/bcm6856_oam',
		discovery_state: 'idle',
		ctc_version: '',
		auth_mode: (cfg && cfg.auth_mode) || 'auto',
		auth_state: 'idle',
		last_auth_failure: '',
		rx_frames: 0,
		tx_frames: 0,
		vlan_count: 0,
		vlans: [],
		churning_active: false,
		dba_sets: 0,
		huawei_e7_state: 'idle'
	};
}

export function omci_status(cfg_in) {
	let cfg = cfg_in || read_uci_pon();
	let raw = fs.readfile(OMCI_STATUS_PATH);
	let data = null;
	if (raw) {
		try { data = json(raw); } catch (e) { data = null; }
	}
	if (type(data) != 'object') {
		return {
			ok: true,
			running: false,
			ready: false,
			device: '/dev/bcm6856_omci',
			mib_data_sync: 0,
			rx_frames: 0,
			tx_frames: 0,
			crc_errors: 0,
			me_count: 0,
			loid_auth_state: 'idle',
			loid_auth_code: null,
			last_auth_failure: '',
			last_auth_failure_ms: 0,
			gem_count: 0,
			alloc_count: 0,
			last_msg_type: 'none',
			omcc_version: cfg.omcc_version || BOARD_DEFAULTS.omcc_version,
			omci_version: null,
			omci_framing: 'unknown',
			extended_supported: to_bool(cfg.omci_extended),
			enhanced_security: {
				enabled: !to_bool(cfg.disable_enhanced_security),
				state: 'idle',
				algo: 'none',
				psk_source: 'none',
				broadcast_keys: 0
			},
			olt_vendor: '',
			carrier_profile: cfg.carrier || 'auto',
			onu_type: cfg.onu_type || 'hgu',
			veip_entity_id: cfg.veip_entity_id || default_veip_entity_id(cfg.equipment_id),
			service_ready: false,
			ext_vlan_rules: 0,
			mcast_vlans: [],
			datapath: { tconts: [], gems: [], vlans: [] },
			oam: default_oam_status(cfg),
			pid: null
		};
	}
	let alive = pid_alive(data.pid);
	data.ok = true;
	data.running = !!(data.running && alive);
	data.ready = !!(data.ready && alive);
	if (data.omcc_version == null)
		data.omcc_version = cfg.omcc_version || BOARD_DEFAULTS.omcc_version;
	if (data.omci_framing == null)
		data.omci_framing = data.extended_supported ? 'extended_0x0b' : 'baseline_0x0a';
	if (type(data.enhanced_security) != 'object') {
		data.enhanced_security = {
			enabled: !to_bool(cfg.disable_enhanced_security),
			state: 'idle',
			algo: 'none',
			psk_source: 'none',
			broadcast_keys: 0
		};
	}
	if (type(data.datapath) != 'object')
		data.datapath = { tconts: [], gems: [], vlans: [] };
	if (type(data.oam) != 'object')
		data.oam = default_oam_status(cfg);
	if (type(data.mcast_vlans) != 'array')
		data.mcast_vlans = [];
	return redact_deep(data);
};

export function datapath(omci_in, cfg_in) {
	let drv = is_dir(SYS_PON);
	let raw = drv ? read_str(SYS_PON + '/datapath') : null;
	let omci = omci_in || omci_status(cfg_in);
	let k_parsed = null;
	let k_tconts = [];
	let k_gems = [];
	let k_vlans = [];

	if (raw && raw != '') {
		let c0 = substr(raw, 0, 1);
		if (c0 == '{' || c0 == '[') {
			try { k_parsed = json(raw); } catch (e) { k_parsed = null; }
		}
		if (type(k_parsed) == 'object') {
			if (type(k_parsed.tconts) == 'array') k_tconts = k_parsed.tconts;
			if (type(k_parsed.gems) == 'array') k_gems = k_parsed.gems;
			if (type(k_parsed.vlans) == 'array') k_vlans = k_parsed.vlans;
		} else {
			for (let raw_line in split(raw, '\n')) {
				let line = trim(raw_line);
				if (!line || ord(line, 0) == 35)
					continue;
				let sp = index(line, ' ');
				let head = lc(sp > 0 ? substr(line, 0, sp) : line);
				let kv = parse_kv(line);
				if (head == 'tcont')
					push(k_tconts, kv);
				else if (head == 'gem')
					push(k_gems, kv);
				else if (head == 'vlan')
					push(k_vlans, kv);
			}
		}
	}

	let omci_dp = (omci && type(omci.datapath) == 'object') ? omci.datapath : {};
	let tconts = length(k_tconts) > 0 ? k_tconts :
		((type(omci_dp.tconts) == 'array' && length(omci_dp.tconts) > 0)
			? map(omci_dp.tconts, (v, i) => type(v) == 'object' ? v : { id: i + 1, alloc_id: v })
			: []);
	let gems = length(k_gems) > 0 ? k_gems :
		((type(omci_dp.gems) == 'array' && length(omci_dp.gems) > 0) ? omci_dp.gems : []);
	for (let g in gems) {
		if (type(g) == 'object') {
			if (g.encrypted == null && g.enc != null)
				g.encrypted = g.enc;
			else if (g.enc == null && g.encrypted != null)
				g.enc = g.encrypted;
			if (g.multicast == null && g.mcast != null)
				g.multicast = g.mcast;
			else if (g.mcast == null && g.multicast != null)
				g.mcast = g.multicast;
		}
	}
	let vlans = length(k_vlans) > 0 ? k_vlans :
		((type(omci_dp.vlans) == 'array' && length(omci_dp.vlans) > 0)
			? map(omci_dp.vlans, (v) => type(v) == 'object' ? v : { vid: v })
			: []);
	let oam_vlans = (omci && type(omci.oam) == 'object' && type(omci.oam.vlans) == 'array') ? omci.oam.vlans : [];
	let mcast_vlans = (omci && type(omci.mcast_vlans) == 'array') ? omci.mcast_vlans : [];

	return {
		ok: true,
		kernel_available: raw != null,
		tconts,
		gems,
		vlans,
		oam_vlans,
		mcast_vlans,
		kernel_raw: raw
	};
};

function read_led(path) {
	let br = read_str(path + '/brightness');
	let trig = read_str(path + '/trigger');
	let active_trig = null;
	if (trig) {
		let lb = index(trig, '[');
		let rb = lb >= 0 ? index(trig, ']', lb + 1) : -1;
		active_trig = (lb >= 0 && rb > lb) ? substr(trig, lb + 1, rb - lb - 1) : trig;
	}
	let val = br != null ? (parse_num(br) ?? 0) : 0;
	let state = active_trig == 'timer' ? 'blink' : (val > 0 ? 'on' : 'off');
	return {
		available: br != null,
		brightness: val,
		trigger: active_trig || 'none',
		state
	};
}

export function leds_status() {
	let g = read_led(LED_PON_PATH);
	let r = read_led(LED_LOS_PATH);
	return {
		pon: g.state,
		los: r.state,
		green_pon: g,
		red_los: r
	};
};

export function read_pon0_netdev() {
	let base = '/sys/class/net/pon0';
	let present = is_dir(base);
	if (!present) {
		return {
			present: false,
			ifname: 'pon0',
			operstate: 'absent',
			carrier: false,
			mtu: null,
			address: '',
			speed: null,
			rx_packets: 0,
			rx_bytes: 0,
			rx_errors: 0,
			rx_dropped: 0,
			tx_packets: 0,
			tx_bytes: 0,
			tx_errors: 0,
			tx_dropped: 0
		};
	}
	let carrier_s = read_str(base + '/carrier');
	let mtu_s = read_str(base + '/mtu');
	let speed_s = read_str(base + '/speed');
	let stat_num = function(name) {
		let s = read_str(base + '/statistics/' + name);
		return parse_num(s) ?? 0;
	};
	let speed_val = parse_num(speed_s);
	if (speed_val != null && speed_val < 0)
		speed_val = null;
	return {
		present: true,
		ifname: 'pon0',
		operstate: read_str(base + '/operstate') || 'unknown',
		carrier: carrier_s != null ? to_bool(carrier_s) : false,
		mtu: parse_num(mtu_s),
		address: read_str(base + '/address') || '',
		speed: speed_val,
		rx_packets: stat_num('rx_packets'),
		rx_bytes: stat_num('rx_bytes'),
		rx_errors: stat_num('rx_errors'),
		rx_dropped: stat_num('rx_dropped'),
		tx_packets: stat_num('tx_packets'),
		tx_bytes: stat_num('tx_bytes'),
		tx_errors: stat_num('tx_errors'),
		tx_dropped: stat_num('tx_dropped')
	};
};

export function mac_telemetry() {
	let drv = is_dir(SYS_PON);
	let st_raw = drv ? read_str(SYS_PON + '/mac_status') : null;
	let cnt_raw = drv ? read_str(SYS_PON + '/mac_counters') : null;
	let lpbk_raw = drv ? read_str(SYS_PON + '/hw_selftest') : null;
	let st_kv = parse_kv(st_raw);
	let cnt_kv = parse_kv(cnt_raw);
	let lpbk_kv = parse_kv(lpbk_raw);
	let pon0 = read_pon0_netdev();

	let mac_st = {
		available: st_raw != null,
		hw_active: st_kv.hw_active != null ? to_bool(st_kv.hw_active) : false,
		hw_mode: '' + (st_kv.hw_mode || 'none'),
		mac_regs_safe: st_kv.mac_regs_safe != null ? to_bool(st_kv.mac_regs_safe) : false,
		rx_frame_sync: st_kv.rx_frame_sync != null ? to_bool(st_kv.rx_frame_sync) : false,
		ds_fec: st_kv.ds_fec != null ? to_bool(st_kv.ds_fec) : false,
		us_fec: st_kv.us_fec != null ? to_bool(st_kv.us_fec) : false,
		eqd_tq: parse_num(st_kv.eqd_tq) ?? 0,
		superframe_cnt: parse_num(st_kv.superframe_cnt) ?? 0,
		local_mpcp_tq: parse_num(st_kv.local_mpcp_tq) ?? 0,
		omci_flow: parse_num(st_kv.omci_flow) ?? 0,
		omci_tcont: parse_num(st_kv.omci_tcont) ?? 0,
		def_flow: parse_num(st_kv.def_flow) ?? 0,
		def_tcont: parse_num(st_kv.def_tcont) ?? 0,
		us_aes_enabled: st_kv.us_aes_enabled != null ? to_bool(st_kv.us_aes_enabled) : false,
		laser_inhibit_mask: '' + (st_kv.laser_inhibit_mask || '0x00'),
		loopback_active: st_kv.loopback_active != null ? to_bool(st_kv.loopback_active) : false,
		last_hw_lpbk_pass: st_kv.last_hw_lpbk_pass != null ? to_bool(st_kv.last_hw_lpbk_pass) : false,
		last_hw_lpbk_detail: '' + (st_kv.last_hw_lpbk_detail || ''),
		llid_registered_mask: '' + (st_kv.llid_registered_mask || '0x00')
	};

	let counters = {
		available: cnt_raw != null,
		bip_errors: parse_num(cnt_kv.bip_errors) ?? 0,
		fec_corr_bytes: parse_num(cnt_kv.fec_corr_bytes) ?? 0,
		fec_corr_cw: parse_num(cnt_kv.fec_corr_cw) ?? 0,
		fec_uncorr_cw: parse_num(cnt_kv.fec_uncorr_cw) ?? 0,
		hec_errors: parse_num(cnt_kv.hec_errors) ?? 0,
		xgem_rx_frames: parse_num(cnt_kv.xgem_rx_frames) ?? 0,
		xgem_rx_bytes: parse_num(cnt_kv.xgem_rx_bytes) ?? 0,
		xgem_tx_frames: parse_num(cnt_kv.xgem_tx_frames) ?? 0,
		xgem_tx_bytes: parse_num(cnt_kv.xgem_tx_bytes) ?? 0,
		epon_rx_frames: parse_num(cnt_kv.epon_rx_frames) ?? 0,
		epon_tx_frames: parse_num(cnt_kv.epon_tx_frames) ?? 0,
		epon_rx_crc_err: parse_num(cnt_kv.epon_rx_crc_err) ?? 0,
		epon_mpcp_gates: parse_num(cnt_kv.epon_mpcp_gates) ?? 0,
		epon_mpcp_reports: parse_num(cnt_kv.epon_mpcp_reports) ?? 0,
		bbh_rx_in: parse_num(cnt_kv.bbh_rx_in) ?? 0,
		bbh_rx_err: parse_num(cnt_kv.bbh_rx_err) ?? 0,
		bbh_tx_pkt: parse_num(cnt_kv.bbh_tx_pkt) ?? 0,
		bbh_tx_drop: parse_num(cnt_kv.bbh_tx_drop) ?? 0,
		irq_gpon_rx: parse_num(cnt_kv.irq_gpon_rx) ?? 0,
		irq_gpon_tx: parse_num(cnt_kv.irq_gpon_tx) ?? 0,
		irq_ngpon_rx: parse_num(cnt_kv.irq_ngpon_rx) ?? 0,
		irq_ngpon_tx: parse_num(cnt_kv.irq_ngpon_tx) ?? 0
	};

	let lpbk_res = '' + (lpbk_kv.result || (mac_st.last_hw_lpbk_pass ? 'PASS' : 'IDLE'));
	let hw_selftest = {
		available: lpbk_raw != null,
		result: lpbk_res,
		passed: uc(lpbk_res) == 'PASS',
		detail: '' + (lpbk_kv.detail || mac_st.last_hw_lpbk_detail || ''),
		hw_mode: '' + (lpbk_kv.hw_mode || mac_st.hw_mode || 'none'),
		mac_regs_safe: lpbk_kv.mac_regs_safe != null ? to_bool(lpbk_kv.mac_regs_safe) : mac_st.mac_regs_safe,
		laser_tx_enabled: lpbk_kv.laser_tx_enabled != null ? to_bool(lpbk_kv.laser_tx_enabled) : false
	};

	return {
		ok: true,
		available: st_raw != null || cnt_raw != null,
		status: mac_st,
		counters,
		hw_selftest,
		pon0
	};
};

export function status() {
	let drv = is_dir(SYS_PON);
	let st_raw = drv ? read_str(SYS_PON + '/status') : null;
	let st_kv = parse_kv(st_raw);
	let active_mode_raw = drv ? read_str(SYS_PON + '/active_mode') : null;
	let serdes_raw = drv ? read_str(SYS_PON + '/serdes_status') : null;
	let serdes_kv = parse_kv(serdes_raw);
	let serdes_out = {};
	for (let k, v in serdes_kv)
		serdes_out[k] = v;
	if (serdes_out.rescal == null && serdes_out.rescal_status != null)
		serdes_out.rescal = type(serdes_out.rescal_status) == 'int' ? sprintf('0x%08x', serdes_out.rescal_status) : serdes_out.rescal_status;
	if (serdes_out.pll_lock == null && serdes_out.serdes_pll_lock != null)
		serdes_out.pll_lock = to_bool(serdes_out.serdes_pll_lock);
	if (serdes_out.pll0_locked != null)
		serdes_out.pll0_locked = to_bool(serdes_out.pll0_locked);
	if (serdes_out.pll1_locked != null)
		serdes_out.pll1_locked = to_bool(serdes_out.pll1_locked);
	if (serdes_out.dual_pll_mode != null)
		serdes_out.dual_pll_mode = to_bool(serdes_out.dual_pll_mode);
	if (serdes_out.cdr_locked != null)
		serdes_out.cdr_locked = to_bool(serdes_out.cdr_locked);
	if (serdes_out.mac_clocked != null)
		serdes_out.mac_clocked = to_bool(serdes_out.mac_clocked);
	if (serdes_out.dig_lpbk != null)
		serdes_out.dig_lpbk = to_bool(serdes_out.dig_lpbk);
	if (serdes_out.pmi == null && (serdes_out.pmi_ok != null || serdes_out.pmi_id_d0b9 != null)) {
		let fmt16 = function(x) { return x == null ? null : (type(x) == 'int' ? sprintf('0x%04x', x) : ('' + x)); };
		serdes_out.pmi = {
			ready: serdes_out.pmi_ok != null ? to_bool(serdes_out.pmi_ok) : true,
			d0b9: fmt16(serdes_out.pmi_id_d0b9),
			d0b1: fmt16(serdes_out.pmi_id_d0b1),
			d100: fmt16(serdes_out.pmi_id_d100),
			pll0_sts: fmt16(serdes_out.pmi_pll0_sts),
			pll1_sts: fmt16(serdes_out.pmi_pll1_sts),
			cdr_sts: fmt16(serdes_out.pmi_cdr_sts)
		};
	}
	let mac_t = mac_telemetry();
	let xrdp_wan = {
		bbh_tx_wan: serdes_out.bbh_tx_wan_0 != null ? sprintf('0x%08x', parse_num(serdes_out.bbh_tx_wan_0) || 0) : null,
		bbh_rx_wan: serdes_out.bbh_rx_wan_0 != null ? sprintf('0x%08x', parse_num(serdes_out.bbh_rx_wan_0) || 0) : null,
		bbh_rx_in: mac_t.counters.bbh_rx_in,
		bbh_rx_err: mac_t.counters.bbh_rx_err,
		bbh_tx_pkt: mac_t.counters.bbh_tx_pkt,
		bbh_tx_drop: mac_t.counters.bbh_tx_drop
	};
	let ploam_raw = drv ? read_str(SYS_PON + '/ploam_stats') : null;
	let ploam_kv = parse_kv(ploam_raw);
	let opt = optical();
	let cfg = read_uci_pon();
	let omci = omci_status(cfg);
	let fac = factory_identity(cfg);
	let dp = datapath(omci, cfg);
	let caps = detect_optical_caps(fac.bob_chiptype, st_kv);

	let enabled = st_kv.enabled != null ? to_bool(st_kv.enabled) : to_bool(cfg.enabled);
	let los = st_kv.los != null ? to_bool(st_kv.los) :
		(opt.los != null ? opt.los : true);
	let tx_fault = st_kv.tx_fault != null ? to_bool(st_kv.tx_fault) : !!opt.tx_fault;
	let rogue = st_kv.rogue_alarm != null ? to_bool(st_kv.rogue_alarm) :
		(st_kv.rogue != null ? to_bool(st_kv.rogue) : false);
	let onu_state = '' + (st_kv.onu_state || st_kv.state || 'O1');
	let o7_stop = st_kv.o7_emergency_stop != null ? to_bool(st_kv.o7_emergency_stop) : (uc(onu_state) == 'O7');
	let link_up = st_kv.link_up != null ? to_bool(st_kv.link_up) :
		(!los && !o7_stop && (onu_state == 'O5' || onu_state == 'E3'));
	let registered = st_kv.registered != null ? to_bool(st_kv.registered) : link_up;
	let service_ready = st_kv.service_ready != null ? to_bool(st_kv.service_ready) :
		(omci.service_ready != null ? to_bool(omci.service_ready) : false);
	let tdma_ready = st_kv.tdma_ready != null ? to_bool(st_kv.tdma_ready) : (link_up || registered);
	let bob_present = st_kv.bob_present != null ? to_bool(st_kv.bob_present) : opt.present;
	let bob_calibrated = st_kv.bob_calibrated != null ? to_bool(st_kv.bob_calibrated) :
		(fac.bosa_cal_valid != null ? fac.bosa_cal_valid : null);

	let active_mode = (active_mode_raw != null && active_mode_raw != '') ? active_mode_raw :
		('' + (st_kv.active_mode || 'none'));

	let laser_allow_raw = drv ? read_str(SYS_PON + '/laser_tx_allow') : null;
	let laser_allow = laser_allow_raw != null ? to_bool(laser_allow_raw) :
		(st_kv.laser_tx_allow != null ? to_bool(st_kv.laser_tx_allow) : false);
	let laser_enabled = st_kv.laser_tx_enabled != null ? to_bool(st_kv.laser_tx_enabled) :
		(laser_allow && !opt.tx_disable && !los && !tx_fault && !o7_stop);
	let block_reason = '' + (st_kv.tx_block_reason ||
		(laser_enabled ? 'none' :
			(o7_stop ? 'o7_emergency_stop' :
				(tx_fault ? 'tx_fault' :
					(los ? 'los_dark_fiber' :
						(!laser_allow ? 'user_disabled' : 'tdma_not_ready'))))));

	let tx_gpio_val = st_kv.tx_power_gpio != null ? parse_num(st_kv.tx_power_gpio) :
		(st_kv.gpio12 != null ? parse_num(st_kv.gpio12) :
			(st_kv.tx_en_gpio != null ? parse_num(st_kv.tx_en_gpio) : (laser_enabled ? 1 : 0)));
	let tx_gpio_pin = st_kv.tx_power_gpio_pin != null ? parse_num(st_kv.tx_power_gpio_pin) :
		(fac.tx_power_gpio_pin != null ? fac.tx_power_gpio_pin : null);
	if (tx_gpio_pin != null && tx_gpio_pin < 0)
		tx_gpio_pin = null;

	let laser = {
		state: laser_enabled ? 'EMITTING' : (laser_allow ? 'ARMED' : 'LOCKED'),
		tx_enabled: laser_enabled,
		armed: laser_allow && !laser_enabled,
		tx_power_gpio: tx_gpio_val,
		tx_power_gpio_pin: tx_gpio_pin,
		gpio12: tx_gpio_val,
		soft_tx_disable: opt.soft_tx_disable,
		laser_oe: serdes_out.laser_oe != null ? parse_num(serdes_out.laser_oe) :
			(st_kv.laser_oe != null ? parse_num(st_kv.laser_oe) : (laser_enabled ? 1 : 0)),
		tx_block_reason: block_reason
	};

	let soc_name = '' + (st_kv.soc_name || 'BCM685xx');
	let trx_type = '' + (st_kv.trx_type || opt.trx_type || '');
	let trx_label = (opt.model && opt.model != 'Optical Transceiver') ? opt.model :
		((fac.runtime && fac.runtime.bob_chip_type) || 'Optical Transceiver');

	return {
		ok: true,
		driver_loaded: drv,
		soc_name,
		trx_type,
		enabled,
		mode: '' + (st_kv.mode || cfg.mode || 'auto'),
		active_mode,
		configured_mode: cfg.mode,
		onu_state,
		onu_id: st_kv.onu_id != null ? parse_num(st_kv.onu_id) : null,
		link_up,
		registered,
		service_ready,
		o7_emergency_stop: o7_stop,
		omcc_encrypted: st_kv.omcc_encrypted != null ? to_bool(st_kv.omcc_encrypted) : false,
		active_pik_index: st_kv.active_pik_index != null ? parse_num(st_kv.active_pik_index) : null,
		ploam_deactivate_reason: '' + (st_kv.ploam_deactivate_reason || 'none'),
		pon_tag: '' + (st_kv.pon_tag || ''),
		llid_count: st_kv.llid_count != null ? parse_num(st_kv.llid_count) : (parse_num(cfg.llid_count) || 1),
		deferred_alloc_count: st_kv.deferred_alloc_count != null ? parse_num(st_kv.deferred_alloc_count) : 0,
		ploam_password_len: st_kv.ploam_password_len != null ? parse_num(st_kv.ploam_password_len) : null,
		registration_id_len: st_kv.registration_id_len != null ? parse_num(st_kv.registration_id_len) : null,
		tx_hw_cap: caps.tx_hw_cap,
		optical_wavelength: caps.optical_wavelength,
		optical_class: caps.optical_class,
		supported_modes: caps.supported_modes,
		tdma_ready,
		bob_present,
		bob_calibrated,
		los,
		tx_fault,
		rogue_alarm: rogue,
		laser_tx_allow: laser_allow,
		laser_tx_enabled: laser_enabled,
		tx_block_reason: block_reason,
		hardware: sprintf('%s + %s (%s)', soc_name, trx_label, caps.optical_wavelength),
		kernel_status: st_kv,
		laser,
		calibration: fac.calibration,
		identity: fac.runtime,
		serdes: serdes_out,
		xrdp_wan,
		mac: mac_t.status,
		mac_counters: mac_t.counters,
		hw_selftest: mac_t.hw_selftest,
		pon0: mac_t.pon0,
		ploam: ploam_kv,
		optical: opt,
		factory_identity: fac,
		omci,
		datapath: dp,
		leds: leds_status(),
		config: redact_config(cfg),
		queried_at: time()
	};
};

function apply_led_pattern(led_path, mode) {
	if (!is_dir(led_path))
		return false;
	/* BCM63138-style PWM LEDs use brightness 1..9 (max 9); brightness 1
	 * is dim enough to look off. Always light at max_brightness. */
	let max_b = parse_num(read_str(led_path + '/max_brightness')) || 1;
	if (mode == 'off') {
		write_str(led_path + '/trigger', 'none');
		write_str(led_path + '/brightness', '0');
	} else if (mode == 'on') {
		write_str(led_path + '/trigger', 'none');
		write_str(led_path + '/brightness', '' + max_b);
	} else if (mode == 'blink_500') {
		write_str(led_path + '/trigger', 'none');
		write_str(led_path + '/brightness', '' + max_b);
		write_str(led_path + '/trigger', 'timer');
		write_str(led_path + '/delay_on', '500');
		write_str(led_path + '/delay_off', '500');
	} else if (mode == 'blink_250') {
		write_str(led_path + '/trigger', 'none');
		write_str(led_path + '/brightness', '' + max_b);
		write_str(led_path + '/trigger', 'timer');
		write_str(led_path + '/delay_on', '250');
		write_str(led_path + '/delay_off', '250');
	} else if (mode == 'blink_125') {
		write_str(led_path + '/trigger', 'none');
		write_str(led_path + '/brightness', '' + max_b);
		write_str(led_path + '/trigger', 'timer');
		write_str(led_path + '/delay_on', '125');
		write_str(led_path + '/delay_off', '125');
	}
	return true;
}

export function compute_led_patterns(st) {
	let alarms = (st.optical && st.optical.alarms) || [];
	let critical = false;
	for (let a in alarms) {
		if (a == 'temp_high' || a == 'vcc_high' || a == 'bias_high' || a == 'tx_power_high')
			critical = true;
	}
	if (!st.enabled)
		return { pon: 'off', los: 'off', wan: 'off', reason: 'disabled' };
	/* Optical LOS (no downstream signal) blinks LOS red; hard safety faults
	 * (O7/rogue/TX fault) hold LOS solid on. DDM A/D thresholds from an
	 * uncalibrated BOSA are advisory only and must not mask optical LOS. */
	if (st.o7_emergency_stop || st.rogue_alarm || st.tx_fault)
		return { pon: 'off', los: 'on', wan: 'off',
			 reason: st.o7_emergency_stop ? 'o7_emergency_stop' : 'fault_or_rogue' };
	if (st.los)
		return { pon: 'off', los: 'blink_500', wan: 'off', reason: 'dark_fiber' };
	if (critical)
		return { pon: 'off', los: 'on', wan: 'off', reason: 'optical_alarm' };
	let s = uc('' + (st.onu_state || ''));
	if (st.link_up || st.registered || s == 'O5' || s == 'E3')
		return { pon: 'on', los: 'off', wan: 'on', reason: 'registered' };
	if (match(s, /^(O[2346]|O23|E[12]|RANGING|DISCOVERY)$/))
		return { pon: 'blink_250', los: 'off', wan: 'off', reason: 'ranging' };
	return { pon: 'off', los: 'off', wan: 'off', reason: 'standby' };
};

function led_is_externally_managed(led_path) {
	if (!is_dir(led_path))
		return true;
	let trig = read_str(led_path + '/trigger');
	if (trig == null)
		return false;
	return index(trig, '[netdev]') >= 0 || index(trig, '[usbport]') >= 0 ||
	       index(trig, '[heartbeat]') >= 0 || index(trig, '[phy') >= 0;
}

function led_pattern_matches(led_path, mode) {
	if (!is_dir(led_path))
		return true;
	let trig = read_str(led_path + '/trigger');
	let bright = read_str(led_path + '/brightness');
	if (trig == null || bright == null)
		return true;
	if (mode == 'off')
		return index(trig, '[none]') >= 0 && int(bright) == 0;
	if (mode == 'on')
		return index(trig, '[none]') >= 0 && int(bright) > 0;
	/* blink_*: verify active [timer] trigger and matching period (brightness
	 * legitimately toggles to 0 during the off half-cycle). */
	if (index(trig, '[timer]') < 0)
		return false;
	let want_ms = (mode == 'blink_500') ? '500' : ((mode == 'blink_250') ? '250' : '125');
	let cur_on = read_str(led_path + '/delay_on');
	return cur_on == null || cur_on == want_ms;
}

export function sync_leds(cache) {
	let st = status();
	let want = compute_led_patterns(st);
	/* Verify live sysfs state so /etc/init.d/led re-init cannot leave PON/LOS stuck dark. */
	if (!cache || cache.pon != want.pon || !led_pattern_matches(LED_PON_PATH, want.pon))
		apply_led_pattern(LED_PON_PATH, want.pon);
	if (!cache || cache.los != want.los || !led_pattern_matches(LED_LOS_PATH, want.los))
		apply_led_pattern(LED_LOS_PATH, want.los);
	/* Drive green:wan only when not already bound to netdev/etc. by board 01_leds
	 * (preserves TEWA-1108V pon0 traffic blink while driving HG5382A3 WAN LED). */
	if (is_dir(LED_WAN_PATH) && !led_is_externally_managed(LED_WAN_PATH)) {
		if (!cache || cache.wan != want.wan || !led_pattern_matches(LED_WAN_PATH, want.wan))
			apply_led_pattern(LED_WAN_PATH, want.wan);
	}
	if (cache) {
		cache.pon = want.pon;
		cache.los = want.los;
		cache.wan = want.wan;
	}
	return { ok: true, pon: want.pon, los: want.los, wan: want.wan, reason: want.reason };
};

function reload_omcid() {
	let omci = omci_status();
	if (omci.running && omci.pid) {
		system([ 'kill', '-HUP', '' + omci.pid ]);
		return true;
	}
	return false;
}

function write_sysfs_if_present(name, val) {
	let p = SYS_PON + '/' + name;
	if (!fs.access(p, 'w'))
		return null;
	return write_str(p, val);
}

function wait_for_tdma_ready() {
	let stable = 0;

	for (let attempt = 0; attempt < 50; attempt++) {
		let st = status();

		if (st.los || st.tx_fault || st.rogue_alarm || st.o7_emergency_stop)
			return false;
		if (st.tdma_ready) {
			stable++;
			if (stable >= 3)
				return true;
		} else {
			stable = 0;
		}
		sleep(100);
	}
	return false;
}

function find_ethtool() {
	for (let p in [ '/usr/sbin/ethtool', '/sbin/ethtool', '/usr/bin/ethtool' ]) {
		if (fs.access(p, 'x'))
			return p;
	}
	return null;
}

function apply_fraglist_gro_off() {
	let ethtool = find_ethtool();
	if (!ethtool)
		return [];
	let entries = fs.lsdir('/sys/class/net');
	if (!entries)
		return [];
	let done = [];
	for (let dev in entries) {
		if (!match(dev, /^(pon[0-9]+(\.[0-9]+)?|wan(\.[0-9]+)?|iptv(\.[0-9]+)?)$/))
			continue;
		let p = fs.popen([ ethtool, '-K', dev, 'rx-gro-list', 'off' ], 'r');
		if (p) {
			p.read('all');
			let rc = p.close();
			if (rc == 0)
				push(done, dev);
		}
	}
	return done;
}

export function set_laser(enable, confirm_eye_safety) {
	let want = to_bool(enable);
	let confirmed = to_bool(confirm_eye_safety);

	if (want && !confirmed) {
		log_event('laser_tx_denied', 'confirm_eye_safety=true required', 'warn', 'laser');
		return {
			ok: false,
			blocked: true,
			requested: true,
			laser_tx_enabled: false,
			tx_block_reason: 'unconfirmed',
			error: 'Eye-safety confirmation required (confirm_eye_safety=true) before enabling laser TX'
		};
	}

	let allow_path = SYS_PON + '/laser_tx_allow';
	if (!is_dir(SYS_PON) || !fs.stat(allow_path)) {
		return {
			ok: false,
			blocked: true,
			requested: want,
			laser_tx_enabled: false,
			tx_block_reason: 'driver_unavailable',
			error: 'bcm6856_pon kernel driver or laser_tx_allow sysfs unavailable'
		};
	}

	let cur = uci.cursor();
	let wr_ok = write_str(allow_path, want ? '1' : '0');
	let wr_err = wr_ok ? null : (fs.error() || 'EPERM');
	let st = status();

	if (want && (!wr_ok || !st.laser_tx_allow)) {
		cur.set('pon', 'pon', 'laser_tx_enable', '0');
		cur.commit('pon');
		let reason = st.tx_block_reason || 'tdma_not_ready';
		log_event('laser_tx_blocked', sprintf('reason=%s err=%s', reason, wr_err || 'blocked'), 'warn', 'laser');
		sync_leds(null);
		return {
			ok: false,
			blocked: true,
			requested: true,
			laser_tx_enabled: false,
			laser_tx_allow: false,
			tx_block_reason: reason,
			error: sprintf('Kernel eye-safety interlock refused laser TX (%s)', reason)
		};
	}

	cur.set('pon', 'pon', 'laser_tx_enable', want ? '1' : '0');
	cur.commit('pon');
	log_event('laser_tx_changed', want ? 'enabled (eye-safety confirmed)' : 'disabled', 'info', 'laser');
	sync_leds(null);
	return {
		ok: true,
		blocked: false,
		requested: want,
		laser_tx_allow: st.laser_tx_allow,
		laser_tx_enabled: st.laser_tx_enabled,
		tx_block_reason: st.tx_block_reason
	};
};

export function apply_config(opts) {
	opts = opts || {};
	let no_laser = to_bool(opts.no_laser);
	let cfg = read_uci_pon();
	let drv = is_dir(SYS_PON);
	let applied = {};
	let warnings = [];
	let en = to_bool(cfg.enabled) ? '1' : '0';
	let allow_path = SYS_PON + '/laser_tx_allow';
	let current_mode = drv ? trim(read_str(SYS_PON + '/mode') || '') : '';

	/* Step 1: Force laser_tx_allow = 0 BEFORE changing identity/credentials/mode */
	if (drv && fs.stat(allow_path)) {
		write_str(allow_path, '0');
		applied.laser_tx_allow = '0';
	}

	/* Step 2: Push UCI parameters to kernel sysfs (allowing empty clears for optional fields) */
	if (drv) {
		let en_wr = write_sysfs_if_present('enabled', en);
		if (en_wr === true)
			applied.enabled = en;
		else if (en_wr === null && write_sysfs_if_present('enable', en) === true)
			applied.enable = en;

		let target_mode = lc(cfg.mode || 'auto');
		let fac_caps = factory_identity(cfg);
		let sup_modes = (fac_caps && type(fac_caps.supported_modes) == 'array') ? fac_caps.supported_modes : null;
		if (target_mode != 'off' && sup_modes && index(sup_modes, target_mode) == -1) {
			push(warnings, sprintf('Configured mode "%s" is unsupported by optical transceiver (%s); falling back to auto',
				target_mode, fac_caps.optical_wavelength || 'unknown'));
			target_mode = 'auto';
		}
		if (current_mode == target_mode) {
			applied.mode = target_mode;
			applied.mode_unchanged = true;
		} else if (write_sysfs_if_present('mode', target_mode) === true)
			applied.mode = target_mode;
		else if (fs.access(SYS_PON + '/mode', 'w'))
			push(warnings, 'Failed to apply PON mode to kernel sysfs: ' + target_mode);

		let mac_wr = write_sysfs_if_present('epon_mac', cfg.onu_mac);
		if (mac_wr === true || (mac_wr === null && write_sysfs_if_present('onu_mac', cfg.onu_mac) === true))
			applied.epon_mac = cfg.onu_mac;

		for (let opt in [ 'serial_number', 'ploam_password', 'registration_id',
				  'loid', 'loid_password', 'omcc_version',
				  'vendor_id', 'equipment_id', 'oam_model', 'llid_count' ]) {
			let val = cfg[opt];
			/* The factory SN can be valid for this board but not writable as GPON hex. */
			let sn_unchanged = opt == 'serial_number' && val != '' &&
				val === read_str(SYS_PON + '/serial_number');
			let wr = sn_unchanged ? true : write_sysfs_if_present(opt, val);
			if (wr === false && opt == 'omcc_version' && val == '')
				wr = write_sysfs_if_present(opt, BOARD_DEFAULTS.omcc_version);
			if (wr === true) {
				if (is_secret_key(opt))
					applied[opt] = val != '' ? '[REDACTED]' : '';
				else
					applied[opt] = val;
			} else if (wr === false) {
				push(warnings, 'Kernel rejected sysfs write for ' + opt);
			}
		}

		if (en == '0') {
			if (write_sysfs_if_present('service_ready', '0') === true)
				applied.service_ready = '0';
		} else if (to_bool(cfg.force_service_ready)) {
			if (write_sysfs_if_present('service_ready', '1') === true)
				applied.service_ready = '1';
		}
	} else {
		push(warnings, 'bcm6856_pon kernel driver not loaded; only userspace state synced');
	}

	/* Step 3: Reload bcm6856-omcid (SIGHUP) so daemon has fresh credentials/profile BEFORE laser turns on */
	let omci_reloaded = reload_omcid();
	let tdma_ready = true;
	if (!no_laser && cfg.laser_tx_enable == '1' && en == '1')
		tdma_ready = wait_for_tdma_ready();

	/* Step 4: Only AFTER daemon reload, permit laser_tx_allow=1 if explicitly armed in UCI */
	if (drv && fs.stat(allow_path)) {
		if (!no_laser && cfg.laser_tx_enable == '1' && en == '1') {
			let wr = false;
			if (tdma_ready)
				wr = write_str(allow_path, '1');
			let st = status();
			if (!wr || !st.laser_tx_allow) {
				/* Do NOT overwrite UCI laser_tx_enable='0' on boot LOS/TDMA defer */
				let reason = st.tx_block_reason || 'tdma_not_ready';
				push(warnings, 'Laser TX deferred by kernel interlock: ' + reason);
				applied.laser_tx_allow = '0';
			} else {
				applied.laser_tx_allow = '1';
			}
		} else {
			write_str(allow_path, '0');
			applied.laser_tx_allow = '0';
		}
	}

	/* Step 5: Disable rx-gro-list on PON/WAN/IPTV netdevs when configured (best-effort, never fatal) */
	if (to_bool(cfg.disable_fraglist_gro)) {
		let gro_devs = apply_fraglist_gro_off();
		if (length(gro_devs) > 0)
			applied.fraglist_gro_off = gro_devs;
	}

	/* Step 6: Log event and sync front-panel LEDs */
	log_event('config_applied', sprintf('mode=%s profile=%s enabled=%s laser_cfg=%s no_laser=%s',
		cfg.mode, cfg.olt_profile, cfg.enabled, cfg.laser_tx_enable, no_laser ? '1' : '0'), 'info', 'pon-ctl');
	let leds = sync_leds(null);

	return {
		ok: true,
		driver_loaded: drv,
		no_laser,
		applied,
		warnings,
		leds,
		omci_reloaded
	};
};

export function diagnose() {
	let st = status();
	let opt = st.optical || {};
	let serdes = st.serdes || {};
	let omci = st.omci || {};
	let oam = (type(omci.oam) == 'object') ? omci.oam : {};
	let es = (type(omci.enhanced_security) == 'object') ? omci.enhanced_security : {};
	let ploam = st.ploam || {};
	let cfg = st.config || {};

	let eff_mode = lc((st.active_mode && st.active_mode != 'none') ? st.active_mode : (st.mode || 'auto'));
	let onu_st_up = uc(st.onu_state || 'O1');
	let is_epon = !!match(eff_mode, /^epon/) || onu_st_up == 'E1' || onu_st_up == 'E2' || onu_st_up == 'E3';

	/* L0: Optical / BOSA */
	let l0_status = 'PASS';
	let l0_code = 'optical_ok';
	let l0_hint = 'Optical signal, BOSA calibration, and SFF-8472 DDM levels are healthy.';
	if (!st.driver_loaded) {
		l0_status = 'FAIL';
		l0_code = 'driver_unavailable';
		l0_hint = 'Kernel driver bcm6856_pon is not loaded.';
	} else if (!st.bob_present) {
		l0_status = 'FAIL';
		l0_code = 'bob_not_present';
		l0_hint = (st.trx_type == 'sfp_sff8472')
			? 'PON optical transceiver module not detected (MOD_DEF0 / I2C).'
			: sprintf('%s optical transceiver not detected on I2C.', (opt && opt.model) || 'BOSA');
	} else if (st.bob_calibrated === false) {
		l0_status = 'FAIL';
		l0_code = 'bob_not_calibrated';
		l0_hint = 'BOSA factory calibration missing or CRC32 invalid; optical TX locked for safety.';
	} else if (st.rogue_alarm) {
		l0_status = 'FAIL';
		l0_code = 'rogue_onu';
		l0_hint = 'Hardware anti-rogue-ONU alarm triggered; optical TX forced OFF.';
	} else if (st.tx_fault) {
		l0_status = 'FAIL';
		l0_code = 'tx_fault';
		l0_hint = 'Optical transceiver latched TX Fault.';
	} else if (st.los) {
		l0_status = 'FAIL';
		l0_code = 'los_dark_fiber';
		l0_hint = 'No downstream optical signal (RX LOS=1). Check SC/APC fiber and OLT port.';
	} else if (opt.rx_power_dbm != null && (opt.rx_power_dbm < -27.0 || opt.rx_power_dbm > -8.0)) {
		l0_status = 'WARN';
		l0_code = 'rx_power_marginal';
		l0_hint = sprintf('RX optical power %.2f dBm is outside recommended -27..-8 dBm window.', opt.rx_power_dbm);
	} else if (opt.temperature_c != null && (opt.temperature_c > 75.0 || opt.temperature_c < -10.0)) {
		l0_status = 'WARN';
		l0_code = 'temp_marginal';
		l0_hint = sprintf('Transceiver temperature %.1f C is outside nominal range.', opt.temperature_c);
	} else if (type(opt.alarms) == 'array' && length(opt.alarms) > 0) {
		l0_status = 'WARN';
		l0_code = 'ddm_alarm_flags';
		l0_hint = 'Active SFF-8472 alarm flags: ' + join(', ', opt.alarms);
	}
	let l0 = {
		layer: 'L0',
		name: 'Optical / BOSA',
		status: l0_status,
		code: l0_code,
		hint: l0_hint,
		metrics: {
			bob_present: st.bob_present,
			bob_calibrated: st.bob_calibrated,
			los: st.los,
			tx_fault: st.tx_fault,
			rogue_alarm: st.rogue_alarm,
			rx_power_dbm: opt.rx_power_dbm,
			temp_c: opt.temperature_c
		}
	};

	/* L1: SerDes / PHY */
	let rescal_done = serdes.rescal_done != null ? to_bool(serdes.rescal_done) :
		(serdes.rescal != null ? true : null);
	let pmi_ok = serdes.pmi_ok != null ? to_bool(serdes.pmi_ok) :
		(type(serdes.pmi) == 'object' ? to_bool(serdes.pmi.ready) : null);
	let pll_lock = serdes.serdes_pll_lock != null ? to_bool(serdes.serdes_pll_lock) :
		(serdes.pll_lock != null ? to_bool(serdes.pll_lock) : null);
	let rx_clk = serdes.rx_clk_valid != null ? to_bool(serdes.rx_clk_valid) : null;
	let tx_clk = serdes.tx_clk_valid != null ? to_bool(serdes.tx_clk_valid) : null;

	let l1_status = 'PASS';
	let l1_code = 'serdes_ok';
	let l1_hint = sprintf('WAN SerDes locked (active_mode=%s, tx_hw_cap=%s).', st.active_mode, st.tx_hw_cap);
	let sup_modes = type(st.supported_modes) == 'array' ? st.supported_modes : [ 'auto', 'xgpon', 'epon-d10g' ];
	let cfg_mode_lc = lc(cfg.mode || st.mode || 'auto');
	if ((cfg_mode_lc == 'xgspon' || lc(st.mode) == 'xgspon') && index(sup_modes, 'xgspon') == -1) {
		l1_status = 'FAIL';
		l1_code = 'xgspon_unsupported_hw';
		l1_hint = 'XGS-PON (10G/10G) is unsupported by installed optical transceiver / SoC (max 2.5G upstream burst TX).';
	} else if (cfg_mode_lc != 'off' && index(sup_modes, cfg_mode_lc) == -1) {
		l1_status = 'FAIL';
		l1_code = 'mode_unsupported_by_optics';
		l1_hint = sprintf('Configured mode "%s" is unsupported by installed optics (%s; supported: %s).',
			cfg_mode_lc, st.optical_wavelength || 'unknown', join(', ', sup_modes));
	} else if (rescal_done === false) {
		l1_status = 'FAIL';
		l1_code = 'rescal_pending';
		l1_hint = 'WAN_TOP SerDes RESCAL calibration has not completed.';
	} else if (pmi_ok === false) {
		l1_status = 'FAIL';
		l1_code = 'pmi_fault';
		l1_hint = 'WAN SerDes PMI bus read failed.';
	} else if (pll_lock === false) {
		l1_status = 'FAIL';
		l1_code = 'serdes_pll_unlocked';
		l1_hint = 'WAN SerDes PLL is unlocked (verify line protocol matches OLT).';
	} else if (rx_clk === false) {
		l1_status = 'WARN';
		l1_code = 'rx_clk_invalid';
		l1_hint = 'WAN SerDes RX recovered clock is not valid.';
	} else if (tx_clk === false) {
		l1_status = 'WARN';
		l1_code = 'tx_clk_invalid';
		l1_hint = 'WAN SerDes TX clock is not valid.';
	} else if (!st.active_mode || st.active_mode == 'none') {
		l1_status = 'WARN';
		l1_code = 'active_mode_none';
		l1_hint = 'Active PON PHY mode has not locked onto downstream framing yet.';
	} else if ((st.optical_class == '10g_asym_1577_1270' || st.optical_class == '10g_sym_1577_1270') && (eff_mode == 'gpon' || eff_mode == 'epon')) {
		l1_status = 'WARN';
		l1_code = 'wavelength_limited';
		l1_hint = 'Legacy 1490/1310 nm mode selected on 1577/1270 nm 10G PON optics.';
	}
	let l1 = {
		layer: 'L1',
		name: 'SerDes / PHY',
		status: l1_status,
		code: l1_code,
		hint: l1_hint,
		metrics: {
			rescal_done,
			pmi_ok,
			serdes_pll_lock: pll_lock,
			rx_clk_valid: rx_clk,
			tx_clk_valid: tx_clk,
			active_mode: st.active_mode,
			tx_hw_cap: st.tx_hw_cap
		}
	};

	/* L2: PON MAC / PLOAM / MPCP */
	let l2_status = 'PASS';
	let l2_code = 'mac_registered';
	let llid_mask_str = (st.mac && st.mac.llid_registered_mask) ? ('' + st.mac.llid_registered_mask) : '0x00000000';
	let epon_st_name = (st.kernel_status && st.kernel_status.state_name) ? st.kernel_status.state_name :
		(onu_st_up == 'E3' ? 'Registered' : (onu_st_up == 'E2' ? 'Registering' : 'Wait_Discovery'));
	let l2_hint = is_epon
		? sprintf('EPON MAC registered (MPCP Registered, LLID mask=%s, laser TX active).', llid_mask_str)
		: sprintf('PON MAC registered (%s, ONU-ID=%s, laser TX active).',
			st.onu_state, st.onu_id != null ? ('' + st.onu_id) : '--');
	let tx_ok_reason = (st.tx_block_reason == 'ok' || st.tx_block_reason == 'armed_ok' || st.tx_block_reason == 'none');
	if (!st.enabled) {
		l2_status = 'FAIL';
		l2_code = 'pon_disabled';
		l2_hint = 'Optical PON is administratively disabled in UCI configuration.';
	} else if (!is_epon && (st.o7_emergency_stop || onu_st_up == 'O7')) {
		l2_status = 'FAIL';
		l2_code = 'o7_emergency_stop';
		l2_hint = 'OLT placed ONU into O7 Emergency Stop (Disable_SN). Verify SN, Vendor ID, and OLT authorization.';
	} else if (!st.laser_tx_allow) {
		l2_status = 'FAIL';
		l2_code = 'laser_tx_locked_off';
		l2_hint = 'Laser TX is locked OFF (eye-safety default). Arm TX on Status page once fiber is connected.';
	} else if (!st.laser_tx_enabled && !tx_ok_reason) {
		l2_status = 'FAIL';
		l2_code = st.tx_block_reason;
		l2_hint = 'Laser TX blocked by kernel safety interlock: ' + st.tx_block_reason;
	} else if (!(st.link_up || st.registered || onu_st_up == 'O5' || onu_st_up == 'E3')) {
		l2_status = 'FAIL';
		l2_code = 'mac_not_registered';
		l2_hint = is_epon
			? sprintf('EPON MAC unregistered (%s; awaiting MPCP Discovery/Gate from OLT).', epon_st_name)
			: sprintf('PON MAC in state %s (awaiting O5; deactivate_reason=%s).',
				st.onu_state, st.ploam_deactivate_reason || 'none');
	} else if (!st.tdma_ready) {
		l2_status = 'WARN';
		l2_code = 'tdma_not_ready';
		l2_hint = 'TDMA upstream grant timing is not ready.';
	} else if (is_epon && ((ploam.mpcp_dereg_cnt || 0) > 0 || (ploam.mpcp_timeout_streak || 0) > 0)) {
		l2_status = 'WARN';
		l2_code = 'mpcp_dereg_observed';
		l2_hint = sprintf('EPON MPCP deregistrations=%d, timeout_streak=%d.',
			ploam.mpcp_dereg_cnt || 0, ploam.mpcp_timeout_streak || 0);
	} else if (!is_epon && st.ploam_deactivate_reason && st.ploam_deactivate_reason != 'none' && st.ploam_deactivate_reason != '0x0000') {
		l2_status = 'WARN';
		l2_code = 'ploam_deactivated_recently';
		l2_hint = 'Recent PLOAM deactivation recorded: ' + st.ploam_deactivate_reason;
	}
	let l2 = {
		layer: 'L2',
		name: is_epon ? 'EPON MAC / MPCP' : 'PON MAC / PLOAM',
		status: l2_status,
		code: l2_code,
		hint: l2_hint,
		metrics: is_epon ? {
			mpcp_state: epon_st_name,
			llid_registered_mask: llid_mask_str,
			tdma_ready: st.tdma_ready,
			laser_tx_enabled: st.laser_tx_enabled,
			tx_block_reason: st.tx_block_reason
		} : {
			onu_state: st.onu_state,
			onu_id: st.onu_id,
			o7_emergency_stop: st.o7_emergency_stop,
			ploam_deactivate_reason: st.ploam_deactivate_reason,
			tdma_ready: st.tdma_ready,
			laser_tx_enabled: st.laser_tx_enabled,
			tx_block_reason: st.tx_block_reason
		}
	};

	/* L3: Protocol Control (OMCI / CTC OAM) */
	let l3_status = 'PASS';
	let l3_code = 'protocol_ok';
	let l3_hint = is_epon
		? sprintf('EPON OAM ready (discovery=%s, auth=%s).', oam.discovery_state || 'idle', oam.auth_state || 'idle')
		: sprintf('OMCI active (framing=%s, ME=%d, LOID=%s, ME332=%s).',
			omci.omci_framing || 'baseline_0x0a', omci.me_count || 0,
			omci.loid_auth_state || 'idle', es.state || 'idle');

	let omci_fail = '' + (omci.last_auth_failure || '');
	let oam_fail = '' + (oam.last_auth_failure || '');
	if (!omci.running) {
		l3_status = 'FAIL';
		l3_code = 'omcid_not_running';
		l3_hint = 'bcm6856-omcid protocol daemon is not running.';
	} else if (is_epon && oam_fail != '' && oam_fail != 'none') {
		l3_status = 'FAIL';
		l3_code = 'oam_auth_failed';
		l3_hint = 'EPON OAM authentication failure: ' + oam_fail;
	} else if (!is_epon && omci_fail != '' && omci_fail != 'none') {
		l3_status = 'FAIL';
		l3_code = 'omci_auth_failed';
		l3_hint = 'OMCI authentication failure: ' + omci_fail;
	} else if (!is_epon && match(lc('' + (omci.loid_auth_state || '')), /fail|reject|conflict|invalid|error/)) {
		l3_status = 'FAIL';
		l3_code = 'loid_auth_rejected';
		l3_hint = 'OLT rejected LOID authentication: ' + omci.loid_auth_state;
	} else if (!is_epon && match(lc('' + (es.state || '')), /fail|reject|error/)) {
		l3_status = 'FAIL';
		l3_code = 'me332_auth_failed';
		l3_hint = 'OMCI ME 332 enhanced security mutual authentication failed.';
	} else if (is_epon && match(lc('' + (oam.auth_state || '')), /fail|reject|error/)) {
		l3_status = 'FAIL';
		l3_code = 'oam_auth_rejected';
		l3_hint = 'EPON CTC OAM authentication rejected: ' + oam.auth_state;
	} else if (!is_epon && (omci.crc_errors || 0) > 0) {
		l3_status = 'WARN';
		l3_code = 'omci_crc_errors';
		l3_hint = sprintf('OMCI CRC32 errors detected (%d frames dropped).', omci.crc_errors);
	} else if (is_epon && !match(lc('' + (oam.discovery_state || '')), /^(complete|send_any|ctc_ready|authenticated|operational)$/)) {
		l3_status = 'WARN';
		l3_code = 'oam_discovery_pending';
		l3_hint = 'EPON OAM discovery in progress: ' + (oam.discovery_state || 'idle');
	} else if (!is_epon && (omci.rx_frames || 0) == 0) {
		l3_status = 'WARN';
		l3_code = 'omci_no_rx';
		l3_hint = 'No OMCI frames received from OLT yet.';
	}
	let l3 = {
		layer: 'L3',
		name: is_epon ? 'Protocol Control (EPON OAM)' : 'Protocol Control (OMCI)',
		status: l3_status,
		code: l3_code,
		hint: l3_hint,
		metrics: {
			omci_running: omci.running,
			omci_framing: omci.omci_framing,
			enhanced_security_state: es.state || 'idle',
			enhanced_security_algo: es.algo || 'none',
			loid_auth_state: omci.loid_auth_state || 'idle',
			last_auth_failure: is_epon ? oam_fail : omci_fail,
			oam_discovery_state: oam.discovery_state || 'idle',
			oam_auth_state: oam.auth_state || 'idle',
			me_count: omci.me_count || 0,
			crc_errors: omci.crc_errors || 0
		}
	};

	/* L4: Data-Path (T-CONT / GEM / VLAN / Service) */
	let mcast_cnt = type(omci.mcast_vlans) == 'array' ? length(omci.mcast_vlans) : 0;
	let alloc_cnt = omci.alloc_count || 0;
	let gem_cnt = omci.gem_count || 0;
	let ext_vlan_cnt = omci.ext_vlan_rules || 0;
	let oam_vlan_cnt = oam.vlan_count || 0;

	let l4_status = 'PASS';
	let l4_code = 'datapath_ok';
	let l4_hint = is_epon
		? sprintf('EPON data-path ready (OAM VLAN=%d, Mcast=%d).', oam_vlan_cnt, mcast_cnt)
		: sprintf('Service data-path ready (T-CONT=%d, GEM=%d, ExtVLAN=%d, Mcast=%d).',
			alloc_cnt, gem_cnt, ext_vlan_cnt, mcast_cnt);
	if (!st.service_ready && (is_epon ? (oam_vlan_cnt == 0) : (gem_cnt == 0))) {
		l4_status = 'FAIL';
		l4_code = 'datapath_unprovisioned';
		l4_hint = is_epon
			? 'OLT has not provisioned EPON OAM VLAN service rules yet (service_ready=0).'
			: 'OLT has not provisioned GEM/T-CONT or OMCI VLAN service rules yet (service_ready=0).';
	} else if (!st.service_ready) {
		l4_status = 'WARN';
		l4_code = 'service_not_ready';
		l4_hint = 'Partial service entities present, waiting for service_ready=1.';
	} else if (!is_epon && (st.deferred_alloc_count || 0) > 0) {
		l4_status = 'WARN';
		l4_code = 'deferred_allocs_pending';
		l4_hint = sprintf('%d deferred Alloc-ID(s) waiting for O5 activation.', st.deferred_alloc_count);
	} else if (!to_bool(cfg.disable_fraglist_gro)) {
		l4_status = 'WARN';
		l4_code = 'fraglist_gro_enabled';
		l4_hint = 'disable_fraglist_gro is disabled; enable it to avoid IPTV multicast packet loss.';
	}
	let l4 = {
		layer: 'L4',
		name: is_epon ? 'Data-Path (LLID / VLAN)' : 'Data-Path (T-CONT / GEM / VLAN)',
		status: l4_status,
		code: l4_code,
		hint: l4_hint,
		metrics: {
			service_ready: st.service_ready,
			alloc_count: alloc_cnt,
			gem_count: gem_cnt,
			ext_vlan_rules: ext_vlan_cnt,
			oam_vlan_count: oam_vlan_cnt,
			mcast_vlans: omci.mcast_vlans || [],
			deferred_alloc_count: st.deferred_alloc_count || 0,
			disable_fraglist_gro: to_bool(cfg.disable_fraglist_gro)
		}
	};

	let layers = [ l0, l1, l2, l3, l4 ];
	let verdict_layer = 'OK';
	let verdict_status = 'PASS';
	let verdict_code = 'all_layers_ok';
	let summary = 'All L0-L4 PON layers passed.';

	for (let lay in layers) {
		if (lay.status == 'FAIL') {
			verdict_layer = lay.layer;
			verdict_status = 'FAIL';
			verdict_code = lay.code;
			summary = lay.hint;
			break;
		}
	}
	if (verdict_status == 'PASS') {
		for (let lay in layers) {
			if (lay.status == 'WARN') {
				verdict_layer = lay.layer;
				verdict_status = 'WARN';
				verdict_code = lay.code;
				summary = lay.hint;
				break;
			}
		}
	}

	return {
		ok: true,
		verdict_layer,
		verdict_status,
		verdict_code,
		summary,
		layers,
		queried_at: time()
	};
};

export function mib_dump() {
	let omci = omci_status();
	let prev_st = fs.stat(MIB_DUMP_PATH);
	let prev_mtime = prev_st ? (prev_st.mtime || 0) : 0;

	if (omci.running && omci.pid) {
		system([ 'kill', '-USR2', '' + omci.pid ]);
		for (let i = 0; i < 8; i++) {
			sleep(50);
			let cur_st = fs.stat(MIB_DUMP_PATH);
			if (cur_st && cur_st.size > 0 && ((cur_st.mtime || 0) > prev_mtime || i >= 2))
				break;
		}
	}

	let raw = fs.readfile(MIB_DUMP_PATH);
	if (!raw) {
		return {
			ok: false,
			path: MIB_DUMP_PATH,
			daemon_running: !!omci.running,
			error: omci.running
				? 'Timed out waiting for bcm6856-omcid SIGUSR2 MIB dump'
				: 'bcm6856-omcid is not running and no cached MIB dump exists'
		};
	}

	let parsed = null;
	try { parsed = json(raw); } catch (e) { parsed = null; }
	if (type(parsed) != 'object') {
		return {
			ok: false,
			path: MIB_DUMP_PATH,
			error: 'MIB dump file is not valid JSON'
		};
	}

	let st_file = fs.stat(MIB_DUMP_PATH);
	return {
		ok: true,
		path: MIB_DUMP_PATH,
		generated_at: st_file ? (st_file.mtime || time()) : time(),
		dump: redact_deep(parsed)
	};
};

export function redacted_snapshot() {
	let st = status();
	return redact_deep({
		ok: true,
		generated_at: time(),
		status: st,
		events: get_events().events
	});
};

export function collect_bundle(outpath) {
	let target = (outpath && trim('' + outpath) != '') ? trim('' + outpath) : SUPPORT_BUNDLE_PATH;
	if (target == SUPPORT_BUNDLE_PATH || index(target, RUN_DIR + '/') == 0) {
		if (!ensure_dir_mode(RUN_DIR, 0700)) {
			return {
				ok: false,
				path: target,
				error: 'Failed to prepare root-owned directory: ' + RUN_DIR
			};
		}
	}
	let bundle = redact_deep({
		schema: 'bcm6856-pon-support-bundle/v2',
		generated_at: time(),
		diagnose: diagnose(),
		snapshot: redacted_snapshot(),
		datapath: datapath(),
		mib_dump: mib_dump()
	});

	let data = sprintf('%J\n', bundle);
	let tmp = target + '.tmp.' + my_pid();
	let fd = fs.open(tmp, 'w', 384);
	if (!fd) {
		return {
			ok: false,
			path: target,
			error: 'Failed to open output file: ' + (fs.error() || 'EACCES')
		};
	}
	let nw = fd.write(data);
	fd.close();
	fs.chmod(tmp, 384);

	if (nw != length(data)) {
		fs.unlink(tmp);
		return {
			ok: false,
			path: target,
			error: 'Short write creating support bundle'
		};
	}

	if (!fs.rename(tmp, target)) {
		fs.unlink(tmp);
		return {
			ok: false,
			path: target,
			error: 'Failed to move support bundle into place: ' + (fs.error() || 'EIO')
		};
	}
	fs.chmod(target, 384);
	log_event('support_bundle_collected', sprintf('path=%s bytes=%d', target, length(data)), 'info', 'pon-ctl');
	return {
		ok: true,
		path: target,
		bytes: length(data),
		generated_at: bundle.generated_at
	};
};

function push_omci_subcheck(checks, name, category, sub) {
	if (sub == null)
		return;
	if (type(sub) == 'bool') {
		push(checks, {
			name,
			category,
			passed: sub,
			status: sub ? 'pass' : 'fail',
			detail: sub ? 'PASS' : 'FAIL'
		});
		return;
	}
	if (type(sub) == 'object') {
		let skipped = !!sub.skipped;
		let passed = skipped ? null : !!(sub.passed ?? sub.ok);
		let parts = [];
		for (let k, v in sub) {
			if (k == 'passed' || k == 'ok' || k == 'skipped')
				continue;
			if (type(v) != 'object' && type(v) != 'array')
				push(parts, sprintf('%s=%s', k, v));
		}
		push(checks, {
			name,
			category,
			passed,
			status: skipped ? 'skip' : (passed ? 'pass' : 'fail'),
			detail: length(parts) ? join(' ', parts) : (skipped ? 'skipped' : (passed ? 'PASS' : 'FAIL'))
		});
	}
}

export function run_hw_selftest(mode) {
	let target = (mode != null && trim('' + mode) != '') ? lc(trim('' + mode)) : 'run';
	if (target == 'xgs-pon')
		target = 'xgspon';
	if (target == 'xgspon') {
		let cur_st = status();
		let sup = (cur_st && type(cur_st.supported_modes) == 'array') ? cur_st.supported_modes : [];
		if (index(sup, 'xgspon') == -1) {
			return {
				ok: false,
				passed: false,
				executed: false,
				mode: target,
				result: 'FAIL',
				detail: sprintf('XGS-PON (10G/10G) is hardware-blocked on %s (2.5G upstream max)',
					(cur_st && cur_st.optical && cur_st.optical.model) || 'installed optical transceiver'),
				error: 'XGS-PON is unsupported by board optics',
				timestamp: time()
			};
		}
	}
	if (!match(target, /^(1|run|xgspon|xgpon|gpon|epon-d10g|epon)$/)) {
		return {
			ok: false,
			passed: false,
			executed: false,
			mode: target,
			result: 'FAIL',
			detail: 'Invalid hardware selftest mode (expected run|xgspon|xgpon|gpon|epon-d10g|epon)',
			error: 'Invalid mode',
			timestamp: time()
		};
	}

	let drv = is_dir(SYS_PON);
	let path = SYS_PON + '/hw_selftest';
	if (!drv || !fs.stat(path)) {
		return {
			ok: false,
			passed: false,
			executed: false,
			mode: target,
			result: 'SKIP',
			detail: 'bcm6856_pon /sys/kernel/bcm6856_pon/hw_selftest unavailable',
			error: 'Kernel hardware selftest sysfs node unavailable',
			timestamp: time()
		};
	}

	let wr_ok = write_str(path, target);
	let wr_err = wr_ok ? null : (fs.error() || 'EIO');
	let raw = read_str(path);
	let kv = parse_kv(raw);
	let st = status();
	let res_str = '' + (kv.result || (st.hw_selftest && st.hw_selftest.result) || (wr_ok ? 'PASS' : 'FAIL'));
	let passed = wr_ok && uc(res_str) == 'PASS';
	let detail = '' + (kv.detail || (st.mac && st.mac.last_hw_lpbk_detail) || wr_err || '');
	let laser_on = kv.laser_tx_enabled != null ? to_bool(kv.laser_tx_enabled) : !!st.laser_tx_enabled;

	log_event('hw_selftest', sprintf('mode=%s result=%s laser_off=%s detail=%s',
		target, passed ? 'PASS' : 'FAIL', laser_on ? '0' : '1', detail),
		passed ? 'info' : 'warn', 'pon-ctl');

	return {
		ok: passed,
		passed,
		executed: true,
		mode: target,
		result: passed ? 'PASS' : 'FAIL',
		detail,
		hw_mode: '' + (kv.hw_mode || (st.mac && st.mac.hw_mode) || 'none'),
		mac_regs_safe: kv.mac_regs_safe != null ? to_bool(kv.mac_regs_safe) : !!(st.mac && st.mac.mac_regs_safe),
		laser_tx_enabled: laser_on,
		serdes: st.serdes,
		mac: st.mac,
		mac_counters: st.mac_counters,
		pon0: st.pon0,
		raw,
		error: passed ? null : (wr_err || detail || 'Hardware selftest failed'),
		timestamp: time()
	};
};

export function run_selftest(opts) {
	if (type(opts) == 'object' && to_bool(opts.hw_only))
		return run_hw_selftest(opts.mode);

	let checks = [];
	let drv = is_dir(SYS_PON);
	let k_raw = drv ? read_str(SYS_PON + '/selftest') : null;
	let k_passed = k_raw != null && (!!match(k_raw, /\bPASS\b/) && !match(k_raw, /\bFAIL\b/));
	let k_res = {
		available: k_raw != null,
		passed: k_passed,
		skipped: k_raw == null,
		output: k_raw || 'bcm6856_pon kernel sysfs selftest unavailable'
	};

	let k_parsed_any = false;
	if (k_raw != null) {
		for (let raw_line in split(k_raw, /[\r\n]+/)) {
			let line = trim(raw_line);
			if (!line)
				continue;
			let m = match(line, /^([^:=]+)[:=]\s*(PASS|FAIL|SKIP|WARN)\b(.*)$/i);
			if (m) {
				k_parsed_any = true;
				let st_lc = lc(m[2]);
				push(checks, {
					name: trim(m[1]),
					category: 'kernel',
					passed: st_lc == 'pass' ? true : (st_lc == 'fail' ? false : null),
					status: st_lc,
					detail: trim(m[3]) || uc(m[2])
				});
			}
		}
	}
	if (!k_parsed_any) {
		push(checks, {
			name: 'Kernel Hardware & SerDes Self-Test',
			category: 'kernel',
			passed: k_res.skipped ? null : k_res.passed,
			status: k_res.skipped ? 'skip' : (k_res.passed ? 'pass' : 'fail'),
			detail: k_res.output
		});
	}

	let omci_res = { available: false, passed: false, error: 'bcm6856-omcid binary not found' };
	if (fs.access(OMCID_BIN, 'x')) {
		let p = fs.popen(OMCID_BIN + ' --selftest 2>&1', 'r');
		if (p) {
			let out = p.read('all') || '';
			let rc = p.close();
			let parsed = null;
			try { parsed = json(out); } catch (e) { parsed = null; }
			if (type(parsed) == 'object') {
				omci_res = parsed;
				omci_res.available = true;
				omci_res.exit_code = rc;
			} else {
				omci_res = { available: true, passed: rc == 0, exit_code: rc, raw: trim(out) };
			}
		}
	}

	let added_omci_sub = false;
	if (omci_res.crypto != null) {
		push_omci_subcheck(checks, 'Pure-C Crypto Vectors (AES-CMAC / HMAC-SHA-256 / MD5 / CRC32)', 'crypto', omci_res.crypto);
		added_omci_sub = true;
	}
	if (omci_res.mock_olt != null) {
		push_omci_subcheck(checks, 'OMCI Mock OLT Protocol Suite (G.988 Baseline)', 'omci', omci_res.mock_olt);
		added_omci_sub = true;
	}
	if (omci_res.extended_omci != null) {
		push_omci_subcheck(checks, 'Extended OMCI (0x0B) Framing & Get/GetNext Suite', 'omci', omci_res.extended_omci);
		added_omci_sub = true;
	}
	if (omci_res.me332_security != null) {
		push_omci_subcheck(checks, 'OMCI ME 332 Enhanced Security (ITU-16 / ZTE-17 / Dual-Algo)', 'omci', omci_res.me332_security);
		added_omci_sub = true;
	}
	if (omci_res.epon_oam != null) {
		push_omci_subcheck(checks, 'EPON IEEE 802.3ah / CTC 3.0 / Huawei 0xE7 OAM Suite', 'oam', omci_res.epon_oam);
		added_omci_sub = true;
	}
	if (omci_res.kernel_loopback != null) {
		push_omci_subcheck(checks, 'OMCI /dev/bcm6856_omci Kernel Loopback', 'omci', omci_res.kernel_loopback);
		added_omci_sub = true;
	}
	if (omci_res.oam_loopback != null) {
		push_omci_subcheck(checks, 'EPON /dev/bcm6856_oam Kernel Loopback', 'oam', omci_res.oam_loopback);
		added_omci_sub = true;
	}
	if (!added_omci_sub) {
		push(checks, {
			name: 'OMCI/OAM Daemon Self-Test',
			category: 'omci',
			passed: !!omci_res.passed,
			status: omci_res.passed ? 'pass' : 'fail',
			detail: omci_res.error || omci_res.raw || 'unavailable'
		});
	}

	/* Live eye-safety interlock verification: never enables laser! */
	let cfg = read_uci_pon();
	let st = status();
	let guard = set_laser(true, false);
	let guard_blocked = (guard.ok === false && guard.tx_block_reason == 'unconfirmed');
	let idle_safe = (cfg.laser_tx_enable != '1') ? !st.laser_tx_enabled : true;
	let eye_res = {
		passed: guard_blocked && idle_safe,
		unconfirmed_rejected: guard_blocked,
		idle_laser_off: idle_safe,
		laser_tx_allow: st.laser_tx_allow,
		laser_tx_enabled: st.laser_tx_enabled,
		tx_block_reason: st.tx_block_reason
	};
	let wl_str = '' + (st.optical_wavelength || '');
	let tx_wl = (index(wl_str, '1310') >= 0 && index(wl_str, '1270') >= 0) ? '1270/1310 nm' :
		((st.optical_class == '2p5g_1490_1310' || index(wl_str, '1310') >= 0) ? '1310 nm' : '1270 nm');
	push(checks, {
		name: tx_wl + ' Eye-Safety Laser Interlock',
		category: 'safety',
		passed: eye_res.passed,
		status: eye_res.passed ? 'pass' : 'fail',
		detail: sprintf('unconfirmed_rejected=%s idle_off=%s block=%s',
			guard_blocked, idle_safe, st.tx_block_reason)
	});

	let all_ok = (!k_res.available || k_res.passed) && !!(omci_res.passed ?? omci_res.ok) && eye_res.passed;
	log_event('selftest', sprintf('ok=%s kernel=%s omci=%s eye_safety=%s',
		all_ok, k_res.available ? k_res.passed : 'skip', !!(omci_res.passed ?? omci_res.ok), eye_res.passed), 'info', 'pon-ctl');

	return {
		ok: all_ok,
		passed: all_ok,
		checks,
		kernel: k_res,
		omci: omci_res,
		eye_safety: eye_res,
		timestamp: time()
	};
};
