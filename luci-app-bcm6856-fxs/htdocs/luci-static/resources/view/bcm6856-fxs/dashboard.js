// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require rpc';
'require uci';
'require poll';
'require ui';

var FXS_CSS_VER = '20261228a';
var FXS_CACHE_KEY = 'bcm6856_fxs_dash_v1';
var FXS_CACHE_WRITE_MS = 15000;
var lastCacheWriteTs = 0;

var callStatus = rpc.declare({
	object: 'luci.bcm6856-fxs',
	method: 'status',
	params: ['live_only'],
	expect: {}
});

var callSetHw = rpc.declare({
	object: 'luci.bcm6856-fxs',
	method: 'set_hw',
	params: ['ac_profile', 'highpass', 'dial_tone', 'auto_mode', 'tone', 'ring', 'ring_preset', 'state', 'tx_gain_db', 'rx_gain_db'],
	expect: {},
	reject: true
});

var callSelftest = rpc.declare({
	object: 'luci.bcm6856-fxs',
	method: 'selftest',
	expect: {},
	reject: true
});

var callH248Control = rpc.declare({
	object: 'luci.bcm6856-fxs',
	method: 'h248_control',
	params: ['action'],
	expect: {},
	reject: true
});

var callSipSave = rpc.declare({
	object: 'luci.bcm6856-fxs',
	method: 'sip_save',
	params: ['settings'],
	expect: {},
	reject: true
});

var callSipControl = rpc.declare({
	object: 'luci.bcm6856-fxs',
	method: 'sip_control',
	params: ['action'],
	expect: {},
	reject: true
});

var callGetLog = rpc.declare({
	object: 'luci.bcm6856-fxs',
	method: 'get_log',
	expect: {}
});

var callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: ['config'],
	reject: true
});

function readFxsCache() {
	try {
		if (!window.sessionStorage) return null;
		var raw = window.sessionStorage.getItem(FXS_CACHE_KEY);
		if (!raw) return null;
		var obj = JSON.parse(raw);
		if (!obj || !obj.d || (Date.now() - (obj.ts || 0)) > 300000) return null;
		return obj.d;
	} catch (e) {
		return null;
	}
}

function writeFxsCache(st, force) {
	try {
		if (!window.sessionStorage || !st) return;
		var now = Date.now();
		if (!force && lastCacheWriteTs && (now - lastCacheWriteTs) < FXS_CACHE_WRITE_MS)
			return;
		window.sessionStorage.setItem(FXS_CACHE_KEY, JSON.stringify({ ts: now, d: st }));
		lastCacheWriteTs = now;
	} catch (e) {}
}

function ensureCss() {
	var href = L.resource('bcm6856-fxs/fxs.css') + '?v=' + FXS_CSS_VER;
	var el = document.getElementById('bcm6856-fxs-css');
	if (el) {
		if (el.getAttribute('href') !== href) el.setAttribute('href', href);
		return;
	}
	document.head.appendChild(E('link', { id: 'bcm6856-fxs-css', rel: 'stylesheet', href: href }));
}

function buildGainSelect() {
	var opts = [];
	for (var db = -12; db <= 12; db += 2) {
		opts.push(E('option', { value: String(db) }, (db > 0 ? '+' : '') + db + ' dB'));
	}
	return E('select', {}, opts);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function() {
		ensureCss();
		var cached = readFxsCache();
		if (cached) {
			return Promise.all([
				Promise.resolve(cached),
				uci.load('bcm6856_h248').catch(function() { return null; }),
				Promise.resolve(true)
			]);
		}
		return Promise.all([
			callStatus(false).then(function(r) { writeFxsCache(r, true); return r; }),
			uci.load('bcm6856_h248').catch(function() { return null; }),
			Promise.resolve(false)
		]);
	},

	render: function(data) {
		ensureCss();
		var st = data[0] || {};
		var fromCache = !!(data && data[2]);
		var canWrite = L.hasViewPermission();
		var activeTab = (st.sip && st.sip.installed && st.sip.running) ? 'sip'
			: ((st.h248 && st.h248.installed && st.h248.running) ? 'h248' : 'hw');

		/* Header badges & dynamic chip description nodes */
		var badgeHw = E('span', { class: 'fx-pill' }, '-');
		var badgeHook = E('span', { class: 'fx-pill' }, '-');
		var badgeVbat = E('span', { class: 'fx-pill accent' }, 'VBAT -');
		var headerSub = E('p', { class: 'fx-sub' }, _('Native ARM64 HSSPI CS7 ISI + PCM/IUDMA SLIC management (Silicon Labs Si32192-FM1, zero-blob ROM DSP) for analog handsets and VoIP telephony'));
		var hwDesc = E('p', { class: 'fx-desc' }, _('Pure-source GPL-2.0 driver for Broadcom BCM68560_B1 PCM/NCO/ISI/IUDMA and Silicon Labs Si32192-FM1 ProSLIC (built-in ROM DSP + open-source 600Ω/CN impedance tables, zero binary blobs). Exposes /dev/fxs0 (8 kHz S16_LE PCM + ioctl) for SIP/IMS, H.248 carrier voice, and analog handsets.'));
		var diagDesc = E('p', { class: 'fx-desc' }, _('Test physical RJ11 ringing, audio tones, and bit-exact hardware PCM loopback.'));
		var diagOut = E('pre', { class: 'fx-log fx-hidden' }, '');

		var btnLoopback = E('button', {
			type: 'button',
			class: 'fx-btn primary',
			disabled: canWrite ? null : 'disabled',
			click: function() {
				diagOut.className = 'fx-log';
				diagOut.textContent = _('Running hardware PCM digital loopback self-test...');
				callSelftest().then(function(r) {
					diagOut.textContent = (r && r.output) ? r.output : _('No output');
					return refreshStatus(true);
				}).catch(function(err) {
					diagOut.textContent = String(err && err.message ? err.message : err);
				});
			}
		}, _('ISI Loopback Self-Test'));

		/* KPI value nodes */
		var kpiChip = E('div', { class: 'v' }, '-');
		var kpiChipSub = E('div', { class: 'd' }, '-');
		var kpiState = E('div', { class: 'v' }, '-');
		var kpiStateSub = E('div', { class: 'd' }, '-');
		var kpiFrames = E('div', { class: 'v' }, '-');
		var kpiFramesSub = E('div', { class: 'd' }, '-');
		var kpiVbat = E('div', { class: 'v' }, '-');
		var kpiVbatSub = E('div', { class: 'd' }, '-');
		var kpiH248 = E('div', { class: 'v' }, '-');
		var kpiH248Sub = E('div', { class: 'd' }, '-');
		var kpiCardH248 = E('div', { class: 'fx-kpi fx-hidden' }, [E('div', { class: 'k' }, _('H.248 Voice')), kpiH248, kpiH248Sub]);
		var kpiSip = E('div', { class: 'v' }, '-');
		var kpiSipSub = E('div', { class: 'd' }, '-');
		var kpiCardSip = E('div', { class: 'fx-kpi fx-hidden' }, [E('div', { class: 'k' }, _('SIP Voice')), kpiSip, kpiSipSub]);

		/* Hardware control inputs */
		var selHwAc = E('select', {}, [
			E('option', { value: 'cn' }, _('China PSTN (200+680||100nF Voice)')),
			E('option', { value: '600r' }, _('600Ω Flat (Broadband / Fax)')),
			E('option', { value: 'raw' }, _('Bypass AC Filters (Calibration)'))
		]);
		var selHwHpf = E('select', {}, [
			E('option', { value: '1' }, _('Enabled (200 Hz DC/Hum Rejection)')),
			E('option', { value: '0' }, _('Disabled'))
		]);
		var selHwDial = E('select', {}, [
			E('option', { value: 'dial' }, _('China PSTN (450 Hz)')),
			E('option', { value: 'us_dial' }, _('North America (350+440 Hz)')),
			E('option', { value: 'jp_dial' }, _('Japan NTT (400 Hz)')),
			E('option', { value: 'off' }, _('Silent'))
		]);
		var selHwAuto = E('select', {}, [
			E('option', { value: '1' }, _('Enabled (Auto Active + Dial Tone on Off-Hook)')),
			E('option', { value: '0' }, _('Manual / Application Controlled (SIP / H.248)'))
		]);
		var selHwRingPreset = E('select', {}, [
			E('option', { value: 'cn_25hz' }, _('China 25 Hz (1s On / 4s Off)')),
			E('option', { value: 'us_20hz' }, _('North America 20 Hz (2s On / 4s Off)'))
		]);
		var selHwTxGain = buildGainSelect();
		var selHwRxGain = buildGainSelect();
		selHwTxGain.value = '0';
		selHwRxGain.value = '0';

		var selTestTone = E('select', {}, [
			E('option', { value: 'off' }, _('Off')),
			E('option', { value: 'dial' }, _('450 Hz Dial Tone (CN)')),
			E('option', { value: 'us_dial' }, _('350+440 Hz Dial Tone (US)')),
			E('option', { value: 'jp_dial' }, _('400 Hz Dial Tone (JP)')),
			E('option', { value: 'busy' }, _('Busy Tone')),
			E('option', { value: 'ringback' }, _('Ringback Tone')),
			E('option', { value: 'ced' }, _('2100 Hz V.25 Answer Tone')),
			E('option', { value: '1khz' }, _('1000 Hz Calibration Tone'))
		]);

		/* H.248 / MEGACO form controls */
		var h248Cfg = (st.h248 && st.h248.config) ? st.h248.config : {};
		var chkH248En = E('input', { type: 'checkbox', checked: h248Cfg.enabled === '1' ? 'checked' : null });
		var chkH248Ts = E('input', { type: 'checkbox', checked: h248Cfg.use_timestamp !== '0' ? 'checked' : null });
		var chkH248Sym = E('input', { type: 'checkbox', checked: h248Cfg.symmetric_rtp === '1' ? 'checked' : null });
		var chkH248Ho = E('input', { type: 'checkbox', checked: h248Cfg.allow_handoff === '1' ? 'checked' : null });
		var chkH248Verb = E('input', { type: 'checkbox', checked: h248Cfg.verbose === '1' ? 'checked' : null });
		var inpH248Iface = E('input', { type: 'text', placeholder: 'voip', value: h248Cfg.interface || 'voip' });
		var inpH248LocalIp = E('input', { type: 'text', placeholder: _('Auto from voice interface'), value: h248Cfg.local_ip || '' });
		var inpH248LocalPort = E('input', { type: 'number', min: '1', max: '65535', value: h248Cfg.local_port || '2944' });
		var inpH248MgcIp = E('input', { type: 'text', placeholder: '10.x.x.x', value: h248Cfg.mgc_ip || '' });
		var inpH248MgcPort = E('input', { type: 'number', min: '1', max: '65535', value: h248Cfg.mgc_port || '2944' });
		var inpH248BakIp = E('input', { type: 'text', placeholder: _('Optional backup MGC IP'), value: h248Cfg.backup_mgc_ip || '' });
		var inpH248BakPort = E('input', { type: 'number', min: '1', max: '65535', value: h248Cfg.backup_mgc_port || '2944' });
		var selH248MidFmt = E('select', {}, [
			E('option', { value: 'angle' }, _('<ip>:port (Carrier Default)')),
			E('option', { value: 'bracket' }, _('[ip]:port (RFC 3525 Standard)'))
		]);
		var inpH248Mid = E('input', { type: 'text', placeholder: _('Leave blank to auto-generate'), value: h248Cfg.mid || '' });
		var inpH248Term = E('input', { type: 'text', value: h248Cfg.term_id || 'USER0010100' });
		var inpH248RtpPfx = E('input', { type: 'text', value: h248Cfg.rtp_prefix || 'RTP/' });
		var inpH248RtpPort = E('input', { type: 'number', min: '1024', max: '65535', value: h248Cfg.rtp_port || '9000' });
		var selH248Codec = E('select', {}, [
			E('option', { value: 'pcma' }, _('G.711 A-law (PCMA / PT=8, CN Default)')),
			E('option', { value: 'pcmu' }, _('G.711 μ-law (PCMU / PT=0)'))
		]);
		var selH248Ac = E('select', {}, [
			E('option', { value: 'cn' }, _('China PSTN (Recommended)')),
			E('option', { value: '600r' }, _('600Ω Flat')),
			E('option', { value: 'raw' }, _('Bypass'))
		]);
		var selH248Dial = E('select', {}, [
			E('option', { value: 'dial' }, _('China PSTN (450 Hz)')),
			E('option', { value: 'us_dial' }, _('North America (350+440 Hz)')),
			E('option', { value: 'jp_dial' }, _('Japan NTT (400 Hz)')),
			E('option', { value: 'off' }, _('No Dial Tone'))
		]);
		var selH248Cid = E('select', {}, [
			E('option', { value: 'mdmf' }, 'Bell 202 / MDMF'),
			E('option', { value: 'sdmf' }, 'Bell 202 / SDMF'),
			E('option', { value: 'off' }, _('Off'))
		]);
		var selH248Ver = E('select', {}, [
			E('option', { value: '2' }, _('H.248 v2 (Recommended)')),
			E('option', { value: '1' }, _('H.248 v1')),
			E('option', { value: '3' }, _('H.248 v3'))
		]);
		var inpH248DigTo = E('input', { type: 'number', min: '1', max: '15', value: h248Cfg.digit_timeout || '4' });
		var inpH248MaxDig = E('input', { type: 'number', min: '1', max: '32', value: h248Cfg.max_digits || '11' });
		var inpH248Ka = E('input', { type: 'number', min: '30', max: '3600', value: h248Cfg.keepalive || '180' });

		selH248MidFmt.value = h248Cfg.mid_format || 'angle';
		selH248Codec.value = h248Cfg.codec || 'pcma';
		selH248Ac.value = h248Cfg.ac_profile || 'cn';
		selH248Dial.value = h248Cfg.dial_tone || 'dial';
		selH248Cid.value = h248Cfg.cid_format || 'mdmf';
		selH248Ver.value = h248Cfg.proto_ver || '2';

		var h248RegPill = E('span', { class: 'fx-pill' }, '-');
		var h248CallPill = E('span', { class: 'fx-pill' }, '-');
		var h248LiveText = E('div', { class: 'fx-desc' }, '-');
		var h248StatsText = E('div', { class: 'fx-desc', style: 'font-family:var(--fx-mono);font-size:12px' }, '-');
		var h248LogPre = E('pre', { class: 'fx-log' }, _('Click Refresh to load H.248 voice logs...'));

		/* SIP / IMS form controls */
		var sipCfg = (st.sip && st.sip.config) ? st.sip.config : {};
		var chkSipEn = E('input', { type: 'checkbox', checked: sipCfg.enabled === '1' ? 'checked' : null });
		var chkSipSym = E('input', { type: 'checkbox', checked: sipCfg.symmetric_rtp === '1' ? 'checked' : null });
		var chkSipVerb = E('input', { type: 'checkbox', checked: sipCfg.verbose === '1' ? 'checked' : null });
		var inpSipIface = E('input', { type: 'text', placeholder: 'voip', value: sipCfg.interface || 'voip' });
		var inpSipLocalIp = E('input', { type: 'text', placeholder: _('Auto from voice interface'), value: sipCfg.local_ip || '' });
		var inpSipLocalPort = E('input', { type: 'number', min: '1', max: '65535', value: sipCfg.local_port || '5060' });
		var inpSipServer = E('input', { type: 'text', placeholder: _('Registrar host/IP, e.g. xx.ctcims.cn'), value: sipCfg.server || '' });
		var inpSipServerPort = E('input', { type: 'number', min: '1', max: '65535', value: sipCfg.server_port || '5060' });
		var inpSipBackup = E('input', { type: 'text', value: sipCfg.backup_server || '' });
		var inpSipBackupPort = E('input', { type: 'number', min: '1', max: '65535', value: sipCfg.backup_server_port || '5060' });
		var inpSipAgent = E('input', { type: 'text', value: sipCfg.user_agent || 'fxs-sipd/1.0', maxlength: '127' });
		var inpSipImmediate = E('input', { type: 'text', value: sipCfg.immediate || '' });
		var inpSipEvent = E('input', { type: 'text', value: sipCfg.telephone_event_pt || '0' });
		var chkSipStrict = E('input', { type: 'checkbox', checked: sipCfg.strict_port === '1' ? 'checked' : null });
		var chkSipPpi = E('input', { type: 'checkbox', checked: sipCfg.p_preferred_identity === '1' ? 'checked' : null });
		var inpSipProxy = E('input', { type: 'text', placeholder: _('Outbound proxy / BAC IP (optional)'), value: sipCfg.outbound_proxy || '' });
		var inpSipProxyPort = E('input', { type: 'number', min: '1', max: '65535', value: sipCfg.outbound_proxy_port || '5060' });
		var inpSipDomain = E('input', { type: 'text', placeholder: 'xx.ctcims.cn', value: sipCfg.domain || '' });
		var inpSipUser = E('input', { type: 'text', placeholder: '+8621xxxxxxxx', value: sipCfg.username || '' });
		var inpSipAuthUser = E('input', { type: 'text', placeholder: _('Defaults to username'), value: sipCfg.auth_username || '' });
		var inpSipPassword = E('input', { type: 'password', autocomplete: 'new-password', placeholder: sipCfg.password_set ? _('Unchanged if left blank') : _('VoIP auth password'), value: '' });
		var inpSipExpires = E('input', { type: 'number', min: '60', max: '86400', value: sipCfg.expires || '3600' });
		var inpSipRtpPort = E('input', { type: 'number', min: '1024', max: '65535', value: sipCfg.rtp_port || '9000' });
		var selSipCodec = E('select', {}, [
			E('option', { value: 'pcma' }, _('G.711 A-law (PCMA / PT=8, CN Default)')),
			E('option', { value: 'pcmu' }, _('G.711 μ-law (PCMU / PT=0)'))
		]);
		var selSipAc = E('select', {}, [
			E('option', { value: 'cn' }, _('China PSTN (Recommended)')),
			E('option', { value: '600r' }, _('600Ω Flat')),
			E('option', { value: 'raw' }, _('Bypass'))
		]);
		var selSipDial = E('select', {}, [
			E('option', { value: 'dial' }, _('China PSTN (450 Hz)')),
			E('option', { value: 'us_dial' }, _('North America (350+440 Hz)')),
			E('option', { value: 'jp_dial' }, _('Japan NTT (400 Hz)')),
			E('option', { value: 'off' }, _('No Dial Tone'))
		]);
		var selSipCid = E('select', {}, [
			E('option', { value: 'sdmf' }, 'Bell 202 / SDMF'),
			E('option', { value: 'mdmf' }, 'Bell 202 / MDMF'),
			E('option', { value: 'off' }, _('Off'))
		]);
		var inpSipDigTo = E('input', { type: 'number', min: '1', max: '15', value: sipCfg.digit_timeout || '4' });
		var inpSipMaxDig = E('input', { type: 'number', min: '1', max: '32', value: sipCfg.max_digits || '11' });
		var inpSipKa = E('input', { type: 'number', min: '0', max: '3600', value: sipCfg.keepalive || '180' });

		selSipCodec.value = sipCfg.codec || 'pcma';
		selSipAc.value = sipCfg.ac_profile || 'cn';
		selSipDial.value = sipCfg.dial_tone || 'dial';
		selSipCid.value = sipCfg.cid_format || 'sdmf';

		var hwDirty = false;
		var h248Dirty = false;
		var sipDirty = false;

		function bindDirty(list, setter) {
			list.forEach(function(el) {
				if (!el || !el.addEventListener) return;
				el.addEventListener('change', setter);
				el.addEventListener('input', setter);
			});
		}
		bindDirty([selHwAc, selHwHpf, selHwDial, selHwAuto, selHwRingPreset, selHwTxGain, selHwRxGain], function() { hwDirty = true; });
		bindDirty([
			chkH248En, chkH248Ts, chkH248Sym, chkH248Ho, chkH248Verb,
			inpH248Iface, inpH248LocalIp, inpH248LocalPort, inpH248MgcIp, inpH248MgcPort,
			inpH248BakIp, inpH248BakPort, selH248MidFmt, inpH248Mid, inpH248Term,
			inpH248RtpPfx, inpH248RtpPort, selH248Codec, selH248Ac, selH248Dial,
			selH248Cid, selH248Ver, inpH248DigTo, inpH248MaxDig, inpH248Ka
		], function() { h248Dirty = true; });
		bindDirty([
			chkSipEn, chkSipSym, chkSipVerb, chkSipStrict, chkSipPpi,
			inpSipIface, inpSipLocalIp, inpSipLocalPort, inpSipServer, inpSipServerPort,
			inpSipBackup, inpSipBackupPort, inpSipAgent, inpSipImmediate, inpSipEvent,
			inpSipProxy, inpSipProxyPort, inpSipDomain, inpSipUser, inpSipAuthUser,
			inpSipPassword, inpSipExpires, inpSipRtpPort, selSipCodec, selSipAc,
			selSipDial, selSipCid, inpSipDigTo, inpSipMaxDig, inpSipKa
		], function() { sipDirty = true; });

		function hydrateH248Form(cfg) {
			if (!cfg) return;
			chkH248En.checked = cfg.enabled === '1';
			chkH248Ts.checked = cfg.use_timestamp !== '0';
			chkH248Sym.checked = cfg.symmetric_rtp === '1';
			chkH248Ho.checked = cfg.allow_handoff === '1';
			chkH248Verb.checked = cfg.verbose === '1';
			inpH248Iface.value = cfg.interface || 'voip';
			inpH248LocalIp.value = cfg.local_ip || '';
			inpH248LocalPort.value = cfg.local_port || '2944';
			inpH248MgcIp.value = cfg.mgc_ip || '';
			inpH248MgcPort.value = cfg.mgc_port || '2944';
			inpH248BakIp.value = cfg.backup_mgc_ip || '';
			inpH248BakPort.value = cfg.backup_mgc_port || '2944';
			selH248MidFmt.value = cfg.mid_format || 'angle';
			inpH248Mid.value = cfg.mid || '';
			inpH248Term.value = cfg.term_id || 'USER0010100';
			inpH248RtpPfx.value = cfg.rtp_prefix || 'RTP/';
			inpH248RtpPort.value = cfg.rtp_port || '9000';
			selH248Codec.value = cfg.codec || 'pcma';
			selH248Ac.value = cfg.ac_profile || 'cn';
			selH248Dial.value = cfg.dial_tone || 'dial';
			selH248Cid.value = cfg.cid_format || 'mdmf';
			selH248Ver.value = cfg.proto_ver || '2';
			inpH248DigTo.value = cfg.digit_timeout || '4';
			inpH248MaxDig.value = cfg.max_digits || '11';
			inpH248Ka.value = cfg.keepalive || '180';
		}

		function hydrateSipForm(cfg) {
			if (!cfg) return;
			chkSipEn.checked = cfg.enabled === '1';
			chkSipSym.checked = cfg.symmetric_rtp === '1';
			chkSipVerb.checked = cfg.verbose === '1';
			chkSipStrict.checked = cfg.strict_port === '1';
			chkSipPpi.checked = cfg.p_preferred_identity === '1';
			inpSipIface.value = cfg.interface || 'voip';
			inpSipLocalIp.value = cfg.local_ip || '';
			inpSipLocalPort.value = cfg.local_port || '5060';
			inpSipServer.value = cfg.server || '';
			inpSipServerPort.value = cfg.server_port || '5060';
			inpSipBackup.value = cfg.backup_server || '';
			inpSipBackupPort.value = cfg.backup_server_port || '5060';
			inpSipAgent.value = cfg.user_agent || 'fxs-sipd/1.0';
			inpSipImmediate.value = cfg.immediate || '';
			inpSipEvent.value = cfg.telephone_event_pt || '0';
			inpSipProxy.value = cfg.outbound_proxy || '';
			inpSipProxyPort.value = cfg.outbound_proxy_port || '5060';
			inpSipDomain.value = cfg.domain || '';
			inpSipUser.value = cfg.username || '';
			inpSipAuthUser.value = cfg.auth_username || '';
			inpSipPassword.placeholder = cfg.password_set ? _('Unchanged if left blank') : _('VoIP auth password');
			inpSipExpires.value = cfg.expires || '3600';
			inpSipRtpPort.value = cfg.rtp_port || '9000';
			selSipCodec.value = cfg.codec || 'pcma';
			selSipAc.value = cfg.ac_profile || 'cn';
			selSipDial.value = cfg.dial_tone || 'dial';
			selSipCid.value = cfg.cid_format || 'sdmf';
			inpSipDigTo.value = cfg.digit_timeout || '4';
			inpSipMaxDig.value = cfg.max_digits || '11';
			inpSipKa.value = cfg.keepalive || '180';
		}

		var sipRegPill = E('span', { class: 'fx-pill' }, '-');
		var sipCallPill = E('span', { class: 'fx-pill' }, '-');
		var sipLiveText = E('div', { class: 'fx-desc' }, '-');
		var sipStatsText = E('div', { class: 'fx-desc', style: 'font-family:var(--fx-mono);font-size:12px' }, '-');
		var sipLogPre = E('pre', { class: 'fx-log' }, _('Click Refresh to load SIP voice logs...'));

		function rpcErrText(res) {
			if (res && res.error) return String(res.error);
			if (res && res.output) return String(res.output);
			return 'exit ' + ((res && res.code != null) ? String(res.code) : '?');
		}

		function controlFailed(res) {
			return (!res || !!res.error || res.ok === false);
		}

		function showRpcErr(err) {
			ui.addNotification(null, E('p', String(err && err.message ? err.message : err)), 'error');
		}

		/* Tab buttons & panels */
		var hasH248 = !!(st.h248 && st.h248.installed);
		var hasSip = !!(st.sip && st.sip.installed);
		var tabBtnHw = E('button', { type: 'button', class: 'fx-tab' }, _('FXS Hardware & Telephony'));
		var tabBtnSip = E('button', { type: 'button', class: 'fx-tab fx-hidden' }, _('SIP / IMS Voice'));
		var tabBtnH248 = E('button', { type: 'button', class: 'fx-tab fx-hidden' }, _('H.248 / MEGACO Voice'));
		var tabBar = E('div', { class: 'fx-tabs fx-hidden' }, [tabBtnHw, tabBtnSip, tabBtnH248]);
		var panelHw = E('div', {});
		var panelSip = E('div', { class: 'fx-hidden' });
		var panelH248 = E('div', { class: 'fx-hidden' });

		function setTab(name) {
			if (name === 'h248' && !hasH248) name = 'hw';
			if (name === 'sip' && !hasSip) name = 'hw';
			activeTab = name;
			tabBar.className = (hasH248 || hasSip) ? 'fx-tabs' : 'fx-tabs fx-hidden';
			tabBtnHw.className = 'fx-tab' + (name === 'hw' ? ' active' : '');
			tabBtnSip.className = 'fx-tab' + (name === 'sip' ? ' active' : '') + (hasSip ? '' : ' fx-hidden');
			tabBtnH248.className = 'fx-tab' + (name === 'h248' ? ' active' : '') + (hasH248 ? '' : ' fx-hidden');
			panelHw.className = (name === 'hw') ? '' : 'fx-hidden';
			panelSip.className = (hasSip && name === 'sip') ? '' : 'fx-hidden';
			panelH248.className = (hasH248 && name === 'h248') ? '' : 'fx-hidden';
		}
		tabBtnHw.addEventListener('click', function() { setTab('hw'); });
		tabBtnSip.addEventListener('click', function() { if (hasSip) setTab('sip'); });
		tabBtnH248.addEventListener('click', function() { if (hasH248) setTab('h248'); });

		var lastStatus = st;
		var lastH248Cfg = (st.h248 && st.h248.config) ? st.h248.config : null;
		var lastSipCfg = (st.sip && st.sip.config) ? st.sip.config : null;
		var refreshInFlight = null;
		var refreshWantCfg = false;
		function refreshStatus(wantConfig) {
			var full = !!wantConfig;
			if (refreshInFlight) {
				if (full && !refreshWantCfg)
					return refreshInFlight.then(function() { return refreshStatus(true); });
				return refreshInFlight;
			}
			refreshWantCfg = full;
			refreshInFlight = callStatus(!full).then(function(r) {
				if (r) {
					if (r.h248) {
						if (r.h248.config) lastH248Cfg = r.h248.config;
						else if (lastH248Cfg) r.h248.config = lastH248Cfg;
					}
					if (r.sip) {
						if (r.sip.config) lastSipCfg = r.sip.config;
						else if (lastSipCfg) r.sip.config = lastSipCfg;
					}
					lastStatus = r;
					writeFxsCache(r, full);
					updateUI(r, true);
				}
				return r;
			}).catch(function() {}).finally(function() {
				refreshInFlight = null;
				refreshWantCfg = false;
			});
			return refreshInFlight;
		}

		/* Populate Hardware panel */
		panelHw.appendChild(E('div', { class: 'fx-card' }, [
			E('h3', {}, _('SLIC Line Configuration (VoIP / Handset Base)')),
			hwDesc,
			E('div', { class: 'fx-form-grid' }, [
				E('div', { class: 'fx-field' }, [E('label', {}, _('AC Impedance Profile')), selHwAc]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('High-Pass Filter (HPF)')), selHwHpf]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Default Off-Hook Dial Tone')), selHwDial]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Auto Hook State Machine')), selHwAuto]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Ringing Cadence Preset')), selHwRingPreset]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('TX Gain Trim (Handset -> Net)')), selHwTxGain]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('RX Gain Trim (Net -> Handset)')), selHwRxGain])
			]),
			E('div', { class: 'fx-actions' }, [
				E('button', {
					type: 'button',
					class: 'fx-btn primary',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						callSetHw(selHwAc.value, selHwHpf.value, selHwDial.value, selHwAuto.value, '', '', selHwRingPreset.value, '', selHwTxGain.value, selHwRxGain.value).then(function(r) {
							if (r && r.ok) {
								hwDirty = false;
								hwSynced = false;
								ui.addNotification(null, E('p', _('FXS hardware parameters applied.')), 'info');
							} else {
								ui.addNotification(null, E('p', (r && r.error) || _('Failed to apply FXS parameters.')), 'error');
							}
							return refreshStatus(true);
						}).catch(showRpcErr);
					}
				}, _('Apply Hardware Settings'))
			])
		]));

		panelHw.appendChild(E('div', { class: 'fx-card' }, [
			E('h3', {}, _('Line Diagnostics & Self-Test')),
			diagDesc,
			E('div', { class: 'fx-actions' }, [
				E('button', {
					type: 'button',
					class: 'fx-btn',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						callSetHw('', '', '', '', '', 'cadence', '', '', '', '').then(function(r) {
							if (r && r.ok) ui.addNotification(null, E('p', _('Ringing cadence started (stops automatically on off-hook).')), 'info');
							else ui.addNotification(null, E('p', (r && r.error) || _('Failed to apply FXS parameters.')), 'error');
							return refreshStatus(true);
						}).catch(showRpcErr);
					}
				}, _('Ring Test (Cadence)')),
				E('button', {
					type: 'button',
					class: 'fx-btn',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						callSetHw('', '', '', '', 'off', 'off', '', '', '', '').then(function(r) {
							if (!r || !r.ok) ui.addNotification(null, E('p', (r && r.error) || _('Failed to apply FXS parameters.')), 'error');
							return refreshStatus(true);
						}).catch(showRpcErr);
					}
				}, _('Stop Ring / Tone')),
				selTestTone,
				E('button', {
					type: 'button',
					class: 'fx-btn',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						callSetHw('', '', '', '', selTestTone.value, '', '', '', '', '').then(function(r) {
							if (!r || !r.ok) ui.addNotification(null, E('p', (r && r.error) || _('Failed to apply FXS parameters.')), 'error');
							return refreshStatus(true);
						}).catch(showRpcErr);
					}
				}, _('Play Tone')),
				btnLoopback
			]),
			diagOut
		]));

		/* Populate SIP panel */
		var sipInstalledWrap = E('div', {});
		sipInstalledWrap.appendChild(E('div', { class: 'fx-card' }, [
			E('h3', {}, [
				E('span', {}, _('SIP / IMS Live Registration & Call Status')),
				E('span', { class: 'fx-badges' }, [sipRegPill, sipCallPill])
			]),
			sipLiveText,
			sipStatsText
		]));

		sipInstalledWrap.appendChild(E('div', { class: 'fx-card' }, [
			E('h3', {}, _('SIP / IMS Voice Configuration')),
			E('p', { class: 'fx-desc' }, _('Use a SIP account with UDP and G.711. Stop H.248 before enabling SIP. Use PT 0 for in-band DTMF or a dynamic PT (96-127) for RFC 4733.')),
			E('div', { class: 'fx-form-grid' }, [
				E('label', { class: 'fx-check' }, [chkSipEn, _('Enable SIP / IMS Voice')]),
				E('label', { class: 'fx-check' }, [chkSipSym, _('Symmetric RTP (NAT Port Learning)')]),
				E('label', { class: 'fx-check' }, [chkSipStrict, _('Require configured SIP source port')]),
				E('label', { class: 'fx-check' }, [chkSipPpi, _('Send P-Preferred-Identity')]),
				E('label', { class: 'fx-check' }, [chkSipVerb, _('Verbose Signaling Logs')]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Voice Network Interface')), inpSipIface]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Static Local IP (Optional)')), inpSipLocalIp]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Local SIP UDP Port')), inpSipLocalPort]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Registrar / SIP Server')), inpSipServer]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Registrar Port')), inpSipServerPort]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Backup SIP server')), inpSipBackup]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Backup SIP port')), inpSipBackupPort]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('SIP User-Agent')), inpSipAgent]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Dial immediately (separate with |)')), inpSipImmediate]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Telephone-event PT (0 or 96-127)')), inpSipEvent]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Outbound Proxy / BAC (Optional)')), inpSipProxy]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Outbound Proxy Port')), inpSipProxyPort]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('SIP Domain')), inpSipDomain]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Username (AOR User)')), inpSipUser]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Auth Username (Optional)')), inpSipAuthUser]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Auth Password')), inpSipPassword]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Register Expires (s)')), inpSipExpires]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Local RTP UDP Port')), inpSipRtpPort]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('G.711 Voice Codec')), selSipCodec]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('AC Impedance Profile')), selSipAc]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Dial Tone Region')), selSipDial]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Handset Caller ID')), selSipCid]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Inter-Digit Timeout (s)')), inpSipDigTo]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Max Dial Digits')), inpSipMaxDig]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('OPTIONS Keepalive (s, 0=off)')), inpSipKa])
			]),
			E('div', { class: 'fx-actions' }, [
				E('button', {
					type: 'button',
					class: 'fx-btn primary',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						var server = (inpSipServer.value || '').trim();
						var user = (inpSipUser.value || '').trim();
						var sipEvent = (inpSipEvent.value || '0').trim();
						var sipImmediate = (inpSipImmediate.value || '').trim();
						var sipAgent = (inpSipAgent.value || 'fxs-sipd/1.0').trim();
						if (chkSipEn.checked && (!/^(0|9[6-9]|1[01][0-9]|12[0-7])$/.test(sipEvent) ||
							!/^[0-9*|, ]{0,127}$/.test(sipImmediate) ||
							!/^[A-Za-z0-9 ._+()\/-]{1,127}$/.test(sipAgent))) {
							ui.addNotification(null, E('p', _('Check User-Agent, immediate numbers and telephone-event PT.')), 'error');
							return;
						}
						if (chkSipEn.checked && (!server || !user)) {
							ui.addNotification(null, E('p', _('Please enter the registrar and username before enabling SIP.')), 'error');
							return;
						}
						callSipSave({
							enabled: chkSipEn.checked ? '1' : '0',
							interface: (inpSipIface.value || 'voip').trim(),
							local_ip: (inpSipLocalIp.value || '').trim(),
							local_port: inpSipLocalPort.value || '5060',
							server: server,
							server_port: inpSipServerPort.value || '5060',
							backup_server: (inpSipBackup.value || '').trim(),
							backup_server_port: (inpSipBackupPort.value || '5060').trim(),
							user_agent: sipAgent,
							immediate: sipImmediate,
							telephone_event_pt: sipEvent,
							strict_port: chkSipStrict.checked ? '1' : '0',
							p_preferred_identity: chkSipPpi.checked ? '1' : '0',
							outbound_proxy: (inpSipProxy.value || '').trim(),
							outbound_proxy_port: inpSipProxyPort.value || '5060',
							domain: (inpSipDomain.value || '').trim(),
							username: user,
							auth_username: (inpSipAuthUser.value || '').trim(),
							password: inpSipPassword.value,
							expires: inpSipExpires.value || '3600',
							rtp_port: inpSipRtpPort.value || '9000',
							codec: selSipCodec.value,
							ac_profile: selSipAc.value,
							dial_tone: selSipDial.value,
							cid_format: selSipCid.value,
							digit_timeout: inpSipDigTo.value || '4',
							max_digits: inpSipMaxDig.value || '11',
							keepalive: inpSipKa.value || '180',
							symmetric_rtp: chkSipSym.checked ? '1' : '0',
							verbose: chkSipVerb.checked ? '1' : '0'
						}).then(function(res) {
							if (controlFailed(res))
								throw new Error(rpcErrText(res));
							sipDirty = false;
							sipSynced = false;
							inpSipPassword.value = '';
							inpSipPassword.placeholder = _('Unchanged if left blank');
							return callSipControl(chkSipEn.checked ? 'restart' : 'stop');
						}).then(function(res) {
							if (controlFailed(res)) {
								ui.addNotification(null, E('p', rpcErrText(res)), 'error');
							} else {
								ui.addNotification(null, E('p', chkSipEn.checked ? _('SIP voice settings saved and service restarted.') : _('SIP voice service stopped; FXS port released.')), 'info');
							}
							return refreshStatus(true);
						}).catch(function(err) {
							ui.addNotification(null, E('p', _('Save failed: ') + String(err)), 'error');
						});
					}
				}, _('Save & Apply')),
				E('button', {
					type: 'button',
					class: 'fx-btn',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						callSipControl('restart').then(function(res) {
							if (controlFailed(res))
								ui.addNotification(null, E('p', rpcErrText(res)), 'error');
							return refreshStatus(true);
						}).catch(showRpcErr);
					}
				}, _('Restart Service')),
				E('button', {
					type: 'button',
					class: 'fx-btn danger',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						callSipControl('stop').then(function(res) {
							if (controlFailed(res))
								ui.addNotification(null, E('p', rpcErrText(res)), 'error');
							return refreshStatus(true);
						}).catch(showRpcErr);
					}
				}, _('Stop Service'))
			])
		]));

		sipInstalledWrap.appendChild(E('div', { class: 'fx-card' }, [
			E('h3', {}, [
				E('span', {}, _('SIP Signaling & RTP Logs')),
				E('button', {
					type: 'button',
					class: 'fx-btn',
					click: function() {
						callGetLog().then(function(l) {
							sipLogPre.textContent = (l && l.sip_log) ? l.sip_log : '(empty)';
						}).catch(showRpcErr);
					}
				}, _('Refresh Logs'))
			]),
			sipLogPre
		]));
		panelSip.appendChild(sipInstalledWrap);

		/* Populate H.248 panel */
		var h248InstalledWrap = E('div', {});
		h248InstalledWrap.appendChild(E('div', { class: 'fx-card' }, [
			E('h3', {}, [
				E('span', {}, _('H.248 / MEGACO Live Registration & Call Status')),
				E('span', { class: 'fx-badges' }, [h248RegPill, h248CallPill])
			]),
			h248LiveText,
			h248StatsText
		]));

		h248InstalledWrap.appendChild(E('div', { class: 'fx-card' }, [
			E('h3', {}, _('H.248 / MEGACO Voice Gateway Configuration')),
			E('p', { class: 'fx-desc' }, _('Lightweight pure-C11 RFC 3525 Media Gateway (fxs-h248d) directly driving /dev/fxs0 with Goertzel DTMF detection, 256-tap NLMS echo cancellation, Bell 202 FSK Caller ID, G.711 PCMA/PCMU RTP bridging, backup MGC failover, and automatic voice VLAN IP tracking. Mutually exclusive with SIP.')),
			E('div', { class: 'fx-form-grid' }, [
				E('label', { class: 'fx-check' }, [chkH248En, _('Enable H.248 / MEGACO Voice')]),
				E('label', { class: 'fx-check' }, [chkH248Ts, _('Include 17-char Timestamp Prefix')]),
				E('label', { class: 'fx-check' }, [chkH248Sym, _('Symmetric RTP (NAT Port Learning)')]),
				E('label', { class: 'fx-check' }, [chkH248Ho, _('Allow MGC HandOff Redirect')]),
				E('label', { class: 'fx-check' }, [chkH248Verb, _('Verbose Signaling Logs')]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Voice Network Interface')), inpH248Iface]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Static Local IP (Optional)')), inpH248LocalIp]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Local H.248 UDP Port')), inpH248LocalPort]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Primary MGC / SBC IP')), inpH248MgcIp]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Primary MGC Port')), inpH248MgcPort]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Backup MGC IP (Optional)')), inpH248BakIp]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Backup MGC Port')), inpH248BakPort]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('MID Format')), selH248MidFmt]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Custom MID (Optional)')), inpH248Mid]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Physical Termination ID')), inpH248Term]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Ephemeral RTP Prefix')), inpH248RtpPfx]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Local RTP UDP Port')), inpH248RtpPort]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('G.711 Voice Codec')), selH248Codec]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('AC Impedance Profile')), selH248Ac]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Dial Tone Region')), selH248Dial]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Handset Caller ID')), selH248Cid]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('H.248 Protocol Version')), selH248Ver]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Inter-Digit Timeout (s)')), inpH248DigTo]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Max Dial Digits')), inpH248MaxDig]),
				E('div', { class: 'fx-field' }, [E('label', {}, _('Keepalive Interval (s)')), inpH248Ka])
			]),
			E('div', { class: 'fx-actions' }, [
				E('button', {
					type: 'button',
					class: 'fx-btn primary',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						var mgc = (inpH248MgcIp.value || '').trim();
						if (chkH248En.checked && !/^\d{1,3}(\.\d{1,3}){3}$/.test(mgc)) {
							ui.addNotification(null, E('p', _('Please enter a valid Primary MGC / SBC IPv4 address before enabling H.248.')), 'error');
							return;
						}
						var s = 'main';
						if (!uci.get('bcm6856_h248', s))
							uci.add('bcm6856_h248', 'h248', s);
						uci.set('bcm6856_h248', s, 'enabled', chkH248En.checked ? '1' : '0');
						uci.set('bcm6856_h248', s, 'interface', (inpH248Iface.value || 'voip').trim());
						uci.set('bcm6856_h248', s, 'local_ip', (inpH248LocalIp.value || '').trim());
						uci.set('bcm6856_h248', s, 'local_port', inpH248LocalPort.value || '2944');
						uci.set('bcm6856_h248', s, 'mgc_ip', mgc);
						uci.set('bcm6856_h248', s, 'mgc_port', inpH248MgcPort.value || '2944');
						uci.set('bcm6856_h248', s, 'backup_mgc_ip', (inpH248BakIp.value || '').trim());
						uci.set('bcm6856_h248', s, 'backup_mgc_port', inpH248BakPort.value || '2944');
						uci.set('bcm6856_h248', s, 'mid_format', selH248MidFmt.value);
						uci.set('bcm6856_h248', s, 'mid', (inpH248Mid.value || '').trim());
						uci.set('bcm6856_h248', s, 'term_id', (inpH248Term.value || 'USER0010100').trim());
						uci.set('bcm6856_h248', s, 'rtp_prefix', (inpH248RtpPfx.value || 'RTP/').trim());
						uci.set('bcm6856_h248', s, 'rtp_port', inpH248RtpPort.value || '9000');
						uci.set('bcm6856_h248', s, 'codec', selH248Codec.value);
						uci.set('bcm6856_h248', s, 'ac_profile', selH248Ac.value);
						uci.set('bcm6856_h248', s, 'dial_tone', selH248Dial.value);
						uci.set('bcm6856_h248', s, 'cid_format', selH248Cid.value);
						uci.set('bcm6856_h248', s, 'proto_ver', selH248Ver.value);
						uci.set('bcm6856_h248', s, 'digit_timeout', inpH248DigTo.value || '4');
						uci.set('bcm6856_h248', s, 'max_digits', inpH248MaxDig.value || '11');
						uci.set('bcm6856_h248', s, 'keepalive', inpH248Ka.value || '180');
						uci.set('bcm6856_h248', s, 'use_timestamp', chkH248Ts.checked ? '1' : '0');
						uci.set('bcm6856_h248', s, 'symmetric_rtp', chkH248Sym.checked ? '1' : '0');
						uci.set('bcm6856_h248', s, 'allow_handoff', chkH248Ho.checked ? '1' : '0');
						uci.set('bcm6856_h248', s, 'verbose', chkH248Verb.checked ? '1' : '0');

						uci.save().then(function() {
							return callUciCommit('bcm6856_h248');
						}).then(function() {
							h248Dirty = false;
							h248Synced = false;
							return callH248Control(chkH248En.checked ? 'restart' : 'stop');
						}).then(function(res) {
							if (controlFailed(res)) {
								ui.addNotification(null, E('p', rpcErrText(res)), 'error');
							} else {
								ui.addNotification(null, E('p', chkH248En.checked ? _('H.248 voice settings saved and service restarted.') : _('H.248 voice service stopped; FXS port released.')), 'info');
							}
							return refreshStatus(true);
						}).catch(function(err) {
							ui.addNotification(null, E('p', _('Save failed: ') + String(err)), 'error');
						});
					}
				}, _('Save & Apply')),
				E('button', {
					type: 'button',
					class: 'fx-btn',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						callH248Control('restart').then(function(res) {
							if (controlFailed(res))
								ui.addNotification(null, E('p', rpcErrText(res)), 'error');
							return refreshStatus(true);
						}).catch(showRpcErr);
					}
				}, _('Restart Service')),
				E('button', {
					type: 'button',
					class: 'fx-btn danger',
					disabled: canWrite ? null : 'disabled',
					click: function() {
						callH248Control('stop').then(function(res) {
							if (controlFailed(res))
								ui.addNotification(null, E('p', rpcErrText(res)), 'error');
							return refreshStatus(true);
						}).catch(showRpcErr);
					}
				}, _('Stop Service'))
			])
		]));

		h248InstalledWrap.appendChild(E('div', { class: 'fx-card' }, [
			E('h3', {}, [
				E('span', {}, _('H.248 / MEGACO Signaling & RTP Logs')),
				E('button', {
					type: 'button',
					class: 'fx-btn',
					click: function() {
						callGetLog().then(function(l) {
							h248LogPre.textContent = (l && l.h248_log) ? l.h248_log : '(empty)';
						}).catch(showRpcErr);
					}
				}, _('Refresh Logs'))
			]),
			h248LogPre
		]));
		panelH248.appendChild(h248InstalledWrap);

		var hwInit = false;
		var hwSynced = false;
		var h248Synced = false;
		var sipSynced = false;
		function updateUI(s, isLive) {
			if (!s) return;
			if (!s.present) {
				badgeHw.className = 'fx-pill warn';
				badgeHw.textContent = _('No FXS Hardware Detected');
				badgeHook.className = 'fx-pill';
				badgeHook.textContent = _('N/A');
				badgeVbat.className = 'fx-pill';
				badgeVbat.textContent = 'VBAT -';
				kpiChip.textContent = _('Not Mounted');
				kpiChipSub.textContent = _('No SLIC detected');
				kpiState.textContent = '-';
				kpiStateSub.textContent = '-';
				kpiFrames.textContent = '-';
				kpiFramesSub.textContent = '-';
				kpiVbat.textContent = '-';
				kpiVbatSub.textContent = '-';
			} else {
				badgeHw.className = (s.dma_errors > 0) ? 'fx-pill err' : 'fx-pill ok';
				badgeHw.textContent = (s.chip || 'Si32192') + ' (' + (s.ac_profile || 'cn') + ')';
				badgeHook.className = s.hook ? 'fx-pill accent' : 'fx-pill';
				badgeHook.textContent = s.hook ? _('OFF-HOOK') : _('ON-HOOK');

				var vbatV = (s.vbat_mv > 0) ? (s.vbat_mv / 1000).toFixed(1) + ' V' : '-';
				badgeVbat.className = (s.vbat_mv >= 42000) ? 'fx-pill ok' : 'fx-pill warn';
				badgeVbat.textContent = 'VBAT ' + vbatV;

				kpiChip.textContent = s.chip || 'Si32192';
				kpiChipSub.textContent = 'ID=' + (s.chip_id || '-') + ' (' + (s.channels || 1) + 'ch ' + (s.bus || 'ISI-CS7') + ')';
				kpiState.textContent = String(s.state || '-').toUpperCase();
				kpiStateSub.textContent = 'ring=' + (s.ring_mode || 'off') + ' tone=' + (s.tone || 'off');
				kpiFrames.textContent = String(s.rx_frames || 0);
				kpiFramesSub.textContent = 'irq=' + (s.irq_count || 0) + ' ovr=' + (s.rx_overruns || 0) + ' err=' + (s.dma_errors || 0);
				kpiVbat.textContent = vbatV;
				kpiVbatSub.textContent = (s.chrdev ? '/dev/fxs0' : '-') + (s.alsa ? ' + ALSA' : ' (8kHz S16_LE)');

				if (!hwDirty && (isLive ? !hwSynced : !hwInit)) {
					selHwAc.value = s.ac_profile || 'cn';
					selHwHpf.value = s.highpass ? '1' : '0';
					selHwDial.value = s.dial_tone || 'dial';
					selHwAuto.value = s.auto_mode ? '1' : '0';
					selHwRingPreset.value = s.ring_preset || 'cn_25hz';
					if (s.tx_gain_db != null) selHwTxGain.value = String(s.tx_gain_db);
					if (s.rx_gain_db != null) selHwRxGain.value = String(s.rx_gain_db);
					hwInit = true;
					if (isLive) hwSynced = true;
				}
			}

			var h = s.h248 || {};
			var sp = s.sip || {};
			hasH248 = !!h.installed;
			hasSip = !!sp.installed;
			if (isLive && h.config && !h248Synced && !h248Dirty) {
				hydrateH248Form(h.config);
				h248Synced = true;
			}
			if (isLive && sp.config && !sipSynced && !sipDirty) {
				hydrateSipForm(sp.config);
				sipSynced = true;
			}
			kpiCardH248.className = hasH248 ? 'fx-kpi' : 'fx-kpi fx-hidden';
			kpiCardSip.className = hasSip ? 'fx-kpi' : 'fx-kpi fx-hidden';
			setTab(activeTab);

			if (hasH248) {
				if (!h.running) {
					kpiH248.textContent = _('Stopped');
					kpiH248Sub.textContent = (h.config && h.config.mgc_ip) ? ('MGC ' + h.config.mgc_ip) : _('Unconfigured');
					h248RegPill.className = 'fx-pill';
					h248RegPill.textContent = _('STOPPED');
					h248CallPill.className = 'fx-pill';
					h248CallPill.textContent = _('IDLE');
					h248LiveText.textContent = _('H.248 voice gateway is stopped. Configure your voice VLAN interface and carrier MGC IP below, then enable the service.');
					h248StatsText.textContent = '-';
				} else {
					var hl = h.live || {};
					var regOk = !!hl.registered;
					var cstate = String(hl.call_state || 'idle').toUpperCase();
					kpiH248.textContent = regOk ? ((cstate !== 'IDLE') ? cstate : _('REGISTERED')) : _('REGISTERING');
					kpiH248Sub.textContent = (hl.active_mgc_ip ? (hl.active_mgc_ip + ':' + (hl.active_mgc_port || 2944)) : '-') + (hl.using_backup ? ' (BK)' : '');
					h248RegPill.className = regOk ? 'fx-pill ok' : 'fx-pill warn';
					h248RegPill.textContent = regOk ? (_('REGISTERED') + ' v' + (hl.protocol_ver || 2)) : _('REGISTERING');
					h248CallPill.className = (cstate === 'ACTIVE') ? 'fx-pill ok' : ((cstate === 'RINGING' || cstate === 'DIALING') ? 'fx-pill accent' : 'fx-pill');
					h248CallPill.textContent = cstate;
					h248LiveText.textContent = _('MGC: ') + (hl.active_mgc_ip || '-') + ':' + (hl.active_mgc_port || 2944) +
						' | ' + _('Local: ') + (hl.mid || '-') +
						' | ' + _('Term: ') + (hl.term_id || '-') +
						(hl.peer_ip ? (' | RTP: ' + hl.peer_ip + ':' + hl.peer_port + ' (' + (hl.codec || 'PCMA') + ')') : '') +
						(hl.caller_id ? (' | ' + _('Caller ID: ') + hl.caller_id) : '') +
						(hl.last_dialed ? (' | ' + _('Last Dialed: ') + hl.last_dialed) : '');
					h248StatsText.textContent = 'MGC tx=' + (hl.mgc_tx || 0) + ' rx=' + (hl.mgc_rx || 0) +
						' bad_src=' + (hl.mgc_bad_src || 0) +
						' | RTP tx=' + (hl.rtp_tx || 0) + ' rx=' + (hl.rtp_rx || 0) +
						' drops=' + (hl.rtp_drops || 0) + ' bad_src=' + (hl.rtp_bad_src || 0) +
						' | calls=' + (hl.calls_total || 0) +
						(hl.last_error ? (' | ER=' + hl.last_error) : '');
				}
			}

			if (hasSip) {
				if (!sp.running) {
					kpiSip.textContent = _('Stopped');
					kpiSipSub.textContent = (sp.config && sp.config.server) ? sp.config.server : _('Unconfigured');
					sipRegPill.className = 'fx-pill';
					sipRegPill.textContent = _('STOPPED');
					sipCallPill.className = 'fx-pill';
					sipCallPill.textContent = _('IDLE');
					sipLiveText.textContent = _('SIP voice service is stopped. Configure your voice VLAN interface, registrar and account below, then enable the service.');
					sipStatsText.textContent = '-';
				} else {
					var sl = sp.live || {};
					var sregOk = !!sl.registered;
					var scstate = String(sl.call_state || 'idle').toUpperCase();
					kpiSip.textContent = sregOk ? ((scstate !== 'IDLE') ? scstate : _('REGISTERED')) : String(sl.reg_state || 'unregistered').toUpperCase();
					kpiSipSub.textContent = (sl.username ? (sl.username + '@' + (sl.domain || '')) : '-');
					sipRegPill.className = sregOk ? 'fx-pill ok' : 'fx-pill warn';
					sipRegPill.textContent = sregOk ? _('REGISTERED') : String(sl.reg_state || 'unregistered').toUpperCase();
					sipCallPill.className = (scstate === 'ACTIVE') ? 'fx-pill ok' : ((scstate === 'RINGING' || scstate === 'CALLING' || scstate === 'DIALING') ? 'fx-pill accent' : 'fx-pill');
					sipCallPill.textContent = scstate;
					sipLiveText.textContent = _('Server: ') + (sl.active_ip || sl.server || '-') + ':' + (sl.active_port || sl.server_port || 5060) +
						' | ' + _('Account: ') + (sl.username || '-') + '@' + (sl.domain || '-') +
						' | ' + _('Local: ') + (sl.local_ip || '-') + ':' + (sl.local_port || 5060) +
						(sl.peer_ip ? (' | RTP: ' + sl.peer_ip + ':' + sl.peer_port + ' (' + (sl.codec || 'PCMA') + ')') : '') +
						(sl.caller_id ? (' | ' + _('Caller ID: ') + sl.caller_id) : '') +
						(sl.last_dialed ? (' | ' + _('Last Dialed: ') + sl.last_dialed) : '');
					sipStatsText.textContent = 'SIP tx=' + (sl.sip_tx || 0) + ' rx=' + (sl.sip_rx || 0) + ' bad_src=' + (sl.sip_bad_src || 0) +
						' | RTP tx=' + (sl.rtp_tx || 0) + ' rx=' + (sl.rtp_rx || 0) +
						' drops=' + (sl.rtp_drops || 0) + ' bad_src=' + (sl.rtp_bad_src || 0) +
						' | regs=' + (sl.reg_count || 0) + ' calls=' + (sl.calls_total || 0) +
						(sl.last_error ? (' | last SIP ' + sl.last_error) : '');
				}
			}
		}

		updateUI(st, !fromCache);
		setTab(activeTab);
		if (fromCache)
			refreshStatus(true);

		var root = E('div', { class: 'bcmfxs' }, [
			E('div', { class: 'fx-header' }, [
				E('div', {}, [
					E('h2', { class: 'fx-title' }, [
						E('span', {}, _('BCM6856 FXS Telephony'))
					]),
					headerSub
				]),
				E('div', { class: 'fx-badges' }, [badgeHw, badgeHook, badgeVbat])
			]),
			E('div', { class: 'fx-kpi-grid' }, [
				E('div', { class: 'fx-kpi' }, [E('div', { class: 'k' }, _('SLIC Codec')), kpiChip, kpiChipSub]),
				E('div', { class: 'fx-kpi' }, [E('div', { class: 'k' }, _('Line State')), kpiState, kpiStateSub]),
				E('div', { class: 'fx-kpi' }, [E('div', { class: 'k' }, _('PCM Frames')), kpiFrames, kpiFramesSub]),
				E('div', { class: 'fx-kpi' }, [E('div', { class: 'k' }, _('Line Power & Device')), kpiVbat, kpiVbatSub]),
				kpiCardSip,
				kpiCardH248
			]),
			tabBar,
			panelHw,
			panelSip,
			panelH248
		]);

		function cleanupDetached() {
			if (typeof document !== 'undefined' && document.removeEventListener)
				document.removeEventListener('visibilitychange', onVisChange);
			if (typeof window !== 'undefined' && window.removeEventListener)
				window.removeEventListener('pagehide', onPageHide);
			poll.remove(pollFn);
		}

		function needFullConfig() {
			return (hasH248 && ((!h248Synced && !h248Dirty) || !lastH248Cfg)) ||
				(hasSip && ((!sipSynced && !sipDirty) || !lastSipCfg));
		}

		function pollFn() {
			if (!root.isConnected) {
				cleanupDetached();
				return;
			}
			if (typeof document !== 'undefined' && document.hidden)
				return;
			return refreshStatus(needFullConfig());
		}

		function onVisChange() {
			if (!root.isConnected) {
				cleanupDetached();
				return;
			}
			if (!document.hidden)
				refreshStatus(needFullConfig());
		}

		function onPageHide(ev) {
			if (lastStatus)
				writeFxsCache(lastStatus, true);
			if (!ev || !ev.persisted)
				cleanupDetached();
		}

		poll.add(pollFn, 2);
		if (typeof document !== 'undefined' && document.addEventListener)
			document.addEventListener('visibilitychange', onVisChange);
		if (typeof window !== 'undefined' && window.addEventListener)
			window.addEventListener('pagehide', onPageHide);

		return root;
	}
});
