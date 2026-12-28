#!/usr/bin/env ucode
// SPDX-License-Identifier: GPL-2.0-or-later
// Host unit tests for luci-app-bcm685xx-iptv (bcm685xx.iptv).
'use strict';

import * as iptv from 'bcm685xx.iptv';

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

/* 1. Core validators */
{
	check(iptv.valid_vid('43') === 43, 'valid_vid 43');
	check(iptv.valid_vid(4094) === 4094, 'valid_vid 4094');
	check(iptv.valid_vid(0) === null, 'valid_vid rejects 0');
	check(iptv.valid_vid(4095) === null, 'valid_vid rejects 4095');
	check(iptv.valid_vid('43a') === null, 'valid_vid rejects alpha');

	check(iptv.valid_ipv4('192.168.1.1') === true, 'valid_ipv4 ok');
	check(iptv.valid_ipv4('0.0.0.0') === true, 'valid_ipv4 0.0.0.0');
	check(iptv.valid_ipv4('256.1.1.1') === false, 'valid_ipv4 rejects 256');
	check(iptv.valid_ipv4('192.168.01.1') === false, 'valid_ipv4 rejects leading zero');

	check(iptv.valid_mcast_ipv4('239.45.3.209') === true, 'valid_mcast_ipv4 ok');
	check(iptv.valid_mcast_ipv4('224.0.1.1') === true, 'valid_mcast_ipv4 224.0.1.1 ok');
	check(iptv.valid_mcast_ipv4('224.0.0.1') === false, 'valid_mcast_ipv4 rejects link-local 224.0.0.x');
	check(iptv.valid_mcast_ipv4('192.168.1.50') === false, 'valid_mcast_ipv4 rejects unicast');

	check(iptv.valid_ip_port('10.1.2.3:8027') === true, 'valid_ip_port ok');
	check(iptv.valid_ip_port('10.1.2.3:70000') === false, 'valid_ip_port rejects >65535');
	check(iptv.valid_ip_port('10.1.2.3') === false, 'valid_ip_port requires port');

	check(iptv.valid_mac('AA:BB:CC:DD:EE:FF') === true, 'valid_mac uppercase ok');
	check(iptv.valid_mac('00:00:00:00:00:00') === false, 'valid_mac rejects all-zero');
	check(iptv.valid_mac('aa:bb:cc') === false, 'valid_mac rejects short');

	check(iptv.valid_token('my_Token-1.2') === true, 'valid_token ok');
	check(iptv.valid_token('abc;rm -rf /') === false, 'valid_token rejects shell chars');
	check(iptv.valid_ifname('pon0.43') === true, 'valid_ifname pon0.43');
	check(iptv.valid_ifname('eth0') === true, 'valid_ifname eth0');
	check(iptv.valid_ifname('bad if;name') === false, 'valid_ifname rejects spaces/semicolon');
	check(iptv.valid_ifname('..') === false, 'valid_ifname rejects ..');
	check(iptv.valid_ifname('a..b') === false, 'valid_ifname rejects embedded ..');
	check(iptv.valid_ifname('-eth0') === false, 'valid_ifname rejects leading dash');
	check(iptv.valid_ifname('eth0:1') === false, 'valid_ifname rejects colon');
	check(iptv.valid_ifname('1234567890123456') === false, 'valid_ifname rejects >15 chars');

	check(iptv.valid_vendorid('CTCIPTV') === true, 'valid_vendorid CTCIPTV');
	check(iptv.valid_vendorid('MSFT 5.0') === true, 'valid_vendorid MSFT 5.0');
	check(iptv.valid_vendorid('bad`id`') === false, 'valid_vendorid rejects backticks');
	check(iptv.valid_vendorid('bad"id') === false, 'valid_vendorid rejects quotes');
	check(iptv.valid_clientid_hex('01aabbccddeeff') === true, 'valid_clientid_hex even hex');
	check(iptv.valid_clientid_hex('01a') === false, 'valid_clientid_hex rejects odd length');
	check(iptv.valid_clientid_hex('01:aa:bb') === false, 'valid_clientid_hex rejects colons');

	check(iptv.has_ctrl_char('CTCIPTV') === false, 'has_ctrl_char clean');
	check(iptv.has_ctrl_char('CTC\nIPTV') === true, 'has_ctrl_char detects newline');
	check(iptv.clamp_int('99999', 1024, 65535, 4088) === 65535, 'clamp_int upper bound');
	check(iptv.clamp_int('abc', 1024, 65535, 4088) === 4088, 'clamp_int fallback');
}

/* 2. BCM6856 physical interface classification */
{
	let cls = iptv.classify_bcm_ifaces(
		['lo', 'pon0', 'eth0', 'eth1', 'eth2', 'eth3', 'br-lan', 'br-iptv'],
		{
			pon0: { carrier: true, operstate: 'up', speed_mbps: 2500 },
			eth0: { carrier: true, operstate: 'up', speed_mbps: 2500 },
			eth1: { carrier: true, operstate: 'up', speed_mbps: 1000 },
			eth2: { carrier: false, operstate: 'down', speed_mbps: null },
			eth3: { carrier: false, operstate: 'down', speed_mbps: null },
			'br-lan': { carrier: true, operstate: 'up', speed_mbps: null }
		}
	);
	check(length(cls.pon) === 1 && cls.pon[0].name === 'pon0', 'classifies pon0');
	check(cls.default_uplink === 'pon0', 'default_uplink prefers pon0 when present');
	check(length(cls.wan_candidates) === 2, 'identifies pon0 and eth0 2.5G as WAN/uplink candidates');
	check(length(cls.lan_ports) === 4 && cls.lan_ports[0].name === 'eth0' && cls.lan_ports[0].role === 'eth_2g5', 'classifies eth0..eth3 with eth0=eth_2g5');
	check(length(cls.bridges) === 2, 'classifies br-lan and br-iptv');

	let cls_eth = iptv.classify_bcm_ifaces(['lo', 'eth0', 'eth1', 'eth2', 'eth3', 'br-lan'], {});
	check(cls_eth.default_uplink === 'eth0', 'default_uplink falls back to eth0 when pon0 absent');

	let cls_dsa = iptv.classify_bcm_ifaces(['pon0', 'lan1', 'lan2', 'lan3', 'lan4', 'br-lan'], {});
	check(length(cls_dsa.lan_ports) === 4 && cls_dsa.lan_ports[0].role === 'dsa_lan', 'supports lan1..lan4 DSA names too');
}

/* 3. BCM6856 Runner Core 6 (m2u_tunnel) & NATC sysfs parsers */
{
	let cores_raw =
		'core0 present=1 powered=1 en=1 role=core0 role_id=10 pkts=50000 ops=45000 faults=0 hw_util_pm=125 prof_cyc=1000 pc=0x0120 stalls=12\n' +
		'core4 present=1 powered=1 en=1 role=hash_l2_fdb role_id=4 pkts=8800 ops=8800 faults=0 hw_util_pm=45 prof_cyc=1000 pc=0x0040 stalls=2\n' +
		'core6 present=1 powered=1 en=1 role=m2u_tunnel role_id=6 pkts=12000 ops=11900 faults=0 hw_util_pm=80 prof_cyc=1000 pc=0x0088 stalls=5\n';
	let cores = iptv.parse_cores_detail_raw(cores_raw);
	check(length(cores) === 3, 'parsed 3 runner cores');
	check(cores[2].id === 6 && cores[2].role === 'm2u_tunnel' && cores[2].online === true && cores[2].util_pct === 8.0, 'core6 m2u_tunnel parsed');

	let m2u_raw =
		'active=1 pkts=12000 ops=11900 mcast_v4=9500 m2u_replicas=19000 igmp=42 vxlan=0 gre=0 mapt_6in4=0 mcast_v6=12 last_vni=0 bytes=24576000 subs=2 last_grp=239.45.3.209 last_proto=17 last_port=5140\n';
	let m2u = iptv.parse_m2u_status_raw(m2u_raw);
	check(m2u.active === true && m2u.mcast_v4 === 9500 && m2u.m2u_replicas === 19000, 'm2u_status counters');
	check(m2u.igmp === 42 && m2u.subs === 2 && m2u.last_grp === '239.45.3.209' && m2u.last_port === 5140, 'm2u_status metadata');

	let m2u_off = iptv.parse_m2u_status_raw('active=0\n');
	check(m2u_off.active === false, 'm2u_status inactive handled');

	let natc_raw =
		'mapped=1 enabled=1 hw_en=1 ddr_en=1 tables_ready=1 ft_bindings=3 ft_bound_mask=0x27 active_flows=42 active_v4=38 active_v6=4 added=100 deleted=58 errors=0 bypassed_proxy=12\n';
	let natc = iptv.parse_natc_status_raw(natc_raw);
	check(natc.mapped && natc.enabled && natc.hw_en && natc.active_flows === 42, 'natc_status flags & flows');
	check(natc.ft_bindings === 3 && length(natc.ft_interfaces) === 4 && natc.ft_interfaces[0] === 'eth0', 'natc_status ft_bound_mask decoded to eth0..eth3');

	/* Runner Core 6 subscriber command builder */
	let s_ok = iptv.build_m2u_sub_cmd('add', 5, '192.168.1.50', 'AA:BB:CC:DD:EE:01');
	check(s_ok.ok === true && s_ok.cmd === 'add 5 192.168.1.50 aa:bb:cc:dd:ee:01', 'build_m2u_sub_cmd add ok');
	let s_clr = iptv.build_m2u_sub_cmd('clear', 0, '', '');
	check(s_clr.ok === true && s_clr.cmd === 'clear', 'build_m2u_sub_cmd clear ok');
	let s_bad_port = iptv.build_m2u_sub_cmd('add', 9, '192.168.1.50', 'aa:bb:cc:dd:ee:01');
	check(s_bad_port.ok === false, 'build_m2u_sub_cmd rejects port > 5');
	let s_bad_mac = iptv.build_m2u_sub_cmd('add', 5, '192.168.1.50', '00:00:00:00:00:00');
	check(s_bad_mac.ok === false, 'build_m2u_sub_cmd rejects zero MAC');
}

/* 4. Proxy & Joiner argument builders (4 engines) */
{
	let msd_cfg = {
		bind_ip: '0.0.0.0', port: 4088, ring_kb: 2048, precache_kb: 512, rcvbuf_kb: 1024,
		max_clients: 32, drop_slow: '1', rejoin_sec: 60, fcc_enabled: '1',
		fcc_addr: '10.1.2.3:8027', fcc_timeout_ms: 4000, rtsp_enabled: '1',
		rtsp_ua: 'Lavf/60.16.100', token: 'tok_1'
	};
	let devs = { ucast: 'pon0.45', mcast: 'pon0.51', igmp: 'pon0.45' };

	let a_msd = iptv.build_proxy_args('bcm685xx-iptv-msd', '/usr/sbin/bcm685xx-iptv-msd', msd_cfg, devs, null);
	check(a_msd[0] === '/usr/sbin/bcm685xx-iptv-msd' && index(a_msd, '-F') >= 0 && index(a_msd, '10.1.2.3:8027') >= 0, 'bcm685xx-iptv-msd args');
	check(index(a_msd, '-m') >= 0 && index(a_msd, 'pon0.51') >= 0 && index(a_msd, '-k') >= 0 && index(a_msd, 'tok_1') >= 0, 'bcm685xx-iptv-msd iface & token');

	let a_r2h = iptv.build_proxy_args('rtp2httpd', '/usr/bin/rtp2httpd', msd_cfg, devs, null);
	check(a_r2h[0] === '/usr/bin/rtp2httpd' && index(a_r2h, '0.0.0.0:4088') >= 0 && index(a_r2h, '-T') >= 0, 'rtp2httpd args');

	let a_lite = iptv.build_proxy_args('msd_lite', '/usr/bin/msd_lite', msd_cfg, devs, '/var/run/bcm685xx-iptv/msd_lite.conf');
	check(length(a_lite) === 3 && a_lite[1] === '-c', 'msd_lite args');

	let a_udpxy = iptv.build_proxy_args('udpxy', '/usr/bin/udpxy', msd_cfg, devs, null);
	check(a_udpxy[0] === '/usr/bin/udpxy' && index(a_udpxy, '-a') >= 0 && index(a_udpxy, 'pon0.51') >= 0, 'udpxy args');

	let xml = iptv.build_msd_lite_conf('0.0.0.0', '4088', 'pon0.51', 2048, 512, 1024, 32, 60);
	check(index(xml, '<address>0.0.0.0:4088</address>') > 0 && index(xml, '<ifName>pon0.51</ifName>') > 0, 'msd_lite XML config');

	let j = iptv.build_joiner_args({ ifname: '', rejoin_sec: 45, groups: ['239.45.3.1', '192.168.1.1', '239.45.3.1', '239.45.3.2'] }, devs);
	check(j != null && j.ifname === 'pon0.51' && j.rejoin_sec === 45 && length(j.groups) === 2, 'joiner filters invalid & duplicate groups');
}

/* 5. Lease / Option 121 / MSD status parsers */
{
	let lp = iptv.parse_lease_and_opt121_raw(
		'action=bound\nip=10.20.30.40\nrouter=10.20.30.1\ntable=108\nopt121_count=2\n',
		'10.100.0.0/16 10.20.30.1\n182.138.0.0/16 10.20.30.1\n'
	);
	check(lp.lease != null && lp.lease.ip === '10.20.30.40' && lp.lease.table === '108', 'lease.env parsed');
	check(length(lp.routes) === 2 && lp.routes[0].dest === '10.100.0.0/16', 'opt121.routes parsed');

	let st = iptv.parse_msd_status_raw('{"running":true,"active_channels":2,"active_clients":3,"total_kbps":18500}');
	check(st != null && st.running === true && st.total_kbps === 18500, 'status.json parsed');
	check(iptv.parse_msd_status_raw('{broken') === null, 'invalid status.json returns null');
}

/* 6. Proxy URL builder & batch M3U/TXT converter */
{
	check(
		iptv.build_proxy_url('192.168.1.1', 4088, 'rtp', '239.45.3.209', 5140, 'bcm685xx-iptv-msd', 'abc', '10.1.2.3:8027') ===
		'http://192.168.1.1:4088/rtp/239.45.3.209:5140?fcc=10.1.2.3:8027&token=abc',
		'build_proxy_url bcm685xx-iptv-msd with fcc & token'
	);
	check(
		iptv.build_proxy_url('192.168.1.1', 4088, 'rtp', '239.45.3.209', 5140, 'msd_lite', 'ignored', '10.1.2.3:8027') ===
		'http://192.168.1.1:4088/udp/239.45.3.209:5140',
		'build_proxy_url msd_lite forces /udp/ and strips fcc/token'
	);

	let src =
		'#EXTM3U\n' +
		'#EXTINF:-1,CCTV-1 HD\n' +
		'rtp://239.45.3.1:5140\n' +
		'CCTV-2 HD,udp://@239.45.3.2:5140\n';
	let conv = iptv.convert_playlist(src, { host: '192.168.1.1', port: 4088, engine: 'bcm685xx-iptv-msd', route_mode: 'rtp', token: 'k1' });
	check(conv.count === 2, 'convert_playlist converts 2 multicast channels');
	check(index(conv.m3u, 'http://192.168.1.1:4088/rtp/239.45.3.1:5140?token=k1') > 0, 'convert_playlist M3U output');
	check(index(conv.txt, 'CCTV-2 HD,http://192.168.1.1:4088/rtp/239.45.3.2:5140?token=k1') >= 0, 'convert_playlist TXT output');
	check(index(conv.mcast_m3u, 'udp://@239.45.3.2:5140') > 0, 'convert_playlist preserves raw mcast M3U');
}

/* 7. Stock omcproxy placeholder pruning */
{
	let deleted = [];
	let mock_u = {
		foreach: function(pkg, stype, cb) {
			if (pkg == 'omcproxy' && stype == 'proxy') {
				cb({ '.anonymous': true, '.name': 'cfg01', scope: 'global', uplink: 'wan', downlink: ['lan'] });
				cb({ '.anonymous': false, '.name': 'custom_p', scope: 'global', uplink: 'iptv', downlink: ['br-lan'] });
			}
		},
		delete: function(pkg, name) { push(deleted, name); }
	};
	let pr = iptv.prune_stock_omcproxy(mock_u);
	check(pr.removed === 1 && pr.remaining === 1 && deleted[0] === 'cfg01', 'prune_stock_omcproxy removes only stock placeholder');
}

/* 8. Direct zero-fork Runner/XRDP/FDB/PON sysfs & debugfs parsers */
{
	let ctrs = iptv.parse_natc_ctrs_raw('0 98765 123 50 2 0\n1 5432 11 4 0 0\n');
	check(ctrs.tbl0_hits === 98765 && ctrs.tbl0_miss === 123 && ctrs.tbl1_hits === 5432, 'parse_natc_ctrs_raw decodes tbl0 and tbl1');

	let fp = iptv.parse_fastpath_stats_raw('enable=1 hits=4000 v6_hits=1200 vlan=350 pppoe=90\n', true);
	check(fp.available === true && fp.hits === 4000 && fp.v6_hits === 1200 && fp.vlan === 350 && fp.pppoe === 90, 'parse_fastpath_stats_raw decodes counters');

	let fdb = iptv.parse_fdb_header_raw('active=1 hits=888 learned=12 moves=1 cam_used=5\nfdb slot=0 mac=aa:bb:cc:dd:ee:ff vid=43 port=5 hits=888\n');
	check(fdb.active === true && fdb.hits === 888 && fdb.learned === 12 && fdb.moves === 1 && fdb.cam_used === 5, 'parse_fdb_header_raw parses header only');

	let pon_h = iptv.parse_pon_hints_raw(
		'active_mode=gpon onu_state=O5 link_up=1 los=0\n',
		'rx_power_mdbm=-19450\n',
		'gpon',
		'{"mcast_vlans":[43,51]}',
		true
	);
	check(pon_h.available === true && pon_h.link_up === true && pon_h.onu_state === 'O5' && pon_h.rx_power_dbm === -19.45 && length(pon_h.mcast_vlans) === 2, 'parse_pon_hints_raw decodes sysfs + omci');

	let natc_pon = iptv.parse_natc_status_raw('mapped=1 enabled=1 ft_bindings=5 ft_bound_mask=0x67 active_flows=4\n');
	check(index(natc_pon.ft_interfaces, 'pon0') >= 0 && index(natc_pon.ft_interfaces, 'eth0') >= 0, 'parse_natc_status_raw decodes pon0 bit 6');
}

printf('bcm685xx iptv tests: %d/%d passed\n', passed, total);
if (failed > 0)
	exit(1);
exit(0);
