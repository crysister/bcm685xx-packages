/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * bcm6856_omci_mib.c - ITU-T G.988 Baseline (0x0A) + Extended (0x0B) OMCI
 *                      MIB Engine, ME 332 Security, and Datapath Graph Solver.
 */

#define _GNU_SOURCE
#include "bcm6856_omci.h"
#include "bcm6856_pon_crypto.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define NO_CREATE	0xFFu

#define SYSFS_OPTICAL_PATH	"/sys/kernel/bcm6856_pon/optical"
#define SYSFS_STATUS_PATH	"/sys/kernel/bcm6856_pon/status"
#define SYSFS_DATAPATH_CTL	"/sys/kernel/bcm6856_pon/datapath_ctl"
#define SYSFS_SERVICE_READY	"/sys/kernel/bcm6856_pon/service_ready"

/* ==================== Dynamic Table Storage ==================== */

struct me171_table {
	uint16_t count;
	uint8_t rows[OMCI_ME171_MAX_ROWS][16];
};

struct me281_tables {
	uint16_t v4_cnt;
	uint8_t v4[32][24];
	uint16_t v6_cnt;
	uint8_t v6[16][44];
};

struct me309_tables {
	uint16_t dyn_cnt;
	uint8_t dyn[32][24];
	uint16_t sta_cnt;
	uint8_t sta[32][24];
};

struct me310_tables {
	uint16_t pkg_cnt;
	uint8_t pkg[16][20];
	uint16_t prev_cnt;
	uint8_t prev[16][22];
};

/* ==================== Attribute & Schema Definitions ==================== */

struct omci_attr_def {
	uint8_t idx;		/* 1..16 (bit = 1 << (16 - idx)) */
	uint8_t len;		/* scalar byte width, or 0 for table attr */
	uint8_t rw;		/* 1 if writable via Set / SetTable */
	uint8_t create_off;	/* offset in Create contents, or NO_CREATE */
	uint8_t create_opt;	/* 1 if optional during Create */
	uint8_t is_table;	/* 1 if G.988 table attribute */
};

struct omci_me_schema {
	uint16_t class_id;
	uint8_t dynamic;	/* 1 if OLT can Create/Delete */
	uint8_t upload;		/* 1 if included in MIB Upload */
	uint8_t pm;		/* 1 if runtime-only PM ME */
	uint8_t attr_count;
	const struct omci_attr_def *attrs;
};

static const struct omci_attr_def attrs_onu_data[] = {
	{ 1, 1, 1, NO_CREATE, 0, 0 }, /* MIB data sync */
};

static const struct omci_attr_def attrs_cardholder[] = {
	{ 1, 1, 0, NO_CREATE, 0, 0 },
	{ 2, 1, 1, NO_CREATE, 0, 0 },
	{ 3, 1, 1, NO_CREATE, 0, 0 },
	{ 4, 20, 1, NO_CREATE, 0, 0 },
	{ 5, 20, 0, NO_CREATE, 0, 0 },
	{ 6, 1, 1, NO_CREATE, 0, 0 },
	{ 7, 1, 1, NO_CREATE, 0, 0 },
	{ 8, 1, 1, NO_CREATE, 0, 0 },
	{ 9, 1, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_circuit_pack[] = {
	{ 1, 1, 0, NO_CREATE, 0, 0 },
	{ 2, 1, 0, NO_CREATE, 0, 0 },
	{ 3, 8, 0, NO_CREATE, 0, 0 },
	{ 4, 14, 0, NO_CREATE, 0, 0 },
	{ 5, 4, 0, NO_CREATE, 0, 0 },
	{ 6, 1, 1, NO_CREATE, 0, 0 },
	{ 7, 1, 0, NO_CREATE, 0, 0 },
	{ 8, 1, 0, NO_CREATE, 0, 0 },
	{ 9, 20, 0, NO_CREATE, 0, 0 },
	{ 10, 1, 1, NO_CREATE, 0, 0 },
	{ 11, 1, 0, NO_CREATE, 0, 0 },
	{ 12, 1, 0, NO_CREATE, 0, 0 },
	{ 13, 1, 0, NO_CREATE, 0, 0 },
	{ 14, 4, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_sw_image[] = {
	{ 1, 14, 0, NO_CREATE, 0, 0 },
	{ 2, 1, 0, NO_CREATE, 0, 0 },
	{ 3, 1, 0, NO_CREATE, 0, 0 },
	{ 4, 1, 0, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_pptp_eth[] = {
	{ 1, 1, 1, NO_CREATE, 0, 0 },
	{ 2, 1, 0, NO_CREATE, 0, 0 },
	{ 3, 1, 1, NO_CREATE, 0, 0 },
	{ 4, 1, 1, NO_CREATE, 0, 0 },
	{ 5, 1, 1, NO_CREATE, 0, 0 },
	{ 6, 1, 0, NO_CREATE, 0, 0 },
	{ 7, 1, 0, NO_CREATE, 0, 0 },
	{ 8, 2, 1, NO_CREATE, 0, 0 },
	{ 9, 1, 1, NO_CREATE, 0, 0 },
	{ 10, 2, 1, NO_CREATE, 0, 0 },
	{ 11, 1, 1, NO_CREATE, 0, 0 },
	{ 12, 1, 1, NO_CREATE, 0, 0 },
	{ 13, 1, 1, NO_CREATE, 0, 0 },
	{ 14, 1, 1, NO_CREATE, 0, 0 },
	{ 15, 1, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_mac_bridge_svc[] = {
	{ 1, 1, 1, 0, 0, 0 },
	{ 2, 1, 1, 1, 0, 0 },
	{ 3, 1, 1, 2, 0, 0 },
	{ 4, 2, 1, 3, 0, 0 },
	{ 5, 2, 1, 5, 0, 0 },
	{ 6, 2, 1, 7, 0, 0 },
	{ 7, 2, 1, 9, 0, 0 },
	{ 8, 1, 1, 11, 0, 0 },
	{ 9, 1, 1, 12, 1, 0 },  /* optional trailing */
	{ 10, 4, 1, 13, 1, 0 }, /* optional trailing */
};

static const struct omci_attr_def attrs_mac_bridge_cfg[] = {
	{ 1, 6, 0, NO_CREATE, 0, 0 },
	{ 2, 2, 0, NO_CREATE, 0, 0 },
	{ 3, 8, 0, NO_CREATE, 0, 0 },
	{ 4, 4, 0, NO_CREATE, 0, 0 },
	{ 5, 1, 0, NO_CREATE, 0, 0 },
	{ 6, 1, 0, NO_CREATE, 0, 0 },
	{ 7, 2, 0, NO_CREATE, 0, 0 },
	{ 8, 2, 0, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_mac_bridge_port[] = {
	{ 1, 2, 1, 0, 0, 0 },
	{ 2, 1, 1, 2, 0, 0 },
	{ 3, 1, 1, 3, 0, 0 },
	{ 4, 2, 1, 4, 0, 0 },
	{ 5, 2, 1, 6, 1, 0 },  /* optional */
	{ 6, 2, 1, 8, 1, 0 },  /* optional */
	{ 7, 1, 1, 10, 1, 0 }, /* optional */
	{ 8, 1, 1, 11, 1, 0 }, /* optional */
	{ 9, 1, 1, 12, 1, 0 }, /* optional */
	{ 10, 6, 0, NO_CREATE, 0, 0 },
	{ 11, 2, 1, NO_CREATE, 0, 0 },
	{ 12, 2, 1, NO_CREATE, 0, 0 },
	{ 13, 1, 1, 13, 1, 0 }, /* optional */
	{ 14, 1, 1, NO_CREATE, 1, 0 }, /* optional RW attr 14 */
};

static const struct omci_attr_def attrs_mac_bp_des[] = {
	{ 1, 24, 0, NO_CREATE, 0, 0 },
	{ 2, 1, 0, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_empty_table[] = {
	{ 1, 0, 1, NO_CREATE, 0, 1 },
};

static const struct omci_attr_def attrs_mac_bp_preassign[] = {
	{ 1, 1, 1, NO_CREATE, 0, 0 },
	{ 2, 1, 1, NO_CREATE, 0, 0 },
	{ 3, 1, 1, NO_CREATE, 0, 0 },
	{ 4, 1, 1, NO_CREATE, 0, 0 },
	{ 5, 1, 1, NO_CREATE, 0, 0 },
	{ 6, 1, 1, NO_CREATE, 0, 0 },
	{ 7, 1, 1, NO_CREATE, 0, 0 },
	{ 8, 1, 1, NO_CREATE, 0, 0 },
	{ 9, 1, 1, NO_CREATE, 0, 0 },
	{ 10, 1, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_vlan_filter[] = {
	{ 1, 24, 1, 0, 0, 0 },
	{ 2, 1, 1, 24, 0, 0 },
	{ 3, 1, 1, 25, 0, 0 },
};

static const struct omci_attr_def attrs_dot1p_mapper[] = {
	{ 1, 2, 1, 0, 0, 0 },
	{ 2, 2, 1, 2, 0, 0 },
	{ 3, 2, 1, 4, 0, 0 },
	{ 4, 2, 1, 6, 0, 0 },
	{ 5, 2, 1, 8, 0, 0 },
	{ 6, 2, 1, 10, 0, 0 },
	{ 7, 2, 1, 12, 0, 0 },
	{ 8, 2, 1, 14, 0, 0 },
	{ 9, 2, 1, 16, 0, 0 },
	{ 10, 1, 1, 18, 1, 0 },
	{ 11, 24, 1, NO_CREATE, 0, 0 },
	{ 12, 1, 1, 19, 1, 0 },
	{ 13, 1, 1, 20, 1, 0 },
};

static const struct omci_attr_def attrs_olt_g[] = {
	{ 1, 4, 1, NO_CREATE, 0, 0 },
	{ 2, 20, 1, NO_CREATE, 0, 0 },
	{ 3, 14, 1, NO_CREATE, 0, 0 },
	{ 4, 14, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_ip_host[] = {
	{ 1, 1, 1, NO_CREATE, 0, 0 },
	{ 2, 6, 0, NO_CREATE, 0, 0 },
	{ 3, 25, 1, NO_CREATE, 0, 0 },
	{ 4, 4, 1, NO_CREATE, 0, 0 },
	{ 5, 4, 1, NO_CREATE, 0, 0 },
	{ 6, 4, 1, NO_CREATE, 0, 0 },
	{ 7, 4, 1, NO_CREATE, 0, 0 },
	{ 8, 4, 1, NO_CREATE, 0, 0 },
	{ 9, 4, 0, NO_CREATE, 0, 0 },
	{ 10, 4, 0, NO_CREATE, 0, 0 },
	{ 11, 4, 0, NO_CREATE, 0, 0 },
	{ 12, 4, 0, NO_CREATE, 0, 0 },
	{ 13, 4, 0, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_tcp_udp[] = {
	{ 1, 2, 1, 0, 1, 0 },
	{ 2, 1, 1, 2, 1, 0 },
	{ 3, 1, 1, 3, 1, 0 },
	{ 4, 2, 1, 4, 1, 0 },
};

static const struct omci_attr_def attrs_ext_vlan_tag[] = {
	{ 1, 1, 1, 0, 0, 0 },  /* Association type */
	{ 2, 2, 0, NO_CREATE, 0, 0 }, /* Max table entries (64) */
	{ 3, 2, 1, NO_CREATE, 0, 0 }, /* Input TPID */
	{ 4, 2, 1, NO_CREATE, 0, 0 }, /* Output TPID */
	{ 5, 1, 1, NO_CREATE, 0, 0 }, /* Downstream mode */
	{ 6, 0, 1, NO_CREATE, 0, 1 }, /* Tagging operation TABLE (16B rows) */
	{ 7, 2, 1, 1, 0, 0 },  /* Associated ME pointer */
	{ 8, 24, 1, NO_CREATE, 0, 0 }, /* DSCP to P-bit mapping */
};

static const struct omci_attr_def attrs_onu_g[] = {
	{ 1, 4, 0, NO_CREATE, 0, 0 },
	{ 2, 14, 0, NO_CREATE, 0, 0 },
	{ 3, 8, 0, NO_CREATE, 0, 0 },
	{ 4, 1, 0, NO_CREATE, 0, 0 },
	{ 5, 1, 0, NO_CREATE, 0, 0 },
	{ 6, 1, 1, NO_CREATE, 0, 0 },
	{ 7, 1, 1, NO_CREATE, 0, 0 },
	{ 8, 1, 0, NO_CREATE, 0, 0 },
	{ 9, 1, 0, NO_CREATE, 0, 0 },
	{ 10, 24, 0, NO_CREATE, 0, 0 },
	{ 11, 12, 0, NO_CREATE, 0, 0 },
	{ 12, 1, 1, NO_CREATE, 0, 0 },
	{ 13, 2, 0, NO_CREATE, 0, 0 }, /* G.988 Extended TC-layer options = 2B! */
};

static const struct omci_attr_def attrs_onu2_g[] = {
	{ 1, 20, 0, NO_CREATE, 0, 0 },
	{ 2, 1, 0, NO_CREATE, 0, 0 },
	{ 3, 2, 0, NO_CREATE, 0, 0 }, /* Vendor product code */
	{ 4, 1, 0, NO_CREATE, 0, 0 }, /* Security capability */
	{ 5, 1, 1, NO_CREATE, 0, 0 }, /* Security mode */
	{ 6, 2, 0, NO_CREATE, 0, 0 }, /* Total PQ num (64) */
	{ 7, 1, 0, NO_CREATE, 0, 0 }, /* Total TS num (8) */
	{ 8, 1, 0, NO_CREATE, 0, 0 }, /* Mode */
	{ 9, 2, 0, NO_CREATE, 0, 0 }, /* Total GEM ports (256) */
	{ 10, 4, 0, NO_CREATE, 0, 0 }, /* SysUpTime */
	{ 11, 2, 0, NO_CREATE, 0, 0 }, /* Connectivity capability (0x007F) */
	{ 12, 1, 1, NO_CREATE, 0, 0 }, /* Current connectivity mode */
	{ 13, 2, 0, NO_CREATE, 0, 0 }, /* QoS config flexibility */
	{ 14, 2, 1, NO_CREATE, 0, 0 }, /* PQ scale factor */
};

static const struct omci_attr_def attrs_tcont[] = {
	{ 1, 2, 1, NO_CREATE, 0, 0 },
	{ 2, 1, 0, NO_CREATE, 0, 0 },
	{ 3, 1, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_ani_g[] = {
	{ 1, 1, 0, NO_CREATE, 0, 0 },
	{ 2, 2, 0, NO_CREATE, 0, 0 },
	{ 3, 2, 1, NO_CREATE, 0, 0 },
	{ 4, 1, 0, NO_CREATE, 0, 0 },
	{ 5, 1, 0, NO_CREATE, 0, 0 },
	{ 6, 1, 1, NO_CREATE, 0, 0 },
	{ 7, 1, 1, NO_CREATE, 0, 0 },
	{ 8, 1, 1, NO_CREATE, 0, 0 },
	{ 9, 1, 1, NO_CREATE, 0, 0 },
	{ 10, 2, 0, NO_CREATE, 0, 0 },
	{ 11, 1, 1, NO_CREATE, 0, 0 },
	{ 12, 1, 1, NO_CREATE, 0, 0 },
	{ 13, 2, 0, NO_CREATE, 0, 0 },
	{ 14, 2, 0, NO_CREATE, 0, 0 },
	{ 15, 1, 1, NO_CREATE, 0, 0 },
	{ 16, 1, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_uni_g[] = {
	{ 1, 2, 1, NO_CREATE, 0, 0 },
	{ 2, 1, 1, NO_CREATE, 0, 0 },
	{ 3, 1, 0, NO_CREATE, 0, 0 },
	{ 4, 2, 1, NO_CREATE, 0, 0 },
	{ 5, 2, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_gem_iwtp[] = {
	{ 1, 2, 1, 0, 0, 0 },
	{ 2, 1, 1, 2, 0, 0 },
	{ 3, 2, 1, 3, 0, 0 },
	{ 4, 2, 1, 5, 0, 0 },
	{ 5, 1, 0, NO_CREATE, 0, 0 },
	{ 6, 1, 0, NO_CREATE, 0, 0 },
	{ 7, 2, 1, 7, 1, 0 }, /* optional */
	{ 8, 1, 1, 9, 1, 0 }, /* optional */
};

static const struct omci_attr_def attrs_gem_ctp[] = {
	{ 1, 2, 1, 0, 0, 0 },
	{ 2, 2, 1, 2, 0, 0 },
	{ 3, 1, 1, 4, 0, 0 },
	{ 4, 2, 1, 5, 0, 0 },
	{ 5, 2, 1, 7, 1, 0 },  /* optional */
	{ 6, 1, 0, NO_CREATE, 0, 0 },
	{ 7, 2, 1, 9, 1, 0 },  /* optional */
	{ 8, 1, 0, NO_CREATE, 0, 0 },
	{ 9, 2, 1, 11, 1, 0 }, /* optional */
	{ 10, 1, 1, 13, 1, 0 }, /* optional */
};

/* REAL ME 272: GAL Ethernet Profile */
static const struct omci_attr_def attrs_gal_eth_profile[] = {
	{ 1, 2, 1, 0, 1, 0 }, /* Max GEM payload size, default 1518 */
};

/* REAL ME 273 / ME 274: Threshold Data 1 / Threshold Data 2 */
static const struct omci_attr_def attrs_thresh_data[] = {
	{ 1, 4, 1, 0, 1, 0 },
	{ 2, 4, 1, 4, 1, 0 },
	{ 3, 4, 1, 8, 1, 0 },
	{ 4, 4, 1, 12, 1, 0 },
	{ 5, 4, 1, 16, 1, 0 },
	{ 6, 4, 1, 20, 1, 0 },
	{ 7, 4, 1, 24, 1, 0 },
};

static const struct omci_attr_def attrs_prio_q[] = {
	{ 1, 1, 0, NO_CREATE, 0, 0 },
	{ 2, 2, 0, NO_CREATE, 0, 0 },
	{ 3, 2, 1, NO_CREATE, 0, 0 },
	{ 4, 2, 1, NO_CREATE, 0, 0 },
	{ 5, 2, 1, NO_CREATE, 0, 0 },
	{ 6, 4, 1, NO_CREATE, 0, 0 },
	{ 7, 2, 1, NO_CREATE, 0, 0 },
	{ 8, 1, 1, NO_CREATE, 0, 0 },
	{ 9, 2, 1, NO_CREATE, 0, 0 },
	{ 10, 4, 1, NO_CREATE, 0, 0 },
	{ 11, 2, 1, NO_CREATE, 0, 0 },
	{ 12, 2, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_traf_sched[] = {
	{ 1, 2, 1, 0, 1, 0 },
	{ 2, 2, 0, 2, 1, 0 },
	{ 3, 1, 1, 4, 1, 0 },
	{ 4, 1, 1, 5, 1, 0 },
};

/* ME 280: ALL attrs 1..8 optional at Create (supports Huawei 8B CIR+PIR!) */
static const struct omci_attr_def attrs_traf_desc[] = {
	{ 1, 4, 1, 0, 1, 0 },
	{ 2, 4, 1, 4, 1, 0 },
	{ 3, 4, 1, 8, 1, 0 },
	{ 4, 4, 1, 12, 1, 0 },
	{ 5, 1, 1, 16, 1, 0 },
	{ 6, 1, 1, 17, 1, 0 },
	{ 7, 1, 1, 18, 1, 0 },
	{ 8, 1, 0, 19, 1, 0 },
};

static const struct omci_attr_def attrs_mc_gem_iwtp[] = {
	{ 1, 2, 1, 0, 0, 0 },
	{ 2, 1, 1, 2, 0, 0 },
	{ 3, 2, 1, 3, 0, 0 },
	{ 4, 2, 1, 5, 0, 0 },
	{ 5, 1, 0, NO_CREATE, 0, 0 },
	{ 6, 1, 0, NO_CREATE, 0, 0 },
	{ 7, 2, 1, 7, 1, 0 },
	{ 8, 1, 1, 9, 1, 0 },
	{ 9, 0, 1, NO_CREATE, 0, 1 },  /* IPv4 multicast addr table (24B rows) */
	{ 10, 0, 1, NO_CREATE, 0, 1 }, /* IPv6 multicast addr table (44B rows) */
};

static const struct omci_attr_def attrs_omci_cap[] = {
	{ 1, 0, 0, NO_CREATE, 0, 1 }, /* ME type table (2B BE each) */
	{ 2, 0, 0, NO_CREATE, 0, 1 }, /* Message type table (1B each) */
};

static const struct omci_attr_def attrs_mc_oper_profile[] = {
	{ 1, 1, 1, 0, 0, 0 },
	{ 2, 1, 1, 1, 0, 0 },
	{ 3, 1, 1, 2, 0, 0 },
	{ 4, 2, 1, 3, 0, 0 },
	{ 5, 1, 1, 5, 0, 0 },
	{ 6, 4, 1, 6, 0, 0 },
	{ 7, 0, 1, NO_CREATE, 0, 1 },  /* Dynamic ACL table (24B rows) */
	{ 8, 0, 1, NO_CREATE, 0, 1 },  /* Static ACL table (24B rows) */
	{ 9, 0, 0, NO_CREATE, 0, 1 },  /* Lost groups table */
	{ 10, 1, 1, 10, 1, 0 }, /* optional */
	{ 11, 4, 1, 11, 1, 0 }, /* optional */
	{ 12, 4, 1, 15, 1, 0 }, /* optional */
	{ 13, 4, 1, 19, 1, 0 }, /* optional */
	{ 14, 4, 1, NO_CREATE, 0, 0 },
	{ 15, 1, 1, NO_CREATE, 0, 0 },
	{ 16, 3, 1, 23, 1, 0 }, /* DS IGMP/mcast TCI, optional */
};

static const struct omci_attr_def attrs_mc_sub_cfg[] = {
	{ 1, 1, 1, 0, 0, 0 },
	{ 2, 2, 1, 1, 0, 0 },
	{ 3, 2, 1, 3, 1, 0 }, /* optional */
	{ 4, 4, 1, 5, 1, 0 }, /* optional */
	{ 5, 1, 1, 9, 1, 0 }, /* optional */
	{ 6, 0, 1, NO_CREATE, 0, 1 }, /* Multicast service package table (20B) */
	{ 7, 0, 1, NO_CREATE, 0, 1 }, /* Allowed preview groups table (22B) */
};

static const struct omci_attr_def attrs_mc_sub_mon[] = {
	{ 1, 1, 1, 0, 1, 0 },
	{ 2, 4, 0, NO_CREATE, 0, 0 },
	{ 3, 4, 0, NO_CREATE, 0, 0 },
	{ 4, 4, 0, NO_CREATE, 0, 0 },
	{ 5, 0, 0, NO_CREATE, 0, 1 },
};

static const struct omci_attr_def attrs_veip[] = {
	{ 1, 1, 1, NO_CREATE, 0, 0 },
	{ 2, 1, 0, NO_CREATE, 0, 0 },
	{ 3, 25, 1, NO_CREATE, 0, 0 },
	{ 4, 2, 1, NO_CREATE, 0, 0 },
	{ 5, 2, 0, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_enh_sec_ctl[] = {
	{ 1, 16, 1, NO_CREATE, 0, 0 }, /* OLT crypto capabilities */
	{ 2, 0, 1, NO_CREATE, 0, 1 },  /* OLT random challenge table */
	{ 3, 1, 1, NO_CREATE, 0, 0 },  /* OLT challenge status */
	{ 4, 1, 0, NO_CREATE, 0, 0 },  /* ONU selected crypto capabilities */
	{ 5, 0, 0, NO_CREATE, 0, 1 },  /* ONU random challenge table (48B) */
	{ 6, 0, 0, NO_CREATE, 0, 1 },  /* ONU authentication result table */
	{ 7, 0, 1, NO_CREATE, 0, 1 },  /* OLT authentication result table */
	{ 8, 1, 1, NO_CREATE, 0, 0 },  /* OLT result status */
	{ 9, 1, 0, NO_CREATE, 0, 0 },  /* ONU authentication status */
	{ 10, 16, 0, NO_CREATE, 0, 0 }, /* Master session key name */
	{ 11, 0, 1, NO_CREATE, 0, 1 }, /* Broadcast key table (18B) */
	{ 12, 2, 0, NO_CREATE, 0, 0 }, /* Effective key length */
};

static const struct omci_attr_def attrs_bbf_tr069[] = {
	{ 1, 1, 1, NO_CREATE, 0, 0 },
	{ 2, 2, 1, NO_CREATE, 0, 0 },
	{ 3, 2, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_ipv6_host[] = {
	{ 1, 1, 1, NO_CREATE, 0, 0 },
	{ 2, 6, 0, NO_CREATE, 0, 0 },
	{ 3, 25, 1, NO_CREATE, 0, 0 },
	{ 4, 16, 0, NO_CREATE, 0, 0 },
	{ 5, 16, 1, NO_CREATE, 0, 0 },
	{ 6, 16, 1, NO_CREATE, 0, 0 },
	{ 7, 16, 1, NO_CREATE, 0, 0 },
	{ 8, 16, 1, NO_CREATE, 0, 0 },
};

/* Standard 32-bit PM counter template (1B interval + 2B thresh + 14x4B) */
static const struct omci_attr_def attrs_pm_generic[] = {
	{ 1, 1, 0, NO_CREATE, 0, 0 },
	{ 2, 2, 1, 0, 1, 0 },
	{ 3, 4, 0, NO_CREATE, 0, 0 },
	{ 4, 4, 0, NO_CREATE, 0, 0 },
	{ 5, 4, 0, NO_CREATE, 0, 0 },
	{ 6, 4, 0, NO_CREATE, 0, 0 },
	{ 7, 4, 0, NO_CREATE, 0, 0 },
	{ 8, 4, 0, NO_CREATE, 0, 0 },
	{ 9, 4, 0, NO_CREATE, 0, 0 },
	{ 10, 4, 0, NO_CREATE, 0, 0 },
	{ 11, 4, 0, NO_CREATE, 0, 0 },
	{ 12, 4, 0, NO_CREATE, 0, 0 },
	{ 13, 4, 0, NO_CREATE, 0, 0 },
	{ 14, 4, 0, NO_CREATE, 0, 0 },
	{ 15, 4, 0, NO_CREATE, 0, 0 },
	{ 16, 4, 0, NO_CREATE, 0, 0 },
};

/* 64-bit PM counter template (ME 341, 425, 426, 453; 1+2+14*8 = 115B <= 128B) */
static const struct omci_attr_def attrs_pm_64[] = {
	{ 1, 1, 0, NO_CREATE, 0, 0 },
	{ 2, 2, 1, 0, 1, 0 },
	{ 3, 8, 0, NO_CREATE, 0, 0 },
	{ 4, 8, 0, NO_CREATE, 0, 0 },
	{ 5, 8, 0, NO_CREATE, 0, 0 },
	{ 6, 8, 0, NO_CREATE, 0, 0 },
	{ 7, 8, 0, NO_CREATE, 0, 0 },
	{ 8, 8, 0, NO_CREATE, 0, 0 },
	{ 9, 8, 0, NO_CREATE, 0, 0 },
	{ 10, 8, 0, NO_CREATE, 0, 0 },
	{ 11, 8, 0, NO_CREATE, 0, 0 },
	{ 12, 8, 0, NO_CREATE, 0, 0 },
	{ 13, 8, 0, NO_CREATE, 0, 0 },
	{ 14, 8, 0, NO_CREATE, 0, 0 },
	{ 15, 8, 0, NO_CREATE, 0, 0 },
	{ 16, 8, 0, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_ctc_loid[] = {
	{ 1, 4, 1, NO_CREATE, 0, 0 },
	{ 2, 24, 1, NO_CREATE, 0, 0 },
	{ 3, 12, 1, NO_CREATE, 0, 0 },
	{ 4, 1, 1, NO_CREATE, 0, 0 },
};

static const struct omci_attr_def attrs_carrier_cap[] = {
	{ 1, 4, 0, NO_CREATE, 0, 0 }, /* Operator ID: "CTC\0" / "CUC\0" */
	{ 2, 1, 0, NO_CREATE, 0, 0 }, /* Carrier spec version: 1 (CTC) / 3 (CUC) */
	{ 3, 1, 0, NO_CREATE, 0, 0 }, /* ONU type: 0=SFU, 1=HGU, 2=SBU */
	{ 4, 1, 0, NO_CREATE, 0, 0 }, /* Tx power supply control */
};

static const struct omci_attr_def attrs_vendor_stub[] = {
	{ 1, 1, 1, 0, 1, 0 },
	{ 2, 1, 1, 1, 1, 0 },
	{ 3, 2, 1, 2, 1, 0 },
	{ 4, 4, 1, 4, 1, 0 },
	{ 5, 4, 1, 8, 1, 0 },
	{ 6, 4, 1, 12, 1, 0 },
	{ 7, 4, 1, 16, 1, 0 },
	{ 8, 4, 1, 20, 1, 0 },
};

static const struct omci_attr_def attrs_hw_ff32[] = {
	{ 1, 1, 1, 0, 1, 0 },
	{ 2, 1, 1, 1, 1, 0 },
	{ 3, 1, 1, 2, 1, 0 },
	{ 4, 1, 1, 3, 1, 0 },
};

static const struct omci_attr_def attrs_hw_16x1[] = {
	{ 1, 1, 1, 0, 1, 0 },
	{ 2, 1, 1, 1, 1, 0 },
	{ 3, 1, 1, 2, 1, 0 },
	{ 4, 1, 1, 3, 1, 0 },
	{ 5, 1, 1, 4, 1, 0 },
	{ 6, 1, 1, 5, 1, 0 },
	{ 7, 1, 1, 6, 1, 0 },
	{ 8, 1, 1, 7, 1, 0 },
	{ 9, 1, 1, 8, 1, 0 },
	{ 10, 1, 1, 9, 1, 0 },
	{ 11, 1, 1, 10, 1, 0 },
	{ 12, 1, 1, 11, 1, 0 },
	{ 13, 1, 1, 12, 1, 0 },
	{ 14, 1, 1, 13, 1, 0 },
	{ 15, 1, 1, 14, 1, 0 },
	{ 16, 1, 1, 15, 1, 0 },
};

static const struct omci_me_schema g_schemas[] = {
	{ ME_ONU_DATA,           0, 0, 0, ARRAY_LEN(attrs_onu_data),        attrs_onu_data },
	{ ME_CARDHOLDER,         0, 1, 0, ARRAY_LEN(attrs_cardholder),      attrs_cardholder },
	{ ME_CIRCUIT_PACK,       0, 1, 0, ARRAY_LEN(attrs_circuit_pack),    attrs_circuit_pack },
	{ ME_SW_IMAGE,           0, 1, 0, ARRAY_LEN(attrs_sw_image),        attrs_sw_image },
	{ ME_PPTP_ETH_UNI,       0, 1, 0, ARRAY_LEN(attrs_pptp_eth),        attrs_pptp_eth },
	{ ME_PM_ETH_FRAME,       1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_MAC_BRIDGE_SVC,     1, 1, 0, ARRAY_LEN(attrs_mac_bridge_svc),  attrs_mac_bridge_svc },
	{ ME_MAC_BRIDGE_CFG,     0, 1, 0, ARRAY_LEN(attrs_mac_bridge_cfg),  attrs_mac_bridge_cfg },
	{ ME_MAC_BRIDGE_PORT,    1, 1, 0, ARRAY_LEN(attrs_mac_bridge_port), attrs_mac_bridge_port },
	{ ME_MAC_BRIDGE_PORT_DES,0, 0, 0, ARRAY_LEN(attrs_mac_bp_des),      attrs_mac_bp_des },
	{ ME_MAC_BRIDGE_PORT_FLT,0, 0, 0, ARRAY_LEN(attrs_empty_table),     attrs_empty_table },
	{ ME_MAC_BRIDGE_PORT_TBL,0, 0, 0, ARRAY_LEN(attrs_empty_table),     attrs_empty_table },
	{ ME_PM_BRIDGE,          1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_PM_BRIDGE_PORT,     1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_MAC_BP_PREASSIGN,   0, 1, 0, ARRAY_LEN(attrs_mac_bp_preassign),attrs_mac_bp_preassign },
	{ ME_VLAN_FILTER,        1, 1, 0, ARRAY_LEN(attrs_vlan_filter),     attrs_vlan_filter },
	{ ME_PM_ETH_2,           1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_DOT1P_MAPPER,       1, 1, 0, ARRAY_LEN(attrs_dot1p_mapper),    attrs_dot1p_mapper },
	{ ME_OLT_G,              0, 1, 0, ARRAY_LEN(attrs_olt_g),           attrs_olt_g },
	{ ME_IP_HOST,            0, 1, 0, ARRAY_LEN(attrs_ip_host),         attrs_ip_host },
	{ ME_TCP_UDP_CFG,        1, 1, 0, ARRAY_LEN(attrs_tcp_udp),         attrs_tcp_udp },
	{ ME_EXT_VLAN_TAG,       1, 1, 0, ARRAY_LEN(attrs_ext_vlan_tag),    attrs_ext_vlan_tag },
	{ ME_ZTE_PRIV_247,       0, 0, 0, ARRAY_LEN(attrs_vendor_stub),     attrs_vendor_stub },
	{ ME_ONU_G,              0, 1, 0, ARRAY_LEN(attrs_onu_g),           attrs_onu_g },
	{ ME_ONU2_G,             0, 1, 0, ARRAY_LEN(attrs_onu2_g),          attrs_onu2_g },
	{ ME_TCONT,              0, 1, 0, ARRAY_LEN(attrs_tcont),           attrs_tcont },
	{ ME_ANI_G,              0, 1, 0, ARRAY_LEN(attrs_ani_g),           attrs_ani_g },
	{ ME_UNI_G,              0, 1, 0, ARRAY_LEN(attrs_uni_g),           attrs_uni_g },
	{ ME_GEM_IWTP,           1, 1, 0, ARRAY_LEN(attrs_gem_iwtp),        attrs_gem_iwtp },
	{ ME_PM_GEM_PORT,        1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_GEM_CTP,            1, 1, 0, ARRAY_LEN(attrs_gem_ctp),         attrs_gem_ctp },
	{ ME_GAL_ETH_PROFILE,    1, 1, 0, ARRAY_LEN(attrs_gal_eth_profile), attrs_gal_eth_profile },
	{ ME_THRESH_DATA_1,      1, 1, 0, ARRAY_LEN(attrs_thresh_data),     attrs_thresh_data },
	{ ME_THRESH_DATA_2,      1, 1, 0, ARRAY_LEN(attrs_thresh_data),     attrs_thresh_data },
	{ ME_PRIO_Q,             0, 1, 0, ARRAY_LEN(attrs_prio_q),          attrs_prio_q },
	{ ME_TRAF_SCHED,         0, 1, 0, ARRAY_LEN(attrs_traf_sched),      attrs_traf_sched },
	{ ME_TRAF_DESC,          1, 1, 0, ARRAY_LEN(attrs_traf_desc),       attrs_traf_desc },
	{ ME_MC_GEM_IWTP,        1, 1, 0, ARRAY_LEN(attrs_mc_gem_iwtp),     attrs_mc_gem_iwtp },
	{ ME_OMCI_CAP,           0, 0, 0, ARRAY_LEN(attrs_omci_cap),        attrs_omci_cap },
	{ ME_PM_ETH_3,           1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_PM_ETH_DOWN,        1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_MC_OPER_PROFILE,    1, 1, 0, ARRAY_LEN(attrs_mc_oper_profile), attrs_mc_oper_profile },
	{ ME_MC_SUB_CFG,         1, 1, 0, ARRAY_LEN(attrs_mc_sub_cfg),      attrs_mc_sub_cfg },
	{ ME_MC_SUB_MON,         1, 1, 0, ARRAY_LEN(attrs_mc_sub_mon),      attrs_mc_sub_mon },
	{ ME_PM_FEC,             1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_PM_ETH_EXT_1,       1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_PM_ETH_EXT_2,       1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_VEIP,               0, 1, 0, ARRAY_LEN(attrs_veip),            attrs_veip },
	{ ME_ENH_SEC_CTL,        0, 1, 0, ARRAY_LEN(attrs_enh_sec_ctl),     attrs_enh_sec_ctl },
	{ ME_PM_ETH_FRAME_EXT,   1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_BBF_TR069,          0, 1, 0, ARRAY_LEN(attrs_bbf_tr069),       attrs_bbf_tr069 },
	{ ME_PM_GEM_CTP,         1, 0, 1, ARRAY_LEN(attrs_pm_64),           attrs_pm_64 },
	{ ME_PM_XGPON_TC,        1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_PM_XGPON_DS,        1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_PM_XGPON_US,        1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_IPV6_HOST,          0, 1, 0, ARRAY_LEN(attrs_ipv6_host),       attrs_ipv6_host },
	{ ME_HW_ONT_IMG_MODE,    0, 0, 0, ARRAY_LEN(attrs_vendor_stub),     attrs_vendor_stub },
	{ ME_HW_PM_351,          1, 0, 1, ARRAY_LEN(attrs_pm_generic),      attrs_pm_generic },
	{ ME_HW_PRIV_373,        0, 0, 0, ARRAY_LEN(attrs_hw_16x1),         attrs_hw_16x1 },
	{ ME_PM_ETH_64_1,        1, 0, 1, ARRAY_LEN(attrs_pm_64),           attrs_pm_64 },
	{ ME_PM_ETH_64_2,        1, 0, 1, ARRAY_LEN(attrs_pm_64),           attrs_pm_64 },
	{ ME_PM_ENH_FEC,         1, 0, 1, ARRAY_LEN(attrs_pm_64),           attrs_pm_64 },
	{ ME_CTC_LOID,           0, 0, 0, ARRAY_LEN(attrs_ctc_loid),        attrs_ctc_loid },
	{ ME_HW_PRIV_FF32,       1, 0, 0, ARRAY_LEN(attrs_hw_ff32),         attrs_hw_ff32 },
	{ ME_HW_PRIV_FF42,       1, 0, 0, ARRAY_LEN(attrs_hw_16x1),         attrs_hw_16x1 },
	{ ME_CUC_EXT_CAP,        0, 0, 0, ARRAY_LEN(attrs_carrier_cap),     attrs_carrier_cap },
	{ ME_CTC_EXT_CAP,        0, 0, 0, ARRAY_LEN(attrs_carrier_cap),     attrs_carrier_cap },
	{ ME_CTC_LOID_ALT,       0, 0, 0, ARRAY_LEN(attrs_ctc_loid),        attrs_ctc_loid },
};

/* ==================== Utility Helpers ==================== */

static uint64_t mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint32_t mono_ticks_10ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint32_t)((uint64_t)ts.tv_sec * 100ULL + (uint64_t)(ts.tv_nsec / 10000000L));
}

static void emit_event(struct omci_state *st, const char *level,
		       const char *ev, const char *detail)
{
	if (st && st->event_cb)
		st->event_cb(st->event_ctx, level, ev, detail);
}

static bool loid_me_enabled(const struct pon_daemon_config *cfg)
{
	return cfg->auth_mode == PON_AUTH_LOID ||
	       (cfg->auth_mode == PON_AUTH_AUTO && cfg->loid[0] != '\0');
}

static bool carrier_me_enabled(const struct pon_daemon_config *cfg, uint16_t cls)
{
	if (cls == ME_CTC_EXT_CAP)
		return cfg->carrier == PON_CARRIER_AUTO ||
		       cfg->carrier == PON_CARRIER_CTC ||
		       cfg->carrier == PON_CARRIER_CMCC;
	if (cls == ME_CUC_EXT_CAP)
		return cfg->carrier == PON_CARRIER_AUTO ||
		       cfg->carrier == PON_CARRIER_CUC;
	return true;
}

static const struct omci_me_schema *find_schema_cfg(const struct pon_daemon_config *cfg,
						    uint16_t cls)
{
	size_t i;

	if (cls == ME_ENH_SEC_CTL && cfg->disable_enhanced_security)
		return NULL;
	if ((cls == ME_CTC_LOID || cls == ME_CTC_LOID_ALT) && !loid_me_enabled(cfg))
		return NULL;
	if ((cls == ME_CTC_EXT_CAP || cls == ME_CUC_EXT_CAP) &&
	    !carrier_me_enabled(cfg, cls))
		return NULL;

	for (i = 0; i < ARRAY_LEN(g_schemas); i++) {
		if (g_schemas[i].class_id == cls)
			return &g_schemas[i];
	}
	return NULL;
}

static const struct omci_me_schema *find_schema_raw(uint16_t cls)
{
	size_t i;

	for (i = 0; i < ARRAY_LEN(g_schemas); i++) {
		if (g_schemas[i].class_id == cls)
			return &g_schemas[i];
	}
	return NULL;
}

static uint8_t *attr_ptr(struct omci_me_instance *me, const struct omci_me_schema *sc,
			 uint8_t attr_idx, uint8_t *out_len)
{
	size_t off = 0, i;

	for (i = 0; i < sc->attr_count; i++) {
		if (sc->attrs[i].idx == attr_idx) {
			if (sc->attrs[i].is_table || off + sc->attrs[i].len > OMCI_MAX_ME_DATA)
				return NULL;
			if (out_len)
				*out_len = sc->attrs[i].len;
			return &me->data[off];
		}
		if (!sc->attrs[i].is_table)
			off += sc->attrs[i].len;
	}
	return NULL;
}

static const uint8_t *attr_cptr(const struct omci_me_instance *me,
				const struct omci_me_schema *sc,
				uint8_t attr_idx, uint8_t *out_len)
{
	size_t off = 0, i;

	for (i = 0; i < sc->attr_count; i++) {
		if (sc->attrs[i].idx == attr_idx) {
			if (sc->attrs[i].is_table || off + sc->attrs[i].len > OMCI_MAX_ME_DATA)
				return NULL;
			if (out_len)
				*out_len = sc->attrs[i].len;
			return &me->data[off];
		}
		if (!sc->attrs[i].is_table)
			off += sc->attrs[i].len;
	}
	return NULL;
}

static void set_attr_bytes(struct omci_me_instance *me, const struct omci_me_schema *sc,
			   uint8_t idx, const void *src, size_t n)
{
	uint8_t alen = 0;
	uint8_t *dst = attr_ptr(me, sc, idx, &alen);

	if (!dst)
		return;
	memset(dst, 0, alen);
	if (src && n > 0)
		memcpy(dst, src, n < alen ? n : alen);
}

static void set_attr_padded_str(struct omci_me_instance *me, const struct omci_me_schema *sc,
				uint8_t idx, const char *s, enum pon_loid_pad pad)
{
	uint8_t alen = 0;
	uint8_t *dst = attr_ptr(me, sc, idx, &alen);
	size_t n;

	if (!dst)
		return;
	memset(dst, 0, alen);
	if (!s || !s[0])
		return;
	n = strlen(s);
	if (n > alen)
		n = alen;
	if (pad == PON_PAD_LEADING)
		memcpy(dst + (alen - n), s, n);
	else
		memcpy(dst, s, n);
}

static void set_attr_str(struct omci_me_instance *me, const struct omci_me_schema *sc,
			 uint8_t idx, const char *s)
{
	set_attr_padded_str(me, sc, idx, s, PON_PAD_TRAILING);
}

static void set_attr_u8(struct omci_me_instance *me, const struct omci_me_schema *sc,
			uint8_t idx, uint8_t v)
{
	set_attr_bytes(me, sc, idx, &v, 1);
}

static void set_attr_be16(struct omci_me_instance *me, const struct omci_me_schema *sc,
			  uint8_t idx, uint16_t v)
{
	uint8_t b[2];

	pon_put_be16(b, v);
	set_attr_bytes(me, sc, idx, b, 2);
}

static void set_attr_be32(struct omci_me_instance *me, const struct omci_me_schema *sc,
			  uint8_t idx, uint32_t v)
{
	uint8_t b[4];

	pon_put_be32(b, v);
	set_attr_bytes(me, sc, idx, b, 4);
}

static struct omci_me_instance *find_me(struct omci_state *st, uint16_t cls, uint16_t inst)
{
	size_t i;

	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
		if (st->mes[i].used && st->mes[i].class_id == cls &&
		    st->mes[i].inst_id == inst)
			return &st->mes[i];
	}
	return NULL;
}

static struct omci_me_instance *find_me_resolve(struct omci_state *st,
						uint16_t cls, uint16_t inst)
{
	struct omci_me_instance *me = find_me(st, cls, inst);

	/* ANI-G optional alias inst=1 -> 0x8001 */
	if (!me && cls == ME_ANI_G && inst == 1u)
		me = find_me(st, ME_ANI_G, 0x8001u);
	return me;
}

static void free_me_slot(struct omci_me_instance *me)
{
	if (!me)
		return;
	free(me->ext_data);
	me->ext_data = NULL;
	me->used = 0;
}

static struct omci_me_instance *alloc_me(struct omci_state *st, uint16_t cls,
					 uint16_t inst, bool olt_created)
{
	size_t i;

	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
		if (!st->mes[i].used) {
			memset(&st->mes[i], 0, sizeof(st->mes[i]));
			st->mes[i].used = 1;
			st->mes[i].olt_created = olt_created ? 1 : 0;
			st->mes[i].class_id = cls;
			st->mes[i].inst_id = inst;
			return &st->mes[i];
		}
	}
	return NULL;
}

static void init_me171_defaults(struct omci_me_instance *me)
{
	struct me171_table *t = calloc(1, sizeof(*t));
	static const uint8_t def_rows[3][16] = {
		/* Untagged default rule: (0xF8000000, 0xF8000000) -> (0x000F0000, 0x000F0000) */
		{ 0xF8, 0x00, 0x00, 0x00, 0xF8, 0x00, 0x00, 0x00,
		  0x00, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00 },
		/* Single-tagged default rule: (0xF8000000, 0xE8000000) -> (0x000F0000, 0x000F0000) */
		{ 0xF8, 0x00, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00,
		  0x00, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00 },
		/* Double-tagged default rule: (0xE8000000, 0xE8000000) -> (0x000F0000, 0x000F0000) */
		{ 0xE8, 0x00, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00,
		  0x00, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00 },
	};
	const struct omci_me_schema *sc = find_schema_raw(ME_EXT_VLAN_TAG);

	if (t) {
		t->count = 3;
		memcpy(t->rows, def_rows, sizeof(def_rows));
		me->ext_data = t;
	}
	if (sc) {
		set_attr_be16(me, sc, 2, OMCI_ME171_MAX_ROWS);
		set_attr_be16(me, sc, 3, 0x8100u);
		set_attr_be16(me, sc, 4, 0x8100u);
		set_attr_u8(me, sc, 5, 0);
	}
}

static bool write_sysfs_file(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return false;
	n = write(fd, val, strlen(val));
	close(fd);
	return n == (ssize_t)strlen(val);
}

/* ==================== Config & Identity Helpers ==================== */

void omci_config_defaults(struct pon_daemon_config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	snprintf(cfg->vendor_id, sizeof(cfg->vendor_id), "%s", "TYGC");
	cfg->vendor_id_explicit = false;
	snprintf(cfg->serial_number, sizeof(cfg->serial_number), "%s", "TYGC00000001");
	cfg->onu_mac[0] = 0x02;
	cfg->onu_mac[1] = 0x68;
	cfg->onu_mac[2] = 0x56;
	cfg->onu_mac[3] = 0x00;
	cfg->onu_mac[4] = 0x00;
	cfg->onu_mac[5] = 0x01;
	cfg->has_onu_mac = false;
	snprintf(cfg->equipment_id, sizeof(cfg->equipment_id), "%s", "TEWA-1108V");
	snprintf(cfg->oam_model, sizeof(cfg->oam_model), "%s", "TEWA-1108V");
	snprintf(cfg->hwver, sizeof(cfg->hwver), "%s", "V1.0");
	snprintf(cfg->swver, sizeof(cfg->swver), "%s", "ImmortalWrt618");
	snprintf(cfg->operator_id, sizeof(cfg->operator_id), "%s", "CTC");
	cfg->omcc_version = 0xA0u;
	cfg->omci_extended = true;
	cfg->vendor_product_code = 0x0000u;
	cfg->veip_entity_id = 0x0A01u;
	cfg->disable_enhanced_security = false;
	cfg->auth_mode = PON_AUTH_AUTO;
	cfg->carrier = PON_CARRIER_AUTO;
	cfg->onu_type = PON_ONU_HGU;
	cfg->loid_pad_omci = PON_PAD_TRAILING;
	cfg->loid_pad_oam = PON_PAD_LEADING;
	cfg->zero_psk_mode = PON_ZPSK_ZERO16;
	cfg->huawei_compat = false;
	cfg->oam_sn_format = PON_OAM_SN_AUTO;
	cfg->ctc_oui[0] = 0x11;
	cfg->ctc_oui[1] = 0x11;
	cfg->ctc_oui[2] = 0x11;
	cfg->llid_count = 1;
	cfg->lan_ports = 4;
	cfg->force_service_ready = false;
}

void omci_parse_psk(struct pon_daemon_config *cfg)
{
	size_t len = strlen(cfg->omci_psk_str);
	bool all_zero = true;
	size_t i;

	memset(cfg->omci_psk, 0, sizeof(cfg->omci_psk));
	cfg->has_omci_psk = false;
	if (len == 0)
		return;

	if (len == 32 && pon_decode_hex(cfg->omci_psk_str, cfg->omci_psk, 16)) {
		/* decoded 32-char hex PSK */
	} else {
		size_t n = len < 16 ? len : 16;
		memcpy(cfg->omci_psk, cfg->omci_psk_str, n);
	}
	for (i = 0; i < 16; i++) {
		if (cfg->omci_psk[i] != 0)
			all_zero = false;
	}
	cfg->has_omci_psk = !all_zero;
}

void omci_encode_serial(const char *vendor, const char *serial, uint8_t out[8])
{
	size_t len = serial ? strlen(serial) : 0;
	size_t i;

	memset(out, 0, 8);
	if (len == 16 && pon_decode_hex(serial, out, 8))
		return;
	if (len == 12) {
		bool ok = true;
		memcpy(out, serial, 4);
		for (i = 0; i < 4; i++) {
			int hi = pon_hex_nibble(serial[4 + i * 2]);
			int lo = pon_hex_nibble(serial[5 + i * 2]);
			if (hi < 0 || lo < 0) {
				ok = false;
				break;
			}
			out[4 + i] = (uint8_t)((hi << 4) | lo);
		}
		if (ok)
			return;
	}
	if (len > 0) {
		memcpy(out, serial, len < 8 ? len : 8);
		return;
	}
	if (vendor && vendor[0])
		memcpy(out, vendor, strlen(vendor) < 4 ? strlen(vendor) : 4);
	else
		memcpy(out, "TYGC", 4);
	out[7] = 0x01;
}

void omci_effective_vendor(const struct pon_daemon_config *cfg, char out[5])
{
	uint8_t sn[8];
	bool ascii = true;
	int i;

	memset(out, 0, 5);
	if (cfg->vendor_id_explicit && cfg->vendor_id[0]) {
		size_t n = strlen(cfg->vendor_id);
		memcpy(out, cfg->vendor_id, n < 4 ? n : 4);
		return;
	}
	omci_encode_serial(cfg->vendor_id, cfg->serial_number, sn);
	for (i = 0; i < 4; i++) {
		if (sn[i] < 0x21u || sn[i] > 0x7Eu) {
			ascii = false;
			break;
		}
	}
	if (ascii) {
		memcpy(out, sn, 4);
		return;
	}
	if (cfg->vendor_id[0]) {
		size_t n = strlen(cfg->vendor_id);
		memcpy(out, cfg->vendor_id, n < 4 ? n : 4);
	} else {
		memcpy(out, "TYGC", 4);
	}
}

/* ==================== Live Telemetry Refresh ==================== */

static uint16_t mdbm_to_anig_power(int32_t mdbm)
{
	int32_t scaled;

	if (mdbm <= -99000)
		return 0x8000u;
	scaled = (mdbm >= 0) ? (mdbm + 1) / 2 : (mdbm - 1) / 2;
	if (scaled > 32767)
		scaled = 32767;
	if (scaled < -32767)
		scaled = -32767;
	return (uint16_t)(int16_t)scaled;
}

void omci_refresh_optical(struct omci_state *st)
{
	struct omci_me_instance *ani = find_me(st, ME_ANI_G, 0x8001u);
	const struct omci_me_schema *sc = find_schema_raw(ME_ANI_G);
	FILE *fp;
	char buf[768];
	size_t n;
	char *p;
	int32_t rx_mdbm = -100000, tx_mdbm = -100000;
	uint16_t rx_0p1uw = 0u, tx_0p1uw = 0u;
	int32_t temp_mc = 40000;
	uint32_t vcc_uv = 3300000u, bias_ua = 10000u;
	uint16_t old_rx_attr = 0x8000u, old_tx_attr = 0x8000u;
	uint16_t new_rx_attr, new_tx_attr;
	const uint8_t *p_old;

	if (!ani || !sc)
		return;

	p_old = attr_cptr(ani, sc, 10, NULL);
	if (p_old)
		old_rx_attr = pon_get_be16(p_old);
	p_old = attr_cptr(ani, sc, 14, NULL);
	if (p_old)
		old_tx_attr = pon_get_be16(p_old);

	fp = st->skip_sysfs_sync ? NULL : fopen(SYSFS_OPTICAL_PATH, "r");
	if (fp) {
		n = fread(buf, 1, sizeof(buf) - 1, fp);
		fclose(fp);
		buf[n] = '\0';

		st->ddm.valid = true;
		if ((p = strstr(buf, "temperature_mc=")) != NULL)
			temp_mc = (int32_t)strtol(p + 15, NULL, 10);
		if ((p = strstr(buf, "voltage_uv=")) != NULL)
			vcc_uv = (uint32_t)strtoul(p + 11, NULL, 10);
		if ((p = strstr(buf, "tx_bias_ua=")) != NULL)
			bias_ua = (uint32_t)strtoul(p + 11, NULL, 10);
		if ((p = strstr(buf, "rx_power_mdbm=")) != NULL)
			rx_mdbm = (int32_t)strtol(p + 14, NULL, 10);
		if ((p = strstr(buf, "tx_power_mdbm=")) != NULL)
			tx_mdbm = (int32_t)strtol(p + 14, NULL, 10);
		if ((p = strstr(buf, "rx_power_0p1uw=")) != NULL)
			rx_0p1uw = (uint16_t)strtoul(p + 15, NULL, 10);
		if ((p = strstr(buf, "tx_power_0p1uw=")) != NULL)
			tx_0p1uw = (uint16_t)strtoul(p + 15, NULL, 10);
		if ((p = strstr(buf, "los=")) != NULL)
			st->ddm.los = (uint8_t)(strtol(p + 4, NULL, 10) != 0);
		if ((p = strstr(buf, "tx_fault=")) != NULL)
			st->ddm.tx_fault = (uint8_t)(strtol(p + 9, NULL, 10) != 0);

		/* 3-try non-zero TX cache to ride out brief burst-mode DDM zero reads */
		if (tx_mdbm > -99000) {
			st->ddm.last_good_tx_mdbm = tx_mdbm;
			st->ddm.tx_dark_retries = 0;
		} else if (st->ddm.last_good_tx_mdbm > -99000 &&
			   st->ddm.tx_dark_retries < 3) {
			st->ddm.tx_dark_retries++;
			tx_mdbm = st->ddm.last_good_tx_mdbm;
		}

		st->ddm.temp_mc = temp_mc;
		st->ddm.vcc_uv = vcc_uv;
		st->ddm.tx_bias_ua = bias_ua;
		st->ddm.rx_mdbm = rx_mdbm;
		st->ddm.tx_mdbm = tx_mdbm;
		st->ddm.rx_power_0p1uw = rx_0p1uw;
		st->ddm.tx_power_0p1uw = tx_0p1uw;
	} else if (!st->ddm.valid) {
		/* Clean defaults when running on host without kernel sysfs */
		st->ddm.temp_mc = 40000;
		st->ddm.vcc_uv = 3300000u;
		st->ddm.tx_bias_ua = 10000u;
		st->ddm.rx_mdbm = -100000;
		st->ddm.tx_mdbm = -100000;
		st->ddm.rx_power_0p1uw = 0u;
		st->ddm.tx_power_0p1uw = 0u;
		st->ddm.last_good_tx_mdbm = -100000;
	}

	new_rx_attr = mdbm_to_anig_power(st->ddm.rx_mdbm);
	new_tx_attr = mdbm_to_anig_power(st->ddm.tx_mdbm);
	set_attr_be16(ani, sc, 10, new_rx_attr);
	set_attr_be16(ani, sc, 14, new_tx_attr);

	/* Invalidate cached ANI-G GET replies whenever live DDM optical power changes */
	if (new_rx_attr != old_rx_attr || new_tx_attr != old_tx_attr)
		omci_invalidate_retx_class(st, ME_ANI_G);
}

void omci_refresh_eth_carriers(struct omci_state *st)
{
	const struct omci_me_schema *sc = find_schema_raw(ME_PPTP_ETH_UNI);
	uint16_t i;

	if (!sc)
		return;
	for (i = 0; i < 4; i++) {
		struct omci_me_instance *me = find_me(st, ME_PPTP_ETH_UNI, (uint16_t)(0x0101u + i));
		char path[64], buf[8];
		FILE *fp;
		uint8_t oper = 1; /* G.988: 0=enabled/up, 1=disabled/down */

		if (!me)
			continue;
		snprintf(path, sizeof(path), "/sys/class/net/eth%u/carrier", (unsigned int)i);
		fp = fopen(path, "r");
		if (fp) {
			if (fgets(buf, sizeof(buf), fp) && buf[0] == '1')
				oper = 0;
			fclose(fp);
		}
		set_attr_u8(me, sc, 6, oper);
		set_attr_u8(me, sc, 7, oper == 0 ? (i == 0 ? 0x04u : 0x03u) : 0x00u);
	}
}

/* ==================== Async Frame Queue (AVCs, Alarms, TestResult) ==================== */

static void omci_compute_mic_or_crc(const struct omci_state *st,
				    const uint8_t *pdu, size_t pdu_len,
				    bool use_crc_fallback, uint8_t out[4])
{
	if (st && st->me332.omci_ik_valid &&
	    pdu_len <= OMCI_EXT_HDR_LEN + OMCI_EXT_MAX_CONTENT) {
		/* ITU-T G.987.3 §15.5.4 / G.988 §B.2.1: upstream direction = 0x02 */
		uint8_t msg[1 + OMCI_EXT_HDR_LEN + OMCI_EXT_MAX_CONTENT];
		uint8_t mac[16];

		msg[0] = 0x02u;
		memcpy(&msg[1], pdu, pdu_len);
		pon_aes128_cmac(st->me332.omci_ik, msg, 1u + pdu_len, mac);
		memcpy(out, mac, 4);
		memset(mac, 0, sizeof(mac));
		return;
	}
	if (use_crc_fallback) {
		uint32_t crc = pon_aal5_crc32(pdu, pdu_len);
		pon_put_be32(out, crc);
	} else {
		memset(out, 0, 4);
	}
}

static void queue_async_frame(struct omci_state *st, uint8_t dev_id, uint16_t tci,
			      uint8_t mt, uint16_t cls, uint16_t inst,
			      const uint8_t *content, size_t content_len)
{
	struct omci_async_frame *slot;
	uint8_t *f;

	if (st->async_count >= OMCI_ASYNC_TX_QUEUE)
		return;

	slot = &st->async_q[st->async_tail];
	f = slot->data;
	memset(f, 0, sizeof(slot->data));

	if (dev_id == OMCI_DEV_EXTENDED) {
		size_t clen = content_len > OMCI_EXT_MAX_CONTENT ?
			      OMCI_EXT_MAX_CONTENT : content_len;
		pon_put_be16(&f[0], tci);
		f[2] = (uint8_t)(mt & 0x1Fu); /* DB=0, AR=0, AK=0 */
		f[3] = OMCI_DEV_EXTENDED;
		pon_put_be16(&f[4], cls);
		pon_put_be16(&f[6], inst);
		pon_put_be16(&f[8], (uint16_t)clen);
		if (content && clen > 0)
			memcpy(&f[10], content, clen);
		/* 4-byte MIC (XG-PON1/XGS-PON) or AAL5 CRC-32 (GPON Extended 0x0B) */
		omci_compute_mic_or_crc(st, f, OMCI_EXT_HDR_LEN + clen, true,
					&f[10 + clen]);
		slot->len = (uint16_t)(OMCI_EXT_HDR_LEN + clen + OMCI_EXT_MIC_LEN);
	} else if (st->base_44b) {
		size_t clen = content_len > 32u ? 32u : content_len;
		pon_put_be16(&f[0], tci);
		f[2] = (uint8_t)(mt & 0x1Fu);
		f[3] = OMCI_DEV_BASELINE;
		pon_put_be16(&f[4], cls);
		pon_put_be16(&f[6], inst);
		if (content && clen > 0)
			memcpy(&f[8], content, clen);
		/* 44B XG-PON1 Baseline 0x0A: 40B PDU + 4B AES-CMAC-128 MIC */
		omci_compute_mic_or_crc(st, f, 40u, false, &f[40]);
		slot->len = OMCI_BASE_PDU_LEN;
	} else {
		size_t clen = content_len > 32u ? 32u : content_len;
		uint32_t crc;
		pon_put_be16(&f[0], tci);
		f[2] = (uint8_t)(mt & 0x1Fu);
		f[3] = OMCI_DEV_BASELINE;
		pon_put_be16(&f[4], cls);
		pon_put_be16(&f[6], inst);
		if (content && clen > 0)
			memcpy(&f[8], content, clen);
		pon_put_be16(&f[42], OMCI_BASE_SDU_TRAILER);
		crc = pon_aal5_crc32(f, OMCI_BASE_PDU_LEN);
		pon_put_be32(&f[44], crc);
		slot->len = OMCI_BASE_FRAME_LEN;
	}

	st->async_tail = (uint8_t)((st->async_tail + 1u) % OMCI_ASYNC_TX_QUEUE);
	st->async_count++;
}

static void queue_avc(struct omci_state *st, uint8_t dev_id, uint16_t prio_tci,
		      uint16_t cls, uint16_t inst, uint16_t attr_mask,
		      const uint8_t *val, size_t val_len)
{
	uint8_t buf[64];
	size_t n = val_len > 60u ? 60u : val_len;

	pon_put_be16(&buf[0], attr_mask);
	if (val && n > 0)
		memcpy(&buf[2], val, n);
	queue_async_frame(st, dev_id, (uint16_t)(prio_tci & 0x8000u),
			  OMCI_MT_AVC, cls, inst, buf, 2u + n);
}

bool omci_pop_async_tx(struct omci_state *st, uint8_t *out, size_t out_cap,
		       size_t *out_len)
{
	struct omci_async_frame *slot;

	if (!st || !out || !out_len || st->async_count == 0)
		return false;
	slot = &st->async_q[st->async_head];
	if (slot->len > out_cap)
		return false;
	memcpy(out, slot->data, slot->len);
	*out_len = slot->len;
	st->async_head = (uint8_t)((st->async_head + 1u) % OMCI_ASYNC_TX_QUEUE);
	st->async_count--;
	st->async_tx_frames++;
	st->tx_frames++;
	if (slot->data[3] == OMCI_DEV_EXTENDED)
		st->ext_tx_frames++;
	return true;
}

/* ==================== ME 332 Enhanced Security Engine ==================== */

static void me332_reset_state(struct omci_state *st)
{
	struct omci_me332_state *m = &st->me332;
	struct omci_me_instance *me;
	const struct omci_me_schema *sc = find_schema_raw(ME_ENH_SEC_CTL);

	memset(m, 0, sizeof(*m));
	m->selected_algo = 1; /* AES-CMAC-128 default */
	m->auth_status = 1;   /* Waiting for OLT challenge */
	memset(m->msk_name, 0xFF, 16);

	if ((me = find_me(st, ME_ENH_SEC_CTL, 0)) && sc) {
		set_attr_u8(me, sc, 4, m->selected_algo);
		set_attr_u8(me, sc, 9, m->auth_status);
		set_attr_bytes(me, sc, 10, m->msk_name, 16);
		set_attr_be16(me, sc, 12, 16u);
	}
}

static void me332_prf(uint8_t algo, const uint8_t key[16],
		      const uint8_t *msg, size_t msg_len,
		      uint8_t out[32], uint8_t *out_len)
{
	if (algo == 2) {
		pon_hmac_sha256(key, 16, msg, msg_len, out);
		*out_len = 32;
	} else {
		pon_aes128_cmac(key, msg, msg_len, out);
		*out_len = 16;
	}
}

static size_t me332_collect_olt_chal(const struct omci_me332_state *m, bool zte17,
				     uint8_t *out, size_t cap)
{
	size_t pos = 0;
	uint8_t i;

	for (i = 0; i < m->olt_chal_count; i++) {
		if (zte17) {
			if (pos + 17u > cap)
				break;
			out[pos++] = m->olt_chal_row_num[i];
			memcpy(&out[pos], m->olt_chal_rows[i], 16);
			pos += 16;
		} else {
			if (pos + 16u > cap)
				break;
			memcpy(&out[pos], m->olt_chal_rows[i], 16);
			pos += 16;
		}
	}
	return pos;
}

static void me332_run_step1(struct omci_state *st, uint8_t dev_id, uint16_t req_tci)
{
	struct omci_me332_state *m = &st->me332;
	struct omci_me_instance *me = find_me(st, ME_ENH_SEC_CTL, 0);
	const struct omci_me_schema *sc = find_schema_raw(ME_ENH_SEC_CTL);
	uint8_t cap, algo = 1;
	uint8_t msg[1 + OMCI_ME332_MAX_CHAL_ROWS * 17 + 48 + 8];
	size_t pos = 0, i;
	uint8_t sn[8], psk[16];
	uint8_t len4[4];

	if (!me || !sc)
		return;

	/* Select crypto algorithm from Attr 1 (byte 15, fallback byte 0) */
	cap = m->olt_crypto_cap[15] ? m->olt_crypto_cap[15] : m->olt_crypto_cap[0];
	if ((cap & 0x02u) &&
	    (!(cap & 0x01u) || memcmp(st->olt_vendor, "HWTC", 4) == 0))
		algo = 2; /* HMAC-SHA-256 */
	else
		algo = 1; /* AES-CMAC-128 */
	m->selected_algo = algo;
	set_attr_u8(me, sc, 4, algo);

	/* Generate 48B (3x16B) non-zero ONU challenge bytes (wrap 0x00 -> 0x01) */
	pon_random_bytes(m->onu_chal, sizeof(m->onu_chal));
	for (i = 0; i < sizeof(m->onu_chal); i++) {
		if (m->onu_chal[i] == 0x00u)
			m->onu_chal[i] = 0x01u;
	}

	/* Build M1 = selected_algo || OLT_chal || ONU_chal(48) || 0x00*8 */
	msg[pos++] = algo;
	pos += me332_collect_olt_chal(m, false, &msg[pos], sizeof(msg) - pos - 56u);
	memcpy(&msg[pos], m->onu_chal, 48);
	pos += 48;
	memset(&msg[pos], 0, 8);
	pos += 8;

	omci_encode_serial(st->cfg.vendor_id, st->cfg.serial_number, sn);

	if (st->cfg.has_omci_psk) {
		me332_prf(algo, st->cfg.omci_psk, msg, pos,
			  m->onu_auth_res, &m->onu_auth_res_len);
	} else {
		switch (st->cfg.zero_psk_mode) {
		case PON_ZPSK_SN_REPEAT:
			memcpy(&psk[0], sn, 8);
			memcpy(&psk[8], sn, 8);
			me332_prf(algo, psk, msg, pos,
				  m->onu_auth_res, &m->onu_auth_res_len);
			break;
		case PON_ZPSK_CMAC_ZERO:
			memset(psk, 0, sizeof(psk));
			me332_prf(algo, psk, msg, pos,
				  m->onu_auth_res, &m->onu_auth_res_len);
			break;
		case PON_ZPSK_ZERO16:
		default:
			/* Huawei MA5800T default: 16/32 zero bytes, never error 9 */
			m->onu_auth_res_len = (algo == 2) ? 32u : 16u;
			memset(m->onu_auth_res, 0, sizeof(m->onu_auth_res));
			break;
		}
	}

	m->step1_done = true;
	m->auth_status = 2; /* ONU auth ready */
	set_attr_u8(me, sc, 9, m->auth_status);

	/* Queue AVCs in G.988 order: Attr 5 (table len), Attr 6 (table len), Attr 9 (2) */
	pon_put_be32(len4, 48u);
	queue_avc(st, dev_id, req_tci, ME_ENH_SEC_CTL, 0, 0x0800u, len4, 4);
	pon_put_be32(len4, (uint32_t)m->onu_auth_res_len);
	queue_avc(st, dev_id, req_tci, ME_ENH_SEC_CTL, 0, 0x0400u, len4, 4);
	queue_avc(st, dev_id, req_tci, ME_ENH_SEC_CTL, 0, 0x0080u, &m->auth_status, 1);
}

static void read_kernel_pon_tag(const struct omci_state *st, uint8_t pon_tag[8])
{
	FILE *fp;
	char buf[1024];
	size_t n;
	char *p;

	memset(pon_tag, 0, 8);
	if (st->skip_sysfs_sync)
		return;
	fp = fopen(SYSFS_STATUS_PATH, "r");
	if (!fp)
		return;
	n = fread(buf, 1, sizeof(buf) - 1, fp);
	fclose(fp);
	buf[n] = '\0';
	p = strstr(buf, "pon_tag=");
	if (p) {
		char hex[17];
		size_t i;
		p += 8;
		for (i = 0; i < 16 && p[i] && p[i] != '\n' && p[i] != ' '; i++)
			hex[i] = p[i];
		hex[i] = '\0';
		if (i == 16)
			(void)pon_decode_hex(hex, pon_tag, 8);
	}
}

static void derive_g987_ploam_ik(const struct omci_state *st,
				 const uint8_t msk[16], const uint8_t sn[8],
				 uint8_t ploam_ik[16], uint8_t omci_ik[16],
				 uint8_t kek[16])
{
	/* ITU-T G.987.3 §15.2 / Table 15.1:
	 *   SK       = AES-CMAC-128(MSK, SN(8) || PON-TAG(8) || "SessionK")
	 *   PLOAM_IK = AES-CMAC-128(SK,  0x504c4f414d496e7465677274794b6579) ("PLOAMIntegrtyKey")
	 *   OMCI_IK  = AES-CMAC-128(SK,  0x4f4d4349496e746567726974794b6579) ("OMCIIntegrityKey")
	 *   KEK      = AES-CMAC-128(SK,  0x4b6579456e6372797074696f6e4b6579) ("KeyEncryptionKey")
	 */
	static const uint8_t label_sk[8] = {
		0x53, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x4b
	};
	static const uint8_t label_pik[16] = {
		0x50, 0x4c, 0x4f, 0x41, 0x4d, 0x49, 0x6e, 0x74,
		0x65, 0x67, 0x72, 0x74, 0x79, 0x4b, 0x65, 0x79
	};
	static const uint8_t label_oik[16] = {
		0x4f, 0x4d, 0x43, 0x49, 0x49, 0x6e, 0x74, 0x65,
		0x67, 0x72, 0x69, 0x74, 0x79, 0x4b, 0x65, 0x79
	};
	static const uint8_t label_kek[16] = {
		0x4b, 0x65, 0x79, 0x45, 0x6e, 0x63, 0x72, 0x79,
		0x70, 0x74, 0x69, 0x6f, 0x6e, 0x4b, 0x65, 0x79
	};
	uint8_t pon_tag[8], sk_in[24], sk[16];

	read_kernel_pon_tag(st, pon_tag);
	memcpy(&sk_in[0], sn, 8);
	memcpy(&sk_in[8], pon_tag, 8);
	memcpy(&sk_in[16], label_sk, 8);
	pon_aes128_cmac(msk, sk_in, sizeof(sk_in), sk);
	pon_aes128_cmac(sk, label_pik, sizeof(label_pik), ploam_ik);
	pon_aes128_cmac(sk, label_oik, sizeof(label_oik), omci_ik);
	pon_aes128_cmac(sk, label_kek, sizeof(label_kek), kek);

	memset(sk_in, 0, sizeof(sk_in));
	memset(sk, 0, sizeof(sk));
}

bool omci_flush_pending_hw_keys(struct omci_state *st)
{
	char cmd[64];
	int pos, i;
	bool flushed = false;

	if (!st)
		return false;

	if (st->me332.ploam_ik_pending) {
		pos = snprintf(cmd, sizeof(cmd), "ploam_ik ");
		for (i = 0; i < 16 && pos + 2 < (int)sizeof(cmd); i++)
			pos += snprintf(&cmd[pos], sizeof(cmd) - (size_t)pos,
					"%02x", (unsigned int)st->me332.ploam_ik[i]);
		if (pos + 1 < (int)sizeof(cmd)) {
			cmd[pos++] = '\n';
			cmd[pos] = '\0';
		}

		if (!st->skip_sysfs_sync)
			(void)write_sysfs_file(SYSFS_DATAPATH_CTL, cmd);

		memset(cmd, 0, sizeof(cmd));
		st->me332.ploam_ik_pending = false;
		st->me332.ploam_ik_installed = true;
		flushed = true;
		emit_event(st, "info", "omci_me332_ploam_ik",
			   "Plumbed ME 332 derived PLOAM_IK to hardware MAC");
	}

	if (st->me332.kek_pending) {
		pos = snprintf(cmd, sizeof(cmd), "kek ");
		for (i = 0; i < 16 && pos + 2 < (int)sizeof(cmd); i++)
			pos += snprintf(&cmd[pos], sizeof(cmd) - (size_t)pos,
					"%02x", (unsigned int)st->me332.kek[i]);
		if (pos + 1 < (int)sizeof(cmd)) {
			cmd[pos++] = '\n';
			cmd[pos] = '\0';
		}

		if (!st->skip_sysfs_sync)
			(void)write_sysfs_file(SYSFS_DATAPATH_CTL, cmd);

		memset(cmd, 0, sizeof(cmd));
		st->me332.kek_pending = false;
		st->me332.kek_installed = true;
		flushed = true;
		emit_event(st, "info", "omci_me332_kek",
			   "Plumbed ME 332 derived KEK to hardware MAC");
	}

	return flushed;
}

static void me332_run_step2(struct omci_state *st, uint8_t dev_id, uint16_t req_tci)
{
	static const uint8_t pi_const[16] = {
		0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
		0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93
	};
	static const uint8_t compat_psk[16] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x00
	};
	struct omci_me332_state *m = &st->me332;
	struct omci_me_instance *me = find_me(st, ME_ENH_SEC_CTL, 0);
	const struct omci_me_schema *sc = find_schema_raw(ME_ENH_SEC_CTL);
	uint8_t sn[8];
	uint8_t cand_psks[4][16];
	size_t n_cands = 0, ci;
	uint8_t res_len = (m->selected_algo == 2) ? 32u : 16u;
	uint8_t matched_psk[16] = { 0 };
	bool matched_zte17 = false;
	bool verified = false;
	int mode;

	if (!me || !sc)
		return;

	omci_encode_serial(st->cfg.vendor_id, st->cfg.serial_number, sn);

	/* Strict PSK mode: when explicit omci_psk is configured, NEVER try public/default fallbacks! */
	if (st->cfg.has_omci_psk) {
		memcpy(cand_psks[n_cands++], st->cfg.omci_psk, 16);
	} else {
		memcpy(&cand_psks[n_cands][0], sn, 8);
		memcpy(&cand_psks[n_cands][8], sn, 8);
		n_cands++;
		memset(cand_psks[n_cands++], 0, 16);
		memcpy(cand_psks[n_cands++], compat_psk, 16);
	}

	/* Try each candidate PSK with BOTH Itu16 (mode=0) and Zte17 (mode=1) */
	for (ci = 0; ci < n_cands && !verified; ci++) {
		for (mode = 0; mode < 2 && !verified; mode++) {
			uint8_t msg[1 + 48 + OMCI_ME332_MAX_CHAL_ROWS * 17 + 8];
			uint8_t calc[32];
			uint8_t calc_len = 0;
			size_t pos = 0;

			/* M2 = selected_algo || ONU_chal(48) || OLT_chal || ONU_SN(8) */
			msg[pos++] = m->selected_algo;
			memcpy(&msg[pos], m->onu_chal, 48);
			pos += 48;
			pos += me332_collect_olt_chal(m, mode == 1, &msg[pos],
						      sizeof(msg) - pos - 8u);
			memcpy(&msg[pos], sn, 8);
			pos += 8;

			me332_prf(m->selected_algo, cand_psks[ci], msg, pos,
				  calc, &calc_len);
			if (m->olt_auth_res_len >= res_len &&
			    pon_ct_memeq(calc, m->olt_auth_res, res_len)) {
				memcpy(matched_psk, cand_psks[ci], 16);
				matched_zte17 = (mode == 1);
				verified = true;
			}
		}
	}

	/* Zero-PSK fallback pass when no explicit PSK configured */
	if (!verified && !st->cfg.has_omci_psk) {
		bool olt_all_zero = true;
		uint8_t k;
		for (k = 0; k < res_len; k++) {
			if (m->olt_auth_res[k] != 0)
				olt_all_zero = false;
		}
		if (st->cfg.zero_psk_mode == PON_ZPSK_ZERO16 || olt_all_zero) {
			if (st->cfg.zero_psk_mode == PON_ZPSK_SN_REPEAT) {
				memcpy(&matched_psk[0], sn, 8);
				memcpy(&matched_psk[8], sn, 8);
			} else {
				memset(matched_psk, 0, 16);
			}
			matched_zte17 = false;
			verified = true;
		}
	}

	if (verified) {
		uint8_t buf[OMCI_ME332_MAX_CHAL_ROWS * 17 + 48 + 16];
		uint8_t tmp[32];
		uint8_t tmp_len = 0;
		size_t pos = 0;

		/* MSK = PRF(PSK, OLT_chal || ONU_chal)[0..16] */
		pos += me332_collect_olt_chal(m, matched_zte17, &buf[pos],
					      sizeof(buf) - 48u);
		memcpy(&buf[pos], m->onu_chal, 48);
		pos += 48;
		me332_prf(m->selected_algo, matched_psk, buf, pos, tmp, &tmp_len);
		memcpy(m->msk, tmp, 16);

		/* MSK_NAME = PRF(PSK, ONU_chal || OLT_chal || pi_const)[0..16] */
		pos = 0;
		memcpy(&buf[pos], m->onu_chal, 48);
		pos += 48;
		pos += me332_collect_olt_chal(m, matched_zte17, &buf[pos],
					      sizeof(buf) - pos - 16u);
		memcpy(&buf[pos], pi_const, 16);
		pos += 16;
		me332_prf(m->selected_algo, matched_psk, buf, pos, tmp, &tmp_len);
		memcpy(m->msk_name, tmp, 16);

		m->auth_status = 3; /* Authenticated */
		m->authenticated = true;
		m->msk_ready = true;
		st->last_auth_failure[0] = '\0';
		derive_g987_ploam_ik(st, m->msk, sn, m->ploam_ik, m->omci_ik, m->kek);
		m->omci_ik_valid = true;
		m->ploam_ik_pending = true;
		m->ploam_ik_installed = false;
		m->kek_pending = true;
		m->kek_installed = false;
		set_attr_bytes(me, sc, 10, m->msk_name, 16);
		set_attr_u8(me, sc, 9, m->auth_status);

		/* CRITICAL: Queue Attr 10 (16B MSK_NAME) AVC BEFORE Attr 9 (3) AVC! */
		queue_avc(st, dev_id, req_tci, ME_ENH_SEC_CTL, 0, 0x0040u, m->msk_name, 16);
		queue_avc(st, dev_id, req_tci, ME_ENH_SEC_CTL, 0, 0x0080u, &m->auth_status, 1);
		emit_event(st, "info", "omci_me332_auth",
			   m->selected_algo == 2 ? "authenticated (HMAC-SHA-256)"
						 : "authenticated (AES-CMAC-128)");
	} else {
		m->auth_status = 4; /* OLT failed auth */
		m->authenticated = false;
		m->msk_ready = false;
		m->omci_ik_valid = false;
		m->ploam_ik_pending = false;
		m->kek_pending = false;
		set_attr_u8(me, sc, 9, m->auth_status);
		snprintf(st->last_auth_failure, sizeof(st->last_auth_failure),
			 "%s", "me332_olt_auth_failed");
		queue_avc(st, dev_id, req_tci, ME_ENH_SEC_CTL, 0, 0x0080u, &m->auth_status, 1);
		emit_event(st, "warn", "omci_me332_auth_fail", "OLT auth result mismatch");
	}
}

/* ==================== Table Materialization & Mutation ==================== */

static size_t materialize_table(struct omci_state *st, struct omci_me_instance *me,
				uint8_t attr_idx, uint8_t *out, size_t cap)
{
	size_t pos = 0, i;

	switch (me->class_id) {
	case ME_EXT_VLAN_TAG:
		if (attr_idx == 6 && me->ext_data) {
			const struct me171_table *t = (const struct me171_table *)me->ext_data;
			for (i = 0; i < t->count && pos + 16u <= cap; i++) {
				memcpy(&out[pos], t->rows[i], 16);
				pos += 16;
			}
		}
		break;

	case ME_MC_GEM_IWTP:
		if (me->ext_data) {
			const struct me281_tables *t = (const struct me281_tables *)me->ext_data;
			if (attr_idx == 9) {
				for (i = 0; i < t->v4_cnt && pos + 24u <= cap; i++) {
					memcpy(&out[pos], t->v4[i], 24);
					pos += 24;
				}
			} else if (attr_idx == 10) {
				for (i = 0; i < t->v6_cnt && pos + 44u <= cap; i++) {
					memcpy(&out[pos], t->v6[i], 44);
					pos += 44;
				}
			}
		}
		break;

	case ME_OMCI_CAP:
		if (attr_idx == 1) {
			for (i = 0; i < ARRAY_LEN(g_schemas) && pos + 2u <= cap; i++) {
				uint16_t c = g_schemas[i].class_id;
				/* Dynamically omit disabled ME 332, omitted LOID, Huawei 350/351 */
				if (c == ME_ENH_SEC_CTL && st->cfg.disable_enhanced_security)
					continue;
				if ((c == ME_CTC_LOID || c == ME_CTC_LOID_ALT) &&
				    !loid_me_enabled(&st->cfg))
					continue;
				if ((c == ME_CTC_EXT_CAP || c == ME_CUC_EXT_CAP) &&
				    !carrier_me_enabled(&st->cfg, c))
					continue;
				if (c == ME_HW_ONT_IMG_MODE || c == ME_HW_PM_351 ||
				    c == ME_HW_PRIV_373)
					continue;
				pon_put_be16(&out[pos], c);
				pos += 2;
			}
		} else if (attr_idx == 2) {
			static const uint8_t mts[] = {
				4, 6, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18,
				19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29
			};
			size_t n = sizeof(mts) < cap ? sizeof(mts) : cap;
			memcpy(out, mts, n);
			pos = n;
		}
		break;

	case ME_MC_OPER_PROFILE:
		if (me->ext_data) {
			const struct me309_tables *t = (const struct me309_tables *)me->ext_data;
			if (attr_idx == 7) {
				for (i = 0; i < t->dyn_cnt && pos + 24u <= cap; i++) {
					memcpy(&out[pos], t->dyn[i], 24);
					pos += 24;
				}
			} else if (attr_idx == 8) {
				for (i = 0; i < t->sta_cnt && pos + 24u <= cap; i++) {
					memcpy(&out[pos], t->sta[i], 24);
					pos += 24;
				}
			}
		}
		break;

	case ME_MC_SUB_CFG:
		if (me->ext_data) {
			const struct me310_tables *t = (const struct me310_tables *)me->ext_data;
			if (attr_idx == 6) {
				for (i = 0; i < t->pkg_cnt && pos + 20u <= cap; i++) {
					memcpy(&out[pos], t->pkg[i], 20);
					pos += 20;
				}
			} else if (attr_idx == 7) {
				for (i = 0; i < t->prev_cnt && pos + 22u <= cap; i++) {
					memcpy(&out[pos], t->prev[i], 22);
					pos += 22;
				}
			}
		}
		break;

	case ME_ENH_SEC_CTL:
		if (attr_idx == 2) {
			pos = me332_collect_olt_chal(&st->me332, true, out, cap);
		} else if (attr_idx == 5) {
			size_t n = 48u < cap ? 48u : cap;
			memcpy(out, st->me332.onu_chal, n);
			pos = n;
		} else if (attr_idx == 6) {
			size_t n = st->me332.onu_auth_res_len;
			if (n > cap)
				n = cap;
			memcpy(out, st->me332.onu_auth_res, n);
			pos = n;
		} else if (attr_idx == 7) {
			size_t n = st->me332.olt_auth_res_len;
			if (n > cap)
				n = cap;
			memcpy(out, st->me332.olt_auth_res, n);
			pos = n;
		} else if (attr_idx == 11) {
			for (i = 0; i < OMCI_ME332_MAX_BCAST_KEYS && pos + 18u <= cap; i++) {
				if (!st->me332.bcast_keys[i].used)
					continue;
				out[pos++] = st->me332.bcast_keys[i].row_ctrl;
				out[pos++] = st->me332.bcast_keys[i].key_idx;
				memcpy(&out[pos], st->me332.bcast_keys[i].key, 16);
				pos += 16;
			}
		}
		break;

	default:
		break;
	}
	return pos;
}

static void save_table_snapshot(struct omci_state *st, uint16_t cls, uint16_t inst,
				uint8_t attr_idx, const uint8_t *data, size_t len)
{
	struct omci_table_snap *slot = NULL;
	size_t i;

	for (i = 0; i < OMCI_MAX_TABLE_SNAPS; i++) {
		if (st->table_snaps[i].used &&
		    st->table_snaps[i].class_id == cls &&
		    st->table_snaps[i].inst_id == inst &&
		    st->table_snaps[i].attr_idx == attr_idx) {
			slot = &st->table_snaps[i];
			break;
		}
	}
	if (!slot) {
		for (i = 0; i < OMCI_MAX_TABLE_SNAPS; i++) {
			if (!st->table_snaps[i].used) {
				slot = &st->table_snaps[i];
				break;
			}
		}
	}
	if (!slot) {
		slot = &st->table_snaps[0];
		for (i = 1; i < OMCI_MAX_TABLE_SNAPS; i++) {
			if (st->table_snaps[i].age < slot->age)
				slot = &st->table_snaps[i];
		}
	}

	slot->used = true;
	slot->class_id = cls;
	slot->inst_id = inst;
	slot->attr_idx = attr_idx;
	slot->len = (uint16_t)(len > OMCI_MAX_TABLE_BYTES ? OMCI_MAX_TABLE_BYTES : len);
	slot->age = ++st->table_snap_clock;
	if (slot->len > 0)
		memcpy(slot->data, data, slot->len);
}

static struct omci_table_snap *find_table_snapshot(struct omci_state *st, uint16_t cls,
						   uint16_t inst, uint8_t attr_idx)
{
	size_t i;

	for (i = 0; i < OMCI_MAX_TABLE_SNAPS; i++) {
		if (st->table_snaps[i].used &&
		    st->table_snaps[i].class_id == cls &&
		    st->table_snaps[i].inst_id == inst &&
		    st->table_snaps[i].attr_idx == attr_idx)
			return &st->table_snaps[i];
	}
	return NULL;
}

static size_t baseline_table_row_size(uint16_t cls, uint8_t attr_idx)
{
	switch (cls) {
	case ME_EXT_VLAN_TAG:    return (attr_idx == 6) ? 16u : 0u;
	case ME_MC_GEM_IWTP:     return (attr_idx == 9) ? 24u : 0u;
	case ME_MC_OPER_PROFILE: return (attr_idx == 7 || attr_idx == 8) ? 24u : 0u;
	case ME_MC_SUB_CFG:      return (attr_idx == 6) ? 20u : ((attr_idx == 7) ? 22u : 0u);
	case ME_ENH_SEC_CTL:
		if (attr_idx == 2 || attr_idx == 7) return 17u;
		if (attr_idx == 11) return 18u;
		return 0u;
	default:
		return 0u;
	}
}

static bool is_all_byte(const uint8_t *p, size_t n, uint8_t b)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (p[i] != b)
			return false;
	}
	return true;
}

static bool write_table_attr(struct omci_state *st, struct omci_me_instance *me,
			     uint8_t attr_idx, const uint8_t *val, size_t len)
{
	size_t off, i;

	switch (me->class_id) {
	case ME_EXT_VLAN_TAG:
		if (attr_idx != 6)
			return false;
		if (!me->ext_data)
			init_me171_defaults(me);
		if (!me->ext_data || len < 16u)
			return false;
		{
			struct me171_table *t = (struct me171_table *)me->ext_data;
			for (off = 0; off + 16u <= len; off += 16u) {
				const uint8_t *row = val + off;
				bool is_del = is_all_byte(row + 8, 8, 0xFFu);
				int found = -1;

				for (i = 0; i < t->count; i++) {
					if (memcmp(t->rows[i], row, 8) == 0) {
						found = (int)i;
						break;
					}
				}
				if (is_del) {
					if (found >= 0) {
						size_t idx = (size_t)found;
						if (idx + 1u < t->count) {
							memmove(t->rows[idx], t->rows[idx + 1u],
								(t->count - idx - 1u) * 16u);
						}
						t->count--;
					}
				} else if (found >= 0) {
					memcpy(t->rows[found], row, 16);
				} else if (t->count < OMCI_ME171_MAX_ROWS) {
					memcpy(t->rows[t->count++], row, 16);
				}
			}
			return true;
		}

	case ME_MC_GEM_IWTP:
		if (attr_idx != 9 && attr_idx != 10)
			return false;
		if (!me->ext_data)
			me->ext_data = calloc(1, sizeof(struct me281_tables));
		if (!me->ext_data)
			return false;
		{
			struct me281_tables *t = (struct me281_tables *)me->ext_data;
			if (attr_idx == 9) {
				for (off = 0; off + 24u <= len; off += 24u) {
					const uint8_t *row = val + off;
					bool del = is_all_byte(row + 4, 8, 0x00u) ||
						   is_all_byte(row + 4, 20, 0xFFu);
					int found = -1;
					for (i = 0; i < t->v4_cnt; i++) {
						if (memcmp(t->v4[i], row, 4) == 0) {
							found = (int)i;
							break;
						}
					}
					if (del) {
						if (found >= 0) {
							size_t idx = (size_t)found;
							if (idx + 1u < t->v4_cnt)
								memmove(t->v4[idx], t->v4[idx + 1u],
									(t->v4_cnt - idx - 1u) * 24u);
							t->v4_cnt--;
						}
					} else if (found >= 0) {
						memcpy(t->v4[found], row, 24);
					} else if (t->v4_cnt < 32u) {
						memcpy(t->v4[t->v4_cnt++], row, 24);
					}
				}
			} else {
				for (off = 0; off + 44u <= len; off += 44u) {
					const uint8_t *row = val + off;
					bool del = is_all_byte(row + 4, 16, 0x00u) ||
						   is_all_byte(row + 4, 40, 0xFFu);
					int found = -1;
					for (i = 0; i < t->v6_cnt; i++) {
						if (memcmp(t->v6[i], row, 4) == 0) {
							found = (int)i;
							break;
						}
					}
					if (del) {
						if (found >= 0) {
							size_t idx = (size_t)found;
							if (idx + 1u < t->v6_cnt)
								memmove(t->v6[idx], t->v6[idx + 1u],
									(t->v6_cnt - idx - 1u) * 44u);
							t->v6_cnt--;
						}
					} else if (found >= 0) {
						memcpy(t->v6[found], row, 44);
					} else if (t->v6_cnt < 16u) {
						memcpy(t->v6[t->v6_cnt++], row, 44);
					}
				}
			}
			return true;
		}

	case ME_MC_OPER_PROFILE:
		if (attr_idx != 7 && attr_idx != 8)
			return false;
		if (!me->ext_data)
			me->ext_data = calloc(1, sizeof(struct me309_tables));
		if (!me->ext_data)
			return false;
		{
			struct me309_tables *t = (struct me309_tables *)me->ext_data;
			uint8_t (*rows)[24] = (attr_idx == 7) ? t->dyn : t->sta;
			uint16_t *cnt = (attr_idx == 7) ? &t->dyn_cnt : &t->sta_cnt;

			for (off = 0; off + 24u <= len; off += 24u) {
				const uint8_t *row = val + off;
				uint16_t tctl = pon_get_be16(row);
				uint8_t ctrl = (uint8_t)((tctl >> 14) & 0x03u);
				uint16_t key = tctl & 0x3FFFu; /* row_part_id + row_key */
				int found = -1;

				if (ctrl == 3u) {
					*cnt = 0;
					continue;
				}
				for (i = 0; i < *cnt; i++) {
					if ((pon_get_be16(rows[i]) & 0x3FFFu) == key) {
						found = (int)i;
						break;
					}
				}
				if (ctrl == 2u) {
					if (found >= 0) {
						size_t idx = (size_t)found;
						if (idx + 1u < *cnt)
							memmove(rows[idx], rows[idx + 1u],
								(*cnt - idx - 1u) * 24u);
						(*cnt)--;
					}
				} else if (ctrl == 1u) {
					if (found >= 0)
						memcpy(rows[found], row, 24);
					else if (*cnt < 32u)
						memcpy(rows[(*cnt)++], row, 24);
				}
			}
			return true;
		}

	case ME_MC_SUB_CFG:
		if (attr_idx != 6 && attr_idx != 7)
			return false;
		if (!me->ext_data)
			me->ext_data = calloc(1, sizeof(struct me310_tables));
		if (!me->ext_data)
			return false;
		{
			struct me310_tables *t = (struct me310_tables *)me->ext_data;
			if (attr_idx == 6) {
				for (off = 0; off + 20u <= len; off += 20u) {
					const uint8_t *row = val + off;
					uint16_t tctl = pon_get_be16(row);
					uint8_t ctrl = (uint8_t)((tctl >> 14) & 0x03u);
					uint16_t key = tctl & 0x3FFFu;
					int found = -1;
					if (ctrl == 3u) { t->pkg_cnt = 0; continue; }
					for (i = 0; i < t->pkg_cnt; i++) {
						if ((pon_get_be16(t->pkg[i]) & 0x3FFFu) == key) {
							found = (int)i;
							break;
						}
					}
					if (ctrl == 2u) {
						if (found >= 0) {
							size_t idx = (size_t)found;
							if (idx + 1u < t->pkg_cnt)
								memmove(t->pkg[idx], t->pkg[idx + 1u],
									(t->pkg_cnt - idx - 1u) * 20u);
							t->pkg_cnt--;
						}
					} else if (found >= 0) {
						memcpy(t->pkg[found], row, 20);
					} else if (t->pkg_cnt < 16u) {
						memcpy(t->pkg[t->pkg_cnt++], row, 20);
					}
				}
			} else {
				for (off = 0; off + 22u <= len; off += 22u) {
					const uint8_t *row = val + off;
					uint16_t tctl = pon_get_be16(row);
					uint8_t ctrl = (uint8_t)((tctl >> 14) & 0x03u);
					uint16_t key = tctl & 0x3FFFu;
					int found = -1;
					if (ctrl == 3u) { t->prev_cnt = 0; continue; }
					for (i = 0; i < t->prev_cnt; i++) {
						if ((pon_get_be16(t->prev[i]) & 0x3FFFu) == key) {
							found = (int)i;
							break;
						}
					}
					if (ctrl == 2u) {
						if (found >= 0) {
							size_t idx = (size_t)found;
							if (idx + 1u < t->prev_cnt)
								memmove(t->prev[idx], t->prev[idx + 1u],
									(t->prev_cnt - idx - 1u) * 22u);
							t->prev_cnt--;
						}
					} else if (found >= 0) {
						memcpy(t->prev[found], row, 22);
					} else if (t->prev_cnt < 16u) {
						memcpy(t->prev[t->prev_cnt++], row, 22);
					}
				}
			}
			return true;
		}

	case ME_ENH_SEC_CTL:
		{
			struct omci_me332_state *m = &st->me332;
			if (attr_idx == 2) {
				if (len > 0 && (len % 17u) == 0) {
					for (off = 0; off + 17u <= len; off += 17u) {
						uint8_t rnum = val[off];
						if (rnum == 0) {
							m->olt_chal_count = 0;
							m->step1_done = false;
							continue;
						}
						if (rnum == 1 && m->step1_done) {
							m->olt_chal_count = 0;
							m->step1_done = false;
						}
						if (rnum <= OMCI_ME332_MAX_CHAL_ROWS) {
							uint8_t idx = (uint8_t)(rnum - 1u);
							m->olt_chal_row_num[idx] = rnum;
							memcpy(m->olt_chal_rows[idx], &val[off + 1u], 16);
							if (rnum > m->olt_chal_count)
								m->olt_chal_count = rnum;
						}
					}
				} else if (len > 0 && (len % 16u) == 0) {
					/* Raw 16B rows without row_num byte */
					m->olt_chal_count = 0;
					m->step1_done = false;
					for (off = 0; off + 16u <= len &&
					     m->olt_chal_count < OMCI_ME332_MAX_CHAL_ROWS;
					     off += 16u) {
						uint8_t idx = m->olt_chal_count++;
						m->olt_chal_row_num[idx] = (uint8_t)(idx + 1u);
						memcpy(m->olt_chal_rows[idx], &val[off], 16);
					}
				} else {
					return false;
				}
				return true;
			}
			if (attr_idx == 7) {
				if (len > 0 && (len % 17u) == 0) {
					for (off = 0; off + 17u <= len; off += 17u) {
						uint8_t rnum = val[off];
						if (rnum == 0) {
							m->olt_auth_res_len = 0;
							continue;
						}
						if (rnum == 1) {
							memcpy(&m->olt_auth_res[0], &val[off + 1u], 16);
							if (m->olt_auth_res_len < 16u)
								m->olt_auth_res_len = 16u;
						} else if (rnum == 2) {
							memcpy(&m->olt_auth_res[16], &val[off + 1u], 16);
							m->olt_auth_res_len = 32u;
						}
					}
				} else if (len == 16u || len == 32u) {
					memcpy(m->olt_auth_res, val, len);
					m->olt_auth_res_len = (uint8_t)len;
				} else {
					return false;
				}
				return true;
			}
			if (attr_idx == 11) {
				if (len < 18u)
					return false;
				for (off = 0; off + 18u <= len; off += 18u) {
					uint8_t ctrl = val[off];
					uint8_t action = ctrl & 0x03u;
					uint8_t kidx = val[off + 1u];
					if (action == 2u) {
						memset(m->bcast_keys, 0, sizeof(m->bcast_keys));
					} else if (action == 1u) {
						for (i = 0; i < OMCI_ME332_MAX_BCAST_KEYS; i++) {
							if (m->bcast_keys[i].used &&
							    m->bcast_keys[i].key_idx == kidx)
								m->bcast_keys[i].used = false;
						}
					} else if (action == 0u) {
						int slot = -1;
						for (i = 0; i < OMCI_ME332_MAX_BCAST_KEYS; i++) {
							if (m->bcast_keys[i].used &&
							    m->bcast_keys[i].key_idx == kidx) {
								slot = (int)i;
								break;
							}
							if (!m->bcast_keys[i].used && slot < 0)
								slot = (int)i;
						}
						if (slot >= 0) {
							m->bcast_keys[slot].used = true;
							m->bcast_keys[slot].row_ctrl = ctrl;
							m->bcast_keys[slot].key_idx = kidx;
							memcpy(m->bcast_keys[slot].key,
							       &val[off + 2u], 16);
						}
					}
				}
				return true;
			}
			return false;
		}

	case ME_MAC_BRIDGE_PORT_FLT:
	case ME_MAC_BRIDGE_PORT_TBL:
		return true;

	default:
		return false;
	}
}

/* ==================== Datapath Graph Solver ==================== */

static void dp_add_u16_uniq(uint16_t *arr, uint16_t *cnt, uint16_t max_cnt, uint16_t v)
{
	uint16_t i;

	if (v == 4095u || v == 0xFFFFu)
		return;
	for (i = 0; i < *cnt; i++) {
		if (arr[i] == v)
			return;
	}
	if (*cnt < max_cnt)
		arr[(*cnt)++] = v;
}

static void dp_extract_me171_vlans(const struct omci_me_instance *me171,
				   uint16_t *vids, uint16_t *vid_cnt, uint16_t max_vids)
{
	const struct me171_table *t;
	uint16_t i;

	if (!me171 || !me171->ext_data)
		return;
	t = (const struct me171_table *)me171->ext_data;
	for (i = 0; i < t->count; i++) {
		uint32_t f_outer = pon_get_be32(&t->rows[i][0]);
		uint32_t f_inner = pon_get_be32(&t->rows[i][4]);
		uint32_t t_outer = pon_get_be32(&t->rows[i][8]);
		uint32_t t_inner = pon_get_be32(&t->rows[i][12]);
		uint8_t f_oprio = (uint8_t)((f_outer >> 28) & 0x0Fu);
		uint16_t f_ovid = (uint16_t)((f_outer >> 15) & 0x1FFFu);
		uint8_t f_iprio = (uint8_t)((f_inner >> 28) & 0x0Fu);
		uint16_t f_ivid = (uint16_t)((f_inner >> 15) & 0x1FFFu);
		uint8_t rm = (uint8_t)((t_outer >> 30) & 0x03u);
		uint8_t t_oprio = (uint8_t)((t_outer >> 16) & 0x0Fu);
		uint16_t t_ovid = (uint16_t)((t_outer >> 3) & 0x1FFFu);
		uint8_t t_iprio = (uint8_t)((t_inner >> 16) & 0x0Fu);
		uint16_t t_ivid = (uint16_t)((t_inner >> 3) & 0x1FFFu);

		/* Skip G.988 discard rules (rm == 3) */
		if (rm == 3u)
			continue;
		/* Only extract valid 1..4094 VIDs when filter/treatment priority is active */
		if (f_oprio < 14u && f_ovid >= 1u && f_ovid <= 4094u)
			dp_add_u16_uniq(vids, vid_cnt, max_vids, f_ovid);
		if (f_iprio < 14u && f_ivid >= 1u && f_ivid <= 4094u)
			dp_add_u16_uniq(vids, vid_cnt, max_vids, f_ivid);
		if (t_oprio < 15u && t_ovid >= 1u && t_ovid <= 4094u)
			dp_add_u16_uniq(vids, vid_cnt, max_vids, t_ovid);
		if (t_iprio < 15u && t_ivid >= 1u && t_ivid <= 4094u)
			dp_add_u16_uniq(vids, vid_cnt, max_vids, t_ivid);
	}
}

static bool is_datapath_me(uint16_t cls)
{
	switch (cls) {
	case ME_TCONT:
	case ME_GEM_CTP:
	case ME_GEM_IWTP:
	case ME_MC_GEM_IWTP:
	case ME_DOT1P_MAPPER:
	case ME_MAC_BRIDGE_SVC:
	case ME_MAC_BRIDGE_PORT:
	case ME_VLAN_FILTER:
	case ME_EXT_VLAN_TAG:
	case ME_MC_OPER_PROFILE:
	case ME_MC_SUB_CFG:
		return true;
	default:
		return false;
	}
}

static void dp_extract_me84_vlans(const struct omci_me_instance *me84,
				  uint16_t *vids, uint16_t *vid_cnt, uint16_t max_vids)
{
	const struct omci_me_schema *sc = find_schema_raw(ME_VLAN_FILTER);
	const uint8_t *list, *fop_p, *num_p;
	uint8_t num, fop, i;

	if (!me84 || !sc)
		return;
	list = attr_cptr(me84, sc, 1, NULL);
	fop_p = attr_cptr(me84, sc, 2, NULL);
	num_p = attr_cptr(me84, sc, 3, NULL);
	if (!list || !fop_p || !num_p)
		return;

	fop = *fop_p;
	/* G.988 Table 9.3.11-1 forward ops 0x00..0x21 */
	if (fop > 0x21u)
		return;
	num = *num_p;
	if (num > 12u)
		num = 12u;
	for (i = 0; i < num; i++) {
		uint16_t tci = pon_get_be16(&list[i * 2u]);
		uint16_t vid = tci & 0x0FFFu;
		if (vid != 4095u)
			dp_add_u16_uniq(vids, vid_cnt, max_vids, vid);
	}
}

void omci_solve_datapath(struct omci_state *st)
{
	const struct omci_me_schema *sc_tcont = find_schema_raw(ME_TCONT);
	const struct omci_me_schema *sc_ctp = find_schema_raw(ME_GEM_CTP);
	const struct omci_me_schema *sc_iwtp = find_schema_raw(ME_GEM_IWTP);
	const struct omci_me_schema *sc_mciwtp = find_schema_raw(ME_MC_GEM_IWTP);
	const struct omci_me_schema *sc_map = find_schema_raw(ME_DOT1P_MAPPER);
	const struct omci_me_schema *sc_bp = find_schema_raw(ME_MAC_BRIDGE_PORT);
	const struct omci_me_schema *sc_171 = find_schema_raw(ME_EXT_VLAN_TAG);
	const struct omci_me_schema *sc_309 = find_schema_raw(ME_MC_OPER_PROFILE);
	struct omci_datapath dp;
	size_t i, j, k;

	memset(&dp, 0, sizeof(dp));

	/* 1. Collect active T-CONTs (STRICTLY excluding OMCC T-CONT 0!) */
	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
		const struct omci_me_instance *me = &st->mes[i];
		const uint8_t *ap;
		uint16_t aid;

		if (!me->used || me->class_id != ME_TCONT)
			continue;
		ap = attr_cptr(me, sc_tcont, 1, NULL);
		if (!ap)
			continue;
		aid = pon_get_be16(ap);
		if (aid != 0u && aid != 0x00FFu && aid != 0xFFFFu)
			dp_add_u16_uniq(dp.tcont_alloc_ids, &dp.tcont_count,
					OMCI_MAX_DP_TCONTS, aid);
	}

	/* 2. Extract Multicast VLANs from ME 309 (strictly row_part_id == 0 & Attr 16 tag_ctrl in {2,3,4}) */
	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
		const struct omci_me_instance *me = &st->mes[i];
		const struct me309_tables *t;
		const uint8_t *ds_tci;
		uint16_t r;

		if (!me->used || me->class_id != ME_MC_OPER_PROFILE)
			continue;
		t = (const struct me309_tables *)me->ext_data;
		if (t) {
			for (r = 0; r < t->dyn_cnt; r++) {
				uint16_t tctl = pon_get_be16(t->dyn[r]);
				uint8_t part = (uint8_t)((tctl >> 11) & 0x07u);
				if (part == 0u) {
					uint16_t vid = pon_get_be16(&t->dyn[r][4]) & 0x0FFFu;
					dp_add_u16_uniq(dp.mcast_vlans, &dp.mcast_vlan_count,
							OMCI_MAX_DP_VLANS, vid);
				}
			}
			for (r = 0; r < t->sta_cnt; r++) {
				uint16_t tctl = pon_get_be16(t->sta[r]);
				uint8_t part = (uint8_t)((tctl >> 11) & 0x07u);
				if (part == 0u) {
					uint16_t vid = pon_get_be16(&t->sta[r][4]) & 0x0FFFu;
					dp_add_u16_uniq(dp.mcast_vlans, &dp.mcast_vlan_count,
							OMCI_MAX_DP_VLANS, vid);
				}
			}
		}
		ds_tci = attr_cptr(me, sc_309, 16, NULL);
		if (ds_tci) {
			uint8_t tag_ctrl = ds_tci[0];
			if (tag_ctrl == 2u || tag_ctrl == 3u || tag_ctrl == 4u) {
				uint16_t vid = pon_get_be16(&ds_tci[1]) & 0x0FFFu;
				dp_add_u16_uniq(dp.mcast_vlans, &dp.mcast_vlan_count,
						OMCI_MAX_DP_VLANS, vid);
			}
		}
	}

	/* 3. Trace ME 268 -> ME 266/281 -> ME 130 -> ME 47 -> ME 84 + per-ANI-BP ME 171 */
	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
		const struct omci_me_instance *ctp = &st->mes[i];
		const uint8_t *p_gid, *p_tc, *p_dir, *p_enc;
		uint16_t gem_id, tc_ptr, alloc_id = 0xFFFFu;
		uint8_t dir;
		bool enc, is_mc = false;
		uint16_t bp_inst = 0xFFFFu;
		uint16_t path_vids[16];
		uint16_t path_vid_cnt = 0;
		bool linked = false;

		if (!ctp->used || ctp->class_id != ME_GEM_CTP)
			continue;
		p_gid = attr_cptr(ctp, sc_ctp, 1, NULL);
		p_tc = attr_cptr(ctp, sc_ctp, 2, NULL);
		p_dir = attr_cptr(ctp, sc_ctp, 3, NULL);
		p_enc = attr_cptr(ctp, sc_ctp, 8, NULL);
		if (!p_gid || !p_tc || !p_dir)
			continue;

		gem_id = pon_get_be16(p_gid);
		tc_ptr = pon_get_be16(p_tc);
		dir = *p_dir;
		enc = (p_enc && *p_enc != 0);
		if (gem_id == 0u || gem_id == 0xFFFFu)
			continue;

		/* Resolve T-CONT Alloc-ID; NEVER allow OMCC T-CONT 0! */
		if (dir != 2u) {
			struct omci_me_instance *tc = find_me(st, ME_TCONT, tc_ptr);
			const uint8_t *ap = tc ? attr_cptr(tc, sc_tcont, 1, NULL) : NULL;
			if (!ap)
				continue;
			alloc_id = pon_get_be16(ap);
			if (alloc_id == 0u || alloc_id == 0x00FFu || alloc_id == 0xFFFFu)
				continue;
		} else {
			is_mc = true;
		}

		/* Find ME 266 / ME 281 pointing to this ME 268, or direct ME 130 -> ME 268 */
		for (j = 0; j < OMCI_MAX_ME_INSTANCES; j++) {
			const struct omci_me_instance *iw = &st->mes[j];
			uint16_t iw_inst = 0;
			bool match_iw = false;

			if (!iw->used)
				continue;
			if (iw->class_id == ME_GEM_IWTP) {
				const uint8_t *p = attr_cptr(iw, sc_iwtp, 1, NULL);
				if (p && pon_get_be16(p) == ctp->inst_id) {
					iw_inst = iw->inst_id;
					match_iw = true;
				}
			} else if (iw->class_id == ME_MC_GEM_IWTP) {
				const uint8_t *p = attr_cptr(iw, sc_mciwtp, 1, NULL);
				if (p && pon_get_be16(p) == ctp->inst_id) {
					iw_inst = iw->inst_id;
					is_mc = true;
					match_iw = true;
				}
			}
			if (!match_iw)
				continue;
			linked = true;

			/* Trace IWTP -> ME 47 direct (tp_type 5 or 6) */
			for (k = 0; k < OMCI_MAX_ME_INSTANCES; k++) {
				const struct omci_me_instance *bp = &st->mes[k];
				const uint8_t *tpt, *tpp;
				if (!bp->used || bp->class_id != ME_MAC_BRIDGE_PORT)
					continue;
				tpt = attr_cptr(bp, sc_bp, 3, NULL);
				tpp = attr_cptr(bp, sc_bp, 4, NULL);
				if (tpt && tpp && (*tpt == 5u || *tpt == 6u) &&
				    pon_get_be16(tpp) == iw_inst) {
					bp_inst = bp->inst_id;
					break;
				}
			}

			/* Trace IWTP -> ME 130 -> (VEIP or ME 47) */
			for (k = 0; k < OMCI_MAX_ME_INSTANCES; k++) {
				const struct omci_me_instance *mp = &st->mes[k];
				uint8_t a;
				bool found_in_map = false;
				if (!mp->used || mp->class_id != ME_DOT1P_MAPPER)
					continue;
				for (a = 2; a <= 9; a++) {
					const uint8_t *ptr = attr_cptr(mp, sc_map, a, NULL);
					if (ptr && pon_get_be16(ptr) == iw_inst) {
						found_in_map = true;
						break;
					}
				}
				if (!found_in_map)
					continue;
				{
					const uint8_t *tpt = attr_cptr(mp, sc_map, 13, NULL);
					const uint8_t *tpp = attr_cptr(mp, sc_map, 1, NULL);
					size_t b;
					if (tpt && tpp && *tpt == 7u &&
					    pon_get_be16(tpp) == st->cfg.veip_entity_id) {
						/* Direct 802.1p Mapper -> VEIP */
						bp_inst = st->cfg.veip_entity_id;
					}
					for (b = 0; b < OMCI_MAX_ME_INSTANCES; b++) {
						const struct omci_me_instance *bp = &st->mes[b];
						const uint8_t *bt, *bpp;
						if (!bp->used || bp->class_id != ME_MAC_BRIDGE_PORT)
							continue;
						bt = attr_cptr(bp, sc_bp, 3, NULL);
						bpp = attr_cptr(bp, sc_bp, 4, NULL);
						if (bt && bpp && *bt == 3u &&
						    pon_get_be16(bpp) == mp->inst_id) {
							bp_inst = bp->inst_id;
							break;
						}
					}
				}
			}
		}

		/* Direct ME 130 -> ME 268 (without ME 266) */
		if (!linked) {
			for (k = 0; k < OMCI_MAX_ME_INSTANCES; k++) {
				const struct omci_me_instance *mp = &st->mes[k];
				uint8_t a;
				if (!mp->used || mp->class_id != ME_DOT1P_MAPPER)
					continue;
				for (a = 2; a <= 9; a++) {
					const uint8_t *ptr = attr_cptr(mp, sc_map, a, NULL);
					if (ptr && pon_get_be16(ptr) == ctp->inst_id) {
						const uint8_t *tpt = attr_cptr(mp, sc_map, 13, NULL);
						const uint8_t *tpp = attr_cptr(mp, sc_map, 1, NULL);
						linked = true;
						if (tpt && tpp && *tpt == 7u &&
						    pon_get_be16(tpp) == st->cfg.veip_entity_id)
							bp_inst = st->cfg.veip_entity_id;
						break;
					}
				}
			}
		}

		if (!linked)
			continue;

		/* Resolve VLANs from ME 84 (same inst as ME 47) & per-ANI-BP / VEIP ME 171 */
		if (bp_inst != 0xFFFFu) {
			struct omci_me_instance *me84 = find_me(st, ME_VLAN_FILTER, bp_inst);
			dp_extract_me84_vlans(me84, path_vids, &path_vid_cnt, 16);
			for (k = 0; k < OMCI_MAX_ME_INSTANCES; k++) {
				const struct omci_me_instance *m171 = &st->mes[k];
				const uint8_t *at, *ap;
				if (!m171->used || m171->class_id != ME_EXT_VLAN_TAG)
					continue;
				at = attr_cptr(m171, sc_171, 1, NULL);
				ap = attr_cptr(m171, sc_171, 7, NULL);
				if (!at || !ap)
					continue;
				if ((*at == 2u && pon_get_be16(ap) == bp_inst) ||
				    (*at == 10u && pon_get_be16(ap) == st->cfg.veip_entity_id)) {
					dp_extract_me171_vlans(m171, path_vids, &path_vid_cnt, 16);
				}
			}
		}

		if (path_vid_cnt == 0) {
			if (dp.path_count < OMCI_MAX_DP_PATHS) {
				struct omci_dp_path *p = &dp.paths[dp.path_count++];
				p->tcont_inst = tc_ptr;
				p->alloc_id = alloc_id;
				p->gem_ctp_inst = ctp->inst_id;
				p->gem_port_id = gem_id;
				p->direction = dir;
				p->multicast = is_mc;
				p->encrypted = enc;
				p->bridge_port_inst = bp_inst;
				p->vlan_id = 0xFFFFu;
			}
		} else {
			uint16_t v;
			for (v = 0; v < path_vid_cnt; v++) {
				dp_add_u16_uniq(dp.vlans, &dp.vlan_count,
						OMCI_MAX_DP_VLANS, path_vids[v]);
				if (dp.path_count < OMCI_MAX_DP_PATHS) {
					struct omci_dp_path *p = &dp.paths[dp.path_count++];
					p->tcont_inst = tc_ptr;
					p->alloc_id = alloc_id;
					p->gem_ctp_inst = ctp->inst_id;
					p->gem_port_id = gem_id;
					p->direction = dir;
					p->multicast = is_mc;
					p->encrypted = enc;
					p->bridge_port_inst = bp_inst;
					p->vlan_id = path_vids[v];
				}
			}
		}
	}

	/* 4. Single-GEM wildcard fallback (strictly excluding OMCC T-CONT 0) */
	if (dp.path_count == 0) {
		for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
			const struct omci_me_instance *ctp = &st->mes[i];
			const uint8_t *p_gid, *p_tc, *p_dir, *p_enc;
			uint16_t gem_id, tc_ptr, alloc_id;
			struct omci_me_instance *tc;
			const uint8_t *ap;

			if (!ctp->used || ctp->class_id != ME_GEM_CTP)
				continue;
			p_gid = attr_cptr(ctp, sc_ctp, 1, NULL);
			p_tc = attr_cptr(ctp, sc_ctp, 2, NULL);
			p_dir = attr_cptr(ctp, sc_ctp, 3, NULL);
			p_enc = attr_cptr(ctp, sc_ctp, 8, NULL);
			if (!p_gid || !p_tc || !p_dir)
				continue;
			gem_id = pon_get_be16(p_gid);
			tc_ptr = pon_get_be16(p_tc);
			tc = find_me(st, ME_TCONT, tc_ptr);
			ap = tc ? attr_cptr(tc, sc_tcont, 1, NULL) : NULL;
			if (!ap || gem_id == 0u || gem_id == 0xFFFFu)
				continue;
			alloc_id = pon_get_be16(ap);
			if (alloc_id == 0u || alloc_id == 0x00FFu || alloc_id == 0xFFFFu)
				continue;

			dp.paths[0].tcont_inst = tc_ptr;
			dp.paths[0].alloc_id = alloc_id;
			dp.paths[0].gem_ctp_inst = ctp->inst_id;
			dp.paths[0].gem_port_id = gem_id;
			dp.paths[0].direction = *p_dir;
			dp.paths[0].multicast = (*p_dir == 2u);
			dp.paths[0].encrypted = (p_enc && *p_enc != 0);
			dp.paths[0].bridge_port_inst = 0xFFFFu;
			dp.paths[0].vlan_id = 0xFFFFu;
			dp.path_count = 1;
			break;
		}
	}

	dp.service_ready = (dp.path_count > 0) || st->cfg.force_service_ready;
	{
		bool dp_changed = !st->dp_synced ||
				  memcmp(&dp, &st->dp, sizeof(dp)) != 0;
		st->dp = dp;

		/*
		 * Sync resolved datapath to kernel sysfs ONLY when changed;
		 * SYSFS_SERVICE_READY is owned exclusively by sync_service_ready_sysfs()
		 * so EPON SIGHUP reloads never drop pon0 carrier.
		 */
		if (!st->skip_sysfs_sync && dp_changed) {
			char cmd[128];
			uint16_t idx;
			(void)write_sysfs_file(SYSFS_DATAPATH_CTL, "clear\n");
			for (idx = 0; idx < dp.tcont_count; idx++) {
				unsigned int slot = (unsigned int)(idx + 1u);
				snprintf(cmd, sizeof(cmd), "tcont %u %u %u\n",
					 slot,
					 (unsigned int)dp.tcont_alloc_ids[idx],
					 slot);
				(void)write_sysfs_file(SYSFS_DATAPATH_CTL, cmd);
			}
			for (idx = 0; idx < dp.path_count; idx++) {
				const struct omci_dp_path *p = &dp.paths[idx];
				unsigned int dir = (p->direction >= 1u && p->direction <= 3u) ?
						   (unsigned int)p->direction : 3u;
				snprintf(cmd, sizeof(cmd), "gem %u %u %u %u %u\n",
					 (unsigned int)p->gem_port_id,
					 (unsigned int)(p->multicast ? 0u : p->alloc_id),
					 dir,
					 p->encrypted ? 1u : 0u,
					 p->multicast ? 1u : 0u);
				(void)write_sysfs_file(SYSFS_DATAPATH_CTL, cmd);
				if (p->vlan_id < 4095u) {
					snprintf(cmd, sizeof(cmd), "vlan %u %u 4095 0\n",
						 (unsigned int)p->gem_port_id,
						 (unsigned int)p->vlan_id);
					(void)write_sysfs_file(SYSFS_DATAPATH_CTL, cmd);
				}
			}
			st->dp_synced = true;
		}
	}
}

/* ==================== MIB Construction, Sync & Reset ==================== */

static void recount_stats(struct omci_state *st)
{
	uint32_t mes = 0, gems = 0, allocs = 0;
	const struct omci_me_schema *tcont_sc = find_schema_raw(ME_TCONT);
	size_t i;

	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
		if (!st->mes[i].used)
			continue;
		mes++;
		if (st->mes[i].class_id == ME_GEM_CTP)
			gems++;
		if (st->mes[i].class_id == ME_TCONT && tcont_sc) {
			const uint8_t *p = attr_cptr(&st->mes[i], tcont_sc, 1, NULL);
			if (p) {
				uint16_t aid = pon_get_be16(p);
				if (aid != 0u && aid != 0x00FFu && aid != 0xFFFFu)
					allocs++;
			}
		}
	}
	st->me_count = mes;
	st->gem_count = gems;
	st->alloc_count = allocs;
}

static void sync_identity_into_mib(struct omci_state *st)
{
	struct omci_me_instance *me;
	const struct omci_me_schema *sc;
	uint8_t sn_bytes[8];
	char eff_vendor[5];
	const char *sw1 = st->cfg.swver_1[0] ? st->cfg.swver_1 : st->cfg.swver;
	size_t i;

	omci_encode_serial(st->cfg.vendor_id, st->cfg.serial_number, sn_bytes);
	omci_effective_vendor(&st->cfg, eff_vendor);

	if ((me = find_me(st, ME_ONU_G, 0)) && (sc = find_schema_raw(ME_ONU_G))) {
		set_attr_str(me, sc, 1, eff_vendor);
		set_attr_str(me, sc, 2, st->cfg.hwver);
		set_attr_bytes(me, sc, 3, sn_bytes, 8);
		set_attr_padded_str(me, sc, 10, st->cfg.loid, st->cfg.loid_pad_omci);
		set_attr_padded_str(me, sc, 11, st->cfg.loid_pass, st->cfg.loid_pad_omci);
	}
	if ((me = find_me(st, ME_ONU2_G, 0)) && (sc = find_schema_raw(ME_ONU2_G))) {
		uint8_t sec = st->cfg.disable_enhanced_security ? 0x00u : 0x01u;
		set_attr_str(me, sc, 1, st->cfg.equipment_id);
		set_attr_u8(me, sc, 2, st->cfg.omcc_version);
		set_attr_be16(me, sc, 3, st->cfg.vendor_product_code);
		set_attr_u8(me, sc, 4, sec);
		set_attr_u8(me, sc, 5, sec);
	}
	/* Sync ALL Circuit Pack instances with active SN & Vendor ID */
	if ((sc = find_schema_raw(ME_CIRCUIT_PACK))) {
		for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
			if (!st->mes[i].used || st->mes[i].class_id != ME_CIRCUIT_PACK)
				continue;
			set_attr_bytes(&st->mes[i], sc, 3, sn_bytes, 8);
			set_attr_str(&st->mes[i], sc, 4, st->cfg.hwver);
			set_attr_str(&st->mes[i], sc, 5, eff_vendor);
			set_attr_str(&st->mes[i], sc, 9, st->cfg.equipment_id);
		}
	}
	if ((sc = find_schema_raw(ME_CARDHOLDER))) {
		for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
			if (!st->mes[i].used || st->mes[i].class_id != ME_CARDHOLDER)
				continue;
			set_attr_str(&st->mes[i], sc, 4, st->cfg.equipment_id);
			set_attr_str(&st->mes[i], sc, 5, st->cfg.equipment_id);
		}
	}
	if ((sc = find_schema_raw(ME_SW_IMAGE))) {
		if ((me = find_me(st, ME_SW_IMAGE, 0)))
			set_attr_str(me, sc, 1, st->cfg.swver);
		if ((me = find_me(st, ME_SW_IMAGE, 1)))
			set_attr_str(me, sc, 1, sw1);
	}
	if ((me = find_me(st, ME_IP_HOST, 0)) && (sc = find_schema_raw(ME_IP_HOST)))
		set_attr_bytes(me, sc, 2, st->cfg.onu_mac, 6);
	if ((me = find_me(st, ME_IPV6_HOST, 0)) && (sc = find_schema_raw(ME_IPV6_HOST)))
		set_attr_bytes(me, sc, 2, st->cfg.onu_mac, 6);

	/* Carrier LOID MEs: create/sync if enabled, remove if disabled */
	if (loid_me_enabled(&st->cfg)) {
		sc = find_schema_raw(ME_CTC_LOID);
		if (!(me = find_me(st, ME_CTC_LOID, 0)))
			me = alloc_me(st, ME_CTC_LOID, 0, false);
		if (me && sc) {
			set_attr_str(me, sc, 1, st->cfg.operator_id);
			set_attr_padded_str(me, sc, 2, st->cfg.loid, st->cfg.loid_pad_omci);
			set_attr_padded_str(me, sc, 3, st->cfg.loid_pass, st->cfg.loid_pad_omci);
		}
		sc = find_schema_raw(ME_CTC_LOID_ALT);
		if (!(me = find_me(st, ME_CTC_LOID_ALT, 0)))
			me = alloc_me(st, ME_CTC_LOID_ALT, 0, false);
		if (me && sc) {
			set_attr_str(me, sc, 1, st->cfg.operator_id);
			set_attr_padded_str(me, sc, 2, st->cfg.loid, st->cfg.loid_pad_omci);
			set_attr_padded_str(me, sc, 3, st->cfg.loid_pass, st->cfg.loid_pad_omci);
		}
	} else {
		free_me_slot(find_me(st, ME_CTC_LOID, 0));
		free_me_slot(find_me(st, ME_CTC_LOID_ALT, 0));
	}

	/* ME 332 dynamic enable/disable on config reload */
	if (st->cfg.disable_enhanced_security) {
		free_me_slot(find_me(st, ME_ENH_SEC_CTL, 0));
	} else if (!find_me(st, ME_ENH_SEC_CTL, 0)) {
		if (alloc_me(st, ME_ENH_SEC_CTL, 0, false))
			me332_reset_state(st);
	}

	/* Carrier ONU capability singletons (0xFFF9 CTC / 0xFFB1 CUC) */
	if (carrier_me_enabled(&st->cfg, ME_CTC_EXT_CAP)) {
		if (!(me = find_me(st, ME_CTC_EXT_CAP, 0)))
			me = alloc_me(st, ME_CTC_EXT_CAP, 0, false);
		if (me && (sc = find_schema_raw(ME_CTC_EXT_CAP))) {
			set_attr_bytes(me, sc, 1, "CTC\0", 4);
			set_attr_u8(me, sc, 2, 1u);
			set_attr_u8(me, sc, 3, (uint8_t)st->cfg.onu_type);
			set_attr_u8(me, sc, 4, 0u);
		}
	} else {
		free_me_slot(find_me(st, ME_CTC_EXT_CAP, 0));
	}
	if (carrier_me_enabled(&st->cfg, ME_CUC_EXT_CAP)) {
		if (!(me = find_me(st, ME_CUC_EXT_CAP, 0)))
			me = alloc_me(st, ME_CUC_EXT_CAP, 0, false);
		if (me && (sc = find_schema_raw(ME_CUC_EXT_CAP))) {
			set_attr_bytes(me, sc, 1, "CUC\0", 4);
			set_attr_u8(me, sc, 2, 3u);
			set_attr_u8(me, sc, 3, (uint8_t)st->cfg.onu_type);
			set_attr_u8(me, sc, 4, 0u);
		}
	} else {
		free_me_slot(find_me(st, ME_CUC_EXT_CAP, 0));
	}

	recount_stats(st);
}

void omci_flush_retx_cache(struct omci_state *st)
{
	memset(st->retx, 0, sizeof(st->retx));
	st->retx_cursor = 0;
}

void omci_invalidate_retx_class(struct omci_state *st, uint16_t cls)
{
	size_t i;

	if (!st)
		return;
	for (i = 0; i < OMCI_RETX_CACHE_SIZE; i++) {
		if (st->retx[i].used && st->retx[i].class_id == cls)
			st->retx[i].used = false;
	}
}

static void populate_base_mib(struct omci_state *st, bool preserve_fffa)
{
	struct omci_me_instance saved_fffa, saved_65300;
	bool had_fffa = false, had_65300 = false;
	struct omci_me_instance *me;
	const struct omci_me_schema *sc;
	uint8_t sn_bytes[8];
	char eff_vendor[5];
	const char *sw1 = st->cfg.swver_1[0] ? st->cfg.swver_1 : st->cfg.swver;
	uint16_t veip_id = st->cfg.veip_entity_id ? st->cfg.veip_entity_id : 0x0A01u;
	uint16_t veip_slot = (veip_id >> 8) & 0xFFu;
	uint16_t veip_ch_id = (veip_id == 0xFF01u) ? 0x01FFu :
			      (uint16_t)(0x0100u | (veip_slot ? veip_slot : 0x0Au));
	uint16_t veip_cp_id = (veip_id == 0xFF01u) ? 0xFFFFu : veip_ch_id;
	uint16_t i, t, q;
	uint8_t sec = st->cfg.disable_enhanced_security ? 0x00u : 0x01u;

	/* CRITICAL: 0xFFFA (and 65300) MUST survive MIB Reset with all attrs intact! */
	if (preserve_fffa) {
		struct omci_me_instance *p;
		if ((p = find_me(st, ME_CTC_LOID_ALT, 0)) != NULL) {
			saved_fffa = *p;
			saved_fffa.ext_data = NULL;
			had_fffa = true;
		}
		if ((p = find_me(st, ME_CTC_LOID, 0)) != NULL) {
			saved_65300 = *p;
			saved_65300.ext_data = NULL;
			had_65300 = true;
		}
	}

	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++)
		free_me_slot(&st->mes[i]);
	memset(st->table_snaps, 0, sizeof(st->table_snaps));
	omci_flush_retx_cache(st);
	st->upload_count = 0;
	st->mib_data_sync = 0;
	st->async_head = st->async_tail = st->async_count = 0;

	omci_encode_serial(st->cfg.vendor_id, st->cfg.serial_number, sn_bytes);
	omci_effective_vendor(&st->cfg, eff_vendor);

	/* ME 2: ONU Data */
	sc = find_schema_raw(ME_ONU_DATA);
	me = alloc_me(st, ME_ONU_DATA, 0, false);
	set_attr_u8(me, sc, 1, 0);

	/* ME 5: Cardholders (ETH 0x0101, ANI 0x0180, VEIP aligned with veip_entity_id) */
	sc = find_schema_raw(ME_CARDHOLDER);
	me = alloc_me(st, ME_CARDHOLDER, 0x0101u, false);
	set_attr_u8(me, sc, 1, 47);
	set_attr_u8(me, sc, 2, 47);
	set_attr_u8(me, sc, 3, st->cfg.lan_ports ? st->cfg.lan_ports : 4);
	set_attr_str(me, sc, 4, st->cfg.equipment_id);
	set_attr_str(me, sc, 5, st->cfg.equipment_id);

	me = alloc_me(st, ME_CARDHOLDER, 0x0180u, false);
	set_attr_u8(me, sc, 1, 249); /* XG-PON1 / PON ANI */
	set_attr_u8(me, sc, 2, 249);
	set_attr_u8(me, sc, 3, 1);
	set_attr_str(me, sc, 4, st->cfg.equipment_id);
	set_attr_str(me, sc, 5, st->cfg.equipment_id);

	me = alloc_me(st, ME_CARDHOLDER, veip_ch_id, false);
	set_attr_u8(me, sc, 1, 48); /* VEIP */
	set_attr_u8(me, sc, 2, 48);
	set_attr_u8(me, sc, 3, 1);
	set_attr_str(me, sc, 4, st->cfg.equipment_id);
	set_attr_str(me, sc, 5, st->cfg.equipment_id);

	/* ME 6: Circuit Packs (ETH 0x0101, ANI 0x0180, VEIP aligned / 0xFFFF for ALCL) */
	sc = find_schema_raw(ME_CIRCUIT_PACK);
	me = alloc_me(st, ME_CIRCUIT_PACK, 0x0101u, false);
	set_attr_u8(me, sc, 1, 47);
	set_attr_u8(me, sc, 2, st->cfg.lan_ports ? st->cfg.lan_ports : 4);
	set_attr_bytes(me, sc, 3, sn_bytes, 8);
	set_attr_str(me, sc, 4, st->cfg.hwver);
	set_attr_str(me, sc, 5, eff_vendor);
	set_attr_str(me, sc, 9, st->cfg.equipment_id);

	me = alloc_me(st, ME_CIRCUIT_PACK, 0x0180u, false);
	set_attr_u8(me, sc, 1, 249);
	set_attr_u8(me, sc, 2, 1);
	set_attr_bytes(me, sc, 3, sn_bytes, 8);
	set_attr_str(me, sc, 4, st->cfg.hwver);
	set_attr_str(me, sc, 5, eff_vendor);
	set_attr_str(me, sc, 9, st->cfg.equipment_id);
	set_attr_u8(me, sc, 11, 8);
	set_attr_u8(me, sc, 12, 64);
	set_attr_u8(me, sc, 13, 8);

	me = alloc_me(st, ME_CIRCUIT_PACK, veip_cp_id, false);
	set_attr_u8(me, sc, 1, 48);
	set_attr_u8(me, sc, 2, 1);
	set_attr_bytes(me, sc, 3, sn_bytes, 8);
	set_attr_str(me, sc, 4, st->cfg.hwver);
	set_attr_str(me, sc, 5, eff_vendor);
	set_attr_str(me, sc, 9, st->cfg.equipment_id);

	/* ME 7: Software Image (0 active+committed+valid, 1 standby valid) */
	sc = find_schema_raw(ME_SW_IMAGE);
	me = alloc_me(st, ME_SW_IMAGE, 0, false);
	set_attr_str(me, sc, 1, st->cfg.swver);
	set_attr_u8(me, sc, 2, 1);
	set_attr_u8(me, sc, 3, 1);
	set_attr_u8(me, sc, 4, 1);

	me = alloc_me(st, ME_SW_IMAGE, 1, false);
	set_attr_str(me, sc, 1, sw1);
	set_attr_u8(me, sc, 2, 0);
	set_attr_u8(me, sc, 3, 0);
	set_attr_u8(me, sc, 4, 1);

	/* ME 11: PPTP Ethernet UNI (eth0 = 0x31 2.5G, eth1..3 = 0x2F 1G) + Companion ME 264 UNI-G */
	for (i = 0; i < 4; i++) {
		uint16_t id = (uint16_t)(0x0101u + i);
		sc = find_schema_raw(ME_PPTP_ETH_UNI);
		me = alloc_me(st, ME_PPTP_ETH_UNI, id, false);
		set_attr_u8(me, sc, 1, (i == 0) ? 0x31u : 0x2Fu);
		set_attr_u8(me, sc, 2, (i == 0) ? 0x31u : 0x2Fu);
		set_attr_u8(me, sc, 3, 0x00u);
		set_attr_be16(me, sc, 8, 1518u);

		sc = find_schema_raw(ME_UNI_G);
		me = alloc_me(st, ME_UNI_G, id, false);
		set_attr_u8(me, sc, 3, 0u); /* OMCI-managed */
		set_attr_be16(me, sc, 4, 0xFFFFu);
		set_attr_be16(me, sc, 5, 0xFFFFu);
	}
	omci_refresh_eth_carriers(st);

	/* ME 131: OLT-G */
	(void)alloc_me(st, ME_OLT_G, 0, false);

	/* ME 134: IP Host Config Data (ONU-created with real MAC) */
	sc = find_schema_raw(ME_IP_HOST);
	me = alloc_me(st, ME_IP_HOST, 0, false);
	set_attr_u8(me, sc, 1, 0x03u);
	set_attr_bytes(me, sc, 2, st->cfg.onu_mac, 6);

	/* ME 340: BBF TR-069 Management Server */
	sc = find_schema_raw(ME_BBF_TR069);
	me = alloc_me(st, ME_BBF_TR069, 0, false);
	set_attr_be16(me, sc, 2, 0xFFFFu);
	set_attr_be16(me, sc, 3, 0xFFFFu);

	/* ME 347: IPv6 Host Config Data */
	sc = find_schema_raw(ME_IPV6_HOST);
	me = alloc_me(st, ME_IPV6_HOST, 0, false);
	set_attr_u8(me, sc, 1, 0x01u);
	set_attr_bytes(me, sc, 2, st->cfg.onu_mac, 6);

	/* ME 256: ONU-G (Attr 13 = 2B!) */
	sc = find_schema_raw(ME_ONU_G);
	me = alloc_me(st, ME_ONU_G, 0, false);
	set_attr_str(me, sc, 1, eff_vendor);
	set_attr_str(me, sc, 2, st->cfg.hwver);
	set_attr_bytes(me, sc, 3, sn_bytes, 8);
	set_attr_u8(me, sc, 4, 0x02u);
	set_attr_padded_str(me, sc, 10, st->cfg.loid, st->cfg.loid_pad_omci);
	set_attr_padded_str(me, sc, 11, st->cfg.loid_pass, st->cfg.loid_pad_omci);
	set_attr_u8(me, sc, 12, preserve_fffa ? st->loid_auth_code : 0u);
	set_attr_be16(me, sc, 13, 0x0003u);

	/* ME 257: ONU2-G (PQ=64, TS=8, GEM=256, conn_cap=0x007F) */
	sc = find_schema_raw(ME_ONU2_G);
	me = alloc_me(st, ME_ONU2_G, 0, false);
	set_attr_str(me, sc, 1, st->cfg.equipment_id);
	set_attr_u8(me, sc, 2, st->cfg.omcc_version);
	set_attr_be16(me, sc, 3, st->cfg.vendor_product_code);
	set_attr_u8(me, sc, 4, sec);
	set_attr_u8(me, sc, 5, sec);
	set_attr_be16(me, sc, 6, 64u); /* Exact count of ME 277 */
	set_attr_u8(me, sc, 7, 8u);    /* Exact count of ME 278 */
	set_attr_u8(me, sc, 8, 1u);
	set_attr_be16(me, sc, 9, 256u);
	set_attr_be32(me, sc, 10, mono_ticks_10ms());
	set_attr_be16(me, sc, 11, 0x007Fu);
	set_attr_be16(me, sc, 14, 1u);

	/* ME 262: T-CONT (8 autonomous 0x8000..0x8007) */
	sc = find_schema_raw(ME_TCONT);
	for (t = 0; t < 8; t++) {
		me = alloc_me(st, ME_TCONT, (uint16_t)(0x8000u + t), false);
		set_attr_be16(me, sc, 1, 0xFFFFu);
		set_attr_u8(me, sc, 2, 1u);
		set_attr_u8(me, sc, 3, 0u);
	}

	/* ME 263: ANI-G (0x8001) */
	sc = find_schema_raw(ME_ANI_G);
	me = alloc_me(st, ME_ANI_G, 0x8001u, false);
	set_attr_u8(me, sc, 1, 1u);    /* SR=1 */
	set_attr_be16(me, sc, 2, 8u);  /* Total T-CONT=8 */
	set_attr_be16(me, sc, 3, 48u); /* GEM block=48 */
	set_attr_u8(me, sc, 6, 5u);    /* SF=5 */
	set_attr_u8(me, sc, 7, 9u);    /* SD=9 */
	set_attr_be16(me, sc, 10, 0x8000u);
	set_attr_u8(me, sc, 11, 0xFFu);
	set_attr_u8(me, sc, 12, 0xFFu);
	set_attr_be16(me, sc, 13, 35000u);
	set_attr_be16(me, sc, 14, 0x8000u);
	set_attr_u8(me, sc, 15, 0x81u);
	set_attr_u8(me, sc, 16, 0x81u);
	omci_refresh_optical(st);

	/* ME 277: Priority Queue (64 autonomous = 8 T-CONTs x 8 PQs) */
	sc = find_schema_raw(ME_PRIO_Q);
	for (t = 0; t < 8; t++) {
		for (q = 0; q < 8; q++) {
			uint16_t pq_id = (uint16_t)(0x8000u + t * 8u + q);
			uint32_t rel_port = ((uint32_t)(0x8000u + t) << 16) | q;
			me = alloc_me(st, ME_PRIO_Q, pq_id, false);
			set_attr_u8(me, sc, 1, 1u);
			set_attr_be16(me, sc, 2, 0xFFFFu);
			set_attr_be16(me, sc, 3, 256u);
			set_attr_be32(me, sc, 6, rel_port);
			set_attr_be16(me, sc, 7, (uint16_t)(0x8000u + t));
			set_attr_u8(me, sc, 8, 1u);
		}
	}

	/* ME 278: Traffic Scheduler (8 autonomous 0x8000..0x8007) */
	sc = find_schema_raw(ME_TRAF_SCHED);
	for (t = 0; t < 8; t++) {
		me = alloc_me(st, ME_TRAF_SCHED, (uint16_t)(0x8000u + t), false);
		set_attr_be16(me, sc, 1, (uint16_t)(0x8000u + t));
		set_attr_u8(me, sc, 3, 1u);
	}

	/* ME 287: OMCI Capability Table */
	(void)alloc_me(st, ME_OMCI_CAP, 0, false);

	/* ME 329: VEIP + Companion ME 264 UNI-G */
	sc = find_schema_raw(ME_VEIP);
	me = alloc_me(st, ME_VEIP, veip_id, false);
	set_attr_be16(me, sc, 4, 0xFFFFu);
	set_attr_be16(me, sc, 5, 0xFFFFu);

	sc = find_schema_raw(ME_UNI_G);
	me = alloc_me(st, ME_UNI_G, veip_id, false);
	set_attr_u8(me, sc, 3, 2u); /* Non-OMCI / VEIP */
	set_attr_be16(me, sc, 4, 0xFFFFu);
	set_attr_be16(me, sc, 5, 0xFFFFu);

	/* ME 332: Enhanced Security Control (omitted if disabled) */
	if (!st->cfg.disable_enhanced_security) {
		(void)alloc_me(st, ME_ENH_SEC_CTL, 0, false);
		me332_reset_state(st);
	}

	/* Carrier singletons: 0xFFF9 (CTC) / 0xFFB1 (CUC) */
	if (carrier_me_enabled(&st->cfg, ME_CTC_EXT_CAP)) {
		sc = find_schema_raw(ME_CTC_EXT_CAP);
		me = alloc_me(st, ME_CTC_EXT_CAP, 0, false);
		set_attr_bytes(me, sc, 1, "CTC\0", 4);
		set_attr_u8(me, sc, 2, 1u);
		set_attr_u8(me, sc, 3, (uint8_t)st->cfg.onu_type);
		set_attr_u8(me, sc, 4, 0u);
	}
	if (carrier_me_enabled(&st->cfg, ME_CUC_EXT_CAP)) {
		sc = find_schema_raw(ME_CUC_EXT_CAP);
		me = alloc_me(st, ME_CUC_EXT_CAP, 0, false);
		set_attr_bytes(me, sc, 1, "CUC\0", 4);
		set_attr_u8(me, sc, 2, 3u);
		set_attr_u8(me, sc, 3, (uint8_t)st->cfg.onu_type);
		set_attr_u8(me, sc, 4, 0u);
	}

	/* Vendor singletons: ZTE 247:0 (Attr 1..3 readable), Huawei 350:0, 351:0, 373:0 */
	(void)alloc_me(st, ME_ZTE_PRIV_247, 0, false);
	(void)alloc_me(st, ME_HW_ONT_IMG_MODE, 0, false);
	(void)alloc_me(st, ME_HW_PM_351, 0, false);
	(void)alloc_me(st, ME_HW_PRIV_373, 0, false);

	/* CTC LOID MEs (0xFFFA & 65300): only if LOID enabled; SURVIVES MIB Reset! */
	if (loid_me_enabled(&st->cfg)) {
		if (preserve_fffa && had_fffa) {
			me = alloc_me(st, ME_CTC_LOID_ALT, 0, false);
			if (me)
				memcpy(me->data, saved_fffa.data, OMCI_MAX_ME_DATA);
		} else {
			sc = find_schema_raw(ME_CTC_LOID_ALT);
			me = alloc_me(st, ME_CTC_LOID_ALT, 0, false);
			set_attr_str(me, sc, 1, st->cfg.operator_id);
			set_attr_padded_str(me, sc, 2, st->cfg.loid, st->cfg.loid_pad_omci);
			set_attr_padded_str(me, sc, 3, st->cfg.loid_pass, st->cfg.loid_pad_omci);
			set_attr_u8(me, sc, 4, 0u);
		}
		if (preserve_fffa && had_65300) {
			me = alloc_me(st, ME_CTC_LOID, 0, false);
			if (me)
				memcpy(me->data, saved_65300.data, OMCI_MAX_ME_DATA);
		} else {
			sc = find_schema_raw(ME_CTC_LOID);
			me = alloc_me(st, ME_CTC_LOID, 0, false);
			set_attr_str(me, sc, 1, st->cfg.operator_id);
			set_attr_padded_str(me, sc, 2, st->cfg.loid, st->cfg.loid_pad_omci);
			set_attr_padded_str(me, sc, 3, st->cfg.loid_pass, st->cfg.loid_pad_omci);
			set_attr_u8(me, sc, 4, 0u);
		}
	}

	recount_stats(st);
	omci_solve_datapath(st);
}

void omci_init(struct omci_state *st, const struct pon_daemon_config *cfg)
{
	memset(st, 0, sizeof(*st));
	if (cfg)
		st->cfg = *cfg;
	else
		omci_config_defaults(&st->cfg);
	omci_parse_psk(&st->cfg);
	st->active_framing = OMCI_DEV_BASELINE;
	st->ddm.rx_mdbm = -100000;
	st->ddm.tx_mdbm = -100000;
	st->ddm.last_good_tx_mdbm = -100000;
	populate_base_mib(st, false);
}

void omci_destroy(struct omci_state *st)
{
	size_t i;

	if (!st)
		return;
	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++)
		free_me_slot(&st->mes[i]);
}

void omci_apply_config(struct omci_state *st, const struct pon_daemon_config *cfg)
{
	uint16_t old_veip = st->cfg.veip_entity_id;

	st->cfg = *cfg;
	omci_parse_psk(&st->cfg);
	st->last_auth_failure[0] = '\0';
	if (old_veip != st->cfg.veip_entity_id) {
		/* VEIP entity ID changed: rebuild base MIB while keeping LOID state */
		populate_base_mib(st, true);
	} else {
		sync_identity_into_mib(st);
		omci_solve_datapath(st);
	}
}

void omci_mib_reset(struct omci_state *st)
{
	populate_base_mib(st, true);
}

static void bump_mib_sync(struct omci_state *st)
{
	struct omci_me_instance *me;
	const struct omci_me_schema *sc;

	st->mib_data_sync = (st->mib_data_sync == 255u) ? 1u : (uint8_t)(st->mib_data_sync + 1u);
	if ((me = find_me(st, ME_ONU_DATA, 0)) && (sc = find_schema_raw(ME_ONU_DATA)))
		set_attr_u8(me, sc, 1, st->mib_data_sync);
}

static void build_upload_snapshot(struct omci_state *st, uint8_t dev_id)
{
	size_t max_rec = (dev_id == OMCI_DEV_EXTENDED) ? OMCI_EXT_UPLOAD_MAX : OMCI_BASE_UPLOAD_MAX;
	size_t i, a;

	st->upload_count = 0;
	st->upload_framing = dev_id;

	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
		struct omci_me_instance *me = &st->mes[i];
		const struct omci_me_schema *sc;
		struct omci_upload_rec cur;

		if (!me->used)
			continue;
		sc = find_schema_cfg(&st->cfg, me->class_id);
		if (!sc || !sc->upload || sc->pm)
			continue;

		memset(&cur, 0, sizeof(cur));
		cur.class_id = me->class_id;
		cur.inst_id = me->inst_id;

		for (a = 0; a < sc->attr_count; a++) {
			uint8_t idx = sc->attrs[a].idx;
			uint8_t alen = sc->attrs[a].len;
			uint8_t *ap;
			uint16_t bit = (uint16_t)(1u << (16u - idx));

			if (sc->attrs[a].is_table)
				continue;
			ap = attr_ptr(me, sc, idx, NULL);
			if (!ap || alen > max_rec)
				continue;
			if ((size_t)cur.len + alen > max_rec && cur.mask != 0) {
				if (st->upload_count < OMCI_MAX_UPLOAD_RECS)
					st->upload[st->upload_count++] = cur;
				memset(&cur, 0, sizeof(cur));
				cur.class_id = me->class_id;
				cur.inst_id = me->inst_id;
			}
			memcpy(&cur.val[cur.len], ap, alen);
			cur.len = (uint16_t)(cur.len + alen);
			cur.mask |= bit;
		}
		if (cur.mask != 0 && st->upload_count < OMCI_MAX_UPLOAD_RECS)
			st->upload[st->upload_count++] = cur;
	}
}

/* ==================== Core OMCI Action Processors ==================== */

static size_t encode_response_frame(const struct omci_state *st,
				    uint8_t dev_id, bool base_44b,
				    uint16_t tci, uint8_t mt,
				    uint16_t cls, uint16_t inst,
				    const uint8_t *content, size_t content_len,
				    uint8_t *resp, size_t resp_cap)
{
	if (dev_id == OMCI_DEV_EXTENDED) {
		size_t total = OMCI_EXT_HDR_LEN + content_len + OMCI_EXT_MIC_LEN;
		if (content_len > OMCI_EXT_MAX_CONTENT || total > resp_cap)
			return 0;
		pon_put_be16(&resp[0], tci);
		resp[2] = (uint8_t)((mt & 0x1Fu) | 0x20u); /* DB=0, AR=0, AK=1 */
		resp[3] = OMCI_DEV_EXTENDED;
		pon_put_be16(&resp[4], cls);
		pon_put_be16(&resp[6], inst);
		pon_put_be16(&resp[8], (uint16_t)content_len);
		if (content && content_len > 0)
			memcpy(&resp[10], content, content_len);
		/* 4-byte AES-CMAC MIC (XG-PON1/XGS-PON) or ITU-T AAL5 CRC-32 (GPON Extended 0x0B) */
		omci_compute_mic_or_crc(st, resp, OMCI_EXT_HDR_LEN + content_len, true,
					&resp[10 + content_len]);
		return total;
	} else if (base_44b) {
		size_t n = content_len > 32u ? 32u : content_len;
		if (resp_cap < OMCI_BASE_PDU_LEN)
			return 0;
		memset(resp, 0, OMCI_BASE_PDU_LEN);
		pon_put_be16(&resp[0], tci);
		resp[2] = (uint8_t)((mt & 0x1Fu) | 0x20u);
		resp[3] = OMCI_DEV_BASELINE;
		pon_put_be16(&resp[4], cls);
		pon_put_be16(&resp[6], inst);
		if (content && n > 0)
			memcpy(&resp[8], content, n);
		/* 44B XG-PON1 Baseline 0x0A: 40B PDU + 4B AES-CMAC-128 MIC */
		omci_compute_mic_or_crc(st, resp, 40u, false, &resp[40]);
		return OMCI_BASE_PDU_LEN;
	} else {
		uint32_t crc;
		size_t n = content_len > 32u ? 32u : content_len;
		if (resp_cap < OMCI_BASE_FRAME_LEN)
			return 0;
		memset(resp, 0, OMCI_BASE_FRAME_LEN);
		pon_put_be16(&resp[0], tci);
		resp[2] = (uint8_t)((mt & 0x1Fu) | 0x20u);
		resp[3] = OMCI_DEV_BASELINE;
		pon_put_be16(&resp[4], cls);
		pon_put_be16(&resp[6], inst);
		if (content && n > 0)
			memcpy(&resp[8], content, n);
		pon_put_be16(&resp[42], OMCI_BASE_SDU_TRAILER);
		crc = pon_aal5_crc32(resp, OMCI_BASE_PDU_LEN);
		pon_put_be32(&resp[44], crc);
		return OMCI_BASE_FRAME_LEN;
	}
}

static size_t handle_get(struct omci_state *st, uint8_t dev_id,
			 uint16_t cls, uint16_t inst,
			 const uint8_t *req_c, size_t req_clen,
			 uint8_t *out_c)
{
	const struct omci_me_schema *sc = find_schema_cfg(&st->cfg, cls);
	struct omci_me_instance *me;
	uint16_t req_mask, ret_mask = 0, opt_mask = 0, exec_mask = 0, known_mask = 0;
	size_t val_cap = (dev_id == OMCI_DEV_EXTENDED) ? OMCI_EXT_GET_MAX : OMCI_BASE_GET_MAX;
	size_t val_off = (dev_id == OMCI_DEV_EXTENDED) ? 7u : 3u;
	size_t pos = 0, a;
	uint8_t res;

	memset(out_c, 0, (dev_id == OMCI_DEV_EXTENDED) ? 7u : 32u);
	if (req_clen < 2u) {
		out_c[0] = OMCI_RES_PARAM_ERR;
		return (dev_id == OMCI_DEV_EXTENDED) ? 7u : 32u;
	}
	if (!sc) {
		out_c[0] = OMCI_RES_UNKNOWN_ME;
		return (dev_id == OMCI_DEV_EXTENDED) ? 7u : 32u;
	}
	me = find_me_resolve(st, cls, inst);
	if (!me) {
		out_c[0] = OMCI_RES_UNKNOWN_INST;
		return (dev_id == OMCI_DEV_EXTENDED) ? 7u : 32u;
	}

	if (cls == ME_ANI_G)
		omci_refresh_optical(st);
	else if (cls == ME_ONU2_G)
		set_attr_be32(me, sc, 10, mono_ticks_10ms());
	else if (cls == ME_PPTP_ETH_UNI)
		omci_refresh_eth_carriers(st);

	req_mask = pon_get_be16(req_c);
	for (a = 0; a < sc->attr_count; a++)
		known_mask |= (uint16_t)(1u << (16u - sc->attrs[a].idx));
	opt_mask = (uint16_t)(req_mask & ~known_mask);

	for (a = 0; a < sc->attr_count; a++) {
		uint8_t idx = sc->attrs[a].idx;
		uint16_t bit = (uint16_t)(1u << (16u - idx));

		if (!(req_mask & bit))
			continue;
		if (sc->attrs[a].is_table) {
			/* Table attribute: writes 4-byte BE total length, checks pos+4 <= cap! */
			uint8_t tbuf[OMCI_MAX_TABLE_BYTES];
			size_t tlen = materialize_table(st, me, idx, tbuf, sizeof(tbuf));
			if (pos + 4u > val_cap) {
				exec_mask |= bit;
				continue;
			}
			pon_put_be32(&out_c[val_off + pos], (uint32_t)tlen);
			pos += 4u;
			ret_mask |= bit;
			save_table_snapshot(st, cls, inst, idx, tbuf, tlen);
		} else {
			uint8_t alen = sc->attrs[a].len;
			uint8_t *ap = attr_ptr(me, sc, idx, NULL);
			if (!ap || pos + alen > val_cap) {
				exec_mask |= bit;
				continue;
			}
			memcpy(&out_c[val_off + pos], ap, alen);
			pos += alen;
			ret_mask |= bit;
		}
	}

	res = (opt_mask || exec_mask) ? OMCI_RES_ATTR_FAILED : OMCI_RES_SUCCESS;
	out_c[0] = res;
	pon_put_be16(&out_c[1], ret_mask);
	if (dev_id == OMCI_DEV_EXTENDED) {
		/* CRITICAL Extended 0x0B wire order: res(1) | mask(2) | opt(2) | exec(2) | values */
		pon_put_be16(&out_c[3], opt_mask);
		pon_put_be16(&out_c[5], exec_mask);
		return 7u + pos;
	} else {
		/* Baseline 0x0A: res(1) | mask(2) | values(<=25 @ 3..27) | opt(2 @ 28..29) | exec(2 @ 30..31) */
		pon_put_be16(&out_c[28], opt_mask);
		pon_put_be16(&out_c[30], exec_mask);
		return 32u;
	}
}

static size_t handle_get_next(struct omci_state *st, uint8_t dev_id,
			      uint16_t cls, uint16_t inst,
			      const uint8_t *req_c, size_t req_clen,
			      uint8_t *out_c)
{
	const struct omci_me_schema *sc = find_schema_cfg(&st->cfg, cls);
	struct omci_me_instance *me;
	uint16_t req_mask, seq;
	uint8_t attr_idx = 0;
	struct omci_table_snap *snap;
	size_t chunk_sz = (dev_id == OMCI_DEV_EXTENDED) ? OMCI_EXT_GETNEXT_MAX : OMCI_BASE_GETNEXT_MAX;
	size_t off, n, a;

	memset(out_c, 0, (dev_id == OMCI_DEV_EXTENDED) ? 3u : 32u);
	if (req_clen < 4u) {
		out_c[0] = OMCI_RES_PARAM_ERR;
		return (dev_id == OMCI_DEV_EXTENDED) ? 3u : 32u;
	}
	if (!sc) {
		out_c[0] = OMCI_RES_UNKNOWN_ME;
		return (dev_id == OMCI_DEV_EXTENDED) ? 3u : 32u;
	}
	me = find_me_resolve(st, cls, inst);
	if (!me) {
		out_c[0] = OMCI_RES_UNKNOWN_INST;
		return (dev_id == OMCI_DEV_EXTENDED) ? 3u : 32u;
	}

	req_mask = pon_get_be16(&req_c[0]);
	seq = pon_get_be16(&req_c[2]);
	if (req_mask == 0 || (req_mask & (req_mask - 1u)) != 0) {
		out_c[0] = OMCI_RES_PARAM_ERR;
		return (dev_id == OMCI_DEV_EXTENDED) ? 3u : 32u;
	}
	for (a = 0; a < sc->attr_count; a++) {
		uint16_t bit = (uint16_t)(1u << (16u - sc->attrs[a].idx));
		if ((req_mask & bit) && sc->attrs[a].is_table) {
			attr_idx = sc->attrs[a].idx;
			break;
		}
	}
	if (attr_idx == 0) {
		out_c[0] = OMCI_RES_PARAM_ERR;
		return (dev_id == OMCI_DEV_EXTENDED) ? 3u : 32u;
	}

	snap = find_table_snapshot(st, cls, inst, attr_idx);
	if (!snap) {
		uint8_t tbuf[OMCI_MAX_TABLE_BYTES];
		size_t tlen = materialize_table(st, me, attr_idx, tbuf, sizeof(tbuf));
		save_table_snapshot(st, cls, inst, attr_idx, tbuf, tlen);
		snap = find_table_snapshot(st, cls, inst, attr_idx);
	}
	if (!snap || snap->len == 0) {
		out_c[0] = OMCI_RES_PARAM_ERR;
		return (dev_id == OMCI_DEV_EXTENDED) ? 3u : 32u;
	}

	off = (size_t)seq * chunk_sz;
	if (off >= snap->len) {
		out_c[0] = OMCI_RES_PARAM_ERR;
		return (dev_id == OMCI_DEV_EXTENDED) ? 3u : 32u;
	}

	n = snap->len - off;
	if (n > chunk_sz)
		n = chunk_sz;

	out_c[0] = OMCI_RES_SUCCESS;
	pon_put_be16(&out_c[1], req_mask);
	memcpy(&out_c[3], &snap->data[off], n);
	return (dev_id == OMCI_DEV_EXTENDED) ? (3u + n) : 32u;
}

static size_t handle_set(struct omci_state *st, uint8_t dev_id, uint16_t req_tci,
			 uint16_t cls, uint16_t inst,
			 const uint8_t *req_c, size_t req_clen,
			 uint8_t *out_c)
{
	const struct omci_me_schema *sc = find_schema_cfg(&st->cfg, cls);
	struct omci_me_instance *me;
	uint16_t req_mask, opt_mask = 0, exec_mask = 0, known_mask = 0, applied_mask = 0;
	size_t pos = 2, a, b, resp_clen;
	bool trigger_me332_s1 = false, trigger_me332_s2 = false, any_applied = false;

	memset(out_c, 0, 8);
	if (req_clen < 2u) {
		out_c[0] = OMCI_RES_PARAM_ERR;
		return 1u;
	}
	if (!sc) {
		out_c[0] = OMCI_RES_UNKNOWN_ME;
		return 1u;
	}
	me = find_me_resolve(st, cls, inst);
	if (!me) {
		out_c[0] = OMCI_RES_UNKNOWN_INST;
		return 1u;
	}

	req_mask = pon_get_be16(req_c);
	for (a = 0; a < sc->attr_count; a++)
		known_mask |= (uint16_t)(1u << (16u - sc->attrs[a].idx));
	opt_mask = (uint16_t)(req_mask & ~known_mask);

	for (a = 0; a < sc->attr_count; a++) {
		uint8_t idx = sc->attrs[a].idx;
		uint16_t bit = (uint16_t)(1u << (16u - idx));

		if (!(req_mask & bit))
			continue;

		if (sc->attrs[a].is_table) {
			size_t after_scalar = 0, tlen = 0;
			for (b = a + 1u; b < sc->attr_count; b++) {
				uint16_t bbit = (uint16_t)(1u << (16u - sc->attrs[b].idx));
				if ((req_mask & bbit) && !sc->attrs[b].is_table)
					after_scalar += sc->attrs[b].len;
			}
			if (dev_id == OMCI_DEV_EXTENDED) {
				if (req_clen >= pos + after_scalar)
					tlen = req_clen - pos - after_scalar;
			} else {
				tlen = baseline_table_row_size(cls, idx);
				if (pos + tlen + after_scalar > req_clen)
					tlen = 0;
			}
			if (!sc->attrs[a].rw || tlen == 0 ||
			    !write_table_attr(st, me, idx, &req_c[pos], tlen)) {
				exec_mask |= bit;
			} else {
				any_applied = true;
				applied_mask |= bit;
			}
			pos += tlen;
		} else {
			uint8_t alen = sc->attrs[a].len;
			uint8_t *ap = attr_ptr(me, sc, idx, NULL);
			if (pos + alen > req_clen) {
				exec_mask |= bit;
				break;
			}
			if (!ap || !sc->attrs[a].rw) {
				exec_mask |= bit;
			} else {
				bool valid = true;
				if (cls == ME_EXT_VLAN_TAG && idx == 1) {
					uint8_t at = req_c[pos];
					if (at == 8u || at > 12u)
						valid = false;
				} else if (cls == ME_EXT_VLAN_TAG && idx == 5) {
					if (req_c[pos] > 8u)
						valid = false;
				}
				if (!valid) {
					exec_mask |= bit;
				} else {
					memcpy(ap, &req_c[pos], alen);
					any_applied = true;
					applied_mask |= bit;
					if (cls == ME_ENH_SEC_CTL) {
						if (idx == 1)
							memcpy(st->me332.olt_crypto_cap, &req_c[pos], 16);
						else if (idx == 3) {
							st->me332.olt_chal_status = req_c[pos];
							if (req_c[pos] == 1u)
								trigger_me332_s1 = true;
						} else if (idx == 8) {
							st->me332.olt_res_status = req_c[pos];
							if (req_c[pos] == 1u)
								trigger_me332_s2 = true;
						}
					}
				}
			}
			pos += alen;
		}
	}

	if (opt_mask || exec_mask) {
		out_c[0] = OMCI_RES_ATTR_FAILED;
		pon_put_be16(&out_c[1], opt_mask);
		pon_put_be16(&out_c[3], exec_mask);
		resp_clen = 5u;
		if (!any_applied)
			return resp_clen;
	} else {
		out_c[0] = OMCI_RES_SUCCESS;
		resp_clen = 1u;
	}

	/* Post-Set state hooks (also run on partial 0x09 Set when any_applied == true) */
	if (cls == ME_ONU_DATA && (applied_mask & 0x8000u)) {
		uint8_t *p = attr_ptr(me, sc, 1, NULL);
		if (p)
			st->mib_data_sync = *p;
	} else {
		bump_mib_sync(st);
	}

	if (cls == ME_OLT_G && (applied_mask & 0x8000u)) {
		uint8_t *vp = attr_ptr(me, sc, 1, NULL);
		if (vp) {
			memcpy(st->olt_vendor, vp, 4);
			st->olt_vendor[4] = '\0';
		}
	}

	if (cls == ME_ONU_G && (applied_mask & 0x0010u)) {
		uint8_t *cp = attr_ptr(me, sc, 12, NULL);
		if (cp) {
			st->loid_auth_code = *cp;
			if (*cp == 1u)
				st->last_auth_failure[0] = '\0';
			else if (*cp != 0u)
				snprintf(st->last_auth_failure, sizeof(st->last_auth_failure),
					 "onu_g_cred_%s", omci_loid_state_name(*cp));
			if (loid_me_enabled(&st->cfg)) {
				struct omci_me_instance *m1 = find_me(st, ME_CTC_LOID, 0);
				struct omci_me_instance *m2 = find_me(st, ME_CTC_LOID_ALT, 0);
				const struct omci_me_schema *lsc = find_schema_raw(ME_CTC_LOID);
				if (m1 && lsc) set_attr_u8(m1, lsc, 4, *cp);
				if (m2 && lsc) set_attr_u8(m2, lsc, 4, *cp);
			}
			emit_event(st, (*cp <= 1u) ? "info" : "warn",
				   "omci_loid_auth", omci_loid_state_name(*cp));
		}
	}

	if (cls == ME_CTC_LOID || cls == ME_CTC_LOID_ALT) {
		uint16_t peer_cls = (cls == ME_CTC_LOID) ? ME_CTC_LOID_ALT : ME_CTC_LOID;
		struct omci_me_instance *peer = find_me(st, peer_cls, inst);
		uint8_t *authp = attr_ptr(me, sc, 4, NULL);
		if (peer)
			memcpy(peer->data, me->data, OMCI_MAX_ME_DATA);
		if (authp && (applied_mask & 0x1000u)) {
			struct omci_me_instance *onug = find_me(st, ME_ONU_G, 0);
			const struct omci_me_schema *onusc = find_schema_raw(ME_ONU_G);
			st->loid_auth_code = *authp;
			if (onug && onusc)
				set_attr_u8(onug, onusc, 12, *authp);
			if (*authp == 1u)
				st->last_auth_failure[0] = '\0';
			else if (*authp != 0u)
				snprintf(st->last_auth_failure, sizeof(st->last_auth_failure),
					 "ctc_loid_%s", omci_loid_state_name(*authp));
			emit_event(st, (*authp <= 1u) ? "info" : "warn",
				   "omci_loid_auth", omci_loid_state_name(*authp));
		}
	}

	if (cls == ME_ENH_SEC_CTL) {
		if (trigger_me332_s1)
			me332_run_step1(st, dev_id, req_tci);
		if (trigger_me332_s2)
			me332_run_step2(st, dev_id, req_tci);
	}

	recount_stats(st);
	if (is_datapath_me(cls))
		omci_solve_datapath(st);

	return resp_clen;
}

static size_t handle_create(struct omci_state *st, uint8_t dev_id,
			    uint16_t cls, uint16_t inst,
			    const uint8_t *req_c, size_t req_clen,
			    uint8_t *out_c)
{
	const struct omci_me_schema *sc = find_schema_cfg(&st->cfg, cls);
	struct omci_me_instance *me;
	size_t a, save_len;

	memset(out_c, 0, 3);
	if (!sc) {
		out_c[0] = OMCI_RES_UNKNOWN_ME;
		return 3u;
	}
	if (!sc->dynamic) {
		out_c[0] = OMCI_RES_NOT_SUPP;
		return 3u;
	}

	/* Idempotent repeat with identical payload succeeds WITHOUT bumping mib_data_sync */
	save_len = req_clen > sizeof(me->create_payload) ? sizeof(me->create_payload) : req_clen;
	if ((me = find_me(st, cls, inst)) != NULL) {
		if (me->olt_created && me->create_payload_len == save_len &&
		    (save_len == 0 || memcmp(me->create_payload, req_c, save_len) == 0)) {
			out_c[0] = OMCI_RES_SUCCESS;
		} else {
			out_c[0] = OMCI_RES_INST_EXISTS;
		}
		return 3u;
	}

	/* Validate required Create parameters */
	if (cls == ME_EXT_VLAN_TAG && req_clen >= 1u) {
		uint8_t assoc = req_c[0];
		if (assoc == 8u || assoc > 12u) {
			out_c[0] = OMCI_RES_PARAM_ERR;
			return 3u;
		}
	}
	if (dev_id == OMCI_DEV_EXTENDED) {
		for (a = 0; a < sc->attr_count; a++) {
			uint8_t off = sc->attrs[a].create_off;
			if (off == NO_CREATE || sc->attrs[a].create_opt)
				continue;
			if ((size_t)off + sc->attrs[a].len > req_clen) {
				out_c[0] = OMCI_RES_PARAM_ERR;
				return 3u;
			}
		}
	}

	me = alloc_me(st, cls, inst, true);
	if (!me) {
		out_c[0] = OMCI_RES_PROC_ERR;
		return 3u;
	}
	me->create_payload_len = (uint8_t)save_len;
	if (save_len > 0)
		memcpy(me->create_payload, req_c, save_len);

	/* Pre-populate defaults before overlaying Create attrs */
	if (cls == ME_GAL_ETH_PROFILE)
		set_attr_be16(me, sc, 1, 1518u);
	else if (cls == ME_EXT_VLAN_TAG)
		init_me171_defaults(me);

	for (a = 0; a < sc->attr_count; a++) {
		uint8_t off = sc->attrs[a].create_off;
		uint8_t alen = sc->attrs[a].len;
		uint8_t *ap;

		if (off == NO_CREATE || sc->attrs[a].is_table)
			continue;
		if ((size_t)off + alen > req_clen)
			continue; /* Optional trailing attribute omitted */
		ap = attr_ptr(me, sc, sc->attrs[a].idx, NULL);
		if (ap)
			memcpy(ap, &req_c[off], alen);
	}

	/* Autonomous companion MEs */
	if (cls == ME_MAC_BRIDGE_SVC) {
		if (!find_me(st, ME_MAC_BRIDGE_CFG, inst)) {
			struct omci_me_instance *c46 = alloc_me(st, ME_MAC_BRIDGE_CFG, inst, false);
			const struct omci_me_schema *sc46 = find_schema_raw(ME_MAC_BRIDGE_CFG);
			if (c46 && sc46)
				set_attr_bytes(c46, sc46, 1, st->cfg.onu_mac, 6);
		}
	} else if (cls == ME_MAC_BRIDGE_PORT) {
		if (!find_me(st, ME_MAC_BP_PREASSIGN, inst))
			(void)alloc_me(st, ME_MAC_BP_PREASSIGN, inst, false);
		if (!find_me(st, ME_MAC_BRIDGE_PORT_DES, inst))
			(void)alloc_me(st, ME_MAC_BRIDGE_PORT_DES, inst, false);
		if (!find_me(st, ME_MAC_BRIDGE_PORT_FLT, inst))
			(void)alloc_me(st, ME_MAC_BRIDGE_PORT_FLT, inst, false);
		if (!find_me(st, ME_MAC_BRIDGE_PORT_TBL, inst))
			(void)alloc_me(st, ME_MAC_BRIDGE_PORT_TBL, inst, false);
	}

	bump_mib_sync(st);
	recount_stats(st);
	if (is_datapath_me(cls))
		omci_solve_datapath(st);
	out_c[0] = OMCI_RES_SUCCESS;
	return 3u;
}

static size_t handle_delete(struct omci_state *st, uint16_t cls, uint16_t inst,
			    uint8_t *out_c)
{
	const struct omci_me_schema *sc = find_schema_cfg(&st->cfg, cls);
	struct omci_me_instance *me;

	if (!sc) {
		out_c[0] = OMCI_RES_UNKNOWN_ME;
		return 1u;
	}
	me = find_me(st, cls, inst);
	if (!me) {
		out_c[0] = OMCI_RES_UNKNOWN_INST;
		return 1u;
	}
	if (!me->olt_created) {
		out_c[0] = OMCI_RES_NOT_SUPP;
		return 1u;
	}

	free_me_slot(me);

	/* Auto-delete companion MEs */
	if (cls == ME_MAC_BRIDGE_SVC) {
		free_me_slot(find_me(st, ME_MAC_BRIDGE_CFG, inst));
	} else if (cls == ME_MAC_BRIDGE_PORT) {
		free_me_slot(find_me(st, ME_MAC_BP_PREASSIGN, inst));
		free_me_slot(find_me(st, ME_MAC_BRIDGE_PORT_DES, inst));
		free_me_slot(find_me(st, ME_MAC_BRIDGE_PORT_FLT, inst));
		free_me_slot(find_me(st, ME_MAC_BRIDGE_PORT_TBL, inst));
	}

	bump_mib_sync(st);
	recount_stats(st);
	if (is_datapath_me(cls))
		omci_solve_datapath(st);
	out_c[0] = OMCI_RES_SUCCESS;
	return 1u;
}

static size_t handle_set_table(struct omci_state *st, uint16_t cls, uint16_t inst,
			       const uint8_t *req_c, size_t req_clen, uint8_t *out_c)
{
	const struct omci_me_schema *sc = find_schema_cfg(&st->cfg, cls);
	struct omci_me_instance *me;
	uint16_t mask;
	uint8_t attr_idx = 0;
	size_t a;

	if (req_clen < 2u) {
		out_c[0] = OMCI_RES_PARAM_ERR;
		return 1u;
	}
	if (!sc) {
		out_c[0] = OMCI_RES_UNKNOWN_ME;
		return 1u;
	}
	me = find_me_resolve(st, cls, inst);
	if (!me) {
		out_c[0] = OMCI_RES_UNKNOWN_INST;
		return 1u;
	}

	mask = pon_get_be16(req_c);
	for (a = 0; a < sc->attr_count; a++) {
		uint16_t bit = (uint16_t)(1u << (16u - sc->attrs[a].idx));
		if ((mask & bit) && sc->attrs[a].is_table && sc->attrs[a].rw) {
			attr_idx = sc->attrs[a].idx;
			break;
		}
	}
	if (attr_idx == 0 || !write_table_attr(st, me, attr_idx, req_c + 2, req_clen - 2u)) {
		out_c[0] = OMCI_RES_ATTR_FAILED;
		return 1u;
	}

	bump_mib_sync(st);
	if (is_datapath_me(cls))
		omci_solve_datapath(st);
	out_c[0] = OMCI_RES_SUCCESS;
	return 1u;
}

static size_t handle_test(struct omci_state *st, uint8_t dev_id, uint16_t req_tci,
			  uint16_t cls, uint16_t inst,
			  const uint8_t *req_c, size_t req_clen, uint8_t *out_c)
{
	const struct omci_me_schema *sc = find_schema_cfg(&st->cfg, cls);

	if (!sc) {
		out_c[0] = OMCI_RES_UNKNOWN_ME;
		return 1u;
	}
	if (!find_me_resolve(st, cls, inst)) {
		out_c[0] = OMCI_RES_UNKNOWN_INST;
		return 1u;
	}

	if (cls == ME_ANI_G) {
		bool is_opt_test = (req_clen >= 1u && req_c[0] == 0x07u) ||
				   (req_clen >= 3u && (req_c[2] & 0x0Fu) == 0x07u);
		omci_refresh_optical(st);
		if (is_opt_test) {
			/* 15-byte 5-TLV optical test result per G.988 A.3.18 */
			uint8_t tlv[15];
			uint16_t vcc_20mv = (uint16_t)(st->ddm.vcc_uv / 20000u);
			uint16_t rx_dbuw = (st->ddm.rx_mdbm <= -99000) ? 0x8000u :
				(uint16_t)(int16_t)((st->ddm.rx_mdbm + 30000) / 2);
			uint16_t tx_dbuw = (st->ddm.tx_mdbm <= -99000) ? 0x8000u :
				(uint16_t)(int16_t)((st->ddm.tx_mdbm + 30000) / 2);
			uint16_t bias_2ua = (uint16_t)(st->ddm.tx_bias_ua / 2u);
			uint16_t temp_256 = (uint16_t)(int16_t)((st->ddm.temp_mc * 256) / 1000);

			tlv[0] = 0x01u; pon_put_be16(&tlv[1], vcc_20mv);
			tlv[3] = 0x03u; pon_put_be16(&tlv[4], rx_dbuw);
			tlv[6] = 0x05u; pon_put_be16(&tlv[7], tx_dbuw);
			tlv[9] = 0x09u; pon_put_be16(&tlv[10], bias_2ua);
			tlv[12] = 0x0Cu; pon_put_be16(&tlv[13], temp_256);

			queue_async_frame(st, dev_id, req_tci, OMCI_MT_TEST_RESULT,
					  cls, inst, tlv, sizeof(tlv));
		}
		out_c[0] = OMCI_RES_SUCCESS;
		return 1u;
	}

	if (cls == ME_ONU_G) {
		if (req_clen >= 1u && req_c[0] == 0x07u) {
			uint8_t pass = 0x55u;
			queue_async_frame(st, dev_id, req_tci, OMCI_MT_TEST_RESULT,
					  cls, inst, &pass, 1);
		}
		out_c[0] = OMCI_RES_SUCCESS;
		return 1u;
	}

	out_c[0] = OMCI_RES_SUCCESS;
	return 1u;
}

/* ==================== Retransmission Cache ==================== */

static bool retx_lookup(struct omci_state *st, uint16_t tci, uint8_t mt,
			uint8_t framing, uint16_t cls, uint16_t inst,
			uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
	size_t i;

	for (i = 0; i < OMCI_RETX_CACHE_SIZE; i++) {
		const struct omci_retx_entry *e = &st->retx[i];
		if (e->used && e->tci == tci && e->mt == mt &&
		    e->framing == framing && e->class_id == cls && e->inst_id == inst) {
			if (e->resp_len > resp_cap)
				return false;
			memcpy(resp, e->resp, e->resp_len);
			*resp_len = e->resp_len;
			st->retx_hits++;
			return true;
		}
	}
	return false;
}

static void retx_store(struct omci_state *st, uint16_t tci, uint8_t mt,
		       uint8_t framing, uint16_t cls, uint16_t inst,
		       const uint8_t *resp, size_t resp_len)
{
	struct omci_retx_entry *e;

	if (resp_len == 0 || resp_len > OMCI_EXT_MAX_FRAME_LEN)
		return;
	e = &st->retx[st->retx_cursor];
	st->retx_cursor = (uint8_t)((st->retx_cursor + 1u) % OMCI_RETX_CACHE_SIZE);
	e->used = true;
	e->tci = tci;
	e->mt = mt;
	e->framing = framing;
	e->class_id = cls;
	e->inst_id = inst;
	e->resp_len = (uint16_t)resp_len;
	memcpy(e->resp, resp, resp_len);
}

/* ==================== Main OMCI Frame Entry Point ==================== */

bool omci_process_frame(struct omci_state *st, const uint8_t *req, size_t req_len,
			uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
	uint8_t dev_id, mt_byte, mt;
	bool ar;
	uint16_t tci, cls, inst;
	const uint8_t *req_c;
	size_t req_clen;
	uint8_t out_c[OMCI_EXT_MAX_CONTENT];
	size_t out_clen = 0;
	bool send_reply = true;
	bool cacheable = true;
	bool is_base_44b = false;

	if (!st || !req || !resp || !resp_len || req_len < OMCI_EXT_MIN_LEN)
		return false;

	*resp_len = 0;
	dev_id = req[3];

	if (dev_id == OMCI_DEV_BASELINE) {
		if (req_len < OMCI_BASE_PDU_LEN)
			return false;
		/* Validate AAL5 CRC-32 on 48B frames with 0x0028 trailer; allow 44B XG-PON1 */
		if (req_len == OMCI_BASE_FRAME_LEN &&
		    pon_get_be16(&req[42]) == OMCI_BASE_SDU_TRAILER) {
			uint32_t expected = pon_aal5_crc32(req, OMCI_BASE_PDU_LEN);
			uint32_t got = pon_get_be32(&req[44]);
			if (expected != got) {
				st->crc_errors++;
				return false;
			}
		} else if (req_len == OMCI_BASE_PDU_LEN) {
			is_base_44b = true;
		}
		st->base_44b = is_base_44b;
		req_c = &req[8];
		req_clen = 32u;
	} else if (dev_id == OMCI_DEV_EXTENDED) {
		uint16_t clen;
		if (!st->cfg.omci_extended)
			return false;
		if (req_len < OMCI_EXT_HDR_LEN || req_len > OMCI_EXT_MAX_FRAME_LEN)
			return false;
		clen = pon_get_be16(&req[8]);
		if ((size_t)OMCI_EXT_HDR_LEN + clen > req_len)
			return false;
		st->base_44b = false;
		req_c = &req[10];
		req_clen = clen;
		st->ext_rx_frames++;
	} else {
		return false;
	}

	st->active_framing = dev_id;
	st->rx_frames++;

	tci = pon_get_be16(&req[0]);
	mt_byte = req[2];
	ar = (mt_byte & 0x40u) != 0;
	mt = mt_byte & 0x1Fu;
	cls = pon_get_be16(&req[4]);
	inst = pon_get_be16(&req[6]);
	st->last_mt = mt;

	/* Refresh live DDM before retransmit cache lookup on ANI-G GET so Attr 10/14 stay fresh */
	if (cls == ME_ANI_G && (mt == OMCI_MT_GET || mt == OMCI_MT_GET_CURRENT_DATA))
		omci_refresh_optical(st);

	/* Bypass retransmission cache for ACTION_TEST (18) and ACTION_REBOOT (25) */
	if (mt == OMCI_MT_TEST || mt == OMCI_MT_REBOOT || !ar)
		cacheable = false;

	if (cacheable && retx_lookup(st, tci, mt, dev_id, cls, inst,
				     resp, resp_cap, resp_len)) {
		st->tx_frames++;
		if (dev_id == OMCI_DEV_EXTENDED)
			st->ext_tx_frames++;
		return true;
	}

	memset(out_c, 0, 32);

	switch (mt) {
	case OMCI_MT_CREATE:
		out_clen = handle_create(st, dev_id, cls, inst, req_c, req_clen, out_c);
		break;

	case OMCI_MT_DELETE:
		out_clen = handle_delete(st, cls, inst, out_c);
		break;

	case OMCI_MT_SET:
		out_clen = handle_set(st, dev_id, tci, cls, inst, req_c, req_clen, out_c);
		break;

	case OMCI_MT_GET:
	case OMCI_MT_GET_CURRENT_DATA:
		out_clen = handle_get(st, dev_id, cls, inst, req_c, req_clen, out_c);
		break;

	case OMCI_MT_GET_NEXT:
		out_clen = handle_get_next(st, dev_id, cls, inst, req_c, req_clen, out_c);
		break;

	case OMCI_MT_SET_TABLE:
		out_clen = handle_set_table(st, cls, inst, req_c, req_clen, out_c);
		break;

	case OMCI_MT_MIB_RESET:
		if (cls != ME_ONU_DATA || inst != 0) {
			out_c[0] = OMCI_RES_UNKNOWN_INST;
			out_clen = 1u;
		} else {
			omci_mib_reset(st);
			out_c[0] = OMCI_RES_SUCCESS;
			out_clen = 1u;
			emit_event(st, "info", "omci_mib_reset", "OLT requested MIB reset");
		}
		break;

	case OMCI_MT_MIB_UPLOAD:
		if (cls != ME_ONU_DATA || inst != 0) {
			out_c[0] = OMCI_RES_UNKNOWN_INST;
			out_clen = (dev_id == OMCI_DEV_EXTENDED) ? 2u : 32u;
		} else {
			omci_refresh_optical(st);
			omci_refresh_eth_carriers(st);
			build_upload_snapshot(st, dev_id);
			/* Strictly 2B be16(count) — NO 1B result prefix! */
			pon_put_be16(&out_c[0], st->upload_count);
			out_clen = 2u;
		}
		break;

	case OMCI_MT_MIB_UPLOAD_NEXT:
		if (cls != ME_ONU_DATA || inst != 0) {
			out_c[0] = OMCI_RES_UNKNOWN_INST;
			out_clen = 1u;
		} else if (req_clen < 2u) {
			out_clen = 0u;
		} else {
			uint16_t seq = pon_get_be16(req_c);
			if (seq < st->upload_count) {
				const struct omci_upload_rec *r = &st->upload[seq];
				if (dev_id == OMCI_DEV_EXTENDED) {
					/* Extended: len(2) | cls(2) | inst(2) | mask(2) | values */
					pon_put_be16(&out_c[0], r->len);
					pon_put_be16(&out_c[2], r->class_id);
					pon_put_be16(&out_c[4], r->inst_id);
					pon_put_be16(&out_c[6], r->mask);
					memcpy(&out_c[8], r->val, r->len);
					out_clen = 8u + r->len;
				} else {
					/* Baseline: cls(2) | inst(2) | mask(2) | values(<=26) */
					size_t n = r->len > OMCI_BASE_UPLOAD_MAX ?
						   OMCI_BASE_UPLOAD_MAX : r->len;
					pon_put_be16(&out_c[0], r->class_id);
					pon_put_be16(&out_c[2], r->inst_id);
					pon_put_be16(&out_c[4], r->mask);
					memcpy(&out_c[6], r->val, n);
					out_clen = 32u;
				}
			} else {
				/* EOF: empty (content_len=0) in Extended, zeros in Baseline */
				out_clen = (dev_id == OMCI_DEV_EXTENDED) ? 0u : 32u;
			}
		}
		break;

	case OMCI_MT_GET_ALL_ALARMS:
		omci_refresh_optical(st);
		pon_put_be16(&out_c[0],
			     (uint16_t)((st->ddm.los || st->ddm.tx_fault) ? 1u : 0u));
		out_clen = 2u;
		break;

	case OMCI_MT_GET_ALL_ALARMS_NEXT:
		if (req_clen >= 2u && pon_get_be16(req_c) == 0u &&
		    (st->ddm.los || st->ddm.tx_fault)) {
			pon_put_be16(&out_c[0], ME_ANI_G);
			pon_put_be16(&out_c[2], 0x8001u);
			if (st->ddm.los)
				out_c[4] |= 0x80u;
			if (st->ddm.tx_fault)
				out_c[4] |= 0x20u;
			out_clen = 32u;
		} else {
			out_clen = (dev_id == OMCI_DEV_EXTENDED) ? 0u : 32u;
		}
		break;

	case OMCI_MT_TEST:
		out_clen = handle_test(st, dev_id, tci, cls, inst, req_c, req_clen, out_c);
		break;

	case OMCI_MT_START_SW_DOWNLOAD:
		if (cls != ME_SW_IMAGE || inst > 1u) {
			out_c[0] = OMCI_RES_UNKNOWN_INST;
			out_clen = 2u;
		} else {
			uint8_t win = (req_clen >= 5u && req_c[4] > 0) ? req_c[4] : 31u;
			st->sw_dl_active = true;
			st->sw_dl_inst = inst;
			st->sw_dl_window = win;
			st->sw_dl_bytes = (req_clen >= 4u) ? pon_get_be32(req_c) : 0u;
			out_c[0] = OMCI_RES_SUCCESS;
			out_c[1] = win;
			out_clen = 2u;
		}
		break;

	case OMCI_MT_DOWNLOAD_SECTION:
		if (!ar) {
			send_reply = false;
		} else {
			out_c[0] = OMCI_RES_SUCCESS;
			out_clen = 1u;
		}
		break;

	case OMCI_MT_END_SW_DOWNLOAD:
		if (cls != ME_SW_IMAGE || inst > 1u) {
			out_c[0] = OMCI_RES_UNKNOWN_INST;
		} else {
			struct omci_me_instance *sw = find_me(st, ME_SW_IMAGE, inst);
			const struct omci_me_schema *sc = find_schema_raw(ME_SW_IMAGE);
			st->sw_dl_active = false;
			if (sw && sc)
				set_attr_u8(sw, sc, 4, 1u); /* valid */
			out_c[0] = OMCI_RES_SUCCESS;
		}
		out_clen = 1u;
		break;

	case OMCI_MT_ACTIVATE_IMAGE:
		if (cls != ME_SW_IMAGE || inst > 1u) {
			out_c[0] = OMCI_RES_UNKNOWN_INST;
		} else {
			const struct omci_me_schema *sc = find_schema_raw(ME_SW_IMAGE);
			struct omci_me_instance *sw0 = find_me(st, ME_SW_IMAGE, 0);
			struct omci_me_instance *sw1 = find_me(st, ME_SW_IMAGE, 1);
			if (sw0 && sc) set_attr_u8(sw0, sc, 3, inst == 0 ? 1u : 0u);
			if (sw1 && sc) set_attr_u8(sw1, sc, 3, inst == 1 ? 1u : 0u);
			out_c[0] = OMCI_RES_SUCCESS;
		}
		out_clen = 1u;
		break;

	case OMCI_MT_COMMIT_IMAGE:
		if (cls != ME_SW_IMAGE || inst > 1u) {
			out_c[0] = OMCI_RES_UNKNOWN_INST;
		} else {
			const struct omci_me_schema *sc = find_schema_raw(ME_SW_IMAGE);
			struct omci_me_instance *sw0 = find_me(st, ME_SW_IMAGE, 0);
			struct omci_me_instance *sw1 = find_me(st, ME_SW_IMAGE, 1);
			if (sw0 && sc) set_attr_u8(sw0, sc, 2, inst == 0 ? 1u : 0u);
			if (sw1 && sc) set_attr_u8(sw1, sc, 2, inst == 1 ? 1u : 0u);
			out_c[0] = OMCI_RES_SUCCESS;
		}
		out_clen = 1u;
		break;

	case OMCI_MT_SYNC_TIME:
		if (cls != ME_ONU_G || inst != 0) {
			out_c[0] = OMCI_RES_UNKNOWN_INST;
			out_clen = 1u;
		} else {
			out_c[0] = OMCI_RES_SUCCESS;
			out_c[1] = 0x00u;
			out_clen = 2u;
			emit_event(st, "info", "omci_sync_time", "OLT synchronized ONU time");
		}
		break;

	case OMCI_MT_REBOOT:
		if (cls != ME_ONU_G || inst != 0) {
			out_c[0] = OMCI_RES_UNKNOWN_INST;
		} else {
			uint64_t now = mono_ms();
			uint8_t recent = 0, i;
			for (i = 0; i < 3; i++) {
				if (st->reboot_ts_ms[i] != 0 && now - st->reboot_ts_ms[i] < 600000ULL)
					recent++;
			}
			if (recent < 3) {
				st->reboot_ts_ms[st->reboot_events % 3u] = now;
				st->reboot_events++;
				st->pending_pon_bounce = true;
				st->pon_bounce_at_ms = now + 500ULL;
				emit_event(st, "warn", "omci_reboot_req",
					   "OLT requested ONU reboot (scheduling safe 500ms PON-link bounce)");
			} else {
				emit_event(st, "warn", "omci_reboot_rate_limited",
					   "OLT reboot rate-limited (>3 in 10 min)");
			}
			out_c[0] = OMCI_RES_SUCCESS;
		}
		out_clen = 1u;
		break;

	default:
		if (!ar) {
			send_reply = false;
		} else {
			out_c[0] = OMCI_RES_NOT_SUPP;
			out_clen = 1u;
		}
		break;
	}

	if (!send_reply)
		return false;

	*resp_len = encode_response_frame(st, dev_id, is_base_44b, tci, mt, cls, inst,
					  out_c, out_clen, resp, resp_cap);
	if (*resp_len == 0)
		return false;

	if (cacheable)
		retx_store(st, tci, mt, dev_id, cls, inst, resp, *resp_len);

	st->tx_frames++;
	if (dev_id == OMCI_DEV_EXTENDED)
		st->ext_tx_frames++;
	return true;
}

/* ==================== Status Names & Redacted MIB Dump ==================== */

const char *omci_mt_name(uint8_t mt)
{
	switch (mt) {
	case 0:                         return "none";
	case OMCI_MT_CREATE:            return "create";
	case OMCI_MT_DELETE:            return "delete";
	case OMCI_MT_SET:               return "set";
	case OMCI_MT_GET:               return "get";
	case OMCI_MT_GET_ALL_ALARMS:    return "get_all_alarms";
	case OMCI_MT_GET_ALL_ALARMS_NEXT: return "get_all_alarms_next";
	case OMCI_MT_MIB_UPLOAD:        return "mib_upload";
	case OMCI_MT_MIB_UPLOAD_NEXT:   return "mib_upload_next";
	case OMCI_MT_MIB_RESET:         return "mib_reset";
	case OMCI_MT_ALARM:             return "alarm";
	case OMCI_MT_AVC:               return "avc";
	case OMCI_MT_TEST:              return "test";
	case OMCI_MT_START_SW_DOWNLOAD: return "start_sw_download";
	case OMCI_MT_DOWNLOAD_SECTION:  return "download_section";
	case OMCI_MT_END_SW_DOWNLOAD:   return "end_sw_download";
	case OMCI_MT_ACTIVATE_IMAGE:    return "activate_image";
	case OMCI_MT_COMMIT_IMAGE:      return "commit_image";
	case OMCI_MT_SYNC_TIME:         return "sync_time";
	case OMCI_MT_REBOOT:            return "reboot";
	case OMCI_MT_GET_NEXT:          return "get_next";
	case OMCI_MT_TEST_RESULT:       return "test_result";
	case OMCI_MT_GET_CURRENT_DATA:  return "get_current_data";
	case OMCI_MT_SET_TABLE:         return "set_table";
	default:                        return "other";
	}
}

const char *omci_loid_state_name(uint8_t code)
{
	switch (code) {
	case 0:  return "idle";
	case 1:  return "authenticated";
	case 2:  return "loid_not_exist";
	case 3:  return "password_wrong";
	case 4:  return "loid_conflict";
	default: return "failed";
	}
}

const char *omci_me332_algo_name(uint8_t algo)
{
	return (algo == 2u) ? "hmac-sha-256" : "aes-cmac-128";
}

uint8_t omci_me332_bcast_key_count(const struct omci_state *st)
{
	uint8_t cnt = 0, i;

	for (i = 0; i < OMCI_ME332_MAX_BCAST_KEYS; i++) {
		if (st->me332.bcast_keys[i].used)
			cnt++;
	}
	return cnt;
}

uint32_t omci_ext_vlan_rule_count(const struct omci_state *st)
{
	uint32_t total = 0;
	size_t i;

	if (!st)
		return 0;
	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
		const struct omci_me_instance *me = &st->mes[i];
		const struct me171_table *t;
		if (!me->used || me->class_id != ME_EXT_VLAN_TAG || !me->ext_data)
			continue;
		t = (const struct me171_table *)me->ext_data;
		total += (uint32_t)t->count;
	}
	return total;
}

static bool is_sensitive_attr(uint16_t cls, uint8_t idx)
{
	if (cls == ME_ONU_G && idx == 11)
		return true; /* LOID password */
	if ((cls == ME_CTC_LOID || cls == ME_CTC_LOID_ALT) && idx == 3)
		return true; /* LOID password */
	if (cls == ME_ENH_SEC_CTL && (idx == 10 || idx == 11))
		return true; /* MSK name / broadcast keys */
	return false;
}

void omci_dump_mib_json(const struct omci_state *st, FILE *fp)
{
	size_t i, a, b;
	bool first_me = true;

	fprintf(fp, "[\n");
	for (i = 0; i < OMCI_MAX_ME_INSTANCES; i++) {
		const struct omci_me_instance *me = &st->mes[i];
		const struct omci_me_schema *sc;
		bool first_attr = true;

		if (!me->used)
			continue;
		sc = find_schema_raw(me->class_id);
		if (!sc)
			continue;

		fprintf(fp, "%s    {\"class\":%u,\"inst\":\"0x%04x\",\"olt_created\":%s,\"attrs\":{",
			first_me ? "" : ",\n",
			(unsigned int)me->class_id,
			(unsigned int)me->inst_id,
			me->olt_created ? "true" : "false");
		first_me = false;

		for (a = 0; a < sc->attr_count; a++) {
			uint8_t idx = sc->attrs[a].idx;
			fprintf(fp, "%s\"%u\":", first_attr ? "" : ",", (unsigned int)idx);
			first_attr = false;
			if (is_sensitive_attr(me->class_id, idx)) {
				fprintf(fp, "\"[REDACTED]\"");
			} else if (sc->attrs[a].is_table) {
				size_t rows = 0;
				if (me->class_id == ME_EXT_VLAN_TAG && me->ext_data)
					rows = ((const struct me171_table *)me->ext_data)->count;
				else if (me->class_id == ME_MC_GEM_IWTP && me->ext_data)
					rows = (idx == 9) ? ((const struct me281_tables *)me->ext_data)->v4_cnt
							  : ((const struct me281_tables *)me->ext_data)->v6_cnt;
				else if (me->class_id == ME_MC_OPER_PROFILE && me->ext_data)
					rows = (idx == 7) ? ((const struct me309_tables *)me->ext_data)->dyn_cnt
							  : ((const struct me309_tables *)me->ext_data)->sta_cnt;
				else if (me->class_id == ME_MC_SUB_CFG && me->ext_data)
					rows = (idx == 6) ? ((const struct me310_tables *)me->ext_data)->pkg_cnt
							  : ((const struct me310_tables *)me->ext_data)->prev_cnt;
				fprintf(fp, "\"<table rows=%zu>\"", rows);
			} else {
				uint8_t alen = 0;
				const uint8_t *ap = attr_cptr(me, sc, idx, &alen);
				fprintf(fp, "\"");
				if (ap) {
					for (b = 0; b < alen; b++)
						fprintf(fp, "%02x", ap[b]);
				}
				fprintf(fp, "\"");
			}
		}
		fprintf(fp, "}}");
	}
	fprintf(fp, "\n  ]");
}
