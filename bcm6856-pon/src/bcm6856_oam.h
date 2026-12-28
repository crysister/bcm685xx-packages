/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * bcm6856_oam.h - IEEE 802.3ah Passive Discovery + CTC 2.1/3.0 + Huawei 0xE7
 *                 EPON OAM Protocol Engine for BCM68560_B1.
 */

#ifndef BCM6856_OAM_H
#define BCM6856_OAM_H

#include "bcm6856_omci.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define OAM_MAX_FRAME_LEN	1518u
#define OAM_MIN_FRAME_LEN	60u
#define OAM_HUAWEI_LOID_LEN	88u
#define OAM_MAX_PDU_SIZE	1500u
#define OAM_MAX_VLAN_PORTS	32u
#define OAM_KEEPALIVE_MS	1000ULL
#define OAM_LOST_LINK_MS	5000ULL
#define OAM_MAC_QUIET_MS	5000ULL
#define OAM_LOID_STALL_FIRST_MS	10000ULL
#define OAM_LOID_STALL_SECOND_MS 30000ULL
#define OAM_LOID_STALL_MAX_RETRY 2u

/* IEEE 802.3ah OAMPDU flags */
#define OAM_FLAG_LOCAL_EVAL	0x0008u
#define OAM_FLAG_LOCAL_STABLE	0x0010u
#define OAM_FLAG_REMOTE_EVAL	0x0020u
#define OAM_FLAG_REMOTE_STABLE	0x0040u

/* IEEE 802.3ah OAMPDU codes */
#define OAM_CODE_INFO		0x00u
#define OAM_CODE_EVENT		0x01u
#define OAM_CODE_VAR_REQ	0x02u
#define OAM_CODE_VAR_RESP	0x03u
#define OAM_CODE_LOOPBACK	0x04u
#define OAM_CODE_ORG_SPEC	0xFEu

/* CTC Extended Opcodes */
#define CTC_OP_GET_REQ		0x01u
#define CTC_OP_GET_RESP		0x02u
#define CTC_OP_SET_REQ		0x03u
#define CTC_OP_SET_RESP		0x04u
#define CTC_OP_AUTH		0x05u
#define CTC_OP_SW_UPGRADE	0x06u
#define CTC_OP_CHURNING		0x09u
#define CTC_OP_DBA		0x0Au

enum oam_disc_state {
	OAM_DISC_PASSIVE_WAIT = 0,
	OAM_DISC_SEND_LOCAL_REMOTE_OK,
	OAM_DISC_SEND_ANY
};

enum oam_auth_state {
	OAM_AUTH_NONE = 0,
	OAM_AUTH_LOID_PENDING,
	OAM_AUTH_LOID_OK,
	OAM_AUTH_MAC_3SET,
	OAM_AUTH_MAC_QUIET,
	OAM_AUTH_HUAWEI_E7_OK,
	OAM_AUTH_FAILED
};

struct oam_port_vlan {
	bool used;
	uint32_t obj_inst;
	uint8_t mode;
	uint16_t pvid;
	uint8_t raw_len;
	uint8_t raw[64];
};

struct oam_mcast_cfg {
	bool used;
	uint32_t obj_inst;
	uint8_t tag_stripe;
	uint8_t mc_switch;
	uint8_t group_max;
	uint8_t vlan_len;
	uint8_t vlan_raw[32];
};

struct oam_state {
	struct pon_daemon_config cfg;
	const struct omci_optical_ddm *ddm; /* optional live DDM pointer */

	/* Encapsulation & IEEE 802.3ah Discovery */
	bool encap_eth;		/* true: 14B Eth hdr + OAMPDU; false: raw 0x03 OAMPDU */
	enum oam_disc_state disc_state;
	uint16_t local_revision;
	bool has_remote_tlv;
	uint8_t remote_info_tlv[16]; /* Cached peer TLV with type=0x02 */
	uint8_t peer_mac[6];

	/* Timers (monotonic ms) */
	uint64_t last_rx_ms;
	uint64_t last_ka_ms;
	uint64_t send_any_since_ms;

	/* CTC Extended Discovery */
	uint8_t ctc_version;
	bool ctc_disc_done;
	uint8_t ctc_prov_mask; /* bits 0..4 for 0xC1..0xC5 advertised by OLT */

	/* 3-Mode Auth Matrix */
	enum oam_auth_state auth_state;
	bool saw_type5_auth;
	uint32_t eligible_set_count;
	char last_auth_failure[64]; /* sticky */
	bool service_ready;

	/* Multi-instance Port VLAN (32 slots) & Multicast */
	struct oam_port_vlan vlans[OAM_MAX_VLAN_PORTS];
	struct oam_mcast_cfg mcast[OAM_MAX_VLAN_PORTS];

	/* Churning (0x09) & DBA (0x0A) */
	uint8_t last_rx_llid_idx;
	bool churn_key_pending;
	uint8_t churn_llid_idx;
	uint8_t last_churn_key_idx;
	uint8_t last_churn_key[3];
	uint32_t churning_count;
	uint8_t dba_qsets;
	uint16_t dba_thresh;
	uint32_t dba_updates;

	/* Huawei 0xE7 Dynamic Auth */
	uint8_t e7_challenge[48];
	uint8_t e7_challenge_len;
	uint8_t e7_verdict;
	bool e7_authed;

	/* ResetONU cooldown (max 3 per 10 min) & bounded LOID-stall recovery */
	uint64_t reset_ts_ms[3];
	uint32_t reset_events;
	uint64_t reset_dereg_at_ms;
	uint64_t loid_challenge_since_ms;
	uint8_t loid_recovery_retries;
	uint32_t loid_recovery_triggers;
	bool dereg_requested;

	/* Counters */
	uint64_t rx_frames;
	uint64_t tx_frames;

	pon_event_cb event_cb;
	void *event_ctx;
};

void oam_init(struct oam_state *st, const struct pon_daemon_config *cfg,
	      const struct omci_optical_ddm *ddm);
void oam_apply_config(struct oam_state *st, const struct pon_daemon_config *cfg);
void oam_reset_session(struct oam_state *st);

/* Derive Huawei 10G-EPON 0xE7 up_key & down_key from MAC */
void oam_huawei_e7_derive_keys(const uint8_t mac[6], uint8_t up_key[16],
			       uint8_t down_key[16]);

/* Process incoming OAM frame (auto-detects Ethernet vs raw 0x03 OAMPDU) */
bool oam_process_frame(struct oam_state *st, const uint8_t *rx, size_t rx_len,
		       uint64_t now_ms, uint8_t *tx, size_t tx_cap, size_t *tx_len);

/* Periodic tick: 1s keepalive, 5s lost_link_timer, 5s mac_quiet, LOID stall recovery */
bool oam_tick(struct oam_state *st, uint64_t now_ms,
	      uint8_t *tx, size_t tx_cap, size_t *tx_len);

/* Consume pending EPON deregister request (from ResetONU or LOID-stall recovery) */
bool oam_consume_dereg_request(struct oam_state *st);

/* Consume pending CTC 0x09 Triple Churning key for kernel datapath_ctl plumbing */
bool oam_consume_churn_key(struct oam_state *st, uint8_t *llid_idx,
			   uint8_t *key_idx, uint8_t key[3]);

const char *oam_disc_state_name(enum oam_disc_state s);
const char *oam_auth_state_name(enum oam_auth_state s);
const char *oam_auth_method_name(enum oam_auth_state s);
uint16_t oam_active_vlan_count(const struct oam_state *st);
void oam_dump_json(const struct oam_state *st, FILE *fp);

#endif /* BCM6856_OAM_H */
