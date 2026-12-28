/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * bcm6856_omci.h - Full ITU-T G.988 Baseline (0x0A) + Extended (0x0B) OMCI
 *                  Protocol Engine, MIB, ME 332 Security & Datapath Solver.
 */

#ifndef BCM6856_OMCI_H
#define BCM6856_OMCI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Framing constants */
#define OMCI_BASE_FRAME_LEN	48u
#define OMCI_BASE_PDU_LEN	44u
#define OMCI_BASE_SDU_TRAILER	0x0028u
#define OMCI_EXT_HDR_LEN	10u
#define OMCI_EXT_MIC_LEN	4u
#define OMCI_EXT_MIN_LEN	10u
#define OMCI_EXT_MAX_FRAME_LEN	1980u
#define OMCI_EXT_MAX_CONTENT	1966u

#define OMCI_DEV_BASELINE	0x0Au
#define OMCI_DEV_EXTENDED	0x0Bu

#define OMCI_BASE_GET_MAX	25u
#define OMCI_BASE_GETNEXT_MAX	29u
#define OMCI_BASE_UPLOAD_MAX	26u
#define OMCI_EXT_GET_MAX	(OMCI_EXT_MAX_CONTENT - 7u) /* 1959 */
#define OMCI_EXT_GETNEXT_MAX	(OMCI_EXT_MAX_CONTENT - 3u) /* 1963 */
#define OMCI_EXT_UPLOAD_MAX	192u

/* Message types (MT bits 4..0) */
#define OMCI_MT_CREATE			4u
#define OMCI_MT_DELETE			6u
#define OMCI_MT_SET			8u
#define OMCI_MT_GET			9u
#define OMCI_MT_GET_ALL_ALARMS		11u
#define OMCI_MT_GET_ALL_ALARMS_NEXT	12u
#define OMCI_MT_MIB_UPLOAD		13u
#define OMCI_MT_MIB_UPLOAD_NEXT		14u
#define OMCI_MT_MIB_RESET		15u
#define OMCI_MT_ALARM			16u
#define OMCI_MT_AVC			17u
#define OMCI_MT_TEST			18u
#define OMCI_MT_START_SW_DOWNLOAD	19u
#define OMCI_MT_DOWNLOAD_SECTION	20u
#define OMCI_MT_END_SW_DOWNLOAD		21u
#define OMCI_MT_ACTIVATE_IMAGE		22u
#define OMCI_MT_COMMIT_IMAGE		23u
#define OMCI_MT_SYNC_TIME		24u
#define OMCI_MT_REBOOT			25u
#define OMCI_MT_GET_NEXT		26u
#define OMCI_MT_TEST_RESULT		27u
#define OMCI_MT_GET_CURRENT_DATA	28u
#define OMCI_MT_SET_TABLE		29u

/* G.988 Result codes */
#define OMCI_RES_SUCCESS	0x00u
#define OMCI_RES_PROC_ERR	0x01u
#define OMCI_RES_NOT_SUPP	0x02u
#define OMCI_RES_PARAM_ERR	0x03u
#define OMCI_RES_UNKNOWN_ME	0x04u
#define OMCI_RES_UNKNOWN_INST	0x05u
#define OMCI_RES_DEV_BUSY	0x06u
#define OMCI_RES_INST_EXISTS	0x07u
#define OMCI_RES_ATTR_FAILED	0x09u

/* Managed Entity Class IDs */
#define ME_ONU_DATA		2u
#define ME_CARDHOLDER		5u
#define ME_CIRCUIT_PACK		6u
#define ME_SW_IMAGE		7u
#define ME_PPTP_ETH_UNI		11u
#define ME_PM_ETH_FRAME		24u
#define ME_MAC_BRIDGE_SVC	45u
#define ME_MAC_BRIDGE_CFG	46u
#define ME_MAC_BRIDGE_PORT	47u
#define ME_MAC_BRIDGE_PORT_DES	48u
#define ME_MAC_BRIDGE_PORT_FLT	49u
#define ME_MAC_BRIDGE_PORT_TBL	50u
#define ME_PM_BRIDGE		51u
#define ME_PM_BRIDGE_PORT	52u
#define ME_MAC_BP_PREASSIGN	79u
#define ME_VLAN_FILTER		84u
#define ME_PM_ETH_2		89u
#define ME_DOT1P_MAPPER		130u
#define ME_OLT_G		131u
#define ME_IP_HOST		134u
#define ME_TCP_UDP_CFG		136u
#define ME_EXT_VLAN_TAG		171u
#define ME_ZTE_PRIV_247		247u
#define ME_ONU_G		256u
#define ME_ONU2_G		257u
#define ME_TCONT		262u
#define ME_ANI_G		263u
#define ME_UNI_G		264u
#define ME_GEM_IWTP		266u
#define ME_PM_GEM_PORT		267u
#define ME_GEM_CTP		268u
#define ME_GAL_ETH_PROFILE	272u
#define ME_THRESH_DATA_1	273u
#define ME_THRESH_DATA_2	274u
#define ME_PRIO_Q		277u
#define ME_TRAF_SCHED		278u
#define ME_TRAF_DESC		280u
#define ME_MC_GEM_IWTP		281u
#define ME_OMCI_CAP		287u
#define ME_PM_ETH_3		292u
#define ME_PM_ETH_DOWN		296u
#define ME_MC_OPER_PROFILE	309u
#define ME_MC_SUB_CFG		310u
#define ME_MC_SUB_MON		311u
#define ME_PM_FEC		312u
#define ME_PM_ETH_EXT_1		321u
#define ME_PM_ETH_EXT_2		322u
#define ME_VEIP			329u
#define ME_ENH_SEC_CTL		332u
#define ME_PM_ETH_FRAME_EXT	334u
#define ME_BBF_TR069		340u
#define ME_PM_GEM_CTP		341u
#define ME_PM_XGPON_TC		344u
#define ME_PM_XGPON_DS		345u
#define ME_PM_XGPON_US		346u
#define ME_IPV6_HOST		347u
#define ME_HW_ONT_IMG_MODE	350u
#define ME_HW_PM_351		351u
#define ME_HW_PRIV_373		373u
#define ME_PM_ETH_64_1		425u
#define ME_PM_ETH_64_2		426u
#define ME_PM_ENH_FEC		453u
#define ME_CTC_LOID		65300u
#define ME_HW_PRIV_FF32		0xFF32u /* 65330 */
#define ME_HW_PRIV_FF42		0xFF42u /* 65346 */
#define ME_CUC_EXT_CAP		0xFFB1u /* 65457 */
#define ME_CTC_EXT_CAP		0xFFF9u /* 65529 */
#define ME_CTC_LOID_ALT		0xFFFAu /* 65530 */

/* Capacity limits */
#define OMCI_MAX_ME_DATA	128u
#define OMCI_MAX_ME_INSTANCES	512u
#define OMCI_MAX_UPLOAD_RECS	1024u
#define OMCI_MAX_TABLE_SNAPS	16u
#define OMCI_MAX_TABLE_BYTES	2048u
#define OMCI_RETX_CACHE_SIZE	32u
#define OMCI_ASYNC_TX_QUEUE	32u
#define OMCI_ME171_MAX_ROWS	64u
#define OMCI_ME332_MAX_CHAL_ROWS 8u
#define OMCI_ME332_MAX_BCAST_KEYS 8u
#define OMCI_MAX_DP_PATHS	64u
#define OMCI_MAX_DP_TCONTS	16u
#define OMCI_MAX_DP_VLANS	64u

/* Shared daemon configuration enums & struct (used by OMCI + OAM + daemon) */
enum pon_auth_mode {
	PON_AUTH_AUTO = 0,
	PON_AUTH_LOID,
	PON_AUTH_SN,
	PON_AUTH_PASSWORD,
	PON_AUTH_MAC
};

enum pon_carrier {
	PON_CARRIER_AUTO = 0,
	PON_CARRIER_CTC,
	PON_CARRIER_CUC,
	PON_CARRIER_CMCC
};

enum pon_onu_type {
	PON_ONU_SFU = 0,
	PON_ONU_HGU = 1,
	PON_ONU_SBU = 2
};

enum pon_loid_pad {
	PON_PAD_TRAILING = 0, /* left-aligned, trailing NULs (OMCI default) */
	PON_PAD_LEADING = 1   /* right-aligned, leading NULs (OAM default) */
};

enum pon_zero_psk_mode {
	PON_ZPSK_ZERO16 = 0,    /* Huawei MA5800T default: 16/32 zero bytes */
	PON_ZPSK_SN_REPEAT = 1, /* SN||SN 16B PSK */
	PON_ZPSK_CMAC_ZERO = 2  /* PRF([0;16], ...) */
};

enum pon_oam_sn_fmt {
	PON_OAM_SN_AUTO = 0,
	PON_OAM_SN_SHORT8,
	PON_OAM_SN_CTC54,
	PON_OAM_SN_HUAWEI54
};

struct pon_daemon_config {
	char vendor_id[8];
	bool vendor_id_explicit;
	char serial_number[24];
	uint8_t onu_mac[6];
	bool has_onu_mac;
	char equipment_id[24];
	char oam_model[24];
	char hwver[20];
	char swver[20];
	char swver_1[20];
	char loid[32];
	char loid_pass[20];
	char operator_id[8];
	char omci_psk_str[72];
	uint8_t omci_psk[16];
	bool has_omci_psk;
	uint8_t omcc_version;
	bool omci_extended;
	uint16_t vendor_product_code;
	uint16_t veip_entity_id;
	bool disable_enhanced_security;
	uint8_t oam_auth_info[10];
	bool has_oam_auth_info;
	enum pon_auth_mode auth_mode;
	enum pon_carrier carrier;
	enum pon_onu_type onu_type;
	enum pon_loid_pad loid_pad_omci;
	enum pon_loid_pad loid_pad_oam;
	enum pon_zero_psk_mode zero_psk_mode;
	bool huawei_compat;
	enum pon_oam_sn_fmt oam_sn_format;
	uint8_t ctc_oui[3];
	uint8_t llid_count;
	uint8_t lan_ports;
	bool force_service_ready;
};

/* Event callback supplied by daemon */
typedef void (*pon_event_cb)(void *ctx, const char *level,
			     const char *event, const char *detail);

/* ME 332 Enhanced Security Control runtime state */
struct omci_me332_bcast_key {
	bool used;
	uint8_t row_ctrl;
	uint8_t key_idx;
	uint8_t key[16];
};

struct omci_me332_state {
	uint8_t olt_crypto_cap[16];
	uint8_t selected_algo; /* 1=AES-CMAC-128, 2=HMAC-SHA-256 */
	uint8_t olt_chal_count;
	uint8_t olt_chal_row_num[OMCI_ME332_MAX_CHAL_ROWS];
	uint8_t olt_chal_rows[OMCI_ME332_MAX_CHAL_ROWS][16];
	uint8_t olt_chal_status;
	bool step1_done;
	uint8_t onu_chal[48];
	uint8_t onu_auth_res[32];
	uint8_t onu_auth_res_len;
	uint8_t olt_auth_res[32];
	uint8_t olt_auth_res_len;
	uint8_t olt_res_status;
	uint8_t auth_status; /* 1=wait, 2=onu_ready, 3=authenticated, 4=olt_failed */
	uint8_t msk[16];
	uint8_t msk_name[16];
	uint8_t ploam_ik[16];
	uint8_t omci_ik[16];
	uint8_t kek[16];
	bool authenticated;
	bool msk_ready;
	bool omci_ik_valid;
	bool ploam_ik_pending;
	bool ploam_ik_installed;
	bool kek_pending;
	bool kek_installed;
	struct omci_me332_bcast_key bcast_keys[OMCI_ME332_MAX_BCAST_KEYS];
};

/* Optical DDM telemetry snapshot (live from /sys/kernel/bcm6856_pon/optical) */
struct omci_optical_ddm {
	bool valid;
	int32_t temp_mc;
	uint32_t vcc_uv;
	uint32_t tx_bias_ua;
	int32_t rx_mdbm;
	int32_t tx_mdbm;
	uint16_t rx_power_0p1uw;
	uint16_t tx_power_0p1uw;
	int32_t last_good_tx_mdbm;
	uint8_t tx_dark_retries;
	uint8_t los;
	uint8_t tx_fault;
};

/* Resolved OMCI datapath summary */
struct omci_dp_path {
	uint16_t tcont_inst;
	uint16_t alloc_id;
	uint16_t gem_ctp_inst;
	uint16_t gem_port_id;
	uint8_t direction;
	bool multicast;
	bool encrypted;
	uint16_t bridge_port_inst;
	uint16_t vlan_id; /* 0xFFFF = transparent/wildcard */
};

struct omci_datapath {
	uint16_t tcont_count;
	uint16_t tcont_alloc_ids[OMCI_MAX_DP_TCONTS];
	uint16_t path_count;
	struct omci_dp_path paths[OMCI_MAX_DP_PATHS];
	uint16_t vlan_count;
	uint16_t vlans[OMCI_MAX_DP_VLANS];
	uint16_t mcast_vlan_count;
	uint16_t mcast_vlans[OMCI_MAX_DP_VLANS];
	bool service_ready;
};

struct omci_me_instance {
	uint16_t class_id;
	uint16_t inst_id;
	uint8_t used;
	uint8_t olt_created;
	uint8_t data[OMCI_MAX_ME_DATA];
	uint8_t create_payload[48];
	uint8_t create_payload_len;
	void *ext_data; /* dynamic table struct for ME 171/281/309/310 */
};

struct omci_upload_rec {
	uint16_t class_id;
	uint16_t inst_id;
	uint16_t mask;
	uint16_t len;
	uint8_t val[OMCI_EXT_UPLOAD_MAX];
};

struct omci_table_snap {
	bool used;
	uint16_t class_id;
	uint16_t inst_id;
	uint8_t attr_idx;
	uint16_t len;
	uint64_t age;
	uint8_t data[OMCI_MAX_TABLE_BYTES];
};

struct omci_retx_entry {
	bool used;
	uint16_t tci;
	uint8_t mt;
	uint8_t framing;
	uint16_t class_id;
	uint16_t inst_id;
	uint16_t resp_len;
	uint8_t resp[OMCI_EXT_MAX_FRAME_LEN];
};

struct omci_async_frame {
	uint16_t len;
	uint8_t data[OMCI_EXT_MAX_FRAME_LEN];
};

struct omci_state {
	struct pon_daemon_config cfg;
	struct omci_me_instance mes[OMCI_MAX_ME_INSTANCES];
	struct omci_upload_rec upload[OMCI_MAX_UPLOAD_RECS];
	uint16_t upload_count;
	uint8_t upload_framing;

	struct omci_table_snap table_snaps[OMCI_MAX_TABLE_SNAPS];
	uint64_t table_snap_clock;

	struct omci_retx_entry retx[OMCI_RETX_CACHE_SIZE];
	uint8_t retx_cursor;

	struct omci_async_frame async_q[OMCI_ASYNC_TX_QUEUE];
	uint8_t async_head;
	uint8_t async_tail;
	uint8_t async_count;
	uint8_t alarm_seq;

	struct omci_me332_state me332;
	struct omci_optical_ddm ddm;
	struct omci_datapath dp;

	uint8_t mib_data_sync;
	uint8_t active_framing; /* OMCI_DEV_BASELINE or OMCI_DEV_EXTENDED */
	bool base_44b;		/* true when responding to 44B XG-PON1 Baseline 0x0A */
	bool dp_synced;		/* true once st->dp has been synced to kernel datapath_ctl */
	uint8_t loid_auth_code;
	char last_auth_failure[64]; /* sticky across MIB Reset! */
	char olt_vendor[8];

	/* SW download state */
	bool sw_dl_active;
	uint16_t sw_dl_inst;
	uint8_t sw_dl_window;
	uint32_t sw_dl_bytes;

	/* Reboot rate limiter (max 3 per 10 minutes) & safe PON-link bounce */
	uint64_t reboot_ts_ms[3];
	uint8_t reboot_count_window;
	uint32_t reboot_events;
	bool pending_pon_bounce;
	uint64_t pon_bounce_at_ms;

	/* Counters */
	uint64_t rx_frames;
	uint64_t tx_frames;
	uint64_t ext_rx_frames;
	uint64_t ext_tx_frames;
	uint64_t async_tx_frames;
	uint64_t retx_hits;
	uint64_t crc_errors;
	uint32_t gem_count;
	uint32_t alloc_count;
	uint32_t me_count;
	uint8_t last_mt;

	bool skip_sysfs_sync; /* true during --selftest */
	pon_event_cb event_cb;
	void *event_ctx;
};

/* Lifecycle & configuration */
void omci_config_defaults(struct pon_daemon_config *cfg);
void omci_parse_psk(struct pon_daemon_config *cfg);
void omci_encode_serial(const char *vendor, const char *serial, uint8_t out[8]);
void omci_effective_vendor(const struct pon_daemon_config *cfg, char out[5]);

void omci_init(struct omci_state *st, const struct pon_daemon_config *cfg);
void omci_destroy(struct omci_state *st);
void omci_apply_config(struct omci_state *st, const struct pon_daemon_config *cfg);
void omci_mib_reset(struct omci_state *st);
void omci_flush_retx_cache(struct omci_state *st);
void omci_invalidate_retx_class(struct omci_state *st, uint16_t cls);

/* Telemetry, hardware key plumbing & datapath */
void omci_refresh_optical(struct omci_state *st);
void omci_refresh_eth_carriers(struct omci_state *st);
void omci_solve_datapath(struct omci_state *st);
bool omci_flush_pending_hw_keys(struct omci_state *st);

/* Frame processing (handles both 0x0A Baseline and 0x0B Extended) */
bool omci_process_frame(struct omci_state *st, const uint8_t *req, size_t req_len,
			uint8_t *resp, size_t resp_cap, size_t *resp_len);
bool omci_pop_async_tx(struct omci_state *st, uint8_t *out, size_t out_cap,
		       size_t *out_len);

/* Helpers for status & redacted MIB dump */
const char *omci_mt_name(uint8_t mt);
const char *omci_loid_state_name(uint8_t code);
const char *omci_me332_algo_name(uint8_t algo);
uint8_t omci_me332_bcast_key_count(const struct omci_state *st);
uint32_t omci_ext_vlan_rule_count(const struct omci_state *st);
void omci_dump_mib_json(const struct omci_state *st, FILE *fp);

#endif /* BCM6856_OMCI_H */
