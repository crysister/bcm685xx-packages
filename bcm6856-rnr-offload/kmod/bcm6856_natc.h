/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * BCM6856 XRDP Runner & NATC transparent flow offload definitions.
 *
 * Register layouts cross-checked against GPL Broadcom XRDP headers
 * (XRDP_AG.h / rdp_drv_natc.c / rdp_drv_natc_defs.h) and BCM6856
 * data_path_init_basic_data.h. Note: BCM6856 shifts SBPM by +0x1000
 * relative to BCM6846 (UBUS_SLV sits at 0x82d98000, SBPM at 0x82d99000).
 */

#ifndef _BCM6856_NATC_H_
#define _BCM6856_NATC_H_

#include <linux/bits.h>
#include <linux/in6.h>
#include <linux/types.h>
#include <linux/rhashtable.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <net/flow_offload.h>
#include <net/pkt_cls.h>

/* -------------------------------------------------------------------------
 * Fixed physical base addresses on BCM6856 (DT resource overrides preferred)
 * ------------------------------------------------------------------------- */
#define BCM6856_QM_BASE			0x82100000UL
#define BCM6856_QM_SIZE			0x00020000UL
#define BCM6856_FPM_BASE		0x82a00000UL
#define BCM6856_FPM_SIZE		0x00001000UL
#define BCM6856_RNR_WORKERS_BASE	0x82c20000UL	/* Cores 1..7 only (Core 0 strictly excluded!) */
#define BCM6856_RNR_WORKERS_SIZE	0x000e0000UL	/* 7 * 128 KiB (0x82c20000..0x82cfffff) */
#define BCM6856_CORE0_FP_CTRL_BASE	0x82c00198UL	/* Core 0 FP_INIT_DONE + FP_ENABLE only */
#define BCM6856_CORE0_FP_CTRL_SIZE	8U
#define CORE0_FP_INIT_DONE_OFF		0U
#define CORE0_FP_ENABLE_OFF		4U
#define BCM6856_RNR_SLICE_STRIDE	0x00020000UL
#define BCM6856_RNR_SLICE_MEM_OFF	0x00000000UL	/* 16 KiB private Data SRAM */
#define BCM6856_RNR_SLICE_INST_OFF	0x00010000UL	/* 32 KiB Instruction RAM (8192 words) */
#define BCM6856_RNR_SLICE_CNTXT_OFF	0x00018000UL	/* 0x600 B Context RAM (16 x 96 B) */
#define BCM6856_RNR_SLICE_PRED_OFF	0x0001c000UL	/* 4 KiB Predicate RAM */
#define BCM6856_RNR_INST_WORDS		8192U
#define BCM6856_RNR_NOP_BE		0xfc000000U
#define BCM6856_RNR_EXIT_BE		0x20000000U
#define BCM6856_RNR_CTRL_HALT		0x0102bb00U
#define BCM6856_RNR_CTRL_RUN		0x0102bb01U

/* Private RNR_MEM[c] mailbox offsets for Cores 1..7 v3.0 Packet-Plane rnr_worker.S */
#define RNR_WMB_MAGIC			0x0000U
#define RNR_WMB_PKTS			0x0004U
#define RNR_WMB_OPS			0x0008U
#define RNR_WMB_FAULTS			0x000cU
#define RNR_WMB_ROLE			0x0010U
#define RNR_WMB_STAT(n)			(0x0014U + (n) * 4U)	/* STAT0..STAT9: 0x14..0x38 */
#define RNR_WMB_DONE_SEQ		0x003cU
#define RNR_WMB_CFG0			0x0040U
#define RNR_WMB_CFG1			0x0044U
#define RNR_WMB_CFG2			0x0048U
#define RNR_WMB_CFG3			0x004cU
#define RNR_WMB_CFG4			0x0050U
#define RNR_WMB_PROBE_TAG		0x0054U
#define RNR_WMB_TX_HOST_CNT		0x0080U
#define RNR_WMB_TX_Q_PKTS(q)		(0x00c0U + ((q) * 4U))	/* 8 x BE32 Q0..Q7 pkts */
#define RNR_WMB_TX_Q_QUANTA		0x00f8U			/* 8 x u8 Q0..Q7 SP/WRR quanta */
#define BCM6856_TX_NUM_QUEUES		8U
#define BCM6856_TX_Q_SP_BIT		0x80U
#define BCM6856_TX_Q_QUANTUM_MASK	0x7fU
#define RNR_WMB_DPI_RULES_TBL		0x0200U		/* 16 x 64B rules */
#define RNR_WMB_DPI_AUDIT_RING		0x0600U		/* 16 x 64B audit entries */
#define RNR_WMB_FDB_MIRROR_TBL		0x0200U		/* 48 x 16B learned MAC entries */
#define RNR_WMB_DOS_LAST_ALERT		0x0090U		/* 16B last DoS alert */
#define RNR_WMB_M2U_LAST_INFO		0x0090U		/* 16B last M2U/tunnel info */
#define RNR_WMB_M2U_SUB_TBL		0x0200U		/* 16 x 16B M2U subscribers */
#define RNR_WMB_CNPL_PORT_G(p)		(0x0400U + ((p) * 4U))
#define RNR_WMB_CNPL_PORT_Y(p)		(0x0420U + ((p) * 4U))
#define RNR_WMB_CNPL_PORT_R(p)		(0x0440U + ((p) * 4U))
#define RNR_WMB_SBPM_RECLAIM_LIST	0x0400U		/* up to 128 x BE32 BN list (Role 10) */
#define RNR_WMB_RXD_IN_RING		0x1200U		/* Core 3 Q0 ingress ring (64 x 16B) */
#define RNR_WMB_RXD_Q1_IN_RING		0x1600U		/* Core 3 Q1 ingress ring (64 x 16B) */
#define RNR_WMB_C7_JOB_RING		0x1200U		/* Core 7 job ring (128 x 64B) */
#define RNR_WMB_KEY_SLOTS		0x0100U		/* 2 x 48B bench NATC keys */
#define RNR_WMB_KEY_STRIDE		48U
#define RNR_WMB_MAGIC_RUN		0x42434d36U	/* "BCM6" */
#define RNR_WMB_MAGIC_PASS		0x50415353U	/* "PASS" */
#define RNR_WMB_MAGIC_BENCH		0x42454e43U	/* "BENC" */
#define RNR_WMB_SELFTEST_CSUM		0x8835888bU

#define BCM6856_DPI_RING_SLOTS		32U
#define BCM6856_DPI_RING_BYTES		(BCM6856_DPI_RING_SLOTS * 256U)	/* 8 KiB */
#define BCM6856_RXD_BUF_SLOTS		128U
#define BCM6856_RXD_BUF_BYTES		(BCM6856_RXD_BUF_SLOTS * 2048U)	/* 256 KiB */

#define BCM6856_RNR_REGS_BASE		0x82d00000UL
#define BCM6856_RNR_REGS_STRIDE		0x00001000UL
#define BCM6856_RNR_NUM_CORES		8U
#define BCM6856_RNR_REGS_SIZE		(BCM6856_RNR_NUM_CORES * BCM6856_RNR_REGS_STRIDE)
#define BCM6856_RNR_QUAD_BASE		0x82d08000UL
#define BCM6856_RNR_QUAD_SIZE		0x00002000UL
#define RNR_QUAD_PROF_CFG		0x0534U		/* Quad 0 (Cores 0..3): bits 8..11 */
#define RNR_QUAD1_PROF_CFG		0x1534U		/* Quad 1 (Cores 4..7): bits 8..11 */
#define BCM6856_UBUS_SLV_BASE		0x82d98000UL
#define BCM6856_UBUS_SLV_SIZE		0x00000200UL
#define UBUS_SLV_PROF_CFG		0x0100U
#define  UBUS_SLV_PROF_CNT_EN		BIT(0)
#define  UBUS_SLV_PROF_START		BIT(1)
#define UBUS_SLV_PROF_STATUS		0x0104U
#define  UBUS_SLV_PROF_ON		BIT(0)
#define UBUS_SLV_PROF_CYCLE_NUM		0x0114U
#define BCM6856_SBPM_BASE		0x82d99000UL
#define BCM6856_SBPM_SIZE		0x00000400UL
#define BCM6856_TCAM_BASE		0x82e00000UL
#define BCM6856_TCAM_SIZE		0x00005000UL
#define BCM6856_HASH_BASE		0x82e20000UL
#define BCM6856_HASH_SIZE		0x00020000UL
#define BCM6856_CNPL_BASE		0x82e48000UL
#define BCM6856_CNPL_SIZE		0x00005000UL
#define BCM6856_NATC_BASE		0x82e50000UL
#define BCM6856_NATC_SIZE		0x00001000UL

/* -------------------------------------------------------------------------
 * NATC (0x82e50000) — Hardware NAT/Flow Cache + 4 engines + 8 DDR tables
 * ------------------------------------------------------------------------- */
#define NATC_NUM_ENGINES		4U
#define NATC_NUM_TABLES			8U
#define NATC_KEY_RESULT_WORDS		18U
#define NATC_KEY_LEN_16B		16U
#define NATC_KEY_LEN_32B		32U
#define NATC_RES_LEN_32B		32U
#define NATC_DEFAULT_TBL_ENTRIES	8192U
/* NATC DDR key-fetch buffer is 128B: 8 bins for 16B keys (tbl0), 4 bins for 32B keys (tbl1) */
#define NATC_DDR_DEFAULT_BINS		8U
#define NATC_DDR_V6_BINS		4U
#define NATC_HIT_COUNT_BITS		28U
#define NATC_BYTE_COUNT_BITS		36U
#define NATC_HIT_COUNT_MASK		GENMASK(27, 0)
#define NATC_HASH_INIT_VAL		0x4899b351U
#define NATC_POLL_TIMEOUT_US		1000U

#define NATC_CONTROL_STATUS		0x0000U
#define  NATC_CS_DDR_EN			BIT(31)
#define  NATC_CS_ADD_SPEEDUP		BIT(30)
#define  NATC_CS_DDR_64IN128_SWAP	BIT(27)
#define  NATC_CS_SMEM_32IN64_SWAP	BIT(26)
#define  NATC_CS_SMEM_8IN32_SWAP	BIT(25)
#define  NATC_CS_DDR_SWAP_ALL		BIT(24)
#define  NATC_CS_REG_32IN64_SWAP	BIT(22)
#define  NATC_CS_REG_8IN32_SWAP		BIT(21)
#define  NATC_CS_CACHE_UPD_ON_MISS	BIT(16)
#define  NATC_CS_DDR_DIS_ON_REG_LKP	BIT(15)
#define  NATC_CS_REGFILE_FIFO_RST	BIT(14)
#define  NATC_CS_HASH_MODE_MASK		GENMASK(13, 12)
#define  NATC_CS_MULTI_HASH_MASK	GENMASK(11, 8)
#define  NATC_CS_MULTI_HASH_SHIFT	8U
#define  NATC_CS_MULTI_HASH_DEFAULT	0xfU
#define  NATC_CS_ARB_ST_MASK		GENMASK(6, 5)
#define  NATC_CS_SMEM_INC_ON_LKP	BIT(4)
#define  NATC_CS_NATC_EN		BIT(1)
/* NOTE: NATC_CS_CACHE_UPD_ON_MISS (BIT 16) intentionally cleared so misses never pollute 1024-entry cache */
#define  NATC_CS_ALL_OFF_RUN		((u32)(NATC_CS_DDR_EN | \
					       (NATC_CS_MULTI_HASH_DEFAULT << NATC_CS_MULTI_HASH_SHIFT) | \
					       NATC_CS_NATC_EN))

#define NATC_CONTROL_STATUS2		0x0004U
#define  NATC_CS2_DDR_HASH_SWAP		BIT(31)
#define  NATC_CS2_DDR_HASH_MODE_MASK	GENMASK(30, 29)
#define  NATC_CS2_AGE_TIMER_TICK	BIT(25)
#define  NATC_CS2_AGE_TIMER_MASK	GENMASK(24, 20)
#define  NATC_CS2_AGE_TIMER_SHIFT	20U
#define  NATC_CS2_AGE_TIMER_DEFAULT	21U
#define  NATC_CS2_CACHE_ALGO_MASK	GENMASK(19, 16)
#define  NATC_CS2_CACHE_UPD_ON_REG_DDR_LKP BIT(5)
#define  NATC_CS2_EVICTION_DISABLE	BIT(0)
#define  NATC_CS2_ALL_OFF_RUN		((u32)(((NATC_CS2_AGE_TIMER_DEFAULT << NATC_CS2_AGE_TIMER_SHIFT) | \
						NATC_CS2_CACHE_UPD_ON_REG_DDR_LKP)))

#define NATC_TABLE_CONTROL		0x0008U
#define  NATC_TBL_CTRL_NON_CACHE(t)	BIT((t) * 2)
#define  NATC_TBL_CTRL_KEY_32B(t)	BIT((t) * 2 + 1)
#define  NATC_TBL_CTRL_VAR_CTX_EN(t)	BIT(16 + (t))

/* NATC_ENG[0..3]: 0x82e50010, 0x82e500b0, 0x82e50150, 0x82e501f0 */
#define NATC_ENG_BASE(e)		(0x0010U + (e) * 0x00a0U)
#define NATC_ENG_CMD_STATUS(e)		(NATC_ENG_BASE(e) + 0x0000U)
#define  NATC_ENG_CMD_MASK		GENMASK(2, 0)
#define  NATC_ENG_CMD_NOP		0U
#define  NATC_ENG_CMD_LOOKUP		1U
#define  NATC_ENG_CMD_ADD		2U
#define  NATC_ENG_CMD_DEL		3U
#define  NATC_ENG_CMD_HASH		4U
#define  NATC_ENG_BUSY			BIT(4)
#define  NATC_ENG_ERROR			BIT(5)
#define  NATC_ENG_MISS			BIT(6)
#define  NATC_ENG_CACHE_HIT		BIT(7)
#define  NATC_ENG_MULTIHASH_MASK	GENMASK(11, 8)
#define  NATC_ENG_NAT_TBL_SHIFT		12U
#define  NATC_ENG_NAT_TBL_MASK		GENMASK(14, 12)
#define  NATC_ENG_DECR_COUNT		BIT(15)
#define  NATC_ENG_CACHE_FLUSH		BIT(16)
#define  NATC_ENG_DEL_CMD_MODE		BIT(17)
#define  NATC_ENG_DEL_DDR_BIN_SHIFT	20U
#define  NATC_ENG_DEL_DDR_BIN_MASK	GENMASK(27, 20)
#define NATC_ENG_HASH(e)		(NATC_ENG_BASE(e) + 0x0008U)
#define NATC_ENG_HIT_COUNT(e)		(NATC_ENG_BASE(e) + 0x000cU)
#define NATC_ENG_BYTE_COUNT(e)		(NATC_ENG_BASE(e) + 0x0010U)
#define NATC_ENG_PKT_LEN(e)		(NATC_ENG_BASE(e) + 0x0014U)
#define NATC_ENG_KEY_RESULT(e, w)	(NATC_ENG_BASE(e) + 0x0020U + (w) * 4U)

/* NATC_CFG[0..7]: 0x82e50290..0x82e50300, stride 0x10 */
#define NATC_CFG_BASE(t)		(0x0290U + (t) * 0x0010U)
#define NATC_CFG_KEY_ADDR_LO(t)		(NATC_CFG_BASE(t) + 0x0000U)
#define NATC_CFG_KEY_ADDR_HI(t)		(NATC_CFG_BASE(t) + 0x0004U)
#define NATC_CFG_RES_ADDR_LO(t)		(NATC_CFG_BASE(t) + 0x0008U)
#define NATC_CFG_RES_ADDR_HI(t)		(NATC_CFG_BASE(t) + 0x000cU)

/* NATC_CTRS[0..7]: 0x82e50310..0x82e5039c, stride 0x14 */
#define NATC_CTRS_BASE(t)		(0x0310U + (t) * 0x0014U)
#define NATC_CTRS_CACHE_HIT(t)		(NATC_CTRS_BASE(t) + 0x0000U)
#define NATC_CTRS_CACHE_MISS(t)		(NATC_CTRS_BASE(t) + 0x0004U)
#define NATC_CTRS_DDR_REQ(t)		(NATC_CTRS_BASE(t) + 0x0008U)
#define NATC_CTRS_DDR_EVICT(t)		(NATC_CTRS_BASE(t) + 0x000cU)
#define NATC_CTRS_DDR_BLOCK(t)		(NATC_CTRS_BASE(t) + 0x0010U)

#define NATC_KEY_MASK(t)		(0x03b0U + (t) * 0x0004U)
#define NATC_DDR_CFG_SIZE		0x03d0U
#define NATC_DDR_CFG_BINS0		0x03d4U
#define NATC_DDR_CFG_BINS1		0x03d8U
#define NATC_DDR_CFG_TOTAL_LEN		0x03dcU
#define NATC_DDR_CFG_SM_STATUS		0x03f0U

/* Internal 1024-entry cache indirect access (used to zero cache before enable) */
#define NATC_INDIR_ADDR			0x0400U
#define  NATC_INDIR_ADDR_WR		BIT(10)
#define NATC_INDIR_CACHE_ENTRIES	1024U
#define NATC_INDIR_DATA(w)		(0x0410U + (w) * 4U)
#define NATC_INDIR_DATA_WORDS		21U	/* 0x0410..0x0460 */

/* NATC result descriptor flags (res.data[8..31]; bytes 0..7 reserved for HW counters) */
#define BCM6856_RES_VALID		BIT(0)
#define BCM6856_RES_VLAN_PUSH		BIT(1)
#define BCM6856_RES_VLAN_POP		BIT(2)
#define BCM6856_RES_PPPOE_PUSH		BIT(3)
#define BCM6856_RES_TTL_DEC		BIT(4)
#define BCM6856_RES_MANGLE_DMAC		BIT(5)
#define BCM6856_RES_MANGLE_SMAC		BIT(6)

#define BCM6856_NAT_SNAT_IP		BIT(0)
#define BCM6856_NAT_DNAT_IP		BIT(1)
#define BCM6856_NAT_SNAT_PORT		BIT(2)
#define BCM6856_NAT_DNAT_PORT		BIT(3)
#define BCM6856_NAT_TTL_DEC		BIT(4)
#define BCM6856_NAT_TTL_SET		BIT(5)

/* -------------------------------------------------------------------------
 * Runner Core 0..7 registers (0x82d00000 + core * 0x1000)
 * ------------------------------------------------------------------------- */
#define RNR_GLOBAL_CTRL			0x0000U
#define  RNR_GLOBAL_CTRL_EN		BIT(0)
#define  RNR_GLOBAL_CTRL_DMA_ILLEGAL	BIT(1)
#define  RNR_GLOBAL_CTRL_USEC_MASK	GENMASK(23, 8)
#define  RNR_GLOBAL_CTRL_USEC_SHIFT	8U
#define RNR_CPU_WAKEUP			0x0004U
#define RNR_INT_CTRL			0x0008U
#define RNR_INT_MASK			0x000cU
#define RNR_GEN_CFG			0x0030U
#define RNR_DDR_CFG			0x0040U
#define RNR_PSRAM_CFG			0x0044U
#define RNR_SCH_CFG			0x004cU
#define RNR_BKPT_CFG			0x0050U
#define  RNR_BKPT_STEP_MODE		BIT(16)
#define RNR_BKPT_IMM			0x0054U
#define RNR_BKPT_STS			0x0058U
#define RNR_PC_STS			0x005cU
#define  RNR_PC_CURR_MASK		GENMASK(12, 0)
#define  RNR_PC_RET_MASK		GENMASK(28, 16)
#define  RNR_PC_RET_SHIFT		16U
#define RNR_PROFILING_STS		0x00b0U
#define  RNR_PROF_TRACE_WP_MASK		GENMASK(12, 0)
#define  RNR_PROF_IDLE_NO_TASK		BIT(13)
#define  RNR_PROF_CURR_THR_MASK		GENMASK(17, 14)
#define  RNR_PROF_CURR_THR_SHIFT	14U
#define  RNR_PROF_ACTIVE		BIT(18)
#define  RNR_PROF_FIFO_OVERRUN		BIT(19)
#define RNR_PROFILING_CFG_0		0x00b4U
#define RNR_PROFILING_CFG_1		0x00b8U
#define  RNR_PROF_CFG1_DISABLE_IDLE_IN	BIT(2)
#define  RNR_PROF_CFG1_DISABLE_WAKEUP	BIT(3)
#define  RNR_PROF_CFG1_RESET_FIFO	BIT(30)
#define  RNR_PROF_CFG1_CLR_OVERRUN	BIT(31)
/* Safe 256B top-of-SRAM trace sink (0x3f00..0x3ff8, in 8-byte units: 0x7e0..0x7ff) */
#define RNR_PROF_SAFE_TRACE_RANGE	((0x07ffU << 16) | 0x07e0U)
#define RNR_STALL_CNT1			0x00c0U
#define RNR_STALL_CNT2			0x00c4U
#define RNR_IDLE_CNT1			0x00c8U
#define RNR_JMP_CNT			0x00ccU

/* -------------------------------------------------------------------------
 * QM (0x82100000), FPM (0x82a00000), CNPL (0x82e48000), TCAM (0x82e00000),
 * SBPM (0x82d99000 on BCM6856)
 * ------------------------------------------------------------------------- */
#define QM_ENABLE_CTRL			0x0000U
#define  QM_EN_FPM_PREFETCH		BIT(0)
#define  QM_EN_REORDER_CREDIT		BIT(1)
#define  QM_EN_DQM_POP			BIT(2)
#define  QM_EN_RMT_FIXED_ARB		BIT(8)
#define  QM_EN_DQM_PUSH_FIXED_ARB	BIT(9)
#define QM_SW_RST_CTRL			0x0004U
#define QM_FPM_BASE_ADDR		0x0030U
#define QM_DQM_FULL			0x0040U
#define QM_DQM_NOT_EMPTY		0x0070U
#define QM_TOTAL_VALID_CNT(q)		(0x2000U + (q) * 4U)
#define QM_DQM_VALID_CNT(q)		(0x3000U + (q) * 4U)
#define QM_DROP_CNT(q)			(0x4000U + (q) * 4U)
#define QM_GOOD_LVL1_PKTS		0x16010U
#define QM_GOOD_LVL1_BYTES		0x16014U
#define QM_WRED_DROP_CNT		0x16040U
#define QM_FPM_CONGEST_DROP_CNT		0x16048U

#define FPM_CTL				0x0000U
#define  FPM_CTL_POOL1_EN		BIT(16)
#define  FPM_CTL_POOL2_EN		BIT(17)
#define FPM_POOL1_INTR_STS		0x0014U
#define FPM_POOL1_CFG1			0x0040U
#define FPM_POOL1_STAT1			0x0050U
#define FPM_POOL1_STAT2			0x0054U
#define  FPM_STAT2_TOK_AVAIL_MASK	GENMASK(17, 0)
#define  FPM_STAT2_POOL_FULL		BIT(31)
#define  FPM_STAT2_FREE_EMPTY		BIT(28)
#define  FPM_STAT2_ALLOC_EMPTY		BIT(26)
#define FPM_POOL1_STAT3			0x0058U
#define FPM_POOL1_STAT4			0x005cU
#define FPM_POOL1_STAT8			0x006cU
#define  FPM_STAT8_LOW_WTMK_MASK	GENMASK(17, 0)
#define FPM_POOL1_XON_XOFF_CFG		0x00c0U

/* -------------------------------------------------------------------------
 * CNPL (0x82e48000) — 12 KiB SRAM + 96 Hardware Dual-Bucket QoS Policers
 * Silicon-proven BCM68560_B1 layout:
 *   - 32-bit param word = (rate_bits_per_tick << 8) | (burst_mult << 4) | (burst_shift << 2)
 *   - max_bucket_bits = (rate_bits_per_tick * burst_mult) >> burst_shift
 *   - Policer index 0 is skipped by PER_UP; active policers start at index 1..16
 *   - PL_CALC_TYPE bit=1: RFC 2698 trTCM (2=Green, 1=Yellow, 0=Red, 3=Inactive)
 *   - PER_UP N=244 (244 * 16.384 us = 3997.7 us, 250.14 Hz) -> 64 kbps..4 Gbps
 * ------------------------------------------------------------------------- */
#define CNPL_SRAM_WORDS			3072U		/* 12 KiB SRAM (0x0000..0x2fff) */
#define CNPL_CN_LOC_PROF(g)		(0x4000U + (g) * 4U)
#define CNPL_PL_LOC_PROF0(g)		(0x4100U + (g) * 4U)
#define CNPL_PL_LOC_PROF1(g)		(0x4108U + (g) * 4U)
#define CNPL_PL_CALC_TYPE(w)		(0x4110U + (w) * 4U)
#define CNPL_PER_UP			0x4120U
#define  CNPL_PER_UP_EN			BIT(8)
#define  CNPL_PER_UP_N_DEFAULT		244U		/* 3.998 ms / 250.14 Hz */
#define CNPL_ARB_PRM			0x4200U
#define CNPL_COL_AWR_EN			0x4204U
#define CNPL_SW_CMD			0x4300U
#define  CNPL_CMD_CNT_READ		1U
#define  CNPL_CMD_PL_POLICE		2U
#define  CNPL_CMD_PL_READ		3U
#define CNPL_SW_STAT			0x4304U
#define  CNPL_STAT_CN_RD_BUSY		BIT(0)
#define  CNPL_STAT_PL_PLC_BUSY		BIT(1)
#define  CNPL_STAT_PL_RD_BUSY		BIT(2)
#define CNPL_SW_PL_RSLT			0x4310U
#define  CNPL_COLOR_RED			0U
#define  CNPL_COLOR_YELLOW		1U
#define  CNPL_COLOR_GREEN		2U
#define  CNPL_COLOR_INACTIVE		3U
#define CNPL_SW_PL_RD			0x4314U
#define CNPL_SW_CNT_RD			0x4320U
#define CNPL_PM_TOT_CYC			0x4450U
#define CNPL_PM_GNT_CYC			0x4454U
#define CNPL_PM_ARB_CYC			0x4458U
#define CNPL_PM_PL_UP_ERR		0x4460U
#define CNPL_DBG_POL_UP_ST		0x4510U

#define CNPL_PL_BK_BA			0x000U		/* 0x0000..0x00ff: 32 x 8B dual buckets */
#define CNPL_PL_PA_BA			0x040U		/* 0x0200..0x02ff: 32 x 8B dual params */
#define CNPL_CN_BA			0x080U		/* 0x0400..0x04ff: 32 x 8B counters */
#define CNPL_PL_PORT_BASE		1U		/* ports 0..5 LAN + port 6 pon0 -> policers 1..7 */
#define CNPL_PL_NUM_PORTS		7U
#define CNPL_PL_SELFTEST_IDX		15U
#define CNPL_PL_WATCHDOG_IDX		16U
#define CNPL_PL_MAX_IDX			16U

/* -------------------------------------------------------------------------
 * HASH (0x82e20000) — 2,112-Entry On-Chip L2 FDB Engine (2,048 RAM + 64 CAM)
 * Silicon-proven 60-bit key (12b VID + 48b MAC) with zero DDR latency.
 * ------------------------------------------------------------------------- */
#define HASH_PWR_SAV_EN			0x0000U
#define HASH_PAD_HIGH			0x0004U
#define HASH_PAD_LOW			0x0008U
#define HASH_MULT_HIT_ERR		0x000cU
#define HASH_PM_HITS			0x0100U
#define HASH_PM_SRCHS			0x0104U
#define HASH_PM_MISS			0x0108U
#define HASH_PM_HIT_1ST			0x010cU
#define HASH_PM_HIT_2ND			0x0110U
#define HASH_PM_HIT_3RD			0x0114U
#define HASH_PM_HIT_4TH			0x0118U
#define HASH_TBL_CFG(t)			(0x0200U + (t) * 0x10U)
#define HASH_KEY_MASK_HIGH(t)		(0x0204U + (t) * 0x10U)
#define HASH_KEY_MASK_LOW(t)		(0x0208U + (t) * 0x10U)
#define HASH_CNTXT_CFG(t)		(0x020cU + (t) * 0x10U)
#define HASH_CAM_CNTXT_CFG		0x0400U
#define HASH_CAM_INDIR_OP		0x0800U
#define  HASH_CAM_CMD_READ		0U
#define  HASH_CAM_CMD_WRITE		1U
#define  HASH_CAM_CMD_SEARCH		2U
#define  HASH_CAM_CMD_VALID_SET		3U
#define HASH_CAM_INDIR_OP_DONE		0x0804U
#define HASH_CAM_INDIR_ADDR		0x0808U
#define HASH_CAM_INDIR_VLID_IN		0x080cU
#define HASH_CAM_INDIR_VLID_OUT		0x0814U
#define HASH_CAM_INDIR_RSLT		0x0818U
#define  HASH_CAM_RSLT_MATCH		BIT(0)
#define  HASH_CAM_RSLT_IDX_MASK		GENMASK(9, 4)
#define  HASH_CAM_RSLT_IDX_SHIFT	4U
#define HASH_CAM_INDIR_KEY_IN(w)	(0x0820U + (w) * 4U)
#define HASH_CAM_INDIR_KEY_OUT(w)	(0x0840U + (w) * 4U)
#define HASH_AGING_RAM_WORD(w)		(0x7000U + (w) * 4U)
#define HASH_AGING_RAM_WORDS		66U		/* 2,112 entries / 32 bits = 66 words (0x7000..0x7104) */
#define HASH_CONTEXT_RAM_HI(idx)	(0x8000U + (idx) * 8U)
#define HASH_CONTEXT_RAM_LO(idx)	(0x8004U + (idx) * 8U)
#define HASH_RAM_ENG_HIGH(idx)		(0x10000U + (idx) * 8U)
#define HASH_RAM_ENG_LOW(idx)		(0x10004U + (idx) * 8U)
#define HASH_RAM_ENTRIES		2048U
#define HASH_CAM_ENTRIES		64U
#define HASH_TOTAL_ENTRIES		(HASH_RAM_ENTRIES + HASH_CAM_ENTRIES)
#define HASH_CAM_CTX_BASE		0x0400U
#define HASH_FDB_TBL_ID			1U
#define HASH_CAM_SELFTEST_SLOT		63U

#define TCAM_CONTEXT_RAM(w)		(0x0000U + (w) * 4U)
#define TCAM_BANK_EN			0x4000U
#define TCAM_GLOBAL_MASK(i)		(0x4010U + (i) * 4U)
#define TCAM_SRCH_256_CNT		0x4100U
#define TCAM_HIT_256_CNT		0x4104U
#define TCAM_SRCH_512_CNT		0x4108U
#define TCAM_HIT_512_CNT		0x410cU
#define TCAM_INDIRECT_OP		0x4200U
#define  TCAM_OP_READ			0U
#define  TCAM_OP_WRITE			1U
#define  TCAM_OP_COMPARE		2U
#define  TCAM_OP_INVALIDATE_ALL		3U
#define TCAM_INDIRECT_OP_DONE		0x4204U
#define TCAM_INDIRECT_ADDR		0x4208U
#define TCAM_INDIRECT_VLID_IN		0x420cU
#define TCAM_INDIRECT_VLID_OUT		0x4214U
#define TCAM_INDIRECT_RSLT		0x4218U
#define  TCAM_RSLT_MATCH		BIT(0)
#define  TCAM_RSLT_IDX_MASK		GENMASK(13, 4)
#define  TCAM_RSLT_IDX_SHIFT		4U
#define TCAM_INDIRECT_KEY_IN(i)		(0x4220U + (i) * 4U)
#define TCAM_INDIRECT_KEY_OUT(i)	(0x4240U + (i) * 4U)
#define TCAM_DEBUG_BUS_SEL		0x4500U
#define TCAM_HW_CAPACITY		512U
#define TCAM_USER_SLOTS			64U
#define TCAM_SELFTEST_SLOT		509U

enum bcm6856_tcam_action {
	BCM6856_TCAM_ACT_NONE = 0,
	BCM6856_TCAM_ACT_HW_DROP = 1,
	BCM6856_TCAM_ACT_PROXY_BYPASS = 2,
	BCM6856_TCAM_ACT_DIRECT_FASTPATH = 3,
	BCM6856_TCAM_ACT_QOS_CLASSIFY = 4,
};

struct bcm6856_tcam_rule {
	bool valid;
	bool enabled;
	u16 slot;
	u8 action;
	bool has_qos_q;
	u8 qos_q;
	bool dscp_remark_en;
	u8 dscp_remark_val;
	char name[32];

	/* Match criteria (when has_* is false, corresponding TCAM mask bits = 0) */
	bool has_port;
	u8 src_port;
	bool has_proto;
	u8 ip_proto;
	bool has_dscp;
	u8 dscp;
	bool has_vlan;
	u16 vlan_id;
	bool has_ethertype;
	u16 ethertype;
	bool has_src_ip;
	u32 saddr4;		/* host order */
	u8 src_prefix;		/* 0..32 */
	bool has_dst_ip;
	u32 daddr4;		/* host order */
	u8 dst_prefix;		/* 0..32 */
	bool has_sport;
	u16 sport;
	u16 sport_mask;
	bool has_dport;
	u16 dport;
	u16 dport_mask;
	bool has_smac;
	u8 smac[ETH_ALEN];
	u8 smac_mask[ETH_ALEN];
	bool has_dmac;
	u8 dmac[ETH_ALEN];
	u8 dmac_mask[ETH_ALEN];

	/* Encoded 256-bit (32B) ternary key/mask + 128-bit context */
	u8 key[32];
	u8 mask[32];
	u32 ctx[4];
};

#define SBPM_INIT_FREE_LIST		0x0000U
#define SBPM_BN_ALLOC_RPLY		0x0008U
#define SBPM_BN_FREE_WO_RPLY		0x003cU
#define SBPM_GL_TRSH			0x004cU
#define  SBPM_GL_BAT_MASK		GENMASK(13, 0)
#define  SBPM_GL_BAH_MASK		GENMASK(29, 16)
#define  SBPM_GL_BAH_SHIFT		16U
#define SBPM_UG0_BAC			0x0078U
#define SBPM_UG1_BAC			0x007cU
#define SBPM_GL_BAC			0x0098U
#define SBPM_UG_STATUS			0x011cU
#define SBPM_INTR_ISR			0x0200U

/* Feature bitmask exposed at /sys/kernel/bcm6856_rnr/features */
#define BCM6856_FEAT_NATC_L3		BIT(0)
#define BCM6856_FEAT_NATC_L2B		BIT(1)
#define BCM6856_FEAT_IPV6_OFFLOAD	BIT(2)
#define BCM6856_FEAT_VLAN_REWRITE	BIT(3)
#define BCM6856_FEAT_PPPOE_OFFLOAD	BIT(4)
#define BCM6856_FEAT_HW_COUNTERS	BIT(5)
#define BCM6856_FEAT_FAKEIP_GUARD	BIT(6)
#define BCM6856_FEAT_SUPPORTED_MASK	GENMASK(6, 0)

struct bcm6856_natc_tbl {
	u8 idx;
	u8 key_len;
	u8 res_len;
	u32 num_entries;
	u32 ddr_bins;
	u32 alloc_entries;	/* num_entries + ddr_bins */
	void *key_va;
	dma_addr_t key_dma;
	void *res_va;
	dma_addr_t res_dma;
	u64 *slot_cookie;	/* per-slot flow cookie ownership under eng_lock */
};

struct bcm6856_natc_key {
	u8 key_len;		/* 16 or 32 */
	u8 data[NATC_KEY_LEN_32B];
};

struct bcm6856_natc_result {
	u8 data[NATC_RES_LEN_32B];
};

struct bcm6856_natc_stats {
	u64 packets;		/* 28-bit HW counter accumulated */
	u64 bytes;		/* 36-bit HW counter accumulated */
	u64 last_jiffies;
};

struct bcm6856_flow_entry {
	struct rhash_head node;
	struct rcu_head rcu;
	unsigned long cookie;
	u8 tbl_idx;
	u32 hash_idx;
	u32 ddr_idx;
	u8 is_ipv6;
	u8 ip_proto;
	__be32 saddr4;
	__be32 daddr4;
	struct in6_addr saddr6;
	struct in6_addr daddr6;
	__be16 sport;
	__be16 dport;
	int out_ifindex;
	u8 egress_port;		/* XRDP port ID (0..5 UNIMAC LAN, 6 pon0), 0xff if unmapped */
	u8 res_flags;
	u8 nat_flags;
	u8 new_ttl;
	u16 vlan_id;
	u16 pppoe_sid;
	bool vlan_pop;
	bool has_dmac_mangle;
	bool has_smac_mangle;
	u8 smac_idx;
	u8 encap_idx;
	bool has_smac_idx;
	bool has_encap_idx;
	u8 new_dmac[ETH_ALEN];
	u8 new_smac[ETH_ALEN];
	__be32 new_saddr4;
	__be32 new_daddr4;
	__be16 new_sport;
	__be16 new_dport;
	int in_ifindex;
	u8 ingress_port;
	u16 in_vlan_id;
	__be16 in_vlan_proto;
	u16 in_pppoe_sid;
	int rx_acct_ifindices[3];
	u8 rx_acct_count;
	int tx_acct_ifindices[3];
	u8 tx_acct_count;
	struct bcm6856_natc_key key;
	struct bcm6856_natc_stats last_stats;
};

enum bcm6856_worker_role {
	BCM6856_ROLE_IDLE = 0,
	BCM6856_ROLE_TX_QOS = 1,
	BCM6856_ROLE_L7_DPI = 2,
	BCM6856_ROLE_RX_DMA = 3,
	BCM6856_ROLE_HASH_FDB = 4,
	BCM6856_ROLE_DOS_SHIELD = 5,
	BCM6856_ROLE_M2U_TUNNEL = 6,
	BCM6856_ROLE_PKTGEN_BENCH = 7,
	BCM6856_ROLE_SELFTEST = 8,
	BCM6856_ROLE_RX_RSS = 9,
	BCM6856_ROLE_SBPM_RECLAIM = 10,
};

struct bcm6856_pktgen_result {
	bool valid;
	bool pass;
	u32 core;
	u32 port;
	u32 pkt_len;
	u32 requested;
	u32 sent_rnr;
	u32 umac_tx_delta;
	u32 elapsed_us;
	u32 kpps;
	u32 mbps;
	u64 timestamp_ms;
};

struct bcm6856_port_policer {
	bool enabled;
	u32 cir_kbps;
	u32 pir_kbps;
	u32 burst_kb;
	u32 cbs_bits;
	u32 pbs_bits;
	u64 green_pkts;
	u64 yellow_pkts;
	u64 red_pkts;
};

struct bcm6856_core_state {
	bool present;
	bool fw_loaded;
	u8 role;
	u32 util_permille;
	u32 hw_util_pm;
	u32 hw_idle_cnt;
	u32 hw_prof_cyc;
	u32 hw_ld_stall;
	u32 hw_acc_stall;
	u32 hw_ldio_stall;
	u32 hw_st_stall;
	u32 hw_jmp_miss;
	u32 last_test_pass;
	u32 last_test_csum;
	u32 last_test_us;
	u32 last_test_hb_delta;
};

struct bcm6856_bench_result {
	bool valid;
	bool pass;
	u32 core;
	u32 alu_ops;
	u32 alu_us;
	u32 alu_csum;
	u32 natc_pairs;
	u32 natc_v4_hits;
	u32 natc_v6_hits;
	u32 natc_us;
	u32 natc_ns_per_lkp;
	u32 faults;
	u64 timestamp_ms;
};

struct bcm6856_rnr_dev {
	struct device *dev;
	void __iomem *natc;
	void __iomem *qm;
	void __iomem *fpm;
	void __iomem *cnpl;
	void __iomem *tcam;
	void __iomem *hash;
	void __iomem *sbpm;
	void __iomem *ubus_slv;
	void __iomem *rnr_quad;
	void __iomem *rnr_regs;
	void __iomem *rnr_workers;	/* Cores 1..7 SRAM/IMEM/CNTXT (NEVER Core 0) */
	void __iomem *core0_fp_ctrl;	/* Core 0 FP_INIT_DONE/FP_ENABLE (8B pause control) */
	bool fp_paused_by_disable;

	struct kobject *sysfs_kobj;
	struct dentry *debugfs_dir;

	struct mutex lock;
	spinlock_t eng_lock;
	spinlock_t cnpl_lock;
	spinlock_t hash_lock;
	spinlock_t tcam_lock;
	bool tcam_ready;
	bool tcam_master_en;
	u32 tcam_active_rules;
	u64 tcam_srch256_acc;
	u64 tcam_hit256_acc;
	u64 tcam_srch512_acc;
	u64 tcam_hit512_acc;
	struct bcm6856_tcam_rule tcam_rules[TCAM_USER_SLOTS];
	bool cnpl_ready;
	u32 cnpl_policer_mask;
	u8 tx_quanta[BCM6856_TX_NUM_QUEUES];
	struct bcm6856_port_policer policers[CNPL_PL_NUM_PORTS];
	bool hash_ready;
	struct delayed_work prof_work;
	bool prof_armed;
	bool prof_logged;
	u32 prof_window_cyc;
	u32 dispatch_mask;		/* Core 0 hardware inter-core tap bitmask */
	void *dpi_ring_va;		/* 8 KiB coherent DDR ring for Core 2 L7 DPI */
	dma_addr_t dpi_ring_pa;
	void *rxd_buf_va;		/* 256 KiB cacheable DDR pool for Core 3 RX Q0 */
	dma_addr_t rxd_buf_pa;
	void *rxd7_buf_va;		/* 256 KiB cacheable DDR pool for Core 7 RX RSS Q1 */
	dma_addr_t rxd7_buf_pa;
	u32 fdb_spoof_lock;
	u32 dos_syn_thresh;
	struct bcm6856_core_state cores[BCM6856_RNR_NUM_CORES];
	struct bcm6856_bench_result bench;
	struct bcm6856_pktgen_result pktgen;
	bool enabled;
	bool tables_ready;
	u32 features;
	u32 active_flows;
	u32 active_flows_v4;
	u32 active_flows_v6;
	u64 flows_added;
	u64 flows_deleted;
	u64 flows_errors;
	u64 flows_bypassed_proxy;

	struct bcm6856_natc_tbl tbls[NATC_NUM_TABLES];
	struct rhashtable flow_ht;
	struct list_head block_cb_list;
	u32 ft_bindings;
	u32 ft_bound_mask;
	u32 ft_port_refs[8];
};

/* Exported API for binding with bcm6856_xrdp netdev driver */
int bcm6856_rnr_setup_tc_ft(struct net_device *dev, enum tc_setup_type type,
			    void *type_data);

int bcm6856_natc_lookup_stats(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
			      const struct bcm6856_natc_key *key, u32 ddr_idx,
			      struct bcm6856_natc_stats *stats);
int bcm6856_natc_lookup(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
			const struct bcm6856_natc_key *key,
			u32 *hash_idx_out, struct bcm6856_natc_stats *stats);
int bcm6856_natc_add(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
		     const struct bcm6856_natc_key *key,
		     const struct bcm6856_natc_result *res,
		     u32 *hash_idx_out, u32 *ddr_idx_out);
int bcm6856_natc_del(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
		     const struct bcm6856_natc_key *key, u32 ddr_idx);
int bcm6856_natc_flush(struct bcm6856_rnr_dev *rnr, u8 tbl_idx);

#endif /* _BCM6856_NATC_H_ */
