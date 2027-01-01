// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Broadcom BCM68560_B1 (Tianyi TEWA-1108V) Pure-Source 10G-EPON Asym (10G/1G)
 * & 1G-EPON Hardware MAC Subdriver.
 *
 * Hardware Window: pon->epon_top = 0x82dac000, size 0x4000 (16 KiB)
 *   - EPON_TOP: +0x0000 (resets, rate mux, top IRQ status/mask, ToD)
 *   - EPN:      +0x1000 (EPON MAC, MPCP grant/report scheduler, L1/L2 queues)
 *   - LIF:      +0x1800 (1G 8b/10b PCS, 32 LLIDs, 1G security, 1G burst LBE)
 *   - NCO:      +0x2000 (1PPS / 8 kHz NCO)
 *   - XIF:      +0x2800 (10G PMC/XPN interface, 32 LLIDs, 10G security)
 *   - XPCSRX:   +0x3000 (10G RX 64b/66b framer & RS-FEC(255,223) decoder)
 *   - XPCSTX:   +0x3800 (10G TX PCS — kept in reset on GN28L97B 10G/1G Asym!)
 *
 * Non-negotiable Silicon & Field Safety Invariants:
 *   - Every sub-block MMIO access verifies BOTH (mac_clocked && serdes_pll_lock
 *     && mac_regs_safe) AND the sub-block's active-low reset-release bit in
 *     EPON_TOP_RESET (+0x0004) to eliminate UBUS hangs / external aborts.
 *   - 10G-EPON Asym boots with US FEC strictly OFF (R-MAC-08) and LIF strictly
 *     TX-only (LIFRXEN=0, LIFRXRSTN_PRE=0); XPCSTXRST_N stays in reset.
 *   - LIF_LLID uses the verified interleaved non-contiguous register layout
 *     (0..7:+0x040, 8..15:+0x15c, 16..23:+0x060, 24..31:+0x17c).
 *   - All EPON MPCP TX frames are padded to >= 60 bytes (ETH_ZLEN).
 *   - MPCP recovery uses threshold 3 on true MPCP_TIMEOUT vs 30 on contention;
 *     deregister/NACK enforces >= 2 us UNREG->REGING gap WITHOUT bouncing pon0
 *     or cycling the SerDes frontend.
 *   - 10G RX RS-FEC auto-toggles every 2 seconds while optical signal is
 *     present (!los) and 64b/66b lock is missing, quiescing XIF/XPCSRX cleanly.
 *   - Hardware loopback strictly forces laser OFF via PON_LASER_INH_LOOPBACK.
 */

#include <linux/bcm6856_xrdp_offload.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/etherdevice.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/jiffies.h>
#include <linux/of.h>
#include <linux/random.h>
#include <linux/string.h>
#include <linux/unaligned.h>

#include "bcm6856_pon.h"

/* =========================================================================
 * 1. Sub-Block Base Offsets from pon->epon_top (0x82dac000)
 * ========================================================================= */

#define EPON_TOP_OFF			0x0000U
#define EPN_OFF				0x1000U
#define LIF_OFF				0x1800U
#define NCO_OFF				0x2000U
#define XIF_OFF				0x2800U
#define XPCSRX_OFF			0x3000U
#define XPCSTX_OFF			0x3800U

/* EPON_TOP (+0x0000) */
#define EPON_TOP_SCRATCH		(EPON_TOP_OFF + 0x000U)
#define EPON_TOP_RESET			(EPON_TOP_OFF + 0x004U)
#define EPON_TOP_INTERRUPT		(EPON_TOP_OFF + 0x008U)
#define EPON_TOP_INTERRUPT_MASK		(EPON_TOP_OFF + 0x00cU)
#define EPON_TOP_CONTROL		(EPON_TOP_OFF + 0x010U)

#define EPON_RST_EPN_N			BIT(0)
#define EPON_RST_LIF_N			BIT(1)
#define EPON_RST_NCO_N			BIT(2)
#define EPON_RST_CLKPRG_N		BIT(3)
#define EPON_RST_TOD_N			BIT(4)
#define EPON_RST_XIF_N			BIT(5)
#define EPON_RST_XPCSTX_N		BIT(6)
#define EPON_RST_XPCSRX_N		BIT(7)

static inline u32 epon_rst_xif_bit(const struct bcm6856_pon_dev *pon)
{
	return pon->soc ? pon->soc->epon_rst_xif : EPON_RST_XIF_N;
}

static inline u32 epon_rst_xpcstx_bit(const struct bcm6856_pon_dev *pon)
{
	return pon->soc ? pon->soc->epon_rst_xpcstx : EPON_RST_XPCSTX_N;
}

static inline u32 epon_rst_xpcsrx_bit(const struct bcm6856_pon_dev *pon)
{
	return pon->soc ? pon->soc->epon_rst_xpcsrx : EPON_RST_XPCSRX_N;
}

#define EPON_TOP_CTL_10G_DS		BIT(0)
#define EPON_TOP_CTL_10G_US		BIT(1)
#define EPON_TOP_CTL_2G_DS		BIT(2)

/* EPN (+0x1000) */
#define EPN_CONTROL_0			(EPN_OFF + 0x000U)
#define EPN_CTL0_DRXRST_N		BIT(0)
#define EPN_CTL0_DRXEN			BIT(1)
#define EPN_CTL0_DRXLOOPBACK		BIT(2)
#define EPN_CTL0_UTXRST_N		BIT(4)
#define EPN_CTL0_UTXEN			BIT(5)
#define EPN_CTL0_UTXLOOPBACK		BIT(6)
#define EPN_CTL0_RPTSEL_1		BIT(8)
#define EPN_CTL0_DROP_UNMAPPED		BIT(12)
#define EPN_CTL0_APPEND_FCS		BIT(29)
#define EPN_CTL0_REPLACE_FCS		BIT(30)
#define EPN_CTL0_INIT_EPON		0x60001133U

#define EPN_CONTROL_1			(EPN_OFF + 0x004U)
#define EPN_CTL1_CLRONRD		BIT(1)
#define EPN_CTL1_DIS_DISC_SCALE		BIT(2)
#define EPN_CTL1_FECRPTEN		BIT(17)
#define EPN_CTL1_STALE_GNT_CHK		BIT(18)
#define EPN_CTL1_INIT_EPON		0x00040006U

#define EPN_ENABLE_GRANTS		(EPN_OFF + 0x008U)
#define EPN_DROP_DISC_GATES		(EPN_OFF + 0x00cU)
#define EPN_DIS_FCS_CHK			(EPN_OFF + 0x010U)
#define EPN_PASS_GATES			(EPN_OFF + 0x014U)
#define EPN_DISCOVERY_FILTER		(EPN_OFF + 0x01cU)
#define EPN_MIN_GRANT_SETUP		(EPN_OFF + 0x020U)
#define EPN_RESET_GNT_FIFO		(EPN_OFF + 0x024U)
#define EPN_RESET_L1_ACCUM		(EPN_OFF + 0x028U)
#define EPN_RESET_L2_RPT_FIFO		(EPN_OFF + 0x044U)
#define EPN_ENABLE_UPSTREAM		(EPN_OFF + 0x048U)
#define EPN_ENABLE_UPSTREAM_FB		(EPN_OFF + 0x04cU)
#define EPN_ENABLE_US_FEC		(EPN_OFF + 0x050U)
#define EPN_REPORT_BYTE_LEN		(EPN_OFF + 0x054U)
#define EPN_MAIN_INT_STATUS		(EPN_OFF + 0x058U)
#define EPN_INT_NOT_IN_SYNC		BIT(1)
#define EPN_INT_IN_SYNC			BIT(2)
#define EPN_GNT_MISS_INT_STATUS		(EPN_OFF + 0x064U)
#define EPN_GNT_PRES_INT_STATUS		(EPN_OFF + 0x09cU)
#define EPN_MAX_GNT_SIZE		(EPN_OFF + 0x0e0U)
#define EPN_MAX_FRAME_SIZE		(EPN_OFF + 0x0e4U)
#define EPN_GRANT_OVR_HD		(EPN_OFF + 0x0e8U)
#define EPN_DN_RD_GNT_MARGIN		(EPN_OFF + 0x0f0U)
#define EPN_GNT_TIME_START_DELTA	(EPN_OFF + 0x0f4U)
#define EPN_TIME_STAMP_DIFF		(EPN_OFF + 0x0f8U)
#define EPN_UP_TIME_STAMP_OFF		(EPN_OFF + 0x0fcU)
#define EPN_GNT_INTERVAL		(EPN_OFF + 0x100U)
#define EPN_DN_GNT_MISALIGN_THR		(EPN_OFF + 0x104U)
#define EPN_DN_GNT_MISALIGN_PAUSE	(EPN_OFF + 0x108U)
#define EPN_AES_CFG_0			(EPN_OFF + 0x118U)
#define EPN_DISC_GRANT_OVR_HD		(EPN_OFF + 0x11cU)
#define EPN_DN_DISCOVERY_SEED		(EPN_OFF + 0x120U)
#define EPN_DN_DISCOVERY_INC		(EPN_OFF + 0x124U)
#define EPN_DN_DISCOVERY_SIZE		(EPN_OFF + 0x128U)
#define EPN_FEC_IPG_LENGTH		(EPN_OFF + 0x12cU)
#define EPN_TX_L2S_QUE_EMPTY		(EPN_OFF + 0x2c0U)
#define EPN_FEC_IPG_1G_US		0x142a390aU
#define EPN_FEC_IPG_10G_US_FEC		0x140d0d0aU
#define EPN_FEC_IPG_10G_US_NOFEC	0x1405050aU
#define EPN_L2S_FLUSH_CONFIG		(EPN_OFF + 0x190U)
#define EPN_L2S_FLUSH_EN		BIT(31)
#define EPN_L2S_FLUSH_DONE		BIT(30)
#define EPN_DATA_PORT_CMD		(EPN_OFF + 0x194U)
#define EPN_DATA_PORT_BUSY		BIT(31)
#define EPN_DATA_PORT_ADDR		(EPN_OFF + 0x198U)
#define EPN_DATA_PORT_DATA0		(EPN_OFF + 0x19cU)
#define EPN_OLT_MAC_ADDR_LO		(EPN_OFF + 0x230U)
#define EPN_OLT_MAC_ADDR_HI		(EPN_OFF + 0x234U)
#define EPN_SPARE_CTL			(EPN_OFF + 0x2f8U)
#define EPN_AES_CFG_1			(EPN_OFF + 0x334U)

/* LIF (+0x1800) */
#define LIF_PON_CONTROL			(LIF_OFF + 0x000U)
#define LIF_CTL_RXEN			BIT(0)
#define LIF_CTL_TXEN			BIT(1)
#define LIF_CTL_RXRSTN_PRE		BIT(2)
#define LIF_CTL_TXRSTN_PRE		BIT(3)
#define LIF_CTL_LASER_ACTHI		BIT(4)
#define LIF_CTL_TXLASERON		BIT(5) /* 0=grant-gated, 1=always ON */
#define LIF_CTL_LASEREN			BIT(6) /* 1=enable burst laser ctrl */
#define LIF_CTL_TX2RX_LPBK		BIT(10)
#define LIF_CTL_PPSCLKRBC		BIT(12)
#define LIF_CTL_RXBITFLIP		BIT(20)

#define LIF_INTER_OP_CTL		(LIF_OFF + 0x004U)
#define LIF_FEC_CONTROL			(LIF_OFF + 0x008U)
#define LIF_FEC_TX_EN			BIT(0)
#define LIF_FEC_TX_PER_LLID		BIT(1)
#define LIF_FEC_RX_EN			BIT(2)
#define LIF_SEC_CONTROL			(LIF_OFF + 0x00cU)
#define LIF_SEC_ENDN			BIT(0)
#define LIF_SEC_ENUP			BIT(1)
#define LIF_SEC_DNRSTN_PRE		BIT(2)
#define LIF_SEC_UPRSTN_PRE		BIT(3)
#define LIF_SEC_TRIPLE_CHURN		BIT(11)
#define LIF_SEC_DIS_OAM_ENC		BIT(30)
#define LIF_SEC_DIS_MPCP_ENC		BIT(31)
#define LIF_INT_STATUS			(LIF_OFF + 0x014U)
#define LIF_INT_RX_OOS			BIT(0)
#define LIF_DATA_PORT_CMD		(LIF_OFF + 0x01cU)
#define LIF_DATA_PORT_DATA(w)		(LIF_OFF + 0x020U + 4U * (w))
#define LIF_MPCP_TIME			(LIF_OFF + 0x08cU)
#define LIF_LASER_ON_DELTA		(LIF_OFF + 0x094U)
#define LIF_LASER_OFF_IDLE		(LIF_OFF + 0x098U)
#define LIF_FEC_INIT_IDLE		(LIF_OFF + 0x09cU)
#define LIF_SEC_UP_MPCP_OFF		(LIF_OFF + 0x0b4U)
#define LIF_FEC_PER_LLID		(LIF_OFF + 0x0b8U)
#define LIF_RX_LINE_CODE_ERR		(LIF_OFF + 0x0bcU)
#define LIF_RX_AGG_ERR_BYTES		(LIF_OFF + 0x0ecU)
#define LIF_RX_AGG_COR_BLKS		(LIF_OFF + 0x0f8U)
#define LIF_RX_AGG_UNCOR_BLKS		(LIF_OFF + 0x0fcU)

/* XIF (+0x2800) */
#define XIF_CTL				(XIF_OFF + 0x000U)
#define XIF_CTL_SECRXRSTN		BIT(0)
#define XIF_CTL_PMCRXRSTN		BIT(1)
#define XIF_CTL_DIS_TX_MPCP_ENC		BIT(2)
#define XIF_CTL_DIS_TX_OAM_ENC		BIT(3)
#define XIF_CTL_SECTXRSTN		BIT(4)
#define XIF_CTL_PMCTXRSTN		BIT(5)
#define XIF_CTL_XPNTXRSTN		BIT(6)
#define XIF_CTL_DTPORTRSTN		BIT(7)
#define XIF_CTL_NOTRDY			BIT(8)
#define XIF_CTL_FECEN			BIT(12)
#define XIF_CTL_CRC8CHK			BIT(14)
#define XIF_CTL_P2P			BIT(17)
#define XIF_CTL_TX_ENC_EN		BIT(27)
#define XIF_CTL_RX_ENC_EN		BIT(31)
#define XIF_INT_STATUS			(XIF_OFF + 0x004U)
#define XIF_PORT_CMD			(XIF_OFF + 0x00cU)
#define XIF_PORT_DATA(w)		(XIF_OFF + 0x014U + 4U * (w))
#define XIF_GNT_OVERHEAD		(XIF_OFF + 0x05cU)
#define XIF_DISCOVER_OVERHEAD		(XIF_OFF + 0x060U)
#define XIF_DISCOVER_INFO		(XIF_OFF + 0x064U)
#define XIF_OVERSIZE_THRESH		(XIF_OFF + 0x068U)
#define XIF_MPCP_TIME			(XIF_OFF + 0x14cU)

/* XPCSTX (+0x3800) — 10G/10G Symmetric EPON TX PCS & RS-FEC(255,223) */
#define XPCSTX_TX_CONTROL		(XPCSTX_OFF + 0x000U)
#define XPCSTX_CTL_PCSTXRSTN		BIT(0)
#define XPCSTX_CTL_DTPORTRSTN		BIT(1)
#define XPCSTX_CTL_NOTRDY		BIT(3)
#define XPCSTX_CTL_ENTXFEC		BIT(4)
#define XPCSTX_CTL_ENTXSCRB		BIT(5)
#define XPCSTX_CTL_ENTXOUT		BIT(6)
#define XPCSTX_CTL_ENLSRALWAYS		BIT(9)  /* NEVER set in EPON burst! */
#define XPCSTX_CTL_LSRACTHI		BIT(10) /* 0=active-low, 1=active-high */
#define XPCSTX_CTL_TRISTATEEN		BIT(14)
#define XPCSTX_TX_INT_STAT		(XPCSTX_OFF + 0x004U)
#define XPCSTX_TX_LASER_TIME		(XPCSTX_OFF + 0x044U)

/* XPCSRX (+0x3000) */
#define XPCSRX_RX_RST			(XPCSRX_OFF + 0x000U)
#define XPCSRX_RX_INT_STAT		(XPCSRX_OFF + 0x004U)
#define XPCSRX_INT_CWLOSS		BIT(6)
#define XPCSRX_RX_FRAMER_CTL		(XPCSRX_OFF + 0x00cU)
#define XPCSRX_FRMR_BASE		0x00000094U
#define XPCSRX_FRMR_FEC_EN		BIT(0)
#define XPCSRX_RX_FEC_CTL		(XPCSRX_OFF + 0x010U)
#define XPCSRX_FEC_CTL_ON		0x00000013U
#define XPCSRX_FEC_CTL_OFF		0x00000004U
#define XPCSRX_RX_STATUS		(XPCSRX_OFF + 0x048U)
#define XPCSRX_STS_CWLOCK		BIT(5)
#define XPCSRX_FEC_CW_FAIL_CNT		(XPCSRX_OFF + 0x090U)
#define XPCSRX_FEC_COR_LOWER		(XPCSRX_OFF + 0x098U)
#define XPCSRX_FEC_COR_UPPER		(XPCSRX_OFF + 0x09cU)
#define XPCSRX_64B66B_FAIL_CNT		(XPCSRX_OFF + 0x0c4U)
#define XPCSRX_RAM_ECC_INT_STAT		(XPCSRX_OFF + 0x108U)
#define XPCSRX_IDLERAM_INIT_DONE	BIT(4)

/* LLID valid bit & discovery LLIDs */
#define EPON_LLID_VALID_BIT		0x00010000U
#define EPON_LLID_DISC_10G		0x00007ffeU
#define EPON_LLID_DISC_1G		0x00007fffU

/* IEEE 802.3 MPCP constants */
#define MPCP_OPCODE_GATE		0x0002U
#define MPCP_OPCODE_REPORT		0x0003U
#define MPCP_OPCODE_REGISTER_REQ	0x0004U
#define MPCP_OPCODE_REGISTER		0x0005U
#define MPCP_OPCODE_REGISTER_ACK	0x0006U

#define MPCP_GATE_FLAG_DISCOVERY	BIT(3)
#define MPCP_REG_FLAG_REREG		1U
#define MPCP_REG_FLAG_DEREG		2U
#define MPCP_REG_FLAG_ASSIGN		3U
#define MPCP_REG_FLAG_NACK		4U
#define MPCP_FRAME_MIN_LEN		60U /* R-MAC-08: pad >= ETH_ZLEN */

static const u8 epon_mpcp_dst_mac[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x01 };

/* Wall-clock deadline for 2-second 10G RX RS-FEC auto-toggle */
static unsigned long g_epon_fec_toggle_jiffies;

/* Per-LLID active encryption masks (P2-1; cleared on init/stop) */
static u32 g_epon_lif_ds_enc_mask;
static u32 g_epon_lif_us_enc_mask;
static u32 g_epon_xif_ds_enc_mask;
static u32 g_epon_xif_us_enc_mask;

/* =========================================================================
 * 2. Sub-Block Reset Safety Gates & Non-Contiguous Register Offset Helpers
 * ========================================================================= */

static inline bool epon_top_clk_ready(const struct bcm6856_pon_dev *pon)
{
	return pon && pon->epon_top &&
	       pon->serdes.mac_clocked && pon->serdes.serdes_pll_lock;
}

static inline bool epon_regs_safe(const struct bcm6856_pon_dev *pon)
{
	return epon_top_clk_ready(pon) && pon->mac.mac_regs_safe &&
	       (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G ||
		pon->mac.hw_mode == BCM6856_PON_MODE_EPON);
}

static inline bool epon_subblock_ready(const struct bcm6856_pon_dev *pon,
				       u32 rst_bit)
{
	if (!epon_regs_safe(pon))
		return false;
	return (readl(pon->epon_top + EPON_TOP_RESET) & rst_bit) == rst_bit;
}

/*
 * Exact verified interleaved non-contiguous LIF LLID register offset:
 *   0..7   -> +0x040 + idx*4
 *   8..15  -> +0x15c + (idx-8)*4
 *   16..23 -> +0x060 + (idx-16)*4
 *   24..31 -> +0x17c + (idx-24)*4
 */
static u32 lif_llid_reg_off(u8 idx)
{
	if (idx < 8U)
		return LIF_OFF + 0x040U + (u32)idx * 4U;
	if (idx < 16U)
		return LIF_OFF + 0x15cU + (u32)(idx - 8U) * 4U;
	if (idx < 24U)
		return LIF_OFF + 0x060U + (u32)(idx - 16U) * 4U;
	return LIF_OFF + 0x17cU + (u32)(idx - 24U) * 4U;
}

static inline u32 xif_llid_reg_off(u8 idx)
{
	return XIF_OFF + 0x0c0U + (u32)idx * 4U;
}

static inline bool epon_is_bcm6858(const struct bcm6856_pon_dev *pon)
{
	return pon && pon->soc && pon->soc->soc_id == BCM685XX_PON_SOC_6858;
}

static inline bool epon_is_10g_sym(const struct bcm6856_pon_dev *pon)
{
	return pon && pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G &&
	       pon_epon_10g_is_sym(pon);
}

static bool tewa_asym(const struct bcm6856_pon_dev *pon)
{
	return pon->soc && pon->soc->soc_id == BCM685XX_PON_SOC_6856 &&
	       pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G &&
	       !epon_is_10g_sym(pon) && of_machine_is_compatible("tianyi,tewa-1108v");
}

/*
 * BCM68580 (original 32-LLID contiguous EPN) verified register offsets
 * relative to BCM68560 (8-LLID base + 24-LLID extension):
 *   - EPN +0x020..+0x128 -> shifted +0x004 (+0x024..+0x12c)
 *   - EPN +0x12c (FEC_IPG_LENGTH) -> +0x138 (shifted +0x00c)
 *   - BURST_CAP[0..31]      -> contiguous +0x144..+0x1c0
 *   - QUEUE_LLID_MAP[0..31] -> contiguous +0x1c4..+0x240
 *   - L2S_FLUSH / DATA_PORT / UNMAP_* -> shifted +0x0cc (+0x25c..+0x284)
 *   - ONU_MAC_ADDR[0..31]   -> contiguous +0x31c..+0x418
 *   - OLT_MAC_ADDR_LO/HI    -> +0x41c / +0x420
 *   - TX_L2S_QUE_CONFIG[0..31] -> contiguous +0x5ac..+0x628
 *   - SPARE_CTL (+0x2f8)    -> +0x6c4 (shifted +0x3cc)
 *   - AES_CFG_1 (+0x334)    -> +0x700 (shifted +0x3cc)
 */
static inline u32 epn_reg_mid(const struct bcm6856_pon_dev *pon, u32 off)
{
	return epon_is_bcm6858(pon) ? (off + 0x004U) : off;
}

static inline u32 epn_fec_ipg_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x138U) : EPN_FEC_IPG_LENGTH;
}

static inline u32 epn_reg_dp(const struct bcm6856_pon_dev *pon, u32 off)
{
	return epon_is_bcm6858(pon) ? (off + 0x0ccU) : off;
}

static inline u32 epn_onu_mac_off(const struct bcm6856_pon_dev *pon, u8 idx)
{
	if (epon_is_bcm6858(pon))
		return EPN_OFF + 0x31cU + (u32)idx * 8U;
	if (idx < 8U)
		return EPN_OFF + 0x1f0U + (u32)idx * 8U;
	return EPN_OFF + 0x458U + (u32)(idx - 8U) * 8U;
}

static inline u32 epn_olt_mac_lo_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x41cU) : EPN_OLT_MAC_ADDR_LO;
}

static inline u32 epn_olt_mac_hi_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x420U) : EPN_OLT_MAC_ADDR_HI;
}

static inline u32 epn_queue_llid_map_off(const struct bcm6856_pon_dev *pon,
					 u8 idx)
{
	if (epon_is_bcm6858(pon))
		return EPN_OFF + 0x1c4U + (u32)idx * 4U;
	if (idx < 8U)
		return EPN_OFF + 0x158U + (u32)idx * 4U;
	return EPN_OFF + 0x398U + (u32)(idx - 8U) * 4U;
}

static inline u32 epn_burst_cap_off(const struct bcm6856_pon_dev *pon, u8 idx)
{
	if (epon_is_bcm6858(pon))
		return EPN_OFF + 0x144U + (u32)idx * 4U;
	if (idx < 8U)
		return EPN_OFF + 0x138U + (u32)idx * 4U;
	return EPN_OFF + 0x338U + (u32)(idx - 8U) * 4U;
}

static inline u32 epn_l2_que_cfg_off(const struct bcm6856_pon_dev *pon, u8 idx)
{
	if (epon_is_bcm6858(pon))
		return EPN_OFF + 0x5acU + (u32)idx * 4U;
	if (idx < 8U)
		return EPN_OFF + 0x2a0U + (u32)idx * 4U;
	return EPN_OFF + 0x638U + (u32)(idx - 8U) * 4U;
}

static inline u32 epn_spare_ctl_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x6c4U) : EPN_SPARE_CTL;
}

/*
 * BCM68580 has contiguous 32-LLID AES_CFG_0 (+0x11c) and AES_CFG_1 (+0x120),
 * shifting DISC_GRANT_OVR_HD..DN_DISCOVERY_SIZE by +0x008 relative to BCM68560:
 *   - AES_CFG_1          : 68580 +0x120, 68560 +0x334
 *   - DISC_GRANT_OVR_HD  : 68580 +0x124, 68560 +0x11c
 *   - DN_DISCOVERY_SEED  : 68580 +0x128, 68560 +0x120
 *   - DN_DISCOVERY_INC   : 68580 +0x12c, 68560 +0x124
 *   - DN_DISCOVERY_SIZE  : 68580 +0x130, 68560 +0x128
 *   - TX_L2S_QUE_EMPTY   : 68580 +0x62c, 68560 +0x2c0
 */
static inline u32 epn_aes_cfg_1_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x120U) : EPN_AES_CFG_1;
}

static inline u32 epn_disc_gnt_ovr_hd_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x124U) : EPN_DISC_GRANT_OVR_HD;
}

static inline u32 epn_dn_disc_seed_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x128U) : EPN_DN_DISCOVERY_SEED;
}

static inline u32 epn_dn_disc_inc_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x12cU) : EPN_DN_DISCOVERY_INC;
}

static inline u32 epn_dn_disc_size_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x130U) : EPN_DN_DISCOVERY_SIZE;
}

static inline u32 epn_l2s_que_empty_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x62cU) : EPN_TX_L2S_QUE_EMPTY;
}

static inline u32 epn_l1s_que_empty_off(const struct bcm6856_pon_dev *pon)
{
	return epon_is_bcm6858(pon) ? (EPN_OFF + 0x524U) : (EPN_OFF + 0x278U);
}

/* =========================================================================
 * 3. Low-Level Hardware Helpers (FEC, L2 Flush, LLID Program, MPCP Frames)
 * ========================================================================= */

static void epon_xif_set_tx_fec(struct bcm6856_pon_dev *pon, bool enable)
{
	u32 xif_ctl, pcs_ctl, ctl1;

	if (!epon_is_10g_sym(pon))
		return;
	if (!epon_subblock_ready(pon, epon_rst_xif_bit(pon) |
				      epon_rst_xpcstx_bit(pon)))
		return;

	/* Quiesce XIF TX & XPCSTX before toggling 10G US RS-FEC(255,223) */
	xif_ctl = readl(pon->epon_top + XIF_CTL);
	writel(xif_ctl & ~(XIF_CTL_SECTXRSTN | XIF_CTL_PMCTXRSTN |
			   XIF_CTL_XPNTXRSTN),
	       pon->epon_top + XIF_CTL);

	pcs_ctl = readl(pon->epon_top + XPCSTX_TX_CONTROL);
	writel(pcs_ctl & ~XPCSTX_CTL_PCSTXRSTN,
	       pon->epon_top + XPCSTX_TX_CONTROL);

	if (enable) {
		xif_ctl |= XIF_CTL_FECEN;
		pcs_ctl |= XPCSTX_CTL_ENTXFEC;
	} else {
		xif_ctl &= ~XIF_CTL_FECEN;
		pcs_ctl &= ~XPCSTX_CTL_ENTXFEC;
	}

	writel(pcs_ctl & ~XPCSTX_CTL_PCSTXRSTN,
	       pon->epon_top + XPCSTX_TX_CONTROL);
	writel(pcs_ctl | XPCSTX_CTL_PCSTXRSTN,
	       pon->epon_top + XPCSTX_TX_CONTROL);
	writel(xif_ctl | XIF_CTL_SECTXRSTN | XIF_CTL_PMCTXRSTN |
	       XIF_CTL_XPNTXRSTN,
	       pon->epon_top + XIF_CTL);

	writel(0xffffffffU, pon->epon_top + XPCSTX_TX_INT_STAT);
	writel(0x000000dfU, pon->epon_top + XIF_INT_STATUS);

	if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
		writel(enable ? 0xffffffffU : 0U,
		       pon->epon_top + epn_reg_mid(pon, EPN_ENABLE_US_FEC));
		ctl1 = readl(pon->epon_top + EPN_CONTROL_1);
		if (enable)
			ctl1 |= EPN_CTL1_FECRPTEN;
		else
			ctl1 &= ~EPN_CTL1_FECRPTEN;
		writel(ctl1, pon->epon_top + EPN_CONTROL_1);
		writel(enable ? EPN_FEC_IPG_10G_US_FEC :
				EPN_FEC_IPG_10G_US_NOFEC,
		       pon->epon_top + epn_fec_ipg_off(pon));
	}

	pon->mac.us_fec_active = enable;
}

static void epon_set_idle_overhead(struct bcm6856_pon_dev *pon, u16 sync_tq,
				   u8 laser_on, u8 laser_off, bool is_non_disc)
{
	/*
	 * Matches stock PonMgrSetIdleTime() + EponSetIdleTime():
	 *   - laser_on  = max(32, echoed_laser_on)
	 *   - laser_off = max(32, echoed_laser_off)
	 *   - on_total  = laser_on + sync_tq (e.g. 64 TQ for sync_tq=32)
	 *   - transport_tq = 13 TQ for 10G US, 58 TQ for 1G US
	 *   - EPN_UP_TIME_STAMP_OFF = ((on_total + 4) << 16) | (on_total + 4)
	 *   - ovr = on_total + laser_off + (is_10g_us ? 2 : 0)
	 *     (stock adds +16 ONLY for Japanese NTT reporting, NEVER for FEC!)
	 *   - Discovery: DISC_GRANT_OVR_HD = ovr, DN_DISCOVERY_SIZE = ovr + transport_tq
	 *   - Normal:    GRANT_OVR_HD = (ovr << 16) | ovr
	 */
	u32 on_tq = max_t(u32, laser_on, 32U);
	u32 off_tq = max_t(u32, laser_off, 32U);
	u32 on_total = (on_tq + (u32)sync_tq) & 0xffffU;
	u32 transport_tq = epon_is_10g_sym(pon) ? 13U : 58U;
	u32 up_ts = (on_total + 4U) & 0xffffU;
	/*
	 * Discovery burst on 10G US RS-FEC uses +16 TQ padding (0x72/0x7f) to
	 * stay above EPN_MIN_GRANT_SETUP (100 TQ) inside the 6152-TQ discovery
	 * window; normal grants MUST use exact stock EponSetIdleTime overhead
	 * (0x62 = 98 TQ) so OLT 111-TQ (98 + 13 TQ) polling GATEs fit a 10G
	 * RS-FEC MPCP REPORT without triggering INTUPINVLDGNTLEN.
	 */
	u32 fec_pad = (!is_non_disc && epon_is_10g_sym(pon) &&
		       pon->mac.us_fec_active) ? 16U : 0U;
	u32 ovr = (on_total + off_tq + (epon_is_10g_sym(pon) ? 2U : 0U) +
		   fec_pad) & 0xffffU;

	if ((epon_is_10g_sym(pon) || tewa_asym(pon)) &&
	    epon_subblock_ready(pon, epon_rst_xif_bit(pon))) {
		writel(on_total,
		       pon->epon_top + (is_non_disc ? XIF_GNT_OVERHEAD :
						      XIF_DISCOVER_OVERHEAD));
	}
	/* Stock PonMgrSetIdleTime also updates the upstream LIF on 10G/1G. */
	if (tewa_asym(pon) && epon_subblock_ready(pon, EPON_RST_LIF_N)) {
		writel((on_total << 16) | (off_tq | 0x80U),
		       pon->epon_top + LIF_LASER_OFF_IDLE);
		writel(on_total, pon->epon_top + LIF_FEC_INIT_IDLE);
		writel(on_total + 4U, pon->epon_top + LIF_SEC_UP_MPCP_OFF);
	}

	if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
		writel((up_ts << 16) | up_ts,
		       pon->epon_top + epn_reg_mid(pon, EPN_UP_TIME_STAMP_OFF));
		if (is_non_disc) {
			writel((ovr << 16) | ovr,
			       pon->epon_top +
			       epn_reg_mid(pon, EPN_GRANT_OVR_HD));
		} else {
			writel(ovr,
			       pon->epon_top + epn_disc_gnt_ovr_hd_off(pon));
			writel((ovr + transport_tq) & 0xffffU,
			       pon->epon_top + epn_dn_disc_size_off(pon));
		}
	}
}

static void epon_xif_set_rx_fec(struct bcm6856_pon_dev *pon, bool enable)
{
	u32 xif_ctl, rx_rst, frmr;

	if (!epon_subblock_ready(pon, epon_rst_xif_bit(pon) | epon_rst_xpcsrx_bit(pon)))
		return;

	/* Quiesce XIF RX & XPCSRX reset cleanly before toggling 10G RS-FEC */
	xif_ctl = readl(pon->epon_top + XIF_CTL);
	writel(xif_ctl & ~(XIF_CTL_PMCRXRSTN | XIF_CTL_SECRXRSTN),
	       pon->epon_top + XIF_CTL);

	rx_rst = readl(pon->epon_top + XPCSRX_RX_RST);
	writel(0U, pon->epon_top + XPCSRX_RX_RST);

	frmr = XPCSRX_FRMR_BASE | (enable ? XPCSRX_FRMR_FEC_EN : 0U);
	writel(frmr, pon->epon_top + XPCSRX_RX_FRAMER_CTL);
	writel(enable ? XPCSRX_FEC_CTL_ON : XPCSRX_FEC_CTL_OFF,
	       pon->epon_top + XPCSRX_RX_FEC_CTL);

	writel(rx_rst ? rx_rst : 1U, pon->epon_top + XPCSRX_RX_RST);
	writel(xif_ctl | XIF_CTL_PMCRXRSTN | XIF_CTL_SECRXRSTN,
	       pon->epon_top + XIF_CTL);

	writel(0x7fcfffffU, pon->epon_top + XPCSRX_RX_INT_STAT);
	writel(0x000000dfU, pon->epon_top + XIF_INT_STATUS);

	pon->mac.ds_fec_active = enable;

	/* IEEE 802.3av 10G/10G Sym: mirror DS RS-FEC(255,223) state onto 10G US */
	if (epon_is_10g_sym(pon))
		epon_xif_set_tx_fec(pon, enable);
}

static void epon_flush_llid_hw(struct bcm6856_pon_dev *pon, u8 llid_idx)
{
	u32 val = 0;
	u32 r_gnt = epn_reg_mid(pon, EPN_RESET_GNT_FIFO);
	u32 r_flush = epn_reg_dp(pon, EPN_L2S_FLUSH_CONFIG);

	if (!epon_subblock_ready(pon, EPON_RST_EPN_N) ||
	    llid_idx >= BCM6856_MAX_LLIDS)
		return;

	/* Reset per-LLID grant FIFO */
	val = readl(pon->epon_top + r_gnt);
	writel(val | BIT(llid_idx), pon->epon_top + r_gnt);
	udelay(2);
	writel(val & ~BIT(llid_idx), pon->epon_top + r_gnt);

	/* Flush L2 event FIFO cleanly */
	writel(EPN_L2S_FLUSH_EN | ((u32)llid_idx & 0x1fU),
	       pon->epon_top + r_flush);
	readl_poll_timeout_atomic(pon->epon_top + r_flush, val,
				  (val & EPN_L2S_FLUSH_DONE), 10, 1000);
	writel(0U, pon->epon_top + r_flush);
}

static void epon_write_llid_hw(struct bcm6856_pon_dev *pon, u8 llid_idx,
			       u16 llid_val, bool valid)
{
	u32 regval = valid ? (EPON_LLID_VALID_BIT | (u32)llid_val) : 0U;

	if (llid_idx >= BCM6856_MAX_LLIDS)
		return;

	if (epon_subblock_ready(pon, EPON_RST_LIF_N))
		writel(regval, pon->epon_top + lif_llid_reg_off(llid_idx));

	if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G &&
	    epon_subblock_ready(pon, epon_rst_xif_bit(pon)))
		writel(regval, pon->epon_top + xif_llid_reg_off(llid_idx));
}

static int epon_send_register_req(struct bcm6856_pon_dev *pon, u8 llid_idx,
				  u8 flags)
{
	u8 frame[MPCP_FRAME_MIN_LEN] = { 0 };
	u16 disc_info;

	if (!pon->laser_tx_allow || pon->mac.laser_inhibit_mask ||
	    pon->o7_emergency_stop)
		return -EPERM;

	memcpy(frame, epon_mpcp_dst_mac, 6);
	memcpy(frame + 6, pon->epon_mac, 6);
	put_unaligned_be16(0x8808U, frame + 12);
	put_unaligned_be16(MPCP_OPCODE_REGISTER_REQ, frame + 14);
	put_unaligned_be32(pon->mac.local_mpcp_tq, frame + 16);
	frame[20] = flags; /* 1=REGISTER, 2=DEREGISTER */
	frame[21] = 0x10U; /* pending_grants = 16 (matches stock bcmepon.ko) */
	/*
	 * IEEE 802.3av Table 77-1:
	 *   0x0022 = 10G/10G Symmetric (bit 1: 10G capable, bit 5: 10G attempt)
	 *   0x0011 = 10G/1G Asymmetric (bit 0: 1G capable, bit 4: 1G attempt)
	 *   0x0001 = 1G-EPON
	 */
	if (epon_is_10g_sym(pon))
		disc_info = 0x0022U;
	else if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G)
		disc_info = 0x0011U;
	else
		disc_info = 0x0001U;
	put_unaligned_be16(disc_info, frame + 22);
	frame[24] = 32U; /* laser_on_time (TQ) */
	frame[25] = 32U; /* laser_off_time (TQ) */

	pon->tx_mpcp++;
	return bcm6856_xrdp_pon_xmit_raw(frame, sizeof(frame),
					 llid_idx, llid_idx);
}

static int epon_send_register_ack(struct bcm6856_pon_dev *pon, u8 llid_idx,
				  u8 flags, u16 assigned_port, u16 sync_time)
{
	u8 frame[MPCP_FRAME_MIN_LEN] = { 0 };

	if (!pon->laser_tx_allow || pon->mac.laser_inhibit_mask ||
	    pon->o7_emergency_stop)
		return -EPERM;

	memcpy(frame, epon_mpcp_dst_mac, 6);
	memcpy(frame + 6, pon->epon_mac, 6);
	put_unaligned_be16(0x8808U, frame + 12);
	put_unaligned_be16(MPCP_OPCODE_REGISTER_ACK, frame + 14);
	put_unaligned_be32(pon->mac.local_mpcp_tq, frame + 16);
	frame[20] = flags;
	put_unaligned_be16(assigned_port, frame + 21);
	put_unaligned_be16(sync_time, frame + 23);

	pon->tx_mpcp++;
	return bcm6856_xrdp_pon_xmit_raw(frame, sizeof(frame),
					 llid_idx, llid_idx);
}

static bool epon_any_llid_registered(const struct bcm6856_pon_dev *pon)
{
	u32 i;

	for (i = 0; i < BCM6856_MAX_LLIDS; i++) {
		if (pon->mac.llid_registered[i])
			return true;
	}
	return false;
}

static int epon_epn_read_stat(struct bcm6856_pon_dev *pon, u8 sel, u16 addr,
			      u32 *out)
{
	u32 cmd = 0;
	u32 r_cmd = epn_reg_dp(pon, EPN_DATA_PORT_CMD);
	u32 r_addr = epn_reg_dp(pon, EPN_DATA_PORT_ADDR);
	u32 r_d0 = epn_reg_dp(pon, EPN_DATA_PORT_DATA0);
	int ret;

	if (!epon_subblock_ready(pon, EPON_RST_EPN_N))
		return -ENODEV;

	ret = readl_poll_timeout_atomic(pon->epon_top + r_cmd, cmd,
					!(cmd & EPN_DATA_PORT_BUSY), 5, 1000);
	if (ret)
		return ret;

	writel((u32)addr & 0x3fffU, pon->epon_top + r_addr);
	writel(EPN_DATA_PORT_BUSY | (((u32)sel & 0x1fU) << 4),
	       pon->epon_top + r_cmd);

	ret = readl_poll_timeout_atomic(pon->epon_top + r_cmd, cmd,
					!(cmd & EPN_DATA_PORT_BUSY), 5, 1000);
	if (ret)
		return ret;

	*out = readl(pon->epon_top + r_d0);
	return 0;
}

/* =========================================================================
 * 4. Initialization & Shutdown (10G-EPON Asym & 1G-EPON)
 * ========================================================================= */

static void epon_init_epn_mac(struct bcm6856_pon_dev *pon, bool is_10g,
			      bool is_10g_sym)
{
	u32 i, rst;
	u8 max_llids = pon->llid_count ?
		       min_t(u8, pon->llid_count, BCM6856_MAX_LLIDS) : 1U;

	rst = readl(pon->epon_top + EPON_TOP_RESET);
	rst |= EPON_RST_EPN_N | EPON_RST_NCO_N;
	writel(rst, pon->epon_top + EPON_TOP_RESET);
	msleep(20);

	writel(EPN_CTL0_INIT_EPON, pon->epon_top + EPN_CONTROL_0);
	writel(20000U, pon->epon_top + epn_reg_mid(pon, EPN_MAX_GNT_SIZE));
	writel(is_10g ? 10000U : 2000U,
	       pon->epon_top + epn_reg_mid(pon, EPN_MAX_FRAME_SIZE));
	writel(64U, pon->epon_top + epn_reg_mid(pon, EPN_TIME_STAMP_DIFF));
	writel(0xffffffffU,
	       pon->epon_top + epn_reg_mid(pon, EPN_MAIN_INT_STATUS));
	writel(1000U,
	       pon->epon_top + epn_reg_mid(pon, EPN_GNT_TIME_START_DELTA));
	writel(1023U, pon->epon_top + epn_reg_mid(pon, EPN_DN_RD_GNT_MARGIN));
	writel(0x00000002U,
	       pon->epon_top + epn_reg_mid(pon, EPN_DN_GNT_MISALIGN_THR));
	writel(300U,
	       pon->epon_top + epn_reg_mid(pon, EPN_DN_GNT_MISALIGN_PAUSE));
	writel(3816U, pon->epon_top + epn_reg_mid(pon, EPN_GNT_INTERVAL));
	writel(84U, pon->epon_top + epn_reg_mid(pon, EPN_REPORT_BYTE_LEN));
	writel(100U, pon->epon_top + epn_reg_mid(pon, EPN_MIN_GRANT_SETUP));
	writel(0x00000001U, pon->epon_top + epn_spare_ctl_off(pon));
	writel(EPN_CTL1_INIT_EPON | (is_10g_sym ? EPN_CTL1_FECRPTEN : 0U),
	       pon->epon_top + EPN_CONTROL_1);

	/*
	 * 1G US keeps FEC strictly OFF at cold boot (R-MAC-08); 10G/10G Sym
	 * enables IEEE 802.3av mandatory 10G US RS-FEC(255,223) accounting.
	 */
	writel(is_10g_sym ? EPN_FEC_IPG_10G_US_FEC : EPN_FEC_IPG_1G_US,
	       pon->epon_top + epn_fec_ipg_off(pon));
	writel(is_10g_sym ? 0xffffffffU : 0U,
	       pon->epon_top + epn_reg_mid(pon, EPN_ENABLE_US_FEC));
	writel(0U, pon->epon_top + epn_reg_mid(pon, EPN_AES_CFG_0));
	writel(0U, pon->epon_top + epn_aes_cfg_1_off(pon));
	writel(0U, pon->epon_top + epn_dn_disc_seed_off(pon));
	writel(0U, pon->epon_top + epn_dn_disc_inc_off(pon));

	/*
	 * Filter hardware Discovery GATEs by upstream rate (stock
	 * EponFilterDiscoveryGates): mask = ~val & 0xffff, match = val:
	 *   10G/10G Sym -> 0xffdf0020 (accept 10G US windows 0x002x only)
	 *   10G/1G Asym -> 0xffef0010 (accept 1G US windows 0x001x only)
	 *   1G-EPON     -> 0xffff0000 (accept all 1G Discovery GATEs)
	 */
	{
		u32 df_val = is_10g ? (is_10g_sym ? 0x0020U : 0x0010U) : 0x0000U;

		writel(((~df_val & 0xffffU) << 16) | df_val,
		       pon->epon_top + EPN_DISCOVERY_FILTER);
	}

	/* Default grant overhead for sync_tq=32, laser_on=32, laser_off=32 */
	epon_set_idle_overhead(pon, 32U, 32U, 32U, false);
	epon_set_idle_overhead(pon, 32U, 32U, 32U, true);

	/*
	 * Hold grant/L1/L2 FIFOs in reset and keep grants & upstream disabled
	 * while LIF/XIF/XPCSRX/XPCSTX initialize; bcm6856_pon_epon_init()
	 * releases them in stock PonMgrStartLinks order once all PCS blocks
	 * and BBH_TX_WAN are steady.
	 */
	writel(0U, pon->epon_top + EPN_ENABLE_GRANTS);
	writel(0U, pon->epon_top + epn_reg_mid(pon, EPN_ENABLE_UPSTREAM));
	writel(0xffffffffU,
	       pon->epon_top + epn_reg_mid(pon, EPN_RESET_GNT_FIFO));
	writel(0xffffffffU,
	       pon->epon_top + epn_reg_mid(pon, EPN_RESET_L1_ACCUM));
	writel(0xffffffffU,
	       pon->epon_top + epn_reg_mid(pon, EPN_RESET_L2_RPT_FIFO));
	writel(0U, pon->epon_top + EPN_DROP_DISC_GATES);
	writel(BIT(0), pon->epon_top + EPN_PASS_GATES);

	/*
	 * Program IEEE 802.3 MPCP destination multicast MAC (01:80:c2:00:00:01)
	 * into EPN_OLT_MAC_ADDR_LO/HI (exact stock OntmMpcpInit -> EponSetOltMac).
	 * EPN uses this register as the Ethernet DA of hardware-generated MPCP
	 * REPORT frames; overwriting it with the OLT's unicast SA causes OLTs
	 * to drop every REPORT and deregister at +1.0s!
	 */
	writel(0xc2000001U, pon->epon_top + epn_olt_mac_lo_off(pon));
	writel(0x00000180U, pon->epon_top + epn_olt_mac_hi_off(pon));

	/* Program ONU MAC address & default L2 queue mapping */
	for (i = 0; i < max_llids; i++) {
		u32 mac_off = epn_onu_mac_off(pon, (u8)i);
		u32 lo = ((u32)pon->epon_mac[2] << 24) |
			 ((u32)pon->epon_mac[3] << 16) |
			 ((u32)pon->epon_mac[4] << 8) |
			 (u32)pon->epon_mac[5];
		u32 hi = ((u32)pon->epon_mac[0] << 8) | (u32)pon->epon_mac[1];

		writel(lo, pon->epon_top + mac_off);
		writel(hi, pon->epon_top + mac_off + 4U);
		writel(i & 0x1fU,
		       pon->epon_top + epn_queue_llid_map_off(pon, (u8)i));
		writel(0x00004000U,
		       pon->epon_top + epn_burst_cap_off(pon, (u8)i));
		writel((((i * 64U + 63U) & 0xfffU) << 16) |
		       ((i * 64U) & 0xfffU),
		       pon->epon_top + epn_l2_que_cfg_off(pon, (u8)i));
	}
}

void bcm6856_pon_epon_sync_mac(struct bcm6856_pon_dev *pon)
{
	u32 i, lo, hi;
	u8 max_llids;

	if (!pon || !epon_subblock_ready(pon, EPON_RST_EPN_N))
		return;

	max_llids = pon->llid_count ?
		    min_t(u8, pon->llid_count, BCM6856_MAX_LLIDS) : 1U;
	lo = ((u32)pon->epon_mac[2] << 24) | ((u32)pon->epon_mac[3] << 16) |
	     ((u32)pon->epon_mac[4] << 8) | (u32)pon->epon_mac[5];
	hi = ((u32)pon->epon_mac[0] << 8) | (u32)pon->epon_mac[1];

	for (i = 0; i < max_llids; i++) {
		u32 mac_off = epn_onu_mac_off(pon, (u8)i);

		writel(lo, pon->epon_top + mac_off);
		writel(hi, pon->epon_top + mac_off + 4U);
	}
}

static void epon_init_lif(struct bcm6856_pon_dev *pon, bool is_10g_asym)
{
	u32 rst, ctl, i;

	/* Reset pulse on LIF */
	rst = readl(pon->epon_top + EPON_TOP_RESET);
	writel(rst & ~EPON_RST_LIF_N, pon->epon_top + EPON_TOP_RESET);
	msleep(20);
	writel(rst | EPON_RST_LIF_N, pon->epon_top + EPON_TOP_RESET);
	msleep(20);

	/*
	 * Configure LIF burst laser gating (CFLASEREN=1, CFTXLASERON=0) and
	 * LBE polarity. Optical output stays gated by WAN_TOP/GN28L97B until
	 * laser_inhibit_mask == 0.
	 */
	ctl = LIF_CTL_RXBITFLIP | LIF_CTL_PPSCLKRBC | LIF_CTL_LASEREN;
	if (!pon->lbe_active_low)
		ctl |= LIF_CTL_LASER_ACTHI;
	writel(ctl, pon->epon_top + LIF_PON_CONTROL);

	writel(0x00000206U, pon->epon_top + LIF_INTER_OP_CTL);

	/* R-MAC-08: 1G US FEC strictly OFF at cold boot (CFFECTXENABLE=0) */
	writel(LIF_FEC_TX_PER_LLID | (is_10g_asym ? 0U : LIF_FEC_RX_EN),
	       pon->epon_top + LIF_FEC_CONTROL);
	writel(0U, pon->epon_top + LIF_FEC_PER_LLID);

	if (!tewa_asym(pon)) {
		writel(32U, pon->epon_top + LIF_LASER_ON_DELTA);
		writel((32U << 16) | (32U | 0x80U),
		       pon->epon_top + LIF_LASER_OFF_IDLE);
		writel(36U, pon->epon_top + LIF_SEC_UP_MPCP_OFF);
	}

	/* Release security sub-block resets; never encrypt MPCP/OAM */
	writel(LIF_SEC_UPRSTN_PRE | LIF_SEC_DNRSTN_PRE |
	       LIF_SEC_DIS_MPCP_ENC | LIF_SEC_DIS_OAM_ENC | (6U << 4),
	       pon->epon_top + LIF_SEC_CONTROL);

	/* Release 1G TX path; enable LIF RX ONLY in 1G-EPON (TX-only in 10G/1G) */
	ctl |= LIF_CTL_TXRSTN_PRE | LIF_CTL_TXEN;
	if (!is_10g_asym)
		ctl |= LIF_CTL_RXRSTN_PRE | LIF_CTL_RXEN;
	writel(ctl, pon->epon_top + LIF_PON_CONTROL);

	/* Clear all 32 LIF LLIDs; install discovery LLID on slot 0 */
	for (i = 0; i < BCM6856_MAX_LLIDS; i++)
		writel(0U, pon->epon_top + lif_llid_reg_off((u8)i));

	writel(EPON_LLID_VALID_BIT |
	       (is_10g_asym ? EPON_LLID_DISC_10G : EPON_LLID_DISC_1G),
	       pon->epon_top + lif_llid_reg_off(0));
	writel(EPON_LLID_VALID_BIT | EPON_LLID_DISC_1G,
	       pon->epon_top + lif_llid_reg_off(31));

	writel(0x003fffffU, pon->epon_top + LIF_INT_STATUS);
}

static void epon_init_xif_xpcsrx(struct bcm6856_pon_dev *pon, bool is_10g_sym)
{
	u32 rst, val = 0, i;
	int ret;

	/* Release XIF reset (keep XPCSTX in reset for 10G/1G Asym!) */
	rst = readl(pon->epon_top + EPON_TOP_RESET);
	rst &= ~epon_rst_xpcstx_bit(pon);
	rst |= epon_rst_xif_bit(pon);
	writel(rst, pon->epon_top + EPON_TOP_RESET);
	msleep(20);

	writel(XIF_CTL_CRC8CHK | XIF_CTL_DTPORTRSTN, pon->epon_top + XIF_CTL);
	ret = readl_poll_timeout(pon->epon_top + XIF_CTL, val,
				 !(val & XIF_CTL_NOTRDY), 1000, 500000);
	if (ret)
		dev_warn(pon->dev, "epon_init: XIF ready poll timed out\n");

	/* Enable 10G XIF RX path (EPON mode, CFGENP2P=0, MPCP/OAM unencrypted) */
	writel(XIF_CTL_CRC8CHK | XIF_CTL_DTPORTRSTN |
	       XIF_CTL_PMCRXRSTN | XIF_CTL_SECRXRSTN |
	       XIF_CTL_DIS_TX_MPCP_ENC | XIF_CTL_DIS_TX_OAM_ENC,
	       pon->epon_top + XIF_CTL);
	writel(10000U, pon->epon_top + XIF_OVERSIZE_THRESH);
	writel(0x000000dfU, pon->epon_top + XIF_INT_STATUS);

	/* Clear XIF LLIDs & enable 10G/1G broadcast discovery LLIDs */
	for (i = 0; i < BCM6856_MAX_LLIDS; i++)
		writel(0U, pon->epon_top + xif_llid_reg_off((u8)i));
	writel(EPON_LLID_VALID_BIT | EPON_LLID_DISC_10G,
	       pon->epon_top + xif_llid_reg_off(0));
	writel(EPON_LLID_VALID_BIT | EPON_LLID_DISC_1G,
	       pon->epon_top + xif_llid_reg_off(31));

	/* Release XPCSRX reset and wait for Idle RAM initialization */
	rst = readl(pon->epon_top + EPON_TOP_RESET);
	writel(rst | epon_rst_xpcsrx_bit(pon), pon->epon_top + EPON_TOP_RESET);
	msleep(20);

	writel(1U, pon->epon_top + XPCSRX_RX_RST);
	ret = readl_poll_timeout(pon->epon_top + XPCSRX_RAM_ECC_INT_STAT, val,
				 (val & XPCSRX_IDLERAM_INIT_DONE),
				 1000, 500000);
	if (ret)
		dev_warn(pon->dev, "epon_init: XPCSRX Idle RAM init timeout\n");

	/* Bring up 10G TX PCS (XPCSTX) + XIF TX path ONLY for 10G/10G Sym */
	if (is_10g_sym) {
		u32 pcs_ctl, xif_ctl;

		rst = readl(pon->epon_top + EPON_TOP_RESET);
		writel(rst | epon_rst_xpcstx_bit(pon),
		       pon->epon_top + EPON_TOP_RESET);
		msleep(20);

		writel(XPCSTX_CTL_DTPORTRSTN,
		       pon->epon_top + XPCSTX_TX_CONTROL);
		ret = readl_poll_timeout(pon->epon_top + XPCSTX_TX_CONTROL,
					 val, !(val & XPCSTX_CTL_NOTRDY),
					 1000, 500000);
		if (ret)
			dev_warn(pon->dev,
				 "epon_init: XPCSTX ready poll timed out\n");

		/*
		 * Burst-gated 10G TX PCS (ENLSRALWAYS strictly 0!), matching
		 * stock XifInit + IEEE 802.3av 10G/10G US RS-FEC(255,223).
		 */
		pcs_ctl = XPCSTX_CTL_PCSTXRSTN | XPCSTX_CTL_DTPORTRSTN |
			  XPCSTX_CTL_ENTXFEC | XPCSTX_CTL_ENTXSCRB |
			  XPCSTX_CTL_ENTXOUT | XPCSTX_CTL_TRISTATEEN;
		if (!pon->lbe_active_low)
			pcs_ctl |= XPCSTX_CTL_LSRACTHI;
		writel(pcs_ctl, pon->epon_top + XPCSTX_TX_CONTROL);

		/* Pipeline=25, off_dly=0, on_dly=0 (stock XifInit) */
		writel((25U << 16) | (0U << 8) | 0U,
		       pon->epon_top + XPCSTX_TX_LASER_TIME);
		/* Enable XPCSTX passive burst telemetry monitor (monitors pre-invert active-high LBE) */
		writel(0x00000011U, pon->epon_top + XPCSTX_OFF + 0x04cU);
		writel(0xffffffffU, pon->epon_top + XPCSTX_TX_INT_STAT);

		/* Enable XIF 10G TX & US RS-FEC(255,223) + 10G/10G Discovery Info */
		writel(0x00000022U, pon->epon_top + XIF_DISCOVER_INFO);
		xif_ctl = readl(pon->epon_top + XIF_CTL);
		xif_ctl |= XIF_CTL_SECTXRSTN | XIF_CTL_PMCTXRSTN |
			   XIF_CTL_XPNTXRSTN | XIF_CTL_FECEN;
		writel(xif_ctl, pon->epon_top + XIF_CTL);

		epon_set_idle_overhead(pon, 32U, 32U, 32U, false);
		epon_set_idle_overhead(pon, 32U, 32U, 32U, true);
	}

	/* Start with IEEE 802.3av DS RS-FEC(255,223) ON (auto-toggles at 2s) */
	epon_xif_set_rx_fec(pon, true);
}

int bcm6856_pon_epon_init(struct bcm6856_pon_dev *pon,
			  enum bcm6856_pon_mode mode)
{
	bool is_10g, is_10g_sym;
	u32 i;
	int ret;

	if (!pon)
		return -EINVAL;

	if (mode != BCM6856_PON_MODE_EPON_D10G &&
	    mode != BCM6856_PON_MODE_EPON)
		return -EINVAL;

	if (!epon_top_clk_ready(pon)) {
		dev_warn(pon->dev, "epon_init: SerDes PLL/MAC clocks not ready\n");
		return -EAGAIN;
	}

	is_10g = (mode == BCM6856_PON_MODE_EPON_D10G);
	is_10g_sym = is_10g && pon_epon_10g_is_sym(pon);
	WRITE_ONCE(pon->mac.hw_mode, mode);
	WRITE_ONCE(pon->mac.mac_regs_safe, true);
	smp_wmb();

	/* Hold all EPON sub-blocks cleanly in reset before programming mux */
	writel(0U, pon->epon_top + EPON_TOP_INTERRUPT_MASK);
	writel(0U, pon->epon_top + EPON_TOP_RESET);
	writel(is_10g ? (EPON_TOP_CTL_10G_DS |
			 (is_10g_sym ? EPON_TOP_CTL_10G_US : 0U)) : 0U,
	       pon->epon_top + EPON_TOP_CONTROL);
	writel(0x000000fdU, pon->epon_top + EPON_TOP_INTERRUPT);

	/*
	 * Configure & soft-reset BBH_TX_WAN + DMA0 BEFORE releasing EPN from
	 * reset so the EPN <-> BBH_TX_WAN BI_FIFO handshake never desyncs!
	 */
	ret = bcm6856_xrdp_pon_configure(is_10g ?
					 BCM6856_XRDP_PON_EPON10G :
					 BCM6856_XRDP_PON_EPON1G, true);
	if (ret)
		dev_warn(pon->dev, "epon_init: xrdp_pon_configure err %d\n",
			 ret);

	bcm6856_xrdp_pon_cfg_flow(0, 0, 0, false, false, true);
	bcm6856_xrdp_pon_set_default_tx(0, 0);

	pon->mac.us_fec_active = is_10g_sym;
	pon->mac.epon_us_fec_mask = is_10g_sym ? 0xffffffffU : 0U;

	epon_init_epn_mac(pon, is_10g, is_10g_sym);
	if (!is_10g_sym)
		epon_init_lif(pon, is_10g);

	if (is_10g)
		epon_init_xif_xpcsrx(pon, is_10g_sym);

	if (is_10g_sym || tewa_asym(pon)) {
		epon_set_idle_overhead(pon, 32U, 32U, 32U, false);
		epon_set_idle_overhead(pon, 32U, 32U, 32U, true);
	}

	/*
	 * Release EPN L2/L1 queues, upstream, and grant scheduler ONLY after
	 * BBH_TX_WAN, DMA0, EPN, and LIF/XIF/XPCSRX/XPCSTX are all steady
	 * (exact stock PonMgrStartLinks + EponGrantClearReset + EponGrantEnable order).
	 */
	writel(0U, pon->epon_top + epn_reg_mid(pon, EPN_RESET_L2_RPT_FIFO));
	writel(0U, pon->epon_top + epn_reg_mid(pon, EPN_RESET_L1_ACCUM));
	writel(BIT(0), pon->epon_top + epn_reg_mid(pon, EPN_ENABLE_UPSTREAM));
	udelay(10);
	writel(0U, pon->epon_top + epn_reg_mid(pon, EPN_RESET_GNT_FIFO));
	writel(0xffffffffU,
	       pon->epon_top + epn_reg_mid(pon, EPN_MAIN_INT_STATUS));
	writel(BIT(0), pon->epon_top + EPN_ENABLE_GRANTS);

	for (i = 0; i < BCM6856_MAX_LLIDS; i++) {
		pon->mac.llid_val[i] = 0;
		WRITE_ONCE(pon->mac.llid_registered[i], false);
		pon->mac.llid_last_gate_jiffies[i] = jiffies;
	}

	g_epon_lif_ds_enc_mask = 0U;
	g_epon_lif_us_enc_mask = 0U;
	g_epon_xif_ds_enc_mask = 0U;
	g_epon_xif_us_enc_mask = 0U;
	pon->mac.ds_fec_active = is_10g;
	pon->mac.loopback_active = false;
	pon->mac.rx_frame_sync = false;
	pon->mac.epon_fec_poll_ticks = 0;
	pon->mac.epon_1g_disc_only_cnt = 0;
	pon->mac.mpcp_contention_streak = 0;
	pon->mac.mpcp_last_gate_jiffies = jiffies;
	pon->mac.sync_retries = 0;
	pon->mpcp_timeout_streak = 0;
	pon->onu_id = 0xffffU;
	g_epon_fec_toggle_jiffies = jiffies + msecs_to_jiffies(2000);

	pon->mac.hw_active = true;
	bcm6856_pon_set_state_locked(pon, PON_STATE_E1,
				     is_10g_sym ? "epon10g_sym_init" :
				     is_10g ? "epon10g_init" : "epon1g_init");
	return 0;
}

void bcm6856_pon_epon_stop(struct bcm6856_pon_dev *pon)
{
	u32 i;

	if (!pon)
		return;

	cancel_delayed_work(&pon->epon_disc_work);

	if (epon_regs_safe(pon)) {
		if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
			writel(0U, pon->epon_top + EPN_ENABLE_GRANTS);
			writel(0U, pon->epon_top +
			       epn_reg_mid(pon, EPN_ENABLE_UPSTREAM));
			writel(0U, pon->epon_top + EPN_PASS_GATES);
			for (i = 0; i < BCM6856_MAX_LLIDS; i++) {
				if (pon->mac.llid_registered[i] || i == 0U) {
					epon_flush_llid_hw(pon, (u8)i);
					bcm6856_xrdp_pon_flush_tcont((u8)i);
				}
			}
		}
		if (epon_subblock_ready(pon, EPON_RST_LIF_N)) {
			u32 ctl = readl(pon->epon_top + LIF_PON_CONTROL);

			ctl &= ~(LIF_CTL_LASEREN | LIF_CTL_TXLASERON |
				 LIF_CTL_TXEN | LIF_CTL_RXEN);
			writel(ctl, pon->epon_top + LIF_PON_CONTROL);
		}
		if (epon_subblock_ready(pon, epon_rst_xpcstx_bit(pon))) {
			u32 pcs = readl(pon->epon_top + XPCSTX_TX_CONTROL);

			pcs &= ~(XPCSTX_CTL_ENTXOUT | XPCSTX_CTL_ENLSRALWAYS);
			writel(pcs, pon->epon_top + XPCSTX_TX_CONTROL);
		}
		writel(0U, pon->epon_top + EPON_TOP_INTERRUPT_MASK);
		writel(0U, pon->epon_top + EPON_TOP_RESET);
	}

	for (i = 0; i < BCM6856_MAX_LLIDS; i++) {
		WRITE_ONCE(pon->mac.llid_registered[i], false);
		pon->mac.llid_val[i] = 0;
	}

	g_epon_lif_ds_enc_mask = 0U;
	g_epon_lif_us_enc_mask = 0U;
	g_epon_xif_ds_enc_mask = 0U;
	g_epon_xif_us_enc_mask = 0U;

	WRITE_ONCE(pon->mac.mac_regs_safe, false);
	pon->mac.hw_active = false;
	pon->mac.rx_frame_sync = false;
	pon->mac.loopback_active = false;
	pon->tdma_ready = false;
	smp_wmb();

	bcm6856_xrdp_pon_configure(BCM6856_XRDP_PON_NONE, false);
}

/* =========================================================================
 * 5. Hybrid MPCP & OAM Frame Handling (0x8808 / 0x8809)
 * ========================================================================= */

static void epon_soft_reset_llid_locked(struct bcm6856_pon_dev *pon,
					u8 llid_idx, const char *reason)
{
	u32 val;
	u16 disc_llid = (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G) ?
			EPON_LLID_DISC_10G : EPON_LLID_DISC_1G;

	if (llid_idx >= BCM6856_MAX_LLIDS)
		return;

	cancel_delayed_work(&pon->epon_disc_work);

	if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
		u32 r_up = epn_reg_mid(pon, EPN_ENABLE_UPSTREAM);

		val = readl(pon->epon_top + EPN_ENABLE_GRANTS);
		writel(val & ~BIT(llid_idx), pon->epon_top + EPN_ENABLE_GRANTS);
		val = readl(pon->epon_top + r_up);
		writel(val & ~BIT(llid_idx), pon->epon_top + r_up);
		epon_flush_llid_hw(pon, llid_idx);
	}
	bcm6856_xrdp_pon_flush_tcont(llid_idx);

	/* Clear LLID valid bit & enforce >= 2 us UNREG->REGING hardware gap */
	epon_write_llid_hw(pon, llid_idx, 0, false);
	udelay(5);

	/* Re-arm discovery LLID on link 0 & PASS_GATES without bouncing pon0 */
	if (llid_idx == 0U)
		epon_write_llid_hw(pon, 0, disc_llid, true);

	if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
		u32 r_up = epn_reg_mid(pon, EPN_ENABLE_UPSTREAM);

		val = readl(pon->epon_top + EPN_PASS_GATES);
		writel(val | BIT(llid_idx), pon->epon_top + EPN_PASS_GATES);
		if (llid_idx == 0U) {
			val = readl(pon->epon_top + EPN_ENABLE_GRANTS);
			writel(val | BIT(0), pon->epon_top + EPN_ENABLE_GRANTS);
			val = readl(pon->epon_top + r_up);
			writel(val | BIT(0), pon->epon_top + r_up);
		}
	}

	WRITE_ONCE(pon->mac.llid_registered[llid_idx], false);
	pon->mac.llid_val[llid_idx] = 0;
	pon->mac.llid_epoch[llid_idx]++;
	pon->mpcp_dereg_cnt++;

	if (!epon_any_llid_registered(pon)) {
		pon->link_up = false;
		pon->service_ready = false;
		pon->onu_id = 0xffffU;
		bcm6856_pon_apply_carrier_locked(pon, false, 0);
		bcm6856_pon_set_state_locked(pon, PON_STATE_E1, reason);
	}
}

/* Both the RX worker and the delayed worker hold pon->lock. */
static void epon_queue_discovery_locked(struct bcm6856_pon_dev *pon)
{
	u8 llid_idx = pon->epon_disc_llid_idx;
	u32 gate_off, l1s, l2e;
	u16 g_len = pon->epon_disc_g_len;
	u16 sync_t = pon->epon_disc_sync_t ?: 32U;
	bool asym = tewa_asym(pon);

	if (pon->stopping || !epon_regs_safe(pon) || !pon->mac.hw_active ||
	    pon->bob.los || pon->o7_emergency_stop ||
	    !pon->laser_tx_allow || pon->mac.laser_inhibit_mask)
		return;
	if (llid_idx >= BCM6856_MAX_LLIDS || pon->mac.llid_registered[llid_idx])
		return;
	if (!epon_subblock_ready(pon, EPON_RST_EPN_N))
		return;

	/* Never overwrite the seed or stack another PD behind an unsent request. */
	l2e = readl(pon->epon_top + epn_l2s_que_empty_off(pon));
	l1s = readl(pon->epon_top + epn_l1s_que_empty_off(pon));
	if (!(l2e & BIT(llid_idx)) || !(l1s & BIT(llid_idx))) {
		return;
	}

	if (pon->mac.mpcp_contention_streak >= 3U) {
		u32 shift = min_t(u32, pon->mac.mpcp_contention_streak - 2U, 3U);

		if (get_random_u32() & (BIT(shift) - 1U))
			return;
	}

	if (asym) {
		u32 slot_tq = 42U + sync_t + 66U;
		u32 slots = g_len / slot_tq;

		if (!slots || !epon_subblock_ready(pon, epon_rst_xif_bit(pon) | EPON_RST_LIF_N))
			return;
		gate_off = ((get_random_u32() % slots) * slot_tq) & 0x0fffU;
		pon->mac.local_mpcp_tq = readl(pon->epon_top + XIF_MPCP_TIME);
	} else {
		u32 slot_tq = (epon_is_10g_sym(pon) ? 13U : 42U) + sync_t + 66U;
		u32 ovr = 32U + sync_t + 32U + (epon_is_10g_sym(pon) ? 2U : 0U);
		u32 avail = (g_len > ovr + 42U) ? (g_len - ovr - 42U) : 0U;
		u32 max_off = min_t(u32, avail, 256U);
		u32 n_slots = (slot_tq && max_off >= slot_tq) ? (max_off / slot_tq) : 1U;
		gate_off = (pon->mac.mpcp_contention_streak < 2U) ? 0U :
			   (((get_random_u32() % n_slots) * slot_tq) & 0x0fffU);
	}

	writel(gate_off, pon->epon_top + epn_dn_disc_seed_off(pon));
	if (epon_send_register_req(pon, llid_idx, 1U))
		return;
	pon->mac.mpcp_contention_streak++;
	if (pon->state == PON_STATE_E1)
		bcm6856_pon_set_state_locked(pon, PON_STATE_E2, "mpcp_discovery_req");
}

void bcm6856_pon_epon_disc_work_fn(struct work_struct *work)
{
	struct bcm6856_pon_dev *pon =
		container_of(work, struct bcm6856_pon_dev, epon_disc_work.work);

	mutex_lock(&pon->lock);
	epon_queue_discovery_locked(pon);
	mutex_unlock(&pon->lock);
}

void bcm6856_pon_epon_rx_frame(struct bcm6856_pon_dev *pon,
			       const u8 *data, u32 len, u8 llid_idx,
			       u16 ethertype)
{
	if (!pon || !data || len < 14U)
		return;

	if (llid_idx >= BCM6856_MAX_LLIDS)
		llid_idx = 0U;

	/* --- IEEE 802.3ah / CTC OAM (0x8809) --- */
	if (ethertype == 0x8809U) {
		/*
		 * First-frame MPCP race fix (R-OAM-01): if an OAM PDU arrives
		 * before polling observed HW registration, check HW LLID table
		 * and refresh registration immediately so OAM is never dropped!
		 */
		if (!pon->mac.llid_registered[llid_idx] &&
		    epon_regs_safe(pon)) {
			u32 raw = 0;
			u16 hw_llid;

			if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G &&
			    epon_subblock_ready(pon, epon_rst_xif_bit(pon)))
				raw = readl(pon->epon_top +
					    xif_llid_reg_off(llid_idx));
			else if (epon_subblock_ready(pon, EPON_RST_LIF_N))
				raw = readl(pon->epon_top +
					    lif_llid_reg_off(llid_idx));

			hw_llid = (u16)(raw & 0xffffU);
			if ((raw & EPON_LLID_VALID_BIT) &&
			    hw_llid != EPON_LLID_DISC_10G &&
			    hw_llid != EPON_LLID_DISC_1G) {
				pon->mac.llid_val[llid_idx] = hw_llid;
				WRITE_ONCE(pon->mac.llid_registered[llid_idx], true);
				pon->mac.llid_epoch[llid_idx]++;
				pon->mac.mpcp_last_gate_jiffies = jiffies;
				pon->onu_id = hw_llid;
				pon->link_up = true;
				bcm6856_pon_set_state_locked(pon, PON_STATE_E3,
							     "oam_rx_sync_reg");
			}
		}

		bcm6856_pon_push_oam_rx(pon, data, len, llid_idx);
		return;
	}

	/* --- IEEE 802.3 MPCP (0x8808) --- */
	if (ethertype != 0x8808U || len < 22U)
		return;

	pon->rx_mpcp++;

	switch (get_unaligned_be16(data + 14)) {
	case MPCP_OPCODE_GATE: {
		u8 flags = data[20];
		u16 sync_t = (len >= 29U) ? get_unaligned_be16(data + 27) : 32U;
		u16 disc_info = (len >= 31U) ? get_unaligned_be16(data + 29) : 0U;
		bool rate_match;

		/*
		 * Match OLT Discovery Window upstream rate (IEEE 802.3av):
		 *   - 10G/10G Sym: reply ONLY to 10G US windows (bit 5 = 0x0020)
		 *   - 10G/1G Asym: reply ONLY to 1G US windows (0 or bit 4 = 0x0010)
		 *   - 1G-EPON:     reply to all 1G Discovery GATEs
		 */
		if (epon_is_10g_sym(pon))
			rate_match = !!(disc_info & 0x0020U);
		else if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G)
			rate_match = (disc_info == 0U) || !!(disc_info & 0x0010U);
		else
			rate_match = true;

		if ((flags & MPCP_GATE_FLAG_DISCOVERY) &&
		    !pon->mac.llid_registered[llid_idx] &&
		    !pon->bob.los && !pon->o7_emergency_stop) {
			pon->tdma_ready = true;
			bcm6856_pon_sync_laser_gate_locked(pon);

			if (rate_match) {
				u16 g_len = (len >= 27U) ?
					get_unaligned_be16(data + 25) : 0U;

				pon->mac.epon_1g_disc_only_cnt = 0;
				if (tewa_asym(pon) && (len < 29U || g_len < 108U + sync_t))
					break;
				if (epon_is_10g_sym(pon) || tewa_asym(pon))
					epon_set_idle_overhead(pon, sync_t, 32U, 32U, false);
				pon->epon_disc_llid_idx = llid_idx;
				pon->epon_disc_g_len = g_len;
				pon->epon_disc_sync_t = sync_t;
				if (tewa_asym(pon))
					epon_queue_discovery_locked(pon);
				else if (!READ_ONCE(pon->stopping))
					mod_delayed_work(system_wq,
							 &pon->epon_disc_work,
							 msecs_to_jiffies(50));
			} else if (epon_is_10g_sym(pon) &&
				   !epon_any_llid_registered(pon) &&
				   (disc_info == 0U || (disc_info & 0x0010U))) {
				/*
				 * 10G/10G symmetric optic plugged into a 10G/1G
				 * asymmetric 10G-EPON OLT: after 5 1G-US-only
				 * Discovery GATEs with zero 10G-US windows,
				 * automatically fall back to 10G/1G Asym (LIF TX).
				 */
				pon->mac.epon_1g_disc_only_cnt++;
				if (pon->mac.epon_1g_disc_only_cnt >= 5U) {
					pon->mac.epon_1g_disc_only_cnt = 0;
					pon->mac.epon_force_asym = true;
					bcm6856_pon_request_auto_mode_switch_locked(
						pon, BCM6856_PON_MODE_EPON_D10G,
						"epon_10g_sym_to_asym_fallback");
				}
			}
		}
		break;
	}

	case MPCP_OPCODE_REGISTER: {
		u16 assigned_port, sync_time;
		u8 reg_flags, echo_pg, echo_on, echo_off;

		if (len < 25U)
			break;
		if (!ether_addr_equal_unaligned(data, pon->epon_mac) &&
		    !is_broadcast_ether_addr(data))
			break;

		assigned_port = get_unaligned_be16(data + 20);
		reg_flags = data[22];
		sync_time = get_unaligned_be16(data + 23);
		echo_pg = (len >= 26U) ? data[25] : 0U;
		echo_on = (len >= 28U) ? data[26] : 32U;
		echo_off = (len >= 28U) ? data[27] : 32U;

		dev_info(pon->dev,
			 "EPON RX MPCP REGISTER: llid[%u] assigned=0x%04x flags=%u sync=%u pg=%u on=%u off=%u\n",
			 llid_idx, assigned_port, reg_flags, sync_time,
			 echo_pg, echo_on, echo_off);

		if (reg_flags == MPCP_REG_FLAG_REREG ||
		    reg_flags == MPCP_REG_FLAG_ASSIGN) {
			u32 speed_mbps =
				(pon->mac.hw_mode ==
				 BCM6856_PON_MODE_EPON_D10G) ? 10000U : 1000U;

			cancel_delayed_work(&pon->epon_disc_work);
			if (epon_is_10g_sym(pon))
				epon_set_idle_overhead(pon, sync_time,
						       echo_on, echo_off, true);

			/*
			 * Match stock HandleMpcp + PonMgrCreateLink:
			 * disallow SW gate pass, cleanly drain discovery grant
			 * FIFO, switch LLID from discovery -> assigned_port,
			 * then re-enable upstream & grants before REGISTER_ACK.
			 */
			if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
				u32 r_up = epn_reg_mid(pon, EPN_ENABLE_UPSTREAM);
				u32 r_gnt = epn_reg_mid(pon, EPN_RESET_GNT_FIFO);
				u32 val;

				val = readl(pon->epon_top + EPN_PASS_GATES);
				writel(val & ~BIT(llid_idx),
				       pon->epon_top + EPN_PASS_GATES);
				val = readl(pon->epon_top + EPN_ENABLE_GRANTS);
				writel(val & ~BIT(llid_idx),
				       pon->epon_top + EPN_ENABLE_GRANTS);
				val = readl(pon->epon_top + r_gnt);
				writel(val | BIT(llid_idx),
				       pon->epon_top + r_gnt);
				udelay(2);

				epon_write_llid_hw(pon, llid_idx, 0, false);
				udelay(2);
				epon_write_llid_hw(pon, llid_idx,
						   assigned_port, true);

				val = readl(pon->epon_top + r_up);
				writel(val | BIT(llid_idx),
				       pon->epon_top + r_up);
				val = readl(pon->epon_top + r_gnt);
				writel(val & ~BIT(llid_idx),
				       pon->epon_top + r_gnt);
				writel(0xffffffffU,
				       pon->epon_top +
				       epn_reg_mid(pon, EPN_MAIN_INT_STATUS));
				val = readl(pon->epon_top + EPN_ENABLE_GRANTS);
				writel(val | BIT(llid_idx),
				       pon->epon_top + EPN_ENABLE_GRANTS);
			} else {
				epon_write_llid_hw(pon, llid_idx,
						   assigned_port, true);
			}

			pon->tdma_ready = true;
			bcm6856_pon_sync_laser_gate_locked(pon);
			if (epon_send_register_ack(pon, llid_idx, 1U,
						   assigned_port,
						   sync_time) != 0) {
				epon_soft_reset_llid_locked(
					pon, llid_idx, "mpcp_reg_ack_failed");
				break;
			}

			pon->mac.llid_val[llid_idx] = assigned_port;
			WRITE_ONCE(pon->mac.llid_registered[llid_idx], true);
			pon->mac.llid_epoch[llid_idx]++;
			pon->mac.llid_last_gate_jiffies[llid_idx] = jiffies;
			pon->mac.mpcp_contention_streak = 0;
			pon->mac.mpcp_last_gate_jiffies = jiffies;
			pon->mpcp_timeout_streak = 0;
			if (llid_idx == 0U || pon->onu_id == 0xffffU)
				pon->onu_id = assigned_port;
			pon->link_up = true;

			bcm6856_xrdp_pon_cfg_flow(llid_idx, 0, llid_idx,
						  false, false, true);
			bcm6856_pon_log_event(pon, "mpcp", pon->state,
					      PON_STATE_E3,
					      "mpcp registered llid[%u]=0x%04x epoch=%llu",
					      llid_idx, assigned_port,
					      pon->mac.llid_epoch[llid_idx]);
			bcm6856_pon_set_state_locked(pon, PON_STATE_E3,
						     "mpcp_register");
			bcm6856_pon_apply_carrier_locked(pon, true, speed_mbps);

			/*
			 * Multi-LLID sequential discovery: when llid_count > 1,
			 * arm the next unregistered slot with discovery LLID so
			 * additional LLIDs register cleanly without duplicate match.
			 */
			{
				u8 max_llids = pon->llid_count ?
					min_t(u8, pon->llid_count, BCM6856_MAX_LLIDS) : 1U;
				u8 next_idx = (u8)(llid_idx + 1U);

				if (next_idx < max_llids &&
				    !pon->mac.llid_registered[next_idx]) {
					u16 disc_llid =
						(pon->mac.hw_mode ==
						 BCM6856_PON_MODE_EPON_D10G) ?
						EPON_LLID_DISC_10G :
						EPON_LLID_DISC_1G;

					epon_write_llid_hw(pon, next_idx,
							   disc_llid, true);
					if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
						u32 r_up = epn_reg_mid(pon, EPN_ENABLE_UPSTREAM);
						u32 v;

						v = readl(pon->epon_top + EPN_PASS_GATES);
						writel(v | BIT(next_idx),
						       pon->epon_top + EPN_PASS_GATES);
						v = readl(pon->epon_top + EPN_ENABLE_GRANTS);
						writel(v | BIT(next_idx),
						       pon->epon_top + EPN_ENABLE_GRANTS);
						v = readl(pon->epon_top + r_up);
						writel(v | BIT(next_idx),
						       pon->epon_top + r_up);
					}
				}
			}
		} else if (reg_flags == MPCP_REG_FLAG_DEREG ||
			   reg_flags == MPCP_REG_FLAG_NACK) {
			bcm6856_pon_log_event(pon, "mpcp", pon->state,
					      PON_STATE_E1,
					      "mpcp %s llid[%u]",
					      (reg_flags == MPCP_REG_FLAG_DEREG) ?
					      "deregister" : "nack",
					      llid_idx);
			epon_soft_reset_llid_locked(pon, llid_idx,
						    (reg_flags ==
						     MPCP_REG_FLAG_DEREG) ?
						    "mpcp_deregister" :
						    "mpcp_nack");
		}
		break;
	}

	default:
		break;
	}
}

/* =========================================================================
 * 6. Periodic Poll, 2s 10G RS-FEC Auto-Toggle, Counters & Deregister
 * ========================================================================= */

void bcm6856_pon_epon_read_counters(struct bcm6856_pon_dev *pon)
{
	u32 val, f0, f1, f2;

	if (!pon || !epon_regs_safe(pon))
		return;

	/* EPN Per-LLID Indirect Data Port counters (CLRONRD=1: accumulate!) */
	if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
		/* RX (DPORTSELECT = 0, link 0: addr = 0..20) */
		if (!epon_epn_read_stat(pon, 0, 0, &val))
			pon->mac.xgem_rx_bytes += val;
		if (!epon_epn_read_stat(pon, 0, 1, &val))
			pon->mac.epon_rx_crc_err += val;
		if (!epon_epn_read_stat(pon, 0, 3, &val))
			pon->mac.epon_mpcp_gates += val;
		f0 = f1 = f2 = 0;
		epon_epn_read_stat(pon, 0, 15, &f0);
		epon_epn_read_stat(pon, 0, 16, &f1);
		epon_epn_read_stat(pon, 0, 17, &f2);
		pon->mac.epon_rx_frames += (u64)f0 + f1 + f2;

		/* TX (DPORTSELECT = 1, link 0: addr = 0..16) */
		if (!epon_epn_read_stat(pon, 1, 0, &val))
			pon->mac.xgem_tx_bytes += val;
		if (!epon_epn_read_stat(pon, 1, 2, &val))
			pon->mac.epon_mpcp_reports += val;
		f0 = f1 = f2 = 0;
		epon_epn_read_stat(pon, 1, 14, &f0);
		epon_epn_read_stat(pon, 1, 15, &f1);
		epon_epn_read_stat(pon, 1, 16, &f2);
		pon->mac.epon_tx_frames += (u64)f0 + f1 + f2;
	}

	/* 10G XPCSRX RS-FEC(255,223) & 64b/66b counters */
	if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G &&
	    epon_subblock_ready(pon, epon_rst_xpcsrx_bit(pon))) {
		/* Read LOWER first to latch 40-bit UPPER atomically */
		u32 lo = readl(pon->epon_top + XPCSRX_FEC_COR_LOWER);
		u32 hi = readl(pon->epon_top + XPCSRX_FEC_COR_UPPER) & 0xffU;

		pon->mac.fec_corr_cw += ((u64)hi << 32) | lo;
		pon->mac.fec_uncorr_cw +=
			readl(pon->epon_top + XPCSRX_FEC_CW_FAIL_CNT);
		pon->mac.bip_errors +=
			readl(pon->epon_top + XPCSRX_64B66B_FAIL_CNT);
	} else if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON &&
		   epon_subblock_ready(pon, EPON_RST_LIF_N)) {
		pon->mac.fec_corr_cw +=
			readl(pon->epon_top + LIF_RX_AGG_COR_BLKS);
		pon->mac.fec_uncorr_cw +=
			readl(pon->epon_top + LIF_RX_AGG_UNCOR_BLKS);
		pon->mac.fec_corr_bytes +=
			readl(pon->epon_top + LIF_RX_AGG_ERR_BYTES);
		pon->mac.bip_errors +=
			readl(pon->epon_top + LIF_RX_LINE_CODE_ERR);
	}

	bcm6856_xrdp_pon_get_stats(&pon->mac.bbh_rx_in, &pon->mac.bbh_rx_err,
				   &pon->mac.bbh_tx_pkt, &pon->mac.bbh_tx_drop);
}

void bcm6856_pon_epon_poll(struct bcm6856_pon_dev *pon)
{
	bool pcs_locked = false;
	bool mpcp_not_in_sync = false;
	u64 prev_gates;

	if (!pon || !epon_regs_safe(pon))
		return;

	prev_gates = pon->mac.epon_mpcp_gates;

	if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G) {
		if (epon_subblock_ready(pon, epon_rst_xpcsrx_bit(pon))) {
			u32 ist = readl(pon->epon_top + XPCSRX_RX_INT_STAT);
			u32 sts = readl(pon->epon_top + XPCSRX_RX_STATUS);

			if (ist & XPCSRX_INT_CWLOSS) {
				writel(XPCSRX_INT_CWLOSS,
				       pon->epon_top + XPCSRX_RX_INT_STAT);
				pcs_locked = false;
			} else {
				pcs_locked = !!(sts & XPCSRX_STS_CWLOCK);
			}
		}
		if (epon_subblock_ready(pon, epon_rst_xif_bit(pon)))
			pon->mac.local_mpcp_tq =
				readl(pon->epon_top + XIF_MPCP_TIME);

		/*
		 * 2-second 10G RX RS-FEC(255,223) auto-toggle when optical
		 * signal is present (!los) but 64b/66b lock is missing.
		 */
		if (!pon->bob.los && !pcs_locked) {
			if (pon->mac.epon_fec_poll_ticks == 0)
				g_epon_fec_toggle_jiffies =
					jiffies + msecs_to_jiffies(2000);
			pon->mac.epon_fec_poll_ticks++;
			if (time_after_eq(jiffies, g_epon_fec_toggle_jiffies)) {
				bool next_fec = !pon->mac.ds_fec_active;

				epon_xif_set_rx_fec(pon, next_fec);
				pon->mac.epon_fec_poll_ticks = 0;
				g_epon_fec_toggle_jiffies =
					jiffies + msecs_to_jiffies(2000);
				bcm6856_pon_log_event(
					pon, "epon", pon->state, pon->state,
					"10g rx rs-fec auto-toggle -> %s",
					next_fec ? "ON" : "OFF");
			}
		} else {
			pon->mac.epon_fec_poll_ticks = 0;
		}
	} else if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON) {
		if (epon_subblock_ready(pon, EPON_RST_LIF_N)) {
			u32 ist = readl(pon->epon_top + LIF_INT_STATUS);

			writel(LIF_INT_RX_OOS, pon->epon_top + LIF_INT_STATUS);
			pcs_locked = !(ist & LIF_INT_RX_OOS);
			pon->mac.local_mpcp_tq =
				readl(pon->epon_top + LIF_MPCP_TIME);
		}
	}

	if (pon->bob.los)
		pcs_locked = false;

	pon->mac.rx_frame_sync = pcs_locked;
	pon->lof = !pcs_locked;

	if (pon->bob.los || pcs_locked)
		pon->mac.sync_retries = 0;
	else
		pon->mac.sync_retries++;

	bcm6856_pon_epon_read_counters(pon);

	/* Check EPN MPCP sync & grant watchdogs (IEEE 802.3 1000 ms timeout) */
	if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
		u32 r_mist = epn_reg_mid(pon, EPN_MAIN_INT_STATUS);
		u32 r_gpres = epn_reg_mid(pon, EPN_GNT_PRES_INT_STATUS);
		u32 r_gmiss = epn_reg_mid(pon, EPN_GNT_MISS_INT_STATUS);
		u32 mist = readl(pon->epon_top + r_mist);
		u32 gpres = readl(pon->epon_top + r_gpres);
		u32 gmiss = readl(pon->epon_top + r_gmiss);

		if (gpres)
			writel(gpres, pon->epon_top + r_gpres);
		if (gmiss)
			writel(gmiss, pon->epon_top + r_gmiss);

		/* Only W1C NOT_IN_SYNC; NEVER clear EPN_INT_IN_SYNC on idle polls */
		if (mist & EPN_INT_NOT_IN_SYNC) {
			writel(EPN_INT_NOT_IN_SYNC, pon->epon_top + r_mist);
			mpcp_not_in_sync = true;
		}

		if (epon_any_llid_registered(pon)) {
			u8 max_llids = pon->llid_count ?
				min_t(u8, pon->llid_count, BCM6856_MAX_LLIDS) : 1U;
			u8 idx;

			for (idx = 0; idx < max_llids; idx++) {
				bool gate_seen;

				if (!pon->mac.llid_registered[idx])
					continue;
				gate_seen = !!(gpres & BIT(idx)) ||
					    (idx == 0U &&
					     pon->mac.epon_mpcp_gates != prev_gates);

				if (pcs_locked && !mpcp_not_in_sync && gate_seen) {
					pon->mac.llid_last_gate_jiffies[idx] = jiffies;
					if (idx == 0U) {
						pon->mac.mpcp_last_gate_jiffies = jiffies;
						pon->mpcp_timeout_streak = 0;
					}
				} else if (time_after_eq(jiffies,
							 pon->mac.llid_last_gate_jiffies[idx] +
							 msecs_to_jiffies(1000))) {
					pon->mpcp_timeout_streak++;
					bcm6856_pon_epon_deregister(pon, idx, 0,
								    false);
				}
			}
		} else if (pon->state == PON_STATE_E2 &&
			   pon->mac.mpcp_contention_streak >= 30U) {
			pon->mac.mpcp_contention_streak = 0;
			epon_soft_reset_llid_locked(pon, 0,
						    "mpcp_contention_30");
		}
	}
}

int bcm6856_pon_epon_deregister(struct bcm6856_pon_dev *pon, u8 llid_idx,
				u64 expected_epoch, bool check_epoch)
{
	if (!pon || llid_idx >= BCM6856_MAX_LLIDS)
		return -EINVAL;

	if (check_epoch && pon->mac.llid_epoch[llid_idx] != expected_epoch)
		return -ESTALE;

	if (pon->mac.llid_registered[llid_idx])
		(void)epon_send_register_req(pon, llid_idx,
					     MPCP_REG_FLAG_DEREG);

	epon_soft_reset_llid_locked(pon, llid_idx, "epon_deregister");
	return 0;
}

/* =========================================================================
 * 7. Hardware Encryption Engine (AES-128 / Triple Churning / 802.1AE)
 * ========================================================================= */

static int epon_lif_write_key(struct bcm6856_pon_dev *pon, u8 llid_idx,
			      u8 key_idx, u8 mode, const u8 key[16],
			      bool upstream)
{
	u32 sec, cmd = 0, w, ram_sel, addr;
	u32 words[8] = { 0 };
	int ret;

	if (!epon_subblock_ready(pon, EPON_RST_LIF_N))
		return -ENODEV;

	if (mode == 0U) {
		/*
		 * P0-2 / P2-1: Clear per-LLID key slot(s) (DATA[0..7]=0) first.
		 * Only turn off global LIF_SEC_ENDN/ENUP when no other LLID
		 * remains encrypted in this direction (preserving the other
		 * direction's enable/scheme bits — P0-4).
		 */
		ram_sel = upstream ? 3U : 1U;
		for (w = 0; w < (upstream ? 1U : 2U); w++) {
			ret = readl_poll_timeout_atomic(
				pon->epon_top + LIF_DATA_PORT_CMD, cmd,
				!(cmd & BIT(31)), 5, 1000);
			if (ret)
				return ret;

			for (addr = 0; addr < 8U; addr++)
				writel(0U,
				       pon->epon_top + LIF_DATA_PORT_DATA(addr));

			addr = upstream ? (u32)llid_idx :
					  (((u32)llid_idx << 1) | w);
			writel((ram_sel << 24) | (1U << 16) | addr,
			       pon->epon_top + LIF_DATA_PORT_CMD);
			ret = readl_poll_timeout_atomic(
				pon->epon_top + LIF_DATA_PORT_CMD, cmd,
				!(cmd & BIT(31)), 5, 1000);
			if (ret)
				return ret;
		}

		if (upstream) {
			g_epon_lif_us_enc_mask &= ~BIT(llid_idx);
			if (!g_epon_lif_us_enc_mask) {
				sec = readl(pon->epon_top + LIF_SEC_CONTROL);
				sec &= ~(LIF_SEC_ENUP | GENMASK(8, 7));
				sec |= LIF_SEC_UPRSTN_PRE | LIF_SEC_DNRSTN_PRE |
				       LIF_SEC_DIS_MPCP_ENC |
				       LIF_SEC_DIS_OAM_ENC;
				writel(sec, pon->epon_top + LIF_SEC_CONTROL);
			}
		} else {
			g_epon_lif_ds_enc_mask &= ~BIT(llid_idx);
			if (!g_epon_lif_ds_enc_mask) {
				sec = readl(pon->epon_top + LIF_SEC_CONTROL);
				sec &= ~(LIF_SEC_ENDN | GENMASK(6, 4) |
					 LIF_SEC_TRIPLE_CHURN);
				sec |= LIF_SEC_UPRSTN_PRE | LIF_SEC_DNRSTN_PRE |
				       LIF_SEC_DIS_MPCP_ENC |
				       LIF_SEC_DIS_OAM_ENC | (6U << 4);
				writel(sec, pon->epon_top + LIF_SEC_CONTROL);
			}
		}
		return 0;
	}

	/*
	 * P0-4: Modify ONLY the target direction's enable & scheme fields in
	 * LIF_SEC_CONTROL, preserving the opposite direction's bits:
	 *   DS [6:4] SECDNENCRYPTSCHEME: 0=AES, 4=Alt AES, 3=Churn, 5=802.1AE
	 *   US [8:7] SECUPENCRYPTSCHEME: 0=AES, 3=802.1AE (stock .rodata+0x23d30)
	 */
	sec = readl(pon->epon_top + LIF_SEC_CONTROL);
	sec |= LIF_SEC_UPRSTN_PRE | LIF_SEC_DNRSTN_PRE |
	       LIF_SEC_DIS_MPCP_ENC | LIF_SEC_DIS_OAM_ENC;

	switch (mode) {
	case 1: /* IEEE/Teknovus AES-128 */
		if (upstream) {
			sec &= ~GENMASK(8, 7);
			sec |= LIF_SEC_ENUP | (0U << 7);
		} else {
			sec &= ~(GENMASK(6, 4) | LIF_SEC_TRIPLE_CHURN);
			sec |= LIF_SEC_ENDN | (0U << 4);
		}
		/* P0-3: DATA[0]=key[12..15] .. DATA[3]=key[0..3] (LifKeySet @ 0x64438) */
		for (w = 0; w < 4U; w++)
			words[w] = get_unaligned_be32(key + (3U - w) * 4U);
		/* P0-2: BIT(9) key-valid on DS & US (LifKeySet @ 0x64480 / 0x64524) */
		words[7] = upstream ?
			   (0x00000200U | (((u32)key_idx & 1U) << 8)) :
			   0x00000200U;
		break;
	case 2: /* Alt 1G AES-128 (CTC/DPOE) */
		if (upstream) {
			sec &= ~GENMASK(8, 7);
			sec |= LIF_SEC_ENUP | (0U << 7);
		} else {
			sec &= ~(GENMASK(6, 4) | LIF_SEC_TRIPLE_CHURN);
			sec |= LIF_SEC_ENDN | (4U << 4);
		}
		for (w = 0; w < 4U; w++)
			words[w] = get_unaligned_be32(key + (3U - w) * 4U);
		words[7] = upstream ?
			   (0x00000200U | (((u32)key_idx & 1U) << 8)) :
			   0x00000200U;
		break;
	case 3: /* CTC Triple Churning (24-bit key, DS only; LifKeySet @ 0x644c4) */
		if (upstream)
			return 0;
		sec &= ~GENMASK(6, 4);
		sec |= LIF_SEC_ENDN | LIF_SEC_TRIPLE_CHURN | (3U << 4);
		/*
		 * P0-5: Exact 1G LIF 3-byte churning expansion verified from
		 * Broadcom LifKeySet @ 0x644c4..0x64520 (cyclic byte rotation
		 * across DATA[0..2] + low 16 bits in DATA[3]; DATA[7]=0).
		 */
		words[0] = ((u32)key[0] << 16) | ((u32)key[1] << 8) | (u32)key[2];
		words[1] = ((u32)key[2] << 16) | ((u32)key[0] << 8) | (u32)key[1];
		words[2] = ((u32)key[1] << 16) | ((u32)key[2] << 8) | (u32)key[0];
		words[3] = ((u32)key[1] << 8) | (u32)key[2];
		words[7] = 0U;
		break;
	case 4: /* IEEE 802.1AE MACsec */
		if (upstream) {
			sec &= ~GENMASK(8, 7);
			sec |= LIF_SEC_ENUP | (3U << 7);
		} else {
			sec &= ~(GENMASK(6, 4) | LIF_SEC_TRIPLE_CHURN);
			sec |= LIF_SEC_ENDN | (5U << 4);
		}
		for (w = 0; w < 4U; w++)
			words[w] = get_unaligned_be32(key + (3U - w) * 4U);
		words[6] = 1U; /* initial PN=1 (LifKeySet @ 0x64550) */
		words[7] = upstream ?
			   (0x00000200U | (((u32)key_idx & 1U) << 8)) :
			   0x00000200U;
		break;
	default:
		return -EINVAL;
	}

	writel(sec, pon->epon_top + LIF_SEC_CONTROL);

	ret = readl_poll_timeout_atomic(pon->epon_top + LIF_DATA_PORT_CMD, cmd,
					!(cmd & BIT(31)), 5, 1000);
	if (ret) {
		memzero_explicit(words, sizeof(words));
		return ret;
	}

	for (w = 0; w < 8U; w++)
		writel(words[w], pon->epon_top + LIF_DATA_PORT_DATA(w));
	memzero_explicit(words, sizeof(words));

	/* RAM_SELECT=1 (DS, 64 slots) or 3 (US, 32 slots), OP_CODE=1 (write) */
	ram_sel = upstream ? 3U : 1U;
	addr = upstream ? (u32)llid_idx :
			  (((u32)llid_idx << 1) | ((u32)key_idx & 1U));
	cmd = (ram_sel << 24) | (1U << 16) | addr;
	writel(cmd, pon->epon_top + LIF_DATA_PORT_CMD);

	ret = readl_poll_timeout_atomic(pon->epon_top + LIF_DATA_PORT_CMD,
					cmd, !(cmd & BIT(31)), 5, 1000);
	if (!ret) {
		if (upstream)
			g_epon_lif_us_enc_mask |= BIT(llid_idx);
		else
			g_epon_lif_ds_enc_mask |= BIT(llid_idx);
	}
	return ret;
}

static int epon_xif_write_key(struct bcm6856_pon_dev *pon, u8 llid_idx,
			      u8 key_idx, u8 mode, const u8 key[16],
			      bool upstream)
{
	u32 ctl, cmd = 0, w, port_sel, addr;
	u32 words[8] = { 0 };
	int ret;

	if (!epon_subblock_ready(pon, epon_rst_xif_bit(pon)))
		return -ENODEV;

	if (mode == 0U) {
		/*
		 * P0-2 / P2-1: Clear per-LLID key slot(s) (DATA[0..7]=0) first.
		 * Only disable global XIF_CTL_RX/TX_ENC_EN when no other LLID
		 * remains encrypted in this direction.
		 */
		port_sel = upstream ? 2U : 0U;
		for (w = 0; w < (upstream ? 1U : 2U); w++) {
			ret = readl_poll_timeout_atomic(
				pon->epon_top + XIF_PORT_CMD, cmd,
				!(cmd & BIT(31)), 5, 1000);
			if (ret)
				return ret;

			for (addr = 0; addr < 8U; addr++)
				writel(0U,
				       pon->epon_top + XIF_PORT_DATA(addr));

			addr = upstream ? (u32)llid_idx :
					  (((u32)llid_idx << 1) | w);
			writel((port_sel << 24) | (1U << 16) | addr,
			       pon->epon_top + XIF_PORT_CMD);
			ret = readl_poll_timeout_atomic(
				pon->epon_top + XIF_PORT_CMD, cmd,
				!(cmd & BIT(31)), 5, 1000);
			if (ret)
				return ret;
		}

		if (upstream) {
			g_epon_xif_us_enc_mask &= ~BIT(llid_idx);
			if (!g_epon_xif_us_enc_mask) {
				ctl = readl(pon->epon_top + XIF_CTL);
				ctl &= ~(GENMASK(25, 24) | XIF_CTL_TX_ENC_EN);
				ctl |= XIF_CTL_DIS_TX_MPCP_ENC |
				       XIF_CTL_DIS_TX_OAM_ENC;
				writel(ctl, pon->epon_top + XIF_CTL);
			}
		} else {
			g_epon_xif_ds_enc_mask &= ~BIT(llid_idx);
			if (!g_epon_xif_ds_enc_mask) {
				ctl = readl(pon->epon_top + XIF_CTL);
				ctl &= ~(GENMASK(29, 28) | XIF_CTL_RX_ENC_EN);
				ctl |= XIF_CTL_DIS_TX_MPCP_ENC |
				       XIF_CTL_DIS_TX_OAM_ENC;
				writel(ctl, pon->epon_top + XIF_CTL);
			}
		}
		return 0;
	}

	ctl = readl(pon->epon_top + XIF_CTL);
	if (upstream)
		ctl &= ~(GENMASK(25, 24) | XIF_CTL_TX_ENC_EN);
	else
		ctl &= ~(GENMASK(29, 28) | XIF_CTL_RX_ENC_EN);
	ctl |= XIF_CTL_DIS_TX_MPCP_ENC | XIF_CTL_DIS_TX_OAM_ENC;

	switch (mode) {
	case 1:
	case 2:
		ctl |= upstream ? (XIF_CTL_TX_ENC_EN | (0U << 24)) :
				  (XIF_CTL_RX_ENC_EN | (0U << 28));
		/* P0-3: DATA[0]=key[12..15] .. DATA[3]=key[0..3] (XifKeySet @ 0x675a4) */
		for (w = 0; w < 4U; w++)
			words[w] = get_unaligned_be32(key + (3U - w) * 4U);
		/* P0-2: DS=BIT(0) (XifKeySet @ 0x675e8), US=BIT(9)|(idx<<8) (@ 0x67668) */
		words[7] = upstream ?
			   (0x00000200U | (((u32)key_idx & 1U) << 8)) :
			   0x00000001U;
		break;
	case 3:
		if (upstream)
			return 0; /* Triple Churning is downstream-only */
		ctl |= XIF_CTL_RX_ENC_EN | (3U << 28);
		/*
		 * P0-5 / P0-2: 10G XIF CTC 3.0 9-byte (3x24-bit) Triple Churning
		 * packing verified against Broadcom libeponsdk.so + XifKeySet @ 0x67630:
		 *   DATA[0]=key[0..2], DATA[1]=key[3..5], DATA[2]=key[6..8],
		 *   DATA[7]=((key_idx & 1) << 8) | BIT(0) (@ 0x67654).
		 */
		words[0] = ((u32)key[0] << 16) | ((u32)key[1] << 8) | (u32)key[2];
		words[1] = ((u32)key[3] << 16) | ((u32)key[4] << 8) | (u32)key[5];
		words[2] = ((u32)key[6] << 16) | ((u32)key[7] << 8) | (u32)key[8];
		words[7] = (((u32)key_idx & 1U) << 8) | 0x00000001U;
		break;
	case 4:
		ctl |= upstream ? (XIF_CTL_TX_ENC_EN | (2U << 24)) :
				  (XIF_CTL_RX_ENC_EN | (2U << 28));
		for (w = 0; w < 4U; w++)
			words[w] = get_unaligned_be32(key + (3U - w) * 4U);
		words[6] = 1U; /* initial PN=1 (XifKeySet @ 0x67694) */
		words[7] = upstream ?
			   (0x00000200U | (((u32)key_idx & 1U) << 8)) :
			   0x00000001U;
		break;
	default:
		return -EINVAL;
	}

	writel(ctl, pon->epon_top + XIF_CTL);

	ret = readl_poll_timeout_atomic(pon->epon_top + XIF_PORT_CMD, cmd,
					!(cmd & BIT(31)), 5, 1000);
	if (ret) {
		memzero_explicit(words, sizeof(words));
		return ret;
	}

	for (w = 0; w < 8U; w++)
		writel(words[w], pon->epon_top + XIF_PORT_DATA(w));
	memzero_explicit(words, sizeof(words));

	/* PORTSELECT=0 (DS key RAM, 64 slots) or 2 (US key RAM, 32 slots), PORTOPCODE=1 (write) */
	port_sel = upstream ? 2U : 0U;
	addr = upstream ? (u32)llid_idx :
			  (((u32)llid_idx << 1) | ((u32)key_idx & 1U));
	cmd = (port_sel << 24) | (1U << 16) | addr;
	writel(cmd, pon->epon_top + XIF_PORT_CMD);

	ret = readl_poll_timeout_atomic(pon->epon_top + XIF_PORT_CMD, cmd,
					!(cmd & BIT(31)), 5, 1000);
	if (!ret) {
		if (upstream)
			g_epon_xif_us_enc_mask |= BIT(llid_idx);
		else
			g_epon_xif_ds_enc_mask |= BIT(llid_idx);
	}
	return ret;
}

int bcm6856_pon_epon_set_key(struct bcm6856_pon_dev *pon, u8 llid_idx,
			     u8 key_idx, u8 mode, const u8 key[16])
{
	int ret = 0;

	if (!pon || llid_idx >= BCM6856_MAX_LLIDS || key_idx > 1U)
		return -EINVAL;
	if (mode != 0U && !key)
		return -EINVAL;
	if (!epon_regs_safe(pon))
		return -ENODEV;

	if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G) {
		ret = epon_xif_write_key(pon, llid_idx, key_idx, mode, key,
					 false);
		if (!ret && mode != 3U) {
			if (epon_is_10g_sym(pon))
				ret = epon_xif_write_key(pon, llid_idx, key_idx,
							 mode, key, true);
			else if (epon_subblock_ready(pon, EPON_RST_LIF_N))
				ret = epon_lif_write_key(pon, llid_idx, key_idx,
							 mode, key, true);
		}
	} else {
		ret = epon_lif_write_key(pon, llid_idx, key_idx, mode, key,
					 false);
		if (!ret && mode != 3U)
			ret = epon_lif_write_key(pon, llid_idx, key_idx, mode,
						 key, true);
	}

	/*
	 * P1-3: Write EPN_AES_CFG_0/1 (stock EponSetAesTx @ 0x66b10) ONLY for
	 * 10G-US (epon_is_10g_sym) non-DS-only encryption: code 2 for both
	 * AES-128 & 802.1AE, and 0 on disable (mode == 0).
	 */
	if (!ret && epon_is_10g_sym(pon) && mode != 3U &&
	    epon_subblock_ready(pon, EPON_RST_EPN_N)) {
		u32 reg = (llid_idx < 16U) ?
			  epn_reg_mid(pon, EPN_AES_CFG_0) :
			  epn_aes_cfg_1_off(pon);
		u32 shift = (u32)(llid_idx & 15U) * 2U;
		u32 enc_bits = (mode == 0U) ? 0U : 2U;
		u32 val;

		val = readl(pon->epon_top + reg);
		val &= ~(0x3U << shift);
		val |= enc_bits << shift;
		writel(val, pon->epon_top + reg);
	}

	return ret;
}

int bcm6856_pon_epon_set_us_fec(struct bcm6856_pon_dev *pon, u8 llid_idx,
				bool enable)
{
	if (!pon || llid_idx >= BCM6856_MAX_LLIDS)
		return -EINVAL;
	if (!epon_regs_safe(pon))
		return -ENODEV;

	if (epon_is_10g_sym(pon)) {
		/*
		 * IEEE 802.3av 10GBASE-PR (10G/10G symmetric EPON) mandates
		 * RS(255,223) FEC on the 10G upstream PHY. OLTs (e.g. Cortina /
		 * Beijing Unicom) routinely send legacy Clause-30 0x07/0x013A = 3
		 * (disable) during CTC provisioning; acknowledge without turning
		 * off mandatory 10G US RS-FEC.
		 */
		if (enable)
			epon_xif_set_tx_fec(pon, true);
		pon->mac.epon_us_fec_mask = 0xffffffffU;
		pon->mac.us_fec_active = true;
		return 0;
	}

	if (enable)
		pon->mac.epon_us_fec_mask |= BIT(llid_idx);
	else
		pon->mac.epon_us_fec_mask &= ~BIT(llid_idx);

	if (epon_subblock_ready(pon, EPON_RST_LIF_N)) {
		u32 fctl = readl(pon->epon_top + LIF_FEC_CONTROL);

		writel(pon->mac.epon_us_fec_mask,
		       pon->epon_top + LIF_FEC_PER_LLID);
		fctl |= LIF_FEC_TX_PER_LLID;
		if (pon->mac.epon_us_fec_mask)
			fctl |= LIF_FEC_TX_EN;
		else
			fctl &= ~LIF_FEC_TX_EN;
		writel(fctl, pon->epon_top + LIF_FEC_CONTROL);
	}

	if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
		u32 ctl1 = readl(pon->epon_top + EPN_CONTROL_1);

		writel(pon->mac.epon_us_fec_mask,
		       pon->epon_top + epn_reg_mid(pon, EPN_ENABLE_US_FEC));
		if (pon->mac.epon_us_fec_mask)
			ctl1 |= EPN_CTL1_FECRPTEN;
		else
			ctl1 &= ~EPN_CTL1_FECRPTEN;
		writel(ctl1, pon->epon_top + EPN_CONTROL_1);
		writel(EPN_FEC_IPG_1G_US,
		       pon->epon_top + epn_fec_ipg_off(pon));
	}

	pon->mac.us_fec_active = (pon->mac.epon_us_fec_mask != 0U);
	return 0;
}

int bcm6856_pon_epon_set_dba(struct bcm6856_pon_dev *pon, u8 llid_idx,
			     u8 qsets, u16 thresh)
{
	u32 cap_tq, grants, bit;

	if (!pon || llid_idx >= BCM6856_MAX_LLIDS)
		return -EINVAL;
	if (!epon_regs_safe(pon) || !epon_subblock_ready(pon, EPON_RST_EPN_N))
		return -ENODEV;

	/*
	 * P1-2: Match stock PonMgrSetBurstCap() / EponSetBurstCap() /
	 * OntDirBurstCapSet():
	 *   - Floor: 0x0400 TQ (1024 TQ)
	 *   - 10G US (epon_is_10g_sym): scale x10, clamp to 20-bit HW max (0xfffff)
	 *   - 1G US: clamp to 0x2198 (8600 TQ) single-LLID / 0x2080 (8320 TQ) multi-LLID
	 *   - Bracket EPN_BURST_CAP update with grant pause/resume interlock
	 */
	cap_tq = max_t(u32, (u32)thresh * max_t(u32, (u32)qsets, 1U), 0x0400U);
	if (epon_is_10g_sym(pon)) {
		cap_tq *= 10U;
		if (cap_tq > 0x000fffffU)
			cap_tq = 0x000fffffU;
	} else {
		u32 max_1g = (pon->llid_count > 1U) ? 0x2080U : 0x2198U;

		if (cap_tq > max_1g)
			cap_tq = max_1g;
	}

	bit = BIT(llid_idx);
	grants = readl(pon->epon_top + EPN_ENABLE_GRANTS);
	if (grants & bit) {
		writel(grants & ~bit, pon->epon_top + EPN_ENABLE_GRANTS);
		udelay(2);
	}
	writel(cap_tq, pon->epon_top + epn_burst_cap_off(pon, llid_idx));
	if (grants & bit)
		writel(grants, pon->epon_top + EPN_ENABLE_GRANTS);

	return 0;
}

/* =========================================================================
 * 8. Hardware Internal Loopback (Dark-Fiber Verification, Laser Strictly OFF)
 * ========================================================================= */

int bcm6856_pon_epon_set_loopback(struct bcm6856_pon_dev *pon, bool enable)
{
	if (!pon || !epon_regs_safe(pon))
		return -ENODEV;

	/* Strict eye safety: force laser OFF before touching loopback bits */
	if (enable) {
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_LOOPBACK;
		bcm6856_pon_bob_force_laser_off(pon);
		bcm6856_pon_sync_laser_gate_locked(pon);
	}

	if (epon_subblock_ready(pon, EPON_RST_LIF_N)) {
		u32 ctl = readl(pon->epon_top + LIF_PON_CONTROL);

		if (enable) {
			ctl &= ~(LIF_CTL_LASEREN | LIF_CTL_TXLASERON);
			if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON)
				ctl |= LIF_CTL_TX2RX_LPBK;
		} else {
			ctl &= ~(LIF_CTL_TX2RX_LPBK | LIF_CTL_TXLASERON);
			ctl |= LIF_CTL_LASEREN;
		}
		writel(ctl, pon->epon_top + LIF_PON_CONTROL);

		if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON) {
			u32 sec = readl(pon->epon_top + LIF_SEC_CONTROL);

			writel(sec | LIF_SEC_UPRSTN_PRE | LIF_SEC_DNRSTN_PRE,
			       pon->epon_top + LIF_SEC_CONTROL);
		}
	}

	if (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G) {
		if (epon_subblock_ready(pon, EPON_RST_EPN_N)) {
			u32 ctl0 = readl(pon->epon_top + EPN_CONTROL_0);

			if (enable)
				ctl0 |= EPN_CTL0_DRXLOOPBACK |
					EPN_CTL0_UTXLOOPBACK;
			else
				ctl0 &= ~(EPN_CTL0_DRXLOOPBACK |
					  EPN_CTL0_UTXLOOPBACK);
			writel(ctl0, pon->epon_top + EPN_CONTROL_0);
		}

		if (pon->wan_top) {
			u32 gbox;

			mutex_lock(&pon->serdes_lock);
			gbox = readl(pon->wan_top + wan_top_ten_g_gbox(pon));
			if (enable)
				gbox |= WAN_TEN_G_GBOX_TX2RX_LPBK;
			else
				gbox &= ~WAN_TEN_G_GBOX_TX2RX_LPBK;
			writel(gbox, pon->wan_top + wan_top_ten_g_gbox(pon));
			pon->serdes.ten_g_gearbox = gbox;
			mutex_unlock(&pon->serdes_lock);
		}
	}

	pon->mac.loopback_active = enable;
	pon->mac.last_hw_lpbk_pass = enable;
	snprintf(pon->mac.last_hw_lpbk_detail,
		 sizeof(pon->mac.last_hw_lpbk_detail),
		 "%s_hw_lpbk=%d laser_inhibited=1",
		 (pon->mac.hw_mode == BCM6856_PON_MODE_EPON_D10G) ?
		 "epon10g" : "epon1g",
		 enable ? 1 : 0);

	if (!enable) {
		pon->mac.laser_inhibit_mask &= ~PON_LASER_INH_LOOPBACK;
		bcm6856_pon_sync_laser_gate_locked(pon);
	}

	return 0;
}
