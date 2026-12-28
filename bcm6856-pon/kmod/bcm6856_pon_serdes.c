// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Broadcom BCM68560_B1 (Tianyi TEWA-1108V) Eagle ONU10G Pure-PMI SerDes,
 * WAN_TOP (0x82db2000..0x82db21ff) Gearbox/RESCAL/PLL Control, Passive
 * Optical Auto-Detect (wantypedet), and Safe XRDP WAN BBH Telemetry.
 *
 * 100% pure-source GPL-2.0 — ZERO binary uCode blobs, ZERO PRAM loading.
 * All 4 hardware-supported TEWA-1108V modes (GPON 2.488G/1.244G, XG-PON1
 * 9.953G/2.488G Dual-PLL, 1G-EPON 1.25G/1.25G, 10G-EPON Asym 10.3125G/1.25G
 * Dual-PLL) initialize Eagle ONU10G strictly via Clause-45 PMI writes.
 *
 * CRITICAL SILICON SAFETY INVARIANTS:
 *   - NEVER power off BPCM PMB_ADDR_WAN (0x1013); preserve word 0x10 BIT(5)
 *     (SGMIIPLUS2 for eth0 2.5G) and leave zones 0..5 untouched.
 *   - NEVER touch WAN_TOP offsets >= +0x200 (QEGPHY 0x82db2200 / SGMII 0x82db2280).
 *   - NEVER access PON MAC MMIO (gpon_rx/ngpon/epon_top) unless
 *     (mac_clocked && serdes_pll_lock), and release EPON_TOP_RESET bits
 *     (LIFRST_N / XPCSRXRST_N) BEFORE touching EPON LIF / XPCSRX!
 *   - On TEWA-1108V GN28L97B (lbe_active_low == false, active-high LBE):
 *     MISC_3.laser_invert = 0; whenever TX is disabled/inhibited, write
 *     FORCE_LBE_CONTROL = 0x1 (FORCE=1, VAL=0 -> pin 22 LOW = OFF) and
 *     MISC_3.laser_oe = 0. NEVER write continuous TX ON (0x3 active-high
 *     or 0x1 active-low)!
 */

#include <linux/bcm6856_xrdp_offload.h>
#include <linux/bits.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/jiffies.h>

#include "bcm6856_pon.h"

/* Eagle ONU10G PMI register offsets */
#define EAGLE_REG_CDR_CTRL_0		0xd001U
#define EAGLE_REG_CDR_CTRL_1		0xd002U
#define EAGLE_REG_CDR_CTRL_2		0xd003U
#define EAGLE_REG_RX_PI_CTL		0xd004U
#define EAGLE_REG_RX_PI_BIN_P1		0xd007U
#define EAGLE_REG_RX_PI_BIN_M		0xd009U
#define EAGLE_REG_DSC_SM_CTRL_0		0xd010U
#define EAGLE_REG_DSC_SM_CTRL_7		0xd017U
#define EAGLE_REG_DSC_SM_CTRL_8		0xd018U
#define EAGLE_REG_DSC_SM_CTRL_9		0xd019U
#define EAGLE_REG_CDR_STATUS		0xd01aU
#define EAGLE_REG_CDR_INTEG		0xd01eU
#define EAGLE_REG_RX_AFE_VGA		0xd02bU
#define EAGLE_REG_RX_AFE_PEAKING	0xd041U
#define EAGLE_REG_RX_AFE_CTLE		0xd042U
#define EAGLE_REG_TX_PI_LMM		0xd050U
#define EAGLE_REG_TX_PI_CTRL_0		0xd070U
#define EAGLE_REG_TX_FED_SUBRATE	0xd07cU
#define EAGLE_REG_OSR_MODE_CTRL		0xd080U
#define EAGLE_REG_LANE_DP_RESET		0xd081U
#define EAGLE_REG_PLL_SELECT		0xd08dU
#define EAGLE_REG_TX_DRIVER		0xd092U
#define EAGLE_REG_TX_FED_CTRL_0		0xd0a0U
#define EAGLE_REG_TX_FIR_CTRL		0xd0a1U
#define EAGLE_REG_AMS_PLL_CTRL_0	0xd0b0U
#define EAGLE_REG_AMS_PLL_CTRL_1	0xd0b1U
#define EAGLE_REG_AMS_PLL_CTRL_2	0xd0b2U
#define EAGLE_REG_AMS_PLL_CTRL_4	0xd0b4U
#define EAGLE_REG_AMS_PLL_CTRL_6	0xd0b6U
#define EAGLE_REG_AMS_PLL_CTRL_7	0xd0b7U
#define EAGLE_REG_AMS_PLL_CTRL_8	0xd0b8U
#define EAGLE_REG_AMS_PLL_CTRL_9	0xd0b9U
#define EAGLE_REG_SIGDET_CTRL_1		0xd0c1U
#define EAGLE_REG_SIGDET_CTRL_2		0xd0c2U
#define EAGLE_REG_SIGDET_CTRL_3		0xd0c3U
#define EAGLE_REG_DIG_LPBK_CTRL		0xd0d2U
#define EAGLE_REG_PLL_CAL_CTL_7		0xd127U
#define EAGLE_REG_PLL_CAL_STATUS	WAN_PMI_REG_PLL_LOCK
#define EAGLE_REG_CORE_PLL_DP_RST	0xd154U

/* Passive wantypedet sub-block offsets inside guarded MAC windows */
#define GPON_RX_RCVR_STATUS		0x0000U
#define GPON_RX_RCVR_CONFIG		0x0004U
#define GPON_RX_LOF_PARAMS		0x0008U

#define NGPON_RX_RCVR_STATUS		0x0000U
#define NGPON_RX_RCVR_CONFIG		0x0004U
#define NGPON_RX_SYNC_CFG		0x0008U
#define NGPON_RX_PSYNC_MS		0x0010U
#define NGPON_RX_PSYNC_LS		0x0014U
#define NGPON_RX_FRAME_LEN		0x0018U
#define NGPON_RX_PROP_SYNC_CFG		0x0f00U

#define EPON_TOP_RESET			0x0004U
#define EPON_TOP_CONTROL		0x0010U
#define EPON_TOP_RST_LIF_N		BIT(1)
#define EPON_TOP_RST_XPCSRX_N		BIT(7)

#define EPON_LIF_OFF			0x1800U
#define EPON_LIF_PON_CTL		(EPON_LIF_OFF + 0x000U)
#define EPON_LIF_SEC_CTL		(EPON_LIF_OFF + 0x00cU)
#define EPON_LIF_INT_STAT		(EPON_LIF_OFF + 0x014U)
#define EPON_LIF_RX_CNT			(EPON_LIF_OFF + 0x0c0U)

#define EPON_XPCSRX_OFF			0x3000U
#define EPON_XPCSRX_RST			(EPON_XPCSRX_OFF + 0x000U)
#define EPON_XPCSRX_INT_STAT		(EPON_XPCSRX_OFF + 0x004U)
#define EPON_XPCSRX_FRAMER_CTL		(EPON_XPCSRX_OFF + 0x00cU)
#define EPON_XPCSRX_FEC_CTL		(EPON_XPCSRX_OFF + 0x010U)
#define EPON_XPCSRX_UNCODED_CNT		(EPON_XPCSRX_OFF + 0x0dcU)
#define EPON_XPCSRX_FEC_CNT		(EPON_XPCSRX_OFF + 0x0e0U)

struct eagle_pmi_op {
	u16 lane;
	u16 reg;
	u16 val;
	u16 mask; /* write-enable polarity: 1 = write bit, 0 = preserve bit */
};

/* -------------------------------------------------------------------------
 * PMI Clause-45 Bus Access (WAN_TOP +0x5c..+0x68, polling +0x68 BIT(16) ACK)
 *
 * CRITICAL (Bug #1 fix):
 *   PMI_LP_2[15:0] (PMI_LP_MASKDATA) is ACTIVE-LOW write mask in silicon:
 *     0 = write bit, 1 = mask/preserve bit!
 *   Callers pass standard write-enable polarity (1 = write, 0 = preserve),
 *   and we invert it to hw_mask = (~mask) & 0xffffU on the wire.
 * ------------------------------------------------------------------------- */

static int pmi_read_locked(struct bcm6856_pon_dev *pon, u32 addr, u16 *val_out)
{
	u32 sts = 0;
	int ret;

	writel(WAN_PMI_CMD_IDLE, pon->wan_top + WAN_TOP_PMI_LP_0);
	writel(addr, pon->wan_top + WAN_TOP_PMI_LP_1);
	writel(WAN_PMI_CMD_READ, pon->wan_top + WAN_TOP_PMI_LP_0);

	ret = readl_poll_timeout(pon->wan_top + WAN_TOP_PMI_LP_3,
				 sts, (sts & WAN_PMI_LP_3_ACK),
				 10, 10000);
	writel(WAN_PMI_CMD_IDLE, pon->wan_top + WAN_TOP_PMI_LP_0);

	if (ret)
		return -ETIMEDOUT;
	if (sts & WAN_PMI_LP_3_ERR)
		return -EIO;

	*val_out = (u16)(sts & WAN_PMI_LP_3_RDDATA_MASK);
	return 0;
}

static int pmi_write_locked(struct bcm6856_pon_dev *pon, u32 addr,
			    u16 val, u16 mask)
{
	u32 hw_mask = (~(u32)mask) & 0xffffU;
	u32 sts = 0;
	int ret;

	writel(WAN_PMI_CMD_IDLE, pon->wan_top + WAN_TOP_PMI_LP_0);
	writel(addr, pon->wan_top + WAN_TOP_PMI_LP_1);
	writel(((u32)val << 16) | hw_mask, pon->wan_top + WAN_TOP_PMI_LP_2);
	writel(WAN_PMI_CMD_WRITE, pon->wan_top + WAN_TOP_PMI_LP_0);

	ret = readl_poll_timeout(pon->wan_top + WAN_TOP_PMI_LP_3,
				 sts, (sts & WAN_PMI_LP_3_ACK),
				 10, 10000);
	writel(WAN_PMI_CMD_IDLE, pon->wan_top + WAN_TOP_PMI_LP_0);

	if (ret)
		return -ETIMEDOUT;
	if (sts & WAN_PMI_LP_3_ERR)
		return -EIO;
	return 0;
}

static inline int pmi_rd_locked(struct bcm6856_pon_dev *pon, u16 lane,
				u16 reg, u16 *val_out)
{
	return pmi_read_locked(pon, WAN_PMI_MKADDR(lane, reg), val_out);
}

static inline int pmi_wr_locked(struct bcm6856_pon_dev *pon, u16 lane,
				u16 reg, u16 val, u16 mask)
{
	return pmi_write_locked(pon, WAN_PMI_MKADDR(lane, reg), val, mask);
}

static int eagle_pmi_apply_seq_locked(struct bcm6856_pon_dev *pon,
				      const struct eagle_pmi_op *ops,
				      size_t count)
{
	size_t i;
	int ret;

	for (i = 0; i < count; i++) {
		ret = pmi_wr_locked(pon, ops[i].lane, ops[i].reg,
				    ops[i].val, ops[i].mask);
		if (ret) {
			dev_warn(pon->dev,
				 "Eagle PMI write failed at step %zu (0x%04x:0x%04x=0x%04x/0x%04x): %d\n",
				 i + 1, ops[i].lane, ops[i].reg,
				 ops[i].val, ops[i].mask, ret);
			return ret;
		}
	}
	return 0;
}

int bcm6856_pon_pmi_read(struct bcm6856_pon_dev *pon, u32 addr, u16 *val_out)
{
	int ret;

	if (!pon || !pon->wan_top || !val_out)
		return -ENODEV;

	mutex_lock(&pon->serdes_lock);
	ret = pmi_read_locked(pon, addr, val_out);
	mutex_unlock(&pon->serdes_lock);
	return ret;
}

int bcm6856_pon_pmi_write(struct bcm6856_pon_dev *pon, u32 addr,
			  u16 val, u16 mask)
{
	int ret;

	if (!pon || !pon->wan_top)
		return -ENODEV;

	mutex_lock(&pon->serdes_lock);
	ret = pmi_write_locked(pon, addr, val, mask);
	mutex_unlock(&pon->serdes_lock);
	return ret;
}

/* -------------------------------------------------------------------------
 * Laser OE & FORCE_LBE_CONTROL (+0x9c) Eye-Safety Gate (Bug #3 fix)
 *
 * TEWA-1108V Semtech GN28L97B uses lbe_active_low == false (active-high LBE):
 *   - MISC_3.laser_invert = 0
 *   - Disabled/inhibited: FORCE_LBE_CONTROL = 0x1 (FORCE=1, VAL=0 -> LOW=OFF)
 *     and MISC_3.laser_oe = 0.
 *   - Armed TDMA burst ONLY: FORCE_LBE_CONTROL = 0x0 (MAC owns LBE) and
 *     MISC_3.laser_oe = 1.
 *   - NEVER writes continuous TX ON (0x3 active-high or 0x1 active-low)!
 * ------------------------------------------------------------------------- */

static inline u32 serdes_force_lbe_off_val(const struct bcm6856_pon_dev *pon)
{
	return pon->lbe_active_low ?
	       (WAN_FORCE_LBE_EN | WAN_FORCE_LBE_VAL) : WAN_FORCE_LBE_EN;
}

static void serdes_set_laser_oe_locked(struct bcm6856_pon_dev *pon, bool enable)
{
	u32 force_off = serdes_force_lbe_off_val(pon);
	u32 v;
	bool allow;

	allow = enable &&
		pon->tdma_ready &&
		(pon->mac.laser_inhibit_mask == 0U) &&
		!pon->serdes.dig_lpbk &&
		!pon->mac.loopback_active &&
		!pon->o7_emergency_stop &&
		!pon->stopping;

	v = readl(pon->wan_top + WAN_TOP_MISC_3);
	if (pon->lbe_active_low)
		v |= WAN_MISC_3_LASER_INVERT;
	else
		v &= ~WAN_MISC_3_LASER_INVERT;

	if (allow) {
		/*
		 * Safe release order (ponmac_spec_serdes.md §6.3):
		 *   1. Hand burst LBE control to PON MAC (FORCE_LBE = 0x0)
		 *   2. Enable LBE output stage (MISC_3.laser_oe = 1)
		 */
		writel(0U, pon->wan_top + WAN_TOP_FORCE_LBE_CTRL);
		v |= WAN_MISC_3_LASER_OE;
		writel(v, pon->wan_top + WAN_TOP_MISC_3);
	} else {
		/*
		 * Safe disable order:
		 *   1. Disable LBE output stage (MISC_3.laser_oe = 0)
		 *   2. Force LBE pin strictly INACTIVE (0x1 active-high / 0x3 active-low)
		 * Note: NGPON_GBOX_TX_CTL.TXEN is intentionally left intact when in
		 * XG-PON1 mode so NGPON TX MMIO remains clocked while laser stays OFF.
		 */
		v &= ~WAN_MISC_3_LASER_OE;
		writel(v, pon->wan_top + WAN_TOP_MISC_3);
		writel(force_off, pon->wan_top + WAN_TOP_FORCE_LBE_CTRL);
	}

	pon->serdes.misc_3 = v;
	pon->bob.laser_oe = allow;
}

void bcm6856_pon_serdes_set_laser_oe(struct bcm6856_pon_dev *pon, bool enable)
{
	if (!pon || !pon->wan_top)
		return;

	mutex_lock(&pon->serdes_lock);
	serdes_set_laser_oe_locked(pon, enable);
	mutex_unlock(&pon->serdes_lock);
}

bool bcm6856_pon_serdes_get_laser_oe(struct bcm6856_pon_dev *pon)
{
	if (!pon || !pon->wan_top)
		return false;

	return !!(readl(pon->wan_top + WAN_TOP_MISC_3) & WAN_MISC_3_LASER_OE);
}

/* -------------------------------------------------------------------------
 * Eagle ONU10G Common Helpers (RESCAL, Staged MISC_2, PI Spacing, SigDet, PLL)
 * ------------------------------------------------------------------------- */

static void serdes_ensure_rescal_locked(struct bcm6856_pon_dev *pon)
{
	u32 st;
	int ret;

	st = readl(pon->wan_top + WAN_TOP_RESCAL_STATUS_0);
	if (!(st & WAN_RESCAL_STATUS_0_DONE)) {
		writel(WAN_RESCAL_CFG_RSTB, pon->wan_top + WAN_TOP_RESCAL_CFG);
		udelay(100);
		ret = readl_poll_timeout(pon->wan_top + WAN_TOP_RESCAL_STATUS_0,
					 st, (st & WAN_RESCAL_STATUS_0_DONE),
					 100, 50000);
		if (ret)
			dev_warn(pon->dev,
				 "WAN_TOP RESCAL timeout (status=0x%08x)\n", st);
	} else {
		writel(WAN_RESCAL_CFG_RSTB, pon->wan_top + WAN_TOP_RESCAL_CFG);
		udelay(100);
		st = readl(pon->wan_top + WAN_TOP_RESCAL_STATUS_0);
	}

	pon->serdes.rescal_status = st;
	pon->serdes.rescal_done = !!(st & WAN_RESCAL_STATUS_0_DONE);
}

static void serdes_release_misc2_resets_locked(struct bcm6856_pon_dev *pon,
					       u32 upper_bits)
{
	static const u32 rst_bits[5] = {
		WAN_MISC_2_POR_H_RSTB,		/* BIT(5) */
		WAN_MISC_2_CORE_1_DP_H_RSTB,	/* BIT(4) */
		WAN_MISC_2_CORE_0_DP_H_RSTB,	/* BIT(3) */
		WAN_MISC_2_LN_H_RSTB,		/* BIT(2) */
		WAN_MISC_2_LN_DP_H_RSTB,	/* BIT(1) */
	};
	u32 v = upper_bits & ~WAN_MISC_2_ALL_RSTB_MASK;
	size_t i;

	/* Hold all 5 active-low resets asserted first for clean POR state */
	writel(v, pon->wan_top + WAN_TOP_MISC_2);
	usleep_range(200, 400);

	/* Release sequentially: POR -> CORE1 -> CORE0 -> LN -> LN_DP */
	for (i = 0; i < ARRAY_SIZE(rst_bits); i++) {
		v |= rst_bits[i];
		writel(v, pon->wan_top + WAN_TOP_MISC_2);
		usleep_range(100, 200);
	}
	usleep_range(500, 1000);
}

static int eagle_rx_pi_spacing_locked(struct bcm6856_pon_dev *pon,
				      u8 clk90, u8 clkp1)
{
	u16 r = 0;
	u32 cur, base, target, steps, i;
	int ret;

	/* 1. Enable PI manual step */
	ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_CTL,
			    0x0800U, 0x0800U);
	if (ret)
		return ret;

	/* 2. set_clk90_offset(clk90) */
	ret = pmi_rd_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_BIN_M, &r);
	if (ret)
		goto out_dis;
	cur = r & 0x7fU;
	target = (((r >> 8) & 0x7fU) + ((u32)clk90 & 0x3fU)) & 0xffU;
	if (cur <= target) {
		steps = (target - cur) & 0xffU;
		ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_CTL,
				    0x4401U, 0x74ffU);
	} else {
		steps = (cur - target) & 0xffU;
		ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_CTL,
				    0x4001U, 0x74ffU);
	}
	if (ret)
		goto out_dis;

	for (i = 0; i < steps; i++) {
		ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_CTL,
				    0x0200U, 0x0200U);
		if (ret)
			goto out_dis;
	}

	/* 3. set_clkp1_offset(clkp1) */
	ret = pmi_rd_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_BIN_P1, &r);
	if (ret)
		goto out_dis;
	base = r & 0x7fU;
	cur = (r >> 8) & 0x7fU;
	target = (base + ((u32)clkp1 & 0x3fU)) & 0xffU;
	if (cur <= target) {
		steps = (target - cur) & 0xffU;
		ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_CTL,
				    0x2401U, 0x74ffU);
	} else {
		steps = (cur - target) & 0xffU;
		ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_CTL,
				    0x2001U, 0x74ffU);
	}
	if (ret)
		goto out_dis;

	for (i = 0; i < steps; i++) {
		ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_CTL,
				    0x0200U, 0x0200U);
		if (ret)
			goto out_dis;
	}

out_dis:
	/* 4. Disable PI manual step */
	(void)pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_RX_PI_CTL,
			    0x0000U, 0x7800U);
	return ret;
}

static int eagle_rx_sigdet_dis_locked(struct bcm6856_pon_dev *pon)
{
	static const struct eagle_pmi_op sigdet_ops[] = {
		{ WAN_PMI_LANE_PLL0, EAGLE_REG_SIGDET_CTRL_1, 0x0061U, 0x0061U },
		{ WAN_PMI_LANE_PLL0, EAGLE_REG_SIGDET_CTRL_2, 0x0000U, 0x0077U },
		{ WAN_PMI_LANE_PLL0, EAGLE_REG_SIGDET_CTRL_3, 0x0040U, 0x00c0U },
	};

	return eagle_pmi_apply_seq_locked(pon, sigdet_ops,
					  ARRAY_SIZE(sigdet_ops));
}

static int eagle_wait_pll_lock_locked(struct bcm6856_pon_dev *pon,
				      bool dual_pll)
{
	u16 p0 = 0, p1 = 0;
	u32 sts = 0;
	bool p0_ok = false, p1_ok = false;
	int attempt;

	/* Initial 3 ms VCO calibration/lock window per ponmac_spec_serdes.md §4.5 */
	usleep_range(3000, 3500);

	for (attempt = 0; attempt < 20; attempt++) {
		int r0, r1 = 0;

		r0 = pmi_rd_locked(pon, WAN_PMI_LANE_PLL0,
				   EAGLE_REG_PLL_CAL_STATUS, &p0);
		if (dual_pll)
			r1 = pmi_rd_locked(pon, WAN_PMI_LANE_PLL1,
					   EAGLE_REG_PLL_CAL_STATUS, &p1);
		sts = readl(pon->wan_top + WAN_TOP_SERDES_STATUS);

		p0_ok = (r0 == 0) &&
			((p0 & WAN_PMI_PLL_LOCK_MASK) == WAN_PMI_PLL_LOCK_GOOD) &&
			!!(sts & WAN_SERDES_STS_PLL0_LOCK);
		p1_ok = !dual_pll ||
			((r1 == 0) &&
			 ((p1 & WAN_PMI_PLL_LOCK_MASK) == WAN_PMI_PLL_LOCK_GOOD) &&
			 !!(sts & WAN_SERDES_STS_PLL1_LOCK));

		if (p0_ok && p1_ok)
			break;
		usleep_range(1000, 1500);
	}

	/* Post-lock settle */
	usleep_range(100, 150);

	pon->serdes.dual_pll_mode = dual_pll;
	pon->serdes.pmi_pll0_sts = p0;
	pon->serdes.pmi_pll1_sts = dual_pll ? p1 : 0;
	pon->serdes.pll0_locked = p0_ok;
	pon->serdes.pll1_locked = dual_pll ? p1_ok : false;
	pon->serdes.serdes_pll_lock = p0_ok && p1_ok;
	pon->serdes.serdes_status_0 = sts;

	if (!pon->serdes.serdes_pll_lock) {
		dev_warn(pon->dev,
			 "Eagle ONU10G PLL lock incomplete (dual=%u pll0=0x%04x pll1=0x%04x sts=0x%08x)\n",
			 dual_pll ? 1U : 0U, p0, p1, sts);
		return -ETIMEDOUT;
	}
	return 0;
}

static int eagle_finish_lane_bringup_locked(struct bcm6856_pon_dev *pon,
					    u16 txfed_mask)
{
	u16 cdr_sts = 0, cdr_integ = 0;
	int ret;

	/* Release lane datapath reset, TX FED reset, and enable RX DSC */
	ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_LANE_DP_RESET,
			    0x0002U, 0x0002U);
	if (ret)
		return ret;

	ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_TX_FED_CTRL_0,
			    0x0000U, txfed_mask);
	if (ret)
		return ret;

	ret = pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_DSC_SM_CTRL_0,
			    0x0200U, 0x0200U);
	if (ret)
		return ret;

	/* Set CLK90 / CLKP1 PI phase spacing */
	ret = eagle_rx_pi_spacing_locked(pon, 0x20U, 0x00U);
	if (ret)
		return ret;

	/* Wait 1 ms, sample CDR status & integrator, disable analog sigdet squelch */
	usleep_range(1000, 1200);
	if (!pmi_rd_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_CDR_STATUS,
			   &cdr_sts)) {
		pon->serdes.pmi_cdr_sts = cdr_sts;
		pon->serdes.cdr_locked = !!(cdr_sts & BIT(0));
	}
	(void)pmi_rd_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_CDR_INTEG,
			    &cdr_integ);

	return eagle_rx_sigdet_dis_locked(pon);
}

/* -------------------------------------------------------------------------
 * Mode A: GPON (2.48832 Gbps DS / 1.24416 Gbps US, Single PLL0 @ 9.95328 GHz)
 * Exact 40-step Eagle ONU10G PMI + WAN_TOP sequence (ponmac_spec_serdes.md §4.5)
 * ------------------------------------------------------------------------- */

static const struct eagle_pmi_op eagle_gpon_pre_lock_ops[] = {
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_9, 0x0000U, 0x0004U }, /* #1  PLL0 ON */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_9, 0x0004U, 0x0004U }, /* #2  PLL1 OFF */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_1, 0x0038U, 0x00f8U }, /* #3  FracN/VCO */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0001U, 0x0001U }, /* #4  cal en */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_4, 0x5077U, 0xffffU }, /* #5  FracN+div */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_6, 0x0001U, 0x0021U }, /* #6  fracn_sel */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_7, 0x432cU, 0xffffU }, /* #7  9.95328G */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_8, 0x8c70U, 0xffffU }, /* #8  N=199 */
	{ 0x0800U, EAGLE_REG_PLL_SELECT,     0x0000U, 0x0003U }, /* #9  Single PLL0 */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x000aU, 0x001eU }, /* #10 single tune */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0001U, 0x0001U }, /* #11 cal en */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_0, 0x0800U, 0x0800U }, /* #12 VCO/CP en */
	{ 0x0800U, EAGLE_REG_TX_PI_LMM,      0x0000U, 0x0007U }, /* #13 TX phase=0 */
	{ 0x0800U, EAGLE_REG_OSR_MODE_CTRL,  0xc074U, 0xffffU }, /* #14 TX=7,RX=4 */
	{ 0x0800U, EAGLE_REG_TX_PI_CTRL_0,   0x5003U, 0xffffU }, /* #15 TX PI ctl */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_0,     0x0004U, 0x0004U }, /* #16 CDR ctl0 */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_2,     0x0000U, 0x0300U }, /* #17 CDR prop */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_0,     0x0000U, 0x0040U }, /* #18 CDR integ */
	{ 0x0800U, EAGLE_REG_DSC_SM_CTRL_7,  0x0000U, 0xff0fU }, /* #19 DSC ctrl7 */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_0,     0x0000U, 0x0080U }, /* #20 clr ovr */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_1,     0x02b2U, 0xffffU }, /* #21 CDR ctl1 */
	{ 0x0800U, EAGLE_REG_DSC_SM_CTRL_8,  0x0000U, 0x030fU }, /* #22 DSC ctrl8 */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_0,     0x0001U, 0x0001U }, /* #23 freq en */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_2,     0x0000U, 0x0002U }, /* #24 pherr gain */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_2,     0x00f0U, 0x00f0U }, /* #25 mult_2=0xf */
	{ 0x0800U, EAGLE_REG_RX_AFE_PEAKING, 0x0007U, 0x000fU }, /* #26 peaking */
	{ 0x0800U, EAGLE_REG_RX_AFE_CTLE,    0x0003U, 0x0007U }, /* #27 CTLE */
	{ 0x0800U, EAGLE_REG_RX_AFE_VGA,     0x8100U, 0xbfffU }, /* #28 VGA */
	{ 0x0800U, EAGLE_REG_TX_FED_SUBRATE, 0x0000U, 0x0100U }, /* #29 full-rate */
	{ 0x0800U, EAGLE_REG_TX_FIR_CTRL,    0x006cU, 0x007fU }, /* #30 TX FIR */
	{ 0x0800U, EAGLE_REG_TX_DRIVER,      0x0004U, 0x0007U }, /* #31 TX driver */
	{ 0x0800U, EAGLE_REG_CORE_PLL_DP_RST, 0x2000U, 0x2000U }, /* #32 rel PLL0 */
};

static int serdes_bringup_gpon_locked(struct bcm6856_pon_dev *pon)
{
	u32 v;
	int ret;

	/* Step A1 — WAN_TOP setup */
	serdes_set_laser_oe_locked(pon, false);
	serdes_ensure_rescal_locked(pon);

	/* Quiet non-GPON gearboxes */
	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	writel(v & ~WAN_NGPON_RX_CTL_0_RXEN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
	writel(v & ~WAN_NGPON_TX_CTL_TXEN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
	v = readl(pon->wan_top + WAN_TOP_TEN_G_GEARBOX);
	writel(v & ~WAN_TEN_G_GBOX_CLK_EN,
	       pon->wan_top + WAN_TOP_TEN_G_GEARBOX);

	v = readl(pon->wan_top + WAN_TOP_GPON_GEARBOX_0);
	v |= WAN_GPON_GBOX_TXLBE_BIT_ORDER | WAN_GPON_GBOX_RX_16BIT_ORDER |
	     WAN_GPON_GBOX_TX_20BIT_ORDER;
	v &= ~WAN_GPON_GBOX_TX_8BIT_ORDER;
	writel(v, pon->wan_top + WAN_TOP_GPON_GEARBOX_0);

	v = readl(pon->wan_top + WAN_TOP_GPON_GEARBOX_2);
	v = (v & ~GENMASK(27, 24)) | (1U << 24);
	writel(v, pon->wan_top + WAN_TOP_GPON_GEARBOX_2);

	writel(0x00000009U, pon->wan_top + WAN_TOP_SERDES_OVERSAMPLE_CTRL);

	v = (4U << WAN_MISC_2_RX_OSR_SHIFT) | (7U << WAN_MISC_2_TX_OSR_SHIFT);
	writel(v, pon->wan_top + WAN_TOP_MISC_2);
	writel(WAN_SERDES_PLL_CTL_50MHZ, pon->wan_top + WAN_TOP_SERDES_PLL_CTL);
	serdes_release_misc2_resets_locked(pon, v);

	writel(WAN_MISC_0_REFIN_EN, pon->wan_top + WAN_TOP_MISC_0);
	writel(0U, pon->wan_top + WAN_TOP_MISC_1);

	v = readl(pon->wan_top + WAN_TOP_MISC_3);
	v &= ~(WAN_MISC_3_LASER_OE | WAN_MISC_3_WAN_IF_SEL |
	       WAN_MISC_3_WAN_IF_SEL_HS | WAN_MISC_3_LASER_MODE_MASK |
	       WAN_MISC_3_LASER_INVERT);
	if (pon->lbe_active_low)
		v |= WAN_MISC_3_LASER_INVERT;
	v |= WAN_MISC_3_WAN_IF_SEL |
	     (WAN_MISC_3_LASER_MODE_GPON << WAN_MISC_3_LASER_MODE_SHIFT);
	writel(v, pon->wan_top + WAN_TOP_MISC_3);

	/* Step A2 — Eagle ONU10G PMI sequence */
	ret = eagle_pmi_apply_seq_locked(pon, eagle_gpon_pre_lock_ops,
					 ARRAY_SIZE(eagle_gpon_pre_lock_ops));
	if (ret)
		return ret;

	ret = eagle_wait_pll_lock_locked(pon, false);
	if (ret)
		return ret;

	ret = eagle_finish_lane_bringup_locked(pon, 0xffffU);
	if (ret)
		return ret;

	/* Step A3 — GPON Gearbox TX FIFO reset pulse & TOD */
	v = readl(pon->wan_top + WAN_TOP_GPON_GEARBOX_2);
	v = (v & ~(GENMASK(20, 16) | GENMASK(12, 8))) | (0x10U << 8);
	writel(v, pon->wan_top + WAN_TOP_GPON_GEARBOX_2);

	v = readl(pon->wan_top + WAN_TOP_GPON_GEARBOX_0);
	writel(v | WAN_GPON_GBOX_SW_RST_TXFIFO,
	       pon->wan_top + WAN_TOP_GPON_GEARBOX_0);
	udelay(10);
	writel(v & ~WAN_GPON_GBOX_SW_RST_TXFIFO,
	       pon->wan_top + WAN_TOP_GPON_GEARBOX_0);

	writel(0x0aU, pon->wan_top + WAN_TOP_TOD_CONFIG_0);
	writel(0x02U, pon->wan_top + WAN_TOP_TOD_CONFIG_0);

	serdes_set_laser_oe_locked(pon, false);
	return 0;
}

/* -------------------------------------------------------------------------
 * Mode B: XG-PON1 (9.95328 Gbps DS / 2.48832 Gbps US, BCM68560_B1 Full-Rate
 * Dual-PLL0 + PLL1 @ 9.95328 GHz) — Exact 46-step sequence (§4.5)
 * ------------------------------------------------------------------------- */

static const struct eagle_pmi_op eagle_xgpon_pre_lock_ops[] = {
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_9, 0x0000U, 0x0004U }, /* #1  PLL0 ON */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_9, 0x0000U, 0x0004U }, /* #2  PLL1 ON */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_1, 0x0000U, 0x00c0U }, /* #3  PLL0 VCO */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_1, 0x0000U, 0x00c0U }, /* #4  PLL1 VCO */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_4, 0x5077U, 0xffffU }, /* #5  PLL0 div */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_4, 0x5077U, 0xffffU }, /* #6  PLL1 div */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_7, 0x432cU, 0xffffU }, /* #7  PLL0 frac */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_7, 0x432cU, 0xffffU }, /* #8  PLL1 frac */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_8, 0x8c70U, 0xffffU }, /* #9  PLL0 N199 */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_8, 0x8c70U, 0xffffU }, /* #10 PLL1 N199 */
	{ 0x0800U, EAGLE_REG_PLL_SELECT,     0x0002U, 0x0003U }, /* #11 Dual-PLL */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x000aU, 0x001eU }, /* #12 PLL0 init */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0001U, 0x0001U }, /* #13 PLL0 cal */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_0, 0x0800U, 0x0800U }, /* #14 PLL0 VCO */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0001U, 0x0001U }, /* #15 PLL1 cal */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_0, 0x0800U, 0x0800U }, /* #16 PLL1 VCO */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0000U, 0x001eU }, /* #17 PLL0 dual */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0000U, 0x001eU }, /* #18 PLL1 dual */
	{ 0x0800U, EAGLE_REG_TX_PI_LMM,      0x0003U, 0x0007U }, /* #19 TX param3 */
	{ 0x0800U, EAGLE_REG_OSR_MODE_CTRL,  0xc040U, 0xffffU }, /* #20 TX=4,RX=0 */
	{ 0x0800U, EAGLE_REG_TX_PI_CTRL_0,   0x5003U, 0xffffU }, /* #21 TX PI ctl */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_0,     0x0004U, 0x0004U }, /* #22 CDR ctl0 */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_2,     0x0000U, 0x0300U }, /* #23 CDR prop */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_0,     0x0000U, 0x0040U }, /* #24 CDR integ */
	{ 0x0800U, EAGLE_REG_DSC_SM_CTRL_7,  0x0000U, 0xff0fU }, /* #25 DSC ctrl7 */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_0,     0x0000U, 0x0080U }, /* #26 clr ovr */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_1,     0x02b2U, 0xffffU }, /* #27 CDR ctl1 */
	{ 0x0800U, EAGLE_REG_DSC_SM_CTRL_8,  0x0000U, 0x030fU }, /* #28 DSC ctrl8 */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_0,     0x0001U, 0x0001U }, /* #29 freq en */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_2,     0x0000U, 0x0002U }, /* #30 pherr */
	{ 0x0800U, EAGLE_REG_CDR_CTRL_2,     0x00f0U, 0x00f0U }, /* #31 mult_2 */
	{ 0x0800U, EAGLE_REG_RX_AFE_PEAKING, 0x0007U, 0x000fU }, /* #32 peaking */
	{ 0x0800U, EAGLE_REG_RX_AFE_CTLE,    0x0003U, 0x0007U }, /* #33 CTLE */
	{ 0x0800U, EAGLE_REG_RX_AFE_VGA,     0x8100U, 0xbfffU }, /* #34 VGA */
	{ 0x0800U, EAGLE_REG_TX_FED_SUBRATE, 0x0000U, 0x0100U }, /* #35 full-rate */
	{ 0x0800U, EAGLE_REG_TX_FIR_CTRL,    0x0026U, 0x007fU }, /* #36 TX FIR B1 */
	{ 0x0800U, EAGLE_REG_TX_DRIVER,      0xa804U, 0xffffU }, /* #37 TX driver */
	{ 0x0800U, EAGLE_REG_CORE_PLL_DP_RST, 0x2000U, 0x2000U }, /* #38 rel PLL0 */
	{ 0x0900U, EAGLE_REG_CORE_PLL_DP_RST, 0x2000U, 0x2000U }, /* #39 rel PLL1 */
};

static void reset_ngpon_rx_fifo_locked(struct bcm6856_pon_dev *pon)
{
	u32 v;

	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	v = (v & ~GENMASK(27, 24)) | (8U << 24);
	v |= WAN_NGPON_RX_CTL_0_RSTN | WAN_NGPON_RX_CTL_0_PTR_LD |
	     WAN_NGPON_RX_CTL_0_SER_FLIP | WAN_NGPON_RX_CTL_0_RXMODE |
	     WAN_NGPON_RX_CTL_0_RXEN;
	writel(v, pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	udelay(5);
	v &= ~WAN_NGPON_RX_CTL_0_PTR_LD;
	writel(v, pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
}

static void reset_ngpon_tx_fifo_locked(struct bcm6856_pon_dev *pon)
{
	u32 v;

	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
	v = (v & ~(GENMASK(19, 16) | GENMASK(12, 8))) | (8U << 16);
	v |= WAN_NGPON_TX_CTL_TXEN | WAN_NGPON_TX_CTL_VLD_FLIP |
	     WAN_NGPON_TX_CTL_SER_FLIP | WAN_NGPON_TX_CTL_VLD_PTR_LD |
	     WAN_NGPON_TX_CTL_PTR_LD;
	writel(v, pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
	udelay(5);
	v &= ~(WAN_NGPON_TX_CTL_VLD_PTR_LD | WAN_NGPON_TX_CTL_PTR_LD);
	writel(v, pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
}

static int serdes_bringup_xgpon_locked(struct bcm6856_pon_dev *pon)
{
	u32 v;
	int ret;

	/* Step B1 — WAN_TOP setup */
	serdes_set_laser_oe_locked(pon, false);
	serdes_ensure_rescal_locked(pon);

	/* Quiet non-NGPON 10G-EPON gearbox */
	v = readl(pon->wan_top + WAN_TOP_TEN_G_GEARBOX);
	writel(v & ~WAN_TEN_G_GBOX_CLK_EN,
	       pon->wan_top + WAN_TOP_TEN_G_GEARBOX);

	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	v &= ~(WAN_NGPON_RX_CTL_0_FRC_HUNT | WAN_NGPON_RX_CTL_0_OUT_FLIP);
	writel(v, pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);

	/*
	 * Enable NGPON_GBOX_TX_CTL.TXEN strictly for TX clock/FIFO UBUS safety;
	 * optical laser emission remains 4-way blocked (GPIO12=0, Soft TX Dis=1,
	 * FORCE_LBE=0x1, MISC_3.laser_oe=0).
	 */
	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
	writel(v | WAN_NGPON_TX_CTL_TXEN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);

	writel(0x00000006U, pon->wan_top + WAN_TOP_SERDES_OVERSAMPLE_CTRL);

	v = (2U << WAN_MISC_2_NGPON_RX_CLK_SHIFT) |
	    (1U << WAN_MISC_2_NGPON_TX_CLK_SHIFT);
	writel(v, pon->wan_top + WAN_TOP_MISC_2);
	writel(WAN_SERDES_PLL_CTL_50MHZ, pon->wan_top + WAN_TOP_SERDES_PLL_CTL);
	serdes_release_misc2_resets_locked(pon, v);

	writel(WAN_MISC_0_REFIN_EN, pon->wan_top + WAN_TOP_MISC_0);
	writel(0U, pon->wan_top + WAN_TOP_MISC_1);

	v = readl(pon->wan_top + WAN_TOP_MISC_3);
	v &= ~(WAN_MISC_3_LASER_OE | WAN_MISC_3_WAN_IF_SEL |
	       WAN_MISC_3_WAN_IF_SEL_HS | WAN_MISC_3_LASER_MODE_MASK |
	       WAN_MISC_3_LASER_INVERT);
	if (pon->lbe_active_low)
		v |= WAN_MISC_3_LASER_INVERT;
	v |= WAN_MISC_3_WAN_IF_SEL | WAN_MISC_3_WAN_IF_SEL_HS |
	     (WAN_MISC_3_LASER_MODE_NGPON << WAN_MISC_3_LASER_MODE_SHIFT);
	writel(v, pon->wan_top + WAN_TOP_MISC_3);

	/* Step B2 — Eagle ONU10G Dual-PLL PMI sequence */
	ret = eagle_pmi_apply_seq_locked(pon, eagle_xgpon_pre_lock_ops,
					 ARRAY_SIZE(eagle_xgpon_pre_lock_ops));
	if (ret)
		return ret;

	ret = eagle_wait_pll_lock_locked(pon, true);
	if (ret)
		return ret;

	ret = eagle_finish_lane_bringup_locked(pon, 0xffffU);
	if (ret)
		return ret;

	/* Step B3 — NGPON Gearbox RX/TX FIFO reset & TOD */
	reset_ngpon_rx_fifo_locked(pon);
	reset_ngpon_tx_fifo_locked(pon);

	writel(0x0bU, pon->wan_top + WAN_TOP_TOD_CONFIG_0);
	writel(0x03U, pon->wan_top + WAN_TOP_TOD_CONFIG_0);

	serdes_set_laser_oe_locked(pon, false);
	return 0;
}

/* -------------------------------------------------------------------------
 * Mode C: 1G-EPON (1.25 Gbps DS / 1.25 Gbps US, Single PLL0 @ 10.000 GHz)
 * Exact 33-step Eagle ONU10G PMI + WAN_TOP sequence (§4.5)
 * ------------------------------------------------------------------------- */

static const struct eagle_pmi_op eagle_epon1g_pre_lock_ops[] = {
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_9, 0x0000U, 0x0004U }, /* #1  PLL0 ON */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_9, 0x0004U, 0x0004U }, /* #2  PLL1 OFF */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_1, 0x0000U, 0x00c0U }, /* #3  VCO=0 */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_4, 0x4000U, 0x7300U }, /* #4  int cfg */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_7, 0x0000U, 0xffffU }, /* #5  frac=0 */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_8, 0xcc80U, 0xfff3U }, /* #6  N=200 */
	{ 0x0800U, EAGLE_REG_PLL_CAL_CTL_7,  0x0005U, 0x000fU }, /* #7  mode=5 */
	{ 0x0800U, EAGLE_REG_PLL_SELECT,     0x0000U, 0x0003U }, /* #8  PLL0 only */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x000aU, 0x001eU }, /* #9  single */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0001U, 0x0001U }, /* #10 cal en */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_0, 0x0800U, 0x0800U }, /* #11 VCO/CP */
	{ 0x0800U, EAGLE_REG_TX_PI_LMM,      0x0000U, 0x0007U }, /* #12 param=0 */
	{ 0x0800U, EAGLE_REG_OSR_MODE_CTRL,  0xc077U, 0xffffU }, /* #13 TX=7,RX=7 */
	{ 0x08ffU, EAGLE_REG_TX_PI_CTRL_0,   0x2003U, 0xffffU }, /* #14 EPON PI */
	{ 0x08ffU, EAGLE_REG_CDR_CTRL_0,     0x0005U, 0x7ff7U }, /* #15 CDR ctl0 */
	{ 0x08ffU, EAGLE_REG_CDR_CTRL_2,     0x00f0U, 0x1ff3U }, /* #16 CDR ctl2 */
	{ 0x08ffU, EAGLE_REG_DSC_SM_CTRL_7,  0x0000U, 0xffffU }, /* #17 DSC ctl7 */
	{ 0x08ffU, EAGLE_REG_CDR_CTRL_1,     0x0690U, 0xffffU }, /* #18 CDR ctl1 */
	{ 0x08ffU, EAGLE_REG_DSC_SM_CTRL_8,  0x0010U, 0xcfffU }, /* #19 DSC ctl8 */
	{ 0x0800U, EAGLE_REG_RX_AFE_PEAKING, 0x0007U, 0x000fU }, /* #20 peaking */
	{ 0x0800U, EAGLE_REG_RX_AFE_CTLE,    0x0003U, 0x0007U }, /* #21 CTLE */
	{ 0x0800U, EAGLE_REG_RX_AFE_VGA,     0x8100U, 0xbfffU }, /* #22 VGA */
	{ 0x08ffU, EAGLE_REG_TX_FIR_CTRL,    0x0000U, 0x007eU }, /* #23 TX FIR=0 */
	{ 0x08ffU, EAGLE_REG_TX_DRIVER,      0x0000U, 0x0007U }, /* #24 TX drv=0 */
	{ 0x0800U, EAGLE_REG_CORE_PLL_DP_RST, 0x2000U, 0x6000U }, /* #25 rel PLL0 */
};

static int serdes_bringup_epon1g_locked(struct bcm6856_pon_dev *pon)
{
	u32 v, mem_reb;
	int ret;

	/* Step C1 — WAN_TOP setup */
	serdes_set_laser_oe_locked(pon, false);
	serdes_ensure_rescal_locked(pon);

	/* Quiet non-1G-EPON gearboxes */
	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	writel(v & ~WAN_NGPON_RX_CTL_0_RXEN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
	writel(v & ~WAN_NGPON_TX_CTL_TXEN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
	v = readl(pon->wan_top + WAN_TOP_TEN_G_GEARBOX);
	writel(v & ~WAN_TEN_G_GBOX_CLK_EN,
	       pon->wan_top + WAN_TOP_TEN_G_GEARBOX);

	mem_reb = readl(pon->wan_top + WAN_TOP_MISC_3) & WAN_MISC_3_MEM_REB;
	writel(0U, pon->wan_top + WAN_TOP_MISC_0);
	writel(0U, pon->wan_top + WAN_TOP_MISC_1);
	writel(0U, pon->wan_top + WAN_TOP_MISC_2);
	writel(mem_reb | (pon->lbe_active_low ? WAN_MISC_3_LASER_INVERT : 0U),
	       pon->wan_top + WAN_TOP_MISC_3);
	writel(0U, pon->wan_top + WAN_TOP_SERDES_PLL_CTL);
	writel(0U, pon->wan_top + WAN_TOP_SERDES_PRAM_CTL);

	writel(WAN_SERDES_PLL_CTL_50MHZ, pon->wan_top + WAN_TOP_SERDES_PLL_CTL);
	serdes_release_misc2_resets_locked(pon, 0U);

	v = readl(pon->wan_top + WAN_TOP_MISC_2);
	v |= WAN_MISC_2_AE_2P5_CLK |
	     (7U << WAN_MISC_2_RX_OSR_SHIFT) |
	     (7U << WAN_MISC_2_TX_OSR_SHIFT);
	writel(v, pon->wan_top + WAN_TOP_MISC_2);

	v = readl(pon->wan_top + WAN_TOP_MISC_0);
	writel(v & ~WAN_MISC_0_EPON_RX_WIDTH_2G, pon->wan_top + WAN_TOP_MISC_0);

	v = mem_reb |
	    (pon->lbe_active_low ? WAN_MISC_3_LASER_INVERT : 0U) |
	    (WAN_MISC_3_LASER_MODE_EPON1G << WAN_MISC_3_LASER_MODE_SHIFT);
	writel(v, pon->wan_top + WAN_TOP_MISC_3);

	writel(0x00000002U, pon->wan_top + WAN_TOP_SERDES_OVERSAMPLE_CTRL);

	/* Step C2 — Eagle ONU10G PMI sequence */
	ret = eagle_pmi_apply_seq_locked(pon, eagle_epon1g_pre_lock_ops,
					 ARRAY_SIZE(eagle_epon1g_pre_lock_ops));
	if (ret)
		return ret;

	ret = eagle_wait_pll_lock_locked(pon, false);
	if (ret)
		return ret;

	ret = eagle_finish_lane_bringup_locked(pon, 0x00c0U);
	if (ret)
		return ret;

	/* Step C3 — TOD */
	writel(0x08U, pon->wan_top + WAN_TOP_TOD_CONFIG_0);
	writel(0x00U, pon->wan_top + WAN_TOP_TOD_CONFIG_0);

	serdes_set_laser_oe_locked(pon, false);
	return 0;
}

/* -------------------------------------------------------------------------
 * Mode D: 10G-EPON Asym (10.3125 Gbps DS / 1.25 Gbps US, Dual-PLL0=10.000G
 * + PLL1=10.3125G) — Exact 42-step Eagle ONU10G PMI + WAN_TOP sequence (§4.5)
 * ------------------------------------------------------------------------- */

static const struct eagle_pmi_op eagle_epon10g_asym_pre_lock_ops[] = {
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_9, 0x0000U, 0x0004U }, /* #1  PLL0 ON */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_9, 0x0000U, 0x0004U }, /* #2  PLL1 ON */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_1, 0x0000U, 0x00c0U }, /* #3  PLL0 VCO */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_4, 0x5000U, 0x7300U }, /* #4  PLL0 cfg */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_7, 0x0000U, 0xffffU }, /* #5  PLL0 frac */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_8, 0xcc80U, 0xfff3U }, /* #6  PLL0 10G */
	{ 0x0800U, EAGLE_REG_PLL_CAL_CTL_7,  0x0005U, 0x000fU }, /* #7  mode=5 */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_1, 0x0000U, 0x00c0U }, /* #8  PLL1 VCO */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_4, 0x5000U, 0x7300U }, /* #9  PLL1 cfg */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_7, 0x0000U, 0xffffU }, /* #10 PLL1 frac */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_8, 0xcce1U, 0xfff3U }, /* #11 PLL1 10.3125G */
	{ 0x0900U, EAGLE_REG_PLL_CAL_CTL_7,  0x0005U, 0x000fU }, /* #12 mode=5 */
	{ 0x0800U, EAGLE_REG_PLL_SELECT,     0x0002U, 0x0003U }, /* #13 Dual-PLL */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x000aU, 0x001eU }, /* #14 PLL0 init */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0001U, 0x0001U }, /* #15 PLL0 cal */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_0, 0x0800U, 0x0800U }, /* #16 PLL0 VCO */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0001U, 0x0001U }, /* #17 PLL1 cal */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_0, 0x0800U, 0x0800U }, /* #18 PLL1 VCO */
	{ 0x0800U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0000U, 0x001eU }, /* #19 PLL0 clr */
	{ 0x0900U, EAGLE_REG_AMS_PLL_CTRL_2, 0x0000U, 0x001eU }, /* #20 PLL1 clr */
	{ 0x0800U, EAGLE_REG_TX_PI_LMM,      0x0005U, 0x0007U }, /* #21 param=5 */
	{ 0x0800U, EAGLE_REG_OSR_MODE_CTRL,  0xc070U, 0xffffU }, /* #22 TX=7,RX=0 */
	{ 0x08ffU, EAGLE_REG_TX_PI_CTRL_0,   0x2003U, 0xffffU }, /* #23 EPON PI */
	{ 0x08ffU, EAGLE_REG_CDR_CTRL_0,     0x0005U, 0x7ff7U }, /* #24 CDR ctl0 */
	{ 0x08ffU, EAGLE_REG_CDR_CTRL_2,     0x0030U, 0x1ff3U }, /* #25 10G=0x30 */
	{ 0x08ffU, EAGLE_REG_DSC_SM_CTRL_7,  0x0000U, 0xffffU }, /* #26 DSC ctl7 */
	{ 0x08ffU, EAGLE_REG_CDR_CTRL_1,     0x0690U, 0xffffU }, /* #27 CDR ctl1 */
	{ 0x08ffU, EAGLE_REG_DSC_SM_CTRL_8,  0x0010U, 0xcfffU }, /* #28 DSC ctl8 */
	{ 0x0800U, EAGLE_REG_RX_AFE_PEAKING, 0x0007U, 0x000fU }, /* #29 peaking */
	{ 0x0800U, EAGLE_REG_RX_AFE_CTLE,    0x0003U, 0x0007U }, /* #30 CTLE */
	{ 0x0800U, EAGLE_REG_RX_AFE_VGA,     0x8100U, 0xbfffU }, /* #31 VGA */
	{ 0x08ffU, EAGLE_REG_TX_FIR_CTRL,    0x0000U, 0x007eU }, /* #32 TX FIR=0 */
	{ 0x08ffU, EAGLE_REG_TX_DRIVER,      0x0007U, 0x0007U }, /* #33 TX drv=7 */
	{ 0x0800U, EAGLE_REG_CORE_PLL_DP_RST, 0x2000U, 0x6000U }, /* #34 rel PLL0 */
	{ 0x0900U, EAGLE_REG_CORE_PLL_DP_RST, 0x2000U, 0x6000U }, /* #35 rel PLL1 */
};

static int serdes_bringup_epon10g_asym_locked(struct bcm6856_pon_dev *pon)
{
	u32 v, mem_reb;
	int ret;

	/* Step D1 — WAN_TOP setup */
	serdes_set_laser_oe_locked(pon, false);
	serdes_ensure_rescal_locked(pon);

	/* Quiet NGPON gearboxes */
	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	writel(v & ~WAN_NGPON_RX_CTL_0_RXEN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
	writel(v & ~WAN_NGPON_TX_CTL_TXEN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);

	mem_reb = readl(pon->wan_top + WAN_TOP_MISC_3) & WAN_MISC_3_MEM_REB;
	writel(0U, pon->wan_top + WAN_TOP_MISC_0);
	writel(0U, pon->wan_top + WAN_TOP_MISC_1);
	writel(0U, pon->wan_top + WAN_TOP_MISC_2);
	writel(mem_reb | (pon->lbe_active_low ? WAN_MISC_3_LASER_INVERT : 0U),
	       pon->wan_top + WAN_TOP_MISC_3);
	writel(0U, pon->wan_top + WAN_TOP_SERDES_PLL_CTL);
	writel(0U, pon->wan_top + WAN_TOP_SERDES_PRAM_CTL);

	writel(WAN_SERDES_PLL_CTL_50MHZ, pon->wan_top + WAN_TOP_SERDES_PLL_CTL);
	serdes_release_misc2_resets_locked(pon, 0U);

	v = readl(pon->wan_top + WAN_TOP_MISC_2);
	v &= ~(WAN_MISC_2_RX_OSR_MASK | WAN_MISC_2_TX_OSR_MASK);
	v |= WAN_MISC_2_AE_2P5_CLK | (7U << WAN_MISC_2_TX_OSR_SHIFT);
	writel(v, pon->wan_top + WAN_TOP_MISC_2);

	v = readl(pon->wan_top + WAN_TOP_MISC_0);
	writel(v & ~WAN_MISC_0_EPON_RX_WIDTH_2G, pon->wan_top + WAN_TOP_MISC_0);

	v = mem_reb |
	    (pon->lbe_active_low ? WAN_MISC_3_LASER_INVERT : 0U) |
	    WAN_MISC_3_WAN_IF_SEL_HS |
	    (WAN_MISC_3_LASER_MODE_EPON10G << WAN_MISC_3_LASER_MODE_SHIFT);
	writel(v, pon->wan_top + WAN_TOP_MISC_3);

	v = readl(pon->wan_top + WAN_TOP_TEN_G_GEARBOX);
	v &= ~GENMASK(10, 5);
	v |= WAN_TEN_G_GBOX_RX_CGEN_RSTN | WAN_TEN_G_GBOX_TX_CGEN_RSTN |
	     WAN_TEN_G_GBOX_RX_GBOX_RSTN | WAN_TEN_G_GBOX_TX_GBOX_RSTN |
	     WAN_TEN_G_GBOX_CLK_EN;
	writel(v, pon->wan_top + WAN_TOP_TEN_G_GEARBOX);

	writel(0x00000002U, pon->wan_top + WAN_TOP_SERDES_OVERSAMPLE_CTRL);

	/* Step D2 — Eagle ONU10G Dual-PLL PMI sequence */
	ret = eagle_pmi_apply_seq_locked(pon, eagle_epon10g_asym_pre_lock_ops,
					 ARRAY_SIZE(eagle_epon10g_asym_pre_lock_ops));
	if (ret)
		return ret;

	ret = eagle_wait_pll_lock_locked(pon, true);
	if (ret)
		return ret;

	ret = eagle_finish_lane_bringup_locked(pon, 0x00c0U);
	if (ret)
		return ret;

	/* Step D3 — TOD */
	writel(0x09U, pon->wan_top + WAN_TOP_TOD_CONFIG_0);
	writel(0x01U, pon->wan_top + WAN_TOP_TOD_CONFIG_0);

	serdes_set_laser_oe_locked(pon, false);
	return 0;
}

static void serdes_park_off_locked(struct bcm6856_pon_dev *pon)
{
	u32 v;

	serdes_set_laser_oe_locked(pon, false);

	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	writel(v & ~WAN_NGPON_RX_CTL_0_RXEN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);

	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
	writel(v & ~WAN_NGPON_TX_CTL_TXEN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);

	v = readl(pon->wan_top + WAN_TOP_TEN_G_GEARBOX);
	writel(v & ~WAN_TEN_G_GBOX_CLK_EN,
	       pon->wan_top + WAN_TOP_TEN_G_GEARBOX);

	v = readl(pon->wan_top + WAN_TOP_GPON_GEARBOX_0);
	writel(v | WAN_GPON_GBOX_SW_RST_TXFIFO,
	       pon->wan_top + WAN_TOP_GPON_GEARBOX_0);

	v = readl(pon->wan_top + WAN_TOP_MISC_3);
	v &= ~(WAN_MISC_3_LASER_OE | WAN_MISC_3_WAN_IF_SEL |
	       WAN_MISC_3_WAN_IF_SEL_HS | WAN_MISC_3_LASER_MODE_MASK |
	       WAN_MISC_3_LASER_INVERT);
	if (pon->lbe_active_low)
		v |= WAN_MISC_3_LASER_INVERT;
	writel(v, pon->wan_top + WAN_TOP_MISC_3);

	/*
	 * Power down PLL0 & PLL1 via PMI while leaving MISC_2 resets released
	 * so PMI bus diagnostics remain accessible without timeouts.
	 */
	if (pon->serdes.pmi_ok &&
	    (readl(pon->wan_top + WAN_TOP_MISC_2) & WAN_MISC_2_ALL_RSTB_MASK) ==
	    WAN_MISC_2_ALL_RSTB_MASK) {
		(void)pmi_wr_locked(pon, WAN_PMI_LANE_PLL0,
				    EAGLE_REG_AMS_PLL_CTRL_9, 0x0004U, 0x0004U);
		(void)pmi_wr_locked(pon, WAN_PMI_LANE_PLL1,
				    EAGLE_REG_AMS_PLL_CTRL_9, 0x0004U, 0x0004U);
	}

	pon->serdes.dual_pll_mode = false;
	pon->serdes.pll0_locked = false;
	pon->serdes.pll1_locked = false;
	WRITE_ONCE(pon->serdes.serdes_pll_lock, false);
	pon->serdes.cdr_locked = false;
	WRITE_ONCE(pon->serdes.mac_clocked, false);
	WRITE_ONCE(pon->mac.mac_regs_safe, false);
}

/* -------------------------------------------------------------------------
 * Safe Register, PMI Lock & XRDP WAN BBH Refresh (NEVER touches unclocked MAC)
 * ------------------------------------------------------------------------- */

static void serdes_refresh_locked(struct bcm6856_pon_dev *pon)
{
	struct bcm6856_serdes_state *s = &pon->serdes;
	u32 bpcm_val = 0;

	if (pon->wan_top) {
		bool hw_pll0, hw_pll1, pmi_pll0, pmi_pll1;
		bool resets_up, mode_active;

		s->rescal_status = readl(pon->wan_top + WAN_TOP_RESCAL_STATUS_0);
		s->rescal_done = !!(s->rescal_status & WAN_RESCAL_STATUS_0_DONE);
		s->pll_ctl = readl(pon->wan_top + WAN_TOP_SERDES_PLL_CTL);
		s->misc_0 = readl(pon->wan_top + WAN_TOP_MISC_0);
		s->misc_1 = readl(pon->wan_top + WAN_TOP_MISC_1);
		s->misc_2 = readl(pon->wan_top + WAN_TOP_MISC_2);
		s->misc_3 = readl(pon->wan_top + WAN_TOP_MISC_3);
		s->gpon_gearbox_0 = readl(pon->wan_top + WAN_TOP_GPON_GEARBOX_0);
		s->gpon_gearbox_status =
			readl(pon->wan_top + WAN_TOP_GPON_GEARBOX_STATUS);
		s->ngpon_rx_ctl_0 =
			readl(pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
		s->ngpon_tx_ctl =
			readl(pon->wan_top + WAN_TOP_NGPON_GBOX_TX_CTL);
		s->ngpon_status =
			readl(pon->wan_top + WAN_TOP_NGPON_GBOX_STATUS);
		s->ten_g_gearbox = readl(pon->wan_top + WAN_TOP_TEN_G_GEARBOX);
		s->serdes_status_0 =
			readl(pon->wan_top + WAN_TOP_SERDES_STATUS);
		s->serdes_status_1 = s->gpon_gearbox_status;

		resets_up = (s->misc_2 & WAN_MISC_2_ALL_RSTB_MASK) ==
			    WAN_MISC_2_ALL_RSTB_MASK;
		if (s->pmi_ok && resets_up) {
			u16 v = 0;

			if (!pmi_rd_locked(pon, WAN_PMI_LANE_PLL0,
					   EAGLE_REG_PLL_CAL_STATUS, &v))
				s->pmi_pll0_sts = v;
			if (s->dual_pll_mode) {
				if (!pmi_rd_locked(pon, WAN_PMI_LANE_PLL1,
						   EAGLE_REG_PLL_CAL_STATUS, &v))
					s->pmi_pll1_sts = v;
			} else {
				s->pmi_pll1_sts = 0;
			}
			if (!pmi_rd_locked(pon, WAN_PMI_LANE_PLL0,
					   EAGLE_REG_CDR_STATUS, &v))
				s->pmi_cdr_sts = v;
		} else {
			s->pmi_pll0_sts = 0;
			s->pmi_pll1_sts = 0;
			s->pmi_cdr_sts = 0;
		}

		hw_pll0 = !!(s->serdes_status_0 & WAN_SERDES_STS_PLL0_LOCK);
		hw_pll1 = !!(s->serdes_status_0 & WAN_SERDES_STS_PLL1_LOCK);
		pmi_pll0 = s->pmi_ok &&
			   ((s->pmi_pll0_sts & WAN_PMI_PLL_LOCK_MASK) ==
			    WAN_PMI_PLL_LOCK_GOOD);
		pmi_pll1 = s->pmi_ok &&
			   ((s->pmi_pll1_sts & WAN_PMI_PLL_LOCK_MASK) ==
			    WAN_PMI_PLL_LOCK_GOOD);

		s->pll0_locked = hw_pll0 && pmi_pll0;
		s->pll1_locked = s->dual_pll_mode ? (hw_pll1 && pmi_pll1) : false;
		WRITE_ONCE(s->serdes_pll_lock, s->dual_pll_mode ?
			   (s->pll0_locked && s->pll1_locked) :
			   s->pll0_locked);
		s->rx_clk_valid = !!(s->serdes_status_0 &
				     WAN_SERDES_STS_RX_CLK_VLD);
		s->tx_clk_valid = !!(s->serdes_status_0 &
				     WAN_SERDES_STS_TX_CLK_VLD);
		s->cdr_locked = !!(s->pmi_cdr_sts & BIT(0)) ||
				!!(s->serdes_status_0 & WAN_SERDES_STS_RX_LOCK);

		mode_active = (s->auto_probe_mode == BCM6856_PON_MODE_XGPON ||
			       s->auto_probe_mode == BCM6856_PON_MODE_GPON ||
			       s->auto_probe_mode == BCM6856_PON_MODE_EPON_D10G ||
			       s->auto_probe_mode == BCM6856_PON_MODE_EPON);

		/*
		 * Guard unclocked PON MAC MMIO reads against UBUS stalls:
		 * MAC is clocked iff active mode programmed, resets up, and
		 * required Eagle ONU10G PLL(s) are locked via BOTH PMI and HW.
		 */
		WRITE_ONCE(s->mac_clocked, mode_active && resets_up &&
			   s->serdes_pll_lock &&
			   !(s->misc_2 & (WAN_MISC_2_LN_TX_PWRDN |
					  WAN_MISC_2_LN_RX_PWRDN)));
	}

	if (pon->bbh_tx_wan && pon->bbh_rx_wan) {
		s->bbh_tx_wan_0 = readl(pon->bbh_tx_wan + 0x00);
		s->bbh_rx_wan_0 = readl(pon->bbh_rx_wan + 0x00);
		s->bbh_wan_ok = true;
	} else {
		s->bbh_wan_ok = false;
	}

	if (!bcm6856_xrdp_bpcm_read(BCM6856_BPCM_DEV_WAN,
				    BCM6856_BPCM_WAN_CFG_REG, &bpcm_val))
		s->bpcm_wan_cfg = bpcm_val;
}

void bcm6856_pon_serdes_refresh(struct bcm6856_pon_dev *pon)
{
	if (!pon)
		return;

	mutex_lock(&pon->serdes_lock);
	serdes_refresh_locked(pon);
	mutex_unlock(&pon->serdes_lock);
}

/* -------------------------------------------------------------------------
 * Mode Configuration Entry Point (xgpon / gpon / epon-d10g / epon / auto / off)
 * ------------------------------------------------------------------------- */

static const enum bcm6856_pon_mode bcm6856_auto_probe_order[] = {
	BCM6856_PON_MODE_XGPON,
	BCM6856_PON_MODE_EPON_D10G,
	BCM6856_PON_MODE_GPON,
	BCM6856_PON_MODE_EPON,
};

static int serdes_program_hw_mode_locked(struct bcm6856_pon_dev *pon,
					 enum bcm6856_pon_mode hw_mode)
{
	int ret;

	/* Resetting MISC_2 clears Eagle internal digital loopback */
	pon->serdes.dig_lpbk = false;
	pon->mac.laser_inhibit_mask &= ~PON_LASER_INH_LOOPBACK;
	pon->serdes.auto_probe_mode = hw_mode;

	switch (hw_mode) {
	case BCM6856_PON_MODE_GPON:
		ret = serdes_bringup_gpon_locked(pon);
		break;
	case BCM6856_PON_MODE_XGPON:
		ret = serdes_bringup_xgpon_locked(pon);
		break;
	case BCM6856_PON_MODE_EPON:
		ret = serdes_bringup_epon1g_locked(pon);
		break;
	case BCM6856_PON_MODE_EPON_D10G:
		ret = serdes_bringup_epon10g_asym_locked(pon);
		break;
	case BCM6856_PON_MODE_OFF:
	default:
		serdes_park_off_locked(pon);
		ret = 0;
		break;
	}

	serdes_refresh_locked(pon);
	return ret;
}

int bcm6856_pon_serdes_configure_mode(struct bcm6856_pon_dev *pon,
				      enum bcm6856_pon_mode mode)
{
	enum bcm6856_pon_mode hw_mode;
	int ret;

	if (!pon || !pon->wan_top)
		return -ENODEV;

	/* Always disarm laser_oe & force LBE inactive before changing PON mode */
	bcm6856_pon_serdes_set_laser_oe(pon, false);

	/* GN28L97B TX burst driver is 2.5G max: hard-reject XGS-PON 10G US */
	if (mode == BCM6856_PON_MODE_XGSPON) {
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_HW_MODE_BLOCK;
		return -EOPNOTSUPP;
	}

	if (mode == BCM6856_PON_MODE_OFF)
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_HW_MODE_BLOCK;
	else
		pon->mac.laser_inhibit_mask &= ~PON_LASER_INH_HW_MODE_BLOCK;

	/*
	 * In AUTO mode, boot/park Eagle ONU10G in the optical head's default
	 * passive RX mode (XG-PON1 on 1577/1270 nm or Combo BoB, GPON on
	 * 1490/1310 nm BoB; laser strictly OFF) so silicon PLL lock is verified
	 * even on dark fiber.
	 */
	hw_mode = (mode == BCM6856_PON_MODE_AUTO) ?
		  bcm6856_pon_bob_default_mode(pon) : mode;

	mutex_lock(&pon->serdes_lock);
	if (mode == BCM6856_PON_MODE_AUTO) {
		pon->serdes.auto_probe_idx = 0;
		pon->serdes.auto_probe_next_jiffies = 0;
	} else {
		pon->serdes.auto_probe_next_jiffies = 0;
	}
	ret = serdes_program_hw_mode_locked(pon, hw_mode);
	mutex_unlock(&pon->serdes_lock);

	return ret;
}

/* -------------------------------------------------------------------------
 * Digital Loopback (PMI 0x0800:0xd0d2[0]) & NGPON LOF Fixup (§4.6)
 * ------------------------------------------------------------------------- */

int bcm6856_pon_serdes_set_dig_lpbk(struct bcm6856_pon_dev *pon, bool enable)
{
	int ret;

	if (!pon || !pon->wan_top)
		return -ENODEV;

	if (enable) {
		/* Strictly block optical laser across all 4 gates during loopback */
		pon->serdes.dig_lpbk = true;
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_LOOPBACK;
		bcm6856_pon_bob_force_laser_off(pon);

		ret = bcm6856_pon_pmi_write(pon,
					    WAN_PMI_MKADDR(WAN_PMI_LANE_PLL0,
							   EAGLE_REG_DIG_LPBK_CTRL),
					    0x0001U, 0x0001U);
		if (ret) {
			pon->serdes.dig_lpbk = false;
			pon->mac.laser_inhibit_mask &= ~PON_LASER_INH_LOOPBACK;
			return ret;
		}
		return 0;
	}

	ret = bcm6856_pon_pmi_write(pon,
				    WAN_PMI_MKADDR(WAN_PMI_LANE_PLL0,
						   EAGLE_REG_DIG_LPBK_CTRL),
				    0x0000U, 0x0001U);
	pon->serdes.dig_lpbk = false;
	pon->mac.laser_inhibit_mask &= ~PON_LASER_INH_LOOPBACK;
	return ret;
}

void bcm6856_pon_serdes_lof_fixup(struct bcm6856_pon_dev *pon)
{
	u32 v;

	if (!pon || !pon->wan_top || !pon->serdes.pmi_ok)
		return;

	mutex_lock(&pon->serdes_lock);

	/* 1. Eagle CDR re-acquisition kick (0xd002=0x0690, pulse 0xd001[7]) */
	(void)pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_CDR_CTRL_1,
			    0x0690U, 0xffffU);
	(void)pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_CDR_CTRL_0,
			    0x0080U, 0x0080U);
	udelay(5);
	(void)pmi_wr_locked(pon, WAN_PMI_LANE_PLL0, EAGLE_REG_CDR_CTRL_0,
			    0x0000U, 0x0080U);

	/* 2. Pulse NGPON_GBOX_RX_CTL_0[0] (cfNGponGboxRstN) */
	v = readl(pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	writel(v & ~WAN_NGPON_RX_CTL_0_RSTN,
	       pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	udelay(5);
	v |= WAN_NGPON_RX_CTL_0_RSTN;
	writel(v, pon->wan_top + WAN_TOP_NGPON_GBOX_RX_CTL_0);
	pon->serdes.ngpon_rx_ctl_0 = v;

	mutex_unlock(&pon->serdes_lock);
}

/* -------------------------------------------------------------------------
 * Real Silicon Passive wantypedet (ponmac_spec_serdes.md §5.2)
 *
 * Strictly RX-only (laser forced OFF via FORCE_LBE=0x1 + laser_oe=0).
 * Probes TEWA-1108V priority order:
 *   XG-PON1 -> 10G-EPON Asym (uncoded + RS-FEC) -> GPON -> 1G-EPON.
 * Every MAC register touch is strictly gated on (mac_clocked && serdes_pll_lock)
 * and, for EPON sub-blocks, verified EPON_TOP_RESET release bits.
 * ------------------------------------------------------------------------- */

static bool wantypedet_probe_xgpon(struct bcm6856_pon_dev *pon)
{
	static const u32 mac_modes[2] = { 0x00U, 0x0cU }; /* XG-PON1 (0), NGPON2 (3) */
	void __iomem *ng = pon->ngpon;
	bool synced = false;
	size_t pass;
	int i;

	if (!ng || !pon->serdes.mac_clocked || !pon->serdes.serdes_pll_lock)
		return false;

	for (pass = 0; pass < ARRAY_SIZE(mac_modes) && !synced; pass++) {
		u32 v;

		if (READ_ONCE(pon->stopping))
			break;

		writel(0U, ng + NGPON_RX_RCVR_CONFIG);
		msleep(20);

		v = readl(ng + NGPON_RX_SYNC_CFG);
		writel((v & ~0x0fffU) | 0x0232U, ng + NGPON_RX_SYNC_CFG);
		writel(0xc5e51840U, ng + NGPON_RX_PSYNC_MS);
		writel(0xfd59bb49U, ng + NGPON_RX_PSYNC_LS);
		writel(0x000097e0U, ng + NGPON_RX_FRAME_LEN);
		writel(0x00000202U, ng + NGPON_RX_PROP_SYNC_CFG);

		writel(mac_modes[pass], ng + NGPON_RX_RCVR_CONFIG);
		msleep(20);
		writel(mac_modes[pass] | BIT(0), ng + NGPON_RX_RCVR_CONFIG);

		/* Poll up to 600 ms in 50 ms slices; return immediately on sync */
		for (i = 0; i < 12; i++) {
			if (READ_ONCE(pon->stopping))
				break;
			msleep(50);
			if (readl(ng + NGPON_RX_RCVR_STATUS) & BIT(0)) {
				synced = true;
				break;
			}
		}
	}

	/* Cleanly quiesce passive probe RX before returning to caller */
	writel(readl(ng + NGPON_RX_RCVR_CONFIG) & ~0x0000000dU,
	       ng + NGPON_RX_RCVR_CONFIG);
	return synced;
}

static bool wantypedet_probe_epon10g_asym(struct bcm6856_pon_dev *pon)
{
	void __iomem *et = pon->epon_top;
	bool synced = false;
	int i;

	if (!et || !pon->serdes.mac_clocked || !pon->serdes.serdes_pll_lock)
		return false;

	/* Hold EPON sub-blocks in reset, select 10G DS, then release XPCSRXRST_N */
	writel(0U, et + EPON_TOP_RESET);
	msleep(20);
	writel(0x1U, et + EPON_TOP_CONTROL);
	writel(EPON_TOP_RST_XPCSRX_N, et + EPON_TOP_RESET);
	if (!(readl(et + EPON_TOP_RESET) & EPON_TOP_RST_XPCSRX_N))
		return false;
	msleep(50);

	/* Pass 1: 10G-EPON uncoded (RS-FEC bypassed) */
	writel(0x0U, et + EPON_XPCSRX_RST);
	writel(0x4U, et + EPON_XPCSRX_FEC_CTL);
	writel(0x1U, et + EPON_XPCSRX_RST);
	msleep(50);
	writel(0x94U, et + EPON_XPCSRX_FRAMER_CTL);
	writel(0x7fcfffffU, et + EPON_XPCSRX_INT_STAT);

	for (i = 0; i < 12; i++) {
		if (READ_ONCE(pon->stopping))
			break;
		msleep(50);
		if (i >= 2 &&
		    (readl(et + EPON_XPCSRX_INT_STAT) & BIT(5)) &&
		    readl(et + EPON_XPCSRX_UNCODED_CNT) != 0U) {
			synced = true;
			break;
		}
	}

	/* Pass 2: 10G-EPON with RS-FEC(255,223) enabled (standard carrier OLT) */
	if (!synced && !READ_ONCE(pon->stopping)) {
		writel(0x0U, et + EPON_XPCSRX_RST);
		msleep(20);
		writel(0x13U, et + EPON_XPCSRX_FEC_CTL);
		writel(0x1U, et + EPON_XPCSRX_RST);
		msleep(50);
		writel(0x95U, et + EPON_XPCSRX_FRAMER_CTL);
		writel(0x7fcfffffU, et + EPON_XPCSRX_INT_STAT);

		for (i = 0; i < 12; i++) {
			if (READ_ONCE(pon->stopping))
				break;
			msleep(50);
			if (i >= 2 &&
			    (readl(et + EPON_XPCSRX_INT_STAT) & BIT(5)) &&
			    readl(et + EPON_XPCSRX_FEC_CNT) != 0U) {
				synced = true;
				break;
			}
		}
	}

	/* Cleanup XPCSRX & hold EPON_TOP reset until MAC subdriver initializes */
	writel(0x90U, et + EPON_XPCSRX_FRAMER_CTL);
	writel(0x0U, et + EPON_XPCSRX_RST);
	writel(0x0U, et + EPON_TOP_RESET);
	return synced;
}

static bool wantypedet_probe_gpon(struct bcm6856_pon_dev *pon)
{
	void __iomem *grx = pon->gpon_rx;
	u32 cfg, lof_p;
	int i, ok_streak = 0;
	bool synced = false;

	if (!grx || !pon->serdes.mac_clocked || !pon->serdes.serdes_pll_lock)
		return false;

	lof_p = readl(grx + GPON_RX_LOF_PARAMS);
	writel((lof_p & ~0xffU) | 0x14U, grx + GPON_RX_LOF_PARAMS);

	cfg = readl(grx + GPON_RX_RCVR_CONFIG);
	writel(cfg & ~BIT(2), grx + GPON_RX_RCVR_CONFIG);

	for (i = 0; i < 8; i++) {
		if (READ_ONCE(pon->stopping))
			break;
		msleep(50);
		if ((readl(grx + GPON_RX_RCVR_STATUS) & BIT(0)) == 0U) {
			ok_streak++;
			if (ok_streak >= 2) {
				synced = true;
				break;
			}
		} else {
			ok_streak = 0;
		}
	}

	/* Restore passive receiver disabled cleanly */
	writel(readl(grx + GPON_RX_RCVR_CONFIG) | BIT(2),
	       grx + GPON_RX_RCVR_CONFIG);
	return synced;
}

static bool wantypedet_probe_epon1g(struct bcm6856_pon_dev *pon)
{
	void __iomem *et = pon->epon_top;
	bool synced = false;
	int i;

	if (!et || !pon->serdes.mac_clocked || !pon->serdes.serdes_pll_lock)
		return false;

	/* Hold EPON sub-blocks in reset, select 1G, then release LIFRST_N */
	writel(0U, et + EPON_TOP_RESET);
	msleep(20);
	writel(0x0U, et + EPON_TOP_CONTROL);
	writel(EPON_TOP_RST_LIF_N, et + EPON_TOP_RESET);
	if (!(readl(et + EPON_TOP_RESET) & EPON_TOP_RST_LIF_N))
		return false;
	msleep(50);

	writel(0x00100005U, et + EPON_LIF_PON_CTL);
	writel(0x00000004U, et + EPON_LIF_SEC_CTL);
	msleep(50);
	writel(0x003fffffU, et + EPON_LIF_INT_STAT);

	for (i = 0; i < 12; i++) {
		u32 ist;

		if (READ_ONCE(pon->stopping))
			break;
		msleep(50);
		ist = readl(et + EPON_LIF_INT_STAT);
		if (ist & BIT(0)) {
			writel(BIT(0), et + EPON_LIF_INT_STAT);
			continue;
		}
		if (i >= 2 && readl(et + EPON_LIF_RX_CNT) != 0U) {
			synced = true;
			break;
		}
	}

	writel(readl(et + EPON_LIF_PON_CTL) & ~BIT(0), et + EPON_LIF_PON_CTL);
	writel(0x0U, et + EPON_TOP_RESET);
	return synced;
}

static u8 auto_probe_find_supported_idx(const struct bcm6856_pon_dev *pon,
					u8 start_idx)
{
	size_t n = ARRAY_SIZE(bcm6856_auto_probe_order);
	size_t step;

	for (step = 0; step < n; step++) {
		u8 idx = (u8)((start_idx + step) % n);

		if (bcm6856_pon_mode_supported_by_bob(pon,
						      bcm6856_auto_probe_order[idx]))
			return idx;
	}
	return 0;
}

void bcm6856_pon_serdes_auto_probe_step(struct bcm6856_pon_dev *pon)
{
	enum bcm6856_pon_mode cand;
	bool detected = false;
	u8 cur_idx, next_idx;
	int ret;

	if (!pon || !pon->wan_top || READ_ONCE(pon->stopping))
		return;
	if (pon->mode != BCM6856_PON_MODE_AUTO)
		return;
	if (pon->active_mode != BCM6856_PON_MODE_OFF &&
	    pon->active_mode != BCM6856_PON_MODE_AUTO)
		return;
	if (pon->mac.hw_active)
		return;

	/* ONLY probe when optical carrier is genuinely present */
	if (pon->bob.los || pon->bob.los_gpio || pon->bob.rx_power_0p1uw == 0)
		return;

	if (pon->serdes.auto_probe_next_jiffies &&
	    time_before(jiffies, pon->serdes.auto_probe_next_jiffies))
		return;

	/* Guarantee laser is strictly OFF throughout passive sensing */
	bcm6856_pon_serdes_set_laser_oe(pon, false);

	if (pon->serdes.auto_probe_idx >= ARRAY_SIZE(bcm6856_auto_probe_order))
		pon->serdes.auto_probe_idx = 0;
	cur_idx = auto_probe_find_supported_idx(pon, pon->serdes.auto_probe_idx);
	pon->serdes.auto_probe_idx = cur_idx;
	cand = bcm6856_auto_probe_order[cur_idx];

	/* Configure Eagle ONU10G SerDes + WAN_TOP for this candidate (if needed) */
	mutex_lock(&pon->serdes_lock);
	if (pon->serdes.auto_probe_mode != cand ||
	    !pon->serdes.serdes_pll_lock ||
	    !pon->serdes.mac_clocked)
		ret = serdes_program_hw_mode_locked(pon, cand);
	else
		ret = 0;
	mutex_unlock(&pon->serdes_lock);

	/* Strict UBUS gate: NEVER touch PON MAC MMIO unless PLL locked & clocked */
	if (!ret && pon->serdes.mac_clocked && pon->serdes.serdes_pll_lock) {
		switch (cand) {
		case BCM6856_PON_MODE_XGPON:
			detected = wantypedet_probe_xgpon(pon);
			break;
		case BCM6856_PON_MODE_EPON_D10G:
			detected = wantypedet_probe_epon10g_asym(pon);
			break;
		case BCM6856_PON_MODE_GPON:
			detected = wantypedet_probe_gpon(pon);
			break;
		case BCM6856_PON_MODE_EPON:
			detected = wantypedet_probe_epon1g(pon);
			break;
		default:
			break;
		}
	}

	/* Re-assert laser OFF after probe */
	bcm6856_pon_serdes_set_laser_oe(pon, false);
	bcm6856_pon_serdes_refresh(pon);

	if (detected) {
		pon->active_mode = cand;
		pon->serdes.auto_probe_mode = cand;
		pon->serdes.auto_probe_next_jiffies = 0;
		dev_info(pon->dev,
			 "passive wantypedet locked downstream sync: %s (laser=OFF)\n",
			 bcm6856_pon_mode_str(cand));
		bcm6856_pon_log_event(pon, "auto_rx", pon->state, pon->state,
				      "passive wantypedet detected %s (laser=OFF)",
				      bcm6856_pon_mode_str(cand));
		return;
	}

	next_idx = auto_probe_find_supported_idx(
		pon, (u8)((cur_idx + 1U) % ARRAY_SIZE(bcm6856_auto_probe_order)));
	pon->serdes.auto_probe_idx = next_idx;
	pon->serdes.auto_probe_next_jiffies = jiffies + HZ;
	bcm6856_pon_log_event(pon, "auto_rx", pon->state, pon->state,
			      "passive RX probe %s: no sync -> next %s (laser=OFF)",
			      bcm6856_pon_mode_str(cand),
			      bcm6856_pon_mode_str(bcm6856_auto_probe_order[next_idx]));
}

/* -------------------------------------------------------------------------
 * Initial Boot Bring-Up (BPCM Safety Check + RESCAL + PMI + Initial Mode)
 * ------------------------------------------------------------------------- */

int bcm6856_pon_serdes_init(struct bcm6856_pon_dev *pon)
{
	u32 val = 0;
	u16 d0b9 = 0, d0b1 = 0, d100 = 0;
	int ret;

	if (!pon || !pon->wan_top)
		return -ENODEV;

	/*
	 * Verify BPCM PMB_ADDR_WAN (0x1013) word 0x10 via shared spinlock.
	 * NEVER power off 0x1013, leave zones 0..5 untouched, and ALWAYS
	 * preserve BIT(5) (SGMIIPLUS2 for eth0 2.5G)!
	 */
	ret = bcm6856_xrdp_bpcm_read(BCM6856_BPCM_DEV_WAN,
				     BCM6856_BPCM_WAN_CFG_REG, &val);
	if (!ret) {
		pon->serdes.bpcm_wan_cfg = val;
		if (!(val & BCM6856_BPCM_WAN_SGMII_BIT)) {
			val |= BCM6856_BPCM_WAN_SGMII_BIT;
			(void)bcm6856_xrdp_bpcm_write(BCM6856_BPCM_DEV_WAN,
						      BCM6856_BPCM_WAN_CFG_REG,
						      val);
			pon->serdes.bpcm_wan_cfg = val;
		}
	}

	/* Ensure laser_oe = 0 and FORCE_LBE = INACTIVE before bringing up SerDes */
	bcm6856_pon_serdes_set_laser_oe(pon, false);

	mutex_lock(&pon->serdes_lock);

	/* 1. Safe RESCAL + 50 MHz LC refclk + staged MISC_2 reset release */
	serdes_ensure_rescal_locked(pon);
	writel(WAN_SERDES_PLL_CTL_50MHZ, pon->wan_top + WAN_TOP_SERDES_PLL_CTL);
	writel(WAN_MISC_0_REFIN_EN, pon->wan_top + WAN_TOP_MISC_0);
	val = readl(pon->wan_top + WAN_TOP_MISC_2);
	if ((val & WAN_MISC_2_ALL_RSTB_MASK) != WAN_MISC_2_ALL_RSTB_MASK)
		serdes_release_misc2_resets_locked(pon, val);

	/* 2. Verify live PMI bus connectivity against Eagle ONU10G registers */
	ret = pmi_read_locked(pon, WAN_PMI_ADDR_D0B9, &d0b9);
	if (!ret)
		ret = pmi_read_locked(pon, WAN_PMI_ADDR_D0B1, &d0b1);
	if (!ret)
		ret = pmi_read_locked(pon, WAN_PMI_ADDR_D100, &d100);

	if (!ret) {
		pon->serdes.pmi_ok = true;
		pon->serdes.pmi_id_d0b9 = d0b9;
		pon->serdes.pmi_id_d0b1 = d0b1;
		pon->serdes.pmi_id_d100 = d100;
	} else {
		pon->serdes.pmi_ok = false;
		dev_warn(pon->dev, "WAN Eagle ONU10G PMI probe failed: %d\n", ret);
	}

	mutex_unlock(&pon->serdes_lock);

	/*
	 * 3. Bring up Eagle ONU10G PLLs in configured mode (in AUTO mode,
	 *    XG-PON1 passive RX Dual-PLL0+PLL1 @ 9.95328 GHz, laser strictly OFF).
	 */
	ret = bcm6856_pon_serdes_configure_mode(pon, pon->mode);
	if (ret && ret != -EOPNOTSUPP)
		dev_warn(pon->dev,
			 "initial Eagle ONU10G bring-up for mode=%s returned %d\n",
			 bcm6856_pon_mode_str(pon->mode), ret);

	/* Refresh PMI ID snapshot after mode bring-up */
	if (pon->serdes.pmi_ok) {
		(void)bcm6856_pon_pmi_read(pon, WAN_PMI_ADDR_D0B9,
					   &pon->serdes.pmi_id_d0b9);
		(void)bcm6856_pon_pmi_read(pon, WAN_PMI_ADDR_D0B1,
					   &pon->serdes.pmi_id_d0b1);
		(void)bcm6856_pon_pmi_read(pon, WAN_PMI_ADDR_D100,
					   &pon->serdes.pmi_id_d100);
	}
	bcm6856_pon_serdes_refresh(pon);

	dev_info(pon->dev,
		 "Eagle ONU10G ready: mode=%s rescal=%u(0x%08x) pll0=%u(0x%04x) pll1=%u(0x%04x) dual=%u lock=%u mac_clk=%u sts=0x%08x misc2=0x%08x misc3=0x%08x pmi=%u\n",
		 bcm6856_pon_mode_str(pon->serdes.auto_probe_mode),
		 pon->serdes.rescal_done ? 1U : 0U, pon->serdes.rescal_status,
		 pon->serdes.pll0_locked ? 1U : 0U, pon->serdes.pmi_pll0_sts,
		 pon->serdes.pll1_locked ? 1U : 0U, pon->serdes.pmi_pll1_sts,
		 pon->serdes.dual_pll_mode ? 1U : 0U,
		 pon->serdes.serdes_pll_lock ? 1U : 0U,
		 pon->serdes.mac_clocked ? 1U : 0U,
		 pon->serdes.serdes_status_0,
		 pon->serdes.misc_2, pon->serdes.misc_3,
		 pon->serdes.pmi_ok ? 1U : 0U);

	return 0;
}
