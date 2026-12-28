// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Broadcom BCM685xx (BCM68560_B1) Platform Infrastructure Driver
 *
 * Pure open-source Linux 6.18 driver providing:
 *   1. PMC v3.1 / PROCMON / PVT Sensor (0xffb20100, lock-free keyhole kh=2):
 *      - SoC Die Temperature + 7 hardware voltage rails via standard hwmon
 *      - Optional thermal_zone with 130 C critical trip when CONFIG_THERMAL=y
 *   2. 19-Domain BPCM Power Gating & Telemetry (via bcm6856_xrdp_bpcm_*):
 *      - Strict safety allowlist (pcie0..2, usb30, idle xrdp_rc1..7 ONLY)
 *      - Hard-refuses core domains & wan(0x1013) which feeds eth0..eth3
 *   3. ARM CoreLink CCI-400 S3 Hardware Cache Coherency (0x81090000):
 *      - Enables S3 Snoop Requests (0x81094000 |= BIT(0)) + status poll
 *   4. Boot State / Reset Reason (0xff85a03c [31:28] & 0xff80263c [16:0])
 *   5. Dying Gasp Power-Loss Interrupt (GIC_SPI 29, enable 0xff85a024 BIT(3)):
 *      - Emergency optical laser cut (GPIO 12 + WAN_TOP_MISC_3 +0x4c BIT(7))
 *      - UART0 "D%G" marker + atomic notifier chain for PON / storage hooks
 *   6. Optional Si32192 FXS SLIC Reset Power-Down (GPIO 24 = LOW)
 *
 * Zero proprietary binary blobs.
 */

#include <linux/atomic.h>
#include <linux/bcm6856_xrdp_offload.h>
#include <linux/cpufreq.h>
#include <linux/delay.h>
#include <linux/hwmon.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/jiffies.h>
#include <linux/kobject.h>
#include <linux/ktime.h>
#include <linux/lockdep.h>
#include <linux/math64.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/of.h>
#include <linux/of_irq.h>
#include <linux/platform_device.h>
#include <linux/pm_qos.h>
#include <linux/printk.h>
#include <linux/spinlock.h>
#include <linux/stop_machine.h>
#include <linux/sysfs.h>
#include <linux/workqueue.h>
#ifdef CONFIG_THERMAL
#include <linux/thermal.h>
#endif

#include "bcm6856_sys.h"

#define DRV_NAME			"bcm6856_sys"
#define DRV_VERSION			"1.0"

/* PROCMON / PMC v3.1 PMB Keyhole Master (0xffb20100) */
#define PHYS_PROCMON_PMB		0xffb20100UL
#define SIZE_PROCMON_PMB		0x40UL
#define PMB_CFG_OFF			0x00U
#define PMB_KH2_CTRL			0x30U	/* Lock-free thermal keyhole kh=2 */
#define PMB_KH2_WR_DATA			0x34U
#define PMB_KH2_RD_DATA			0x3cU
#define PMB_ADDR_PVTMON			0x0002U
#define PVTMON_REG_BASE			0x18U	/* words 0x18..0x1f = sel 0..7 */
#define PVTMON_ADC_VALID		BIT(18)
#define PVTMON_ADC_MASK			0x3ffU

/* BPCM Zone Control bits (verified from BCM68560_B1 PMC v3.1) */
#define BPCM_REG_CAPABILITIES		0x01U
#define BPCM_ZONE_CTRL_WORD(z)		(((u32)((z) + 4U) * 8U) & ~7U)
#define BPCM_ZONE_PWR_ON_STATE		BIT(26)
#define BPCM_ZONE_PWR_OFF_STATE		BIT(25)
#define BPCM_ZONE_PWR_UP_REQ		BIT(10)
#define BPCM_ZONE_PWR_DN_REQ		BIT(9)
#define BPCM_ZONE_PWR_ON_BITS		0x1d00U	/* DPG_CTL|PWR_UP|MEM_PWR|BLK_RST */
#define BPCM_ZONE_PWR_CTRL_MASK		0x1f00U

/* Runner Core Global Control (for idle-check before gating xrdp_rc1..7) */
#define PHYS_RNR_REGS			0x82d00000UL
#define SIZE_RNR_REGS			0x8000UL
#define RNR_STRIDE			0x1000U
#define RNR_GLOBAL_CTRL			0x0000U

/* ARM CoreLink CCI-400 (0x81090000) */
#define PHYS_CCI400			0x81090000UL
#define SIZE_CCI400			0xe000UL
#define CCI_SEC_ACCESS			0x0008U
#define CCI_STATUS			0x000cU
#define CCI_S3_SNOOP_CTRL		0x4000U

/* TOP_CTRL / MISC / Boot State / Dying Gasp */
#define PHYS_TOP_MISC			0xff85a000UL
#define SIZE_TOP_MISC			0x40UL
#define TOP_DG_CTRL			0x24U	/* BIT(3) = Dying Gasp IRQ enable */
#define TOP_RESET_STATUS		0x3cU	/* [31:28] POR/HW/SW/PCIe */

#define PHYS_MISC_RST_REASON		0xff80263cUL
#define PHYS_WDT_RST_AUX		0xff80044cUL

/* Emergency Dying Gasp laser cut & UART0 marker */
#define PHYS_GPIO0			0xff800500UL
#define SIZE_GPIO0			0x40UL
#define GPIO0_DIR			0x00U
#define GPIO0_DATA			0x20U
#define PIN_TX_POWER			12U	/* GN28L97B TX power rail */
#define PIN_SLIC_RESET			24U	/* Si32192 active-low HW reset */
#define PHYS_WAN_TOP			0x82db2000UL
#define SIZE_WAN_TOP			0x200UL	/* strictly +0x000..+0x1ff; never touch +0x200+ QEGPHY/SGMII */
#define WAN_TOP_MISC_3			0x4cU	/* BIT(7) = laser_oe */
#define PHYS_UART0			0xff800640UL
#define UART0_IR			0x10U
#define UART0_IR_TXTRESH		BIT(3)
#define UART0_IR_TXEMPTY		BIT(5)
#define UART0_FIFO			0x14U

/* Hardware LAN LED controller (0xff800800) for EGPHY eth1..3 (GPIOs 53/51/48) */
#define PHYS_LED_CTRL			0xff800800UL
#define SIZE_LED_CTRL			0xe0UL
#define LED_HW_LED_EN			0x08U
#define LED_HW_POLARITY			0xb4U
#define LED_PAR_POLARITY		0xc0U
#define LED_HW_STATUS			0xc8U
#define LED_PAR_OUT_STATUS		0xd4U
#define LED_TEWA_LAN_HW_MASK		0x00000148U	/* BIT(3)|BIT(6)|BIT(8) */
#define LED_TEWA_HW_POLARITY		0xc0000000U	/* OEM hw-polarity-quirk */

/* CPU BIU_PLL (PMB 0x0026 Classic BPCM), BIU_BPCM (0x0027), BIUCFG_Aux, SSBM & Maestro PMC */
#define PMB_ADDR_BIU_PLL		0x0026U
#define PMB_ADDR_BIU_BPCM		0x0027U
#define PLL_CLASSIC_RESETS		0x04U
#define PLL_CLASSIC_NDIV		0x07U
#define PLL_CLASSIC_PDIV		0x08U
#define PLL_CLASSIC_CH01_CFG		0x0bU
#define PLL_CLASSIC_CH23_CFG		0x0cU
#define PLL_CLASSIC_CH45_CFG		0x0dU
#define PLL_CLASSIC_STAT		0x0fU
#define PLL_CLASSIC_STRAP		0x10U
#define PLL_CLASSIC_DECNDIV		0x11U
#define PLL_CLASSIC_DECPDIV		0x12U
#define PLL_CLASSIC_DECCH25		0x13U
#define PLL_CH0_MDIV_MASK		0xffU
#define PLL_CH0_LOAD_EN			BIT(10)
#define PLL_CH0_MDIV_OVERRIDE		BIT(15)
#define PLL_RESETS_BYP_WAIT		BIT(20)
#define PLL_NDIV_OVERRIDE		BIT(31)
#define PLL_PDIV_OVERRIDE		BIT(31)
#define PLL_STAT_LOCK			BIT(31)

#define CPU_STOCK_NDIV_INT		60U	/* 60 * 50 = 3000 MHz VCO -> 1500 MHz CPU */
#define CPU_OC_MAX_NDIV_INT		68U	/* 68 * 50 = 3400 MHz VCO -> 1700 MHz HARD CAP */
#define CPU_OC_MAX_MHZ			1700U
#define CPU_BASE_MAX_MHZ		1500U
#define CPU_VCORE_STOCK_MIN_MV		860U
#define CPU_VCORE_MANUAL_MIN_MV		900U
#define CPU_VCORE_MAX_MV		1035U	/* Broadcom pmc_avs.c official ceiling */
#define CPU_AVS_STOCK_MARGIN_MV		75U	/* Stock Maestro closed-loop ROSC margin */
#define CPU_AVS_MIN_MARGIN_MV		50U
#define CPU_AVS_MAX_MARGIN_MV		210U
#define SWREG0_DAC_MIN			140U	/* 887.500 mV safety floor */
#define SWREG0_DAC_MAX			187U	/* 1034.375 mV hard ceiling (<= 1035 mV) */

/*
 * 5-stage Precision Boost thermal ladder (millidegrees C, with hysteresis):
 *   Stage 0: normal            -> up to 1700 MHz (release <= 78 C)
 *   Stage 1: >= 82 C (rel 78C) -> cap 1650 MHz (~1000 mV)
 *   Stage 2: >= 86 C (rel 81C) -> cap 1600 MHz (~975 mV)
 *   Stage 3: >= 90 C (rel 84C) -> cap 1500 MHz (stock AVS ~919 mV)
 *   Stage 4: >= 96 C (rel 88C) -> cap 750 MHz
 *   Stage 5: >= 102 C (rel 92C)-> cap 500 MHz
 */
#define CPU_THERM_S1_TRIP_MC		82000L
#define CPU_THERM_S1_REL_MC		78000L
#define CPU_THERM_S2_TRIP_MC		86000L
#define CPU_THERM_S2_REL_MC		81000L
#define CPU_THERM_S3_TRIP_MC		90000L
#define CPU_THERM_S3_REL_MC		84000L
#define CPU_THERM_S4_TRIP_MC		96000L
#define CPU_THERM_S4_REL_MC		88000L
#define CPU_THERM_S5_TRIP_MC		102000L
#define CPU_THERM_S5_REL_MC		92000L

#define TURBO_SAMPLE_MS			250U
#define TURBO_DEFAULT_UP_PCT		75U
#define TURBO_DEFAULT_DOWN_PCT		35U
#define TURBO_DEFAULT_ENGAGE_MS		750U
#define TURBO_DEFAULT_COOLDOWN_MS	8000U

#define PHYS_BIUCFG_AUX			0x81060700UL
#define SIZE_BIUCFG_AUX			0x40UL
#define BIUCFG_AUX_PERM			0x00U
#define BIUCFG_AUX_CLK_CTRL		0x10U
#define BIUCFG_AUX_CLK_RAMP		0x14U
#define BIUCFG_AUX_CLK_PATTERN		0x18U

#define PHYS_PROCMON_SSBM		0xffb20060UL
#define SIZE_PROCMON_SSBM		0x10UL
#define SSBM_CTRL			0x00U
#define SSBM_WR_DATA			0x04U
#define SSBM_RD_DATA			0x08U
#define SSBM_STATUS			0x0cU
#define SWR_EN				0x1000U
#define SWR_WR_CMD_P			0xb400U
#define SWR_READ_CMD_P			0xb800U
#define SWR_BUSY_BIT			0x8000U
#define SWR_SET_ADDR(ps, reg)		((((ps) << 5) | ((reg) & 0x1fU)) & 0x2ffU)

#define PHYS_PMC_MAESTRO		0xffb20400UL
#define SIZE_PMC_MAESTRO		0x50UL
#define PMC_MAESTRO_CORE_EN		0x00U
#define PMC_MAESTRO_RESET_VEC		0x44U

#define PHYS_PMC_CTRL			0xffb01000UL
#define SIZE_PMC_CTRL			0x40UL
#define PMC_HOST_MBOX_IN		0x28U
#define PMC_HOST_MBOX_OUT		0x2cU

/* PMC v3.1 DQM0/DQM1 mailbox (0xffb01c00 + 0xffb05000) */
#define PHYS_PMC_DQM			0xffb01c00UL
#define SIZE_PMC_DQM			0x50UL
#define PMC_DQM_NOT_EMPTY_STS		0x20U
#define PHYS_PMC_DQM_DATA		0xffb05000UL
#define SIZE_PMC_DQM_DATA		0x40UL
#define PMC_DQM_REQ_OFF			0x00U	/* dqmQData[0] */
#define PMC_DQM_RPL_OFF			0x10U	/* dqmQData[1] */
#define PMC_DQM_RPL_STS			BIT(1)
#define PMC_CMD_PING			0x05U
#define PMC_CMD_REVISION		0x1cU
#define PMC_CMD_CLOSE_AVS		0x22U
#define PMC_CMD_GET_TRACKTEMP		0x24U
#define PMC_CMD_SET_TRACKTEMP		0x25U

static bool auto_gate_unwired = true;
module_param(auto_gate_unwired, bool, 0444);
MODULE_PARM_DESC(auto_gate_unwired,
		 "Auto BPCM power-gate PCB-unpopulated pcie0..2 & usb30 on load (default: true)");

static bool auto_gate_idle_rnr;
module_param(auto_gate_idle_rnr, bool, 0444);
MODULE_PARM_DESC(auto_gate_idle_rnr,
		 "Auto BPCM power-gate halted xrdp_rc1..7 cores on load (default: false; managed by bcm6856-rnr-ctl apply)");

static bool enable_cci = true;
module_param(enable_cci, bool, 0444);
MODULE_PARM_DESC(enable_cci,
		 "Enable ARM CCI-400 S3 hardware cache coherency snoops on load (default: true)");

static bool slic_power_down = true;
module_param(slic_power_down, bool, 0444);
MODULE_PARM_DESC(slic_power_down,
		 "Hold unused Si32192 FXS SLIC in HW reset (GPIO 24 LOW) to disable -100V DC-DC (default: true)");

static bool hw_lan_leds = true;
module_param(hw_lan_leds, bool, 0444);
MODULE_PARM_DESC(hw_lan_leds,
		 "Enable 3-port zero-CPU hardware LAN LED offload on eth1..3 (GPIOs 48/51/53 -> func 2, default: true)");

struct bcm6856_bpcm_domain {
	const char *name;
	u32 dev;
	bool gateable;
	int rnr_core;		/* >= 0 if Runner core (must verify EN==0) */
};

static const struct bcm6856_bpcm_domain bcm6856_domains[] = {
	{ "periph",      0x0000, false, -1 },
	{ "memc",        0x0001, false, -1 },
	{ "chip_clkrst", 0x0003, false, -1 },
	{ "usb30",       0x0004, true,  -1 },
	{ "syspll",      0x0005, false, -1 },
	{ "rdppll",      0x0006, false, -1 },
	{ "pcie0",       0x1007, true,  -1 },
	{ "pcie1",       0x1008, true,  -1 },
	{ "pcie2",       0x1009, true,  -1 },
	{ "xrdp",        0x100a, false, -1 },
	{ "xrdp_rc0",    0x100b, false,  0 },	/* Core 0 protected */
	{ "xrdp_rc1",    0x100c, true,   1 },
	{ "xrdp_rc2",    0x100d, true,   2 },
	{ "xrdp_rc3",    0x100e, true,   3 },
	{ "xrdp_rc4",    0x100f, true,   4 },
	{ "xrdp_rc5",    0x1010, true,   5 },
	{ "xrdp_rc6",    0x1011, true,   6 },
	{ "xrdp_rc7",    0x1012, true,   7 },
	{ "wan",         0x1013, false, -1 },	/* NEVER gate: feeds eth0..eth3 */
};

static const char *const pvt_in_labels[7] = {
	"V0.85_1",
	"V0.85_2",
	"VIN",
	"V1.0",
	"V1.8",
	"V3.3",
	"Vtest",
};

struct bcm6856_sys_priv {
	struct device *dev;
	void __iomem *pmb;		/* 0xffb20100 (kh=2 PVT) */
	void __iomem *rnr_regs;		/* 0x82d00000 (idle check) */
	void __iomem *cci;		/* 0x81090000 */
	void __iomem *top_misc;		/* 0xff85a000 */
	void __iomem *rst_reason;	/* 0xff80263c */
	void __iomem *wdt_aux;		/* 0xff80044c */
	void __iomem *gpio0;		/* 0xff800500 */
	void __iomem *wan_top;		/* 0x82db2000 */
	void __iomem *uart0;		/* 0xff800640 */
	void __iomem *led_ctrl;		/* 0xff800800 */
	void __iomem *biucfg_aux;	/* 0x81060700 */
	void __iomem *ssbm;		/* 0xffb20060 */
	void __iomem *pmc_maestro;	/* 0xffb20400 */
	void __iomem *pmc_ctrl;		/* 0xffb01000 */
	void __iomem *pmc_dqm;		/* 0xffb01c00 */
	void __iomem *pmc_dqm_data;	/* 0xffb05000 */

	struct mutex pvt_lock;
	struct mutex bpcm_lock;
	struct mutex ssbm_lock;
	struct mutex pmc_dqm_lock;
	struct mutex cpu_clk_lock;
	spinlock_t gpio0_lock;
	spinlock_t therm_lock;
	struct device *hwmon_dev;
#ifdef CONFIG_THERMAL
	struct thermal_zone_device *tzd;
#endif
	struct kobject *kobj;
	u8 pvt_in_valid_mask;
	int dg_irq;
	atomic_t dg_count;
	struct work_struct dg_work;
	struct work_struct therm_qos_work;
	bool cci_s3_enabled;
	bool slic_held_reset;
	bool slic_managed_by_fxs;
	bool hw_lan_leds_enabled;
	bool pmc_maestro_running;
	bool pmc_dqm_ok;
	u8 pmc_msg_seq;
	u32 pmc_rev_change;
	u32 pmc_rev_version;
	bool pmc_tracktemp;
	u32 cpu_vco_khz;
	u32 cpu_measured_khz;
	u32 cpu_user_mhz;
	u32 cpu_active_mhz;
	u32 cpu_user_mdiv0;
	u32 cpu_active_mdiv0;
	u32 cpu_active_ndiv;
	u32 cpu_vcore_user_mv;		/* 0 = auto curve, else 900..1034 mV */
	u32 cpu_vcore_req_mv;		/* last requested CloseAVS/SSBM target */
	u32 cpu_vcore_active_min_mv;
	u32 swreg0_boot_dac;
	u32 swreg0_boot_mv;
	bool cpu_therm_throttled;
	u32 therm_stage;		/* 0..5 Precision Boost thermal ladder */
	u32 therm_cap_mhz;		/* 1700/1650/1600/1500/750/500 */
	long last_die_temp_mc;
	bool shutting_down;
#ifdef CONFIG_CPU_FREQ
	bool cpufreq_registered;
	bool cpufreq_qos_ready;
	struct freq_qos_request therm_qos_req;
	struct freq_qos_request turbo_max_qos_req;
	struct freq_qos_request turbo_min_qos_req;
	struct delayed_work turbo_work;
	bool turbo_auto;
	bool turbo_engaged;
	u32 turbo_up_pct;
	u32 turbo_down_pct;
	u32 turbo_engage_ms;
	u32 turbo_cooldown_ms;
	u32 turbo_hi_ms;
	u32 turbo_lo_ms;
	u32 turbo_entries;
	u64 turbo_active_ms;
	u32 cpu_util_pct[4];
	u32 cpu_max_util_pct;
	u32 cpu_avg_util_pct;
	u64 prev_idle_us[4];
	u64 prev_wall_us[4];
	bool util_primed;
	u32 turbo_qos_applied_max;
	u32 turbo_qos_applied_min;
#endif
};

static struct bcm6856_sys_priv *g_sys_priv;
static struct platform_device *g_fallback_pdev;
static ATOMIC_NOTIFIER_HEAD(bcm6856_dg_chain);

int bcm6856_dying_gasp_register_notifier(struct notifier_block *nb)
{
	return atomic_notifier_chain_register(&bcm6856_dg_chain, nb);
}
EXPORT_SYMBOL_GPL(bcm6856_dying_gasp_register_notifier);

int bcm6856_dying_gasp_unregister_notifier(struct notifier_block *nb)
{
	return atomic_notifier_chain_unregister(&bcm6856_dg_chain, nb);
}
EXPORT_SYMBOL_GPL(bcm6856_dying_gasp_unregister_notifier);

/* ------------------------------------------------------------------
 * 1. PMC v3.1 / PROCMON PVT Sensor (dedicated lock-free keyhole kh=2)
 * ------------------------------------------------------------------ */

static int bcm6856_pvt_read_adc(struct bcm6856_sys_priv *priv, u32 sel,
				u32 *adc_out)
{
	u32 mult, req, ctrl, raw;
	int tries, wait;

	if (!priv->pmb || sel > 7U)
		return -EINVAL;

	mutex_lock(&priv->pvt_lock);

	mult = (readl_relaxed(priv->pmb + PMB_CFG_OFF) >> 20) & 0x3ffU;
	req = (mult * PMB_ADDR_PVTMON) | 0x80000000U | (PVTMON_REG_BASE + sel);

	for (tries = 0; tries < 64; tries++) {
		writel_relaxed(req, priv->pmb + PMB_KH2_CTRL);
		for (wait = 0; wait < 10000; wait++) {
			ctrl = readl_relaxed(priv->pmb + PMB_KH2_CTRL);
			if (!(ctrl & BIT(28)))
				break;
			cpu_relax();
		}
		if (wait == 10000) {
			mutex_unlock(&priv->pvt_lock);
			return -ETIMEDOUT;
		}
		if (ctrl & BIT(30)) {
			mutex_unlock(&priv->pvt_lock);
			return -EIO;
		}

		raw = readl_relaxed(priv->pmb + PMB_KH2_RD_DATA);
		if (raw & PVTMON_ADC_VALID) {
			*adc_out = raw & PVTMON_ADC_MASK;
			mutex_unlock(&priv->pvt_lock);
			return 0;
		}
		udelay(10);
	}

	mutex_unlock(&priv->pvt_lock);
	return -EAGAIN;
}

/* Exact conversion formulas verified from BCM68560_B1 pmc_convert_pvtmon */
static long bcm6856_pvt_convert(u32 sel, u32 adc)
{
	long a = (long)adc;

	switch (sel) {
	case 0: /* DieTemp in millidegrees Celsius */
		return (41335000L - 49055L * a) / 100L;
	case 1: /* V0.85_1 in mV */
	case 2: /* V0.85_2 in mV */
		return (8800L * a) / 10240L;
	case 3: /* VIN in mV */
	case 4: /* V1.0 in mV */
		return (8800L * a) / 7168L;
	case 5: /* V1.8 in mV */
		return (8800L * a) >> 12;
	case 6: /* V3.3 in mV */
		return (8800L * a) >> 11;
	case 7: /* Vtest in mV */
		return (880L * a) >> 10;
	default:
		return 0;
	}
}

static umode_t bcm6856_hwmon_is_visible(const void *drvdata,
					enum hwmon_sensor_types type,
					u32 attr, int channel)
{
	const struct bcm6856_sys_priv *priv = drvdata;

	if (type == hwmon_temp && channel == 0 &&
	    (attr == hwmon_temp_input || attr == hwmon_temp_label ||
	     attr == hwmon_temp_crit))
		return 0444;
	if (type == hwmon_in && channel >= 0 && channel < 7 &&
	    (priv->pvt_in_valid_mask & BIT(channel)) &&
	    (attr == hwmon_in_input || attr == hwmon_in_label))
		return 0444;
	return 0;
}

static int bcm6856_hwmon_read(struct device *dev, enum hwmon_sensor_types type,
			      u32 attr, int channel, long *val)
{
	struct bcm6856_sys_priv *priv = dev_get_drvdata(dev);
	u32 adc = 0;
	int ret;

	if (type == hwmon_temp && channel == 0) {
		if (attr == hwmon_temp_crit) {
			*val = 130000; /* OEM brcm-therm reboot trip: 130 C */
			return 0;
		}
		if (attr == hwmon_temp_input) {
			ret = bcm6856_pvt_read_adc(priv, 0, &adc);
			if (ret)
				return ret;
			*val = bcm6856_pvt_convert(0, adc);
			return 0;
		}
	} else if (type == hwmon_in && attr == hwmon_in_input &&
		   channel >= 0 && channel < 7) {
		ret = bcm6856_pvt_read_adc(priv, (u32)(channel + 1), &adc);
		if (ret)
			return ret;
		*val = bcm6856_pvt_convert((u32)(channel + 1), adc);
		return 0;
	}

	return -EOPNOTSUPP;
}

static int bcm6856_hwmon_read_string(struct device *dev,
				     enum hwmon_sensor_types type,
				     u32 attr, int channel, const char **str)
{
	if (type == hwmon_temp && attr == hwmon_temp_label && channel == 0) {
		*str = "SoC Die";
		return 0;
	}
	if (type == hwmon_in && attr == hwmon_in_label &&
	    channel >= 0 && channel < 7) {
		*str = pvt_in_labels[channel];
		return 0;
	}
	return -EOPNOTSUPP;
}

static const struct hwmon_channel_info *const bcm6856_hwmon_info[] = {
	HWMON_CHANNEL_INFO(temp, HWMON_T_INPUT | HWMON_T_LABEL | HWMON_T_CRIT),
	HWMON_CHANNEL_INFO(in,
			   HWMON_I_INPUT | HWMON_I_LABEL,
			   HWMON_I_INPUT | HWMON_I_LABEL,
			   HWMON_I_INPUT | HWMON_I_LABEL,
			   HWMON_I_INPUT | HWMON_I_LABEL,
			   HWMON_I_INPUT | HWMON_I_LABEL,
			   HWMON_I_INPUT | HWMON_I_LABEL,
			   HWMON_I_INPUT | HWMON_I_LABEL),
	NULL
};

static const struct hwmon_ops bcm6856_hwmon_ops = {
	.is_visible = bcm6856_hwmon_is_visible,
	.read = bcm6856_hwmon_read,
	.read_string = bcm6856_hwmon_read_string,
};

static const struct hwmon_chip_info bcm6856_hwmon_chip = {
	.ops = &bcm6856_hwmon_ops,
	.info = bcm6856_hwmon_info,
};

#ifdef CONFIG_THERMAL
static const u32 bcm6856_therm_stage_cap_mhz[6] = {
	CPU_OC_MAX_MHZ, 1650U, 1600U, CPU_BASE_MAX_MHZ, 750U, 500U
};

static u32 bcm6856_calc_therm_stage(u32 cur_stage, long mc)
{
	u32 s = cur_stage;

	/* Immediate step-up when temperature crosses higher trip thresholds */
	if (mc >= CPU_THERM_S5_TRIP_MC)
		s = max(s, 5U);
	else if (mc >= CPU_THERM_S4_TRIP_MC)
		s = max(s, 4U);
	else if (mc >= CPU_THERM_S3_TRIP_MC)
		s = max(s, 3U);
	else if (mc >= CPU_THERM_S2_TRIP_MC)
		s = max(s, 2U);
	else if (mc >= CPU_THERM_S1_TRIP_MC)
		s = max(s, 1U);

	/* Smooth hysteresis step-down as SoC cools */
	if (s == 5U && mc <= CPU_THERM_S5_REL_MC)
		s = 4U;
	if (s == 4U && mc <= CPU_THERM_S4_REL_MC)
		s = 3U;
	if (s == 3U && mc <= CPU_THERM_S3_REL_MC)
		s = 2U;
	if (s == 2U && mc <= CPU_THERM_S2_REL_MC)
		s = 1U;
	if (s == 1U && mc <= CPU_THERM_S1_REL_MC)
		s = 0U;

	return s;
}

static int bcm6856_thermal_get_temp(struct thermal_zone_device *tzd, int *temp)
{
	struct bcm6856_sys_priv *priv = thermal_zone_device_priv(tzd);
	u32 adc = 0, old_stage = 0, new_stage = 0, new_cap = CPU_OC_MAX_MHZ;
	unsigned long flags;
	bool stage_changed = false;
	long mc;
	int ret;

	ret = bcm6856_pvt_read_adc(priv, 0, &adc);
	if (ret)
		return ret;
	mc = bcm6856_pvt_convert(0, adc);
	*temp = (int)mc;
	WRITE_ONCE(priv->last_die_temp_mc, mc);

	/*
	 * 5-stage Precision Boost thermal ladder (with per-stage hysteresis):
	 *   Stage 0: normal         -> up to 1700 MHz (release <= 78 C)
	 *   Stage 1: >= 82 C        -> cap 1650 MHz (~1000 mV)
	 *   Stage 2: >= 86 C        -> cap 1600 MHz (~975 mV)
	 *   Stage 3: >= 90 C        -> cap 1500 MHz (stock AVS ~919 mV)
	 *   Stage 4: >= 96 C        -> cap 750 MHz
	 *   Stage 5: >= 102 C       -> cap 500 MHz
	 */
	if (priv->cpu_vco_khz >= 2900000U && priv->cpu_vco_khz <= 3500000U) {
		spin_lock_irqsave(&priv->therm_lock, flags);
		old_stage = priv->therm_stage;
		new_stage = bcm6856_calc_therm_stage(old_stage, mc);
		new_cap = bcm6856_therm_stage_cap_mhz[new_stage];
		if (new_stage != old_stage) {
			WRITE_ONCE(priv->therm_stage, new_stage);
			WRITE_ONCE(priv->therm_cap_mhz, new_cap);
			WRITE_ONCE(priv->cpu_therm_throttled, new_stage > 0U);
			stage_changed = true;
		}
		spin_unlock_irqrestore(&priv->therm_lock, flags);

		if (stage_changed) {
			if (new_stage > old_stage)
				dev_warn(priv->dev,
					 "SoC DieTemp %ld.%01ld C: thermal ladder stage %u -> cap CPU %u MHz (Runner 1400 MHz unaffected)\n",
					 mc / 1000, abs(mc % 1000) / 100,
					 new_stage, new_cap);
			else
				dev_info(priv->dev,
					 "SoC DieTemp %ld.%01ld C: thermal ladder stage %u -> release cap to %u MHz\n",
					 mc / 1000, abs(mc % 1000) / 100,
					 new_stage, new_cap);
			if (!READ_ONCE(priv->shutting_down))
				schedule_work(&priv->therm_qos_work);
		} else if (!READ_ONCE(priv->shutting_down) &&
			   READ_ONCE(priv->cpu_active_mhz) > new_cap) {
			schedule_work(&priv->therm_qos_work);
		}
	}

	return 0;
}

static const struct thermal_zone_device_ops bcm6856_thermal_ops = {
	.get_temp = bcm6856_thermal_get_temp,
};

static const struct thermal_trip bcm6856_thermal_trips[] = {
	{
		.temperature = 105000,
		.hysteresis = 5000,
		.type = THERMAL_TRIP_HOT,
	},
	{
		.temperature = 130000,
		.hysteresis = 0,
		.type = THERMAL_TRIP_CRITICAL,
	},
};
#endif

/* ------------------------------------------------------------------
 * 2. Safe 19-Domain BPCM Power Gating
 * ------------------------------------------------------------------ */

static const struct bcm6856_bpcm_domain *bcm6856_find_domain(const char *name)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(bcm6856_domains); i++) {
		if (!strcmp(bcm6856_domains[i].name, name))
			return &bcm6856_domains[i];
	}
	return NULL;
}

static bool bcm6856_rnr_core_running(struct bcm6856_sys_priv *priv, int core)
{
	u32 ctrl;

	if (core < 0 || core >= 8)
		return true;
	if (!bcm6856_xrdp_rnr_is_powered(core))
		return false;
	if (!priv->rnr_regs)
		return true; /* Fail-safe: assume running if unmapped */
	ctrl = readl_relaxed(priv->rnr_regs + (u32)core * RNR_STRIDE +
			     RNR_GLOBAL_CTRL);
	return !!(ctrl & BIT(0));
}

static int bcm6856_bpcm_set_domain_power(struct bcm6856_sys_priv *priv,
					 const struct bcm6856_bpcm_domain *dom,
					 bool power_on)
{
	u32 caps = 0, val = 0;
	int z, nzones, wait, ret;

	if (!dom->gateable)
		return -EPERM;

	mutex_lock(&priv->bpcm_lock);

	if (!power_on && dom->rnr_core >= 0 &&
	    bcm6856_rnr_core_running(priv, dom->rnr_core)) {
		dev_warn(priv->dev,
			 "refusing to power-gate active Runner core %s (EN=1)\n",
			 dom->name);
		ret = -EBUSY;
		goto out;
	}

	ret = bcm6856_xrdp_bpcm_read(dom->dev, BPCM_REG_CAPABILITIES, &caps);
	if (ret)
		goto out;

	nzones = min_t(int, caps & 0xffU, 16);
	if (nzones == 0) {
		ret = -EOPNOTSUPP;
		goto out;
	}

	for (z = 0; z < nzones; z++) {
		u32 word = BPCM_ZONE_CTRL_WORD(z);

		ret = bcm6856_xrdp_bpcm_read(dom->dev, word, &val);
		if (ret)
			goto out;

		if (power_on) {
			if (val & BPCM_ZONE_PWR_ON_STATE)
				continue;
			val = (val & ~BPCM_ZONE_PWR_CTRL_MASK) |
			      BPCM_ZONE_PWR_ON_BITS;
			ret = bcm6856_xrdp_bpcm_write(dom->dev, word, val);
			if (ret)
				goto out;
			for (wait = 0; wait < 100; wait++) {
				if (!bcm6856_xrdp_bpcm_read(dom->dev, word, &val) &&
				    (val & BPCM_ZONE_PWR_ON_STATE))
					break;
				usleep_range(50, 100);
			}
			if (wait == 100) {
				dev_err(priv->dev,
					"BPCM domain %s zone %d power-on timeout (val=0x%08x)\n",
					dom->name, z, val);
				ret = -ETIMEDOUT;
				goto out;
			}
		} else {
			if (val & BPCM_ZONE_PWR_OFF_STATE)
				continue;
			val = (val & ~(BPCM_ZONE_PWR_UP_REQ |
				       BPCM_ZONE_PWR_DN_REQ)) |
			      BPCM_ZONE_PWR_DN_REQ;
			ret = bcm6856_xrdp_bpcm_write(dom->dev, word, val);
			if (ret)
				goto out;
			for (wait = 0; wait < 100; wait++) {
				if (!bcm6856_xrdp_bpcm_read(dom->dev, word, &val) &&
				    (val & BPCM_ZONE_PWR_OFF_STATE))
					break;
				usleep_range(50, 100);
			}
			if (wait == 100) {
				dev_err(priv->dev,
					"BPCM domain %s zone %d power-off timeout (val=0x%08x)\n",
					dom->name, z, val);
				ret = -ETIMEDOUT;
				goto out;
			}
		}
	}

	dev_info(priv->dev, "BPCM domain %s (0x%04x, %d zone%s) -> %s\n",
		 dom->name, dom->dev, nzones, nzones == 1 ? "" : "s",
		 power_on ? "ON" : "OFF");

out:
	mutex_unlock(&priv->bpcm_lock);
	return ret;
}

/* ------------------------------------------------------------------
 * 3. ARM CoreLink CCI-400 S3 Hardware Cache Coherency
 * ------------------------------------------------------------------ */

static int bcm6856_cci_enable_s3(struct bcm6856_sys_priv *priv)
{
	u32 sec, s3, st;
	int i;

	if (!priv->cci)
		return -ENODEV;

	sec = readl_relaxed(priv->cci + CCI_SEC_ACCESS);
	if (!(sec & BIT(0))) {
		dev_warn(priv->dev,
			 "CCI-400 non-secure access override not set by TPL (sec=0x%08x)\n",
			 sec);
		return -EACCES;
	}

	s3 = readl_relaxed(priv->cci + CCI_S3_SNOOP_CTRL);
	if (!(s3 & BIT(0))) {
		writel_relaxed(s3 | BIT(0), priv->cci + CCI_S3_SNOOP_CTRL);
		mb();
		for (i = 0; i < 10000; i++) {
			st = readl_relaxed(priv->cci + CCI_STATUS);
			if (!(st & BIT(0)))
				break;
			udelay(1);
		}
		if (i == 10000) {
			dev_err(priv->dev,
				"CCI-400 S3 snoop change_pending timeout\n");
			return -ETIMEDOUT;
		}
	}

	s3 = readl_relaxed(priv->cci + CCI_S3_SNOOP_CTRL);
	priv->cci_s3_enabled = !!(s3 & BIT(0));
	dev_info(priv->dev,
		 "CCI-400 hardware cache coherency active (sec=0x%08x s3=0x%08x)\n",
		 sec, s3);
	return 0;
}

/* ------------------------------------------------------------------
 * 4. Optional Si32192 FXS SLIC Reset Power-Down (GPIO 24 LOW)
 * ------------------------------------------------------------------ */

static int bcm6856_set_slic_reset(struct bcm6856_sys_priv *priv, bool hold_low)
{
	unsigned long flags;
	u32 dir, dat;

	if (!priv->gpio0)
		return -ENODEV;

	/* Route pin 24 to GPIO function (func 4) */
	bcm6856_xrdp_set_pinmux(PIN_SLIC_RESET, 4U);

	/* Protect GPIO0_DATA RMW against Dying Gasp ISR cutting PIN_TX_POWER */
	spin_lock_irqsave(&priv->gpio0_lock, flags);
	dir = readl_relaxed(priv->gpio0 + GPIO0_DIR);
	dat = readl_relaxed(priv->gpio0 + GPIO0_DATA);

	if (hold_low)
		dat &= ~BIT(PIN_SLIC_RESET);
	else
		dat |= BIT(PIN_SLIC_RESET);
	dir |= BIT(PIN_SLIC_RESET);
	writel_relaxed(dat, priv->gpio0 + GPIO0_DATA);
	writel_relaxed(dir, priv->gpio0 + GPIO0_DIR);
	wmb();
	spin_unlock_irqrestore(&priv->gpio0_lock, flags);

	priv->slic_held_reset = hold_low;
	return 0;
}

/* ------------------------------------------------------------------
 * 4b. 3-Port Zero-CPU Hardware LAN LED Offload (eth1..3)
 *   eth3 (port 0) -> GPIO 48 (LED bit 3), func 2
 *   eth2 (port 1) -> GPIO 51 (LED bit 6), func 2
 *   eth1 (port 2) -> GPIO 53 (LED bit 8), func 2
 * ------------------------------------------------------------------ */

static int bcm6856_hw_lan_leds_init(struct bcm6856_sys_priv *priv)
{
	static const u32 lan_led_pins[] = { 48U, 51U, 53U };
	u32 v;
	size_t i;

	if (!priv->led_ctrl)
		return -ENODEV;

	for (i = 0; i < ARRAY_SIZE(lan_led_pins); i++)
		bcm6856_xrdp_set_pinmux(lan_led_pins[i], 2U);

	writel_relaxed(LED_TEWA_HW_POLARITY, priv->led_ctrl + LED_HW_POLARITY);
	v = readl_relaxed(priv->led_ctrl + LED_HW_LED_EN);
	writel_relaxed(v | LED_TEWA_LAN_HW_MASK, priv->led_ctrl + LED_HW_LED_EN);
	/* TEWA-1108V parallel LAN LEDs are active_low: PAR_POLARITY bit = 0 */
	v = readl_relaxed(priv->led_ctrl + LED_PAR_POLARITY);
	writel_relaxed(v & ~LED_TEWA_LAN_HW_MASK,
		       priv->led_ctrl + LED_PAR_POLARITY);
	wmb();

	priv->hw_lan_leds_enabled = true;
	dev_info(priv->dev,
		 "HW LAN LED offload active (eth1..3 GPIOs 53/51/48, hw_en=0x%08x pol=0x%08x par=0x%08x hw_sts=0x%08x p_out=0x%08x)\n",
		 readl_relaxed(priv->led_ctrl + LED_HW_LED_EN),
		 readl_relaxed(priv->led_ctrl + LED_HW_POLARITY),
		 readl_relaxed(priv->led_ctrl + LED_PAR_POLARITY),
		 readl_relaxed(priv->led_ctrl + LED_HW_STATUS),
		 readl_relaxed(priv->led_ctrl + LED_PAR_OUT_STATUS));
	return 0;
}

/* ------------------------------------------------------------------
 * 5. Dying Gasp (GIC_SPI 29, enable 0xff85a024 BIT(3))
 * ------------------------------------------------------------------ */

static void bcm6856_dying_gasp_work(struct work_struct *work)
{
	pr_emerg(DRV_NAME ": DYING GASP power-loss detected (laser cut)!\n");
}

static irqreturn_t bcm6856_dying_gasp_isr(int irq, void *data)
{
	struct bcm6856_sys_priv *priv = data;
	u32 v;

	/* Disable DG IRQ immediately to prevent storm during capacitor droop */
	if (priv->top_misc) {
		v = readl_relaxed(priv->top_misc + TOP_DG_CTRL);
		writel_relaxed(v & ~BIT(3), priv->top_misc + TOP_DG_CTRL);
	}

	/* Emergency optical laser shutdown (anti-rogue eye safety) */
	if (priv->gpio0) {
		unsigned long flags;

		spin_lock_irqsave(&priv->gpio0_lock, flags);
		v = readl_relaxed(priv->gpio0 + GPIO0_DATA);
		writel_relaxed(v & ~BIT(PIN_TX_POWER),
			       priv->gpio0 + GPIO0_DATA);
		wmb();
		spin_unlock_irqrestore(&priv->gpio0_lock, flags);
	}
	if (priv->wan_top) {
		v = readl_relaxed(priv->wan_top + WAN_TOP_MISC_3);
		writel_relaxed(v & ~BIT(7), priv->wan_top + WAN_TOP_MISC_3);
	}

	/* OEM-compatible immediate UART0 FIFO marker ("D%G") when TX FIFO has room */
	if (priv->uart0 &&
	    (readl_relaxed(priv->uart0 + UART0_IR) &
	     (UART0_IR_TXEMPTY | UART0_IR_TXTRESH))) {
		writel_relaxed('D', priv->uart0 + UART0_FIFO);
		writel_relaxed('%', priv->uart0 + UART0_FIFO);
		writel_relaxed('G', priv->uart0 + UART0_FIFO);
	}
	wmb();

	atomic_inc(&priv->dg_count);
	atomic_notifier_call_chain(&bcm6856_dg_chain, 0, NULL);
	schedule_work(&priv->dg_work);

	return IRQ_HANDLED;
}

/* ------------------------------------------------------------------
 * 6. Sysfs Interface (/sys/kernel/bcm6856_sys/)
 * ------------------------------------------------------------------ */

static ssize_t pvt_status_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	int len = 0, i;
	u32 adc = 0;

	if (!priv)
		return -ENODEV;

	if (!bcm6856_pvt_read_adc(priv, 0, &adc)) {
		long mc = bcm6856_pvt_convert(0, adc);

		len += sysfs_emit_at(buf, len, "DieTemp: %ld.%03ld C (adc=%u)\n",
				     mc / 1000, abs(mc % 1000), adc);
	} else {
		len += sysfs_emit_at(buf, len, "DieTemp: err\n");
	}

	for (i = 0; i < 7; i++) {
		if (!bcm6856_pvt_read_adc(priv, (u32)(i + 1), &adc)) {
			long mv = bcm6856_pvt_convert((u32)(i + 1), adc);

			len += sysfs_emit_at(buf, len, "%-8s %ld mV (adc=%u)\n",
					     pvt_in_labels[i], mv, adc);
		}
	}
	return len;
}
static struct kobj_attribute attr_pvt_status = __ATTR_RO(pvt_status);

static ssize_t bpcm_status_show(struct kobject *kobj,
				struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	int len = 0;
	size_t i;

	if (!priv)
		return -ENODEV;

	mutex_lock(&priv->bpcm_lock);
	for (i = 0; i < ARRAY_SIZE(bcm6856_domains); i++) {
		const struct bcm6856_bpcm_domain *d = &bcm6856_domains[i];
		u32 caps = 0, z0 = 0;
		int nzones, on_cnt = 0, z;

		if (bcm6856_xrdp_bpcm_read(d->dev, BPCM_REG_CAPABILITIES, &caps)) {
			len += sysfs_emit_at(buf, len, "%-12s 0x%04x err\n",
					     d->name, d->dev);
			continue;
		}
		nzones = min_t(int, caps & 0xffU, 16);
		for (z = 0; z < nzones; z++) {
			u32 zv = 0;

			if (!bcm6856_xrdp_bpcm_read(d->dev,
						    BPCM_ZONE_CTRL_WORD(z),
						    &zv)) {
				if (z == 0)
					z0 = zv;
				if (zv & BPCM_ZONE_PWR_ON_STATE)
					on_cnt++;
			}
		}

		len += sysfs_emit_at(buf, len,
				     "%-12s 0x%04x zones=%d on=%d/%d z0=0x%08x gateable=%d",
				     d->name, d->dev, nzones, on_cnt, nzones,
				     z0, d->gateable ? 1 : 0);
		if (d->rnr_core >= 0)
			len += sysfs_emit_at(buf, len, " rnr_en=%d",
					     (on_cnt > 0 &&
					      bcm6856_rnr_core_running(priv, d->rnr_core)) ? 1 : 0);
		len += sysfs_emit_at(buf, len, "\n");
	}
	mutex_unlock(&priv->bpcm_lock);

	return len;
}
static struct kobj_attribute attr_bpcm_status = __ATTR_RO(bpcm_status);

static ssize_t bpcm_gate_store(struct kobject *kobj,
			       struct kobj_attribute *attr,
			       const char *buf, size_t count)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	char kbuf[48] = {};
	char *name, *op;
	const struct bcm6856_bpcm_domain *dom;
	bool power_on;
	int ret;

	if (!priv)
		return -ENODEV;
	if (!count || count >= sizeof(kbuf))
		return -EINVAL;

	memcpy(kbuf, buf, count);
	name = strim(kbuf);
	op = strchr(name, ' ');
	if (!op)
		return -EINVAL;
	*op++ = '\0';
	op = skip_spaces(op);

	if (!strcmp(op, "on") || !strcmp(op, "1"))
		power_on = true;
	else if (!strcmp(op, "off") || !strcmp(op, "0"))
		power_on = false;
	else
		return -EINVAL;

	dom = bcm6856_find_domain(name);
	if (!dom)
		return -ENOENT;

	ret = bcm6856_bpcm_set_domain_power(priv, dom, power_on);
	return ret ? ret : count;
}
static struct kobj_attribute attr_bpcm_gate = __ATTR_WO(bpcm_gate);

static ssize_t cci_status_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	u32 sec, st, s3;

	if (!priv || !priv->cci)
		return -ENODEV;

	sec = readl_relaxed(priv->cci + CCI_SEC_ACCESS);
	st = readl_relaxed(priv->cci + CCI_STATUS);
	s3 = readl_relaxed(priv->cci + CCI_S3_SNOOP_CTRL);
	return sysfs_emit(buf,
			  "s3_snoop=%d sec_access=0x%08x status=0x%08x s3_ctrl=0x%08x\n",
			  !!(s3 & BIT(0)), sec, st, s3);
}
static struct kobj_attribute attr_cci_status = __ATTR_RO(cci_status);

static ssize_t reset_reason_show(struct kobject *kobj,
				 struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	u32 st = 0, reason = 0, aux = 0;
	const char *cause = "UNKNOWN";

	if (!priv)
		return -ENODEV;

	if (priv->top_misc)
		st = readl_relaxed(priv->top_misc + TOP_RESET_STATUS);
	if (priv->rst_reason)
		reason = readl_relaxed(priv->rst_reason);
	if (priv->wdt_aux)
		aux = readl_relaxed(priv->wdt_aux);

	if (st & BIT(31))
		cause = "POR";
	else if (st & BIT(30))
		cause = "HW_WDT";
	else if (st & BIT(29))
		cause = "SW";
	else if (st & BIT(28))
		cause = "PCIE";

	return sysfs_emit(buf,
			  "cause=%s reset_status=0x%08x sw_reason=0x%05x wdt_aux=0x%08x\n",
			  cause, st, reason & 0x1ffffU, aux);
}
static struct kobj_attribute attr_reset_reason = __ATTR_RO(reset_reason);

static ssize_t dying_gasp_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	u32 ctrl = 0;

	if (!priv)
		return -ENODEV;

	if (priv->top_misc)
		ctrl = readl_relaxed(priv->top_misc + TOP_DG_CTRL);

	return sysfs_emit(buf,
			  "armed=%d irq=%d dg_ctrl=0x%08x count=%d\n",
			  (priv->dg_irq > 0 && (ctrl & BIT(3))) ? 1 : 0,
			  priv->dg_irq, ctrl, atomic_read(&priv->dg_count));
}
static struct kobj_attribute attr_dying_gasp = __ATTR_RO(dying_gasp);

static ssize_t slic_reset_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;

	if (!priv)
		return -ENODEV;
	return sysfs_emit(buf, "%d\n", priv->slic_held_reset ? 1 : 0);
}

static ssize_t slic_reset_store(struct kobject *kobj,
				struct kobj_attribute *attr,
				const char *buf, size_t count)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	bool hold;
	int ret;

	if (!priv)
		return -ENODEV;
	if (priv->slic_managed_by_fxs)
		return -EBUSY;
	ret = kstrtobool(buf, &hold);
	if (ret)
		return ret;
	ret = bcm6856_set_slic_reset(priv, hold);
	return ret ? ret : count;
}
static struct kobj_attribute attr_slic_reset = __ATTR_RW(slic_reset);

static ssize_t hw_lan_leds_show(struct kobject *kobj,
				struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;

	if (!priv || !priv->led_ctrl)
		return -ENODEV;

	return sysfs_emit(buf,
			  "enabled=%d hw_en=0x%08x hw_pol=0x%08x par_pol=0x%08x hw_sts=0x%08x p_out=0x%08x\n",
			  priv->hw_lan_leds_enabled ? 1 : 0,
			  readl_relaxed(priv->led_ctrl + LED_HW_LED_EN),
			  readl_relaxed(priv->led_ctrl + LED_HW_POLARITY),
			  readl_relaxed(priv->led_ctrl + LED_PAR_POLARITY),
			  readl_relaxed(priv->led_ctrl + LED_HW_STATUS),
			  readl_relaxed(priv->led_ctrl + LED_PAR_OUT_STATUS));
}
static struct kobj_attribute attr_hw_lan_leds = __ATTR_RO(hw_lan_leds);

static int bcm6856_ssbm_read(struct bcm6856_sys_priv *priv, u32 ps, u32 reg,
			     u32 *out)
{
	int i;

	if (!priv->ssbm || ps > 3U || reg > 31U)
		return -EINVAL;

	mutex_lock(&priv->ssbm_lock);
	/* Wait if Maestro PMC is finishing an SSBM transaction */
	for (i = 0; i < 1000; i++) {
		if (!(readl_relaxed(priv->ssbm + SSBM_CTRL) & SWR_BUSY_BIT))
			break;
		udelay(1);
	}
	if (i == 1000) {
		mutex_unlock(&priv->ssbm_lock);
		return -EBUSY;
	}

	writel_relaxed(SWR_EN, priv->ssbm + SSBM_CTRL);
	writel_relaxed(SWR_READ_CMD_P | SWR_SET_ADDR(ps, reg),
		       priv->ssbm + SSBM_CTRL);

	for (i = 0; i < 1000; i++) {
		if (!(readl_relaxed(priv->ssbm + SSBM_CTRL) & SWR_BUSY_BIT))
			break;
		udelay(1);
	}
	if (i == 1000) {
		mutex_unlock(&priv->ssbm_lock);
		return -ETIMEDOUT;
	}

	*out = readl_relaxed(priv->ssbm + SSBM_RD_DATA) & 0xffffU;
	mutex_unlock(&priv->ssbm_lock);
	return 0;
}

static int bcm6856_ssbm_wait_idle(struct bcm6856_sys_priv *priv)
{
	int i;

	for (i = 0; i < 1000; i++) {
		if (!(readl_relaxed(priv->ssbm + SSBM_CTRL) & SWR_BUSY_BIT))
			return 0;
		udelay(1);
	}
	return -ETIMEDOUT;
}

/*
 * Broadcom BCM6856 SWREG SSBM write with reg0 bit-1 latch strobe
 * (matches Broadcom swrw() in pmc_drv.c / pmc_avs.c).
 */
static int bcm6856_ssbm_write_reg(struct bcm6856_sys_priv *priv, u32 ps,
				  u32 reg, u16 val)
{
	u32 reg0 = val;
	int ret;

	if (!priv->ssbm || ps > 3U || reg > 31U)
		return -EINVAL;

	mutex_lock(&priv->ssbm_lock);
	ret = bcm6856_ssbm_wait_idle(priv);
	if (ret)
		goto out;

	writel_relaxed(SWR_EN, priv->ssbm + SSBM_CTRL);
	if (reg != 0U) {
		writel_relaxed(SWR_READ_CMD_P | SWR_SET_ADDR(ps, 0U),
			       priv->ssbm + SSBM_CTRL);
		ret = bcm6856_ssbm_wait_idle(priv);
		if (ret)
			goto out;
		reg0 = readl_relaxed(priv->ssbm + SSBM_RD_DATA) & 0xffffU;
	}

	writel_relaxed(val, priv->ssbm + SSBM_WR_DATA);
	writel_relaxed(SWR_WR_CMD_P | SWR_SET_ADDR(ps, reg),
		       priv->ssbm + SSBM_CTRL);
	ret = bcm6856_ssbm_wait_idle(priv);
	if (ret)
		goto out;

	/* Toggle reg 0 bit 1 (0 -> 1 -> 0) to latch updated SWREG register */
	writel_relaxed(reg0 & ~0x2U, priv->ssbm + SSBM_WR_DATA);
	writel_relaxed(SWR_WR_CMD_P | SWR_SET_ADDR(ps, 0U),
		       priv->ssbm + SSBM_CTRL);
	ret = bcm6856_ssbm_wait_idle(priv);
	if (ret)
		goto out;

	writel_relaxed(reg0 | 0x2U, priv->ssbm + SSBM_WR_DATA);
	writel_relaxed(SWR_WR_CMD_P | SWR_SET_ADDR(ps, 0U),
		       priv->ssbm + SSBM_CTRL);
	ret = bcm6856_ssbm_wait_idle(priv);
	if (ret)
		goto out;

	writel_relaxed(reg0 & ~0x2U, priv->ssbm + SSBM_WR_DATA);
	writel_relaxed(SWR_WR_CMD_P | SWR_SET_ADDR(ps, 0U),
		       priv->ssbm + SSBM_CTRL);
	ret = bcm6856_ssbm_wait_idle(priv);

out:
	mutex_unlock(&priv->ssbm_lock);
	return ret;
}

static u32 bcm6856_measure_cpu_khz(void)
{
	unsigned long flags;
	u64 pmcr, pmcnten, c0, c1, t0, t1, target, freq, dc, dt;
	bool was_pmcr_e, was_ccnt_en;

	local_irq_save(flags);
	asm volatile("mrs %0, pmcr_el0" : "=r"(pmcr));
	asm volatile("mrs %0, pmcntenset_el0" : "=r"(pmcnten));
	asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));

	was_pmcr_e = !!(pmcr & BIT(0));
	was_ccnt_en = !!(pmcnten & BIT(31));

	if (!was_ccnt_en)
		asm volatile("msr pmcntenset_el0, %0" :: "r"((u64)BIT(31)));
	if (!was_pmcr_e)
		asm volatile("msr pmcr_el0, %0" :: "r"(pmcr | BIT(0)));
	isb();

	/*
	 * Busy-poll CNTVCT_EL0 (50 MHz crystal) for 500 us instead of udelay():
	 * on ARM64 udelay() enters WFE sleep which clock-gates PMCCNTR_EL0.
	 */
	asm volatile("mrs %0, cntvct_el0" : "=r"(t0));
	asm volatile("mrs %0, pmccntr_el0" : "=r"(c0));
	target = t0 + div64_u64(freq, 2000ULL);
	do {
		asm volatile("mrs %0, cntvct_el0" : "=r"(t1));
	} while (t1 < target);
	asm volatile("mrs %0, pmccntr_el0" : "=r"(c1));

	if (!was_pmcr_e)
		asm volatile("msr pmcr_el0, %0" :: "r"(pmcr));
	if (!was_ccnt_en)
		asm volatile("msr pmcntenclr_el0, %0" :: "r"((u64)BIT(31)));
	isb();
	local_irq_restore(flags);

	dc = c1 - c0;
	if (pmcr & BIT(3))
		dc <<= 6;
	dt = t1 - t0;
	if (!dt || !freq)
		return 0;
	return (u32)div64_u64(dc * div64_u64(freq, 1000ULL), dt);
}

static u32 bcm6856_biu_pll_calc_vco_khz(u32 decndiv, u32 decpdiv,
					u32 *ndiv_int_out, u32 *ndiv_frac_out,
					u32 *pdiv_out)
{
	u32 dec_pdiv = decpdiv & 0xfU;
	u32 dec_ndiv_int = decndiv & 0x3ffU;
	u32 dec_ndiv_frac = (decndiv >> 12) & 0xfffffU;

	if (!dec_pdiv)
		dec_pdiv = 1U;
	if (ndiv_int_out)
		*ndiv_int_out = dec_ndiv_int;
	if (ndiv_frac_out)
		*ndiv_frac_out = dec_ndiv_frac;
	if (pdiv_out)
		*pdiv_out = dec_pdiv;

	return (u32)div64_u64(50000ULL *
			      ((u64)dec_ndiv_int * (1ULL << 20) + dec_ndiv_frac),
			      (u64)dec_pdiv * (1ULL << 20));
}

static int bcm6856_pmc_dqm_cmd(struct bcm6856_sys_priv *priv, u8 cmd_id,
			       u8 island, u32 w2, u32 w3,
			       u32 *rsp_w2, u32 *rsp_w3)
{
	u32 seq, word0, word1, rw0 = 0, rw2 = 0, rw3 = 0;
	ktime_t deadline;
	int drain = 0;

	if (!priv->pmc_dqm || !priv->pmc_dqm_data)
		return -ENODEV;

	mutex_lock(&priv->pmc_dqm_lock);

	/* Drain any stale reply words in DQM1 (bounded to prevent infinite spin) */
	while (readl_relaxed(priv->pmc_dqm + PMC_DQM_NOT_EMPTY_STS) & PMC_DQM_RPL_STS) {
		if (++drain > 64) {
			mutex_unlock(&priv->pmc_dqm_lock);
			return -EIO;
		}
		(void)readl_relaxed(priv->pmc_dqm_data + PMC_DQM_RPL_OFF + 0x00U);
		(void)readl_relaxed(priv->pmc_dqm_data + PMC_DQM_RPL_OFF + 0x04U);
		(void)readl_relaxed(priv->pmc_dqm_data + PMC_DQM_RPL_OFF + 0x08U);
		(void)readl_relaxed(priv->pmc_dqm_data + PMC_DQM_RPL_OFF + 0x0cU);
	}

	seq = ++priv->pmc_msg_seq;
	if (!seq)
		seq = ++priv->pmc_msg_seq;

	word0 = (u32)cmd_id | ((seq & 0xffU) << 16);
	word1 = ((u32)(island & 0xfU)) << 26;

	writel_relaxed(word0, priv->pmc_dqm_data + PMC_DQM_REQ_OFF + 0x00U);
	writel_relaxed(word1, priv->pmc_dqm_data + PMC_DQM_REQ_OFF + 0x04U);
	writel_relaxed(w2,    priv->pmc_dqm_data + PMC_DQM_REQ_OFF + 0x08U);
	writel_relaxed(w3,    priv->pmc_dqm_data + PMC_DQM_REQ_OFF + 0x0cU);
	wmb();

	deadline = ktime_add_ms(ktime_get(), 400);
	for (;;) {
		while (!(readl_relaxed(priv->pmc_dqm + PMC_DQM_NOT_EMPTY_STS) & PMC_DQM_RPL_STS)) {
			if (ktime_after(ktime_get(), deadline)) {
				mutex_unlock(&priv->pmc_dqm_lock);
				return -ETIMEDOUT;
			}
			usleep_range(50, 150);
		}

		rw0 = readl_relaxed(priv->pmc_dqm_data + PMC_DQM_RPL_OFF + 0x00U);
		(void)readl_relaxed(priv->pmc_dqm_data + PMC_DQM_RPL_OFF + 0x04U);
		rw2 = readl_relaxed(priv->pmc_dqm_data + PMC_DQM_RPL_OFF + 0x08U);
		rw3 = readl_relaxed(priv->pmc_dqm_data + PMC_DQM_RPL_OFF + 0x0cU);

		if (((rw0 >> 16) & 0xffU) == (seq & 0xffU))
			break;
		if (ktime_after(ktime_get(), deadline)) {
			mutex_unlock(&priv->pmc_dqm_lock);
			return -ETIMEDOUT;
		}
		usleep_range(50, 150);
	}
	mutex_unlock(&priv->pmc_dqm_lock);

	if ((rw0 >> 8) & 0xffU)
		return -EIO;

	if (rsp_w2)
		*rsp_w2 = rw2;
	if (rsp_w3)
		*rsp_w3 = rw3;
	return 0;
}

static u32 bcm6856_freq_vcore_delta_mv(u32 mhz)
{
	if (mhz <= 1500U)
		return 0U;
	if (mhz <= 1525U)
		return 18U;
	if (mhz <= 1550U)
		return 30U;
	if (mhz <= 1575U)
		return 42U;
	if (mhz <= 1600U)
		return 55U;
	if (mhz <= 1625U)
		return 68U;
	if (mhz <= 1650U)
		return 80U;
	if (mhz <= 1675U)
		return 95U;
	return 110U; /* 1700 MHz */
}

static u32 bcm6856_auto_vcore_mv(struct bcm6856_sys_priv *priv, u32 mhz)
{
	u32 base = priv->swreg0_boot_mv ? priv->swreg0_boot_mv : 919U;
	u32 target = base + bcm6856_freq_vcore_delta_mv(mhz);

	return min_t(u32, target, CPU_VCORE_MAX_MV - 1U);
}

static u32 bcm6856_silicon_sp_score(u32 boot_mv)
{
	if (boot_mv <= 870U)
		return 100U;
	if (boot_mv >= 1030U)
		return 20U;
	return 100U - ((boot_mv - 870U) / 2U);
}

static u32 bcm6856_silicon_rec_max_mhz(u32 boot_mv)
{
	u32 headroom = (boot_mv < CPU_VCORE_MAX_MV - 1U) ?
		       ((CPU_VCORE_MAX_MV - 1U) - boot_mv) : 0U;

	if (headroom >= 110U)
		return 1700U;
	if (headroom >= 95U)
		return 1675U;
	if (headroom >= 80U)
		return 1650U;
	if (headroom >= 55U)
		return 1600U;
	if (headroom >= 30U)
		return 1550U;
	return 1500U;
}

static u32 bcm6856_target_vcore_mv(struct bcm6856_sys_priv *priv, u32 mhz)
{
	u32 want_mv = priv->cpu_vcore_user_mv ? priv->cpu_vcore_user_mv :
		      bcm6856_auto_vcore_mv(priv, mhz);

	if (want_mv > CPU_VCORE_MAX_MV - 1U)
		want_mv = CPU_VCORE_MAX_MV - 1U;
	return want_mv;
}

static u32 bcm6856_mv_to_swreg0_dac(u32 mv)
{
	u32 dac;

	if (mv <= 450U)
		return SWREG0_DAC_MIN;
	dac = (mv * 1000U - 450000U + 1562U) / 3125U;
	if (dac < SWREG0_DAC_MIN)
		dac = SWREG0_DAC_MIN;
	if (dac > SWREG0_DAC_MAX)
		dac = SWREG0_DAC_MAX;
	return dac;
}

static int bcm6856_apply_vcore_locked(struct bcm6856_sys_priv *priv,
				      u32 target_mhz, bool force)
{
	u32 base_mv, want_mv, target_dac, margin_mv, w2, w3;
	u32 r6 = 0, last_dac = 0, cur_dac = 0, uv;
	bool converged = false;
	bool upward_oc;
	int stable = 0, polls, ret;

	lockdep_assert_held(&priv->cpu_clk_lock);

	base_mv = priv->swreg0_boot_mv ? priv->swreg0_boot_mv : 919U;
	want_mv = bcm6856_target_vcore_mv(priv, target_mhz);
	if (!force && priv->cpu_vcore_req_mv == want_mv)
		return 0;

	target_dac = bcm6856_mv_to_swreg0_dac(want_mv);

	if (!priv->pmc_dqm_ok) {
		/* Never fight a live Maestro PMC on SSBM when DQM is offline */
		if (priv->pmc_maestro_running)
			return -EOPNOTSUPP;

		/* Fallback only when Maestro core is halted: monotonic SSBM DAC ramp */
		if (!priv->ssbm)
			return -ENODEV;
		ret = bcm6856_ssbm_read(priv, 0, 6, &r6);
		if (ret)
			return ret;
		cur_dac = (r6 >> 8) & 0xffU;
		if (cur_dac < SWREG0_DAC_MIN || cur_dac > SWREG0_DAC_MAX) {
			dev_warn(priv->dev,
				 "SSBM SWREG0 cur_dac=%u out of safe bounds [%u..%u]; aborting write\n",
				 cur_dac, SWREG0_DAC_MIN, SWREG0_DAC_MAX);
			return -EIO;
		}
		while (cur_dac != target_dac) {
			u16 next_r6;

			cur_dac = (cur_dac < target_dac) ? (cur_dac + 1U) : (cur_dac - 1U);
			if (cur_dac < SWREG0_DAC_MIN || cur_dac > SWREG0_DAC_MAX)
				return -EIO;
			next_r6 = (u16)((r6 & 0x00ffU) | (cur_dac << 8));
			ret = bcm6856_ssbm_write_reg(priv, 0, 6, next_r6);
			if (ret)
				return ret;
			usleep_range(1800, 2500);
		}
		uv = 450000U + 3125U * cur_dac;
		priv->cpu_vcore_req_mv = want_mv;
		priv->cpu_vcore_active_min_mv = (uv + 500U) / 1000U;
		return 0;
	}

	/*
	 * Compute Maestro closed-loop AVS ROSC margin relative to stock boot
	 * baseline (75 mV -> ~920 mV). Maestro owns SWREG 0 (1.0D) continuously,
	 * so shifting margin_slow/margin_fast keeps hardware AVS closed-loop
	 * tracking active at the requested voltage without fighting Maestro.
	 */
	if (want_mv >= base_mv)
		margin_mv = CPU_AVS_STOCK_MARGIN_MV + (want_mv - base_mv);
	else
		margin_mv = (base_mv - want_mv < CPU_AVS_STOCK_MARGIN_MV) ?
			    (CPU_AVS_STOCK_MARGIN_MV - (base_mv - want_mv)) :
			    CPU_AVS_MIN_MARGIN_MV;
	if (margin_mv < CPU_AVS_MIN_MARGIN_MV)
		margin_mv = CPU_AVS_MIN_MARGIN_MV;
	if (margin_mv > CPU_AVS_MAX_MARGIN_MV)
		margin_mv = CPU_AVS_MAX_MARGIN_MV;

	w2 = ((u32)(CPU_VCORE_MAX_MV - 1U) << 16) | margin_mv;
	w3 = ((u32)want_mv << 16) | margin_mv;
	ret = bcm6856_pmc_dqm_cmd(priv, PMC_CMD_CLOSE_AVS, 0, w2, w3, NULL, NULL);
	if (ret) {
		dev_warn(priv->dev,
			 "PMC CloseAVS(margin=%u min=%u max=%u mV) failed: %d\n",
			 margin_mv, want_mv, CPU_VCORE_MAX_MV - 1U, ret);
		return ret;
	}

	/*
	 * Wait for Maestro AVS convergence loop to settle before any upward
	 * BIU_PLL frequency step (CloseAVS sweeps up from ~865 mV in ~200 ms).
	 */
	upward_oc = (target_mhz > CPU_BASE_MAX_MHZ);
	for (polls = 0; polls < 40; polls++) {
		msleep(25);
		if (bcm6856_ssbm_read(priv, 0, 6, &r6))
			continue;
		cur_dac = (r6 >> 8) & 0xffU;
		if (polls >= 6 && cur_dac == last_dac) {
			if (++stable >= 3 && cur_dac >= SWREG0_DAC_MIN &&
			    (!upward_oc || cur_dac + 2U >= target_dac)) {
				converged = true;
				break;
			}
		} else {
			stable = 0;
		}
		last_dac = cur_dac;
	}

	if (!converged) {
		dev_warn(priv->dev,
			 "PMC CloseAVS did not converge (margin=%u mV, req=%u mV, target_dac=0x%02x, cur_dac=0x%02x, stable=%d)\n",
			 margin_mv, want_mv, target_dac, cur_dac, stable);
		return -ETIMEDOUT;
	}

	uv = 450000U + 3125U * cur_dac;
	priv->cpu_vcore_req_mv = want_mv;
	priv->cpu_vcore_active_min_mv = (uv + 500U) / 1000U;
	dev_info(priv->dev,
		 "PMC CloseAVS converged (margin=%u mV, req=%u mV, cap=%u mV): SWREG0 1.0D dac=0x%02x (%u.%03u mV, %d ms)\n",
		 margin_mv, want_mv, CPU_VCORE_MAX_MV - 1U, cur_dac,
		 uv / 1000U, uv % 1000U, (polls + 1) * 25);
	return 0;
}

static int bcm6856_biu_pll_read_state(u32 *vco_khz_out, u32 *mdiv0_out,
				      u32 *ndiv_out)
{
	u32 ch01 = 0, ndiv = 0, pdiv = 0, decndiv = 0, decpdiv = 0;
	u32 vco_khz, mdiv0, eff_ndiv, eff_pdiv;
	int ret;

	ret = bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_CH01_CFG, &ch01);
	if (ret)
		return ret;
	ret = bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_NDIV, &ndiv);
	if (ret)
		return ret;
	ret = bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_PDIV, &pdiv);
	if (ret)
		return ret;
	ret = bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_DECNDIV, &decndiv);
	if (ret)
		return ret;
	ret = bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_DECPDIV, &decpdiv);
	if (ret)
		return ret;

	if ((ndiv & PLL_NDIV_OVERRIDE) || (pdiv & PLL_PDIV_OVERRIDE)) {
		eff_ndiv = ndiv & 0x3ffU;
		eff_pdiv = pdiv & 0x7U;
		if (!eff_pdiv)
			eff_pdiv = 1U;
		vco_khz = (u32)div64_u64(50000ULL * eff_ndiv, eff_pdiv);
	} else {
		vco_khz = bcm6856_biu_pll_calc_vco_khz(decndiv, decpdiv,
						       &eff_ndiv, NULL,
						       &eff_pdiv);
	}

	mdiv0 = (ch01 & PLL_CH0_MDIV_OVERRIDE) ?
		(ch01 & PLL_CH0_MDIV_MASK) : ((decpdiv >> 16) & 0xffU);
	if (!mdiv0)
		return -EIO;

	if (vco_khz_out)
		*vco_khz_out = vco_khz;
	if (mdiv0_out)
		*mdiv0_out = mdiv0;
	if (ndiv_out)
		*ndiv_out = eff_ndiv;
	return 0;
}

static inline void bcm6856_sync_active_mhz(struct bcm6856_sys_priv *priv)
{
	if (priv->cpu_vco_khz && priv->cpu_active_mdiv0)
		WRITE_ONCE(priv->cpu_active_mhz,
			   priv->cpu_vco_khz / (priv->cpu_active_mdiv0 * 1000U));
}

/*
 * Glitch-free Ch0 divider scaling on BIU_PLL (PMB 0x0026 Classic word 0x0b).
 */
static int bcm6856_cpu_apply_mdiv0_locked(struct bcm6856_sys_priv *priv, u32 mdiv0)
{
	u32 val = 0;
	int ret;

	lockdep_assert_held(&priv->cpu_clk_lock);

	if (mdiv0 != 2U && mdiv0 != 3U && mdiv0 != 4U && mdiv0 != 6U)
		return -EINVAL;

	mutex_lock(&priv->bpcm_lock);
	ret = bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_CH01_CFG, &val);
	if (ret)
		goto out;

	/* 1. Clear LOAD_EN_CH0 (bit 10) */
	val &= ~PLL_CH0_LOAD_EN;
	ret = bcm6856_xrdp_bpcm_write(PMB_ADDR_BIU_PLL, PLL_CLASSIC_CH01_CFG, val);
	if (ret)
		goto out;

	/* 2. Program MDIV0 ([7:0]) and MDIV_OVERRIDE0 (bit 15) */
	val = (val & ~PLL_CH0_MDIV_MASK) | mdiv0 | PLL_CH0_MDIV_OVERRIDE;
	ret = bcm6856_xrdp_bpcm_write(PMB_ADDR_BIU_PLL, PLL_CLASSIC_CH01_CFG, val);
	if (ret)
		goto out;

	/* 3. Rising edge on LOAD_EN_CH0 (bit 10) latches new post-divider */
	val |= PLL_CH0_LOAD_EN;
	ret = bcm6856_xrdp_bpcm_write(PMB_ADDR_BIU_PLL, PLL_CLASSIC_CH01_CFG, val);
	if (!ret) {
		priv->cpu_active_mdiv0 = mdiv0;
		bcm6856_sync_active_mhz(priv);
	}

out:
	mutex_unlock(&priv->bpcm_lock);
	return ret;
}

struct biu_ndiv_sm_ctx {
	u32 prev_ndiv;
	u32 next_ndiv;
};

static int bcm6856_biu_pll_step_ndiv_sm(void *arg)
{
	struct biu_ndiv_sm_ctx *ctx = arg;
	u32 stat = 0, ndiv_val, pdiv_val;
	int i, ret;

	/*
	 * Smooth +/-1 ndiv_int (+/-50 MHz VCO, +/-25 MHz CPU = +/-1.6%) slew
	 * on 28nm Classic BIU_PLL inside stop_machine().
	 * On Broadcom 28nm Classic PLL (clk_rst.c / pmc_dsl.c), BIT(31) must
	 * be asserted on BOTH word 7 (ndiv) and word 8 (pdiv) to override
	 * the hardware strap decndiv/decpdiv values.
	 */
	ndiv_val = (ctx->next_ndiv == CPU_STOCK_NDIV_INT) ?
		   (ctx->next_ndiv & 0x3ffU) :
		   ((ctx->next_ndiv & 0x3ffU) | PLL_NDIV_OVERRIDE);
	pdiv_val = (ctx->next_ndiv == CPU_STOCK_NDIV_INT) ?
		   1U : (1U | PLL_PDIV_OVERRIDE);

	ret = bcm6856_xrdp_bpcm_write(PMB_ADDR_BIU_PLL, PLL_CLASSIC_NDIV,
				      ndiv_val);
	if (!ret)
		ret = bcm6856_xrdp_bpcm_write(PMB_ADDR_BIU_PLL, PLL_CLASSIC_PDIV,
					      pdiv_val);
	if (ret)
		goto rollback;

	udelay(15);
	for (i = 0; i < 400; i++) {
		if (!bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_STAT, &stat) &&
		    (stat & PLL_STAT_LOCK))
			return 0;
		udelay(5);
	}
	ret = -ETIMEDOUT;

rollback:
	(void)bcm6856_xrdp_bpcm_write(PMB_ADDR_BIU_PLL, PLL_CLASSIC_NDIV,
				      ctx->prev_ndiv == CPU_STOCK_NDIV_INT ?
				      (ctx->prev_ndiv & 0x3ffU) :
				      ((ctx->prev_ndiv & 0x3ffU) | PLL_NDIV_OVERRIDE));
	(void)bcm6856_xrdp_bpcm_write(PMB_ADDR_BIU_PLL, PLL_CLASSIC_PDIV,
				      ctx->prev_ndiv == CPU_STOCK_NDIV_INT ?
				      1U : (1U | PLL_PDIV_OVERRIDE));
	udelay(20);
	return ret;
}

static int bcm6856_cpu_step_ndiv_locked(struct bcm6856_sys_priv *priv,
					u32 target_ndiv)
{
	u32 cur_ndiv;
	int ret = 0;

	lockdep_assert_held(&priv->cpu_clk_lock);

	if (target_ndiv < CPU_STOCK_NDIV_INT || target_ndiv > CPU_OC_MAX_NDIV_INT)
		return -EINVAL;

	cur_ndiv = priv->cpu_active_ndiv ? priv->cpu_active_ndiv : CPU_STOCK_NDIV_INT;
	while (cur_ndiv != target_ndiv) {
		struct biu_ndiv_sm_ctx ctx = {
			.prev_ndiv = cur_ndiv,
			.next_ndiv = (cur_ndiv < target_ndiv) ? (cur_ndiv + 1U) : (cur_ndiv - 1U),
		};

		mutex_lock(&priv->bpcm_lock);
		ret = stop_machine(bcm6856_biu_pll_step_ndiv_sm, &ctx, NULL);
		mutex_unlock(&priv->bpcm_lock);
		if (ret)
			return ret;

		cur_ndiv = ctx.next_ndiv;
		priv->cpu_active_ndiv = cur_ndiv;
		priv->cpu_vco_khz = cur_ndiv * 50000U;
		bcm6856_sync_active_mhz(priv);
		usleep_range(1000, 1500);
	}

	return 0;
}

static int bcm6856_cpu_mhz_to_pll(u32 mhz, u32 *ndiv_out, u32 *mdiv0_out)
{
	switch (mhz) {
	case 500:  *ndiv_out = 60U; *mdiv0_out = 6U; return 0;
	case 750:  *ndiv_out = 60U; *mdiv0_out = 4U; return 0;
	case 1000: *ndiv_out = 60U; *mdiv0_out = 3U; return 0;
	case 1500: *ndiv_out = 60U; *mdiv0_out = 2U; return 0;
	case 1525: *ndiv_out = 61U; *mdiv0_out = 2U; return 0;
	case 1550: *ndiv_out = 62U; *mdiv0_out = 2U; return 0;
	case 1575: *ndiv_out = 63U; *mdiv0_out = 2U; return 0;
	case 1600: *ndiv_out = 64U; *mdiv0_out = 2U; return 0;
	case 1625: *ndiv_out = 65U; *mdiv0_out = 2U; return 0;
	case 1650: *ndiv_out = 66U; *mdiv0_out = 2U; return 0;
	case 1675: *ndiv_out = 67U; *mdiv0_out = 2U; return 0;
	case 1700: *ndiv_out = 68U; *mdiv0_out = 2U; return 0;
	default:   return -EINVAL;
	}
}

static int bcm6856_cpu_set_freq_locked(struct bcm6856_sys_priv *priv, u32 mhz)
{
	u32 target_ndiv = 60U, target_mdiv0 = 2U;
	u32 cur_mhz;
	u32 want_mv;
	bool need_vcore, ndiv_changed = false, mdiv_changed = false;
	int ret;

	lockdep_assert_held(&priv->cpu_clk_lock);

	if (mhz > CPU_OC_MAX_MHZ)
		return -EINVAL;
	ret = bcm6856_cpu_mhz_to_pll(mhz, &target_ndiv, &target_mdiv0);
	if (ret)
		return ret;

	cur_mhz = (priv->cpu_vco_khz && priv->cpu_active_mdiv0) ?
		  (priv->cpu_vco_khz / (priv->cpu_active_mdiv0 * 1000U)) :
		  (priv->cpu_active_mhz ? priv->cpu_active_mhz : CPU_BASE_MAX_MHZ);

	want_mv = bcm6856_target_vcore_mv(priv, mhz);
	need_vcore = (want_mv != priv->cpu_vcore_req_mv);

	/*
	 * Ultra-fast glitch-free Ch0 post-divider path (500/750/1000/1500 MHz):
	 * ~30 us, zero stop_machine(), zero CloseAVS sweep, zero IRQ-off wait.
	 */
	if (target_ndiv == priv->cpu_active_ndiv && !need_vcore) {
		if (priv->cpu_active_mdiv0 != target_mdiv0) {
			ret = bcm6856_cpu_apply_mdiv0_locked(priv, target_mdiv0);
			if (ret)
				return ret;
		}
		bcm6856_sync_active_mhz(priv);
		priv->cpu_measured_khz = READ_ONCE(priv->cpu_active_mhz) * 1000U;
		return 0;
	}

	if (mhz > cur_mhz) {
		/*
		 * Raising clock: if Vcore must change and PLL is already above
		 * stock VCO, park BIU_PLL at stock 1500 MHz while Maestro
		 * CloseAVS runs its sweep so Vcore never dips under an OC core.
		 */
		if (need_vcore) {
			if (priv->pmc_dqm_ok && priv->cpu_active_ndiv > CPU_STOCK_NDIV_INT) {
				ret = bcm6856_cpu_step_ndiv_locked(priv, CPU_STOCK_NDIV_INT);
				ndiv_changed = true;
				if (ret)
					goto err_sync;
			}
			ret = bcm6856_apply_vcore_locked(priv, mhz, false);
			if (ret && mhz > CPU_BASE_MAX_MHZ)
				goto err_sync;
		}
		if (priv->cpu_active_mdiv0 != target_mdiv0) {
			ret = bcm6856_cpu_apply_mdiv0_locked(priv, target_mdiv0);
			if (ret)
				goto err_sync;
			mdiv_changed = true;
		}
		if (priv->cpu_active_ndiv != target_ndiv) {
			ret = bcm6856_cpu_step_ndiv_locked(priv, target_ndiv);
			ndiv_changed = true;
			if (ret)
				goto err_sync;
		}
	} else {
		/* Lowering clock: step VCO DOWN FIRST, then mdiv0, then relax Vcore */
		if (need_vcore && priv->pmc_dqm_ok &&
		    priv->cpu_active_ndiv > CPU_STOCK_NDIV_INT &&
		    target_ndiv > CPU_STOCK_NDIV_INT) {
			/* Re-running CloseAVS between OC points: park at 1500 first */
			ret = bcm6856_cpu_step_ndiv_locked(priv, CPU_STOCK_NDIV_INT);
			ndiv_changed = true;
			if (ret)
				goto err_sync;
			ret = bcm6856_apply_vcore_locked(priv, mhz, false);
			if (ret)
				/* Stay safely parked at 1500 MHz instead of stepping back up */
				goto err_sync;
			ret = bcm6856_cpu_step_ndiv_locked(priv, target_ndiv);
			if (ret)
				goto err_sync;
		} else {
			if (priv->cpu_active_ndiv != target_ndiv) {
				ret = bcm6856_cpu_step_ndiv_locked(priv, target_ndiv);
				ndiv_changed = true;
				if (ret)
					goto err_sync;
			}
			if (priv->cpu_active_mdiv0 != target_mdiv0) {
				ret = bcm6856_cpu_apply_mdiv0_locked(priv, target_mdiv0);
				if (ret)
					goto err_sync;
				mdiv_changed = true;
			}
			if (need_vcore)
				(void)bcm6856_apply_vcore_locked(priv, mhz, false);
		}
	}

	bcm6856_sync_active_mhz(priv);
	if (ndiv_changed)
		priv->cpu_measured_khz = bcm6856_measure_cpu_khz();
	else
		priv->cpu_measured_khz = READ_ONCE(priv->cpu_active_mhz) * 1000U;
	return 0;

err_sync:
	bcm6856_sync_active_mhz(priv);
	if (ndiv_changed || mdiv_changed)
		priv->cpu_measured_khz = READ_ONCE(priv->cpu_active_mhz) * 1000U;
	return ret;
}

static void bcm6856_therm_qos_work_fn(struct work_struct *work)
{
	struct bcm6856_sys_priv *priv = container_of(work, struct bcm6856_sys_priv,
						     therm_qos_work);
	u32 cap_mhz;
	bool qos_ready = false;

	if (READ_ONCE(priv->shutting_down))
		return;

	cap_mhz = READ_ONCE(priv->therm_cap_mhz);
#ifdef CONFIG_CPU_FREQ
	qos_ready = READ_ONCE(priv->cpufreq_qos_ready);
	if (qos_ready) {
		u32 cap_khz = (cap_mhz >= CPU_OC_MAX_MHZ) ?
			      FREQ_QOS_MAX_DEFAULT_VALUE : (cap_mhz * 1000U);

		freq_qos_update_request(&priv->therm_qos_req, cap_khz);

		if (cap_mhz <= CPU_BASE_MAX_MHZ && READ_ONCE(priv->turbo_engaged))
			mod_delayed_work(system_wq, &priv->turbo_work, 0);
	}
#endif

	/*
	 * Always enforce thermal ceiling directly under cpu_clk_lock so raw
	 * cpu_freq_mhz sysfs writes can never defeat Precision Boost throttling,
	 * and provide runtime fallback whenever cpufreq QoS is unavailable.
	 */
	mutex_lock(&priv->cpu_clk_lock);
	cap_mhz = READ_ONCE(priv->therm_cap_mhz);
	if (READ_ONCE(priv->cpu_active_mhz) > cap_mhz) {
		(void)bcm6856_cpu_set_freq_locked(priv, cap_mhz);
	} else if (!qos_ready) {
		u32 target = priv->cpu_user_mhz ? priv->cpu_user_mhz : CPU_BASE_MAX_MHZ;

		if (target > cap_mhz)
			target = cap_mhz;
		if (target != READ_ONCE(priv->cpu_active_mhz))
			(void)bcm6856_cpu_set_freq_locked(priv, target);
	}
	mutex_unlock(&priv->cpu_clk_lock);
}

#ifdef CONFIG_CPU_FREQ
/* ------------------------------------------------------------------
 * 6b. Standard Linux cpufreq Driver + PL2-Style Dynamic Turbo Engine
 * ------------------------------------------------------------------ */

static struct cpufreq_frequency_table bcm6856_cpufreq_table[] = {
	{ .frequency =  500000 },
	{ .frequency =  750000 },
	{ .frequency = 1000000 },
	{ .frequency = 1500000 },
	{ .frequency = 1525000, .flags = CPUFREQ_BOOST_FREQ },
	{ .frequency = 1550000, .flags = CPUFREQ_BOOST_FREQ },
	{ .frequency = 1575000, .flags = CPUFREQ_BOOST_FREQ },
	{ .frequency = 1600000, .flags = CPUFREQ_BOOST_FREQ },
	{ .frequency = 1625000, .flags = CPUFREQ_BOOST_FREQ },
	{ .frequency = 1650000, .flags = CPUFREQ_BOOST_FREQ },
	{ .frequency = 1675000, .flags = CPUFREQ_BOOST_FREQ },
	{ .frequency = 1700000, .flags = CPUFREQ_BOOST_FREQ },
	{ .frequency = CPUFREQ_TABLE_END },
};

static void bcm6856_turbo_work_fn(struct work_struct *work)
{
	struct bcm6856_sys_priv *priv = container_of(to_delayed_work(work),
						     struct bcm6856_sys_priv,
						     turbo_work);
	struct cpufreq_policy *policy;
	u32 max_util = 0, sum_util = 0, avg_util = 0, ncpus = 0;
	u32 user_max_khz = CPU_BASE_MAX_MHZ * 1000U;
	u32 therm_cap, up_pct, down_pct, engage_ms, cooldown_ms;
	s32 want_max, want_min;
	bool is_dyn_gov = false, boost_on = false, turbo_auto;
	int cpu;

	if (READ_ONCE(priv->shutting_down) || !READ_ONCE(priv->cpufreq_qos_ready))
		return;

	for_each_online_cpu(cpu) {
		u64 wall = 0, idle;

		if (cpu >= 4)
			continue;
		idle = get_cpu_idle_time(cpu, &wall, 0);
		if (priv->util_primed && wall > priv->prev_wall_us[cpu]) {
			u64 dw = wall - priv->prev_wall_us[cpu];
			u64 di = (idle >= priv->prev_idle_us[cpu]) ?
				 (idle - priv->prev_idle_us[cpu]) : 0ULL;
			u64 busy = (dw > di) ? (dw - di) : 0ULL;
			u32 pct = (u32)min_t(u64, 100ULL,
					     div64_u64(busy * 100ULL + (dw >> 1), dw));

			WRITE_ONCE(priv->cpu_util_pct[cpu], pct);
			if (pct > max_util)
				max_util = pct;
			sum_util += pct;
			ncpus++;
		}
		priv->prev_idle_us[cpu] = idle;
		priv->prev_wall_us[cpu] = wall;
	}
	priv->util_primed = true;
	avg_util = ncpus ? (sum_util / ncpus) : 0U;
	WRITE_ONCE(priv->cpu_max_util_pct, max_util);
	WRITE_ONCE(priv->cpu_avg_util_pct, avg_util);

	policy = cpufreq_cpu_get(0);
	if (policy) {
		down_read(&policy->rwsem);
		is_dyn_gov = policy->governor &&
			     (policy->governor->flags & CPUFREQ_GOV_DYNAMIC_SWITCHING);
		boost_on = cpufreq_boost_enabled() && policy->boost_enabled;
		if (policy->max_freq_req) {
			s32 prio = policy->max_freq_req->pnode.prio;

			user_max_khz = (prio == FREQ_QOS_MAX_DEFAULT_VALUE || prio <= 0) ?
				       policy->cpuinfo.max_freq : (u32)prio;
		} else {
			user_max_khz = policy->cpuinfo.max_freq;
		}
		up_read(&policy->rwsem);
		cpufreq_cpu_put(policy);
	}

	turbo_auto = READ_ONCE(priv->turbo_auto);
	therm_cap = READ_ONCE(priv->therm_cap_mhz);
	up_pct = READ_ONCE(priv->turbo_up_pct);
	down_pct = READ_ONCE(priv->turbo_down_pct);
	engage_ms = READ_ONCE(priv->turbo_engage_ms);
	cooldown_ms = READ_ONCE(priv->turbo_cooldown_ms);

	if (!is_dyn_gov || !boost_on || !turbo_auto) {
		priv->turbo_hi_ms = 0;
		priv->turbo_lo_ms = 0;
		WRITE_ONCE(priv->turbo_engaged, false);
		want_max = FREQ_QOS_MAX_DEFAULT_VALUE;
		want_min = FREQ_QOS_MIN_DEFAULT_VALUE;
	} else {
		bool turbo_allowed = (therm_cap > CPU_BASE_MAX_MHZ) &&
				     (user_max_khz > CPU_BASE_MAX_MHZ * 1000U);
		u32 avg_up_pct = (up_pct * 3U) / 4U;
		bool high_load = (max_util >= up_pct) || (avg_util >= avg_up_pct);
		bool low_load = (max_util < down_pct);

		if (!READ_ONCE(priv->turbo_engaged)) {
			if (high_load && turbo_allowed) {
				priv->turbo_hi_ms += TURBO_SAMPLE_MS;
				if (priv->turbo_hi_ms >= engage_ms) {
					WRITE_ONCE(priv->turbo_engaged, true);
					priv->turbo_entries++;
					priv->turbo_hi_ms = 0;
					priv->turbo_lo_ms = 0;
				}
			} else {
				priv->turbo_hi_ms = 0;
			}
		} else {
			priv->turbo_active_ms += TURBO_SAMPLE_MS;
			if (!turbo_allowed) {
				WRITE_ONCE(priv->turbo_engaged, false);
				priv->turbo_lo_ms = 0;
			} else if (low_load) {
				priv->turbo_lo_ms += TURBO_SAMPLE_MS;
				if (priv->turbo_lo_ms >= cooldown_ms) {
					WRITE_ONCE(priv->turbo_engaged, false);
					priv->turbo_lo_ms = 0;
				}
			} else {
				priv->turbo_lo_ms = 0;
			}
		}

		if (READ_ONCE(priv->turbo_engaged)) {
			want_max = FREQ_QOS_MAX_DEFAULT_VALUE;
			want_min = (s32)(CPU_OC_MAX_MHZ * 1000U);
		} else {
			want_max = (s32)(CPU_BASE_MAX_MHZ * 1000U);
			want_min = FREQ_QOS_MIN_DEFAULT_VALUE;
		}
	}

	if ((u32)want_max != priv->turbo_qos_applied_max ||
	    (u32)want_min != priv->turbo_qos_applied_min) {
		if ((u32)want_max > priv->turbo_qos_applied_max) {
			freq_qos_update_request(&priv->turbo_max_qos_req, want_max);
			freq_qos_update_request(&priv->turbo_min_qos_req, want_min);
		} else {
			freq_qos_update_request(&priv->turbo_min_qos_req, want_min);
			freq_qos_update_request(&priv->turbo_max_qos_req, want_max);
		}
		priv->turbo_qos_applied_max = (u32)want_max;
		priv->turbo_qos_applied_min = (u32)want_min;
	}

	if (!READ_ONCE(priv->shutting_down))
		schedule_delayed_work(&priv->turbo_work,
				      msecs_to_jiffies(TURBO_SAMPLE_MS));
}

static int bcm6856_cpufreq_init(struct cpufreq_policy *policy)
{
	struct bcm6856_sys_priv *priv = READ_ONCE(g_sys_priv);
	int ret;

	if (!priv)
		return -ENODEV;

	policy->driver_data = priv;
	cpufreq_generic_init(policy, bcm6856_cpufreq_table, 50000);
	policy->transition_delay_us = 10000;

	ret = freq_qos_add_request(&policy->constraints, &priv->therm_qos_req,
				   FREQ_QOS_MAX, FREQ_QOS_MAX_DEFAULT_VALUE);
	if (ret < 0)
		return ret;

	priv->turbo_qos_applied_max = CPU_BASE_MAX_MHZ * 1000U;
	priv->turbo_qos_applied_min = FREQ_QOS_MIN_DEFAULT_VALUE;

	ret = freq_qos_add_request(&policy->constraints, &priv->turbo_max_qos_req,
				   FREQ_QOS_MAX, priv->turbo_qos_applied_max);
	if (ret < 0) {
		freq_qos_remove_request(&priv->therm_qos_req);
		return ret;
	}

	ret = freq_qos_add_request(&policy->constraints, &priv->turbo_min_qos_req,
				   FREQ_QOS_MIN, priv->turbo_qos_applied_min);
	if (ret < 0) {
		freq_qos_remove_request(&priv->turbo_max_qos_req);
		freq_qos_remove_request(&priv->therm_qos_req);
		return ret;
	}

	WRITE_ONCE(priv->cpufreq_qos_ready, true);
	schedule_delayed_work(&priv->turbo_work, msecs_to_jiffies(TURBO_SAMPLE_MS));
	return 0;
}

static void bcm6856_cpufreq_exit(struct cpufreq_policy *policy)
{
	struct bcm6856_sys_priv *priv = policy->driver_data;

	if (!priv)
		return;

	WRITE_ONCE(priv->cpufreq_qos_ready, false);
	cancel_delayed_work_sync(&priv->turbo_work);
	cancel_work_sync(&priv->therm_qos_work);
	freq_qos_remove_request(&priv->turbo_min_qos_req);
	freq_qos_remove_request(&priv->turbo_max_qos_req);
	freq_qos_remove_request(&priv->therm_qos_req);
	policy->driver_data = NULL;
}

static unsigned int bcm6856_cpufreq_get(unsigned int cpu)
{
	struct bcm6856_sys_priv *priv = READ_ONCE(g_sys_priv);

	if (!priv)
		return 0;
	return READ_ONCE(priv->cpu_active_mhz) * 1000U;
}

static int bcm6856_cpufreq_target_index(struct cpufreq_policy *policy,
					unsigned int index)
{
	struct bcm6856_sys_priv *priv = policy->driver_data;
	u32 mhz;
	int ret;

	if (!priv || READ_ONCE(priv->shutting_down))
		return -ENODEV;

	mhz = bcm6856_cpufreq_table[index].frequency / 1000U;
	mutex_lock(&priv->cpu_clk_lock);
	ret = bcm6856_cpu_set_freq_locked(priv, mhz);
	mutex_unlock(&priv->cpu_clk_lock);
	return ret;
}

static int bcm6856_cpufreq_set_boost(struct cpufreq_policy *policy, int state)
{
	struct bcm6856_sys_priv *priv = policy->driver_data;
	int ret;

	ret = cpufreq_boost_set_sw(policy, state);
	if (!ret && priv && !READ_ONCE(priv->shutting_down) &&
	    READ_ONCE(priv->cpufreq_qos_ready))
		mod_delayed_work(system_wq, &priv->turbo_work, 0);
	return ret;
}

static struct cpufreq_driver bcm6856_cpufreq_driver = {
	.name		= "bcm6856-cpufreq",
	.flags		= CPUFREQ_CONST_LOOPS | CPUFREQ_NEED_INITIAL_FREQ_CHECK,
	.verify		= cpufreq_generic_frequency_table_verify,
	.target_index	= bcm6856_cpufreq_target_index,
	.get		= bcm6856_cpufreq_get,
	.init		= bcm6856_cpufreq_init,
	.exit		= bcm6856_cpufreq_exit,
	.set_boost	= bcm6856_cpufreq_set_boost,
	.boost_enabled	= false,
};
#endif /* CONFIG_CPU_FREQ */

static ssize_t cpu_freq_mhz_show(struct kobject *kobj,
				 struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	u32 vco_khz = 0, mdiv0 = 0, ndiv = 0;
	int ret;

	if (!priv)
		return -ENODEV;

	mutex_lock(&priv->cpu_clk_lock);
	ret = bcm6856_biu_pll_read_state(&vco_khz, &mdiv0, &ndiv);
	mutex_unlock(&priv->cpu_clk_lock);
	if (ret)
		return ret;

	return sysfs_emit(buf, "%u\n", vco_khz / (mdiv0 * 1000U));
}

static ssize_t cpu_freq_mhz_store(struct kobject *kobj,
				  struct kobj_attribute *attr,
				  const char *buf, size_t count)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	u32 mhz, target_ndiv = 0, target_mdiv0 = 0;
	int ret;

	if (!priv)
		return -ENODEV;
	if (priv->cpu_vco_khz < 2900000U || priv->cpu_vco_khz > 3500000U)
		return -EOPNOTSUPP;

	ret = kstrtou32(buf, 10, &mhz);
	if (ret)
		return ret;

	if (mhz > CPU_OC_MAX_MHZ ||
	    bcm6856_cpu_mhz_to_pll(mhz, &target_ndiv, &target_mdiv0))
		return -EINVAL;

	mutex_lock(&priv->cpu_clk_lock);
	priv->cpu_user_mhz = mhz;
	priv->cpu_user_mdiv0 = target_mdiv0;
	if (mhz > READ_ONCE(priv->therm_cap_mhz)) {
		mutex_unlock(&priv->cpu_clk_lock);
		dev_warn(priv->dev,
			 "CPU thermally capped at %u MHz; target %u MHz deferred until SoC cools\n",
			 READ_ONCE(priv->therm_cap_mhz), mhz);
		return -EBUSY;
	}

	ret = bcm6856_cpu_set_freq_locked(priv, mhz);
	mutex_unlock(&priv->cpu_clk_lock);
	if (ret)
		return ret;

	dev_info(priv->dev,
		 "CPU clock set to %u MHz (ndiv=%u VCO=%u MHz mdiv0=%u measured=%u kHz)\n",
		 mhz, priv->cpu_active_ndiv, priv->cpu_vco_khz / 1000U,
		 priv->cpu_active_mdiv0, priv->cpu_measured_khz);
	return count;
}
static struct kobj_attribute attr_cpu_freq_mhz = __ATTR_RW(cpu_freq_mhz);

static ssize_t cpu_vcore_mv_show(struct kobject *kobj,
				 struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	u32 mv;

	if (!priv)
		return -ENODEV;

	mutex_lock(&priv->cpu_clk_lock);
	mv = priv->cpu_vcore_user_mv;
	mutex_unlock(&priv->cpu_clk_lock);
	return sysfs_emit(buf, "%u\n", mv);
}

static ssize_t cpu_vcore_mv_store(struct kobject *kobj,
				  struct kobj_attribute *attr,
				  const char *buf, size_t count)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
	u32 mv, old_user_mv, saved_ndiv, active_mhz;
	int ret;

	if (!priv)
		return -ENODEV;
	if (!priv->ssbm)
		return -EOPNOTSUPP;

	ret = kstrtou32(buf, 10, &mv);
	if (ret)
		return ret;
	if (mv != 0U && (mv < CPU_VCORE_MANUAL_MIN_MV || mv > CPU_VCORE_MAX_MV - 1U))
		return -EINVAL;

	mutex_lock(&priv->cpu_clk_lock);
	if (priv->cpu_vcore_user_mv == mv) {
		mutex_unlock(&priv->cpu_clk_lock);
		return count;
	}

	old_user_mv = priv->cpu_vcore_user_mv;
	saved_ndiv = priv->cpu_active_ndiv;
	active_mhz = (priv->cpu_vco_khz && priv->cpu_active_mdiv0) ?
		     (priv->cpu_vco_khz / (priv->cpu_active_mdiv0 * 1000U)) :
		     (priv->cpu_active_mhz ? priv->cpu_active_mhz : CPU_BASE_MAX_MHZ);

	if (priv->pmc_dqm_ok && saved_ndiv > CPU_STOCK_NDIV_INT) {
		ret = bcm6856_cpu_step_ndiv_locked(priv, CPU_STOCK_NDIV_INT);
		if (ret) {
			bcm6856_sync_active_mhz(priv);
			priv->cpu_measured_khz = READ_ONCE(priv->cpu_active_mhz) * 1000U;
			mutex_unlock(&priv->cpu_clk_lock);
			return ret;
		}
	}

	priv->cpu_vcore_user_mv = mv;
	ret = bcm6856_apply_vcore_locked(priv, active_mhz, true);
	if (ret) {
		priv->cpu_vcore_user_mv = old_user_mv;
		bcm6856_sync_active_mhz(priv);
		priv->cpu_measured_khz = READ_ONCE(priv->cpu_active_mhz) * 1000U;
		mutex_unlock(&priv->cpu_clk_lock);
		return ret;
	}

	if (priv->pmc_dqm_ok && saved_ndiv > CPU_STOCK_NDIV_INT) {
		ret = bcm6856_cpu_step_ndiv_locked(priv, saved_ndiv);
		if (ret) {
			bcm6856_sync_active_mhz(priv);
			priv->cpu_measured_khz = READ_ONCE(priv->cpu_active_mhz) * 1000U;
			mutex_unlock(&priv->cpu_clk_lock);
			return ret;
		}
		priv->cpu_measured_khz = bcm6856_measure_cpu_khz();
	}

	mutex_unlock(&priv->cpu_clk_lock);
	return count;
}
static struct kobj_attribute attr_cpu_vcore_mv = __ATTR_RW(cpu_vcore_mv);

static ssize_t turbo_ctrl_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_sys_priv *priv = g_sys_priv;
#ifdef CONFIG_CPU_FREQ
	struct cpufreq_policy *policy;
	char gov[CPUFREQ_NAME_LEN] = "none";
	u32 smin_mhz = 500U, smax_mhz = CPU_BASE_MAX_MHZ, umax_mhz = CPU_BASE_MAX_MHZ;
	bool boost_on = false;
#endif

	if (!priv)
		return -ENODEV;

#ifdef CONFIG_CPU_FREQ
	policy = cpufreq_cpu_get(0);
	if (policy) {
		down_read(&policy->rwsem);
		if (policy->governor)
			strscpy(gov, policy->governor->name, sizeof(gov));
		boost_on = cpufreq_boost_enabled() && policy->boost_enabled;
		smin_mhz = policy->min / 1000U;
		smax_mhz = policy->max / 1000U;
		if (policy->max_freq_req) {
			s32 prio = policy->max_freq_req->pnode.prio;

			umax_mhz = (prio == FREQ_QOS_MAX_DEFAULT_VALUE || prio <= 0) ?
				   (policy->cpuinfo.max_freq / 1000U) : ((u32)prio / 1000U);
		} else {
			umax_mhz = policy->cpuinfo.max_freq / 1000U;
		}
		if (umax_mhz > policy->cpuinfo.max_freq / 1000U)
			umax_mhz = policy->cpuinfo.max_freq / 1000U;
		up_read(&policy->rwsem);
		cpufreq_cpu_put(policy);
	}

	return sysfs_emit(buf,
			  "cpufreq=%d gov=%s boost=%d auto=%d engaged=%d max_util=%u avg_util=%u cpu0_util=%u cpu1_util=%u up_pct=%u down_pct=%u engage_ms=%u cooldown_ms=%u entries=%u active_ms=%llu therm_stage=%u therm_cap_mhz=%u scaling_min_mhz=%u scaling_max_mhz=%u user_max_mhz=%u\n",
			  priv->cpufreq_registered ? 1 : 0, gov,
			  boost_on ? 1 : 0,
			  READ_ONCE(priv->turbo_auto) ? 1 : 0,
			  READ_ONCE(priv->turbo_engaged) ? 1 : 0,
			  READ_ONCE(priv->cpu_max_util_pct),
			  READ_ONCE(priv->cpu_avg_util_pct),
			  READ_ONCE(priv->cpu_util_pct[0]),
			  READ_ONCE(priv->cpu_util_pct[1]),
			  READ_ONCE(priv->turbo_up_pct),
			  READ_ONCE(priv->turbo_down_pct),
			  READ_ONCE(priv->turbo_engage_ms),
			  READ_ONCE(priv->turbo_cooldown_ms),
			  READ_ONCE(priv->turbo_entries),
			  (unsigned long long)READ_ONCE(priv->turbo_active_ms),
			  READ_ONCE(priv->therm_stage),
			  READ_ONCE(priv->therm_cap_mhz),
			  smin_mhz, smax_mhz, umax_mhz);
#else
	return sysfs_emit(buf,
			  "cpufreq=0 gov=none boost=0 auto=0 engaged=0 therm_stage=%u therm_cap_mhz=%u\n",
			  READ_ONCE(priv->therm_stage),
			  READ_ONCE(priv->therm_cap_mhz));
#endif
}

static ssize_t turbo_ctrl_store(struct kobject *kobj,
				struct kobj_attribute *attr,
				const char *buf, size_t count)
{
#ifdef CONFIG_CPU_FREQ
	struct bcm6856_sys_priv *priv = g_sys_priv;
	char kbuf[160];
	char *p, *tok, *eq;
	u32 val;
	int ret;

	if (!priv)
		return -ENODEV;
	if (!count || count >= sizeof(kbuf))
		return -EINVAL;

	memcpy(kbuf, buf, count);
	kbuf[count] = '\0';
	p = strim(kbuf);

	while ((tok = strsep(&p, " \t\n,")) != NULL) {
		if (!*tok)
			continue;
		eq = strchr(tok, '=');
		if (!eq)
			return -EINVAL;
		*eq++ = '\0';
		ret = kstrtou32(eq, 10, &val);
		if (ret)
			return ret;

		if (!strcmp(tok, "auto")) {
			WRITE_ONCE(priv->turbo_auto, val != 0U);
		} else if (!strcmp(tok, "up_pct")) {
			if (val < 30U || val > 98U)
				return -EINVAL;
			WRITE_ONCE(priv->turbo_up_pct, val);
		} else if (!strcmp(tok, "down_pct")) {
			if (val < 5U || val > 80U)
				return -EINVAL;
			WRITE_ONCE(priv->turbo_down_pct, val);
		} else if (!strcmp(tok, "engage_ms")) {
			if (val < TURBO_SAMPLE_MS || val > 10000U)
				return -EINVAL;
			WRITE_ONCE(priv->turbo_engage_ms, val);
		} else if (!strcmp(tok, "cooldown_ms")) {
			if (val < 1000U || val > 60000U)
				return -EINVAL;
			WRITE_ONCE(priv->turbo_cooldown_ms, val);
		} else {
			return -EINVAL;
		}
	}

	if (!READ_ONCE(priv->shutting_down) && READ_ONCE(priv->cpufreq_qos_ready))
		mod_delayed_work(system_wq, &priv->turbo_work, 0);
	return count;
#else
	return -EOPNOTSUPP;
#endif
}
static struct kobj_attribute attr_turbo_ctrl = __ATTR_RW(turbo_ctrl);

static ssize_t cpu_clk_status_show(struct kobject *kobj,
				   struct kobj_attribute *attr, char *buf)
{
	static const char *const swr_names[4] = { "1.0D", "1.8V", "1.5V", "1.0A" };
	struct bcm6856_sys_priv *priv = g_sys_priv;
	u32 id = 0, caps = 0, resets = 0, ndiv = 0, pdiv = 0;
	u32 ch01 = 0, ch23 = 0, ch45 = 0, stat = 0, strap = 0;
	u32 decndiv = 0, decpdiv = 0, decch25 = 0;
	u32 bpcm_id = 0, bpcm_caps = 0, arm_ctrl = 0, clk_ctrl0 = 0;
	u32 dec_pdiv = 1, dec_ndiv_int = 0, dec_ndiv_frac = 0, vco_khz = 0;
	u32 mdiv[6];
	bool ch_en[6];
	u32 meas_khz, user_mdiv0, active_mdiv0, user_mhz, active_mhz;
	u32 vcore_user_mv, vcore_min_mv, boot_mv;
	bool therm_throttled;
	int len = 0, i, ps;

	if (!priv)
		return -ENODEV;

	mutex_lock(&priv->cpu_clk_lock);
	meas_khz = priv->cpu_measured_khz;
	if (!meas_khz && priv->cpu_vco_khz && priv->cpu_active_mdiv0)
		meas_khz = priv->cpu_vco_khz / priv->cpu_active_mdiv0;
	user_mdiv0 = priv->cpu_user_mdiv0;
	active_mdiv0 = priv->cpu_active_mdiv0;
	user_mhz = priv->cpu_user_mhz;
	active_mhz = priv->cpu_active_mhz;
	vcore_user_mv = priv->cpu_vcore_user_mv;
	vcore_min_mv = priv->cpu_vcore_active_min_mv;
	boot_mv = priv->swreg0_boot_mv;
	therm_throttled = priv->cpu_therm_throttled;
	mutex_unlock(&priv->cpu_clk_lock);

	len += sysfs_emit_at(buf, len, "measured_cpu_khz=%u (%u.%03u MHz)\n",
			     meas_khz, meas_khz / 1000U, meas_khz % 1000U);

	if (priv->pmb) {
		u32 pmb_cfg = readl_relaxed(priv->pmb + PMB_CFG_OFF);

		len += sysfs_emit_at(buf, len, "pmb_cfg=0x%08x mult=0x%x\n",
				     pmb_cfg, (pmb_cfg >> 20) & 0x3ffU);
	}

	if (!bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, 0x00, &id) &&
	    !bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, 0x01, &caps)) {
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_RESETS, &resets);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_NDIV, &ndiv);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_PDIV, &pdiv);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_CH01_CFG, &ch01);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_CH23_CFG, &ch23);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_CH45_CFG, &ch45);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_STAT, &stat);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_STRAP, &strap);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_DECNDIV, &decndiv);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_DECPDIV, &decpdiv);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_PLL, PLL_CLASSIC_DECCH25, &decch25);

		if ((ndiv & PLL_NDIV_OVERRIDE) || (pdiv & PLL_PDIV_OVERRIDE)) {
			dec_ndiv_int = ndiv & 0x3ffU;
			dec_ndiv_frac = (ndiv >> 10) & 0xfffffU;
			dec_pdiv = (pdiv & 0x7U) ? (pdiv & 0x7U) : 1U;
			vco_khz = (u32)div64_u64(50000ULL * dec_ndiv_int, dec_pdiv);
		} else {
			vco_khz = bcm6856_biu_pll_calc_vco_khz(decndiv, decpdiv,
							       &dec_ndiv_int,
							       &dec_ndiv_frac,
							       &dec_pdiv);
		}

		mdiv[0] = (ch01 & PLL_CH0_MDIV_OVERRIDE) ?
			  (ch01 & PLL_CH0_MDIV_MASK) : ((decpdiv >> 16) & 0xffU);
		mdiv[1] = (ch01 & BIT(31)) ?
			  ((ch01 >> 16) & 0xffU) : ((decpdiv >> 24) & 0xffU);
		mdiv[2] = (ch23 & BIT(15)) ? (ch23 & 0xffU) : (decch25 & 0xffU);
		mdiv[3] = (ch23 & BIT(31)) ? ((ch23 >> 16) & 0xffU) : ((decch25 >> 8) & 0xffU);
		mdiv[4] = (ch45 & BIT(15)) ? (ch45 & 0xffU) : ((decch25 >> 16) & 0xffU);
		mdiv[5] = (ch45 & BIT(31)) ? ((ch45 >> 16) & 0xffU) : ((decch25 >> 24) & 0xffU);

		ch_en[0] = !(ch01 & BIT(8));
		ch_en[1] = !(ch01 & BIT(24));
		ch_en[2] = !(ch23 & BIT(8));
		ch_en[3] = !(ch23 & BIT(24));
		ch_en[4] = !(ch45 & BIT(8));
		ch_en[5] = !(ch45 & BIT(24));

		len += sysfs_emit_at(buf, len,
				     "biu_pll id=0x%08x caps=0x%08x resets=0x%08x stat=0x%08x lock=%d byp=%d\n",
				     id, caps, resets, stat,
				     !!(stat & BIT(31)), !!(resets & BIT(20)));
		len += sysfs_emit_at(buf, len,
				     "biu_pll ndiv=0x%08x pdiv=0x%08x strap=0x%08x decndiv=0x%08x decpdiv=0x%08x decch25=0x%08x\n",
				     ndiv, pdiv, strap, decndiv, decpdiv, decch25);
		len += sysfs_emit_at(buf, len,
				     "biu_pll ch01=0x%08x ch23=0x%08x ch45=0x%08x\n",
				     ch01, ch23, ch45);
		len += sysfs_emit_at(buf, len,
				     "biu_pll vco_khz=%u (ndiv_int=%u frac=%u pdiv=%u)\n",
				     vco_khz, dec_ndiv_int, dec_ndiv_frac, dec_pdiv);
		for (i = 0; i < 6; i++) {
			u32 f_khz = mdiv[i] ? (vco_khz / mdiv[i]) : 0;

			len += sysfs_emit_at(buf, len,
					     "biu_pll_ch%d en=%d mdiv=%u freq_khz=%u\n",
					     i, ch_en[i] ? 1 : 0, mdiv[i], f_khz);
		}
	} else {
		len += sysfs_emit_at(buf, len, "biu_pll err\n");
	}

	if (!bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_BPCM, 0x00, &bpcm_id)) {
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_BPCM, 0x01, &bpcm_caps);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_BPCM, 0x0c, &arm_ctrl);
		bcm6856_xrdp_bpcm_read(PMB_ADDR_BIU_BPCM, 0x0d, &clk_ctrl0);
		len += sysfs_emit_at(buf, len,
				     "biu_bpcm id=0x%08x caps=0x%08x arm_ctrl=0x%08x clk_ctrl0=0x%08x\n",
				     bpcm_id, bpcm_caps, arm_ctrl, clk_ctrl0);
	}

	if (priv->biucfg_aux) {
		len += sysfs_emit_at(buf, len,
				     "biucfg_aux perm=0x%08x clk_ctrl=0x%08x clk_ramp=0x%08x clk_pattern=0x%08x\n",
				     readl_relaxed(priv->biucfg_aux + BIUCFG_AUX_PERM),
				     readl_relaxed(priv->biucfg_aux + BIUCFG_AUX_CLK_CTRL),
				     readl_relaxed(priv->biucfg_aux + BIUCFG_AUX_CLK_RAMP),
				     readl_relaxed(priv->biucfg_aux + BIUCFG_AUX_CLK_PATTERN));
	}

	if (priv->pmc_maestro && priv->pmc_ctrl) {
		u32 core_en = readl_relaxed(priv->pmc_maestro + PMC_MAESTRO_CORE_EN);
		u32 rst_vec = readl_relaxed(priv->pmc_maestro + PMC_MAESTRO_RESET_VEC);
		u32 mbox_in = readl_relaxed(priv->pmc_ctrl + PMC_HOST_MBOX_IN);
		u32 mbox_out = readl_relaxed(priv->pmc_ctrl + PMC_HOST_MBOX_OUT);

		len += sysfs_emit_at(buf, len,
				     "pmc_maestro core_en=0x%08x reset_vec=0x%08x mbox_in=0x%08x state=%u mbox_out=0x%08x\n",
				     core_en, rst_vec, mbox_in, mbox_in & 7U, mbox_out);
	}

	if (priv->ssbm) {
		for (ps = 0; ps < 4; ps++) {
			u32 r0 = 0, r3 = 0, r6 = 0, r7 = 0;

			if (!bcm6856_ssbm_read(priv, ps, 0, &r0) &&
			    !bcm6856_ssbm_read(priv, ps, 3, &r3) &&
			    !bcm6856_ssbm_read(priv, ps, 6, &r6) &&
			    !bcm6856_ssbm_read(priv, ps, 7, &r7)) {
				len += sysfs_emit_at(buf, len,
						     "swreg%d_%s r0=0x%04x r3=0x%04x r6=0x%04x r7=0x%04x",
						     ps, swr_names[ps], r0, r3, r6, r7);
				if (ps == 0) {
					u32 dac = (r6 >> 8) & 0xffU;
					u32 uv = 450000U + 3125U * dac;

					len += sysfs_emit_at(buf, len,
							     " dac=%u (0x%02x) target_mv=%u.%03u",
							     dac, dac, uv / 1000U, uv % 1000U);
				}
				len += sysfs_emit_at(buf, len, "\n");
			} else {
				len += sysfs_emit_at(buf, len, "swreg%d_%s err\n",
						     ps, swr_names[ps]);
			}
		}
	}

	len += sysfs_emit_at(buf, len,
			     "pmc_dqm ok=%d rev=%u.%u tracktemp=%d\n",
			     priv->pmc_dqm_ok ? 1 : 0,
			     priv->pmc_rev_version, priv->pmc_rev_change,
			     priv->pmc_tracktemp ? 1 : 0);

	len += sysfs_emit_at(buf, len,
			     "vcore_ctrl user_mv=%u active_min_mv=%u boot_mv=%u max_mv=%u sp_score=%u headroom_mv=%u rec_max_mhz=%u curve=adaptive_delta\n",
			     vcore_user_mv, vcore_min_mv, boot_mv, CPU_VCORE_MAX_MV - 1U,
			     bcm6856_silicon_sp_score(boot_mv),
			     boot_mv < (CPU_VCORE_MAX_MV - 1U) ? ((CPU_VCORE_MAX_MV - 1U) - boot_mv) : 0U,
			     bcm6856_silicon_rec_max_mhz(boot_mv));

	len += sysfs_emit_at(buf, len,
			     "cpu_freq_ctrl user_mhz=%u active_mhz=%u user_mdiv0=%u active_mdiv0=%u therm_throttled=%d therm_stage=%u therm_cap_mhz=%u oc_max_mhz=%u avail_mhz=1700,1675,1650,1625,1600,1575,1550,1525,1500,1000,750,500\n",
			     user_mhz, active_mhz, user_mdiv0, active_mdiv0,
			     therm_throttled ? 1 : 0,
			     READ_ONCE(priv->therm_stage),
			     READ_ONCE(priv->therm_cap_mhz),
			     CPU_OC_MAX_MHZ);

	return len;
}
static struct kobj_attribute attr_cpu_clk_status = __ATTR_RO(cpu_clk_status);

static struct attribute *bcm6856_sys_attrs[] = {
	&attr_pvt_status.attr,
	&attr_bpcm_status.attr,
	&attr_bpcm_gate.attr,
	&attr_cci_status.attr,
	&attr_reset_reason.attr,
	&attr_dying_gasp.attr,
	&attr_slic_reset.attr,
	&attr_hw_lan_leds.attr,
	&attr_cpu_clk_status.attr,
	&attr_cpu_freq_mhz.attr,
	&attr_cpu_vcore_mv.attr,
	&attr_turbo_ctrl.attr,
	NULL,
};

static const struct attribute_group bcm6856_sys_attr_group = {
	.attrs = bcm6856_sys_attrs,
};

/* ------------------------------------------------------------------
 * Platform Driver Probe / Remove
 * ------------------------------------------------------------------ */

static int bcm6856_sys_probe(struct platform_device *pdev)
{
	struct bcm6856_sys_priv *priv;
	u32 adc = 0;
	int ret, irq;
	size_t i;

	priv = devm_kzalloc(&pdev->dev, sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->dev = &pdev->dev;
	mutex_init(&priv->pvt_lock);
	mutex_init(&priv->bpcm_lock);
	mutex_init(&priv->ssbm_lock);
	mutex_init(&priv->pmc_dqm_lock);
	mutex_init(&priv->cpu_clk_lock);
	spin_lock_init(&priv->gpio0_lock);
	spin_lock_init(&priv->therm_lock);
	atomic_set(&priv->dg_count, 0);
	INIT_WORK(&priv->dg_work, bcm6856_dying_gasp_work);
	INIT_WORK(&priv->therm_qos_work, bcm6856_therm_qos_work_fn);
	priv->therm_cap_mhz = CPU_OC_MAX_MHZ;
#ifdef CONFIG_CPU_FREQ
	INIT_DELAYED_WORK(&priv->turbo_work, bcm6856_turbo_work_fn);
	priv->turbo_auto = true;
	priv->turbo_up_pct = TURBO_DEFAULT_UP_PCT;
	priv->turbo_down_pct = TURBO_DEFAULT_DOWN_PCT;
	priv->turbo_engage_ms = TURBO_DEFAULT_ENGAGE_MS;
	priv->turbo_cooldown_ms = TURBO_DEFAULT_COOLDOWN_MS;
#endif
	platform_set_drvdata(pdev, priv);

	priv->pmb = devm_ioremap(&pdev->dev, PHYS_PROCMON_PMB, SIZE_PROCMON_PMB);
	priv->rnr_regs = devm_ioremap(&pdev->dev, PHYS_RNR_REGS, SIZE_RNR_REGS);
	priv->cci = devm_ioremap(&pdev->dev, PHYS_CCI400, SIZE_CCI400);
	priv->top_misc = devm_ioremap(&pdev->dev, PHYS_TOP_MISC, SIZE_TOP_MISC);
	priv->rst_reason = devm_ioremap(&pdev->dev, PHYS_MISC_RST_REASON, 4);
	priv->wdt_aux = devm_ioremap(&pdev->dev, PHYS_WDT_RST_AUX, 4);
	priv->gpio0 = devm_ioremap(&pdev->dev, PHYS_GPIO0, SIZE_GPIO0);
	priv->wan_top = devm_ioremap(&pdev->dev, PHYS_WAN_TOP, SIZE_WAN_TOP);
	priv->uart0 = devm_ioremap(&pdev->dev, PHYS_UART0, 0x20);
	priv->led_ctrl = devm_ioremap(&pdev->dev, PHYS_LED_CTRL, SIZE_LED_CTRL);
	priv->biucfg_aux = devm_ioremap(&pdev->dev, PHYS_BIUCFG_AUX, SIZE_BIUCFG_AUX);
	priv->ssbm = devm_ioremap(&pdev->dev, PHYS_PROCMON_SSBM, SIZE_PROCMON_SSBM);
	priv->pmc_maestro = devm_ioremap(&pdev->dev, PHYS_PMC_MAESTRO, SIZE_PMC_MAESTRO);
	priv->pmc_ctrl = devm_ioremap(&pdev->dev, PHYS_PMC_CTRL, SIZE_PMC_CTRL);
	priv->pmc_dqm = devm_ioremap(&pdev->dev, PHYS_PMC_DQM, SIZE_PMC_DQM);
	priv->pmc_dqm_data = devm_ioremap(&pdev->dev, PHYS_PMC_DQM_DATA, SIZE_PMC_DQM_DATA);

	priv->cpu_measured_khz = bcm6856_measure_cpu_khz();
	if (priv->ssbm) {
		u32 r6 = 0;

		if (!bcm6856_ssbm_read(priv, 0, 6, &r6)) {
			u32 dac = (r6 >> 8) & 0xffU;
			u32 uv = 450000U + 3125U * dac;

			if (dac >= SWREG0_DAC_MIN && dac <= SWREG0_DAC_MAX) {
				priv->swreg0_boot_dac = dac;
				priv->swreg0_boot_mv = (uv + 500U) / 1000U;
			}
		}
	}
	if (!priv->swreg0_boot_dac) {
		priv->swreg0_boot_dac = 150U;
		priv->swreg0_boot_mv = 919U;
	}
	priv->cpu_vcore_req_mv = priv->swreg0_boot_mv;
	priv->cpu_vcore_active_min_mv = priv->swreg0_boot_mv;
	if (!bcm6856_biu_pll_read_state(&priv->cpu_vco_khz,
					&priv->cpu_active_mdiv0,
					&priv->cpu_active_ndiv)) {
		priv->cpu_user_mdiv0 = priv->cpu_active_mdiv0;
		priv->cpu_active_mhz = priv->cpu_vco_khz / (priv->cpu_active_mdiv0 * 1000U);
		priv->cpu_user_mhz = priv->cpu_active_mhz;
		dev_info(&pdev->dev,
			 "BIU_PLL online: VCO=%u MHz ndiv=%u Ch0=%u MHz (mdiv0=%u, measured=%u kHz, oc_cap=%u MHz)\n",
			 priv->cpu_vco_khz / 1000U, priv->cpu_active_ndiv,
			 priv->cpu_active_mhz, priv->cpu_active_mdiv0,
			 priv->cpu_measured_khz, CPU_OC_MAX_MHZ);
	}

	/* Probe live Maestro PMC v3.1 DQM health (read-only GetRevision & GetTrackTemp) */
	if (priv->pmc_maestro &&
	    (readl_relaxed(priv->pmc_maestro + PMC_MAESTRO_CORE_EN) & BIT(0))) {
		priv->pmc_maestro_running = true;
		if (priv->pmc_ctrl &&
		    ((readl_relaxed(priv->pmc_ctrl + PMC_HOST_MBOX_IN) & 7U) == 6U)) {
			u32 chg = 0, rev = 0, tt = 0;

			if (!bcm6856_pmc_dqm_cmd(priv, PMC_CMD_REVISION, 0, 0, 0, &chg, &rev)) {
				priv->pmc_dqm_ok = true;
				priv->pmc_rev_change = chg;
				priv->pmc_rev_version = rev;
				if (!bcm6856_pmc_dqm_cmd(priv, PMC_CMD_GET_TRACKTEMP, 0, 0, 0, &tt, NULL))
					priv->pmc_tracktemp = !!tt;
				dev_info(&pdev->dev,
					 "PMC v3.1 DQM online: rev=%u.%u tracktemp=%d\n",
					 rev, chg, priv->pmc_tracktemp ? 1 : 0);
			} else {
				dev_warn(&pdev->dev,
					 "PMC v3.1 DQM probe timed out (keeping AVS telemetry read-only)\n");
			}
		} else {
			dev_warn(&pdev->dev,
				 "PMC Maestro running but host mailbox not ready (keeping AVS telemetry read-only)\n");
		}
	}

	if (!priv->pmb || !priv->top_misc) {
		dev_err(&pdev->dev, "failed to map PROCMON/TOP_MISC MMIO\n");
		return -ENOMEM;
	}

	/* 1. Register hwmon (DieTemp + active voltage rails via lock-free kh=2) */
	if (!bcm6856_pvt_read_adc(priv, 0, &adc)) {
		long mc = bcm6856_pvt_convert(0, adc);

		for (i = 0; i < 7; i++) {
			u32 vadc = 0;

			if (!bcm6856_pvt_read_adc(priv, (u32)(i + 1), &vadc) &&
			    vadc >= 32U)
				priv->pvt_in_valid_mask |= BIT(i);
		}

		dev_info(&pdev->dev,
			 "PMC/PVT online: SoC DieTemp %ld.%03ld C (adc=%u, rails=0x%02x)\n",
			 mc / 1000, abs(mc % 1000), adc,
			 priv->pvt_in_valid_mask);
		priv->hwmon_dev = devm_hwmon_device_register_with_info(
			&pdev->dev, "bcm6856_pvt", priv,
			&bcm6856_hwmon_chip, NULL);
		if (IS_ERR(priv->hwmon_dev)) {
			dev_warn(&pdev->dev, "hwmon register failed: %ld\n",
				 PTR_ERR(priv->hwmon_dev));
			priv->hwmon_dev = NULL;
		}
#ifdef CONFIG_THERMAL
		priv->tzd = thermal_zone_device_register_with_trips(
			"bcm6856-soc", bcm6856_thermal_trips,
			ARRAY_SIZE(bcm6856_thermal_trips), priv,
			&bcm6856_thermal_ops, NULL, 0, 2000);
		if (IS_ERR(priv->tzd)) {
			dev_warn(&pdev->dev, "thermal_zone register failed: %ld\n",
				 PTR_ERR(priv->tzd));
			priv->tzd = NULL;
		} else {
			thermal_zone_device_enable(priv->tzd);
		}
#endif
	} else {
		dev_warn(&pdev->dev, "PMC/PVT ADC initial read failed\n");
	}

	/* 2. Enable ARM CCI-400 S3 hardware cache coherency */
	if (enable_cci)
		(void)bcm6856_cci_enable_s3(priv);

	/* 3. Optional safe BPCM power-gating of unwired blocks & idle Runner cores */
	if (auto_gate_unwired) {
		static const char *const unwired[] = {
			"pcie0", "pcie1", "pcie2", "usb30"
		};
		struct device_node *usb_np;
		bool usb_enabled = false;

		usb_np = of_find_compatible_node(NULL, NULL,
						 "brcm,bcm4908-usb-phy");
		if (usb_np) {
			usb_enabled = of_device_is_available(usb_np);
			of_node_put(usb_np);
		}
		for (i = 0; i < ARRAY_SIZE(unwired); i++) {
			const struct bcm6856_bpcm_domain *d;

			if (usb_enabled && !strcmp(unwired[i], "usb30"))
				continue;
			d = bcm6856_find_domain(unwired[i]);
			if (d)
				(void)bcm6856_bpcm_set_domain_power(priv, d, false);
		}
	}

	if (auto_gate_idle_rnr) {
		for (i = 0; i < ARRAY_SIZE(bcm6856_domains); i++) {
			const struct bcm6856_bpcm_domain *d = &bcm6856_domains[i];

			if (d->gateable && d->rnr_core >= 1 &&
			    !bcm6856_rnr_core_running(priv, d->rnr_core))
				(void)bcm6856_bpcm_set_domain_power(priv, d, false);
		}
	}

	/* 4. Optional Si32192 FXS SLIC reset power-down (yield if bcm6856-fxs owns it) */
	{
		struct device_node *fxs_np;

		fxs_np = of_find_compatible_node(NULL, NULL, "brcm,bcm6856-fxs");
		if (fxs_np && of_device_is_available(fxs_np)) {
			priv->slic_managed_by_fxs = true;
			priv->slic_held_reset = false;
			dev_info(&pdev->dev,
				 "Si32192 FXS SLIC managed by bcm6856-fxs; skipping GPIO 24 reset hold\n");
		} else if (slic_power_down) {
			bcm6856_set_slic_reset(priv, true);
			dev_info(&pdev->dev,
				 "Si32192 FXS SLIC held in HW reset (GPIO 24 LOW, -100V DC-DC off)\n");
		}
		of_node_put(fxs_np);
	}

	/* 4b. 3-port zero-CPU hardware LAN LED offload (eth1..3) */
	if (hw_lan_leds &&
	    (of_machine_is_compatible("tianyi,tewa-1108v") ||
	     of_machine_is_compatible("ty,tewa-1108v")))
		(void)bcm6856_hw_lan_leds_init(priv);

	/* 5. Dying Gasp (GIC_SPI 29) when DT supplies interrupt */
	irq = platform_get_irq_optional(pdev, 0);
	if (irq > 0) {
		ret = devm_request_irq(&pdev->dev, irq, bcm6856_dying_gasp_isr,
				       IRQF_NO_SUSPEND, "bcm6856-dying-gasp",
				       priv);
		if (!ret) {
			u32 v = readl_relaxed(priv->top_misc + TOP_DG_CTRL);

			writel_relaxed(v | BIT(3), priv->top_misc + TOP_DG_CTRL);
			wmb();
			priv->dg_irq = irq;
			dev_info(&pdev->dev,
				 "Dying Gasp armed on IRQ %d (dg_ctrl=0x%08x)\n",
				 irq, readl_relaxed(priv->top_misc + TOP_DG_CTRL));
		} else {
			dev_warn(&pdev->dev, "Dying Gasp IRQ %d request failed: %d\n",
				 irq, ret);
		}
	} else {
		dev_info(&pdev->dev,
			 "Dying Gasp DT IRQ not bound (add bcm6856-sys DT node to arm SPI 29)\n");
	}

	/* 6. Sysfs (/sys/kernel/bcm6856_sys/) */
	g_sys_priv = priv;
	priv->kobj = kobject_create_and_add("bcm6856_sys", kernel_kobj);
	if (priv->kobj) {
		ret = sysfs_create_group(priv->kobj, &bcm6856_sys_attr_group);
		if (ret) {
			kobject_put(priv->kobj);
			priv->kobj = NULL;
		}
	}

#ifdef CONFIG_CPU_FREQ
	/* 7. Standard Linux cpufreq driver (500..1500 MHz base + 1525..1700 MHz Turbo Boost) */
	if (priv->cpu_vco_khz >= 2900000U && priv->cpu_vco_khz <= 3500000U) {
		ret = cpufreq_register_driver(&bcm6856_cpufreq_driver);
		if (!ret) {
			priv->cpufreq_registered = true;
			dev_info(&pdev->dev,
				 "bcm6856-cpufreq registered (base 500..1500 MHz glitch-free mdiv0, boost 1525..%u MHz PL2 dynamic Turbo)\n",
				 CPU_OC_MAX_MHZ);
		} else {
			dev_warn(&pdev->dev, "cpufreq_register_driver failed: %d\n", ret);
		}
	}
#endif

	return 0;
}

static void bcm6856_sys_remove(struct platform_device *pdev)
{
	struct bcm6856_sys_priv *priv = platform_get_drvdata(pdev);

	WRITE_ONCE(priv->shutting_down, true);

	/* Detach sysfs first so active kernfs users drain before teardown */
	if (priv->kobj) {
		sysfs_remove_group(priv->kobj, &bcm6856_sys_attr_group);
		kobject_put(priv->kobj);
		priv->kobj = NULL;
	}
	if (g_sys_priv == priv)
		WRITE_ONCE(g_sys_priv, NULL);

#ifdef CONFIG_THERMAL
	if (priv->tzd) {
		thermal_zone_device_unregister(priv->tzd);
		priv->tzd = NULL;
	}
#endif
#ifdef CONFIG_CPU_FREQ
	if (priv->cpufreq_registered) {
		cpufreq_unregister_driver(&bcm6856_cpufreq_driver);
		priv->cpufreq_registered = false;
	}
#endif
	cancel_work_sync(&priv->therm_qos_work);

	/* Restore stock 1500 MHz & stock AVS baseline on clean unload so reload re-reads true boot_mv */
	if (priv->cpu_vco_khz >= 2900000U && priv->cpu_vco_khz <= 3500000U) {
		mutex_lock(&priv->cpu_clk_lock);
		priv->cpu_vcore_user_mv = 0U;
		(void)bcm6856_cpu_set_freq_locked(priv, CPU_BASE_MAX_MHZ);
		mutex_unlock(&priv->cpu_clk_lock);
	}
	if (priv->dg_irq > 0) {
		if (priv->top_misc) {
			u32 v = readl_relaxed(priv->top_misc + TOP_DG_CTRL);

			writel_relaxed(v & ~BIT(3), priv->top_misc + TOP_DG_CTRL);
			wmb();
		}
		disable_irq(priv->dg_irq);
		synchronize_irq(priv->dg_irq);
	}
	cancel_work_sync(&priv->dg_work);
}

static const struct of_device_id bcm6856_sys_of_match[] = {
	{ .compatible = "brcm,bcm6856-sys" },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, bcm6856_sys_of_match);

static struct platform_driver bcm6856_sys_driver = {
	.probe = bcm6856_sys_probe,
	.remove = bcm6856_sys_remove,
	.driver = {
		.name = DRV_NAME,
		.of_match_table = bcm6856_sys_of_match,
	},
};

static int __init bcm6856_sys_init(void)
{
	int ret;

	ret = platform_driver_register(&bcm6856_sys_driver);
	if (ret)
		return ret;

	/* Allow live insmod testing even before DTS adds brcm,bcm6856-sys */
	if (!g_sys_priv) {
		g_fallback_pdev = platform_device_register_simple(DRV_NAME, -1,
								  NULL, 0);
		if (IS_ERR(g_fallback_pdev)) {
			ret = PTR_ERR(g_fallback_pdev);
			g_fallback_pdev = NULL;
			platform_driver_unregister(&bcm6856_sys_driver);
			return ret;
		}
	}

	return 0;
}

static void __exit bcm6856_sys_exit(void)
{
	if (g_fallback_pdev) {
		platform_device_unregister(g_fallback_pdev);
		g_fallback_pdev = NULL;
	}
	platform_driver_unregister(&bcm6856_sys_driver);
}

module_init(bcm6856_sys_init);
module_exit(bcm6856_sys_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Broadcom BCM685xx OpenWrt Contributors");
MODULE_DESCRIPTION("Broadcom BCM685xx PMC/PVT hwmon, BPCM power gating, CCI-400 and Dying Gasp");
MODULE_VERSION(DRV_VERSION);
