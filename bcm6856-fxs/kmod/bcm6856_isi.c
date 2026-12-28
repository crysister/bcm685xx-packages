// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Broadcom BCM68560_B1 Pinmux & HSSPI CS7 Internal ISI Serial Transport
 * for Skyworks/Silicon Labs Si32192-FM1.
 *
 * On TEWA-1108V (SI32192_ISI_CB):
 *   - PCM/ISI pins: GPIO 45 (SDIN), 46 (SDOUT), 47 (CLK), 75 (FS) -> func 1
 *   - SLIC reset:   GPIO 24 -> func 4 (GPIO, active-low)
 *   - ISI control:  HSSPI CS7, 2 MHz, SPI_MODE_1 (CPOL=0, CPHA=1), no_clk_gate
 *   - Framing:      3 separate 1-byte full-duplex SPI transfers per reg op:
 *                     read:  [0x60, reg, 0x00] -> RX byte 2
 *                     write: [0x20, reg, val]
 */

#include <linux/bcm6856_xrdp_offload.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/gpio/consumer.h>
#include <linux/lockdep.h>
#include <linux/spi/spi.h>

#include "bcm6856_fxs.h"

#define BCM6856_ISI_SPI_HZ		2000000U

static int bcm6856_isi_xfer_byte(struct bcm6856_fxs *fxs, u8 tx, u8 *rx)
{
	struct spi_transfer t = {
		.tx_buf = &fxs->isi_tx,
		.rx_buf = &fxs->isi_rx,
		.len = 1,
		.speed_hz = fxs->spi->max_speed_hz ? fxs->spi->max_speed_hz :
						     BCM6856_ISI_SPI_HZ,
	};
	int ret;

	lockdep_assert_held(&fxs->slic_lock);

	fxs->isi_tx = tx;
	fxs->isi_rx = 0;
	ret = spi_sync_transfer(fxs->spi, &t, 1);
	if (!ret && rx)
		*rx = fxs->isi_rx;
	return ret;
}

int bcm6856_isi_init_hw(struct bcm6856_fxs *fxs)
{
	static const u32 pcm_pins[] = {
		BCM6856_PIN_PCM_SDIN,
		BCM6856_PIN_PCM_SDOUT,
		BCM6856_PIN_PCM_CLK,
		BCM6856_PIN_PCM_FS,
	};
	size_t i;
	int ret;

	/* Route GPIO 45/46/47/75 to PCM/ISI (func 1) and GPIO 24 to GPIO (func 4). */
	for (i = 0; i < ARRAY_SIZE(pcm_pins); i++) {
		ret = bcm6856_xrdp_set_pinmux(pcm_pins[i], BCM6856_PINMUX_FUNC_PCM);
		if (ret) {
			dev_err(fxs->dev, "failed to mux PCM pin %u: %d\n",
				pcm_pins[i], ret);
			return ret;
		}
	}

	ret = bcm6856_xrdp_set_pinmux(BCM6856_PIN_SLIC_RESET,
				      BCM6856_PINMUX_FUNC_GPIO);
	if (ret) {
		dev_err(fxs->dev, "failed to mux SLIC reset GPIO %u: %d\n",
			BCM6856_PIN_SLIC_RESET, ret);
		return ret;
	}

	/* Ensure SPI_MODE_1 (CPOL=0, CPHA=1) @ <= 2 MHz on HSSPI CS7. */
	fxs->spi->mode = (fxs->spi->mode & ~(SPI_CPOL | SPI_CPHA)) | SPI_MODE_1;
	fxs->spi->bits_per_word = 8;
	if (!fxs->spi->max_speed_hz || fxs->spi->max_speed_hz > BCM6856_ISI_SPI_HZ)
		fxs->spi->max_speed_hz = BCM6856_ISI_SPI_HZ;

	ret = spi_setup(fxs->spi);
	if (ret) {
		dev_err(fxs->dev, "HSSPI CS%u setup failed: %d\n",
			spi_get_chipselect(fxs->spi, 0), ret);
		return ret;
	}

	return 0;
}

void bcm6856_isi_reset_slic(struct bcm6856_fxs *fxs)
{
	if (!fxs->reset_gpio)
		return;

	/* Active-low GPIO 24: release 5 ms -> assert LOW 10 ms -> release 25 ms */
	gpiod_set_value_cansleep(fxs->reset_gpio, 0);
	msleep(5);
	gpiod_set_value_cansleep(fxs->reset_gpio, 1);
	msleep(10);
	gpiod_set_value_cansleep(fxs->reset_gpio, 0);
	msleep(25);
}

int bcm6856_isi_write_reg(struct bcm6856_fxs *fxs, u8 reg, u8 val)
{
	int ret;

	lockdep_assert_held(&fxs->slic_lock);

	ret = bcm6856_isi_xfer_byte(fxs, si3219x_spi_ctrl_byte(0, false, false), NULL);
	if (ret)
		return ret;
	ret = bcm6856_isi_xfer_byte(fxs, reg & SI3219X_REG_ADDR_MASK, NULL);
	if (ret)
		return ret;
	return bcm6856_isi_xfer_byte(fxs, val, NULL);
}

int bcm6856_isi_read_reg(struct bcm6856_fxs *fxs, u8 reg, u8 *val)
{
	int ret;

	lockdep_assert_held(&fxs->slic_lock);

	ret = bcm6856_isi_xfer_byte(fxs, si3219x_spi_ctrl_byte(0, true, false), NULL);
	if (ret)
		return ret;
	ret = bcm6856_isi_xfer_byte(fxs, reg & SI3219X_REG_ADDR_MASK, NULL);
	if (ret)
		return ret;
	return bcm6856_isi_xfer_byte(fxs, 0x00u, val);
}
