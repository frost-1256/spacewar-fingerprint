#pragma once
// SPDX-License-Identifier: MIT
//
// tlmm_fp.h - Spacewar (SM7325) fingerprint TLMM GPIO constants & strict allowlist.
//
// SAFETY RULE:
//   SPI14 (0x00A98000, QUP1 SE6) and TLMM GPIO 56..59 are TrustZone/XPU-locked!
//   SpacewarFpBridge maps ONLY the three individual 4 KiB pages for GPIO 2, 34, 61.

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SPFP_TLMM_PHYS_BASE         0x0F100000ULL
#define SPFP_TLMM_PIN_STRIDE        0x00001000ULL
#define SPFP_TLMM_PIN_PAGE_SIZE     0x00001000U

// AP-owned fingerprint TLMM GPIOs (verified from spacewar.dts & stock platform.c)
#define SPFP_GPIO_POWER             2U   // fp-gpio-power: Output HIGH=ON, LOW=OFF
#define SPFP_GPIO_IRQ               34U  // fp-gpio-irq:   Input, Rising-Edge (never drive output!)
#define SPFP_GPIO_RESET             61U  // fp-gpio-reset: Output, active-low 11 ms reset pulse

// TrustZone/XPU-owned SPI14 resources (STRICTLY FORBIDDEN from HLOS!)
#define SPFP_TZ_SPI14_GPIO_FIRST    56U
#define SPFP_TZ_SPI14_GPIO_LAST     59U
#define SPFP_TZ_SPI14_MMIO_BASE     0x00A98000ULL

// SM7325 TLMM per-pin register offsets & bits (matches spacewar-ft3680/Gpio.c)
#define SPFP_TLMM_REG_CTL           0x00U
#define SPFP_TLMM_REG_IO            0x04U
#define SPFP_TLMM_CTL_PULL_MASK     (0x3U << 0)
#define SPFP_TLMM_CTL_MUX_MASK      (0xFU << 2) // Function 0 = GPIO
#define SPFP_TLMM_CTL_DRV_MASK      (0x7U << 6)
#define SPFP_TLMM_CTL_OE            (1U   << 9)
#define SPFP_TLMM_IO_IN             (1U   << 0)
#define SPFP_TLMM_IO_OUT            (1U   << 1)

// Default & clamped hardware reset timings (ms)
#define SPFP_RESET_DEFAULT_LOW_MS   11U
#define SPFP_RESET_DEFAULT_HIGH_MS  10U
#define SPFP_RESET_MAX_LOW_MS       200U
#define SPFP_RESET_MAX_HIGH_MS      500U

static inline int spfp_gpio_is_tz_forbidden(uint32_t pin) {
    return (pin >= SPFP_TZ_SPI14_GPIO_FIRST && pin <= SPFP_TZ_SPI14_GPIO_LAST) ? 1 : 0;
}

static inline int spfp_gpio_is_allowed(uint32_t pin) {
    if (spfp_gpio_is_tz_forbidden(pin)) {
        return 0;
    }
    return (pin == SPFP_GPIO_POWER || pin == SPFP_GPIO_IRQ || pin == SPFP_GPIO_RESET) ? 1 : 0;
}

static inline int spfp_gpio_is_output_allowed(uint32_t pin) {
    return (pin == SPFP_GPIO_POWER || pin == SPFP_GPIO_RESET) ? 1 : 0;
}

static inline uint64_t spfp_gpio_phys_addr(uint32_t pin) {
    if (!spfp_gpio_is_allowed(pin)) {
        return 0ULL;
    }
    return SPFP_TLMM_PHYS_BASE + (uint64_t)pin * SPFP_TLMM_PIN_STRIDE;
}

static inline uint32_t spfp_tlmm_make_ctl_output(uint32_t old_ctl) {
    return (old_ctl & ~SPFP_TLMM_CTL_MUX_MASK) | SPFP_TLMM_CTL_OE;
}

static inline uint32_t spfp_tlmm_make_ctl_input(uint32_t old_ctl) {
    return (old_ctl & ~(SPFP_TLMM_CTL_MUX_MASK | SPFP_TLMM_CTL_OE));
}

static inline uint32_t spfp_tlmm_make_io_out(uint32_t old_io, int high) {
    return high ? (old_io | SPFP_TLMM_IO_OUT) : (old_io & ~SPFP_TLMM_IO_OUT);
}

#ifdef __cplusplus
}
#endif
