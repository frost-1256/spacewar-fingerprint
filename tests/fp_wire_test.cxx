// SPDX-License-Identifier: MIT
//
// fp_wire_test.cxx - Host x64 ASan unit tests for Goodix GW9578 wire codec,
// QcTrEE ABI layouts, and Spacewar FP TLMM allowlist/denylist. Never touches hardware.

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../common/gf_wire.h"
#include "../common/qctree_abi.h"
#include "../common/tlmm_fp.h"

static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                      \
        }                                                                      \
    } while (0)

static void test_gf_wire_and_4gib_guard() {
    // 1. Valid < 4 GiB physical address checks
    CHECK(gf_pa_range_is_below_4gib(0x80000000ULL, 0x10000ULL) == 1);
    CHECK(gf_pa_range_is_below_4gib(0xFFFF0000ULL, 0x10000ULL) == 1);
    // Boundary: crossing 4 GiB MUST fail!
    CHECK(gf_pa_range_is_below_4gib(0xFFFF0001ULL, 0x10000ULL) == 0);
    CHECK(gf_pa_range_is_below_4gib(0x100000000ULL, 0x1000ULL) == 0);
    CHECK(gf_pa_range_is_below_4gib(0x180000000ULL, 0x40ULL)   == 0);
    CHECK(gf_pa_range_is_below_4gib(0ULL, 0x1000ULL)           == 0);
    CHECK(gf_pa_range_is_below_4gib(0x80000000ULL, 0ULL)       == 0);

    // 2. Log tail calculation & overflow protection
    uint32_t total = 0;
    CHECK(gf_calc_total_inner_len(27U, 0U, &total) == 0); // < 0x1C rejected
    CHECK(gf_calc_total_inner_len(0x1CU, 0U, &total) == 1 && total == 0x1CU);
    CHECK(gf_calc_total_inner_len(0x2CU, 1U, &total) == 1 && total == 0x802CU);
    CHECK(gf_calc_total_inner_len(0xFFFF9000U, 1U, &total) == 0); // overflow rejected

    // 3. Outer GF_QSEE_CMD_64 encoding
    GF_QSEE_CMD_64 outer;
    std::memset(&outer, 0xAA, sizeof(outer));
    CHECK(gf_build_outer_cmd(&outer, 0xC2000100ULL, 0x2CU, 7U, 123456ULL, 0U) == 1);
    CHECK(outer.cmd_buf_phys_addr == 0xC2000100U);
    CHECK(outer.cmd_buf_len == 0x2CU);
    CHECK(outer.seq_num == 7U);
    CHECK(outer.reserved_0c == 0U);
    CHECK(outer.timestamp_ms == 123456ULL);
    CHECK(outer.log_dump_level == 0U);
    CHECK(outer.ta_status == -1);
    CHECK(outer.dsp_buf_phys_addr == 0U);
    CHECK(outer.dsp_buf_size == 0U);
    for (size_t i = 0; i < sizeof(outer.reserved_28); ++i) {
        CHECK(outer.reserved_28[i] == 0U);
    }

    // Must reject >= 4 GiB or log tail spilling over 4 GiB
    CHECK(gf_build_outer_cmd(&outer, 0x100000000ULL, 0x2CU, 1U, 0ULL, 0U) == 0);
    CHECK(gf_build_outer_cmd(&outer, 0xFFFFC000ULL, 0x1000U, 1U, 0ULL, 1U) == 0);

    // 4. Inner header initialization
    GF_CMD_DETECT_SENSOR det;
    std::memset(&det, 0x55, sizeof(det));
    gf_init_inner_header(&det.header, GF_TARGET_SENSOR, GF_CMD_SENSOR_DETECT);
    CHECK(det.header.reset_flag == 0U);
    CHECK(det.header.target_id == 1002U);
    CHECK(det.header.cmd_id == 1U);
    CHECK(det.header.err_code == -1);

    // 5. Raw byte offsets match goodixfp64.b02 ARM64 disassembly
    const uint8_t* raw_outer = reinterpret_cast<const uint8_t*>(&outer);
    uint32_t w0 = 0, w1 = 0;
    std::memcpy(&w0, raw_outer + 0x00, 4);
    std::memcpy(&w1, raw_outer + 0x04, 4);
    CHECK(w0 == 0xC2000100U);
    CHECK(w1 == 0x2CU);
    const uint8_t* raw_inner = reinterpret_cast<const uint8_t*>(&det.header);
    uint32_t tid = 0, cid = 0;
    int32_t err = 0;
    std::memcpy(&tid, raw_inner + 0x04, 4);
    std::memcpy(&cid, raw_inner + 0x08, 4);
    std::memcpy(&err, raw_inner + 0x0C, 4);
    // 6. Stage 1 FOD hit-test geometry (540, 2170, r=94)
    CHECK(spfp_fod_hit_test(540, 2170) == 1);
    CHECK(spfp_fod_hit_test(540 + 94, 2170) == 1);
    CHECK(spfp_fod_hit_test(540 + 95, 2170) == 0);
    CHECK(spfp_fod_hit_test(0, 0) == 0);
}

static void test_tlmm_allowlist_and_denylist() {
    // Allowed pins ONLY: 2 (PWR), 34 (IRQ), 61 (RST)
    CHECK(spfp_gpio_is_allowed(SPFP_GPIO_POWER) == 1);
    CHECK(spfp_gpio_is_allowed(SPFP_GPIO_IRQ)   == 1);
    CHECK(spfp_gpio_is_allowed(SPFP_GPIO_RESET) == 1);

    // Output allowed ONLY on PWR (2) and RST (61); NEVER on IRQ (34)
    CHECK(spfp_gpio_is_output_allowed(SPFP_GPIO_POWER) == 1);
    CHECK(spfp_gpio_is_output_allowed(SPFP_GPIO_RESET) == 1);
    CHECK(spfp_gpio_is_output_allowed(SPFP_GPIO_IRQ)   == 0);

    // Exact 4 KiB page physical addresses
    CHECK(spfp_gpio_phys_addr(2U)  == 0x0F102000ULL);
    CHECK(spfp_gpio_phys_addr(34U) == 0x0F122000ULL);
    CHECK(spfp_gpio_phys_addr(61U) == 0x0F13D000ULL);

    // Strict denylist for TZ-locked SPI14 pins (GPIO 56..59) and every other pin
    for (uint32_t pin = 0; pin < 200; ++pin) {
        if (pin >= 56U && pin <= 59U) {
            CHECK(spfp_gpio_is_tz_forbidden(pin) == 1);
            CHECK(spfp_gpio_is_allowed(pin) == 0);
            CHECK(spfp_gpio_is_output_allowed(pin) == 0);
            CHECK(spfp_gpio_phys_addr(pin) == 0ULL);
        } else if (pin != 2U && pin != 34U && pin != 61U) {
            CHECK(spfp_gpio_is_allowed(pin) == 0);
            CHECK(spfp_gpio_is_output_allowed(pin) == 0);
            CHECK(spfp_gpio_phys_addr(pin) == 0ULL);
        }
    }

    // TLMM CTL/IO bit manipulation preserves pull & drive strength while clearing mux[5:2]
    const uint32_t ctl_before = 0x000001DCU; // drv=7, mux=7, pull=0
    const uint32_t ctl_out = spfp_tlmm_make_ctl_output(ctl_before);
    CHECK((ctl_out & SPFP_TLMM_CTL_MUX_MASK) == 0U);
    CHECK((ctl_out & SPFP_TLMM_CTL_OE) != 0U);
    CHECK((ctl_out & SPFP_TLMM_CTL_DRV_MASK) == (ctl_before & SPFP_TLMM_CTL_DRV_MASK));

    const uint32_t ctl_in = spfp_tlmm_make_ctl_input(ctl_out);
    CHECK((ctl_in & SPFP_TLMM_CTL_MUX_MASK) == 0U);
    CHECK((ctl_in & SPFP_TLMM_CTL_OE) == 0U);

    CHECK(spfp_tlmm_make_io_out(0x00000001U, 1) == 0x00000003U);
    CHECK(spfp_tlmm_make_io_out(0x00000003U, 0) == 0x00000001U);
}

static void test_qctree_abi_packing() {
    QCTREE_SMC_IN smc{};
    smc.SmcId   = QSEOS_APP_SEND_DATA_SMC_ID;
    smc.ParamId = QSEOS_APP_SEND_DATA_PARAM_ID;
    smc.Args[0] = 0x11223344ULL;
    smc.Args[1] = 0xC1000000ULL;
    smc.Args[2] = 64ULL;
    smc.Args[3] = 0xC1000040ULL;
    smc.Args[4] = 64ULL;
    CHECK(smc.SmcId == 0x30000001U);
    CHECK(smc.ParamId == 0x00000885U);
    CHECK(offsetof(QCTREE_SMC_IN, Args) == 0x08);
    CHECK(offsetof(QCTREE_MEMSHARE_ALLOC_OUT, AllocatedSize)   == 0x08);
    CHECK(offsetof(QCTREE_MEMSHARE_ALLOC_OUT, Cookie)          == 0x0C);
    CHECK(offsetof(QCTREE_MEMSHARE_ALLOC_OUT, PhysicalAddress) == 0x10);
    CHECK(offsetof(QCTREE_MEMSHARE_FREE_IN, Cookie)            == 0x08);
    CHECK(offsetof(QCTREE_SHMBRIDGE_CREATE_IN, Size)           == 0x10);
    CHECK(offsetof(QCTREE_SHMBRIDGE_CREATE_IN, NumVmids)       == 0x14);
    CHECK(offsetof(QCTREE_SHMBRIDGE_CREATE_IN, VmidPermArrayPtr) == 0x18);
    CHECK(offsetof(QCTREE_SHMBRIDGE_CREATE_IN, Flags)          == 0x20);
    CHECK(offsetof(QCTREE_SHMBRIDGE_CREATE_OUT, BridgeHandle)  == 0x08);
}

int main() {
    test_gf_wire_and_4gib_guard();
    test_tlmm_allowlist_and_denylist();
    test_qctree_abi_packing();
    std::printf("PASS: fp_wire_test (%d checks)\n", g_checks);
    return 0;
}
