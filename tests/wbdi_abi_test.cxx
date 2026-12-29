// SPDX-License-Identifier: MIT
#define SPFP_HOST_TEST
#include "../wbdi/wbdi_driver.cxx"
#include <cassert>
#include <cstdio>
int main() {
    static_assert(CaptureBytes==132 && sizeof(SPFP_WBF_BIR_PACKET)==112);
    static_assert(IOCTL_SPFP_WBF_ENROLL_COMMIT==0x442008 && IOCTL_SPFP_WBF_ENROLL_DISCARD==0x44200c);
    static_assert(IOCTL_SPFP_WBF_REMOVE_FINGER==0x442010);
    static_assert(IOCTL_SPFP_FOD_CANCEL==0x8f11e008 && IOCTL_SPFP_FOD_GET_STATE==0x8f11600c);
    static_assert(sizeof(SPFP_FOD_STATE)==32 && sizeof(SPFP_FOD_TRIGGER_OUT)==24);
    static_assert(sizeof(SPFP_FOD_TRIGGER_IN)==8 && sizeof(SPFP_FOD_WAIT_IN)==4);
    static_assert(sizeof(SPFP_WBF_ENUM_OUT)==96 && sizeof(SPFP_WBF_CMD_OUT)==16);
    static_assert(sizeof(SPFP_WBF_FINGER_IN)==8 && sizeof(SPFP_WBF_GID_IN)==4);
    static_assert(IOCTL_SPFP_WBF_ENROLL_BEGIN==0x442004 && IOCTL_SPFP_WBF_ENUMERATE==0x442014);
    static_assert(IOCTL_SPFP_FOD_TRIGGER==0x8f11e004 && IOCTL_SPFP_FOD_WAIT_STATE==0x8f116000);
    assert(FIELD_OFFSET(WINBIO_CAPTURE_DATA,CaptureData.Data)==20);
    assert(spfp_wbf_gf_err_to_reject_detail(1013)==WINBIO_FP_TOO_SHORT);
    assert(spfp_wbf_gf_err_to_reject_detail(1014)==WINBIO_FP_POOR_QUALITY);
    assert(spfp_wbf_gf_err_to_reject_detail(1047)==WINBIO_FP_TOO_SKEWED);
    assert(spfp_wbf_gf_err_to_reject_detail(1054)==WINBIO_FP_TOO_FAST);
    const ULONG sizes[]={sizeof(WINBIO_SENSOR_ATTRIBUTES),sizeof(WINBIO_DIAGNOSTICS),
                         sizeof(WINBIO_CALIBRATION_INFO),CaptureBytes};
    for (ULONG need:sizes) for (ULONG n=0;n<=need+1;n++) {
        ULONG value=0;
        size_t info=99;
        assert(CheckSize(n,need,&value,info)==(n>=need?Probe::Full:n==4?Probe::Size:Probe::Short));
        assert(info==((n>=4 && n<need)?4:0));
        assert(value==(info?need:0));
    }
    alignas(8) BYTE bytes[CaptureBytes];
    auto* d=reinterpret_cast<WINBIO_CAPTURE_DATA*>(bytes);
    const int errors[]={0,1013,1014,1008,1141};
    for (auto err:errors) for (BYTE p=1;p<=16;p*=2) {
        assert(spfp_wbf_purpose_is_enroll(p)==(p>=4));
        FillCapture(d,p,err,false,1,2,3);
        assert(d->WinBioHresult==S_OK && d->SensorStatus==WINBIO_SENSOR_ACCEPT && !d->RejectDetail && d->PayloadSize==sizeof(bytes));
        SPFP_WBF_BIR_PACKET b{};
        memcpy(&b,bytes+20,sizeof(b));
        assert(b.bir.StandardDataBlock.Offset==offsetof(SPFP_WBF_BIR_PACKET,sample));
        assert(b.bir.HeaderBlock.Offset==sizeof(WINBIO_BIR) && b.bir.StandardDataBlock.Size==32);
        assert(b.sample.magic==SPFP_WBF_SAMPLE_MAGIC && b.sample.gf_err==err && b.sample.fid==2);
        assert(b.sample.flags==(p>=4?SPFP_SAMPLE_FLAG_ENROLL:SPFP_SAMPLE_FLAG_AUTH));
    }
    FillCapture(d,1,1013,true,0,0,0);
    assert(d->WinBioHresult==WINBIO_E_BAD_CAPTURE && d->SensorStatus==WINBIO_SENSOR_REJECT && d->RejectDetail==WINBIO_FP_TOO_SHORT);
    printf("ABI OK capture=%lu packet=%zu\n",CaptureBytes,sizeof(SPFP_WBF_BIR_PACKET));
}

