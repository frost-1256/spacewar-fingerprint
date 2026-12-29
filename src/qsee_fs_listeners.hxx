#pragma once
// SPDX-License-Identifier: MIT
//
// qsee_fs_listeners.hxx - Self-contained kernel-mode QSEE FS (0x0A) and GPFS/FTS (0x7000)
// listener service for SpacewarFpBridge.sys.
//
// Wire layouts verified from ARM64 disassembly of QcTrEE.sys:
//   - Listener 0x000A (POSIX FS, buffer 0x5000 B):
//       0x202 / 0x206 FileOpen   : req { u32 cmd, char path[256], u32 flags } -> rsp { u32 cmd, i32 fd }
//       0x207         FileRead   : req { u32 cmd, i32 fd, u32 count }         -> rsp { u32 cmd, u8 data[0x4E20], i32 ret @ +0x4E24 }
//       0x208         FileWrite  : req { u32 cmd, i32 fd, u8 data[0x4E20], u32 count @ +0x4E28 } -> rsp { u32 cmd, i32 ret }
//       0x209         FileClose  : req { u32 cmd, i32 fd }                    -> rsp { u32 cmd, i32 ret }
//       0x20A         FileLseek  : req { u32 cmd, i32 fd, i32 off, i32 whence } -> rsp { u32 cmd, i64 pos }
//       0x20C / 0x213 FileUnlink : req { u32 cmd, char path[256] }            -> rsp { u32 cmd, i32 ret }
//       0x210         FileMkdir  : req { u32 cmd, char path[256], u32 mode }  -> rsp { u32 cmd, i32 ret }
//       0x217         FileRename : req { u32 cmd, char old[256], char nw[256] } -> rsp { u32 cmd, i32 ret }
//   - Listener 0x7000 (GPFS / FTS, buffer 0x7E000 B):
//       0 GpFileRead   : req { u32 cmd, char path[256], i32 off, u32 len }
//                        rsp { u32 cmd, i32 err(0/1/2), u32 bytes, u8 data[bytes] @ +0x0C }
//       1 GpFileWrite  : req { u32 cmd, char path[256], i32 off, u32 len, u32 bak, u8 data[len] @ +0x110 }
//                        rsp { u32 cmd, i32 err(0/1/2), u32 bytes }
//       2 GpFileRemove : req { u32 cmd, char path[256] } -> rsp { u32 cmd, i32 err(0/1/2) }
//       3 GpFileRename : req { u32 cmd, char old[256], char nw[256] } -> rsp { u32 cmd, i32 err(0/1/2) }

#include <ntddk.h>
#include <stdint.h>
#include <string.h>

static constexpr uint32_t kSpfpFs0aBufSize     = 0x5000U;   // 20 KiB (>= 0x4E2C)
static constexpr uint32_t kSpfpGpfs7000BufSize = 0x7E000U;  // 504 KiB (>= 0x7D110)
static constexpr uint32_t kSpfpFsMaxRw         = 0x4E20U;   // 20000 B
static constexpr uint32_t kSpfpGpfsMaxRw       = 0x7D000U;  // 512000 B
static constexpr uint32_t kSpfpMaxOpenFds      = 32U;

struct SPFP_FS_STATE {
    HANDLE   Fds[kSpfpMaxOpenFds]; // fd = index + 1 (1..32)
    uint8_t* BounceBuf;            // NonPagedPool (kSpfpGpfsMaxRw bytes) so ZwRead/Write never touch MmNonCached SMB
    uint32_t Fs0aCalls;
    uint32_t Gpfs7000Calls;
    uint32_t UnknownListenerCalls;
    uint32_t LastListenerId;
    uint32_t LastCmdId;
    char     LastPath[128];
};

// Alignment-safe copy for ARM64 non-cached / device-mapped SMB memory
static void SpfpMmioCopyFrom(void* dst, const void* srcMmio, size_t len) {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const volatile uint8_t*>(srcMmio);
    for (size_t i = 0; i < len; ++i) {
        d[i] = s[i];
    }
}

static void SpfpMmioCopyTo(void* dstMmio, const void* src, size_t len) {
    auto* d = static_cast<volatile uint8_t*>(dstMmio);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < len; ++i) {
        d[i] = s[i];
    }
}

static uint32_t SpfpMmioReadU32(const uint8_t* base, size_t off) {
    uint32_t v = 0;
    SpfpMmioCopyFrom(&v, base + off, sizeof(v));
    return v;
}

static int32_t SpfpMmioReadI32(const uint8_t* base, size_t off) {
    int32_t v = 0;
    SpfpMmioCopyFrom(&v, base + off, sizeof(v));
    return v;
}

static void SpfpMmioWriteU32(uint8_t* base, size_t off, uint32_t v) {
    SpfpMmioCopyTo(base + off, &v, sizeof(v));
}

static void SpfpMmioWriteI32(uint8_t* base, size_t off, int32_t v) {
    SpfpMmioCopyTo(base + off, &v, sizeof(v));
}

static void SpfpMmioWriteI64(uint8_t* base, size_t off, int64_t v) {
    SpfpMmioCopyTo(base + off, &v, sizeof(v));
}

static void SpfpFsCloseAll(SPFP_FS_STATE* fs) {
    for (uint32_t i = 0; i < kSpfpMaxOpenFds; ++i) {
        if (fs->Fds[i] != nullptr) {
            ZwClose(fs->Fds[i]);
            fs->Fds[i] = nullptr;
        }
    }
}

// Translates a POSIX path (e.g. "/mnt/vendor/persist/goodix/caliParamsInfo.so" or
// "/data/vendor/fpc/0_1.bin") to a safe NT path under:
//   \??\C:\DriverData\QUALCOMM\NFS\<sanitized_rel_path>
// Rejects ".." traversal, control chars, drive letters, and overlong paths.
static bool SpfpBuildNtPath(
    const char* posixIn,
    wchar_t* outBuf,
    size_t outChars,
    char* logPathOut,
    size_t logPathCap)
{
    if (!posixIn || !outBuf || outChars < 64) {
        return false;
    }

    char clean[256]{};
    size_t len = 0;
    while (len < 255 && posixIn[len] != '\0') {
        const unsigned char c = static_cast<unsigned char>(posixIn[len]);
        if (c < 0x20 || c > 0x7E || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
            return false;
        }
        clean[len] = static_cast<char>(c);
        ++len;
    }
    clean[len] = '\0';
    if (len == 0) {
        return false;
    }

    // Reject path traversal ("..")
    for (size_t i = 0; i + 1 < len; ++i) {
        if (clean[i] == '.' && clean[i + 1] == '.') {
            const bool leftSep  = (i == 0 || clean[i - 1] == '/' || clean[i - 1] == '\\');
            const bool rightSep = (i + 2 == len || clean[i + 2] == '/' || clean[i + 2] == '\\');
            if (leftSep && rightSep) {
                return false;
            }
        }
    }

    if (logPathOut && logPathCap > 1) {
        const size_t n = (len < logPathCap - 1) ? len : (logPathCap - 1);
        memcpy(logPathOut, clean, n);
        logPathOut[n] = '\0';
    }

    static constexpr wchar_t kRootPrefix[] = L"\\SystemRoot\\System32\\Drivers\\DriverData\\QUALCOMM\\NFS";
    const size_t prefixLen = (sizeof(kRootPrefix) / sizeof(wchar_t)) - 1;
    size_t pos = 0;
    memcpy(outBuf, kRootPrefix, prefixLen * sizeof(wchar_t));
    pos = prefixLen;

    size_t start = 0;
    while (start < len && (clean[start] == '/' || clean[start] == '\\')) {
        ++start;
    }
    if (pos + 1 >= outChars) {
        return false;
    }
    outBuf[pos++] = L'\\';

    bool prevSlash = true;
    for (size_t i = start; i < len; ++i) {
        wchar_t wc = (clean[i] == '/') ? L'\\' : static_cast<wchar_t>(clean[i]);
        if (wc == L'\\') {
            if (prevSlash) {
                continue;
            }
            prevSlash = true;
        } else {
            prevSlash = false;
        }
        if (pos + 1 >= outChars) {
            return false;
        }
        outBuf[pos++] = wc;
    }
    // Strip trailing slash unless root
    while (pos > prefixLen + 1 && outBuf[pos - 1] == L'\\') {
        --pos;
    }
    outBuf[pos] = L'\0';
    return true;
}

static void SpfpEnsureParentDirs(const wchar_t* ntFilePath) {
    wchar_t tmp[384]{};
    const size_t len = wcslen(ntFilePath);
    if (len == 0 || len >= 384) {
        return;
    }
    memcpy(tmp, ntFilePath, (len + 1) * sizeof(wchar_t));

    // Start after "\SystemRoot\System32\Drivers\DriverData\QUALCOMM\" (index 49)
    for (size_t i = 49; i < len; ++i) {
        if (tmp[i] == L'\\') {
            tmp[i] = L'\0';
            UNICODE_STRING u{};
            RtlInitUnicodeString(&u, tmp);
            OBJECT_ATTRIBUTES oa{};
            InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
            HANDLE dh = nullptr;
            IO_STATUS_BLOCK iosb{};
            NTSTATUS st = ZwCreateFile(
                &dh,
                FILE_LIST_DIRECTORY | SYNCHRONIZE,
                &oa,
                &iosb,
                nullptr,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN_IF,
                FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                nullptr,
                0);
            if (NT_SUCCESS(st) && dh) {
                ZwClose(dh);
            }
            tmp[i] = L'\\';
        }
    }
}

static int32_t SpfpNtStatusToGpfsErr(NTSTATUS st) {
    if (NT_SUCCESS(st)) {
        return 0;
    }
    if (st == STATUS_OBJECT_NAME_NOT_FOUND || st == STATUS_OBJECT_PATH_NOT_FOUND || st == STATUS_NO_SUCH_FILE) {
        return 2; // NOT_FOUND (matches QcTrEE.sys 0x0f0c4)
    }
    return 1; // generic error
}

static NTSTATUS SpfpDeleteNtFile(const wchar_t* ntPath) {
    UNICODE_STRING u{};
    RtlInitUnicodeString(&u, ntPath);
    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
    HANDLE fh = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ZwOpenFile(
        &fh,
        DELETE | SYNCHRONIZE,
        &oa,
        &iosb,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (NT_SUCCESS(st) && fh) {
        ZwClose(fh);
    }
    return st;
}

// ============================================================================
// Listener 0x000A (POSIX FS) Handler
// ============================================================================

static int32_t SpfpHandleFs0a(SPFP_FS_STATE* fs, uint8_t* buf, uint32_t bufSize) {
    if (!fs || !buf || !fs->BounceBuf || bufSize < kSpfpFs0aBufSize) {
        return -1;
    }
    const uint32_t cmd = SpfpMmioReadU32(buf, 0);
    ++fs->Fs0aCalls;
    fs->LastListenerId = 0x0AU;
    fs->LastCmdId      = cmd;

    switch (cmd) {
    case 0x202U: // FileOpen
    case 0x206U: // FileOpen (alt)
    {
        char pathIn[256]{};
        SpfpMmioCopyFrom(pathIn, buf + 4, 255);
        const uint32_t flags = SpfpMmioReadU32(buf, 0x104);

        wchar_t ntPath[384]{};
        int32_t fdOut = -1;
        if (SpfpBuildNtPath(pathIn, ntPath, 384, fs->LastPath, sizeof(fs->LastPath))) {
            uint32_t slot = kSpfpMaxOpenFds;
            for (uint32_t i = 0; i < kSpfpMaxOpenFds; ++i) {
                if (fs->Fds[i] == nullptr) {
                    slot = i;
                    break;
                }
            }
            if (slot < kSpfpMaxOpenFds) {
                const uint32_t accMode = flags & 3U;
                const bool oCreat = (flags & 0x40U) != 0U;
                const bool oTrunc = (flags & 0x200U) != 0U;
                ACCESS_MASK access = SYNCHRONIZE;
                if (accMode == 0U) {
                    access |= FILE_GENERIC_READ;
                } else if (accMode == 1U) {
                    access |= FILE_GENERIC_WRITE;
                } else {
                    access |= FILE_GENERIC_READ | FILE_GENERIC_WRITE;
                }
                ULONG disp = FILE_OPEN;
                if (oCreat && oTrunc)       disp = FILE_OVERWRITE_IF;
                else if (oCreat)            disp = FILE_OPEN_IF;
                else if (oTrunc)            disp = FILE_OVERWRITE;

                if (oCreat) {
                    SpfpEnsureParentDirs(ntPath);
                }

                UNICODE_STRING u{};
                RtlInitUnicodeString(&u, ntPath);
                OBJECT_ATTRIBUTES oa{};
                InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
                HANDLE fh = nullptr;
                IO_STATUS_BLOCK iosb{};
                NTSTATUS st = ZwCreateFile(
                    &fh,
                    access,
                    &oa,
                    &iosb,
                    nullptr,
                    FILE_ATTRIBUTE_NORMAL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    disp,
                    FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                    nullptr,
                    0);
                if (NT_SUCCESS(st) && fh != nullptr) {
                    fs->Fds[slot] = fh;
                    fdOut = static_cast<int32_t>(slot + 1U);
                }
            }
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, fdOut);
        return 0;
    }

    case 0x209U: // FileClose
    {
        const int32_t fd = SpfpMmioReadI32(buf, 4);
        int32_t ret = -1;
        if (fd >= 1 && static_cast<uint32_t>(fd) <= kSpfpMaxOpenFds) {
            HANDLE& h = fs->Fds[static_cast<uint32_t>(fd - 1)];
            if (h != nullptr) {
                ZwClose(h);
                h = nullptr;
                ret = 0;
            }
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, ret);
        return 0;
    }

    case 0x207U: // FileRead
    {
        const int32_t fd = SpfpMmioReadI32(buf, 4);
        uint32_t count = SpfpMmioReadU32(buf, 8);
        if (count > kSpfpFsMaxRw) {
            count = kSpfpFsMaxRw;
        }
        int32_t ret = -1;
        if (fd >= 1 && static_cast<uint32_t>(fd) <= kSpfpMaxOpenFds) {
            HANDLE h = fs->Fds[static_cast<uint32_t>(fd - 1)];
            if (h != nullptr) {
                IO_STATUS_BLOCK iosb{};
                NTSTATUS st = ZwReadFile(h, nullptr, nullptr, nullptr, &iosb, fs->BounceBuf, count, nullptr, nullptr);
                if (NT_SUCCESS(st)) {
                    ret = static_cast<int32_t>(iosb.Information);
                    if (ret > 0) {
                        SpfpMmioCopyTo(buf + 4, fs->BounceBuf, static_cast<size_t>(ret));
                    }
                } else if (st == STATUS_END_OF_FILE) {
                    ret = 0;
                }
            }
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 0x4E24U, ret);
        return 0;
    }

    case 0x208U: // FileWrite
    {
        const int32_t fd = SpfpMmioReadI32(buf, 4);
        uint32_t count = SpfpMmioReadU32(buf, 0x4E28U);
        if (count > kSpfpFsMaxRw) {
            count = kSpfpFsMaxRw;
        }
        int32_t ret = -1;
        if (fd >= 1 && static_cast<uint32_t>(fd) <= kSpfpMaxOpenFds) {
            HANDLE h = fs->Fds[static_cast<uint32_t>(fd - 1)];
            if (h != nullptr) {
                if (count > 0U) {
                    SpfpMmioCopyFrom(fs->BounceBuf, buf + 8, count);
                }
                IO_STATUS_BLOCK iosb{};
                NTSTATUS st = ZwWriteFile(h, nullptr, nullptr, nullptr, &iosb, fs->BounceBuf, count, nullptr, nullptr);
                if (NT_SUCCESS(st)) {
                    ret = static_cast<int32_t>(iosb.Information);
                }
            }
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, ret);
        return 0;
    }

    case 0x20AU: // FileLseek
    {
        const int32_t fd     = SpfpMmioReadI32(buf, 4);
        const int32_t offset = SpfpMmioReadI32(buf, 8);
        const int32_t whence = SpfpMmioReadI32(buf, 12);
        int64_t newPos = -1;
        if (fd >= 1 && static_cast<uint32_t>(fd) <= kSpfpMaxOpenFds) {
            HANDLE h = fs->Fds[static_cast<uint32_t>(fd - 1)];
            if (h != nullptr) {
                IO_STATUS_BLOCK iosb{};
                FILE_POSITION_INFORMATION posInfo{};
                FILE_STANDARD_INFORMATION stdInfo{};
                NTSTATUS st = STATUS_INVALID_PARAMETER;
                if (whence == 0) { // SEEK_SET
                    posInfo.CurrentByteOffset.QuadPart = static_cast<LONGLONG>(offset);
                    st = STATUS_SUCCESS;
                } else if (whence == 1) { // SEEK_CUR
                    st = ZwQueryInformationFile(h, &iosb, &posInfo, sizeof(posInfo), FilePositionInformation);
                    if (NT_SUCCESS(st)) {
                        posInfo.CurrentByteOffset.QuadPart += static_cast<LONGLONG>(offset);
                    }
                } else if (whence == 2) { // SEEK_END
                    st = ZwQueryInformationFile(h, &iosb, &stdInfo, sizeof(stdInfo), FileStandardInformation);
                    if (NT_SUCCESS(st)) {
                        posInfo.CurrentByteOffset.QuadPart = stdInfo.EndOfFile.QuadPart + static_cast<LONGLONG>(offset);
                    }
                }
                if (NT_SUCCESS(st) && posInfo.CurrentByteOffset.QuadPart >= 0) {
                    st = ZwSetInformationFile(h, &iosb, &posInfo, sizeof(posInfo), FilePositionInformation);
                    if (NT_SUCCESS(st)) {
                        newPos = static_cast<int64_t>(posInfo.CurrentByteOffset.QuadPart);
                    }
                }
            }
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI64(buf, 4, newPos);
        return 0;
    }

    case 0x20CU: // FileUnlink
    case 0x213U: // FileRemove
    {
        char pathIn[256]{};
        SpfpMmioCopyFrom(pathIn, buf + 4, 255);
        wchar_t ntPath[384]{};
        int32_t ret = -1;
        if (SpfpBuildNtPath(pathIn, ntPath, 384, fs->LastPath, sizeof(fs->LastPath))) {
            if (NT_SUCCESS(SpfpDeleteNtFile(ntPath))) {
                ret = 0;
            }
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, ret);
        return 0;
    }

    case 0x210U: // FileMkdir
    {
        char pathIn[256]{};
        SpfpMmioCopyFrom(pathIn, buf + 4, 255);
        wchar_t ntPath[384]{};
        int32_t ret = -1;
        if (SpfpBuildNtPath(pathIn, ntPath, 384, fs->LastPath, sizeof(fs->LastPath))) {
            SpfpEnsureParentDirs(ntPath);
            UNICODE_STRING u{};
            RtlInitUnicodeString(&u, ntPath);
            OBJECT_ATTRIBUTES oa{};
            InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
            HANDLE dh = nullptr;
            IO_STATUS_BLOCK iosb{};
            NTSTATUS st = ZwCreateFile(
                &dh,
                FILE_LIST_DIRECTORY | SYNCHRONIZE,
                &oa,
                &iosb,
                nullptr,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN_IF,
                FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                nullptr,
                0);
            if (NT_SUCCESS(st) && dh) {
                ZwClose(dh);
                ret = 0;
            }
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, ret);
        return 0;
    }

    default:
    {
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, -1);
        return 0;
    }
    }
}

// ============================================================================
// Listener 0x7000 (GPFS / FTS) Handler
// ============================================================================

static int32_t SpfpHandleGpfs7000(SPFP_FS_STATE* fs, uint8_t* buf, uint32_t bufSize) {
    if (!fs || !buf || !fs->BounceBuf || bufSize < kSpfpGpfs7000BufSize) {
        return -1;
    }
    const uint32_t cmd = SpfpMmioReadU32(buf, 0);
    ++fs->Gpfs7000Calls;
    fs->LastListenerId = 0x7000U;
    fs->LastCmdId      = cmd;

    switch (cmd) {
    case 0U: // GpFileRead
    {
        char pathIn[256]{};
        SpfpMmioCopyFrom(pathIn, buf + 4, 255);
        const int32_t offset = SpfpMmioReadI32(buf, 0x104);
        uint32_t reqLen      = SpfpMmioReadU32(buf, 0x108);
        if (reqLen > kSpfpGpfsMaxRw) {
            reqLen = kSpfpGpfsMaxRw;
        }

        int32_t err = 1;
        uint32_t bytesRead = 0;
        wchar_t ntPath[384]{};
        if (offset >= 0 && SpfpBuildNtPath(pathIn, ntPath, 384, fs->LastPath, sizeof(fs->LastPath))) {
            UNICODE_STRING u{};
            RtlInitUnicodeString(&u, ntPath);
            OBJECT_ATTRIBUTES oa{};
            InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
            HANDLE fh = nullptr;
            IO_STATUS_BLOCK iosb{};
            NTSTATUS st = ZwOpenFile(
                &fh,
                FILE_GENERIC_READ | SYNCHRONIZE,
                &oa,
                &iosb,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
            if (!NT_SUCCESS(st)) {
                err = SpfpNtStatusToGpfsErr(st);
            } else {
                LARGE_INTEGER byteOff{};
                byteOff.QuadPart = static_cast<LONGLONG>(offset);
                st = ZwReadFile(fh, nullptr, nullptr, nullptr, &iosb, fs->BounceBuf, reqLen, &byteOff, nullptr);
                ZwClose(fh);
                if (NT_SUCCESS(st)) {
                    err = 0;
                    bytesRead = static_cast<uint32_t>(iosb.Information);
                    if (bytesRead > 0U) {
                        SpfpMmioCopyTo(buf + 0x0C, fs->BounceBuf, bytesRead);
                    }
                } else if (st == STATUS_END_OF_FILE) {
                    err = 0;
                    bytesRead = 0;
                } else {
                    err = SpfpNtStatusToGpfsErr(st);
                }
            }
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, err);
        SpfpMmioWriteU32(buf, 8, bytesRead);
        return 0;
    }

    case 1U: // GpFileWrite
    {
        char pathIn[256]{};
        SpfpMmioCopyFrom(pathIn, buf + 4, 255);
        const int32_t offset = SpfpMmioReadI32(buf, 0x104);
        uint32_t reqLen      = SpfpMmioReadU32(buf, 0x108);
        if (reqLen > kSpfpGpfsMaxRw) {
            reqLen = kSpfpGpfsMaxRw;
        }
        if (reqLen > 0U) {
            SpfpMmioCopyFrom(fs->BounceBuf, buf + 0x110, reqLen);
        }

        int32_t err = 1;
        uint32_t bytesWritten = 0;
        wchar_t ntPath[384]{};
        if (offset >= 0 && SpfpBuildNtPath(pathIn, ntPath, 384, fs->LastPath, sizeof(fs->LastPath))) {
            SpfpEnsureParentDirs(ntPath);
            UNICODE_STRING u{};
            RtlInitUnicodeString(&u, ntPath);
            OBJECT_ATTRIBUTES oa{};
            InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
            HANDLE fh = nullptr;
            IO_STATUS_BLOCK iosb{};
            NTSTATUS st = ZwCreateFile(
                &fh,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE,
                &oa,
                &iosb,
                nullptr,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN_IF,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                nullptr,
                0);
            if (!NT_SUCCESS(st)) {
                err = SpfpNtStatusToGpfsErr(st);
            } else {
                LARGE_INTEGER byteOff{};
                byteOff.QuadPart = static_cast<LONGLONG>(offset);
                st = ZwWriteFile(fh, nullptr, nullptr, nullptr, &iosb, fs->BounceBuf, reqLen, &byteOff, nullptr);
                ZwClose(fh);
                if (NT_SUCCESS(st)) {
                    err = 0;
                    bytesWritten = static_cast<uint32_t>(iosb.Information);
                } else {
                    err = SpfpNtStatusToGpfsErr(st);
                }
            }
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, err);
        SpfpMmioWriteU32(buf, 8, bytesWritten);
        return 0;
    }

    case 2U: // GpFileRemove
    {
        char pathIn[256]{};
        SpfpMmioCopyFrom(pathIn, buf + 4, 255);
        int32_t err = 1;
        wchar_t ntPath[384]{};
        if (SpfpBuildNtPath(pathIn, ntPath, 384, fs->LastPath, sizeof(fs->LastPath))) {
            err = SpfpNtStatusToGpfsErr(SpfpDeleteNtFile(ntPath));
        }
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, err);
        return 0;
    }

    default:
    {
        SpfpMmioWriteU32(buf, 0, cmd);
        SpfpMmioWriteI32(buf, 4, 1);
        return 0;
    }
    }
}
