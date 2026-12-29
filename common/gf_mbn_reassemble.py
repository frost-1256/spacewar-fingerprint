# SPDX-License-Identifier: MIT
"""Losslessly reassemble split Qualcomm MBN v6 ELF64 TA segments (goodixfp64.mdt + .b00..bNN)
into a single unified .mbn file for QcTrEE / QSEE 0x32000101 loading."""
import argparse
import hashlib
import os
import struct
import sys


EXPECTED_ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
EM_AARCH64 = 0xB7


def reassemble_mbn(input_dir: str, prefix: str, output_path: str) -> dict:
    mdt_path = os.path.join(input_dir, f"{prefix}.mdt")
    with open(mdt_path, "rb") as f:
        mdt = f.read()

    if len(mdt) < 64 or mdt[:4] != EXPECTED_ELF_MAGIC:
        raise ValueError(f"{mdt_path}: invalid ELF magic")
    if mdt[4] != ELFCLASS64:
        raise ValueError(f"{mdt_path}: expected ELF64 (class=2), got {mdt[4]}")

    e_machine, = struct.unpack_from("<H", mdt, 18)
    if e_machine != EM_AARCH64:
        raise ValueError(f"{mdt_path}: expected AArch64 (0xB7), got 0x{e_machine:X}")

    e_phoff, = struct.unpack_from("<Q", mdt, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", mdt, 54)
    if e_phentsize != 56 or e_phnum == 0:
        raise ValueError(f"{mdt_path}: unexpected phdr table (size={e_phentsize}, num={e_phnum})")
    if e_phoff + e_phentsize * e_phnum > len(mdt):
        raise ValueError(f"{mdt_path}: truncated phdr table")

    segments = []
    total_size = 0
    app_name_found = False

    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from("<IIQQQQQQ", mdt, e_phoff + i * e_phentsize)
        )
        seg_path = os.path.join(input_dir, f"{prefix}.b{i:02d}")
        with open(seg_path, "rb") as f:
            seg_data = f.read()
        if len(seg_data) != p_filesz:
            raise ValueError(
                f"{seg_path}: size mismatch (file={len(seg_data)}, p_filesz={p_filesz})"
            )
        if b"n=fingerprint" in seg_data:
            app_name_found = True
        segments.append((i, p_type, p_offset, p_filesz, seg_data))
        if p_offset + p_filesz > total_size:
            total_size = p_offset + p_filesz

    out = bytearray(total_size)
    # Write segments in program-header order; ph[7] (PT_LOAD) supersedes overlapping ph[6] (PT_DYNAMIC)
    for idx, p_type, p_offset, p_filesz, seg_data in segments:
        out[p_offset : p_offset + p_filesz] = seg_data

    # Verify b00 (ELF+PHDRs) and b01 (MBN v6 hash table) match mdt header bytes
    if out[: len(segments[0][4])] != mdt[: len(segments[0][4])]:
        raise ValueError("Reassembled ELF header does not match .mdt prefix")

    out_dir = os.path.dirname(os.path.abspath(output_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(out)

    sha256 = hashlib.sha256(out).hexdigest()
    return {
        "phnum": e_phnum,
        "total_size": total_size,
        "sha256": sha256,
        "app_name_fingerprint": app_name_found,
        "output": output_path,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reassemble split Qualcomm MBN v6 TA segments into a unified .mbn"
    )
    parser.add_argument("--input-dir", required=True, help="Directory containing <prefix>.mdt and .b00..bNN")
    parser.add_argument("--prefix", default="goodixfp64", help="Firmware filename prefix (default: goodixfp64)")
    parser.add_argument("--output", required=True, help="Output unified .mbn path")
    args = parser.parse_args()

    info = reassemble_mbn(args.input_dir, args.prefix, args.output)
    print(
        f"OK: {info['output']} ({info['total_size']} bytes, {info['phnum']} segments, "
        f"n=fingerprint={info['app_name_fingerprint']}, sha256={info['sha256']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
