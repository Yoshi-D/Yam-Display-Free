#!/usr/bin/env python3
"""
patch_movt.py  -  change movt r2, #0x43D2 (420.0f) to movt r2, #0x4561 (3600.0f)

Usage:
    python3 patch_movt.py <original_binary> <patched_output>

The output path must NOT already exist. The input file is never modified.
"""
import hashlib
import struct
import sys
from pathlib import Path

FILE_OFF = 0x6CA2                       # Hopper 0xACA2 - (vmaddr 0x4000 - fileoff 0)
ORIG     = bytes.fromhex("c4f2d232")    # movt r2, #0x43D2 (420.0f)
NEW      = bytes.fromhex("c4f22872")    # movt r2, #0x4728 (43008.0f)
RD       = 2                            # r2
OLD_IMM  = 0x43D2
NEW_IMM  = 0x4728


def encode_movt_t1(rd: int, imm16: int) -> bytes:
    imm4 = (imm16 >> 12) & 0xF
    i    = (imm16 >> 11) & 0x1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    h1 = 0xF2C0 | (i << 10) | imm4
    h2 = (imm3 << 12) | (rd << 8) | imm8
    return h1.to_bytes(2, "little") + h2.to_bytes(2, "little")


def decode_movt_t1(b: bytes):
    h1 = int.from_bytes(b[0:2], "little")
    h2 = int.from_bytes(b[2:4], "little")
    if (h1 & 0xFBF0) != 0xF2C0 or (h2 & 0x8000) != 0:
        raise ValueError("not a MOVT T1 encoding")
    rd   = (h2 >> 8) & 0xF
    imm4 = h1 & 0xF
    i    = (h1 >> 10) & 1
    imm3 = (h2 >> 12) & 0x7
    imm8 = h2 & 0xFF
    return rd, (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])

    # 1. Sanity-check the encoder/decoder and the float math before touching files.
    assert decode_movt_t1(ORIG) == (RD, OLD_IMM), "original decode mismatch"
    assert decode_movt_t1(NEW) == (RD, NEW_IMM), "new decode mismatch"
    assert encode_movt_t1(RD, NEW_IMM) == NEW, "encoder mismatch"
    assert struct.unpack(">f", bytes.fromhex("47280000"))[0] == 43008.0
    assert struct.unpack(">f", bytes.fromhex("43D20000"))[0] == 420.0

    # 2. Refuse to overwrite anything.
    if dst.exists():
        sys.exit(f"ERROR: output already exists: {dst}")
    if not src.is_file():
        sys.exit(f"ERROR: input not found: {src}")

    data = src.read_bytes()
    if len(data) < FILE_OFF + 4:
        sys.exit("ERROR: file too small for the patch offset")

    # 3. Verify the original bytes are exactly what we expect.
    current = data[FILE_OFF:FILE_OFF + 4]
    if current != ORIG:
        sys.exit(f"ERROR: bytes at 0x{FILE_OFF:X} are {current.hex()}, "
                 f"expected {ORIG.hex()}. Wrong binary or wrong offset; aborting.")

    # 4. Build the patched image and write it to a NEW file.
    patched = data[:FILE_OFF] + NEW + data[FILE_OFF + 4:]
    with open(dst, "xb") as f:   # 'x' = fail if it exists
        f.write(patched)

    # 5. Verify the output: same length, only the 4 target bytes differ.
    out = dst.read_bytes()
    assert len(out) == len(data), "size changed"
    assert out[FILE_OFF:FILE_OFF + 4] == NEW, "patch not present"
    assert out[:FILE_OFF] == data[:FILE_OFF] and out[FILE_OFF + 4:] == data[FILE_OFF + 4:], \
        "unexpected bytes changed"

    print(f"OK: patched 0x{FILE_OFF:X}: {ORIG.hex()} -> {NEW.hex()}")
    print(f"Original sha256: {hashlib.sha256(data).hexdigest()}")
    print(f"Patched  sha256: {hashlib.sha256(out).hexdigest()}")


if __name__ == "__main__":
    main()
