"""Build a signal admission patch for the two verified N3000 stock modules.

Python dependency: keystone-engine==0.9.2. The AP uses rebuild_n3000.lua instead.
Each recipe runs against one SHA-256 of the original 32-bit little-endian ELF.
"""
import argparse
import hashlib
import struct
from pathlib import Path

from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM

STOCK = {
    "f8f83ac4c34a3eacbd32126785ed0cf61ff945eda09044335192c9fd2e25e0cc": "7.2_2022111500",
    "9ece3e2c6bef524d0ee78fdc4af8363f44618e2b22978ad135631ca9b926cb50": "8.0_2024061700",
}
TEXT = 0x38
RX_HOOK = 0x57bf0
ASSOC_HOOK = 0x5c214
VAP_LIMIT = 0x122c
NODE_RSSI = 0x2c7
PUMP_MAC = bytes.fromhex("C4 D8 D5 29 7D 99")

# For the active 2.4/5 GHz BSS, sample this association frame's signed int32_t
# rs_abs_rssi. Save an explicit unknown (0) if the full-width measurement is
# outside [-126,-1]. The factory -90 BSS keeps its unmodified OCE path.
RX = """
    movw r2,#0x122c
    ldrb r2,[r5,r2]
    cmp r2,#166
    beq 0x57f7c
    ldr r3,[r1,#12]
    cmp r3,#0
    movge r3,#0
    cmn r3,#126
    movlt r3,#0
    b 0x57bf8
"""

# At 0x5c1f4..0x5c200, stock copies exactly the six bytes of management
# frame addr2 (the associating station) to sp+0xc8. Match all six bytes.
# The exception bypasses this signal rule only. The native caller continues
# security and other association checks. The original send-assoc-response
# path expects r0 = NULL before constructing its optional information element.
ASSOC = """
    movw r3,#0x122c
    ldrb r3,[r6,r3]
    cmp r3,#166
    moveq r0,r6
    beq 0x5c218
    ldr r2,[sp,#0xc8]
    movw r3,#{mac0}
    movt r3,#{mac1}
    cmp r2,r3
    ldrheq r2,[sp,#0xcc]
    movweq r3,#{mac2}
    cmpeq r2,r3
    beq 0x5c240
    movw r2,#0x2c7
    ldrsb r2,[r8,r2]
    cmp r2,#0
    bge 0x5c240
    cmn r2,#126
    blt 0x5c240
    mov r0,#0
    b 0x5d160
""".format(mac0=int.from_bytes(PUMP_MAC[0:2],"little"),
           mac1=int.from_bytes(PUMP_MAC[2:4],"little"),
           mac2=int.from_bytes(PUMP_MAC[4:6],"little"))


def build(original):
    if hashlib.sha256(original).hexdigest() not in STOCK:
        raise ValueError("Unknown stock umac.ko. Refusing to apply offsets.")
    section_headers = struct.unpack_from("<I", original, 32)[0]
    section_size, count = struct.unpack_from("<HH", original, 46)
    text_offset, text_size = struct.unpack_from("<II", original, section_headers+section_size+16)
    if text_offset != TEXT or text_size not in (0x165040, 0x165060) or section_size != 40 or count != 40:
        raise ValueError("Unexpected ELF layout")

    assembler = Ks(KS_ARCH_ARM, KS_MODE_ARM)
    def assemble(source, address):
        return bytes(assembler.asm(source, addr=address)[0])

    rx = assemble(RX, text_size)
    admit = assemble(ASSOC, text_size+len(rx))
    payload = rx+admit
    payload += b"\x00" * (-len(payload)%64)
    if len(payload) != 128:
        raise ValueError("Unexpected trampoline length")

    edits = {
        RX_HOOK: ("e100001a", f"bne {text_size:#x}"),
        ASSOC_HOOK: ("0600a0e1", f"b {text_size+len(rx):#x}"),
    }
    result = bytearray(original)
    for address,(expected,jump) in edits.items():
        offset = TEXT+address
        if original[offset:offset+4] != bytes.fromhex(expected):
            raise ValueError(f"Instruction mismatch at {address:#x}")
        result[offset:offset+4] = assemble(jump,address)

    insert = TEXT+text_size
    for idx in range(count):
        row = section_headers + idx*section_size
        offset = struct.unpack_from("<I", original, row+16)[0]
        if offset >= insert:
            struct.pack_into("<I", result, row+16, offset+len(payload))
    struct.pack_into("<I", result, section_headers+section_size+20, text_size+len(payload))
    struct.pack_into("<I", result, 32, section_headers+len(payload))
    result[insert:insert] = payload
    return bytes(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.source.resolve() == args.output.resolve():
        parser.error("Use a separate output path")
    output = build(args.source.read_bytes())
    args.output.write_bytes(output)
    print(hashlib.sha256(output).hexdigest())
