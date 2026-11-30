"""Audit an AX5RM/AX1800MI 7.1 original and the pump-exempt module produced by build.lua.

python -m pip install pyelftools unicorn
python verify.py original-umac.ko staged-umac.ko
"""
import argparse
import hashlib
import io
import itertools
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R8

STOCK = "54171772269e778d3133174dcb6e5d677539e501a1cef2c975ca6a61fbda2319"
PATCHED = "a1434c78ca3a2565c8dcc2e51f5f03fa815169af8b5e8f02b147c959b2f87049"
PUMP = bytes.fromhex("c4 d8 d5 29 7d 99")


def audit_elf(stock, patched):
    assert hashlib.sha256(stock).hexdigest() == STOCK
    assert hashlib.sha256(patched).hexdigest() == PATCHED
    old, new = ELFFile(io.BytesIO(stock)), ELFFile(io.BytesIO(patched))
    assert old.num_sections() == new.num_sections()
    hooks = {0x5706c, 0x5b518}
    for a, b in zip(old.iter_sections(), new.iter_sections()):
        assert a.name == b.name
        assert a["sh_addralign"] == b["sh_addralign"]
        align = max(1, a["sh_addralign"])
        assert a["sh_offset"] % align == b["sh_offset"] % align
        if a.name == ".text":
            x, y = a.data(), b.data()
            assert len(y) - len(x) == 192
            assert {n & ~3 for n, (v,w) in enumerate(zip(x,y)) if v != w} == hooks
        else:
            assert a.data() == b.data(), a.name
    assert all(r["r_offset"] not in hooks for r in new.get_section_by_name(".rel.text").iter_relocations())
    return new.get_section_by_name(".text").data()


def emulate(text):
    arm = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    arm.mem_map(0, 0x160000)
    arm.mem_write(0, text)
    vap, node, frame = 0x210000, 0x220000, 0x230000
    arm.mem_map(vap, 0x40000)
    stops, hit = set(), []
    def watch(cpu, pc, size, unused):
        if pc in stops:
            hit.append(pc)
            cpu.emu_stop()
    arm.hook_add(UC_HOOK_CODE, watch)

    def run(pc, targets):
        stops.clear()
        stops.update(targets)
        hit.clear()
        arm.emu_start(pc, 0, count=48)
        assert len(hit) == 1
        return hit[0]

    # Change each octet separately, including last byte and first-four-byte alias.
    macs = [PUMP, bytes.fromhex("dc 01 02 03 04 05")]
    for i in range(6):
        altered = bytearray(PUMP)
        altered[i] ^= 2 if i == 0 else 1
        macs.append(bytes(altered))
    cases = 0
    for mac, gate, signal in itertools.product(macs, [-90,-89,-75,-70,-31], range(-128,128)):
        native = gate == -90 or mac == PUMP
        arm.mem_write(vap + 0xde8, struct.pack("b", gate))
        arm.mem_write(node + 0x297, b"\x42" + mac)
        arm.mem_write(frame + 12, struct.pack("<i", signal))
        arm.reg_write(UC_ARM_REG_R1, frame)
        arm.reg_write(UC_ARM_REG_R5, vap)
        arm.reg_write(UC_ARM_REG_R6, node)
        arm.reg_write(UC_ARM_REG_CPSR, 0x13)  # Existing 2.4/5 GHz BNE.
        assert run(0x5706c, {0x5748c,0x57078}) == (0x5748c if native else 0x57078)
        assert arm.mem_read(node + 0x297, 1) == (b"\x42" if native else struct.pack("b", signal))
        arm.reg_write(UC_ARM_REG_R6, vap)
        arm.reg_write(UC_ARM_REG_R8, node)
        arm.reg_write(UC_ARM_REG_R0, 0x1234)
        target = run(0x5b518, {0x5b51c,0x5c258,0x5b548})
        expected = 0x5b51c if native else (0x5c258 if -126 <= signal < gate else 0x5b548)
        assert target == expected, (mac, gate, signal)
        if native:
            assert arm.reg_read(UC_ARM_REG_R0) == vap  # original OCE helper and stock association flow
        elif target == 0x5c258:
            assert arm.reg_read(UC_ARM_REG_R0) == 0    # stock status-34 reply's optional argument
        cases += 1
    return cases


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("patched", type=Path)
    args = parser.parse_args()
    assert __debug__, "Run without python -O"
    code = audit_elf(args.stock.read_bytes(), args.patched.read_bytes())
    print(f"ELF checks and {emulate(code)} ARM receive/association cases passed.")
