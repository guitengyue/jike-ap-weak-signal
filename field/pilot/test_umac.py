"""Verify ELF integrity and emulate both RX and admission paths on the AX firmware.

Install test dependencies: python -m pip install pyelftools==0.33 unicorn==2.1.4
Run: python test_ax1800mi_umac.py /path/to/original/umac.ko
"""
import argparse
import hashlib
import io
import itertools
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM
from unicorn.arm_const import (
    UC_ARM_REG_CPSR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R5,
    UC_ARM_REG_R6, UC_ARM_REG_R8,
)

from build_ax1800mi_umac import build, HOOKS

PATCHED = '9b126bc12aa8c3c56dc2d4c227158ae3aa84a994515aa81c64f88969fb801db0'


def verify_sections(original, patched):
    before = ELFFile(io.BytesIO(original))
    after = ELFFile(io.BytesIO(patched))
    assert before.num_sections() == after.num_sections()
    for old, new in zip(before.iter_sections(), after.iter_sections()):
        assert old.name == new.name
        alignment = max(1, old['sh_addralign'])
        assert old['sh_offset'] % alignment == new['sh_offset'] % alignment
        if old.name == '.text':
            original_code, new_code = old.data(), new.data()
            assert len(new_code) == len(original_code) + 64
            changed_words = {i & ~3 for i, (a, b) in enumerate(zip(original_code, new_code)) if a != b}
            assert changed_words == set(HOOKS)
        else:
            assert old.data() == new.data(), old.name
    assert all(reloc['r_offset'] not in HOOKS for reloc in after.get_section_by_name('.rel.text').iter_relocations())
    assert hashlib.sha256(patched).hexdigest() == PATCHED
    return after.get_section_by_name('.text').data()


def emulate(code):
    emu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    emu.mem_map(0, 0x160000)
    emu.mem_write(0, code)
    vap, node, frame = 0x210000, 0x220000, 0x230000
    emu.mem_map(vap, 0x40000)
    stops = set()
    visited = []

    def on_code(cpu, pc, size, data):
        if pc in stops:
            visited.append(pc)
            cpu.emu_stop()

    emu.hook_add(UC_HOOK_CODE, on_code)

    def run_to(address, destinations):
        stops.clear()
        stops.update(destinations)
        visited.clear()
        emu.emu_start(address, 0, count=32)
        assert len(visited) == 1
        return visited[0]

    signals = [-128,-127,-126,-92,-90,-89,-76,-75,-74,-71,-70,-69,-31,-30,-29,-1,0,1,127]
    cases = 0
    for threshold, signal in itertools.product((-90,-89,-75,-70,-30), signals):
        emu.reg_write(UC_ARM_REG_R5, vap)
        emu.reg_write(UC_ARM_REG_R6, node)
        emu.reg_write(UC_ARM_REG_R1, frame)
        emu.mem_write(vap + 0xde8, bytes([threshold % 256]))
        emu.mem_write(frame + 12, struct.pack('<i', signal))
        emu.mem_write(node + 0x297, b'\x42')
        emu.reg_write(UC_ARM_REG_CPSR, 0x13)  # Z=0 models stock 2.4/5 GHz band result.
        sampled = run_to(0x5706c, {0x5748c, 0x57078})
        assert sampled == (0x5748c if threshold == -90 else 0x57078)
        assert emu.mem_read(node+0x297, 1) == (b'\x42' if threshold == -90 else bytes([signal % 256]))

        emu.reg_write(UC_ARM_REG_R6, vap)
        emu.reg_write(UC_ARM_REG_R8, node)
        emu.reg_write(UC_ARM_REG_R0, 0x1234)
        outcome = run_to(0x5b518, {0x5b51c, 0x5c258, 0x5b548})
        if threshold == -90:
            assert outcome == 0x5b51c  # Original OCE and band filtering.
            assert emu.reg_read(UC_ARM_REG_R0) == vap
        elif -126 <= signal < threshold:
            assert outcome == 0x5c258  # Original rejection with status code 34.
            assert emu.reg_read(UC_ARM_REG_R0) == 0
        else:
            assert outcome == 0x5b548  # Continue original association processing.
        cases += 1
    return cases


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('original', type=Path)
    original = parser.parse_args().original.read_bytes()
    text = verify_sections(original, build(original))
    print(f'ELF checks passed. Emulated {emulate(text)} pairs of RX/association decisions.')
