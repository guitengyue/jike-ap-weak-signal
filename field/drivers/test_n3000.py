"""Run actual N3000 ARM instructions against synthetic management frame samples.

Dependencies: keystone-engine==0.9.2, unicorn==2.1.4, pyelftools==0.33.
Run with the ROM umac.ko from each supported firmware as positional arguments.
"""
import argparse
import hashlib
import io
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM
from unicorn.arm_const import (
    UC_ARM_REG_CPSR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R8, UC_ARM_REG_SP,
)

from build_n3000 import build, NODE_RSSI, VAP_LIMIT, PUMP_MAC, RX_HOOK, ASSOC_HOOK

EXPECTED={
    "f8f83ac4c34a3eacbd32126785ed0cf61ff945eda09044335192c9fd2e25e0cc":
        "26cec374403947be8204cd98517e5899034d7f04c40fd813f2349a31bea82bd4",
    "9ece3e2c6bef524d0ee78fdc4af8363f44618e2b22978ad135631ca9b926cb50":
        "d7f24b0d143b3d2857d6e699ae3f7c63ac78cb0fad1f29f69406db03e7b5c675",
}


def verify(stock):
    output=build(stock)
    assert hashlib.sha256(output).hexdigest()==EXPECTED[hashlib.sha256(stock).hexdigest()]
    orig=ELFFile(io.BytesIO(stock))
    new=ELFFile(io.BytesIO(output))
    assert orig.num_sections()==new.num_sections()
    for before,after in zip(orig.iter_sections(),new.iter_sections()):
        assert before.name==after.name
        alignment=max(1,before["sh_addralign"])
        assert before["sh_offset"]%alignment==after["sh_offset"]%alignment
        if before.name==".text":
            assert after["sh_size"]-before["sh_size"]==128
            altered={i&~3 for i,(a,b) in enumerate(zip(before.data(),after.data())) if a!=b}
            assert altered=={RX_HOOK,ASSOC_HOOK}
        else:
            assert before.data()==after.data()
    assert all(r["r_offset"] not in (RX_HOOK,ASSOC_HOOK)
               for r in new.get_section_by_name(".rel.text").iter_relocations())

    emu=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    emu.mem_map(0,0x168000)
    emu.mem_write(0,new.get_section_by_name(".text").data())
    vap,node,rx,stack=0x300000,0x305000,0x306000,0x308000
    emu.mem_map(vap,0x10000)
    reached=[]
    stops=set()
    def stop(cpu,pc,size,data):
        if pc in stops:
            reached.append(pc)
            cpu.emu_stop()
    emu.hook_add(UC_HOOK_CODE,stop)
    def execute(address,targets):
        reached.clear()
        stops.clear()
        stops.update(targets)
        emu.emu_start(address,0,count=60)
        assert len(reached)==1
        return reached[0]

    variants=[PUMP_MAC]
    for position in range(6):
        changed=bytearray(PUMP_MAC)
        changed[position]^=1
        variants.append(bytes(changed))
    signals=(-32768,-129,-128,-127,-126,-91,-90,-89,-78,-77,-76,-75,-74,-71,-70,-69,-31,-30,-29,-1,0,1,127,128,199,255,511)
    cases=0
    for gate in (-90,-89,-75,-70,-30):
        for dbm in signals:
            for mac in variants:
                emu.reg_write(UC_ARM_REG_R5,vap)
                emu.reg_write(UC_ARM_REG_R6,node)
                emu.reg_write(UC_ARM_REG_R1,rx)
                emu.reg_write(UC_ARM_REG_SP,stack)
                emu.mem_write(vap+VAP_LIMIT,bytes([gate%256]))
                emu.mem_write(node+NODE_RSSI,b'\x42')
                emu.mem_write(rx+12,struct.pack("<i",dbm))
                emu.mem_write(stack+0xc8,mac)
                emu.reg_write(UC_ARM_REG_CPSR,0x13)  # Z clear for stock 2.4/5 GHz.
                branch=execute(RX_HOOK,{0x57f7c,0x57bfc})
                assert branch==(0x57f7c if gate==-90 else 0x57bfc)
                saved=0x42 if gate==-90 else dbm%256 if -126<=dbm<0 else 0
                assert emu.mem_read(node+NODE_RSSI,1)==bytes([saved])
                emu.reg_write(UC_ARM_REG_R6,vap)
                emu.reg_write(UC_ARM_REG_R8,node)
                emu.reg_write(UC_ARM_REG_R0,0x1234)
                outcome=execute(ASSOC_HOOK,{0x5c218,0x5c240,0x5d188})
                if gate==-90:
                    assert outcome==0x5c218 and emu.reg_read(UC_ARM_REG_R0)==vap
                elif mac!=PUMP_MAC and -126<=dbm<gate:
                    assert outcome==0x5d188 and emu.reg_read(UC_ARM_REG_R2)==34
                else:
                    assert outcome==0x5c240
                cases+=1
    return cases


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",nargs="+",type=Path)
    for source in parser.parse_args().source:
        print(source,verify(source.read_bytes()),"ARM RX/association vectors passed")
