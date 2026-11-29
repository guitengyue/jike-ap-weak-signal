#!/usr/bin/env python3
"""Exercise generated Lua and ARM userspace fixtures without accessing an AP.

Install keystone-engine==0.9.2 unicorn==2.1.4 lupa==2.8.
Run: python tests/test_ap_artifacts.py stock-ax.ko stock-n72.ko stock-n80.ko

Lua executes on the workstation with only Linux file calls adapted to local
Python filesystem operations. Native fixture instructions run in Unicorn ARM.
This is not a real ARM CPU or RF test; native_test.lua is for that CPU check.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory

from lupa.luajit21 import LuaRuntime, LuaError
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import (
    UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
    UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_SP,
)

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from build_umac import PROFILES, build
from emit_ap_artifacts import LUA_COMMON, emit


EXAMPLE = "00:00:5e:00:53:01"


def lua_runtime():
    lua = LuaRuntime(encoding=None)
    lua.globals()[b"print"] = lambda *args: None
    return lua


def check_sha256():
    lua = lua_runtime()
    digest = lua.execute((LUA_COMMON+"\nreturn sha256").encode())
    samples = [b"",b"abc",bytes(range(256)),b"a"*1000000]
    samples += [bytes((i*17)%256 for i in range(n)) for n in (55,56,57,63,64,65,119,120,121)]
    for sample in samples:
        assert digest(sample).decode() == hashlib.sha256(sample).hexdigest()
    return len(samples)


def run_lua_builder(script, source, destination):
    """The shim only adapts POSIX file calls; real Lua reconstructs/hashes bytes."""
    lua = lua_runtime()
    descriptors = set()

    def status(call, *args):
        try:
            call(*args)
            return 0
        except OSError:
            return -1

    def open_file(path, flags, mode):
        assert flags == 193 and mode == 384
        try:
            fd = os.open(os.fsdecode(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_BINARY if os.name == "nt"
                         else os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
        except OSError:
            return -1
        descriptors.add(fd)
        return fd

    def close_file(fd):
        value = status(os.close,fd)
        descriptors.discard(fd)
        return value

    def write_file(fd, data, length):
        assert len(data) == length
        return os.write(fd,data[:65536])  # Exercise partial writes as well.

    ffi = lua.table_from({
        b"os":b"Linux", b"cdef":lambda *_: None, b"cast":lambda _,value: value,
        b"C":lua.table_from({
            b"getpid":lambda: os.getpid(), b"open":open_file, b"write":write_file,
            b"fsync":lambda fd: status(os.fsync,fd), b"close":close_file,
            b"link":lambda a,b: status(os.link,os.fsdecode(a),os.fsdecode(b)),
            b"unlink":lambda path: status(os.unlink,os.fsdecode(path)),
        }),
    })
    lua.globals().package.loaded[b"ffi"] = ffi
    lua.globals()[b"arg"] = lua.table_from([str(source).encode(),str(destination).encode()])
    try:
        lua.execute(script)
    finally:
        assert not descriptors, "Builder leaked an open descriptor"


def expect_lua_failure(script, source, destination, message):
    try:
        run_lua_builder(script,source,destination)
    except LuaError as error:
        assert message in str(error),str(error)
    else:
        raise AssertionError("Expected generated builder to fail")


def emulate_generated(native, patched, layout, exemption):
    # Parse only the simple literal copy/fixture statements from the emitted
    # script so the bytes under test are exactly those the AP will execute.
    size = int(re.search(r"^local size=(\d+)$",native,re.M)[1])
    copies = re.findall(r"^firmware\((0x[0-9a-f]+),(\d+)\)$",native,re.M)
    fixtures = re.findall(r'^fixture\((0x[0-9a-f]+),"([0-9a-f]+)"\)$',native,re.M)
    assert len(copies) == 4 and len(fixtures) == 7
    arm = Uc(UC_ARCH_ARM,UC_MODE_ARM)
    arm.mem_map(0,size)
    arm.mem_write(0,struct.pack("<I",0xe7f001f0)*(size//4))
    for offset,length in copies:
        offset,length=int(offset,16),int(length)
        arm.mem_write(offset,patched[0x38+offset:0x38+offset+length])
    for offset,data in fixtures:
        arm.mem_write(int(offset,16),bytes.fromhex(data))
    stop,vap,node,frame,stack=0x200000,0x210000,0x218000,0x219000,0x22f000
    arm.mem_map(stop,0x30000)
    base = bytes.fromhex(EXAMPLE.replace(":",""))
    macs = [base,base[:5]+bytes([base[5]^128])]
    for i in range(6):
        neighbor=bytearray(base)
        neighbor[i] ^= 2 if i==0 else 1
        macs.append(bytes(neighbor))
    samples = [-32768,-129,*range(-128,128),128,199,255,511]
    count = 0
    saved_registers = (UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8)
    for threshold in (-90,-89,-75,-70,-30):
        for signal in samples:
            for index,mac in enumerate(macs):
                for reassoc in (0,1):
                    arm.mem_write(vap+layout.vap_threshold,bytes([threshold%256]))
                    arm.mem_write(node+layout.node_rssi,b"\x42"+mac)
                    arm.mem_write(frame+12,struct.pack("<i",signal))
                    arm.reg_write(UC_ARM_REG_CPSR,0x10)
                    for reg in saved_registers:
                        arm.reg_write(reg,0x44444444)
                    arm.reg_write(UC_ARM_REG_R0,vap)
                    arm.reg_write(UC_ARM_REG_R1,node)
                    arm.reg_write(UC_ARM_REG_R2,frame)
                    arm.reg_write(UC_ARM_REG_R3,reassoc)
                    arm.reg_write(UC_ARM_REG_SP,stack)
                    arm.reg_write(UC_ARM_REG_LR,stop)
                    arm.emu_start(0,stop,count=160)
                    assert arm.reg_read(UC_ARM_REG_PC) == stop
                    assert arm.reg_read(UC_ARM_REG_SP) == stack
                    assert all(arm.reg_read(reg)==0x44444444 for reg in saved_registers)
                    stock=threshold==-90 or (exemption and index==0)
                    valid=-126<=signal<0
                    expected=90 if stock else 34 if valid and signal<threshold else 0
                    saved=0x42 if stock else signal%256 if valid else 0
                    assert arm.reg_read(UC_ARM_REG_R0) == expected
                    assert arm.mem_read(node+layout.node_rssi,1) == bytes([saved])
                    count += 1
    return count


def main():
    parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source",type=Path,nargs="+")
    args=parser.parse_args()
    if not __debug__:
        parser.error("Run without -O so the offline checks are active.")
    vectors=check_sha256()
    total=0
    for path in args.source:
        original=path.read_bytes()
        digest=hashlib.sha256(original).hexdigest()
        if digest not in PROFILES:
            parser.error("Unsupported stock module")
        for exemption in (None,EXAMPLE):
            with TemporaryDirectory() as work:
                work=Path(work)
                metadata=emit(path,work,exemption)
                script=(work/"build.lua").read_bytes()
                native=(work/"native_test.lua").read_text(encoding="utf-8")
                assert json.loads((work/"metadata.json").read_text())==metadata
                lua_runtime().eval(b"function(s) return assert(loadstring(s)) end")(native.encode())
                output=work/"test.ko"
                run_lua_builder(script,path,output)
                patched=build(original,exemption)
                assert output.read_bytes()==patched
                assert hashlib.sha256(patched).hexdigest()==metadata["patched_sha256"]
                expect_lua_failure(script,path,output,"Destination exists")
                assert output.read_bytes()==patched
                # Trying to use the source itself as destination must retain it.
                expect_lua_failure(script,path,path,"Destination exists")
                corrupt=work/"corrupt.ko"
                corrupt.write_bytes(original[:-1]+bytes([original[-1]^1]))
                expect_lua_failure(script,corrupt,work/"absent.ko","Unsupported original")
                assert not (work/"absent.ko").exists()
                assert not list(work.glob("*.new-*"))
                # Repeated generation is deterministic; existing outputs are refused.
                again=work/"again"
                assert emit(path,again,exemption)==metadata
                for name in ("build.lua","native_test.lua","metadata.json"):
                    assert (work/name).read_bytes()==(again/name).read_bytes()
                try:
                    emit(path,work,exemption)
                except FileExistsError:
                    pass
                else:
                    raise AssertionError("Existing artifacts overwritten")
                count=emulate_generated(native,patched,PROFILES[digest],exemption is not None)
                assert count==metadata["native_case_count"]
                total += count
                mode="default" if exemption is None else "explicit exception"
                print(f"{metadata['model']} | {mode} | Lua rebuild identical | {count} ARM fixture cases")
        assert path.read_bytes()==original
    print(f"PASS: {total} emitted ARM fixture cases; {vectors} SHA-256 vectors; Lua rebuild, input rejection, no-overwrite and original retention verified.")


if __name__=="__main__":
    main()
