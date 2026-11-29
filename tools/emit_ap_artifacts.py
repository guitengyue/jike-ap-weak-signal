#!/usr/bin/env python3
"""Emit local AP reconstruction and private-memory ARM tests, without a module blob.

Workstation: python tools/emit_ap_artifacts.py stock.ko OUTDIR [--exempt-mac MAC]
AP:         lua build.lua [ROM_MODULE] [NEW_OUTPUT]
AP:         lua native_test.lua [PATCHED_MODULE]

Requires keystone-engine==0.9.2 on the workstation; LuaJIT 2.x with ffi and bit
on the AP. The generated scripts contain an authored patch, hashes and offsets,
not the supplied firmware. They do not connect to or install anything on an AP.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

try:
    from .build_umac import PROFILES, build, create_output, parse_mac
except ImportError:
    from build_umac import PROFILES, build, create_output, parse_mac


# SHA-256 implemented using LuaJIT's bit operations. All intermediate sums fit
# exactly in Lua's double precision integers; bit operations normalize to 32 bits.
LUA_COMMON = r'''
local bit = require("bit")
local band, bxor, bnot = bit.band, bit.bxor, bit.bnot
local shr, ror, tobit = bit.rshift, bit.ror, bit.tobit
local function be32(n)
    return string.char(band(shr(n,24),255),band(shr(n,16),255),
                       band(shr(n,8),255),band(n,255))
end
local function sha256(data)
    local k={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2}
    local h={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}
    local length=#data
    data=data..string.char(128)..string.rep(string.char(0),(55-length)%64)
        ..be32(math.floor(length/536870912))..be32((length*8)%4294967296)
    local w={}
    for block=1,#data,64 do
        for i=0,15 do
            local a,b,c,d=data:byte(block+i*4,block+i*4+3)
            w[i]=tobit(a*16777216+b*65536+c*256+d)
        end
        for i=16,63 do
            local x,y=w[i-15],w[i-2]
            w[i]=tobit(w[i-16]+bxor(ror(x,7),ror(x,18),shr(x,3))
                      +w[i-7]+bxor(ror(y,17),ror(y,19),shr(y,10)))
        end
        local a,b,c,d,e,f,g,z=unpack(h)
        for i=0,63 do
            local t1=tobit(z+bxor(ror(e,6),ror(e,11),ror(e,25))
                +bxor(band(e,f),band(bnot(e),g))+k[i+1]+w[i])
            local t2=tobit(bxor(ror(a,2),ror(a,13),ror(a,22))
                +bxor(band(a,b),band(a,c),band(b,c)))
            z,g,f,e,d,c,b,a=g,f,e,tobit(d+t1),c,b,a,tobit(t1+t2)
        end
        local values={a,b,c,d,e,f,g,z}
        for i=1,8 do h[i]=tobit(h[i]+values[i]) end
    end
    local output={}
    for i=1,8 do
        output[i]=(be32(h[i]):gsub(".",function(c) return string.format("%02x",c:byte()) end))
    end
    return table.concat(output)
end
local function read_file(path)
    local f=assert(io.open(path,"rb"))
    local data=assert(f:read("*a"))
    assert(f:close())
    return data
end
local function hex_bytes(hex)
    return (hex:gsub("%x%x",function(pair) return string.char(tonumber(pair,16)) end))
end
'''


def reconstruction_lua(original, patched, layout):
    header = struct.unpack_from("<I", original, 32)[0]
    count = struct.unpack_from("<H", original, 48)[0]
    start = 0x38
    delta = len(patched)-len(original)
    payload = patched[start+layout.text_size:start+layout.text_size+delta]
    edits = [(start+hook, patched[start+hook:start+hook+4].hex())
             for hook in (layout.rx_hook, layout.assoc_hook)]
    return '''-- Generated local reconstruction. LuaJIT ffi + bit, Linux ARM32.
-- Reads an exact supported ROM module and creates one new staging file.
-- Does not install, reload, reboot, configure radios or use the network.
-- Usage: lua build.lua [ROM_MODULE] [NEW_OUTPUT]
''' + LUA_COMMON + f'''
local source=arg[1] or "/rom/lib/modules/4.4.60/umac.ko"
local stage=arg[2] or "/tmp/rssi-umac.ko"
assert(not arg[3],"Usage: lua build.lua [ROM_MODULE] [NEW_OUTPUT]")
assert(not source:find("%z") and not stage:find("%z"),"NUL in path")
local image=read_file(source)
assert(#image=={len(original)} and sha256(image)=="{sha256(original).hexdigest()}",
       "Unsupported original module; no output written")
local function u32(data,offset)
    local a,b,c,d=data:byte(offset+1,offset+4)
    return a+b*256+c*65536+d*16777216
end
local function le32(value)
    return string.char(value%256,math.floor(value/256)%256,
                       math.floor(value/65536)%256,math.floor(value/16777216)%256)
end
local payload=hex_bytes("{payload.hex()}")
local insertion,shoff,count={start+layout.text_size},{header},{count}
local changes={{}}
local function edit(offset,old_length,bytes)
    changes[#changes+1]={{offset,old_length,bytes}}
end
edit({edits[0][0]},4,hex_bytes("{edits[0][1]}"))
edit({edits[1][0]},4,hex_bytes("{edits[1][1]}"))
edit(insertion,0,payload)
edit(32,4,le32(shoff+#payload))
edit(shoff+40+20,4,le32({layout.text_size}+#payload))
for i=0,count-1 do
    local field=shoff+i*40+16
    local offset=u32(image,field)
    if offset>=insertion then edit(field,4,le32(offset+#payload)) end
end
table.sort(changes,function(a,b) return a[1]<b[1] end)
local chunks,cursor={{}},0
for _,change in ipairs(changes) do
    assert(change[1]>=cursor,"Overlapping patch edits")
    chunks[#chunks+1]=image:sub(cursor+1,change[1])
    chunks[#chunks+1]=change[3]
    cursor=change[1]+change[2]
end
chunks[#chunks+1]=image:sub(cursor+1)
local patched=table.concat(chunks)
local expected="{sha256(patched).hexdigest()}"
assert(#patched=={len(patched)} and sha256(patched)==expected,"Patch verification failed")
-- Linux O_CREAT|O_EXCL prevents following an existing temporary symlink.
-- link() publishes without replacing an existing destination or source file.
local ffi=require("ffi")
assert(ffi.os=="Linux","Linux required for atomic no-overwrite staging")
ffi.cdef[[
int open(const char*,int,...);
int write(int,const void*,unsigned int);
int fsync(int); int close(int); int link(const char*,const char*);
int unlink(const char*); int getpid(void);
]]
local temp=stage..".new-"..tonumber(ffi.C.getpid())
local fd=ffi.C.open(temp,193,ffi.cast("int",384)) -- 0600, O_WRONLY|O_CREAT|O_EXCL.
assert(fd>=0,"Cannot exclusively create staging file")
local published=false
local ok,reason=pcall(function()
    local written=0
    while written<#patched do
        local n=tonumber(ffi.C.write(fd,patched:sub(written+1),#patched-written))
        assert(n>0,"Staging write failed")
        written=written+n
    end
    assert(ffi.C.fsync(fd)==0,"Staging fsync failed")
    local status=ffi.C.close(fd)
    fd=-1
    assert(status==0,"Staging close failed")
    assert(sha256(read_file(temp))==expected,"Staged file verification failed")
    assert(ffi.C.link(temp,stage)==0,"Destination exists or cannot be created")
    published=true
end)
if fd>=0 then ffi.C.close(fd) end
local removed=ffi.C.unlink(temp)
assert(ok,reason)
assert(removed==0,"Output created, but temporary link cleanup failed")
assert(published)
print(stage.." SHA256="..expected)
'''


def native_plan(layout, payload_size):
    """Authored AAPCS wrappers; all branches stay in one private user mapping."""
    from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
    assembler = Ks(KS_ARCH_ARM, KS_MODE_ARM)
    slot = 0x28 if layout.node_rssi == 0x297 else 0x30
    send_response = layout.check_level+40
    finish = "add sp,sp,#256; pop {r4,r5,r6,r7,r8,pc}"
    sources = {
        0: f"""push {{r4,r5,r6,r7,r8,lr}}; sub sp,sp,#256;
            mov r5,r0; mov r6,r1; mov r8,r1; mov r1,r2;
            str r3,[sp,#{slot}]; mov r0,#0; cmp r0,#1; b {layout.rx_hook}""",
        0x100: f"mov r6,r5; b {layout.assoc_hook}",
        layout.rx_hook+12: "b 256",
        layout.stock_rx: "b 256",
        layout.assoc_hook+4: f"mov r0,#90; {finish}",
        layout.pass_assoc: f"mov r0,#0; {finish}",
        send_response: f"""cmp r3,#0; bne invalid;
            ldr ip,[sp,#{slot}]; cmp r1,ip; bne invalid;
            mov r0,r2; b done;
            invalid: mov r0,#255;
            done: {finish}""",
    }
    fixtures = [(offset, bytes(assembler.asm(code, addr=offset)[0]))
                for offset, code in sources.items()]
    ranges = [(layout.rx_hook,12),(layout.assoc_hook,4),
              (layout.check_level,40),(layout.text_size,payload_size)]
    size = (layout.text_size+payload_size+4095) & ~4095
    return size, ranges, fixtures


def native_lua(patched, layout, payload_size, exempt_mac):
    size, ranges, fixtures = native_plan(layout, payload_size)
    base = bytes.fromhex("00005e005301") if exempt_mac is None else parse_mac(exempt_mac)
    copies = "\n".join(f"firmware({offset:#x},{length})" for offset,length in ranges)
    fixtures_text = "\n".join(f'fixture({offset:#x},"{data.hex()}")' for offset,data in fixtures)
    return '''-- Generated ARM32 LE userspace test. LuaJIT ffi + bit, Linux only.
-- Usage: lua native_test.lua [PATCHED_MODULE]
-- Reads verified module bytes; runs them only inside this process's mapping.
-- Kernel call sites are replaced by returns. No radio or kernel module changes.
-- Tests the non-6-GHz path; does not prove live RF association or kick behavior.
''' + LUA_COMMON + f'''
local ffi=require("ffi")
assert(ffi.os=="Linux" and ffi.arch=="arm" and ffi.abi("32bit") and ffi.abi("le"),
       "This test requires Linux ARM32 little endian LuaJIT")
assert(not arg[2],"Usage: lua native_test.lua [PATCHED_MODULE]")
local module=read_file(arg[1] or "/tmp/rssi-umac.ko")
assert(#module=={len(patched)} and sha256(module)=="{sha256(patched).hexdigest()}",
       "Unexpected patched module; test aborted")
ffi.cdef[[
void *mmap(void*,size_t,int,int,int,int64_t);
int mprotect(void*,size_t,int); int munmap(void*,size_t);
long syscall(long,...);
]]
local size={size}
local mapping=ffi.C.mmap(nil,size,3,0x22,-1,0) -- Private anonymous RW.
assert(mapping~=ffi.cast("void *",-1),"mmap failed")
local ok,reason=pcall(function()
local area=ffi.cast("uint8_t *",mapping)
local words=ffi.cast("uint32_t *",area)
for i=0,size/4-1 do words[i]=0xe7f001f0 end -- Unused addresses trap with UDF.
local function firmware(offset,length)
    ffi.copy(area+offset,module:sub(0x38+offset+1,0x38+offset+length),length)
end
local function fixture(offset,hex)
    local bytes=hex_bytes(hex)
    ffi.copy(area+offset,bytes,#bytes)
end
{copies}
{fixtures_text}
assert(ffi.C.mprotect(mapping,size,5)==0,"mprotect RX failed")
assert(ffi.C.syscall(0xf0002,mapping,ffi.cast("void *",area+size),ffi.cast("long",0))==0,
       "ARM instruction cache flush failed")
local run=ffi.cast("int(*)(void*,void*,void*,int)",area)
local vap=ffi.new("uint8_t[8192]")
local node=ffi.new("uint8_t[1024]")
local frame=ffi.new("int32_t[8]")
local base=hex_bytes("{base.hex()}") -- Synthetic documentation address unless explicitly configured.
local macs={{base,base:sub(1,5)..string.char(bit.bxor(base:byte(6),128))}}
for i=1,6 do
    macs[#macs+1]=base:sub(1,i-1)..string.char(bit.bxor(base:byte(i),i==1 and 2 or 1))..base:sub(i+1)
end
local samples={{-32768,-129}}
for signal=-128,127 do samples[#samples+1]=signal end
for _,signal in ipairs({{128,199,255,511}}) do samples[#samples+1]=signal end
local count=0
for _,threshold in ipairs({{-90,-89,-75,-70,-30}}) do
    for _,signal in ipairs(samples) do
        for index,mac in ipairs(macs) do
            for reassoc=0,1 do
                vap[{layout.vap_threshold}]=threshold%256
                node[{layout.node_rssi}]=0x42
                ffi.copy(node+{layout.node_rssi+1},mac,6)
                frame[3]=signal
                local result=run(vap,node,frame,reassoc)
                local stock=threshold==-90 or ({str(exempt_mac is not None).lower()} and index==1)
                local valid=signal>=-126 and signal<0
                local saved=stock and 0x42 or (valid and signal%256 or 0)
                local expected=stock and 90 or (valid and signal<threshold and 34 or 0)
                assert(result==expected and node[{layout.node_rssi}]==saved,
                    "Native decision mismatch: gate="..threshold.." sample="..signal.." case="..index)
                count=count+1
            end
        end
    end
end
assert(count==20960)
print("PASS "..count.." native ARM userspace cases; live RF not exercised.")
end)
local unmapped=ffi.C.munmap(mapping,size)
assert(ok,reason)
assert(unmapped==0,"munmap failed")
'''


def emit(stock: Path, outdir: Path, exempt_mac=None):
    """Write build.lua, native_test.lua, metadata.json; refuse existing outputs.

    Returned metadata identifies the exact input/output pair. No .ko is emitted.
    The caller may import this function directly from a namespace package or by
    adding tools/ to sys.path. The destination directory may already exist.
    """
    original = Path(stock).read_bytes()
    patched = build(original, exempt_mac)
    digest = sha256(original).hexdigest()
    layout = PROFILES[digest]
    normalized = None if exempt_mac is None else parse_mac(exempt_mac).hex(":")
    metadata = {
        "format_version": 1, "model": layout.model,
        "stock_sha256": digest, "patched_sha256": sha256(patched).hexdigest(),
        "stock_size": len(original), "patched_size": len(patched),
        "payload_size": len(patched)-len(original), "exempt_mac": normalized,
        "build_script": "build.lua", "native_test_script": "native_test.lua",
        "native_case_count": 20960,
        "native_test_scope": "ARM32 userspace non-6-GHz RX + association/reassociation; no live RF",
        "ap_runtime": "Linux ARM32 little endian LuaJIT 2.x with ffi and bit",
    }
    contents = {
        "build.lua": reconstruction_lua(original, patched, layout),
        "native_test.lua": native_lua(patched, layout, metadata["payload_size"], normalized),
        "metadata.json": json.dumps(metadata, indent=2, ensure_ascii=True)+"\n",
    }
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    for name in contents:
        if (outdir/name).exists() or (outdir/name).is_symlink():
            raise FileExistsError(outdir/name)
    for name, content in contents.items():
        create_output(outdir/name, content.encode("utf-8"))
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source",type=Path)
    parser.add_argument("outdir",type=Path)
    parser.add_argument("--exempt-mac",help="Optional single station exception; default: none")
    args = parser.parse_args()
    try:
        metadata = emit(args.source,args.outdir,args.exempt_mac)
    except (ValueError,OSError,ImportError) as exc:
        parser.exit(1,f"Artifact generation failed: {exc}\n")
    print(json.dumps(metadata,indent=2))


if __name__ == "__main__":
    main()
