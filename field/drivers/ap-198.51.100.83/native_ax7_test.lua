-- Optional ARM32 userspace check for the patched AX5RM / AX1800MI 7.1 module.
-- Tested bytes are read from the verified mounted module file. No system changes.
local ffi=require("ffi")
local md5=require("md5")
assert(ffi.arch=="arm" and ffi.abi("32bit") and ffi.abi("le"),"This test requires ARM32 LE")
ffi.cdef[[
void *mmap(void*, size_t, int, int, int, int64_t);
int mprotect(void*,size_t,int);
int munmap(void*,size_t);
long syscall(long,...);
]]
local f=assert(io.open("/lib/modules/4.4.60/umac.ko","rb"))
local module=assert(f:read("*a"))
assert(f:close())
assert(#module==2239556 and md5.sumhexa(module)=="190dca6e45da02b62950883753f41b2a","Unexpected module; test aborted")
local size=0x149000
local mapping=ffi.C.mmap(nil,size,3,0x22,-1,0) -- Private anonymous RW.
assert(mapping~=ffi.cast("void *",-1),"mmap failed")
local area=ffi.cast("uint8_t *",mapping)
local words=ffi.cast("uint32_t *",area)
for i=0,size/4-1 do words[i]=0xe7f001f0 end -- Unused memory traps with UDF.
local function firmware(offset,len)
    local text_file_offset=0x38
    ffi.copy(area+offset,module:sub(text_file_offset+offset+1,text_file_offset+offset+len),len)
end
local function fixture(offset,hex)
    local data=hex:gsub("%x%x",function(s) return string.char(tonumber(s,16)) end)
    ffi.copy(area+offset,data,#data)
end
-- These are the actual 2.4/5 GHz RX decision, saved sample, per-BSS policy,
-- signed native comparison, status 34 construction, and both module trampolines.
firmware(0x5706c,12)
firmware(0x5b518,4)
firmware(0x5c240,40)
firmware(0x1483ac,192)
-- Fixture wrappers seed registers with private sample structs and return at
-- every external call boundary. No firmware calls, ioctls or network access.
fixture(0x0,"f0412de930d04de20050a0e10160a0e10180a0e10210a0e10000a0e328008de5010050e3105c01ea")
fixture(0x100,"0560a0e1036d01ea")
fixture(0x57078,"20a4feea")
fixture(0x5748c,"1ba3feea")
fixture(0x5b51c,"5a00a0e330d08de2f081bde8")
fixture(0x5b548,"0000a0e330d08de2f081bde8")
fixture(0x5c268,"0200a0e130d08de2f081bde8")
assert(ffi.C.mprotect(mapping,size,5)==0,"mprotect RX failed")
assert(ffi.C.syscall(0xf0002,mapping,ffi.cast("void *",area+size),ffi.cast("long",0))==0,"ARM cache flush failed")
local run=ffi.cast("int(*)(void*,void*,void*)",area)
local vap,node,frame=ffi.new("uint8_t[4096]"),ffi.new("uint8_t[768]"),ffi.new("int32_t[8]")

local pump=string.char(0xc4,0xd8,0xd5,0x29,0x7d,0x99)
local count=0
for _,limit in ipairs({-90,-75,-70}) do
    for _,signal in ipairs({-128,-127,-126,-76,-75,-74,-71,-70,-69,-1,0,1,127}) do
        for _,changed in ipairs({0,1}) do
            ffi.copy(node+0x298,pump,6)
            if changed==1 then node[0x29d]=0x98 end -- One bit differs in the final octet.
            vap[0xde8]=limit%256
            node[0x297]=0x42
            frame[3]=signal
            local result=run(vap,node,frame)
            local stock=limit==-90 or changed==0
            local expected=stock and 90 or (signal>=-126 and signal<limit and 34 or 0)
            assert(result==expected,"Admission decision mismatch")
            assert(node[0x297]==(stock and 0x42 or signal%256),"RX sample mismatch")
            if limit==-75 and (signal==-76 or signal==-75) then
                local outcome=result==90 and "stock path" or (result==34 and "reject status=34" or "continue")
                print((changed==0 and "pump" or "one-bit neighbor").." sample="..signal.." gate=-75: "..outcome)
            end
            count=count+1
        end
    end
end
assert(ffi.C.munmap(mapping,size)==0)
print("Passed "..count.." native AX7 ARM userspace cases; RF not exercised.")
