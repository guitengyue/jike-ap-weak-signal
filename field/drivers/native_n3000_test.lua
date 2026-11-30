-- ARM32 userspace integration test against the installed N3000 module's bytes.
-- Only opens the module for reading. Does not request a wireless or kernel change.
-- Endpoints stop before stock kernel calls. RF and Wi-Fi stations are untouched.
local ffi=require("ffi")
local bit=require("bit")
assert(ffi.arch=="arm" and ffi.abi("32bit") and ffi.abi("le"),"ARM32 LE required")
ffi.cdef[[
void *mmap(void*, size_t, int, int, int, int64_t);
int mprotect(void*,size_t,int);
int munmap(void*,size_t);
long syscall(long,...);
]]
local f=assert(io.open("/lib/modules/4.4.60/umac.ko","rb"))
local module=assert(f:read("*a"))
assert(f:close())
local known={
    ["f43dd722dfd4f029f88415ae59703e1a"]=0x165040,
    ["7185b9136528b7926152b3e5d0733751"]=0x165060,
}
local text_tail=assert(known[require("md5").sumhexa(module)],"Unexpected N3000 module")
local size=0x167000
local mapping=ffi.C.mmap(nil,size,3,0x22,-1,0)
assert(mapping~=ffi.cast("void *",-1),"mmap failed")
local area=ffi.cast("uint8_t *",mapping)
local words=ffi.cast("uint32_t *",area)
for i=0,size/4-1 do words[i]=0xe7f001f0 end -- Unused memory traps with UDF.
local function firmware(offset,length)
    ffi.copy(area+offset,module:sub(0x38+offset+1,0x38+offset+length),length)
end
local function fixture(offset,hex)
    local data=hex:gsub("%x%x",function(s) return string.char(tonumber(s,16)) end)
    ffi.copy(area+offset,data,#data)
end
firmware(0x57bf0,12)
firmware(0x5c214,4)
firmware(0x5d160,40)
firmware(text_tail,128)
-- Seed sample state, mirror the preceding addr2 copy on a private stack and
-- return immediately if the code reaches a stock external call boundary.
fixture(0,"f0412de901dc4de20050a0e10160a0e10180a0e1000093e5c8008de5b400d3e1bc0ccde10210a0e10000a0e330008de5010050e3ed5e01ea")
fixture(0x100,"0560a0e1427001ea")
fixture(0x57bfc,"3fa1feea")
fixture(0x57f7c,"5fa0feea")
fixture(0x5c218,"5a00a0e301dc8de2f081bde8")
fixture(0x5c240,"0000a0e301dc8de2f081bde8")
fixture(0x5d188,"0200a0e101dc8de2f081bde8")
assert(ffi.C.mprotect(mapping,size,5)==0,"mprotect RX failed")
assert(ffi.C.syscall(0xf0002,mapping,ffi.cast("void *",area+size),ffi.cast("long",0))==0,"cache flush failed")
local run=ffi.cast("int(*)(void*,void*,void*,void*)",area)
local vap,node,frame=ffi.new("uint8_t[8192]"),ffi.new("uint8_t[1024]"),ffi.new("int32_t[8]")
local mac_words=ffi.new("uint32_t[2]") -- Ensures alignment for sample-only addr2 loads.
local mac=ffi.cast("uint8_t *",mac_words)
local pump=string.char(0xc4,0xd8,0xd5,0x29,0x7d,0x99)
local count=0
for _,threshold in ipairs({-90,-89,-75,-70,-30}) do
    for _,signal in ipairs({-32768,-129,-128,-127,-126,-91,-90,-89,-78,-77,-76,-75,-74,-71,-70,-69,-31,-30,-29,-1,0,1,127,128,199,255,511}) do
        for alternate=0,6 do
            ffi.copy(mac,pump,6)
            if alternate>0 then mac[alternate-1]=bit.bxor(mac[alternate-1],1) end
            vap[0x122c]=threshold%256
            node[0x2c7]=0x42
            frame[3]=signal
            local result=run(vap,node,frame,mac)
            local saved=threshold==-90 and 0x42 or (signal>=-126 and signal<0 and signal%256 or 0)
            local expected=threshold==-90 and 90 or (alternate>0 and signal>=-126 and signal<threshold and 34 or 0)
            assert(result==expected and node[0x2c7]==saved,"Native decision mismatch")
            if threshold==-75 and (signal==-76 or signal==-75) and alternate<=1 then
                print((alternate==0 and "pump" or "ordinary").." frame_dbm="..signal.." gate=-75 status="..result)
            end
            count=count+1
        end
    end
end
assert(ffi.C.munmap(mapping,size)==0)
print("Passed "..count.." native ARM userspace decisions. RF not exercised.")
