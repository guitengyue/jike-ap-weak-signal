-- Stage a locally rebuilt module for exactly the two audited N3000 ROM images.
-- This only writes /tmp/rssi-umac.ko; installation and reboot are separate.
local md5 = require("md5")
local source = "/rom/lib/modules/4.4.60/umac.ko"
local stage = "/tmp/rssi-umac.ko"
local recipes = {
    ["f57ae3fafc33a21bbea85258014a06d5"] = {
        version="7.2_2022111500", size=2402568, text_size=0x165040, shoff=0x1abf04,
        rx_jump="1235041a", admit_jump="932304ea", result="f43dd722dfd4f029f88415ae59703e1a",
        body="2c2201e30220d5e7a60052e3cacbfb0a0c3091e5000053e30030a0a37e0073e30030a0b3e3cafbea2c3201e30330d6e7a60053e30600a00166dcfb0ac8209de5c4380de3d53942e3030052e1bc2cdd017d3909030300520168dcfb0ac72200e3d22098e1000052e364dcfbaa7e0072e362dcfbba0000a0e328e0fbea00000000",
    },
    ["0e3df3e99e833fa12ba56574a4e6ad66"] = {
        version="8.0_2024061700", size=2403144, text_size=0x165060, shoff=0x1ac144,
        rx_jump="1a35041a", admit_jump="9b2304ea", result="7185b9136528b7926152b3e5d0733751",
        body="2c2201e30220d5e7a60052e3c2cbfb0a0c3091e5000053e30030a0a37e0073e30030a0b3dbcafbea2c3201e30330d6e7a60053e30600a0015edcfb0ac8209de5c4380de3d53942e3030052e1bc2cdd017d3909030300520160dcfb0ac72200e3d22098e1000052e35cdcfbaa7e0072e35adcfbba0000a0e320e0fbea00000000",
    },
}

local function read_file(path)
    local file = assert(io.open(path, "rb"))
    local data = assert(file:read("*a"))
    assert(file:close())
    return data
end
local function hex_bytes(hex)
    return (hex:gsub("%x%x", function(pair) return string.char(tonumber(pair,16)) end))
end
local function uint32_at(data, offset)
    local a,b,c,d=data:byte(offset+1,offset+4)
    return a+b*256+c*65536+d*16777216
end
local function encode32(value)
    return string.char(value%256,math.floor(value/256)%256,
                       math.floor(value/65536)%256,math.floor(value/16777216)%256)
end
local image=read_file(source)
local recipe=assert(recipes[md5.sumhexa(image)],"Unsupported N3000 ROM module")
assert(#image==recipe.size and uint32_at(image,32)==recipe.shoff,"Unexpected ELF header")
local payload=hex_bytes(recipe.body)
local text_offset,section_size,section_count=0x38,40,40
local insertion=text_offset+recipe.text_size
local edits={}
local function edit(offset,old_size,bytes)
    edits[#edits+1]={offset,old_size,bytes}
end
edit(text_offset+0x57bf0,4,hex_bytes(recipe.rx_jump))
edit(text_offset+0x5c214,4,hex_bytes(recipe.admit_jump))
edit(insertion,0,payload)
edit(32,4,encode32(recipe.shoff+#payload))
edit(recipe.shoff+section_size+20,4,encode32(recipe.text_size+#payload))
for i=0,section_count-1 do
    local field=recipe.shoff+i*section_size+16
    local offset=uint32_at(image,field)
    if offset>=insertion then edit(field,4,encode32(offset+#payload)) end
end
table.sort(edits,function(a,b) return a[1]<b[1] end)
local chunks,cursor={},0
for _,change in ipairs(edits) do
    assert(change[1]>=cursor)
    chunks[#chunks+1]=image:sub(cursor+1,change[1])
    chunks[#chunks+1]=change[3]
    cursor=change[1]+change[2]
end
chunks[#chunks+1]=image:sub(cursor+1)
local patched=table.concat(chunks)
assert(#patched==#image+128 and md5.sumhexa(patched)==recipe.result,"Patch checksum failed")
local file=assert(io.open(stage..".new","wb"))
assert(file:write(patched))
assert(file:close())
assert(md5.sumhexa(read_file(stage..".new"))==recipe.result,"Stage verification failed")
assert(os.rename(stage..".new",stage))
print(recipe.version.." "..stage.." "..recipe.result)
