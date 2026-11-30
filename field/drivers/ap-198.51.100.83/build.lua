-- AX1800MI / AX5RM 7.1_2022032400, verified factory UMAC only. Stages /tmp/rssi-umac.ko without installing it.
-- Preserves native processing for the circulation pump 02:00:00:00:00:08.
-- Run: lua /tmp/build.lua
local md5 = require("md5")
local source = "/rom/lib/modules/4.4.60/umac.ko"
local stage = "/tmp/rssi-umac.ko"
local expected_old = "fc2f0ac79447137cc52067be6beb5c0b"
local expected_new = "190dca6e45da02b62950883753f41b2a"

local function read_file(path)
    local file = assert(io.open(path, "rb"))
    local contents = assert(file:read("*a"))
    assert(file:close())
    return contents
end
local function hex_bytes(hex)
    return (hex:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end
local function uint32_at(data, offset)
    local a,b,c,d = string.byte(data, offset + 1, offset + 4)
    return a + b*256 + c*65536 + d*16777216
end
local function encode32(value)
    return string.char(value%256, math.floor(value/256)%256,
                       math.floor(value/65536)%256, math.floor(value/16777216)%256)
end

local image = read_file(source)
assert(#image == 2239364 and md5.sumhexa(image) == expected_old,
       "Unsupported factory module; no staged output was written")
local text_start, text_length, section_table, section_count = 0x38, 0x1483ac, 0x190d94, 39
local insert = text_start + text_length
local body = hex_bytes("e82dd5e5a60052e3343cfc0a982296e5c4380de3d53942e3030052e1022c8602bc29d2017d390903030052012b3cfc0a233bfceae83dd6e5a60053e31000000a982298e5c4380de3d53942e3030052e1022c8802bc29d2017d390903030052010700000a972200e3d22098e1000052e3494cfcaa7e0072e3474cfcba0000a0e3834ffcea0600a0e1384cfcea00f020e300f020e300f020e300f020e300f020e300f020e300f020e300f020e300f020e300f020e300f020e300f020e300f020e3")
local edits = {}
local function edit(offset, old_size, bytes)
    edits[#edits+1] = {offset, old_size, bytes}
end
edit(text_start+0x5706c,4,hex_bytes("cec4031a"))
edit(text_start+0x5b518,4,hex_bytes("b0b303ea"))
edit(insert,0,body)
edit(32,4,encode32(section_table + #body))
edit(section_table+40+20,4,encode32(text_length + #body))
for index = 0,section_count-1 do
    local offset_field = section_table + index*40 + 16
    local offset = uint32_at(image, offset_field)
    if offset >= insert then
        edit(offset_field,4,encode32(offset+#body))
    end
end
table.sort(edits,function(a,b) return a[1]<b[1] end)
local chunks, cursor = {},0
for _,change in ipairs(edits) do
    assert(change[1]>=cursor)
    chunks[#chunks+1] = image:sub(cursor+1,change[1])
    chunks[#chunks+1] = change[3]
    cursor=change[1]+change[2]
end
chunks[#chunks+1] = image:sub(cursor+1)
local patched = table.concat(chunks)
assert(#patched == 2239556 and md5.sumhexa(patched)==expected_new, "Patch checksum failed")
local file = assert(io.open(stage .. ".new","wb"))
assert(file:write(patched))
assert(file:close())
assert(md5.sumhexa(read_file(stage .. ".new"))==expected_new, "Staged file verification failed")
assert(os.rename(stage .. ".new",stage))
print(stage .. " " .. expected_new)
