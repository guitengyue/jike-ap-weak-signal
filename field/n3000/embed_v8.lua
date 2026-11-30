-- Called only for a hash-verified, pristine general-c7155cc3.js in tmpfs.
local source, dest = arg[1], arg[2]
local input = assert(io.open(source, "rb"))
local text = assert(input:read("*a"))
input:close()
local anchor = 'q(r("div",ne,'
local i, j = text:find(anchor, 1, true)
assert(i and not text:find(anchor, j + 1, true), "wireless settings layout mismatch")
local frame = 'r("iframe",{src:"/rssi77.html",title:"弱信号接入与剔除",style:"display:block;width:100%;height:310px;border:0;margin:14px 0"}),'
local file = assert(io.open(dest, "wb"))
assert(file:write(text:sub(1, i - 1), frame, text:sub(i)))
assert(file:close())
