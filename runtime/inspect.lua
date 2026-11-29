-- Read-only AP inventory. No Wi-Fi passwords or administrator credentials.
local json = require("cjson.safe")
local fs = require("nixio.fs")
local uci = require("uci").cursor()
local function read(p) return (fs.readfile(p) or ""):gsub("%s+$", "") end
local function command(c)
    local f = assert(io.popen(c)); local s = f:read("*a"); f:close()
    return (s or ""):gsub("%s+$", "")
end
local function sha(p) return command("sha256sum " .. p .. " 2>/dev/null"):match("^(%x+)") end
local module = "/lib/modules/4.4.60/umac.ko"
local business = {}
uci:foreach("wireless", "wifi-iface", function(s)
    local i = s.ifname
    if s.mode == "ap" and s.network == "lan" and s.hidden == "0" and s.disabled ~= "1" and
       not s.meshiface and not (s.backhaul and s.backhaul ~= "0") and s.wds ~= "1" and s.sos ~= "1" and
       i and i == s.athname and i:match("^ath[01]%d?$") and fs.stat("/sys/class/net/br-lan/brif/" .. i) then
        business[i] = s.ssid
    end
end)
local out = {
    kernel = command("uname -r"),
    management_mac = read("/sys/class/net/br-lan/address"),
    serial = read("/sys/devices/soc0/serial_number"),
    device_tree = read("/proc/device-tree/model"):gsub("%z", ""),
    boot_id = read("/proc/sys/kernel/random/boot_id"),
    stock_sha256 = sha("/rom" .. module), live_sha256 = sha(module),
    api_sha256 = sha("/tmp/lua_api/api_network.lua"),
    legacy_page_sha256 = sha("/tmp/www/template/network/wireless_general.html"),
    v8_page_sha256 = sha("/tmp/www/assets/general-c7155cc3.js"),
    business = business,
    existing_installation = fs.stat("/etc/gecoos/rssi77") ~= nil or fs.stat("/lib/wifi/00-rssi77.sh") ~= nil,
}
assert(next(business), "No eligible bridged business AP interfaces")
print(assert(json.encode(out)))
