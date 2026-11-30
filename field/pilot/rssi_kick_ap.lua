-- AX1800MI 198.51.101.77, stock Lua 5.1. Default: observe one 3-sample window.
-- lua rssi_kick_ap.lua --once --dry-run
-- lua rssi_kick_ap.lua --loop --apply [--protect aa:bb:cc:dd:ee:ff]
local uci = require("uci")
local iwinfo = require("iwinfo")
local nixio = require("nixio")
local interval, required, max_gap, cooldown = 5, 3, 12, 180
local apply, loop = false, false
local policy_path = "/etc/gecoos/rssi77/policy.conf"
local ready_path = "/tmp/rssi77-driver-ready"
local state_path = "/tmp/rssi77-state"
local management_mac = "02:00:00:00:00:01"
local protected = {
    ["02:00:00:00:00:01"] = true, ["02:00:00:00:00:06"] = true,
    ["02:00:00:00:00:04"] = true, ["02:00:00:00:00:03"] = true,
    ["02:00:00:00:00:07"] = true, ["02:00:00:00:00:05"] = true,
    ["02:00:00:00:00:0a"] = true, ["02:00:00:00:00:09"] = true,
    ["02:00:00:00:00:02"] = true, ["02:00:00:00:00:0b"] = true,
}
local business = {ath0="ssid-2", ath1="ssid-2", ath01="ssid-1", ath11="ssid-1", ath02="ssid-1-5g", ath12="ssid-3"}

local function station_mac(value)
    if type(value) ~= "string" or not value:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then return nil end
    value = value:lower()
    if value == "00:00:00:00:00:00" or tonumber(value:sub(1,2), 16) % 2 == 1 then return nil end
    return value
end

local i = 1
while i <= #arg do
    local flag = arg[i]
    if flag == "--loop" then loop = true
    elseif flag == "--once" then loop = false
    elseif flag == "--apply" then apply = true
    elseif flag == "--dry-run" then apply = false
    elseif flag == "--protect" then
        i = i + 1
        protected[assert(station_mac(arg[i]), "invalid protected MAC")] = true
    else error("usage: lua rssi_kick_ap.lua [--once|--loop] [--dry-run|--apply] [--protect MAC]")
    end
    i = i + 1
end

local function first_line(path)
    local f = io.open(path, "r")
    if not f then return nil end
    local line = f:read("*l")
    f:close()
    return line
end

local function uptime()
    return assert(tonumber((first_line("/proc/uptime") or ""):match("^(%d+%.?%d*)")), "uptime unavailable")
end

local function policy()
    local f = io.open(policy_path, "r")
    if not f then return 0, 0, "invalid" end
    local data = f:read(49) or ""
    f:close()
    if #data >= 49 then return 0, 0, "invalid" end
    local a, k = data:match("^(%-?%d+) (%-?%d+)\n?$")
    local admit, kick = tonumber(a), tonumber(k)
    if not admit or not kick or tostring(admit) ~= a or tostring(kick) ~= k then return 0, 0, "invalid" end
    if admit == 0 and kick == 0 then return 0, 0, "disabled" end
    if admit < -89 or admit > -31 or kick < -110 or kick > -40 or kick >= admit then return 0, 0, "invalid" end
    return admit, kick, "enabled"
end

local function driver_ready()
    local f = io.open(ready_path, "r")
    if not f then return false end
    f:close()
    return true
end

local function permitted()
    assert(first_line("/sys/class/net/br-lan/address") == management_mac, "pilot AP identity mismatch")
    local result = {}
    local cursor = uci.cursor()
    cursor:foreach("wireless", "wifi-iface", function(s)
        local iface = s.ifname
        if type(iface) ~= "string" or not iface:match("^ath[01]%d?$") or s.athname ~= iface then return end
        if s.mode ~= "ap" or s.network ~= "lan" or s.hidden ~= "0" or s.disabled == "1" then return end
        if business[iface] ~= s.ssid or not business[iface] or s.meshiface or (s.backhaul and s.backhaul ~= "0") or s.wds == "1" then return end
        if s.device ~= "wifi0" and s.device ~= "wifi1" then return end
        if not (s[".name"] or ""):match("^" .. s.device .. "_%x%x%x%x%x%x$") then return end
        -- A VAP may be re-created under the same ath name. Verify live name, mode and LAN bridge.
        local brport = io.open("/sys/class/net/br-lan/brif/" .. iface .. "/port_no", "r")
        if not brport then return end
        brport:close()
        local cmd = io.popen("/usr/sbin/iw dev " .. iface .. " info 2>/dev/null", "r")
        if not cmd then return end
        local mode, ssid
        for line in cmd:lines() do
            mode = line:match("^%s*type%s+(%S+)%s*$") or mode
            ssid = line:match("^%s*ssid (.*)$") or ssid
        end
        cmd:close()
        if mode == "AP" and ssid == s.ssid then result[iface] = ssid end
    end)
    cursor:close()
    return result
end

local function get_admit(iface)
    local cmd = io.popen("/usr/sbin/cfg80211tool " .. iface .. " g_min_asoc_rssi 2>/dev/null", "r")
    if not cmd then return nil end
    local output = cmd:read("*a") or ""
    cmd:close()
    local n = tonumber(output:match("^%s*" .. iface .. "%s+g_min_asoc_rssi:%s*(%-%d+)%s*$"))
    if n and n >= -110 and n < 0 then return n end
    return nil
end

local function reconcile(interfaces, admit)
    local target = admit == 0 and -90 or admit
    local ready, matched, present, observed = driver_ready(), 0, 0, nil
    local mixed, missing = false, false
    for iface in pairs(interfaces) do
        present = present + 1
        local value = get_admit(iface)
        if ready and apply and value and value ~= target and driver_ready() then
            os.execute("/usr/sbin/cfg80211tool " .. iface .. " min_asoc_rssi " .. target .. " >/dev/null 2>&1")
            value = get_admit(iface)
        end
        if value then
            if observed and observed ~= value then mixed = true end
            observed = value
            if ready and value == target then matched = matched + 1 end
        else missing = true end
    end
    local readback = "unknown"
    if mixed then readback = "mixed"
    elseif observed and present == 6 and not missing then readback = tostring(observed) end
    return ready, matched, present, readback
end

local function publish(line)
    if not apply then return end
    local tmp = state_path .. "." .. nixio.getpid()
    local f = assert(io.open(tmp, "w"))
    assert(f:write(line, "\n"))
    assert(f:close())
    assert(os.rename(tmp, state_path))
end

local function associations(iface)
    local ok, list = pcall(iwinfo.qcawifi.assoclist, iface)
    if not ok or type(list) ~= "table" then return nil end
    return list
end

local function reading(row, ssid, now)
    if type(row) ~= "table" then return nil end
    local signal, inactive, age = tonumber(row.signal), tonumber(row.inactive), tonumber(row.assoctime)
    if not signal or signal < -120 or signal >= 0 or signal % 1 ~= 0 then return nil end
    if not inactive or inactive < 0 or inactive > 30000 or not age or age < 0 then return nil end
    -- The stock driver may keep returning the last RSSI of a sleeping station.
    -- Use its inactivity counter to identify distinct activity, allowing for one-second rounding.
    return {signal=signal, age=age, at=now, activity=now - inactive / 1000, ssid=ssid, count=1}
end

local function same(old, current)
    local elapsed = current.at - old.at
    local age_delta = current.age - old.age
    return old.ssid == current.ssid and elapsed >= 0 and elapsed <= max_gap and age_delta >= 0
        and math.abs(age_delta - elapsed) <= 2 and current.age >= math.floor(elapsed)
end

local function by_mac(list, mac)
    if not list then return nil end
    return list[mac] or list[mac:upper()]
end

local history, recent = {}, {}
local last_admit, last_kick, last_policy
local function poll()
    local interfaces = permitted()
    local admit, threshold, policy_mode = policy()
    if last_admit ~= admit or last_kick ~= threshold or last_policy ~= policy_mode then history = {} end
    last_admit, last_kick, last_policy = admit, threshold, policy_mode
    local ready, applied, present, readback = reconcile(interfaces, admit)
    local line = string.format("admit=%d kick=%d applied=%d total=6 present=%d readback=%s tick=%d driver=%s mode=%s policy=%s",
        admit, threshold, applied, present, readback, os.time(), ready and "ready" or "unverified",
        apply and "apply" or "observe", policy_mode)
    publish(line)
    if not loop or not apply then print(line) end
    if policy_mode ~= "enabled" then history = {}; return end
    local next_history, weakest = {}, nil
    local now, active, low, eligible, vaps = uptime(), 0, 0, 0, 0
    for addr, expires in pairs(recent) do if now >= expires then recent[addr] = nil end end
    for iface, ssid in pairs(interfaces) do
        vaps = vaps + 1
        for address, row in pairs(associations(iface) or {}) do
            local mac = station_mac(address)
            local item = reading(row, ssid, now)
            if mac and item and not protected[mac] then
                active = active + 1
                if item.signal < threshold then
                    low = low + 1
                    local key = iface .. "/" .. mac
                    local prev = history[key]
                    item.credit = item.activity
                    if prev and same(prev, item) then
                        if item.activity > prev.credit + 1.25 then
                            item.count = prev.count + 1
                        else
                            item.count, item.credit = prev.count, prev.credit
                        end
                    end
                    next_history[key] = item
                    if item.count >= required and not recent[mac] then
                        eligible = eligible + 1
                        if not weakest or item.signal < weakest.item.signal then
                            weakest = {item=item, key=key, iface=iface, mac=mac}
                        end
                    end
                end
            end
        end
    end
    history = next_history
    if not loop or not apply or eligible > 0 then
        print(string.format("mode=%s vaps=%d fresh=%d weak=%d eligible=%d threshold=%d",
            apply and "apply" or "observe", vaps, active, low, eligible, threshold))
    end
    if not weakest or not apply then return end
    local iface, mac = weakest.iface, weakest.mac
    local current_admit, current_kick, current_mode = policy()
    if current_mode ~= "enabled" or current_kick ~= threshold or current_admit ~= admit then return end
    if permitted()[iface] ~= weakest.item.ssid then return end
    local item = reading(by_mac(associations(iface), mac), weakest.item.ssid, uptime())
    if not item or item.signal >= threshold or not same(weakest.item, item) then return end
    recent[mac] = uptime() + cooldown
    history[weakest.key] = nil
    local status = os.execute("/usr/sbin/cfg80211tool " .. iface .. " kickmac " .. mac .. " >/dev/null 2>&1")
    nixio.nanosleep(1)
    local after = associations(iface)
    local result = "unverified"
    if status == 0 and after and permitted()[iface] == weakest.item.ssid then
        result = by_mac(after, mac) and "still-associated" or "association-absent"
    end
    print(string.format("kick iface=%s mac_suffix=%s dbm=%d result=%s",iface,mac:sub(-8),item.signal,result))
end

io.stdout:setvbuf("line")
local lock
if apply then
    -- This build lacks file locking. A bound, non-listening local socket is
    -- exclusive across workers and is released by the kernel on process exit.
    lock = assert(nixio.socket("inet", "stream"))
    assert(lock:bind("127.0.0.1", 37877), "another apply process holds the lock")
end
local rounds = 0
repeat
    local ok, err = pcall(poll)
    if not ok then
        history = {}
        io.stderr:write("sample skipped: ", tostring(err), "\n")
        if not loop then os.exit(1) end
    end
    rounds = rounds + 1
    if loop or rounds < required then nixio.nanosleep(interval) end
until not loop and rounds >= required
