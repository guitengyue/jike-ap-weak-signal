-- Persistent local policy worker. Generated profile.lua supplies explicit BSS identities.
-- Default is a read-only three-sample observation. Admission writes and kicks require --apply.
local base = "/etc/gecoos/rssi77/"
local profile = assert(dofile(base .. "profile.lua"))
local policy_path, ready_path, state_path = base .. "policy.conf", "/tmp/rssi77-driver-ready", "/tmp/rssi77-state"
local interval, required, max_gap, cooldown = 5, 3, 12, 180
local apply, loop, health = false, false, false
local protected, business, total = {}, assert(profile.business), 0

local function station_mac(value)
    if type(value) ~= "string" then return nil end
    value = value:lower():gsub("-", ":")
    if not value:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then return nil end
    if not value:find("[1-9a-f]") or tonumber(value:sub(1, 2), 16) % 2 ~= 0 then return nil end
    return value
end
local management_mac = assert(station_mac(profile.management_mac), "invalid AP identity")
protected[management_mac] = true
if profile.exempt_mac then protected[assert(station_mac(profile.exempt_mac))] = true end
for iface, ssid in pairs(business) do
    assert(type(iface) == "string" and iface:match("^ath%d%d?%d?$"), "invalid business interface")
    assert(type(ssid) == "string" and #ssid > 0 and #ssid <= 32 and not ssid:find("[%z\1-\31\127]"), "invalid business SSID")
    total = total + 1
end
assert(total > 0, "no configured business interfaces")
local i = 1
while i <= #arg do
    local flag = arg[i]
    if flag == "--loop" then loop = true
    elseif flag == "--once" then loop = false
    elseif flag == "--apply" then apply = true
    elseif flag == "--dry-run" then apply = false
    elseif flag == "--health" then health = true
    elseif flag == "--protect" then
        i = i + 1
        protected[assert(station_mac(arg[i]), "invalid protected MAC")] = true
    else error("usage: lua rssi_kick_ap.lua [--once|--loop] [--dry-run|--apply] [--protect MAC] | --health") end
    i = i + 1
end
assert(not health or (not apply and not loop), "--health is read-only")
local uci, iwinfo, nixio = require("uci"), require("iwinfo"), require("nixio")
assert(iwinfo.qcawifi and type(iwinfo.qcawifi.assoclist) == "function", "QSDK association API unavailable")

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
local function set_flag(value)
    return value ~= nil and value ~= "0" and value ~= "no" and value ~= "off" and value ~= "false"
end
local function service_identity(cursor, s)
    local iface = s.ifname
    if s.athname ~= iface or s.mode ~= "ap" or s.network ~= "lan" or s.hidden ~= "0" then return nil end
    if set_flag(s.disabled) or set_flag(s.meshiface) or set_flag(s.backhaul) or set_flag(s.wds) or set_flag(s.sos) then return nil end
    if business[iface] ~= s.ssid or s.ssid:lower():match("^sos[_%-]") or s.ssid:lower() == "sos" then return nil end
    if not s.device or cursor:get("wireless", s.device) ~= "wifi-device"
        or set_flag(cursor:get("wireless", s.device, "disabled")) then return nil end
    local port = first_line("/sys/class/net/br-lan/brif/" .. iface .. "/port_no")
    local index = first_line("/sys/class/net/" .. iface .. "/ifindex")
    if not port or not index or not index:match("^%d+$") then return nil end
    local cmd = io.popen("/usr/sbin/iw dev " .. iface .. " info 2>/dev/null", "r")
    if not cmd then return nil end
    local mode, ssid
    for line in cmd:lines() do
        mode = line:match("^%s*type%s+(%S+)%s*$") or mode
        ssid = line:match("^%s*ssid (.*)$") or ssid
    end
    cmd:close()
    if mode == "AP" and ssid == s.ssid then return index .. "/" .. ssid end
end
local function services()
    assert(first_line("/sys/class/net/br-lan/address") == management_mac, "AP identity mismatch")
    local result, seen = {}, {}
    local cursor = uci.cursor()
    cursor:foreach("wireless", "wifi-iface", function(s)
        local iface = s.ifname
        if not iface or not business[iface] then return end
        if seen[iface] then result[iface] = nil; return end
        seen[iface] = true
        result[iface] = service_identity(cursor, s)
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
    elseif observed and present == total and not missing then readback = tostring(observed) end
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
    if ok and type(list) == "table" then return list end
end
local function reading(row, identity, now)
    if type(row) ~= "table" then return nil end
    local signal, inactive, age = tonumber(row.signal), tonumber(row.inactive), tonumber(row.assoctime)
    if not (signal and signal >= -120 and signal < 0 and signal % 1 == 0) then return nil end
    if not (inactive and inactive >= 0 and inactive <= 30000 and age and age >= 0 and age < 2^32) then return nil end
    return {signal=signal, age=age, at=now, identity=identity, activity=now-inactive/1000, count=1}
end
local function same_association(old, current)
    local elapsed = current.at - old.at
    local age_delta = current.age - old.age
    return old.identity == current.identity and elapsed >= 0 and elapsed <= max_gap and age_delta >= 0
        and math.abs(age_delta - elapsed) <= 2 and current.age >= math.floor(elapsed)
        and current.activity >= old.credit - 1.25
end
local function lookup(list, mac)
    for address, row in pairs(list or {}) do if station_mac(address) == mac then return row end end
end
local history, recent = {}, {}
local last_admit, last_kick, last_policy
local function disconnect(candidate, admit, threshold)
    local iface, mac, old = candidate.iface, candidate.mac, candidate.item
    local a, k, mode = policy()
    if mode ~= "enabled" or a ~= admit or k ~= threshold or not driver_ready() then return end
    if services()[iface] ~= old.identity then return end
    local current = reading(lookup(associations(iface), mac), old.identity, uptime())
    if not current or current.signal >= threshold or not same_association(old, current) then return end
    recent[mac] = uptime() + cooldown
    history[iface .. "/" .. mac] = nil
    local status = os.execute("/usr/sbin/cfg80211tool " .. iface .. " kickmac " .. mac .. " >/dev/null 2>&1")
    nixio.nanosleep(1)
    local after = associations(iface)
    local result = "unverified"
    if status == 0 and after and services()[iface] == old.identity then
        result = lookup(after, mac) and "still-associated" or "association-absent"
    end
    print(string.format("kick iface=%s mac_suffix=%s dbm=%d result=%s", iface, mac:sub(-8), current.signal, result))
end
local function poll()
    local interfaces = services()
    local admit, threshold, mode = policy()
    if last_admit ~= admit or last_kick ~= threshold or last_policy ~= mode then history = {} end
    last_admit, last_kick, last_policy = admit, threshold, mode
    local ready, applied, present, readback = reconcile(interfaces, admit)
    local line = string.format("admit=%d kick=%d applied=%d total=%d present=%d readback=%s tick=%d driver=%s mode=%s policy=%s",
        admit, threshold, applied, total, present, readback, os.time(), ready and "ready" or "unverified",
        apply and "apply" or "observe", mode)
    publish(line)
    if not loop or not apply then print(line) end
    if mode ~= "enabled" or not ready then history = {}; return end
    local next_history, weakest = {}, nil
    local active, weak, eligible, vaps = 0, 0, 0, 0
    local now = uptime()
    for mac, expires in pairs(recent) do if now >= expires then recent[mac] = nil end end
    for iface, identity in pairs(interfaces) do
        local stations = associations(iface)
        if stations then vaps = vaps + 1 end
        for address, row in pairs(stations or {}) do
            local mac, item = station_mac(address), reading(row, identity, now)
            if item and mac and not protected[mac] then
                active = active + 1
                if item.signal < threshold then
                    weak = weak + 1
                    local key = iface .. "/" .. mac
                    local prev = history[key]
                    item.credit = item.activity
                    if prev and same_association(prev, item) then
                        if item.activity > prev.credit + 1.25 then item.count = prev.count + 1
                        else item.count, item.credit = prev.count, prev.credit end
                    end
                    next_history[key] = item
                    if item.count >= required and not recent[mac] then
                        eligible = eligible + 1
                        if not weakest or item.signal < weakest.item.signal then weakest = {iface=iface, mac=mac, item=item} end
                    end
                end
            end
        end
    end
    history = next_history
    if not loop or not apply or eligible > 0 then
        print(string.format("mode=%s readable_vaps=%d fresh=%d weak=%d eligible=%d threshold=%d",
            apply and "apply" or "observe", vaps, active, weak, eligible, threshold))
    end
    if apply and weakest then disconnect(weakest, admit, threshold) end
end

if health then
    local a, k, mode = policy()
    local ready, matched, present, value = reconcile(services(), a)
    local state = first_line(state_path) or ""
    local tick = tonumber(state:match(" tick=(%d+) "))
    assert(mode ~= "invalid" and ready and matched == total and present == total and
        tonumber(value) == (a == 0 and -90 or a) and tick and os.time() >= tick and os.time() - tick <= 40,
        "policy health check failed")
    print("policy-health-ok")
    return
end
io.stdout:setvbuf("line")
local lock
if apply then
    assert(nixio.getuid() == 0, "--apply requires root")
    -- The tested nixio build has no file locking. The kernel releases this
    -- exclusive, non-listening loopback socket when the process exits.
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
