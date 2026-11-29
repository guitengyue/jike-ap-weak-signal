-- Preserve native handlers for every request without our explicit selector.
local base = "/etc/gecoos/rssi77/"
local profile = assert(dofile(base .. "profile.lua"))
local api = assert(dofile(base .. "api_network.stock.lua"))
local stock_view, stock_edit = assert(api.wifi_generalview), assert(api.wifi_generaledit)
local fs, nixio = require("nixio.fs"), require("nixio")
local config, expected_total = base .. "policy.conf", 0
for _ in pairs(profile.business) do expected_total = expected_total + 1 end
assert(profile.native_auth == "cookie" or profile.native_auth == "header")
local function fail(msg) return {ret = 0, msg = msg} end

local function session()
    local token
    if profile.native_auth == "header" then token = ngx.var.http_sysauth else token = ngx.var.cookie_sysauth end
    if type(token) ~= "string" or #token ~= 32 or not token:match("^%x+$") then return false end
    local path = "/tmp/sessions/" .. token
    local mtime = fs.stat(path, "mtime")
    if not mtime or math.abs(os.time() - mtime) > 3600 then return false end
    return fs.readfile(path, 1024) == (ngx.var.remote_addr or "0.0.0.0") .. (ngx.var.http_user_agent or "test")
end
local function valid(a, k)
    return a and k and ((a == 0 and k == 0) or
        (a >= -89 and a <= -31 and k >= -110 and k <= -40 and k < a))
end
local function threshold(value)
    if type(value) == "string" and #value <= 4 and (value == "0" or value:match("^%-%d+$")) then
        local n = tonumber(value)
        if tostring(n) == value then return n end
    end
end
local function authorized()
    if not session() then return {ret = -99, msg = "请重新登录 AP"} end
    if (fs.readfile("/sys/class/net/br-lan/address", 32) or ""):match("^([%x:]+)%s*$") ~= profile.management_mac then
        return fail("此设备不适用该策略")
    end
end
local function view()
    ngx.header["Cache-Control"] = "no-store"
    local raw = fs.readfile(config, 64) or ""
    local a, k = raw:match("^(%-?%d+) (%-?%d+)\n?$")
    a, k = threshold(a), threshold(k)
    local out = {ret = 1, configured = valid(a, k) or false, status = "pending"}
    if not out.configured then out.status = "unconfigured"; return out end
    out.admit, out.kick = a, k
    out.trial = fs.readfile(base .. "booting", 16) == "trial\n"
    local s = {}
    for key, value in (fs.readfile("/tmp/rssi77-state", 512) or ""):gmatch("([%a_]+)=([%w%-]+)") do s[key] = value end
    local tick, total, applied = tonumber(s.tick), tonumber(s.total), tonumber(s.applied)
    if not tick or os.time() < tick or os.time() - tick > 40 then out.status = "stale"; return out end
    if total and applied then out.total, out.applied = total, applied end
    local expected = a == 0 and -90 or a
    if s.driver == "ready" and s.mode == "apply" and tonumber(s.admit) == a and tonumber(s.kick) == k and
        s.policy == (a == 0 and "disabled" or "enabled") and tonumber(s.readback) == expected and
        total == expected_total and total > 0 and applied == total and tonumber(s.present) == total then
        out.status = a == 0 and "disabled" or "running"
    end
    return out
end
local function marked(args)
    -- Duplicate/malformed selectors must never fall through to a native edit.
    return (args and args.rssi_policy ~= nil) or ngx.req.get_uri_args().rssi_policy ~= nil or
        ngx.var.http_x_rssi77_policy ~= nil
end
function api.wifi_generalview(args)
    if not marked(args) then return stock_view(args) end
    local denied = authorized()
    if denied then return denied end
    if ngx.var.request_method ~= "GET" or not args or args.rssi_policy ~= "1" then return fail("无效的查询") end
    return view()
end
function api.wifi_generaledit(args)
    if not marked(args) then return stock_edit(args) end
    local denied = authorized()
    if denied then return denied end
    local origin = ngx.var.http_origin
    if ngx.var.request_method ~= "POST" or ngx.var.http_x_rssi77_policy ~= "write" or
        (origin and origin ~= ngx.var.scheme .. "://" .. (ngx.var.http_host or "")) or
        not args or args.rssi_policy ~= "1" then return fail("写入请求无效") end
    local a, k = threshold(args.admit), threshold(args.kick)
    if not valid(a, k) then return fail("请检查接入、剔除阈值及两者的顺序") end
    local contents = string.format("%d %d\n", a, k)
    if fs.readfile(config, 64) ~= contents then
        local uuid = (fs.readfile("/proc/sys/kernel/random/uuid", 40) or ""):match("^([%x%-]+)%s*$")
        if not uuid or #uuid ~= 36 then return fail("无法创建临时配置") end
        local tmp = base .. "policy." .. uuid .. ".tmp"
        local fd = nixio.open(tmp, nixio.open_flags("wronly", "creat", "excl"), "600")
        if not fd then return fail("无法写入配置目录") end
        local ok = fd:writeall(contents) == #contents and fd:sync()
        local closed = fd:close()
        if not ok or not closed or not os.rename(tmp, config) then
            os.remove(tmp)
            return fail("保存失败")
        end
    end
    return view()
end
return api
