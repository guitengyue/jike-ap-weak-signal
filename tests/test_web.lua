-- Run from the repository root: lua tests/test_web.lua (or luajit).
-- Test the marked policy API without nginx, files, processes or actual sessions.
local source = arg[1] or "runtime/web/api_network.lua"
local base, management = "/etc/gecoos/rssi77/", "02:00:00:00:00:02"
local token = string.rep("a", 32) -- synthetic session token
local function simulate(options)
    local stock_calls, writes, removed, content = 0, 0, 0, options.policy or "-75 -82\n"
    local tmp_content
    local variables = {
        cookie_sysauth=options.no_session and nil or token,
        remote_addr="192.0.2.10", http_user_agent="synthetic-test",
        request_method=options.method or (options.edit and "POST" or "GET"),
        http_host="ap.test", scheme="http", http_origin=options.origin,
        http_x_rssi77_policy=options.edit and "write" or nil,
    }
    -- Lua's and/or is not a ternary when one branch is nil.
    if options.no_session then variables.cookie_sysauth=nil end
    if options.header then variables.http_sysauth=token end
    if options.no_marker_header then variables.http_x_rssi77_policy=nil end
    if options.bad_token then variables.cookie_sysauth="../invalid" end
    local ngx = {var=variables, header={}, req={get_uri_args=function() return options.query or {} end}}
    local state = options.state or "admit=-75 kick=-82 applied=1 total=1 present=1 readback=-75 tick=5000 driver=ready mode=apply policy=enabled"
    local fs = {
        stat=function(path, key)
            assert(path == "/tmp/sessions/" .. token and key == "mtime")
            return options.expired and 1100 or 5000
        end,
        readfile=function(path)
            if path == "/tmp/sessions/" .. token then return options.wrong_binding and "unrelated" or "192.0.2.10synthetic-test" end
            if path == "/sys/class/net/br-lan/address" then return options.wrong_identity and "02:00:00:00:00:03\n" or management .. "\n" end
            if path == base .. "policy.conf" then return content end
            if path == base .. "booting" then return options.trial and "trial\n" or nil end
            if path == "/tmp/rssi77-state" then return state end
            if path == "/proc/sys/kernel/random/uuid" then return "00000000-0000-4000-8000-000000000001\n" end
            error("unexpected read " .. path)
        end
    }
    local nixio = {
        open_flags=function(...) return "flags" end,
        open=function(path, flags, mode)
            assert(path == base .. "policy.00000000-0000-4000-8000-000000000001.tmp" and mode == "600")
            if options.open_fails then return nil end
            return {writeall=function(_, value) tmp_content=value; writes=writes+1; return #value end,
                    sync=function() return not options.sync_fails end, close=function() return true end}
        end
    }
    local env = {
        ngx=ngx, pairs=pairs, type=type, tonumber=tonumber, tostring=tostring, assert=assert, math=math, string=string,
        require=function(name) if name == "nixio.fs" then return fs end; assert(name=="nixio"); return nixio end,
        os={time=function() return 5000 end,
            rename=function(_, dest) assert(dest==base.."policy.conf"); content=tmp_content; return true end,
            remove=function() removed=removed+1 end},
        dofile=function(path)
            if path == base .. "profile.lua" then
                return {management_mac=management, native_auth=options.auth or "cookie", business={ath0="test-service"}}
            end
            assert(path == base .. "api_network.stock.lua")
            local function stock() stock_calls=stock_calls+1; return {ret=7} end
            return {wifi_generalview=stock, wifi_generaledit=stock}
        end
    }
    local chunk = assert(loadfile(source)); setfenv(chunk, env)
    local api = chunk()
    local args = options.args or {rssi_policy="1", admit=options.admit or "-74", kick=options.kick or "-83"}
    local result = options.edit and api.wifi_generaledit(args) or api.wifi_generalview(args)
    return {result=result, writes=writes, stock_calls=stock_calls, content=content, removed=removed}
end
local passed = 0
local function test(name, options, expected)
    local actual = simulate(options)
    for key,value in pairs(expected) do
        local got = (key == "ret" or key == "status" or key == "trial") and actual.result[key] or actual[key]
        assert(got == value, name .. ": " .. key .. " expected " .. tostring(value) .. " got " .. tostring(got))
    end
    passed=passed+1
end
test("cookie view", {}, {ret=1,status="running",writes=0,stock_calls=0})
test("header view", {auth="header",header=true,no_session=true}, {ret=1,status="running"})
test("header auth cannot fall back to cookie", {auth="header"}, {ret=-99,writes=0})
test("cookie auth cannot use header only", {header=true,no_session=true}, {ret=-99,writes=0})
test("no session", {no_session=true}, {ret=-99,writes=0})
test("malformed token", {bad_token=true}, {ret=-99,writes=0})
test("expired session", {expired=true}, {ret=-99,writes=0})
test("session binding", {wrong_binding=true}, {ret=-99,writes=0})
test("wrong AP", {wrong_identity=true}, {ret=0,writes=0})
test("read wrong method", {method="POST"}, {ret=0,writes=0})
test("duplicate selector", {args={rssi_policy={"1","1"}}}, {ret=0,stock_calls=0})
test("native query forwarded", {args={},no_session=true}, {ret=7,stock_calls=1})
test("native edit forwarded", {edit=true,args={},no_marker_header=true,no_session=true}, {ret=7,stock_calls=1})
test("marked query never native", {edit=true,args={},query={rssi_policy="1"}}, {ret=0,stock_calls=0,writes=0})
test("same origin edit", {edit=true,origin="http://ap.test"}, {ret=1,writes=1,content="-74 -83\n"})
test("cross origin blocked", {edit=true,origin="https://outside.test"}, {ret=0,writes=0})
test("missing custom header", {edit=true,no_marker_header=true}, {ret=0,writes=0})
test("write wrong method", {edit=true,method="GET"}, {ret=0,writes=0})
test("unauthorized edit", {edit=true,no_session=true}, {ret=-99,writes=0})
test("equal thresholds rejected", {edit=true,admit="-75",kick="-75"}, {ret=0,writes=0})
test("admit sentinel rejected", {edit=true,admit="-90",kick="-95"}, {ret=0,writes=0})
test("kick range rejected", {edit=true,kick="-111"}, {ret=0,writes=0})
test("duplicate threshold rejected", {edit=true,admit={"-75","-76"}}, {ret=0,writes=0})
test("noncanonical number rejected", {edit=true,admit="-075"}, {ret=0,writes=0})
test("disable", {edit=true,admit="0",kick="0"}, {ret=1,writes=1,content="0 0\n"})
test("unchanged no flash writes", {edit=true,admit="-75",kick="-82"}, {ret=1,writes=0})
test("failed exclusive create", {edit=true,open_fails=true}, {ret=0,writes=0,content="-75 -82\n"})
test("failed sync leaves old policy", {edit=true,sync_fails=true}, {ret=0,removed=1,content="-75 -82\n"})
test("trial visible", {trial=true}, {ret=1,trial=true})
test("invalid policy", {policy="bad\n"}, {ret=1,status="unconfigured"})
test("stale worker", {state="tick=1"}, {ret=1,status="stale"})
test("partial state", {state="admit=-75 kick=-82 applied=0 total=1 present=0 readback=unknown tick=5000 driver=ready mode=apply policy=enabled"}, {ret=1,status="pending"})
test("wrong expected count", {state="admit=-75 kick=-82 applied=2 total=2 present=2 readback=-75 tick=5000 driver=ready mode=apply policy=enabled"}, {ret=1,status="pending"})
test("disabled readback", {policy="0 0\n",state="admit=0 kick=0 applied=1 total=1 present=1 readback=-90 tick=5000 driver=ready mode=apply policy=disabled"}, {ret=1,status="disabled"})
print(string.format("%d web policy API cases passed.", passed))
