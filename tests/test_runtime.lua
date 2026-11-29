-- Run from the repository root: lua tests/test_runtime.lua (or luajit).
-- Synthetic AP data only. All operating-system/AP calls are mocked.
local source = arg[1] or "runtime/rssi_kick_ap.lua"
local base = "/etc/gecoos/rssi77/"
local station, management = "02:00:00:00:00:01", "02:00:00:00:00:02"
local function simulate(options, args)
    local clock, reads, kicks, writes, set_calls = 100, 0, 0, 0, 0
    local admission = options.admission or -90
    local messages, files = {}, {}
    local function readonly(value)
        return {read=function() return value end, close=function() return true end}
    end
    local fake_io = {
        stdout={setvbuf=function() end}, stderr={write=function() end},
        open=function(path, mode)
            if mode == "w" then
                assert(path == "/tmp/rssi77-state.4567", "unexpected write")
                return {write=function(_, a, b) files[path] = a .. b; writes = writes + 1; return true end,
                        close=function() return true end}
            end
            if path == base .. "policy.conf" then
                if options.missing_policy then return nil end
                return readonly((options.changed_policy and clock >= 105 and options.changed_policy) or options.policy or "-75 -82\n")
            end
            if path == "/tmp/rssi77-driver-ready" then
                if options.not_ready then return nil end
                return readonly("")
            end
            if path == "/tmp/rssi77-state" then return readonly(options.health_state or files[path] or "") end
            if path == "/proc/uptime" then return readonly(clock .. ".0 250") end
            if path == "/sys/class/net/br-lan/address" then return readonly(options.wrong_identity and station or management) end
            if path == "/sys/class/net/br-lan/brif/ath0/port_no" then
                if not options.no_bridge then return readonly("0x7") end
                return nil
            end
            if path == "/sys/class/net/ath0/ifindex" then
                return readonly(options.replace_vap and clock >= 105 and "14" or "13")
            end
            error("unexpected file read: " .. path)
        end,
        popen=function(command)
            if command == "/usr/sbin/cfg80211tool ath0 g_min_asoc_rssi 2>/dev/null" then
                return readonly(options.driver_reply or ("ath0\tg_min_asoc_rssi:" .. admission .. "\n"))
            end
            assert(command == "/usr/sbin/iw dev ath0 info 2>/dev/null", "unexpected device read")
            local lines = {" type " .. (options.bad_mode and "managed" or "AP"),
                           " ssid " .. (options.runtime_ssid or options.configured_ssid or "test-service")}
            return {lines=function() local i=0; return function() i=i+1; return lines[i] end end,
                    close=function() return true end}
        end
    }
    local cursor = {
        get=function(_, package, section, option)
            assert(package == "wireless" and section == "wifi0")
            if not option then return "wifi-device" end
            if option == "disabled" then return options.radio_off and "1" or "0" end
        end,
        foreach=function(_, package, kind, visit)
            assert(package == "wireless" and kind == "wifi-iface")
            local s = {ifname="ath0", athname="ath0", ssid=options.configured_ssid or "test-service",
                mode="ap", network="lan", hidden=options.hidden or "0", device="wifi0",
                meshiface=options.meshiface, backhaul=options.backhaul, wds=options.wds, sos=options.sos}
            visit(s)
            if options.duplicate then visit(s) end
        end, close=function() end
    }
    local modules = {
        uci={cursor=function() return cursor end}, iwinfo={qcawifi={assoclist=function(iface)
            assert(iface == "ath0")
            reads = reads + 1
            if options.assoc_error or (options.fail_round and reads == 2) then error("read failure") end
            if kicks > 0 and not options.still_present then return {} end
            local age = clock
            if options.reassoc and clock >= 105 then age = clock - 100 end
            if options.reconfirm_reset and reads == 4 then age = 0 end
            local signal = options.signal or -83
            if options.reconfirm_strong and reads == 4 then signal = -65 end
            if options.invalid_data then signal = "NaN" end
            local inactive = options.inactive or 0
            if options.idle then inactive = (clock - 100) * 1000 end
            return {[station]={signal=signal, inactive=inactive, assoctime=age}}
        end}},
        nixio={getuid=function() return options.not_root and 1000 or 0 end,
            getpid=function() return 4567 end,
            socket=function() return {bind=function() return not options.lock_taken end} end,
            nanosleep=function(seconds)
                clock = clock + seconds
                if options.stop_at and clock >= options.stop_at then error("simulation-stop") end
            end}
    }
    local fake_os = {
        time=function() return 1000 + clock end,
        rename=function(from, dest)
            assert(from == "/tmp/rssi77-state.4567" and dest == "/tmp/rssi77-state")
            files[dest] = files[from]; files[from] = nil; return true
        end,
        execute=function(command)
            local value = command:match("^/usr/sbin/cfg80211tool ath0 min_asoc_rssi (%-%d+) >/dev/null 2>&1$")
            if value then
                assert(value == "-75" or value == "-90", "unexpected admission value")
                set_calls = set_calls + 1
                if not options.set_fails then admission = tonumber(value) end
                return 0
            end
            assert(command == "/usr/sbin/cfg80211tool ath0 kickmac " .. station .. " >/dev/null 2>&1", "unexpected mutation")
            kicks = kicks + 1; return 0
        end,
        exit=function(code) error("exit:" .. code) end
    }
    local profile = {management_mac=management, business={ath0=options.configured_ssid or "test-service"},
                     exempt_mac=options.exempt and station or nil}
    if options.partial then profile.business.ath1 = "second-test-service" end
    local env = {arg=args or {"--once", "--apply"}, io=fake_io, os=fake_os, math=math, string=string, table=table,
        assert=assert, error=error, next=next, pairs=pairs, ipairs=ipairs, pcall=pcall,
        tonumber=tonumber, tostring=tostring, type=type,
        print=function(line) messages[#messages+1]=line end,
        require=function(name) return assert(modules[name]) end,
        dofile=function(path) assert(path == base .. "profile.lua"); return profile end}
    local chunk = assert(loadfile(source)); setfenv(chunk, env)
    local ok, err = pcall(chunk)
    return {kicks=kicks, reads=reads, writes=writes, set_calls=set_calls, admission=admission,
            state=files["/tmp/rssi77-state"] or "", output=table.concat(messages,"\n"), error=ok and "" or tostring(err)}
end
local passed = 0
local function test(name, options, expected, args)
    local actual = simulate(options, args)
    assert(actual.kicks == (expected.kicks or 0), name .. ": kick mismatch " .. actual.error)
    for key, value in pairs(expected) do
        if key == "error" or key == "state" or key == "output" then
            assert(actual[key]:find(value, 1, true), name .. ": missing " .. key .. " " .. actual[key])
        else assert(actual[key] == value, name .. ": " .. key .. " mismatch") end
    end
    if not expected.error then assert(actual.error == "", name .. ": " .. actual.error) end
    passed=passed+1
end
test("normal", {}, {kicks=1, reads=5, set_calls=1, output="association-absent", state="applied=1 total=1 present=1"})
test("equal boundary", {signal=-82}, {reads=3})
test("strong", {signal=-60}, {reads=3})
test("sleeping", {idle=true}, {reads=3})
test("expired", {inactive=30001}, {reads=3})
test("malformed", {invalid_data=true}, {reads=3})
test("new association", {reassoc=true}, {reads=3})
test("new interface identity", {replace_vap=true}, {reads=3})
test("missing sample", {fail_round=true}, {reads=3})
test("fresh recovery", {reconfirm_strong=true}, {reads=4})
test("fresh reassociation", {reconfirm_reset=true}, {reads=4})
test("exempt profile", {exempt=true}, {reads=3})
test("CLI protection", {}, {reads=3}, {"--apply","--protect",station})
test("observation does not mutate", {}, {writes=0, set_calls=0, reads=3}, {"--once"})
test("kick needs readback", {still_present=true}, {kicks=1, output="still-associated"})
test("disabled policy restores sentinel", {policy="0 0\n", admission=-75}, {admission=-90, set_calls=1, reads=0, state="policy=disabled"})
test("missing policy restores sentinel", {missing_policy=true, admission=-75}, {admission=-90, reads=0, state="policy=invalid"})
test("malformed policy restores sentinel", {policy="-75 -82\nextra", admission=-75}, {admission=-90, reads=0, state="policy=invalid"})
test("wrong threshold ordering", {policy="-82 -75\n"}, {reads=0, state="policy=invalid"})
test("sentinel is not enabled threshold", {policy="-90 -95\n"}, {reads=0, state="policy=invalid"})
test("policy change clears history", {changed_policy="0 0\n"}, {reads=1, admission=-90})
test("driver not ready", {not_ready=true}, {reads=0, set_calls=0, state="driver=unverified"})
test("unknown readback is not success", {driver_reply="usage"}, {kicks=1, set_calls=0, state="readback=unknown"})
test("other interface response rejected", {driver_reply="ath1\tg_min_asoc_rssi:-75\n"}, {kicks=1, set_calls=0, state="applied=0"})
test("failed command is not success", {set_fails=true}, {kicks=1, set_calls=3, state="readback=-90"})
test("partial VAP coverage", {partial=true}, {kicks=1, state="applied=1 total=2 present=1 readback=unknown"})
for _, option in ipairs({"radio_off", "duplicate", "no_bridge", "bad_mode"}) do test(option, {[option]=true}, {reads=0, state="applied=0"}) end
for _, option in ipairs({"meshiface", "backhaul", "wds", "sos", "hidden"}) do test(option, {[option]="1"}, {reads=0}) end
test("SOS SSID", {configured_ssid="SOS_SYNTHETIC"}, {reads=0})
test("SSID changed", {runtime_ssid="replacement-test-service"}, {reads=0})
test("wrong AP identity", {wrong_identity=true}, {error="exit:1", reads=0, writes=0})
test("root required", {not_root=true}, {error="root", writes=0})
test("one worker", {lock_taken=true}, {error="lock", writes=0})
test("health success", {admission=-75, health_state="x tick=1100 driver=ready"}, {output="policy-health-ok", writes=0, reads=0}, {"--health"})
test("health stale", {admission=-75, health_state="x tick=1000 driver=ready"}, {error="health check failed", writes=0}, {"--health"})
test("health partial", {admission=-75, partial=true, health_state="x tick=1100 driver=ready"}, {error="health check failed", writes=0}, {"--health"})
test("health read only", {}, {error="read-only", writes=0}, {"--health","--apply"})
test("cooldown", {still_present=true, stop_at=150}, {kicks=1, error="simulation-stop"}, {"--loop","--apply"})
test("cooldown expiry", {still_present=true, stop_at=294}, {kicks=2, error="simulation-stop"}, {"--loop","--apply"})
print(string.format("%d runtime worker cases passed.", passed))
