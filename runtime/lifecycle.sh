#!/bin/sh
# Run locally on one owner-selected AP, after obtaining an authorized system console.
# No remote login, transport, firmware flashing, or live driver unloading.
set -eu
base=/etc/gecoos/rssi77
stage=/etc/gecoos/rssi77-stage
hook=/lib/wifi/00-rssi77.sh
module=/lib/modules/4.4.60/umac.ko
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
fail() { echo "STOP: $*" >&2; exit 1; }
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
hash_is() { [ "$(sha256sum "$1" 2>/dev/null | cut -d ' ' -f 1)" = "$2" ]; }
[ "$(id -u)" = 0 ] || fail 'Administrator system privileges required'
[ ! -L "$here/profile.env" ] && [ -f "$here/profile.env" ] || fail 'Generated profile missing'
. "$here/profile.env"
. "$here/state-lock.sh"

identity() {
    [ "$(uname -r)" = 4.4.60 ] || fail 'Kernel mismatch'
    [ "$(cat /sys/class/net/br-lan/address)" = "$mac" ] || fail 'AP MAC mismatch'
    hash_is "/rom$module" "$stock" || fail 'Factory ROM mismatch'
    case "$model" in
        AX1800MI|AX5RM)
            [ "$(cat /sys/devices/soc0/serial_number)" = "$serial" ] || fail 'SoC identity mismatch';;
        N3000)
            [ "$(tr -d '\000' </proc/device-tree/model)" = 'Qualcomm Technologies, Inc. N3000/IPQ5018/AP-MP02.1' ] || fail 'Hardware identity mismatch';;
        *) fail 'Unsupported hardware';;
    esac
}

bundle_check() {
    (cd "$here" && sha256sum -c files.sha256) || fail 'Bundle contents changed'
    /bin/sh -n "$here/start.sh"
    /usr/bin/lua - "$here" <<'LUA'
for _,name in ipairs({"rssi_kick_ap.lua", "web/api_network.lua", "build.lua", "native_test.lua", "profile.lua"}) do
    assert(loadfile(arg[1] .. "/" .. name))
end
LUA
}

clean_factory() {
    identity
    hash_is "$module" "$stock" || fail 'Live path is not the expected factory module'
    ! awk '$2 == "/lib/modules/4.4.60/umac.ko" {found=1} END {exit !found}' /proc/mounts || fail 'Existing module mount'
    hash_is /tmp/lua_api/api_network.lua "$api_stock" || fail 'Factory API mismatch'
    hash_is "$page_path" "$page_stock" || fail 'Factory page mismatch'
}

prepared_check() {
    bundle_check
    hash_is "$here/umac.ko" "$patched" || fail 'Prepared module mismatch'
    hash_is "$here/api_network.stock.lua" "$api_stock" || fail 'Original API backup mismatch'
}

verify_running() {
    [ "$here" = "$base" ] || fail 'Run verify from the installed directory'
    identity
    prepared_check
    [ -f "$base/install-boot-id" ] && [ "$(cat "$base/install-boot-id")" != "$(cat /proc/sys/kernel/random/boot_id)" ] || fail 'A new boot has not been observed'
    [ -d /sys/module/umac ] && [ -f /tmp/rssi77-bound ] && [ -f /tmp/rssi77-driver-ready ] && [ -f /tmp/rssi77-healthy ] || fail 'Runtime is not healthy'
    hash_is "$module" "$patched" || fail 'Live module path mismatch'
    awk '$2 == "/lib/modules/4.4.60/umac.ko" {found=1} END {exit !found}' /proc/mounts || fail 'Bind mount missing'
    cmp "$base/wifi-hook.sh" "$hook" || fail 'Startup hook changed'
    /usr/bin/lua - "$base" <<'LUA'
local base = arg[1]
local profile = assert(dofile(base .. "/profile.lua"))
local function read(p) local f=assert(io.open(p)); local s=f:read("*a"); f:close(); return s end
local a,k=read(base .. "/policy.conf"):match("^(%-?%d+) (%-?%d+)\n?$")
a,k=tonumber(a),tonumber(k)
assert(a and k and ((a==0 and k==0) or (a>=-89 and a<=-31 and k>=-110 and k<=-40 and k<a)), "Invalid policy")
local state={}
for key,value in read("/tmp/rssi77-state"):gmatch("([%a_]+)=([%w%-]+)") do state[key]=value end
local tick=tonumber(state.tick)
assert(tick and os.time()>=tick and os.time()-tick<=40, "Stale state")
local count=0
local wanted=a==0 and -90 or a
for iface,_ in pairs(profile.business) do
    assert(iface:match("^ath[01]%d?$"))
    local f=assert(io.popen("cfg80211tool " .. iface .. " g_min_asoc_rssi 2>/dev/null"))
    local result=f:read("*a"); f:close()
    assert(tonumber(result:match("^" .. iface .. "%s+g_min_asoc_rssi:(%-?%d+)%s*$"))==wanted, "Readback failed: " .. iface)
    count=count+1
end
assert(count>0 and tonumber(state.total)==count and tonumber(state.applied)==count and tonumber(state.present)==count, "Incomplete business interfaces")
assert(state.driver=="ready" and state.mode=="apply" and state.policy==(a==0 and "disabled" or "enabled"), "Policy inactive")
assert(tonumber(state.admit)==a and tonumber(state.kick)==k and tonumber(state.readback)==wanted, "Policy differs from live state")
print("Policy and all business interfaces verified")
LUA
    /usr/bin/lua "$base/native_test.lua" "$module"
    echo 'VERIFIED: new boot, module, policy, interfaces and CPU decision tests'
}

case "${1-}" in
    check)
        bundle_check
        clean_factory
        absent "$base" && absent "$stage" && absent "$hook" || fail 'Existing install/staging/hook; do not overwrite'
        echo 'CHECKED: identity, firmware assets and bundle; no AP configuration changed';;
    prepare)
        bundle_check
        clean_factory
        absent "$base" && absent "$stage" && absent "$hook" || fail 'Existing install/staging/hook; do not overwrite'
        [ -d /etc/gecoos ] && [ ! -L /etc/gecoos ] || fail 'Unexpected persistent directory'
        free=$(df -k /overlay | awk 'END {print $4}')
        case "$free" in ''|*[!0-9]*) fail 'Cannot measure overlay free space';; esac
        [ "$free" -ge 8192 ] || fail 'At least 8192 KiB free overlay space required'
        umask 077
        mkdir -m 700 "$stage"
        cp -R "$here/." "$stage/"
        cp /tmp/lua_api/api_network.lua "$stage/api_network.stock.lua"
        /usr/bin/lua "$stage/build.lua" "/rom$module" "$stage/umac.ko"
        hash_is "$stage/umac.ko" "$patched" || fail 'AP reconstruction differs from the workstation build'
        hash_is "$stage/api_network.stock.lua" "$api_stock" || fail 'Backup mismatch'
        echo 'Checking generated ARM tests in a separate process before reboot'
        native_begin=$(date +%s)
        /usr/bin/lua "$stage/native_test.lua" "$stage/umac.ko"
        native_seconds=$(( $(date +%s) - native_begin ))
        printf '%s\n' "$native_seconds" > "$stage/native-test-seconds"
        echo "Native test took $native_seconds seconds; allow this time during trial confirmation"
        cat /proc/sys/kernel/random/boot_id > "$stage/install-boot-id"
        sync
        echo 'PREPARED: files staged; active Wi-Fi and startup configuration unchanged';;
    activate)
        [ "$here" = "$stage" ] || fail 'Run activate from /etc/gecoos/rssi77-stage'
        prepared_check
        clean_factory
        absent "$base" && absent "$hook" || fail 'Installation or startup hook already exists'
        [ "$(cat "$stage/install-boot-id")" = "$(cat /proc/sys/kernel/random/boot_id)" ] || fail 'Boot changed since prepare'
        mv "$stage" "$base"
        cp "$base/wifi-hook.sh" "$hook"
        chmod 644 "$hook"
        printf 'trial\n' > "$base/armed"
        sync
        echo 'REBOOTING: confirm before the 360-second watchdog expires during the next boot'
        /sbin/reboot;;
    verify) verify_running;;
    confirm)
        [ "$(cat "$base/booting" 2>/dev/null)" = trial ] || fail 'No pending trial to confirm'
        verify_running
        rssi_lock || fail 'Another startup transition holds the state lock'
        absent /tmp/rssi77-expired && absent /tmp/rssi77-stopping || fail 'Trial expired or restore started'
        [ "$(cat "$base/booting" 2>/dev/null)" = trial ] || fail 'Trial changed during verification'
        printf 'enabled\n' > "$base/booting.next"
        mv "$base/booting.next" "$base/booting"
        mv "$base/booting" "$base/armed"
        sync
        rssi_unlock
        echo 'CONFIRMED: future healthy boots will rearm the policy';;
    restore)
        [ "$here" = "$base" ] || fail 'Run restore from the installed directory'
        identity
        [ ! -L "$hook" ] || fail 'Unexpected startup hook symlink'
        if ! absent "$hook"; then cmp "$base/wifi-hook.sh" "$hook" || fail 'Startup hook changed'; fi
        rssi_lock || fail 'Another startup transition holds the state lock'
        touch /tmp/rssi77-stopping
        cat /proc/sys/kernel/random/boot_id > "$base/restore-boot-id"
        rm -f "$hook" "$base/armed" "$base/booting" "$base/booting.next"
        sync
        rssi_unlock
        echo 'REBOOTING: factory driver next boot; backup and package files retained'
        /sbin/reboot;;
    stock)
        [ "$here" = "$base" ] || fail 'Run stock from the retained installed directory'
        clean_factory
        [ -f "$base/restore-boot-id" ] && [ "$(cat "$base/restore-boot-id")" != "$(cat /proc/sys/kernel/random/boot_id)" ] || fail 'A new restore boot has not been observed'
        absent "$hook" && absent "$base/armed" && absent "$base/booting" || fail 'Startup state remains'
        absent /tmp/rssi77-bound && absent /tmp/rssi77-driver-ready || fail 'Runtime markers remain'
        [ -d /sys/module/umac ] || fail 'Factory Wi-Fi module has not loaded'
        /usr/bin/lua - "$base" <<'LUA'
local profile=assert(dofile(arg[1] .. "/profile.lua"))
local fs=require("nixio.fs")
local found=false
for iface,ssid in pairs(profile.business) do
    assert(iface:match("^ath[01]%d?$"))
    if fs.stat("/sys/class/net/br-lan/brif/" .. iface) then
        local f=assert(io.popen("/usr/sbin/iw dev " .. iface .. " info 2>/dev/null"))
        local mode,name
        for line in f:lines() do
            mode=line:match("^%s*type%s+(%S+)%s*$") or mode
            name=line:match("^%s*ssid (.*)$") or name
        end
        f:close()
        if mode=="AP" and name==ssid then found=true end
    end
end
assert(found,"Factory Wi-Fi has no matching business AP interface")
LUA
        echo 'RESTORED: factory module, API, page and new boot verified';;
    *) fail 'Usage: lifecycle.sh check|prepare|activate|verify|confirm|restore|stock';;
esac
