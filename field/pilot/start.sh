#!/bin/sh
# Pilot for AX1800MI 7.1_2022032400, serial 900000001.
set -u
base=/etc/gecoos/rssi77
module=/lib/modules/4.4.60/umac.ko
stock=54171772269e778d3133174dcb6e5d677539e501a1cef2c975ca6a61fbda2319
patched=9b126bc12aa8c3c56dc2d4c227158ae3aa84a994515aa81c64f88969fb801db0
api_stock=2e63747b5e4b3f3e64e6e8349a5c0fb7a8c2b1aaae1a8c3f68faa370be068770
page_stock=81db685214b8d5f7ef876153e49ffa548759b66407b5edb2cc65b436fd8084d1

hash_is() {
    [ "$(sha256sum "$1" 2>/dev/null | cut -d ' ' -f 1)" = "$2" ]
}

install_page() {
    api=/tmp/lua_api/api_network.lua
    page=/tmp/www/template/network/wireless_general.html
    hash_is "$api" "$api_stock" && hash_is "$page" "$page_stock" || return 1
    hash_is "$base/api_network.stock.lua" "$api_stock" || return 1
    cp "$base/web77/rssi77.html" /tmp/www/rssi77.html || return 1
    cat "$page" "$base/web77/wireless_general.fragment.html" > "$page.rssi77-new" || return 1
    cp "$base/web77/api_network.lua" "$api.rssi77-new" || return 1
    mv "$api.rssi77-new" "$api" && mv "$page.rssi77-new" "$page" || return 1
    /usr/sbin/nginx -t && /usr/sbin/nginx -s reload
}

case "${1-}" in
    early)
        [ "$(cat /sys/devices/soc0/serial_number)" = 900000001 ] || exit 0
        [ "$(uname -r)" = 4.4.60 ] && [ ! -d /sys/module/umac ] || exit 0
        mkdir /tmp/rssi77-start-lock 2>/dev/null || exit 0
        mode=$(cat "$base/armed" 2>/dev/null)
        case "$mode" in trial|enabled) ;; *) exit 0 ;; esac
        hash_is "/rom$module" "$stock" && hash_is "$module" "$stock" && hash_is "$base/umac.ko" "$patched" || exit 0
        # Disarm before loading. A panic or power cycle during this boot selects stock.
        mv "$base/armed" "$base/booting" || exit 0
        sync
        mount -o bind "$base/umac.ko" "$module" || exit 0
        touch /tmp/rssi77-bound
        /bin/sh "$base/start.sh" watchdog </dev/null >/tmp/rssi77-watch.log 2>&1 &
        /bin/sh "$base/start.sh" online </dev/null >/tmp/rssi77-start.log 2>&1 &
        ;;
    watchdog)
        sleep 240
        if [ -f "$base/booting" ]; then
            logger -t rssi77 "Pilot failed health checks, restarting with stock driver"
            sync
            /sbin/reboot
        fi
        ;;
    online)
        for i in $(seq 1 130); do
            [ -d /sys/module/umac ] && [ -f /tmp/bootok ] && [ -d /sys/class/net/ath12 ] && break
            sleep 1
        done
        [ -d /sys/module/umac ] && [ -f /tmp/bootok ] && [ -d /sys/class/net/ath12 ] || exit 1
        hash_is "$module" "$patched" || exit 1
        [ "$(cat /sys/class/net/br-lan/address)" = 02:00:00:00:00:01 ] || exit 1
        touch /tmp/rssi77-driver-ready
        install_page || exit 1
        /bin/sh "$base/start.sh" worker </dev/null >/tmp/rssi77-kick.log 2>&1 &
        worker=$!
        for i in $(seq 1 25); do
            kill -0 "$worker" 2>/dev/null || exit 1
            if grep -q 'applied=6 total=6' /tmp/rssi77-state 2>/dev/null &&
                grep -q 'driver=ready mode=apply policy=\(enabled\|disabled\)' /tmp/rssi77-state; then
                if [ "$(cat "$base/booting")" = enabled ]; then
                    mv "$base/booting" "$base/armed" || exit 1
                fi
                touch /tmp/rssi77-healthy
                exit 0
            fi
            sleep 2
        done
        exit 1
        ;;
    worker)
        while [ -f /tmp/rssi77-driver-ready ]; do
            /usr/bin/lua "$base/rssi_kick_ap.lua" --loop --apply
            sleep 5
        done
        ;;
    *) exit 2 ;;
esac
