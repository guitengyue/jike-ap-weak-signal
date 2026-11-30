#!/bin/sh
set -u
base=/etc/gecoos/rssi77
. "$base/profile.sh" || exit 1
module=/lib/modules/4.4.60/umac.ko

hash_is() { [ "$(sha256sum "$1" 2>/dev/null | cut -d ' ' -f 1)" = "$2" ]; }
install_page() {
    api=/tmp/lua_api/api_network.lua
    hash_is "$api" "$api_stock" && hash_is "$base/api_network.stock.lua" "$api_stock" || return 1
    case "$version" in
        7.2_2022111500)
            page=/tmp/www/template/network/wireless_general.html
            hash_is "$page" "$page_stock" || return 1
            cat "$page" "$base/web/fragment.html" > "$page.rssi-new" || return 1;;
        8.0_2024061700)
            page=/tmp/www/assets/general-c7155cc3.js
            hash_is "$page" "$page_stock" || return 1
            /usr/bin/lua "$base/web/embed_v8.lua" "$page" "$page.rssi-new" || return 1;;
        *) return 1;;
    esac
    cp "$base/web/rssi77.html" /tmp/www/rssi77.html &&
    cp "$base/web/api_network.lua" "$api.rssi-new" &&
    mv "$api.rssi-new" "$api" && mv "$page.rssi-new" "$page" &&
    /usr/sbin/nginx -t && /usr/sbin/nginx -s reload
}

case "${1-}" in
    early)
        [ "$(uname -r)" = 4.4.60 ] && [ ! -d /sys/module/umac ] || exit 0
        [ "$(tr -d '\000' </proc/device-tree/model)" = 'Qualcomm Technologies, Inc. N3000/IPQ5018/AP-MP02.1' ] || exit 0
        [ "$(uci -q get network.lan.macaddr)" = "$mac" ] || exit 0
        mkdir /tmp/rssi77-start-lock 2>/dev/null || exit 0
        [ "$(cat "$base/armed" 2>/dev/null)" = enabled ] || exit 0
        hash_is "/rom$module" "$stock" && hash_is "$module" "$stock" && hash_is "$base/umac.ko" "$patched" || exit 0
        mv "$base/armed" "$base/booting" || exit 0
        sync
        mount -o bind "$base/umac.ko" "$module" || exit 0
        touch /tmp/rssi77-bound
        /bin/sh "$base/start.sh" watchdog </dev/null >/tmp/rssi77-watch.log 2>&1 &
        /bin/sh "$base/start.sh" online </dev/null >/tmp/rssi77-start.log 2>&1 &
        ;;
    watchdog)
        sleep 360
        if [ -f "$base/booting" ]; then
            logger -t rssi77 'N3000 failed health check; next boot uses factory driver'
            sync
            /sbin/reboot
        fi;;
    online)
        for i in $(seq 1 130); do
            [ -f /tmp/bootok ] && [ -d /sys/module/umac ] && [ -e /sys/class/net/ath0 ] && [ -s /tmp/lua_api/api_network.lua ] && break
            sleep 1
        done
        [ -f /tmp/bootok ] && [ -d /sys/module/umac ] && hash_is "$module" "$patched" || exit 1
        [ "$(cat /sys/class/net/br-lan/address)" = "$mac" ] || exit 1
        install_page || exit 1
        touch /tmp/rssi77-driver-ready
        /bin/sh "$base/start.sh" worker </dev/null >/tmp/rssi77-kick.log 2>&1 &
        worker=$!
        # Stock "auto" channel selection and DFS can outlast initial WLAN setup.
        for i in $(seq 1 100); do
            kill -0 "$worker" 2>/dev/null || exit 1
            if grep -q 'applied=5 total=5 present=5' /tmp/rssi77-state 2>/dev/null &&
               grep -q 'driver=ready mode=apply policy=\(enabled\|disabled\)' /tmp/rssi77-state; then
                mv "$base/booting" "$base/armed" || exit 1
                sync
                touch /tmp/rssi77-healthy
                exit 0
            fi
            sleep 2
        done
        exit 1;;
    worker)
        while [ -e /tmp/rssi77-driver-ready ]; do
            /usr/bin/lua "$base/rssi_kick_ap.lua" --loop --apply --protect 02:00:00:00:00:08
            sleep 5
        done;;
    *) exit 2;;
esac
