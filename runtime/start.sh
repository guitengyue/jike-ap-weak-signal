#!/bin/sh
# Loaded before the factory Wi-Fi module by wifi-hook.sh.
set -u
base=/etc/gecoos/rssi77
. "$base/profile.env" || exit 1
. "$base/state-lock.sh" || exit 1
module=/lib/modules/4.4.60/umac.ko

hash_is() { [ "$(sha256sum "$1" 2>/dev/null | cut -d ' ' -f 1)" = "$2" ]; }
install_page() {
    api=/tmp/lua_api/api_network.lua
    page="$page_path"
    hash_is "$api" "$api_stock" && hash_is "$base/api_network.stock.lua" "$api_stock" &&
        hash_is "$page" "$page_stock" || return 1
    case "$version" in
        7.1_2022032400|7.2_2022111500)
            cat "$page" "$base/web/fragment.html" > "$page.rssi77-new" || return 1;;
        8.0_2024061700)
            /usr/bin/lua "$base/web/embed_v8.lua" "$page" "$page.rssi77-new" || return 1;;
        *) return 1;;
    esac
    cp "$base/web/rssi77.html" /tmp/www/rssi77.html &&
    cp "$base/web/config.js" /tmp/www/rssi77-config.js &&
    cp "$base/web/api_network.lua" "$api.rssi77-new" &&
    mv "$api.rssi77-new" "$api" && mv "$page.rssi77-new" "$page" &&
    /usr/sbin/nginx -t && /usr/sbin/nginx -s reload
}

case "${1-}" in
    early)
        [ "$(uname -r)" = 4.4.60 ] && [ ! -d /sys/module/umac ] || exit 0
        case "$model" in
            AX1800MI|AX5RM)
                [ -n "$serial" ] && [ "$(cat /sys/devices/soc0/serial_number 2>/dev/null)" = "$serial" ] || exit 0;;
            N3000)
                [ "$(tr -d '\000' </proc/device-tree/model)" = 'Qualcomm Technologies, Inc. N3000/IPQ5018/AP-MP02.1' ] &&
                    [ "$(uci -q get network.lan.macaddr)" = "$mac" ] || exit 0;;
            *) exit 0;;
        esac
        mkdir /tmp/rssi77-start-lock 2>/dev/null || exit 0
        mode=$(cat "$base/armed" 2>/dev/null)
        case "$mode" in trial|enabled) ;; *) exit 0;; esac
        hash_is "/rom$module" "$stock" && hash_is "$module" "$stock" &&
            hash_is "$base/umac.ko" "$patched" || exit 0
        # No armed file survives an unconfirmed boot, panic or failed health check.
        mv "$base/armed" "$base/booting" || exit 0
        sync
        mount -o bind "$base/umac.ko" "$module" || exit 0
        touch /tmp/rssi77-bound
        /bin/sh "$base/start.sh" watchdog </dev/null >/tmp/rssi77-watch.log 2>&1 &
        echo "$!" > /tmp/rssi77-watchdog.pid
        /bin/sh "$base/start.sh" online </dev/null >/tmp/rssi77-start.log 2>&1 &
        ;;
    watchdog)
        sleep 360
        rssi_lock || exit 1
        if [ -f "$base/booting" ]; then
            touch /tmp/rssi77-expired
            rm -f "$base/armed" "$base/booting"
            sync
            rssi_unlock
            logger -t rssi77 'Unconfirmed or unhealthy boot; restarting with factory driver'
            /sbin/reboot
        else
            rssi_unlock
        fi
        ;;
    online)
        for i in $(seq 1 130); do
            [ -f /tmp/bootok ] && [ -d /sys/module/umac ] &&
                [ -s /tmp/lua_api/api_network.lua ] && [ -s "$page_path" ] && break
            sleep 1
        done
        [ -f /tmp/bootok ] && [ -d /sys/module/umac ] && hash_is "$module" "$patched" || exit 1
        [ "$(cat /sys/class/net/br-lan/address)" = "$mac" ] || exit 1
        install_page || exit 1
        touch /tmp/rssi77-driver-ready
        /bin/sh "$base/start.sh" worker </dev/null >/tmp/rssi77-kick.log 2>&1 &
        worker=$!
        echo "$worker" > /tmp/rssi77-supervisor.pid
        # Auto channel selection / DFS can outlast the initial WLAN setup.
        for i in $(seq 1 100); do
            kill -0 "$worker" 2>/dev/null || exit 1
            if grep -q "applied=$total total=$total present=$total " /tmp/rssi77-state 2>/dev/null &&
               grep -q 'driver=ready mode=apply policy=\(enabled\|disabled\)' /tmp/rssi77-state &&
               /usr/bin/lua "$base/rssi_kick_ap.lua" --health; then
                rssi_lock || exit 1
                if [ -e /tmp/rssi77-expired ] || [ -e /tmp/rssi77-stopping ]; then
                    rssi_unlock
                    exit 1
                fi
                case "$(cat "$base/booting" 2>/dev/null)" in
                    enabled)
                        mv "$base/booting" "$base/armed" || { rssi_unlock; exit 1; }
                        sync;;
                    trial) ;; # The installer must confirm this boot explicitly.
                    *) rssi_unlock; exit 1;;
                esac
                touch /tmp/rssi77-healthy
                rssi_unlock
                exit 0
            fi
            sleep 2
        done
        exit 1
        ;;
    worker)
        while [ -f /tmp/rssi77-driver-ready ]; do
            /usr/bin/lua "$base/rssi_kick_ap.lua" --loop --apply &
            child=$!
            echo "$child" > /tmp/rssi77-worker.pid
            wait "$child"
            sleep 5
        done
        ;;
    *) exit 2;;
esac
