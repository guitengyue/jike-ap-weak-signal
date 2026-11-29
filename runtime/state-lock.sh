# Shared short-lived lock for confirm, automatic rearm, timeout and restore.
# Do not run health probes, native tests or sleep inside the critical section.
rssi_lock_dir=/tmp/rssi77-transition-lock
rssi_lock_owned=0
rssi_unlock() {
    if [ "${rssi_lock_owned-0}" = 1 ]; then
        rm -f "$rssi_lock_dir/owner"
        rmdir "$rssi_lock_dir" 2>/dev/null || :
        rssi_lock_owned=0
    fi
}
rssi_lock() {
    rssi_attempt=0
    while ! mkdir "$rssi_lock_dir" 2>/dev/null; do
        rssi_attempt=$((rssi_attempt + 1))
        [ "$rssi_attempt" -lt 15 ] || return 1
        sleep 1
    done
    rssi_lock_owned=1
    trap 'rssi_unlock' 0
    trap 'exit 1' 1 2 15
    printf '%s\n' "$$" > "$rssi_lock_dir/owner" || { rssi_unlock; return 1; }
}
