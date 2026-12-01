#!/bin/sh
# Read-only checks; a server-side check cannot prove a client's password login.
set -eu
base=/etc/gecoos/root-ssh
fail() { echo "ERROR: $*" >&2; exit 1; }
owned_link() { [ -L "$1" ] && [ "$(readlink "$1")" = "$2" ]; }
[ "$#" -eq 0 ] || fail 'Usage: sh status.sh'
[ "$(id -u)" = 0 ] || fail 'An existing root shell is required'
[ -d "$base" ] && [ ! -L "$base" ] || fail 'Installation directory is missing or unexpected'
[ "$(cat "$base/owner")" = jike-root-ssh-persistence-v1 ] || fail 'This is not an installation owned by this tool'
[ "$(cat "$base/state")" = installed ] || fail 'Installation is incomplete or has been uninstalled'
owned_link /etc/shadow "$base/shadow" || fail '/etc/shadow was replaced; authentication persistence needs review'
owned_link /etc/init.d/root-ssh "$base/root-ssh" || fail 'Service link is missing or changed'
owned_link /usr/sbin/dropbear /bin/oem.lua || fail 'Binary link is missing or changed'
owned_link /etc/rc.d/S99root-ssh ../init.d/root-ssh || fail 'Autostart link is missing or changed'
owned_link /etc/rc.d/K10root-ssh ../init.d/root-ssh || fail 'Shutdown link is missing or changed'
[ -s "$base/shadow" ] && [ ! -L "$base/shadow" ] || fail 'Persistent authentication file is missing or unexpected'
[ -x "$base/root-ssh" ] && [ ! -L "$base/root-ssh" ] || fail 'Persistent service file is missing or unexpected'
echo 'Persistent files and startup links: present.'
before=$(cat "$base/install-boot-id")
now=$(cat /proc/sys/kernel/random/boot_id)
[ -n "$before" ] && [ -n "$now" ] || fail 'Boot identity is unavailable'
if [ "$before" = "$now" ]; then
    echo 'PENDING: this installation has not yet survived a different boot.'
    echo 'An existing temporary SSH listener does not prove autostart.'
    exit 2
fi
service=$(ubus call service list '{"name":"root-ssh"}')
printf '%s\n' "$service" | grep -Eq '"running"[[:space:]]*:[[:space:]]*true' || fail 'procd root-ssh service is not running'
pid=$(cat /var/run/root-ssh.pid)
case "$pid" in ''|*[!0-9]*) fail 'Invalid service PID' ;; esac
command_line=$(tr '\000' ' ' < "/proc/$pid/cmdline")
case "$command_line" in
    '/usr/sbin/dropbear -F -P /var/run/root-ssh.pid -p 10022 -K 300 -r /etc/dropbear/dropbear_rsa_host_key '*) ;;
    *) fail 'The PID does not belong to the expected service' ;;
esac
netstat -lntp | grep ':10022[[:space:]]' | grep -q "[[:space:]]$pid/dropbear" || fail 'The expected service is not listening on port 10022'
echo 'PASS: installation survived a different boot and procd serves SSH on 10022.'
echo 'Client authentication is NOT checked here: verify a NEW root login yourself.'
