#!/bin/sh
# Requires an existing root shell. Does not obtain root, set a password or reboot.
set -eu

base=/etc/gecoos/root-ssh
init=/etc/init.d/root-ssh
binary=/usr/sbin/dropbear
marker=jike-root-ssh-persistence-v1
expected_binary=7f7d048f6a74b44bc3d7825713a6b63532fda75ae932b768b429435d5bbbaf07
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
shadow_work=/etc/.shadow.root-ssh.$$

fail() { echo "ERROR: $*" >&2; exit 1; }
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
owned_link() { [ -L "$1" ] && [ "$(readlink "$1")" = "$2" ]; }

case "${1:-}" in
    ''|--check) ;;
    *) fail "Usage: sh install.sh [--check]" ;;
esac
[ "$#" -le 1 ] || fail "Unexpected arguments"
[ "$(id -u)" = 0 ] || fail "An existing root shell is required"
[ "$(uname -r)" = 4.4.60 ] || fail "Only kernel 4.4.60 was verified"
[ "$(uname -m)" = armv7l ] || fail "Only the verified ARMv7 build is supported"
grep -qx 'APMODEL=N3000' /etc/jikeap_release || fail "Only N3000 was verified"
grep -qx 'AP_VERSION=8.0_2024061700' /etc/jikeap_release || fail "Unverified firmware version"
grep -q ' / overlay ' /proc/mounts || fail "Expected a writable overlay root"
grep -q ' /overlay ubifs rw' /proc/mounts || fail "Expected the verified UBIFS overlay"
[ -d /etc/gecoos ] && [ ! -L /etc/gecoos ] || fail "Unexpected persistent directory"
[ -x /bin/oem.lua ] || fail "Missing firmware-provided Dropbear binary"
actual_binary=$(sha256sum /bin/oem.lua)
[ "${actual_binary%% *}" = "$expected_binary" ] || fail "Firmware binary differs from the verified build"
for path in /etc/rc.common /lib/functions/procd.sh /etc/dropbear/dropbear_rsa_host_key; do
    [ -s "$path" ] || fail "Required file is missing: $path"
done
for command in ubus netstat readlink cmp sync; do
    command -v "$command" >/dev/null 2>&1 || fail "Required command is missing: $command"
done
[ -f /etc/shadow ] && [ ! -L /etc/shadow ] || fail "Expected an ordinary /etc/shadow; do not overwrite existing authentication management"
awk -F : '$1 == "root" {n++; if ($2 != "x" || $3 != "0") bad=1} END {exit(n != 1 || bad)}' /etc/passwd || fail "Unexpected root account layout"
awk -F : '$1 == "root" {n++; if ($2 == "" || $2 ~ /^[!*]/) bad=1} END {exit(n != 1 || bad)}' /etc/shadow || fail "Set and verify a nonempty root password before installation"
for path in "$base" "$init" "$binary" /etc/rc.d/S99root-ssh /etc/rc.d/K10root-ssh "$shadow_work"; do
    absent "$path" || fail "Existing path; refusing to overwrite: $path"
done
for name in root-ssh status.sh uninstall.sh; do
    [ -f "$source_dir/$name" ] || fail "Keep all four tool files together: missing $name"
    sh -n "$source_dir/$name" || fail "Invalid shell syntax: $name"
done
[ -r /proc/sys/kernel/random/boot_id ] || fail "Boot ID is unavailable"
if [ "${1:-}" = --check ]; then
    echo 'Preflight passed. No AP files were changed.'
    exit 0
fi

# If installation is interrupted, remove only links created by this installer.
# Preserve the current authentication data and the protected backup directory.
cleanup() {
    code=$?
    trap - EXIT HUP INT TERM
    if [ "$code" -ne 0 ]; then
        if owned_link /etc/shadow "$base/shadow"; then
            rm -f "$shadow_work"
            if cp "$base/shadow" "$shadow_work" && chmod 600 "$shadow_work"; then
                mv -f "$shadow_work" /etc/shadow || true
            fi
        fi
        for path in /etc/rc.d/S99root-ssh /etc/rc.d/K10root-ssh; do
            if owned_link "$path" ../init.d/root-ssh; then rm -f "$path"; fi
        done
        if owned_link "$init" "$base/root-ssh"; then rm -f "$init"; fi
        if owned_link "$binary" /bin/oem.lua; then rm -f "$binary"; fi
        if [ -L "$shadow_work" ] || [ -f "$shadow_work" ]; then rm -f "$shadow_work"; fi
        echo "Installation did not finish. Inspect $base; backups were retained." >&2
        echo 'The existing SSH listener was not stopped.' >&2
    fi
    exit "$code"
}
umask 077
mkdir "$base"
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$base/backup"
chmod 700 "$base" "$base/backup"
cp /etc/shadow "$base/backup/shadow.before"
cp /etc/shadow "$base/shadow"
chmod 600 "$base/backup/shadow.before" "$base/shadow"
cmp -s /etc/shadow "$base/shadow" || fail "Authentication copy verification failed"
cat /proc/sys/kernel/random/boot_id > "$base/install-boot-id"
for name in root-ssh status.sh uninstall.sh; do
    cp "$source_dir/$name" "$base/$name"
    chmod 700 "$base/$name"
done
printf '%s\n' "$marker" > "$base/owner"
printf '%s\n' installing > "$base/state"
ln -s /bin/oem.lua "$binary"
ln -s "$base/root-ssh" "$init"
ln -s "$base/shadow" "$shadow_work"
mv -f "$shadow_work" /etc/shadow
"$init" enable
"$init" enabled
owned_link /etc/shadow "$base/shadow" || fail "Authentication link verification failed"
owned_link /etc/rc.d/S99root-ssh ../init.d/root-ssh || fail "Autostart link verification failed"
owned_link /etc/rc.d/K10root-ssh ../init.d/root-ssh || fail "Shutdown link verification failed"
printf '%s\n' installed > "$base/state"
sync
trap - EXIT HUP INT TERM
echo 'Installed and enabled for the next boot. Current SSH was not restarted.'
echo 'Keep this session open and verify a NEW root login before choosing to reboot.'
echo "After reboot: sh $base/status.sh; then verify another NEW root login."
