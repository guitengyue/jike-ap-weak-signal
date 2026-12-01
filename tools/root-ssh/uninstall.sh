#!/bin/sh
# Remove this tool's persistence while leaving any current SSH process running.
set -eu
base=/etc/gecoos/root-ssh
shadow_work=/etc/.shadow.root-ssh-uninstall.$$
fail() { echo "ERROR: $*" >&2; exit 1; }
owned_link() { [ -L "$1" ] && [ "$(readlink "$1")" = "$2" ]; }
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
[ "$#" -eq 0 ] || fail 'Usage: sh uninstall.sh'
[ "$(id -u)" = 0 ] || fail 'An existing root shell is required'
[ -d "$base" ] && [ ! -L "$base" ] || fail 'Installation directory is missing or unexpected'
[ "$(cat "$base/owner")" = jike-root-ssh-persistence-v1 ] || fail 'This installation is not owned by this tool'
[ "$(cat "$base/state")" = installed ] || fail 'Installation is incomplete or already uninstalled'
owned_link /etc/shadow "$base/shadow" || fail '/etc/shadow was replaced; refusing to overwrite external authentication changes'
owned_link /etc/init.d/root-ssh "$base/root-ssh" || fail 'Service link is missing or externally changed'
owned_link /usr/sbin/dropbear /bin/oem.lua || fail 'Binary link is missing or externally changed'
owned_link /etc/rc.d/S99root-ssh ../init.d/root-ssh || fail 'Autostart link is missing or externally changed'
owned_link /etc/rc.d/K10root-ssh ../init.d/root-ssh || fail 'Shutdown link is missing or externally changed'
[ -f "$base/shadow" ] && [ ! -L "$base/shadow" ] || fail 'Persistent authentication file is missing or unexpected'
[ -d "$base/backup" ] && [ ! -L "$base/backup" ] || fail 'Backup directory is missing or unexpected'
absent "$shadow_work" || fail 'Temporary authentication path is already occupied'
backup="$base/backup/shadow.at-uninstall.$$"
absent "$backup" || fail 'Backup path is already occupied'

umask 077
cp "$base/shadow" "$backup"
chmod 600 "$backup"
# Preserve the CURRENT passwords, including changes made after installation.
# Never restore the older shadow.before file implicitly.
cp "$backup" "$shadow_work"
chmod 600 "$shadow_work"
cmp -s "$base/shadow" "$shadow_work" || fail 'Authentication copy verification failed'
owned_link /etc/shadow "$base/shadow" || fail '/etc/shadow changed during uninstall; no replacement performed'
for path in /etc/rc.d/S99root-ssh /etc/rc.d/K10root-ssh; do
    owned_link "$path" ../init.d/root-ssh || fail "Link changed during uninstall: $path"
    rm -f "$path"
done
owned_link /etc/init.d/root-ssh "$base/root-ssh" || fail 'Service link changed during uninstall'
rm -f /etc/init.d/root-ssh
# Switch authentication last: a failed link removal must not make passwords
# vulnerable to the firmware's cleanup at the next boot.
owned_link /etc/shadow "$base/shadow" || fail '/etc/shadow changed during uninstall; no replacement performed'
mv -f "$shadow_work" /etc/shadow
printf '%s\n' uninstalled > "$base/state"
sync
echo 'Persistence removed; current authentication was restored to ordinary /etc/shadow.'
echo 'Current SSH/procd processes were NOT stopped. They can continue until reboot.'
echo 'The /usr/sbin/dropbear link remains so an existing procd process can respawn.'
echo 'That link alone does not start SSH. No reboot was requested.'
echo "Protected backups and tool files remain in $base."
echo 'On this firmware the next reboot may restore the original password and close SSH.'
