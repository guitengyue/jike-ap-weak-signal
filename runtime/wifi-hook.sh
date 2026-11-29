# Sourced by the factory /sbin/wifi before it loads the radio modules.
if [ ! -e /tmp/rssi77-bound ] && [ -f /etc/gecoos/rssi77/armed ] && [ ! -d /sys/module/umac ]; then
    /bin/sh /etc/gecoos/rssi77/start.sh early
fi
