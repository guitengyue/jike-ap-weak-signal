"""192.0.2.119 稳态确认：面板 JSON、运行时长与启动标识、常驻进程、标志文件与日志尾部。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import deploy5119 as d  # noqa: E402
from audit5119 import receipt  # noqa: E402

STATUS = f"""
set +e
echo --NOW--
date -u '+%Y-%m-%dT%H:%M:%SZ'
cat /proc/uptime
cat /proc/sys/kernel/random/boot_id
echo --STATE--
cat /tmp/rssi77-state
echo --FLAGS--
ls -l {d.BASE}/armed {d.BASE}/booting /tmp/rssi77-bound /tmp/rssi77-healthy /tmp/rssi77-driver-ready 2>&1
echo --MODULE-MOUNT--
grep -F ' /lib/modules/4.4.60/umac.ko ' /proc/mounts
sha256sum /lib/modules/4.4.60/umac.ko
echo --VAPS--
for i in ath0 ath01 ath1 ath11 ath88 ath99; do cfg80211tool $i g_min_asoc_rssi 2>&1 | head -1; done
echo --PROCESS--
ps w 2>/dev/null | grep -E 'rssi_kick_ap|start.sh' | grep -v grep
echo --LOG-TAIL--
logread 2>/dev/null | tail -6
echo --REBOOT-LOG--
logread 2>/dev/null | grep -iE 'rssi77|restart|Booting Linux' | tail -8
"""


def main():
    password = os.environ.get("JK_AP_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    ap = d.Unit(d.TARGET)
    ap.login(password)
    view = ap.call(d.API + "network/wireless_generalview?rssi_policy=1")
    print("面板 JSON：" + __import__("json").dumps(view, ensure_ascii=False), flush=True)
    print(receipt(ap, STATUS), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print("停止：" + str(exc), file=sys.stderr)
        sys.exit(1)
