"""192.0.2.119 残留清理核查：确认传输证明文件、安装包、阶段目录与安装锁均已清除。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import deploy5119 as d  # noqa: E402
from audit5119 import receipt  # noqa: E402

SWEEP = f"""
set +e
echo --TMP-LEFTOVERS--
ls -a /tmp | grep -E 'rssi5119|rssi77' || echo NONE
echo --WWW-LEFTOVERS--
ls /tmp/www | grep -E 'rssi5119|rssi77' || echo NONE
echo --STAGE-LOCK--
ls -d /tmp/{d.RUN}-install-lock {d.BASE}-stage-* 2>/dev/null || echo NONE
echo --BASE--
du -sh {d.BASE} 2>/dev/null
df -k /overlay | tail -1
echo --STATE--
cat /tmp/rssi77-state
cat {d.BASE}/armed
ps w 2>/dev/null | grep rssi_kick_ap | grep -v grep
"""


def main():
    password = os.environ.get("JK_AP_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    ap = d.Unit(d.TARGET)
    ap.login(password)
    print(receipt(ap, SWEEP), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print("停止：" + str(exc), file=sys.stderr)
        sys.exit(1)
