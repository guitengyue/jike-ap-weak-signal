"""只读诊断：重启后启动钩子与开机脚本的执行痕迹。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import deploy_ap as d  # noqa: E402

macs = {"192.0.2.111": "02:00:00:00:00:0c", "192.0.2.119": "02:00:00:00:00:0d",
        "192.0.2.127": "02:00:00:00:00:0e", "192.0.2.129": "02:00:00:00:00:0f",
        "192.0.2.135": "02:00:00:00:00:10", "192.0.2.143": "02:00:00:00:00:11",
        "192.0.2.164": "02:00:00:00:00:12"}
models = {"192.0.2.135": "AX5RM"}
ip = sys.argv[1] if len(sys.argv) > 1 else "192.0.2.135"
target = d.Target(ip=ip, mac=macs[ip], name="诊断", model=models.get(ip, "AX1800MI"))
ap = d.Ap(target)
ap.login(os.environ["JK_AP_PASSWORD"])
task = d.Install(ap)

script = """
echo --HOOK--
ls -l /lib/wifi/00-rssi77.sh 2>&1
head -3 /lib/wifi/00-rssi77.sh 2>&1
echo --STAGED--
ls -la /etc/gecoos/rssi77 2>&1
cat /etc/gecoos/rssi77/armed 2>&1
cat /etc/gecoos/rssi77/booting 2>&1
echo --FLAGS--
ls -l /tmp/rssi77-healthy /tmp/rssi77-bound /tmp/bootok 2>&1
echo --BOOT--
ls -l /etc/init.d/ 2>&1 | head -30
echo --LOG--
logread 2>/dev/null | grep -i -E 'rssi|00-rssi' | tail -25
echo --MODULE--
sha256sum /lib/modules/4.4.60/umac.ko
mount | grep -i umac
echo --RUNNING--
cat /proc/1/cmdline | tr '\\0' ' '
echo
ls -l /tmp/run/lbd.conf 2>&1
"""
print(task.receipt(script, guarded=False, polls=25, interval=2))
