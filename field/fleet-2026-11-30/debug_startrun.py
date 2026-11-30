"""在 5.135 上手工跟踪执行 audited start.sh，观察它在 AX5RM 上的判定。"""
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
echo --HOOK-CONTENT--
cat /lib/wifi/00-rssi77.sh
echo --WIFI-SH--
ls -l /lib/wifi.sh 2>&1
grep -n 'lib/wifi' /lib/wifi.sh 2>&1 | head -20
echo --ARMED--
ls -l /etc/gecoos/rssi77/armed 2>&1
echo --TRACE--
sh -x /etc/gecoos/rssi77/start.sh early 2>&1 | tail -40
echo --AFTER--
ls -l /tmp/rssi77-bound /tmp/rssi77-healthy 2>&1
mount | grep -i 'umac\\|rssi77'
"""
print(task.receipt(script, guarded=False, polls=30, interval=2))
