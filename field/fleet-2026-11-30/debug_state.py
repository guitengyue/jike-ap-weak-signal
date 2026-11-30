"""只读诊断：查看被中断安装在设备上留下的痕迹。"""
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
echo --TMP--
ls -la /tmp | head -40
echo --GECEOOS--
ls -la /etc/gecoos 2>&1 | head -20
echo --STAGE--
ls -la /etc/gecoos/rssi77 2>&1 | head -20
echo --WIFI--
ls -la /lib/wifi 2>&1 | head -30
echo --MODULE--
ls -l /tmp/rssi-umac.ko 2>&1
ls -l /tmp/www | head -30
echo --LOCK--
ls -ld /tmp/rssi*-install-lock 2>&1
echo --DF--
df -k /overlay | tail -1
"""
print(task.receipt(script, guarded=False, polls=20, interval=2))
