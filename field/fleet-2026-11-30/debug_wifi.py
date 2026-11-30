"""只读诊断：定位无线启动路径与 umac 模块加载时机。"""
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
echo --MODULES-D--
ls /etc/modules.d/ 2>&1
grep -l umac /etc/modules.d/* 2>/dev/null
echo --SBIN-WIFI--
ls -l /sbin/wifi 2>&1
grep -n 'lib/wifi' /sbin/wifi 2>/dev/null | head
echo --WHO-SOURCES--
grep -rln 'lib/wifi' /sbin /bin /etc/init.d 2>/dev/null
echo --LOG-BOOT--
logread 2>/dev/null | head -40
echo --LSMOD--
lsmod | head -20
"""
print(task.receipt(script, guarded=False, polls=25, interval=2))
