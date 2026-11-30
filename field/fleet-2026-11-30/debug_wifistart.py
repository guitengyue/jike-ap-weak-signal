"""对比 5.119（钩子已验证生效）与 5.135（钩子未执行）的 /sbin/wifi 加载方式。"""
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
ip = sys.argv[1] if len(sys.argv) > 1 else "192.0.2.119"
target = d.Target(ip=ip, mac=macs[ip], name="诊断", model=models.get(ip, "AX1800MI"))
ap = d.Ap(target)
ap.login(os.environ["JK_AP_PASSWORD"])
task = d.Install(ap)

script = """
echo --VERSION--
ls -l /sbin/wifi
echo --INCLUDE-DEF--
grep -n -A 12 '^include()' /sbin/wifi
echo --INCLUDE-CALLS--
grep -n 'include ' /sbin/wifi
echo --SOURCED-BY--
grep -rn 'qcawificfg80211\\|lib/wifi' /sbin /bin /etc/init.d /etc/rc.local /etc/rc.local.d 2>/dev/null | head -20
echo --WIFI-DIR--
ls /lib/wifi/
echo --HOOK-STATE--
ls -l /tmp/rssi77-bound /tmp/rssi77-healthy 2>&1
sha256sum /lib/modules/4.4.60/umac.ko
"""
print(task.receipt(script, guarded=False, polls=25, interval=2))
