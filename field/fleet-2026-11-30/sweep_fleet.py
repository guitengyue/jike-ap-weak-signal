"""部署后巡检：逐台核对补丁驱动、常驻程序、网页面板与逐接口阈值（只读）。"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import deploy_ap as d  # noqa: E402


def sweep(ip, password):
    targets = {t.ip: t for t in d.ac_targets(os.environ.get("JK_AC_PASSWORD") or password)}
    target = targets[ip]
    ap = d.Ap(target)
    ap.login(password)
    task = d.Install(ap)
    task.probe()          # 取回序列号与本次启动标识，供 GUARD 使用
    armed = task.target.facts["prior"][1] if len(task.target.facts.get("prior", [])) > 1 else "?"
    panel = ap.call(d.API + "network/wireless_generalview?rssi_policy=1")
    out = task.receipt(f"""
test "$(cat /proc/sys/kernel/random/boot_id)" = {task.target.boot}
echo MODULE:$(sha256sum {d.MODULE} | cut -d' ' -f1)
echo ARMED:$(cat {d.BASE}/armed 2>/dev/null)
echo RESIDENT:$(ps | grep -c '[r]ssi_kick_ap.lua')
echo HOOK:$(test -f {d.HOOK} && echo yes || echo no)
for i in $(ls /sys/class/net | grep -E '^ath'); do cfg80211tool $i g_min_asoc_rssi; done
echo WEB:$(test -f /tmp/www/rssi77.html && echo yes || echo no)
echo FRAG:$(grep -c rssi77 /tmp/www/template/network/wireless_general.html 2>/dev/null)
""")
    lines = dict()
    for key in ("MODULE", "ARMED", "RESIDENT", "HOOK", "WEB", "FRAG"):
        match = re.search(rf"(?m)^{key}:(.*)$", out)
        lines[key] = match.group(1).strip() if match else "?"
    pairs = dict(re.findall(r"(?m)^(ath\d+)\s+g_min_asoc_rssi:\s*(-?\d+)\s*$", out))
    vaps = {k: v for k, v in pairs.items()}
    business = {k: v for k, v in vaps.items() if k in task.target.vaps}
    infra = {k: v for k, v in vaps.items() if k not in task.target.vaps}
    ok = (lines["MODULE"] == d.PATCHED and lines["ARMED"] == "enabled"
          and int(lines["RESIDENT"]) >= 1 and lines["HOOK"] == "yes"
          and all(v == str(d.ADMIT) for v in business.values())
          and all(v == "-90" for v in infra.values())
          and panel.get("status") == "running" and str(panel.get("applied")) == str(panel.get("total")))
    print("%-15s %-12s %-8s 面板:%s applied=%s/%s admit=%s kick=%s 补丁驱动:%s 常驻:%s armed:%s 钩子:%s 页面:%s" % (
        ip, target.name, target.model, panel.get("status"), panel.get("applied"), panel.get("total"),
        panel.get("admit"), panel.get("kick"),
        "是" if lines["MODULE"] == d.PATCHED else "否", lines["RESIDENT"], lines["ARMED"],
        lines["HOOK"], lines["WEB"]), flush=True)
    print("                业务接口 " + ", ".join(f"{k}={v}" for k, v in sorted(business.items())) +
          " | 非业务 " + ", ".join(f"{k}={v}" for k, v in sorted(infra.items())), flush=True)
    if not ok:
        print("                原始面板 " + str({k: panel.get(k) for k in ("ret", "status", "applied", "total")}) +
              " armed=" + lines["ARMED"] + " module=" + lines["MODULE"][:12], flush=True)
    return ok


def main():
    password = os.environ.get("JK_AP_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    ips = sys.argv[1:] or ["192.0.2.111", "192.0.2.119", "192.0.2.127", "192.0.2.129",
                           "192.0.2.135", "192.0.2.143", "192.0.2.164"]
    results = {ip: sweep(ip, password) for ip in ips}
    print("\n全部通过：" + ("是" if all(results.values()) else "否"))
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
