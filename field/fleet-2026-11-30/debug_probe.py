"""调试：直接走传输通道跑只读清点，打印证明文件的完整内容（不做标记校验）。"""
import os
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import deploy_ap as d  # noqa: E402

ip = sys.argv[1] if len(sys.argv) > 1 else "192.0.2.135"
macs = {"192.0.2.111": "02:00:00:00:00:0c", "192.0.2.119": "02:00:00:00:00:0d",
        "192.0.2.127": "02:00:00:00:00:0e", "192.0.2.129": "02:00:00:00:00:0f",
        "192.0.2.135": "02:00:00:00:00:10", "192.0.2.143": "02:00:00:00:00:11",
        "192.0.2.164": "02:00:00:00:00:12"}
models = {"192.0.2.135": "AX5RM"}
target = d.Target(ip=ip, mac=macs[ip], name="调试", model=models.get(ip, "AX1800MI"))
ap = d.Ap(target)
ap.login(os.environ["JK_AP_PASSWORD"])

for label, action in (("probe", d.probe_script(target)), ("stations", d.stations_script())):
    proof = "/" + target.run + "-proof-" + secrets.token_hex(16) + ".txt"
    path = "/tmp/www" + proof
    ap.call(d.API + "network/sta_kick", {
        "mac": "02:00:00:00:00:00",
        "ifname": "rssi_no_iface >/dev/null 2>&1; ( " + action + "\necho RSSI_AP_OK\n) >" + path + " 2>/dev/null; #"})
    raw = ""
    for _ in range(12):
        import time
        time.sleep(1)
        current = ap.call(proof, raw=True).decode("utf-8", "replace")
        if current.strip().endswith("RSSI_AP_OK"):
            raw = current
            break
        raw = current
    print("=== %s：%d 行，%d 字节 ===" % (label, len(raw.splitlines()), len(raw)))
    print(repr(raw[:400]))
    print("...")
    print(repr(raw[-200:]))
    ap.call(d.API + "network/sta_kick", {"mac": "02:00:00:00:00:00",
                                         "ifname": "rssi_no_iface >/dev/null 2>&1; rm -f " + path + "; #"})
