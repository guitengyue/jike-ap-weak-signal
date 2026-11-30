"""测量 Web 命令通道的同步/超时行为：POST 阻塞时长 + 长命令是否被服务端截断。"""
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import deploy_ap as d  # noqa: E402

ip = sys.argv[1] if len(sys.argv) > 1 else "192.0.2.111"
macs = {"192.0.2.111": "02:00:00:00:00:0c", "192.0.2.135": "02:00:00:00:00:10"}
models = {"192.0.2.135": "AX5RM"}
target = d.Target(ip=ip, mac=macs[ip], name="调试", model=models.get(ip, "AX1800MI"))
ap = d.Ap(target)
ap.login(os.environ["JK_AP_PASSWORD"])

for seconds in (20, 75, 150):
    proof = "/" + target.run + "-proof-" + secrets.token_hex(16) + ".txt"
    path = "/tmp/www" + proof
    action = f"sleep {seconds}; echo SLEPT_{seconds}; echo RSSI_AP_OK"
    start = time.time()
    try:
        ap.call(d.API + "network/sta_kick", {
            "mac": "02:00:00:00:00:00",
            "ifname": "rssi_no_iface >/dev/null 2>&1; ( " + action + " ) >" + path + " 2>/dev/null; #"})
        posted = time.time() - start
        err = ""
    except OSError as exc:
        posted = time.time() - start
        err = repr(exc)[:120]
    body = ""
    for _ in range(10):
        try:
            body = ap.call(proof, raw=True).decode("utf-8", "replace").strip()
        except OSError as exc:
            body = "GET-ERR " + repr(exc)[:80]
            time.sleep(2)
            continue
        if body.strip().endswith("RSSI_AP_OK"):
            break
        time.sleep(2)
    ap.call(d.API + "network/sta_kick", {"mac": "02:00:00:00:00:00",
                                         "ifname": "rssi_no_iface >/dev/null 2>&1; rm -f " + path + "; #"})
    print("sleep=%-4d POST 用时 %.1fs POST异常=%s 文件内容=%r" % (seconds, posted, err, body[:120]), flush=True)
