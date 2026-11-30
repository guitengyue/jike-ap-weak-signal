"""192.0.2.119 部署后只读复核：面板状态、逐接口门槛读回、模块指纹与绑定、开机钩子、
常驻程序状态、网页资产，以及可选的 ARM 本机指令自测（上传→校验→运行→删除，不改系统）。"""
import base64
import hashlib
import io
import json
import os
import re
import secrets
import sys
import tarfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import deploy5119 as d  # noqa: E402

NATIVE_TEST = d.PILOT / "全网部署/drivers/AP-9/native_ax7_test.lua"

AUDIT = f"""
echo --PANEL--
cat /tmp/rssi77-state
echo --UPTIME--
cat /proc/uptime
cat /proc/sys/kernel/random/boot_id
echo --MODULE--
sha256sum /lib/modules/4.4.60/umac.ko
md5sum /lib/modules/4.4.60/umac.ko
ls -l /lib/modules/4.4.60/umac.ko
grep -F ' /lib/modules/4.4.60/umac.ko ' /proc/mounts
echo --VAPS--
for i in ath0 ath01 ath1 ath11 ath88 ath99; do cfg80211tool $i g_min_asoc_rssi 2>&1 | head -1; done
echo --INSTALL-DIR--
ls -l {d.BASE}
cat {d.BASE}/armed 2>/dev/null
cat {d.BASE}/policy.conf
echo --HOOK--
ls -l {d.HOOK}
sha256sum {d.HOOK}
echo --WEB--
ls -l /tmp/www/rssi77.html
sha256sum /tmp/lua_api/api_network.lua
sha256sum /tmp/www/template/network/wireless_general.html
tail -c 220 /tmp/www/template/network/wireless_general.html
echo
echo --LOG--
logread 2>/dev/null | grep -i rssi77 | tail -12
echo --WORKER--
ps w 2>/dev/null | grep -E 'rssi_kick_ap|start.sh' | grep -v grep
"""


def receipt(ap, action):
    proof = "/" + d.RUN + "-proof-" + secrets.token_hex(16) + ".txt"
    path = "/tmp/www" + proof
    try:
        ap.call(d.API + "network/sta_kick", {
            "mac": "02:00:00:00:00:00",
            "ifname": "rssi_no_iface >/dev/null 2>&1; ( " + d.GUARD + action + "\necho AUDIT_OK\n) >" + path + " 2>/dev/null; #"})
        raw = ap.call(proof, raw=True).decode("utf-8", "replace").strip().splitlines()
        if not raw or raw[-1] != "AUDIT_OK":
            raise ValueError("身份或执行校验未通过：" + str(raw[:3]))
        return "\n".join(raw[:-1])
    finally:
        try:
            ap.call(d.API + "network/sta_kick", {
                "mac": "02:00:00:00:00:00",
                "ifname": "rssi_no_iface >/dev/null 2>&1; rm -f " + path + "; #"})
        except Exception:
            pass


def native(ap):
    source = NATIVE_TEST.read_text(encoding="utf-8-sig")
    digest = hashlib.sha256(source.encode()).hexdigest()
    target = "/tmp/" + d.RUN + "-native-test-" + secrets.token_hex(8) + ".lua"
    ap.call(d.API + "network/sta_kick", {
        "mac": "02:00:00:00:00:00",
        "ifname": "rssi_no_iface >/dev/null 2>&1; : >" + target + "; #"})
    data = source.encode()
    for i in range(0, len(data), 1200):
        chunk = base64.b64encode(data[i:i + 1200]).decode()
        ap.call(d.API + "network/sta_kick", {
            "mac": "02:00:00:00:00:00",
            "ifname": f"rssi_no_iface >/dev/null 2>&1; printf %s '{chunk}' | base64 -d >>{target}; #"})
    try:
        return receipt(ap, f"""
test "$(sha256sum {target} | cut -d' ' -f1)" = {digest}
lua {target}
""")
    finally:
        ap.call(d.API + "network/sta_kick", {
            "mac": "02:00:00:00:00:00",
            "ifname": "rssi_no_iface >/dev/null 2>&1; rm -f " + target + "; #"})


def main():
    password = os.environ.get("JK_AP_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    ap = d.Unit(d.TARGET)
    ap.login(password)
    print("=== 部署后复核 ===", flush=True)
    print(receipt(ap, AUDIT), flush=True)
    print("=== ARM 本机指令自测 ===", flush=True)
    print(native(ap), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print("停止：" + str(exc), file=sys.stderr)
        sys.exit(1)
