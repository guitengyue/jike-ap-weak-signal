"""Restore one N3000 factory driver. Usage: python restore_stock.py 198.51.100.105"""
import argparse
import getpass
import hashlib
import http.client
from http.cookies import SimpleCookie
import json
import re
import secrets
import ssl
import sys
import time
from urllib.parse import urlencode

from render_n3000 import PROFILES, STOCK


PINS = {
    "198.51.101.131": "8ab2f060f721706c5776fa563649feb67d25b41691c5c43cae3856cbf40bdef2",
    "198.51.101.139": "4faa667fd3f19a738ccda69a2fececbe75bab97c0bf23371897644a7b07f52a5",
}
PREFIX = "/cgi-bin/api/admin/"
HOOK = "713696a1ed5a71c89bc9b055a4d638fd471c308440579d797388bfc3e546c287"


class Pilot:
    def __init__(self, ip):
        self.ip = ip
        self.mac, self.version, _ = PROFILES[ip]
        self.pin = PINS.get(ip)
        self.token, self.cookies = "", {}

    def request(self, path, data=None, raw=False):
        if self.pin:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(self.ip, timeout=8, context=context)
        else:
            conn = http.client.HTTPConnection(self.ip, timeout=8)
        try:
            conn.connect()
            if self.pin and hashlib.sha256(conn.sock.getpeercert(True)).hexdigest() != self.pin:
                raise ValueError("设备证书指纹与登记不符")
            headers = {"User-Agent": "N3000-restore", "Content-Type": "application/x-www-form-urlencoded",
                       "sysauth": self.token, "Cookie": "; ".join(k + "=" + v for k, v in self.cookies.items())}
            conn.request("GET" if data is None else "POST", path,
                         None if data is None else urlencode(data).encode("ascii"), headers)
            reply = conn.getresponse()
            if reply.status != 200:
                raise RuntimeError(f"设备返回 HTTP {reply.status}")
            for key, value in reply.getheaders():
                if key.lower() == "set-cookie":
                    item = SimpleCookie()
                    item.load(value)
                    if "sysauth" in item:
                        self.cookies["sysauth"] = item["sysauth"].value
            body = reply.read(1_000_001)
            if len(body) > 1_000_000:
                raise RuntimeError("设备响应过大")
            if raw:
                return body.decode("ascii").strip()
            result = json.loads(body)
            if not isinstance(result, dict) or str(result.get("ret", 1)) != "1":
                raise RuntimeError("设备拒绝请求")
            return result
        finally:
            conn.close()

    def login(self, password):
        if self.request(PREFIX + "oeminfo").get("model_old") != "N3000":
            raise ValueError("设备型号不匹配")
        nonce = self.request(PREFIX + "getrandom")["random"]
        if not re.fullmatch(r"[A-Za-z0-9]{8,128}", nonce):
            raise ValueError("登录挑战异常")
        response = self.request(PREFIX + "sysauth", {"username": "root",
            "password": hashlib.md5((nonce + password).encode("utf-8")).hexdigest()})
        self.token = response["token"]
        details = self.request(PREFIX + "status/overview?status=1")
        if (details.get("model_old"), details.get("version"), details["lan"].get("ipaddr"),
                details["lan"].get("mac", "").lower()) != ("N3000", self.version, self.ip, self.mac):
            raise ValueError("IP、型号、固件版本或 MAC 与登记不符")

    def stage(self, disarm):
        # Only these fixed maintenance operations can be requested. No remote shell argument.
        stock = STOCK[self.version][0]
        name = "n3000-restore-" + secrets.token_hex(16) + ".txt"
        path = "/tmp/www/" + name
        guard = f"""
set -e
b=/etc/gecoos/rssi77; hook=/lib/wifi/00-rssi77.sh; m=/lib/modules/4.4.60/umac.ko
absent() {{ [ ! -e "$1" ] && [ ! -L "$1" ]; }}
hash_is() {{ [ "$(sha256sum "$1" | cut -d ' ' -f 1)" = "$2" ]; }}
[ "$(uname -r)" = 4.4.60 ]; [ "$(cat /sys/class/net/br-lan/address)" = {self.mac} ]
[ "$(tr -d '\\000' </proc/device-tree/model)" = 'Qualcomm Technologies, Inc. N3000/IPQ5018/AP-MP02.1' ]
hash_is "/rom$m" {stock}; absent "/rom$hook"
"""
        if disarm:
            action = f"""
if ! absent "$hook"; then [ ! -L "$hook" ]; hash_is "$hook" {HOOK}; fi
rm -f /lib/wifi/00-rssi77.sh /etc/gecoos/rssi77/armed /etc/gecoos/rssi77/booting
sync
"""
        else:
            action = f"""
absent /tmp/rssi77-driver-ready; absent /tmp/rssi77-bound
[ -d /sys/module/umac ]; [ -e /sys/class/net/ath0 ]; hash_is "$m" {stock}
if grep -Fq ' /lib/modules/4.4.60/umac.ko ' /proc/mounts; then exit 1; fi
"""
        end = 'absent "$hook"; absent "$b/armed"; absent "$b/booting"; cat /proc/sys/kernel/random/boot_id'
        payload = ("rssi_no_iface >/dev/null 2>&1; ( " + guard + action + end + " ) >" + path + " 2>/dev/null; #")
        try:
            self.request(PREFIX + "network/sta_kick", {"mac": "02:00:00:00:00:00", "ifname": payload})
            boot = self.request("/" + name, raw=True)
            if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot):
                raise RuntimeError("设备未通过原厂驱动核验")
            return boot
        finally:
            self.request(PREFIX + "network/sta_kick", {"mac": "02:00:00:00:00:00",
                "ifname": "rssi_no_iface >/dev/null 2>&1; rm -f " + path + "; #"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ap", choices=PROFILES)
    args = parser.parse_args()
    ap = Pilot(args.ap)
    print(f"将恢复 {args.ap} 的原厂驱动并重启这台 AP，保留策略和备份。")
    password = getpass.getpass("AP 管理员口令：")
    ap.login(password)
    old = ap.stage(True)
    print("原厂 ROM 已核验，已移除开机钩子和启动标志。")
    try:
        ap.request(PREFIX + "system/reboot", {"reboot": "yes"})
    except (OSError, http.client.HTTPException):
        pass  # A reboot can interrupt its own HTTP response; never submit it twice.
    deadline = time.monotonic() + 360
    while time.monotonic() < deadline:
        time.sleep(8)
        try:
            ap.login(password)
            if ap.stage(False) != old:
                print("新启动已确认，原厂驱动哈希、加载状态和无线接口核验通过。")
                return
        except (RuntimeError, ValueError, KeyError, OSError, http.client.HTTPException):
            pass
    raise RuntimeError("已取消补丁自启，但未能在六分钟内确认原厂驱动已在新启动中加载。")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, KeyError, OSError, http.client.HTTPException) as error:
        sys.exit(str(error))
