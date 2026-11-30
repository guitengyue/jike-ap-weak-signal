"""192.0.2.3 集客 AC：AP 清单 + 无线终端关联表（基线快照，只读）。

用法：
  python ac_inventory.py            # 打印 AP 与终端，保存基线 JSON
  python ac_inventory.py --diff 基线文件.json   # 与基线比对，列出未回连终端
"""
import argparse
import hashlib
import http.cookiejar
import json
from pathlib import Path
import time
import urllib.parse
import urllib.request

AC = "192.0.2.3"
ALLOWED = {"/api/login", "/api/apmgr"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("AC 意外重定向")


class Ac:
    def __init__(self):
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                                  urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.client.addheaders = [("User-Agent", "JIKE-rssi53-audit/1")]

    def call(self, path, form=None):
        if path not in ALLOWED:
            raise ValueError("非预期接口")
        body = None if form is None else urllib.parse.urlencode(form).encode()
        with self.client.open("http://" + AC + path, body, timeout=15) as r:
            return json.loads(r.read(3_000_000))

    def login(self, password):
        def md5(v):
            return hashlib.md5(v.encode()).hexdigest()
        nonce = self.call("/api/login")["msg"]
        result = self.call("/api/login", {"loginid": "admin", "passwd": md5(md5(password) + nonce)})
        if str(result.get("ret")) != "1":
            raise ValueError("AC 登录失败：" + json.dumps(result, ensure_ascii=False))


def collect(ac):
    aps = []
    page = 1
    while True:
        data = ac.call("/api/apmgr", {"action": "apsearch", "numperpage": 100, "pagenum": page})
        if str(data.get("ret")) != "1":
            raise ValueError("apsearch 失败：" + json.dumps(data, ensure_ascii=False)[:200])
        rows = data.get("aplist", [])
        aps.extend(rows)
        if len(rows) < 100:
            break
        page += 1
    stations = []
    page = 1
    while True:
        data = ac.call("/api/apmgr", {"action": "stasearch", "numperpage": 100, "pagenum": page})
        if str(data.get("ret")) != "1":
            raise ValueError("stasearch 失败：" + json.dumps(data, ensure_ascii=False)[:200])
        rows = data.get("stalist", [])
        stations.extend(rows)
        if len(rows) < 100 or len(stations) >= int(data.get("stanum") or 0):
            break
        page += 1
    return aps, stations


def normalize(rows, stations):
    by_ap = {}
    for ap in rows:
        key = str(ap.get("mac", "")).replace(":", "").lower()
        by_ap[key] = ap
    out = []
    for st in stations:
        apmac = str(st.get("apmac", "")).replace(":", "").lower()
        ap = by_ap.get(apmac, {})
        out.append({
            "mac": str(st.get("mac", "")).upper(),
            "hostname": st.get("hostname", ""),
            "ip": st.get("ip", ""),
            "ssid": st.get("ssid", ""),
            "radio": st.get("radio", ""),
            "signal": st.get("signal", ""),
            "rx_rate": st.get("rx_rate", ""),
            "tx_rate": st.get("tx_rate", ""),
            "assoctime": st.get("assoctime", ""),
            "ap_mac": apmac,
            "ap_ip": ap.get("ip", "?"),
            "ap_name": ap.get("name") or "AP-16",
            "ap_model": ap.get("model", "?"),
            "ap_version": ap.get("version", "?"),
        })
    out.sort(key=lambda r: (r["ap_ip"], r["radio"], r["mac"]))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--diff", metavar="BASELINE.json")
    args = parser.parse_args()

    password = __import__("os").environ.get("JK_AC_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AC_PASSWORD")
    ac = Ac()
    ac.login(password)
    aps, stations = collect(ac)
    records = normalize(aps, stations)

    if args.diff:
        baseline = json.loads(Path(args.diff).read_text(encoding="utf-8"))
        old = {r["mac"]: r for r in baseline["stations"]}
        new = {r["mac"]: r for r in records}
        print("基线时间 %s：无线终端 %d 台；当前时间 %s：无线终端 %d 台" % (
            baseline.get("captured_at", "?"), len(old),
            time.strftime("%Y-%m-%d %H:%M:%S"), len(new)))
        missing = [r for mac, r in old.items() if mac not in new]
        print("\n=== 未回连（%d 台）===" % len(missing))
        for r in sorted(missing, key=lambda r: (r["ap_ip"], r["mac"])):
            print("%-18s %-22s %-14s %-10s %-6s signal=%-5s 原连 %s %s(%s)" % (
                r["mac"], str(r["hostname"])[:22], r["ip"], r["ssid"], r["radio"], r["signal"],
                r["ap_ip"], r["ap_name"], r["ap_model"]))
        moved = [r for mac, r in new.items() if mac in old and old[mac]["ap_mac"] != r["ap_mac"]]
        print("\n=== 换了接入 AP（%d 台）===" % len(moved))
        for r in sorted(moved, key=lambda r: (r["ap_ip"], r["mac"])):
            print("%-18s %-22s %-14s %-10s %-6s signal=%-5s %s %s → %s %s" % (
                r["mac"], str(r["hostname"])[:22], r["ip"], r["ssid"], r["radio"], r["signal"],
                old[r["mac"]]["ap_ip"], old[r["mac"]]["ap_name"], r["ap_ip"], r["ap_name"]))
        joined = [r for mac, r in new.items() if mac not in old]
        print("\n=== 基线之后新接入（%d 台）===" % len(joined))
        for r in sorted(joined, key=lambda r: (r["ap_ip"], r["mac"])):
            print("%-18s %-22s %-14s %-10s %-6s signal=%-5s 现连 %s %s" % (
                r["mac"], str(r["hostname"])[:22], r["ip"], r["ssid"], r["radio"], r["signal"],
                r["ap_ip"], r["ap_name"]))
        return

    stamp = time.strftime("%Y%m%d-%H%M%S")
    directory = Path(__file__).resolve().parent
    path = directory / ("基线-无线终端-" + stamp + ".json")
    path.write_text(json.dumps({
        "ac": AC, "captured_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "aps": aps, "stations": records}, ensure_ascii=False, indent=2), encoding="utf-8")
    print("AP %d 台，无线终端 %d 台，基线已保存：%s" % (len(aps), len(records), path))

    print("\n=== AP 清单 ===")
    print("%-15s %-14s %-10s %-18s %-7s %-6s %s" % ("IP", "名称", "型号", "MAC", "在线", "终端", "固件"))
    counts = {}
    for r in records:
        counts[r["ap_mac"]] = counts.get(r["ap_mac"], 0) + 1
    for ap in sorted(aps, key=lambda a: [int(x) for x in str(a.get("ip", "0.0.0.0")).split(".")] if str(a.get("ip", "")).count(".") == 3 else [999]):
        key = str(ap.get("mac", "")).replace(":", "").lower()
        print("%-15s %-14s %-10s %-18s %-7s %-6s %s" % (
            ap.get("ip"), (ap.get("name") or "AP-16")[:14], ap.get("model"),
            ap.get("mac"), ap.get("online"), counts.get(key, 0), ap.get("version")))

    print("\n=== 无线终端关联表 ===")
    print("%-18s %-22s %-14s %-12s %-6s %-7s %s" % ("终端MAC", "主机名", "IP", "SSID", "频段", "信号", "所连 AP"))
    for r in records:
        print("%-18s %-22s %-14s %-12s %-6s %-7s %s %s" % (
            r["mac"], str(r["hostname"])[:22], r["ip"], r["ssid"], r["radio"], r["signal"],
            r["ap_ip"], r["ap_name"]))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print("停止：" + str(exc))
