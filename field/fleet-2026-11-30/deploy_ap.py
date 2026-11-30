"""为 192.0.2.3 集客 AC 下所有符合审计基线的 AP 部署弱信号接入与剔除功能。

由 192.0.2.119 的 deploy5119.py 泛化：目标由 AC 清单提供；型号/固件/序列号/br-lan MAC/
原厂驱动指纹逐台从设备自身读取，并与 AC 清单交叉核对。任何一项与审计基线不符
（AX1800MI 或 AX5RM + 7.1_2022032400 + 原厂 umac.ko 逐字节一致 + 网页资产未改动 + 无既有部署）
即跳过该台，不做任何写操作。

安全约束与现场脚本一致：命令集合写死在脚本里、每条设备端命令前置 GUARD（br-lan MAC + 内核 +
序列号 + 原厂驱动指纹）、/tmp/www 一次性证明文件回读后删除、armed=trial 试装 + 开机看门狗
自动回落原厂、逐接口读回健康检查通过才写 enabled。

用法（密码走环境变量，不落盘）：
  $env:JK_AC_PASSWORD='...'   # AC 192.0.2.3 管理员口令
  $env:JK_AP_PASSWORD='...'    # 各 AP 网页管理口令
  python deploy_ap.py --probe-all        # 只读：逐台身份与基线核验
  python deploy_ap.py --probe IP         # 只读：单台
  python deploy_ap.py --apply IP         # 部署单台（会重启该 AP）
  python deploy_ap.py --apply-eligible   # 部署所有通过核验的 AP（逐台重启）
"""
import argparse
import base64
from dataclasses import dataclass, field
import hashlib
import http.cookiejar
import io
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tarfile
import time
import urllib.parse
import urllib.request
import zlib

from ac_inventory import Ac, collect, normalize

HERE = Path(__file__).resolve().parent
PILOT = HERE.parent
AC = "192.0.2.3"
VERSION = "7.1_2022032400"
MODELS = ("AX1800MI", "AX5RM")
API = "/cgi-bin/api/admin/"
BASE = "/etc/gecoos/rssi77"
MODULE = "/lib/modules/4.4.60/umac.ko"
HOOK = "/lib/wifi/00-rssi77.sh"
ADMIT, KICK = -75, -82
ORIGINAL = "54171772269e778d3133174dcb6e5d677539e501a1cef2c975ca6a61fbda2319"
ORIGINAL_MD5 = "fc2f0ac79447137cc52067be6beb5c0b"
PATCHED = "a1434c78ca3a2565c8dcc2e51f5f03fa815169af8b5e8f02b147c959b2f87049"
STOCK_API = "2e63747b5e4b3f3e64e6e8349a5c0fb7a8c2b1aaae1a8c3f68faa370be068770"
STOCK_PAGE = "81db685214b8d5f7ef876153e49ffa548759b66407b5edb2cc65b436fd8084d1"
HOOK_SHA = "713696a1ed5a71c89bc9b055a4d638fd471c308440579d797388bfc3e546c287"
PILOT_SERIAL, PILOT_MAC, PILOT_VAP, PILOT_COUNT = "900000001", "02:00:00:00:00:01", "ath12", 6
PILOT_HASH = "9b126bc12aa8c3c56dc2d4c227158ae3aa84a994515aa81c64f88969fb801db0"
ROUTES = {"oeminfo", "getrandom", "sysauth", "status/overview?status=1", "network/sta_kick",
          "system/cfbackup", "network/wireless_generalview?rssi_policy=1"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("目标设备意外重定向")


@dataclass
class Target:
    ip: str
    mac: str = ""
    name: str = ""
    model: str = ""
    serial: str = ""
    boot: str = ""
    vaps: dict = field(default_factory=dict)
    facts: dict = field(default_factory=dict)

    @property
    def owner(self):
        return "owner" + self.ip.rsplit(".", 1)[1]

    @property
    def run(self):
        return "rssi" + self.ip.rsplit(".", 1)[1]


class Ap:
    def __init__(self, target):
        self.target = target
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                                  urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.client.addheaders = [("User-Agent", "JIKE-rssi53-deploy/1")]

    @property
    def proof_re(self):
        return re.compile(r"/" + self.target.run + r"-proof-[a-f0-9]{32}\.txt")

    def call(self, path, form=None, raw=False):
        allowed = (path.startswith(API) and path[len(API):] in ROUTES) or self.proof_re.fullmatch(path)
        if not allowed:
            raise ValueError("非预期接口")
        body = None if form is None else urllib.parse.urlencode(form).encode()
        with self.client.open("http://" + self.target.ip + path, body, timeout=12) as r:
            data = r.read(2 ** 22 + 1)
        if len(data) > 2 ** 22:
            raise ValueError("响应过大")
        return data if raw else json.loads(data)

    def login(self, password):
        def md5(value):
            return hashlib.md5(value.encode()).hexdigest()
        oem = self.call(API + "oeminfo")
        if oem.get("model_old") != self.target.model:
            raise ValueError("登录前型号与 AC 清单不符")
        nonce = self.call(API + "getrandom")["random"]
        result = self.call(API + "sysauth", {"username": "root", "password": md5(nonce + password)})
        if str(result.get("ret")) != "1":
            raise ValueError("AP 管理登录失败（检查 JK_AP_PASSWORD）")
        overview = self.call(API + "status/overview?status=1")
        lan = overview.get("lan", {})
        if (overview.get("model_old"), overview.get("version"), lan.get("ipaddr"),
                str(lan.get("mac")).lower()) != (self.target.model, VERSION, self.target.ip, self.target.mac):
            raise ValueError("设备自报身份与 AC 清单不一致")
        return overview


def ac_targets(ac_password):
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                         urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    client.addheaders = [("User-Agent", "JIKE-rssi53-deploy/1")]

    def call(path, form=None):
        if path not in ("/api/login", "/api/apmgr"):
            raise ValueError("非预期接口")
        body = None if form is None else urllib.parse.urlencode(form).encode()
        with client.open("http://" + AC + path, body, timeout=15) as r:
            return json.loads(r.read(3_000_000))

    def md5(value):
        return hashlib.md5(value.encode()).hexdigest()
    nonce = call("/api/login")["msg"]
    if str(call("/api/login", {"loginid": "admin", "passwd": md5(md5(ac_password) + nonce)}).get("ret")) != "1":
        raise ValueError("AC 登录失败")
    rows = call("/api/apmgr", {"action": "apsearch", "numperpage": 100, "pagenum": 1}).get("aplist", [])
    out = []
    for row in rows:
        mac = str(row.get("mac", "")).lower()
        out.append(Target(ip=str(row.get("ip", "")),
                          mac=":".join(mac[i:i + 2] for i in range(0, len(mac), 2)),
                          name=str(row.get("name") or "AP-16"), model=str(row.get("model", ""))))
    return out


def guard(target):
    return f"""set -eu; umask 077
hash() {{ sha256sum "$1" | cut -d' ' -f1; }}
[ "$(cat /sys/class/net/br-lan/address)" = {target.mac} ] && [ "$(uname -r)" = 4.4.60 ] || exit 1
[ "$(hash /rom{MODULE})" = {ORIGINAL} ] || exit 1
[ "$(cat /sys/devices/soc0/serial_number)" = {target.serial} ] || exit 1
"""


def probe_script(target):
    base, owner = BASE, target.owner
    return f"""
echo --BOOT--
cat /proc/sys/kernel/random/boot_id
echo --SERIAL--
cat /sys/devices/soc0/serial_number
uname -r
echo --MODULE--
sha256sum {MODULE}
sha256sum /rom{MODULE}
md5sum /rom{MODULE}
echo --WEB--
sha256sum /tmp/lua_api/api_network.lua
sha256sum /tmp/www/template/network/wireless_general.html
echo --VAPS--
lua -e 'local c=require("uci").cursor();local v={{}};c:foreach("wireless","wifi-iface",function(s) if s.mode=="ap" and s.network=="lan" and s.hidden=="0" and s.disabled~="1" and not s.meshiface and not(s.backhaul and s.backhaul~="0") and s.wds~="1" and s.ifname==s.athname and s.ifname and s.ifname:match("^ath[01]%d?$") then v[s.ifname]=s.ssid end end);print(require("cjson.safe").encode(v))'
echo --BRIDGE--
for p in /sys/class/net/br-lan/brif/ath*; do [ -e "$p" ] && basename "$p"; done | tr '\\n' ' '; echo
echo --HW--
cat /sys/class/net/br-lan/address
df -k /overlay | tail -1 | awk '{{print $4}}'
echo --PRIOR--
if [ -e {base} ] || [ -e {HOOK} ]; then echo EXISTS; cat {base}/armed 2>/dev/null; ls {base} 2>/dev/null | tr '\\n' ' '; echo; else echo CLEAN; fi
"""


def stations_script():
    """单独一轮快速清点：Web 通道 CGI 有超时，iw dev station dump 太慢会截断输出。"""
    lines = ["set +e"]
    for name in ("ath0", "ath01", "ath1", "ath11", "ath88", "ath99", "ath12", "ath13"):
        lines.append(f'printf "%s|" {name}; iwinfo {name} assoclist 2>/dev/null | tr -s "\\n" " "')
        lines.append(f'echo "{name} rc=$?"')
    return "\n" + "\n".join(lines) + "\n"


def parse_probe(text, target):
    section, data = "", {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("--") and line.endswith("--") and len(line) > 4:
            section = line.strip("-")
            data[section] = []
        elif section:
            data[section].append(line)
    problems = []
    target.boot = (data.get("BOOT") or [""])[0]
    target.serial = (data.get("SERIAL") or [""])[0]
    kernel = (data.get("SERIAL") + ["", ""])[1]
    module = data.get("MODULE") or []
    web = data.get("WEB") or []
    hw = data.get("HW") or []
    facts = {
        "kernel": kernel,
        "module_running": module[0].split()[0] if module else "",
        "module_stock": module[1].split()[0] if len(module) > 1 else "",
        "module_stock_md5": module[2].split()[0] if len(module) > 2 else "",
        "api": web[0].split()[0] if web else "",
        "page": web[1].split()[0] if len(web) > 1 else "",
        "brlmac": hw[0].lower() if hw else "",
        "free": hw[1] if len(hw) > 1 else "0",
        "vaps": {},
        "bridge": " ".join(data.get("BRIDGE") or []),
        "prior": data.get("PRIOR") or [],
        "stations": data.get("STATIONS") or [],
        "owner": (data.get("OWNER") or [""])[0],
    }
    try:
        facts["vaps"] = json.loads((data.get("VAPS") or ["{}"])[0])
    except json.JSONDecodeError:
        problems.append("业务接口解析失败")
    target.facts = facts
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", target.boot):
        problems.append("启动标识异常")
    if not re.fullmatch(r"\d{6,12}", target.serial):
        problems.append("序列号异常")
    if kernel != "4.4.60":
        problems.append("内核不是 4.4.60")
    if facts["module_stock"] != ORIGINAL:
        problems.append("原厂 umac.ko SHA-256 与审计基线不符")
    if facts["module_stock_md5"] != ORIGINAL_MD5:
        problems.append("原厂 umac.ko MD5 与 build.lua 期望值不符")
    if facts["api"] != STOCK_API:
        problems.append("api_network.lua 已被改动")
    if facts["page"] != STOCK_PAGE:
        problems.append("wireless_general.html 已被改动")
    if facts["brlmac"] != target.mac:
        problems.append("br-lan MAC 与 AC 清单不符")
    if not facts["vaps"]:
        problems.append("未发现业务 VAP")
    active = [name for name in sorted(facts["vaps"]) if name in facts["bridge"].split()]
    if not active:
        problems.append("业务 VAP 未挂在 br-lan 上")
    target.vaps = {name: facts["vaps"][name] for name in active}
    if not facts["free"].isdigit() or int(facts["free"]) < 4096:
        problems.append("overlay 可用空间不足 4 MiB")
    if facts["prior"] and facts["prior"][0] == "EXISTS":
        facts["staged_trial"] = len(facts["prior"]) > 1 and facts["prior"][1] == "trial"
        problems.append("检测到既有部署：" + " ".join(facts["prior"][:2]))
    return problems


MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")


def parse_stations(text):
    found = []
    for line in text.splitlines():
        match = re.match(r"^(ath\d+)\|(.*?)\b\1 rc=(\d+)\s*$", line.strip())
        if not match:
            continue
        vap, body, rc = match.group(1), match.group(2), match.group(3)
        for mac in MAC_RE.findall(body):
            found.append({"vap": vap, "mac": mac.upper(), "iwinfo_rc": rc})
    return found


def render(target):
    count = len(target.vaps)

    def load(name):
        return (PILOT / name).read_text(encoding="utf-8-sig")

    def sub(text, pairs, label):
        for old, new in pairs:
            if old not in text:
                raise ValueError(f"{label} 缺少待替换片段 {old!r}")
            text = text.replace(old, new)
        return text

    guard_lua = load("rssi_kick_ap.lua")
    business_line = next(line for line in guard_lua.splitlines() if line.startswith("local business = "))
    business = "local business = {" + ", ".join(
        f"{name}={json.dumps(ssid)}" for name, ssid in sorted(target.vaps.items())) + "}"
    guard_lua = sub(guard_lua, [(business_line, business), (PILOT_MAC, target.mac),
                                ("present == 6", f"present == {count}"),
                                ("total=6 ", f"total={count} ")], "rssi_kick_ap.lua")
    guard_lua = re.sub(r"local protected = \{.*?\n\}",
                       "local protected = {\n    [\"" + target.mac + "\"] = true,\n}",
                       guard_lua, count=1, flags=re.S)
    start = sub(load("start.sh"), [(PILOT_SERIAL, target.serial), (PILOT_MAC, target.mac),
                                   (PILOT_HASH, PATCHED),
                                   ("/net/" + PILOT_VAP, "/net/" + sorted(target.vaps)[0]),
                                   (f"applied={PILOT_COUNT} total={PILOT_COUNT}",
                                    f"applied={count} total={count}")], "start.sh")
    api = sub(load("web77/api_network.lua"), [(PILOT_MAC, target.mac)], "api_network.lua")
    restore = sub(load("restore_stock.ps1"), [("198.51.101.77", target.ip), (PILOT_SERIAL, target.serial),
                                              (PILOT_MAC, target.mac), ("AX1800MI", target.model)],
                  "restore_stock.ps1")
    for name, text in (("start.sh", start), ("rssi_kick_ap.lua", guard_lua),
                       ("api", api), ("restore", restore)):
        if PILOT_MAC in text or PILOT_SERIAL in text:
            raise ValueError("渲染后仍残留试点标识：" + name)
    return {"start.sh": start, "rssi_kick_ap.lua": guard_lua, "web77/api_network.lua": api,
            "web77/rssi77.html": load("web77/rssi77.html"),
            "web77/wireless_general.fragment.html": load("web77/wireless_general.fragment.html"),
            "wifi-hook.sh": load("00-rssi77.sh")}, restore


class Install:
    def __init__(self, ap):
        self.ap = ap
        self.target = ap.target
        self.run_id = secrets.token_hex(16)
        self.archive = "/tmp/" + self.target.run + "-" + self.run_id + ".tgz"
        self.stage = BASE + "-stage-" + self.run_id

    def transport(self, action):
        try:
            self.ap.call(API + "network/sta_kick", {
                "mac": "02:00:00:00:00:00",
                "ifname": "rssi_no_iface >/dev/null 2>&1; " + action + "; #"})
        except OSError:
            # 注入命令由 CGI 异步执行，POST 读超时不影响命令在设备上跑完（实测 sleep 150 完整执行）
            pass

    def receipt(self, action, guarded=True, polls=12, interval=1.0):
        proof = "/" + self.target.run + "-proof-" + secrets.token_hex(16) + ".txt"
        path = "/tmp/www" + proof
        prefix = guard(self.target) if guarded else ""
        try:
            self.transport("umask 077; ( " + prefix + action + "\necho RSSI_AP_OK\n) >" + path + " 2>/dev/null")
            lines = []
            for _ in range(polls):
                time.sleep(interval)
                try:
                    raw = self.ap.call(proof, raw=True).decode("utf-8", "replace")
                except OSError:
                    continue
                lines = raw.strip().splitlines()
                if lines and lines[-1].rstrip().endswith("RSSI_AP_OK"):
                    tail = lines[-1].rstrip()[: -len("RSSI_AP_OK")].rstrip()
                    body = lines[:-1] + ([tail] if tail else [])
                    return "\n".join(body)
            raise ValueError("设备端未写回完成标记（输出 %d 行）：%s" % (
                len(lines), json.dumps(lines[-4:], ensure_ascii=False)[:300]))
        finally:
            try:
                self.transport("rm -f " + path)
            except OSError:
                pass

    def probe(self):
        return parse_probe(self.receipt(probe_script(self.target), guarded=False,
                                        polls=20, interval=2), self.target)

    def install(self, bundle):
        bundle = dict(bundle)
        bundle["build.lua"] = (PILOT / "全网部署/drivers/AP-9/build.lua").read_text(encoding="utf-8-sig")
        bundle["policy.conf"] = f"{ADMIT} {KICK}\n"
        bundle[self.target.owner] = self.target.mac + "\n"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, text in bundle.items():
                raw = text.encode()
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(raw), 0o600
                tar.addfile(info, io.BytesIO(raw))
        data = buf.getvalue()
        digest = hashlib.sha256(data).hexdigest()
        self.transport(f"test ! -e {self.archive}; : >{self.archive}")
        for i in range(0, len(data), 1200):
            chunk = base64.b64encode(data[i:i + 1200]).decode()
            self.transport(f"printf %s '{chunk}' | base64 -d >>{self.archive}")
        out = self.receipt(f"""
test "$(cat /proc/sys/kernel/random/boot_id)" = {self.target.boot}
for f in /tmp/{self.target.run}-*.tgz; do if [ "$f" != "{self.archive}" ]; then rm -f "$f"; fi; done
test ! -e {BASE} || exit 1
test ! -e {HOOK} || exit 1
test "$(sha256sum {self.archive} | cut -d' ' -f1)" = {digest}
for d in {BASE}-stage-*; do case "$d" in {BASE}-stage-????????????????????????????????) rm -rf "$d";; esac; done
find /tmp -maxdepth 1 -type d -name '{self.target.run}-install-lock' -mmin +15 -exec rmdir {{}} \\;
mkdir /tmp/{self.target.run}-install-lock
trap 'rmdir /tmp/{self.target.run}-install-lock; rm -f {self.archive}' EXIT
mkdir -m 700 {self.stage}
cd {self.stage}
tar xzf {self.archive}
cp /tmp/lua_api/api_network.lua api_network.stock.lua
test "$(sha256sum api_network.stock.lua | cut -d' ' -f1)" = {STOCK_API}
test "$(sha256sum /tmp/www/template/network/wireless_general.html | cut -d' ' -f1)" = {STOCK_PAGE}
sh -n start.sh
lua -e 'assert(loadfile("rssi_kick_ap.lua")); assert(loadfile("web77/api_network.lua"))'
lua build.lua
test "$(sha256sum /tmp/rssi-umac.ko | cut -d' ' -f1)" = {PATCHED}
mv /tmp/rssi-umac.ko umac.ko
printf 'trial\\n' >armed
test "$(sha256sum wifi-hook.sh | cut -d' ' -f1)" = {HOOK_SHA}
mv {self.stage} {BASE}
if ! (cp {BASE}/wifi-hook.sh {HOOK}.{self.run_id} && chmod 644 {HOOK}.{self.run_id} \\
       && mv {HOOK}.{self.run_id} {HOOK}); then
    rm -f {BASE}/armed; exit 1
fi
sync
echo STAGED_AND_ARMED
""", polls=90, interval=5)
        return len(data), digest, out

    def resume(self):
        """客户端超时打断了上一次安装回执，但设备端脚本会继续跑完：
        逐文件校验暂存内容完整后，跳过上传与打补丁，直接进入重启核验。"""
        out = self.receipt(f"""
test "$(cat /proc/sys/kernel/random/boot_id)" = {self.target.boot}
test "$(cat {BASE}/armed)" = trial
test "$(sha256sum {BASE}/umac.ko | cut -d' ' -f1)" = {PATCHED}
test "$(sha256sum {BASE}/wifi-hook.sh | cut -d' ' -f1)" = {HOOK_SHA}
test "$(sha256sum {HOOK} | cut -d' ' -f1)" = {HOOK_SHA}
test "$(cat {BASE}/{self.target.owner})" = {self.target.mac}
test "$(cat {BASE}/policy.conf)" = "{ADMIT} {KICK}"
for f in start.sh rssi_kick_ap.lua build.lua api_network.stock.lua; do test -f {BASE}/$f || exit 1; done
for f in api_network.lua rssi77.html wireless_general.fragment.html; do test -f {BASE}/web77/$f || exit 1; done
echo RESUME_OK
""")
        return "RESUME_OK" in out

    def clean_stale(self):
        """上一轮试装未通过健康检查后留下的暂存目录：
        确认未启用（无 armed）、当前运行的是原厂驱动、且开机绑定标记已消失，才允许清理。"""
        out = self.receipt(f"""
test ! -e {BASE}/armed
test "$(sha256sum {MODULE} | cut -d' ' -f1)" = {ORIGINAL}
test ! -e /tmp/rssi77-bound
rm -rf {BASE}
rm -f {HOOK}
echo CLEANED
""")
        return "CLEANED" in out

    def reboot(self):
        self.receipt(f"""
test "$(cat {BASE}/armed)" = trial
(sleep 3; /sbin/reboot) </dev/null >/dev/null 2>&1 &
echo REBOOT_SCHEDULED
""")

    def verify(self):
        status = self.ap.call(API + "network/wireless_generalview?rssi_policy=1")
        count = len(self.target.vaps)
        if (status.get("status"), status.get("applied"), status.get("total"),
                status.get("admit"), status.get("kick")) != ("running", count, count, ADMIT, KICK):
            print("  面板：" + json.dumps({k: status.get(k) for k in
                  ("ret", "status", "applied", "total", "admit", "kick")}, ensure_ascii=False), flush=True)
            return False
        listed = " ".join(sorted(self.target.vaps))
        out = self.receipt(f"""
test -f /tmp/rssi77-healthy
test "$(cat /proc/sys/kernel/random/boot_id)" != {self.target.boot}
test "$(cat {BASE}/booting)" = trial && test ! -e {BASE}/armed || exit 1
test "$(sha256sum {MODULE} | cut -d' ' -f1)" = {PATCHED}
for i in {listed}; do echo BIZ_$i; cfg80211tool $i g_min_asoc_rssi; done
for i in $(ls /sys/class/net | grep -E '^ath'); do case ' {listed} ' in *" $i "*) ;; *) echo INFRA_$i; cfg80211tool $i g_min_asoc_rssi;; esac; done
""")
        pairs = dict(re.findall(r"(?m)^(ath\d+)\s+g_min_asoc_rssi:\s*(-?\d+)\s*$", out))
        if not all(pairs.get(name) == str(ADMIT) for name in self.target.vaps):
            print("  读回：" + json.dumps(pairs, ensure_ascii=False), flush=True)
            return False
        infra = re.findall(r"(?m)^INFRA_(ath\d+)$", out)
        if not all(pairs.get(name) == "-90" for name in infra):
            print("  非业务接口异常：" + json.dumps({n: pairs.get(n) for n in infra}, ensure_ascii=False), flush=True)
            return False
        return True

    def commit(self):
        self.receipt(f"""
test -f /tmp/rssi77-healthy
test "$(cat {BASE}/booting)" = trial && test ! -e {BASE}/armed || exit 1
test "$(sha256sum {MODULE} | cut -d' ' -f1)" = {PATCHED}
printf 'enabled\\n' >{BASE}/armed.next
mv {BASE}/armed.next {BASE}/booting
mv {BASE}/booting {BASE}/armed
sync
""")
        return self.receipt(f"""
test "$(cat {BASE}/armed)" = enabled
test ! -e {BASE}/booting
test "$(sha256sum {MODULE} | cut -d' ' -f1)" = {PATCHED}
echo COMMITTED
""") == "COMMITTED"

    def stock_again(self):
        return self.receipt(f"""
test "$(cat /proc/sys/kernel/random/boot_id)" != {self.target.boot}
test -f /tmp/bootok && test -d /sys/module/umac && test ! -e /tmp/rssi77-bound || exit 1
test "$(sha256sum {MODULE} | cut -d' ' -f1)" = {ORIGINAL}
if [ -e {BASE}/armed ]; then
    test "$(cat {BASE}/armed)" = trial
    rm {BASE}/armed
    sync
fi
echo STOCK
""") == "STOCK"


def backup(ap, restore_script, target):
    raw = ap.call(API + "system/cfbackup", raw=True)
    match = re.fullmatch(rb"<config_str>([^<]+)</config_str>", raw.strip())
    if not match:
        raise ValueError("配置备份为空")
    settings = zlib.decompressobj().decompress(base64.b64decode(b"".join(match[1].split()), validate=True))
    if "myap" not in json.loads(settings):
        raise ValueError("配置备份格式无效")
    label = re.sub(r"[^\w.\-]+", "_", target.name)[:24] or "unnamed"
    directory = PILOT.parents[1] / "vault/backups/jike-fleet-5" / (target.ip + "-" + label) / (
        time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3))
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "原配置.cf").write_bytes(raw)
    (directory / ("恢复-" + target.ip + ".ps1")).write_text(restore_script, encoding="utf-8-sig")
    (directory / "部署前清点.json").write_text(json.dumps({
        "ip": target.ip, "name": target.name, "model": target.model, "mac": target.mac,
        "serial": target.serial, "version": VERSION, "vaps": target.vaps,
        "policy": [ADMIT, KICK], "stock_module": ORIGINAL, "patched_module": PATCHED,
        "stations_before": target.facts.get("stations_before", [])}, ensure_ascii=False, indent=2), encoding="utf-8")
    return directory


def deploy(target, ap_password, ac_rows=None):
    ap = Ap(target)
    ap.login(ap_password)
    task = Install(ap)
    problems = task.probe()
    staged = False
    if problems and target.facts.get("staged_trial"):
        if task.resume():
            print("  检测到上次安装已在设备端完成暂存（本机客户端超时未收到回执），"
                  "全部文件校验通过，跳过上传与打补丁", flush=True)
            problems, staged = [], True
    if problems and all(p.startswith("检测到既有部署") for p in problems):
        if task.clean_stale():
            print("  已清理上一轮回滚遗留的暂存目录与启动钩子，重新部署", flush=True)
            target.facts["prior"] = []
            problems = []
    if problems:
        return "跳过：" + "；".join(problems), "SKIP"
    target.facts["stations_before"] = ac_rows or []
    print("  身份 OK：serial=%s 业务接口=%s AC 侧在线终端=%d" % (
        target.serial, ",".join(sorted(target.vaps)), len(target.facts["stations_before"])), flush=True)
    for row in target.facts["stations_before"]:
        print("    %s %-22s %-14s %-10s %-6s signal=%s" % (
            row["mac"], str(row["hostname"])[:22], row["ip"], row["ssid"], row["radio"], row["signal"]),
          flush=True)
    bundle, restore_script = render(target)
    directory = backup(ap, restore_script, target)
    print("  backups：" + str(directory), flush=True)
    if not staged:
        size, digest, out = task.install(bundle)
        if "STAGED_AND_ARMED" not in out:
            return "安装回执异常：" + out[-200:], "FAIL"
        print(f"  安装包 {size} 字节 SHA-256 {digest}；补丁模块已在设备端生成并通过指纹校验", flush=True)
    task.reboot()
    print("  已安排重启，开始核验…", flush=True)
    start = time.monotonic()
    while time.monotonic() - start < 420:
        time.sleep(5)
        try:
            ap.login(ap_password)
        except (OSError, ValueError, KeyError):
            continue
        try:
            if task.verify():
                if task.commit():
                    print("  完成：业务接口全部读回 " + str(ADMIT) + "，策略已持久启用", flush=True)
                    return "OK", "OK"
        except (OSError, ValueError, KeyError):
            pass
        try:
            if task.stock_again():
                return "试装未通过健康检查，已自动回落原厂驱动（数据保留在 /etc/gecoos/rssi77）", "ROLLED_BACK"
        except (OSError, ValueError, KeyError):
            pass
    return "超时未确认，需人工复核（开机看门狗会自动回落原厂）", "TIMEOUT"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--probe-all", action="store_true")
    group.add_argument("--probe", metavar="IP")
    group.add_argument("--apply", metavar="IP")
    group.add_argument("--apply-eligible", action="store_true")
    args = parser.parse_args()

    ap_password = os.environ.get("JK_AP_PASSWORD")
    ac_password = os.environ.get("JK_AC_PASSWORD") or ap_password
    if not ap_password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    targets = {}
    for row in ac_targets(ac_password):
        targets[row.ip] = row
    ac = Ac()
    ac.login(ac_password)
    ac_records = normalize(*collect(ac))
    if args.probe_all or args.apply_eligible:
        selected = sorted(targets, key=lambda ip: [int(x) for x in ip.split(".")])
    else:
        selected = [args.probe or args.apply]

    results = {}
    for ip in selected:
        target = targets.get(ip)
        if target is None:
            print(ip + " → AC 清单里没有这台", flush=True)
            continue
        ac_rows = [r for r in ac_records if r["ap_mac"] == target.mac.replace(":", "")]
        print("\n### %s  %s  %s" % (ip, target.name, target.model), flush=True)
        if args.probe_all or args.probe:
            probe = Target(ip=target.ip, mac=target.mac, name=target.name, model=target.model)
            ap = Ap(probe)
            try:
                ap.login(ap_password)
                problems = Install(ap).probe()
                facts = probe.facts
                probe.facts["stations"] = ac_rows
                print("  型号 %s 固件 %s 序列号 %s 内核 %s" % (
                    target.model, VERSION, probe.serial, facts["kernel"]))
                print("  原厂驱动 sha256 %s… md5 %s…" % (
                    facts["module_stock"][:16], facts["module_stock_md5"][:8]))
                print("  网页资产 api %s… page %s…" % (facts["api"][:12], facts["page"][:12]))
                print("  业务接口 " + json.dumps(facts["vaps"], ensure_ascii=False))
                print("  AC 侧在线终端 " + str(len(ac_rows)) + " " + json.dumps(
                      [[r["mac"], r["hostname"], r["ip"], r["ssid"], r["radio"], r["signal"]]
                       for r in ac_rows], ensure_ascii=False))
                print("  结论：" + ("可部署（与审计基线一致）" if not problems else "；".join(problems)),
                      flush=True)
                results[ip] = "可部署" if not problems else "；".join(problems)
            except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
                print("  探测失败：" + str(exc), flush=True)
                results[ip] = "探测失败：" + str(exc)
        else:
            verdict, code = deploy(target, ap_password, ac_rows)
            results[ip] = verdict
            print("  结果：" + verdict, flush=True)
            if code == "OK" and args.apply_eligible:
                time.sleep(20)

    print("\n=== 汇总 ===", flush=True)
    for ip in sorted(results, key=lambda ip: [int(x) for x in ip.split(".")]):
        print("%-16s %s" % (ip, results[ip]), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print("停止：" + str(exc), file=sys.stderr)
        sys.exit(1)
