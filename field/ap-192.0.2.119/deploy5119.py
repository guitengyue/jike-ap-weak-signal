"""为 192.0.2.119（AX1800MI，devname AP-12）部署弱信号接入与剔除功能。

由 弱信号控制/全网部署/retrofit-ap-198.51.101.67.py 逐段改写，保持同一套安全约束：

* 传输通道固定为原厂 network/sta_kick 的 ifname 参数，命令集合写死在脚本里，不接受任何外部输入；
* 每条设备端命令前置 GUARD： br-lan MAC、内核版本、/rom 原厂模块 SHA-256 三重身份校验；
* 每条写操作后用 /tmp/www 下一次性证明文件回读，读完即删；
* 试装用 armed=trial + 启动看门狗，未通过健康检查会在下次启动回到原厂驱动；
* 只装到 /etc/gecoos/rssi77，不改动原厂固件分区。

与 AP-1 版本的差异（本机实测后确定）：目标 IP/序列号/MAC 换成本机；业务接口 4 个
（ath0/ath01/ath1/ath11，ath88 mesh 与 ath99 SOS 保留原厂 -90）；不设豁免 MAC；
无 AC 侧复核（本机由 192.0.2.104 云 AC 管理，现场无该 AC 口令），改为逐 VAP 读回 + 面板状态复核。

密码取自环境变量 JK_AP_PASSWORD。
"""
import argparse
import base64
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

HERE = Path(__file__).resolve().parent
PILOT = HERE.parent
TARGET = "192.0.2.119"
MAC, MODEL, VERSION, SERIAL = "02:00:00:00:00:0d", "AX1800MI", "7.1_2022032400", "900000002"
PATCHED = "a1434c78ca3a2565c8dcc2e51f5f03fa815169af8b5e8f02b147c959b2f87049"
ORIGINAL = "54171772269e778d3133174dcb6e5d677539e501a1cef2c975ca6a61fbda2319"
STOCK_API = "2e63747b5e4b3f3e64e6e8349a5c0fb7a8c2b1aaae1a8c3f68faa370be068770"
STOCK_PAGE = "81db685214b8d5f7ef876153e49ffa548759b66407b5edb2cc65b436fd8084d1"
HOOK_SHA = "713696a1ed5a71c89bc9b055a4d638fd471c308440579d797388bfc3e546c287"
PILOT_HASH = "9b126bc12aa8c3c56dc2d4c227158ae3aa84a994515aa81c64f88969fb801db0"
PILOT_SERIAL, PILOT_MAC, PILOT_VAP, PILOT_VAP_COUNT = "900000001", "02:00:00:00:00:01", "ath12", 6
API = "/cgi-bin/api/admin/"
BASE = "/etc/gecoos/rssi77"
MODULE = "/lib/modules/4.4.60/umac.ko"
HOOK = "/lib/wifi/00-rssi77.sh"
OWNER = "owner5119"
RUN = "rssi5119"
ROUTES = {"oeminfo", "getrandom", "sysauth", "status/overview?status=1", "network/sta_kick",
          "system/cfbackup", "system/reboot", "network/wireless_generalview?rssi_policy=1"}
PROOF_RE = re.compile(r"/" + RUN + r"-proof-[a-f0-9]{32}\.txt")
EXPECTED_VAPS = {"ath0": "ssid-1", "ath01": "ssid-1-5g", "ath1": "ssid-1", "ath11": "ssid-2"}
INFRA_VAPS = ("ath88", "ath99")
ADMIT, KICK = -75, -82


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("目标设备意外重定向")


class Unit:
    def __init__(self, host):
        if host != TARGET:
            raise ValueError("目标地址错误")
        self.host = host
        self.client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.client.addheaders = [("User-Agent", "JIKE-rssi5119-deploy/1")]

    def call(self, path, form=None, raw=False):
        allowed = (path.startswith(API) and path[len(API):] in ROUTES) or PROOF_RE.fullmatch(path)
        if not allowed:
            raise ValueError("非预期接口")
        body = None if form is None else urllib.parse.urlencode(form).encode()
        with self.client.open("http://" + self.host + path, body, timeout=8) as r:
            data = r.read(2 ** 22 + 1)
        if len(data) > 2 ** 22:
            raise ValueError("响应过大")
        return data if raw else json.loads(data)

    def login(self, password):
        def md5(value):
            return hashlib.md5(value.encode()).hexdigest()
        oem = self.call(API + "oeminfo")
        if oem.get("model_old") != MODEL:
            raise ValueError("登录前机型核对失败")
        nonce = self.call(API + "getrandom")["random"]
        result = self.call(API + "sysauth", {"username": "root", "password": md5(nonce + password)})
        if str(result.get("ret")) != "1":
            raise ValueError("管理登录失败")
        overview = self.call(API + "status/overview?status=1")
        lan = overview.get("lan", {})
        if (overview.get("model_old"), overview.get("version"), lan.get("ipaddr"),
                str(lan.get("mac")).lower()) != (MODEL, VERSION, TARGET, MAC):
            raise ValueError("AP 身份核对失败")


GUARD = f"""set -eu; umask 077
hash() {{ sha256sum "$1" | cut -d' ' -f1; }}
[ "$(cat /sys/class/net/br-lan/address)" = {MAC} ] && [ "$(uname -r)" = 4.4.60 ] || exit 1
[ "$(hash /rom{MODULE})" = {ORIGINAL} ] || exit 1
[ "$(cat /sys/devices/soc0/serial_number)" = {SERIAL} ] || exit 1
"""

PRIOR = f"""
prior=CLEAN
if [ -e {BASE} ] || [ -L {BASE} ] || [ -e {HOOK} ] || [ -L {HOOK} ]; then
    prior=UNKNOWN
    if [ -d {BASE} ] && [ ! -L {BASE} ] && [ "$(cat {BASE}/{OWNER} 2>/dev/null)" = {MAC} ] &&
       [ "$(hash {MODULE})" = {ORIGINAL} ] && [ ! -f /tmp/rssi77-bound ] &&
       [ ! -e {BASE}/armed ] && [ ! -L {HOOK} ] &&
       {{ [ ! -e {HOOK} ] || [ "$(hash {HOOK})" = {HOOK_SHA} ]; }}; then prior=RETRY; fi
fi
"""

INSPECT = PRIOR + f"""
cat /sys/devices/soc0/serial_number
cat /proc/sys/kernel/random/boot_id
hash {MODULE}
hash /tmp/lua_api/api_network.lua
hash /tmp/www/template/network/wireless_general.html
lua -e 'local c=require("uci").cursor();local v={{}};c:foreach("wireless","wifi-iface",function(s) if s.mode=="ap" and s.network=="lan" and s.hidden=="0" and s.disabled~="1" and not s.meshiface and not(s.backhaul and s.backhaul~="0") and s.wds~="1" and s.ifname==s.athname and s.ifname and s.ifname:match("^ath[01]%d?$") then v[s.ifname]=s.ssid end end);print(require("cjson.safe").encode(v))'
for p in /sys/class/net/br-lan/brif/ath*; do [ -e "$p" ] && basename "$p"; done | tr '\\n' ' '; echo
df -k /overlay | tail -1 | awk '{{print $4}}'
echo "$prior"
"""


def facts(text):
    serial, boot, driver, api, page, vaps, bridge, free, installation = text.strip().splitlines()
    if serial != SERIAL:
        raise ValueError("设备序列号与预期不符")
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", boot):
        raise ValueError("启动标识异常")
    if (driver, api, page) != (ORIGINAL, STOCK_API, STOCK_PAGE):
        raise ValueError("已有改动或原厂文件不匹配，停止以保留现状")
    if installation not in ("CLEAN", "RETRY"):
        raise ValueError("检测到未预期的既有部署，停止")
    if not free.isdecimal() or int(free) < 4096:
        raise ValueError("overlay 可写空间不足 4 MiB")
    discovered = json.loads(vaps)
    if discovered != EXPECTED_VAPS:
        raise ValueError("业务接口与侦察结果不符：" + json.dumps(discovered, ensure_ascii=False))
    active = sorted(name for name in discovered if name in bridge.split())
    if active != sorted(EXPECTED_VAPS):
        raise ValueError("业务接口未全部挂在 br-lan 上")
    return boot, active


def substitute(source, pairs):
    for old, new in pairs:
        if old not in source:
            raise ValueError(f"试点模板缺少待替换片段 {old!r}")
        source = source.replace(old, new)
    return source


def render(patched_hash):
    """把试点（.77）文件按本机身份渲染；与 render_ax7.py 同构，差异：4 个业务接口、无豁免 MAC。"""
    def load(name):
        return (PILOT / name).read_text(encoding="utf-8-sig")

    count = len(EXPECTED_VAPS)
    guard = load("rssi_kick_ap.lua")
    business = "local business = {" + ", ".join(
        f"{name}={json.dumps(SSID)}" for name, SSID in sorted(EXPECTED_VAPS.items())) + "}"
    original_map = next(line for line in guard.splitlines() if line.startswith("local business = "))
    guard = substitute(guard, [(original_map, business), (PILOT_MAC, MAC),
                               ("present == 6", f"present == {count}"),
                               ("total=6 ", f"total={count} ")])
    guard = re.sub(r"local protected = \{.*?\n\}",
                   "local protected = {\n    [\"" + MAC + "\"] = true,\n}", guard, count=1, flags=re.S)
    start = substitute(load("start.sh"), [(PILOT_SERIAL, SERIAL), (PILOT_MAC, MAC),
                                          (PILOT_HASH, patched_hash),
                                          ("/net/" + PILOT_VAP, "/net/" + sorted(EXPECTED_VAPS)[0]),
                                          (f"applied={PILOT_VAP_COUNT} total={PILOT_VAP_COUNT}",
                                           f"applied={count} total={count}")])
    api = substitute(load("web77/api_network.lua"), [(PILOT_MAC, MAC)])
    restore = substitute(load("restore_stock.ps1"), [("198.51.101.77", TARGET), (PILOT_SERIAL, SERIAL),
                                                     (PILOT_MAC, MAC)])
    for name, text in (("start.sh", start), ("rssi_kick_ap.lua", guard), ("api", api), ("restore", restore)):
        if PILOT_MAC in text or PILOT_SERIAL in text:
            raise ValueError("渲染后仍残留试点标识：" + name)
    return {
        "start.sh": start, "rssi_kick_ap.lua": guard, "web77/api_network.lua": api,
        "web77/rssi77.html": load("web77/rssi77.html"),
        "web77/wireless_general.fragment.html": load("web77/wireless_general.fragment.html"),
        "wifi-hook.sh": load("00-rssi77.sh"),
    }, restore


class Installation:
    def __init__(self, ap):
        self.ap = ap
        self.run_id = secrets.token_hex(16)
        self.archive = "/tmp/" + RUN + "-" + self.run_id + ".tgz"
        self.stage = BASE + "-stage-" + self.run_id
        self.boot = ""
        self.vaps = []
        self.digest = ""

    def _transport(self, action):
        # 原厂固件没有 root 文件管理接口；固定命令与固定路径，不接受任何外部参数。
        self.ap.call(API + "network/sta_kick", {
            "mac": "02:00:00:00:00:00",
            "ifname": "rssi_no_iface >/dev/null 2>&1; " + action + "; #"})

    def _receipt(self, action):
        proof = "/" + RUN + "-proof-" + secrets.token_hex(16) + ".txt"
        path = "/tmp/www" + proof
        try:
            self._transport("umask 077; ( " + GUARD + action + "\necho RSSI5119_OK\n) >" + path + " 2>/dev/null")
            result = self.ap.call(proof, raw=True).decode("utf-8", "replace").strip().splitlines()
            if not result or result[-1] != "RSSI5119_OK":
                raise ValueError("设备身份或执行校验未通过")
            return "\n".join(result[:-1])
        finally:
            try:
                self._transport("rm -f " + path)
            except (OSError, ValueError):
                pass

    def inspect(self):
        return facts(self._receipt(INSPECT))

    def install(self, bundle):
        bundle["build.lua"] = (PILOT / "全网部署/drivers/AP-9/build.lua").read_text(encoding="utf-8-sig")
        bundle["policy.conf"] = f"{ADMIT} {KICK}\n"
        bundle[OWNER] = MAC + "\n"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, text in bundle.items():
                raw = text.encode()
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                info.mode = 0o600
                tar.addfile(info, io.BytesIO(raw))
        data = buf.getvalue()
        self.digest = hashlib.sha256(data).hexdigest()
        print("安装包 %d 字节，SHA-256 %s" % (len(data), self.digest), flush=True)
        self._receipt(f"test ! -e {self.archive}; : >{self.archive}")
        for i in range(0, len(data), 1200):
            arg = base64.b64encode(data[i:i + 1200]).decode()
            self._transport(f"printf %s '{arg}' | base64 -d >>{self.archive}")
        self._receipt(f"""
test "$(cat /proc/sys/kernel/random/boot_id)" = {self.boot}
{PRIOR}
[ "$prior" != UNKNOWN ] || exit 1
test "$(hash {self.archive})" = {self.digest}
mkdir /tmp/{RUN}-install-lock
trap 'rmdir /tmp/{RUN}-install-lock; rm -f {self.archive}' EXIT
mkdir -m 700 {self.stage}
cd {self.stage}
tar xzf {self.archive}
cp /tmp/lua_api/api_network.lua api_network.stock.lua
test "$(hash api_network.stock.lua)" = {STOCK_API}
test "$(hash /tmp/www/template/network/wireless_general.html)" = {STOCK_PAGE}
sh -n start.sh
lua -e 'assert(loadfile("rssi_kick_ap.lua")); assert(loadfile("web77/api_network.lua"))'
lua build.lua
test "$(hash /tmp/rssi-umac.ko)" = {PATCHED}
mv /tmp/rssi-umac.ko umac.ko
test "$(hash umac.ko)" = {PATCHED}
printf 'trial\\n' >armed
test "$(hash wifi-hook.sh)" = {HOOK_SHA}
{PRIOR}
if [ "$prior" = RETRY ]; then
    test ! -e {self.stage}-previous
    [ ! -e {HOOK} ] || rm {HOOK}
    mv {BASE} {self.stage}-previous
fi
test ! -e {BASE} && test ! -e {HOOK} || exit 1
mv {self.stage} {BASE}
if ! (cp {BASE}/wifi-hook.sh {HOOK}.{self.run_id} && chmod 644 {HOOK}.{self.run_id} && mv {HOOK}.{self.run_id} {HOOK}); then
    rm -f {BASE}/armed; exit 1
fi
sync
echo STAGED_AND_ARMED
""")

    def reboot(self):
        self._receipt(f"""
test "$(cat {BASE}/armed)" = trial
printf 'rebooting\\n' >{BASE}/.reboot-notice
sync
(sleep 3; /sbin/reboot) </dev/null >/dev/null 2>&1 &
echo REBOOT_SCHEDULED
""")

    def verify(self):
        status = self.ap.call(API + "network/wireless_generalview?rssi_policy=1")
        expected = ("running", len(self.vaps), len(self.vaps), ADMIT, KICK)
        if (status.get("status"), status.get("applied"), status.get("total"),
                status.get("admit"), status.get("kick")) != expected:
            print("  面板状态：" + json.dumps({k: status.get(k) for k in
                  ("ret", "status", "applied", "total", "admit", "kick")}, ensure_ascii=False), flush=True)
            return False
        commands = "\n".join("cfg80211tool " + name + " g_min_asoc_rssi" for name in self.vaps)
        out = self._receipt(f"""
test -f /tmp/rssi77-healthy
test "$(cat /proc/sys/kernel/random/boot_id)" != {self.boot}
test "$(cat {BASE}/booting)" = trial && test ! -e {BASE}/armed || exit 1
test "$(hash {MODULE})" = {PATCHED}
{commands}
for i in {" ".join(INFRA_VAPS)}; do if [ -d /sys/class/net/$i ]; then echo INFRA_$i; cfg80211tool "$i" g_min_asoc_rssi; fi; done
""")
        pairs = dict(re.findall(r"(?m)^(ath\d+)\s+g_min_asoc_rssi:\s*(-\d+)\s*$", out))
        if not all(pairs.get(name) == str(ADMIT) for name in self.vaps):
            print("  接口读回：" + json.dumps(pairs), flush=True)
            return False
        infra = re.findall(r"(?m)^INFRA_(ath\d+)$", out)
        return all(pairs.get(name) == "-90" for name in infra)

    def commit(self):
        self._receipt(f"""
test -f /tmp/rssi77-healthy
test "$(cat {BASE}/booting)" = trial && test ! -e {BASE}/armed || exit 1
test "$(hash {MODULE})" = {PATCHED}
printf 'enabled\\n' >{BASE}/armed.next
mv {BASE}/armed.next {BASE}/booting
mv {BASE}/booting {BASE}/armed
rm -f {BASE}/.reboot-notice
sync
""")

    def confirmed(self):
        return self._receipt(f"""
test "$(cat {BASE}/armed)" = enabled; test ! -e {BASE}/booting;
test "$(hash {MODULE})" = {PATCHED}; echo COMMITTED
""") == "COMMITTED"

    def stock_again(self):
        return self._receipt(f"""
test "$(cat /proc/sys/kernel/random/boot_id)" != {self.boot}
test -f /tmp/bootok && test -d /sys/module/umac && test ! -e /tmp/rssi77-bound || exit 1
test "$(hash {MODULE})" = {ORIGINAL}
test "$(cat {BASE}/{OWNER})" = {MAC}
if [ -e {BASE}/armed ]; then
    test "$(cat {BASE}/armed)" = trial
    rm {BASE}/armed
    sync
fi
echo STOCK
""") == "STOCK"


def backup(ap, restore_script):
    raw = ap.call(API + "system/cfbackup", raw=True)
    match = re.fullmatch(rb"<config_str>([^<]+)</config_str>", raw.strip())
    if not match:
        raise ValueError("配置备份为空")
    decoder = zlib.decompressobj()
    settings = decoder.decompress(base64.b64decode(b"".join(match[1].split()), validate=True), 4 * 1024 * 1024)
    if not decoder.eof or "myap" not in json.loads(settings):
        raise ValueError("配置备份格式无效")
    directory = PILOT.parents[1] / "./backups/jike-ap-12" / (
        time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3))
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "原配置.cf").write_bytes(raw)
    (directory / ("恢复-" + TARGET + ".ps1")).write_text(restore_script, encoding="utf-8-sig")
    (directory / "部署前清点.json").write_text(json.dumps({
        "ip": TARGET, "model": MODEL, "version": VERSION, "mac": MAC, "serial": SERIAL,
        "vaps": EXPECTED_VAPS, "infra": list(INFRA_VAPS), "stock_module": ORIGINAL,
        "policy": [ADMIT, KICK], "patched_module": PATCHED}, ensure_ascii=False, indent=2), encoding="utf-8")
    return directory


def monitor(ap, task, password):
    start = time.monotonic()
    committed = False
    while time.monotonic() - start < 420:
        time.sleep(5)
        try:
            ap.login(password)
        except (OSError, ValueError, KeyError):
            continue
        if committed:
            try:
                if task.confirmed():
                    return
            except (OSError, ValueError, KeyError):
                pass
        try:
            if task.stock_again():
                raise RuntimeError("设备已回到原厂驱动（试装未通过健康检查），请按备份目录内的恢复脚本复核。")
        except (OSError, ValueError, KeyError) as exc:
            if isinstance(exc, RuntimeError):
                raise
        try:
            if task.verify():
                committed = True
                task.commit()
                if task.confirmed():
                    return
        except (OSError, ValueError, KeyError):
            pass
    raise RuntimeError("超时：未能确认试装结果。设备会在看门狗到期后自动回到原厂驱动。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", action="store_true", help="只读检查（默认）")
    action.add_argument("--apply", action="store_true", help="备份、安装、重启并核验")
    args = parser.parse_args()

    password = os.environ.get("JK_AP_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    ap = Unit(TARGET)
    ap.login(password)
    print("身份核对通过：AX1800MI 7.1_2022032400 @ " + TARGET, flush=True)
    task = Installation(ap)
    task.boot, task.vaps = task.inspect()
    bundle, restore_script = render(PATCHED)
    print("业务接口：" + "、".join(task.vaps) + "（infra 保持原厂 -90：" + "、".join(INFRA_VAPS) + "）", flush=True)
    print("门槛：接入 " + str(ADMIT) + " dBm，剔除 " + str(KICK) + " dBm，无豁免 MAC", flush=True)
    if not args.apply:
        print("只读检查完成，未改动设备。", flush=True)
        return

    directory = backup(ap, restore_script)
    print("配置备份与恢复脚本：" + str(directory), flush=True)
    boot, vaps = task.inspect()
    if boot != task.boot or vaps != task.vaps:
        raise ValueError("备份期间设备状态发生变化，请重新检查")
    task.install(bundle)
    print("设备端已生成补丁模块并通过 SHA-256 校验，试装标志 trial 已置位。", flush=True)
    task.reboot()
    print("已安排重启，开始核验。", flush=True)
    monitor(ap, task, password)
    print("完成：重启后 4 个业务接口读回 -75、mesh/SOS 保持 -90、补丁模块指纹一致，策略已持久启用。", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError, zlib.error) as exc:
        print("停止：" + str(exc), file=sys.stderr)
        sys.exit(1)
