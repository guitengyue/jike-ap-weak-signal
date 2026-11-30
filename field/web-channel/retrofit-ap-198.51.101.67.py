"""为 AP-1（198.51.101.67）补装弱信号策略。Python 3.9+，只使用标准库。

默认或 --check 只检查身份、原厂文件和活动接口；--apply 会先备份配置，
再试装、重启并在逐接口及 AC 验证通过后提交。不要中断试运行及回退检查。
"""
import argparse
import base64
import getpass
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

import render_ax7 as ax

HERE = Path(__file__).resolve().parent
AC, AP = "198.51.100.3", "198.51.101.67"
MAC, MODEL, VERSION = "02:00:00:00:00:07", "AX1800MI", "7.1_2022032400"
PATCHED = "a1434c78ca3a2565c8dcc2e51f5f03fa815169af8b5e8f02b147c959b2f87049"
API = "/cgi-bin/api/admin/"
BASE = "/etc/gecoos/rssi77"
MODULE = "/lib/modules/4.4.60/umac.ko"
HOOK = "/lib/wifi/00-rssi77.sh"
HOOK_SHA = "713696a1ed5a71c89bc9b055a4d638fd471c308440579d797388bfc3e546c287"
ROUTES = {"oeminfo", "getrandom", "sysauth", "status/overview?status=1", "network/sta_kick",
          "system/cfbackup", "network/wireless_generalview?rssi_policy=1"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("目标设备意外重定向")


class Unit:
    def __init__(self, host):
        if host not in (AP, AC):
            raise ValueError("目标地址错误")
        self.host = host
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.client.addheaders = [("User-Agent", "JIKE-boyAP-17-reinstall/1")]

    def call(self, path, form=None, raw=False):
        if self.host == AC:
            allowed = path in ("/api/login", "/api/apmgr")
        else:
            allowed = path.startswith(API) and path[len(API):] in ROUTES
            allowed = allowed or re.fullmatch(r"/rssi67-proof-[a-f0-9]{32}\.txt", path)
        if not allowed:
            raise ValueError("非预期接口")
        body = None if form is None else urllib.parse.urlencode(form).encode()
        with self.client.open("http://"+self.host+path, body, timeout=5) as r:
            data = r.read(2**22+1)
        if len(data) > 2**22:
            raise ValueError("响应过大")
        return data if raw else json.loads(data)

    def login(self, password):
        def md5(value): return hashlib.md5(value.encode()).hexdigest()
        if self.host == AC:
            nonce = self.call("/api/login")["msg"]
            result = self.call("/api/login", {"loginid":"admin", "passwd":md5(md5(password)+nonce)})
        else:
            if self.call(API+"oeminfo").get("model_old") != MODEL:
                raise ValueError("登录前机型核对失败")
            nonce = self.call(API+"getrandom")["random"]
            result = self.call(API+"sysauth", {"username":"root", "password":md5(nonce+password)})
        if str(result.get("ret")) != "1":
            raise ValueError("管理登录失败")
        if self.host == AP:
            d = self.call(API+"status/overview?status=1")
            lan = d.get("lan", {})
            if (d.get("model_old"), d.get("version"), lan.get("ipaddr"), str(lan.get("mac")).lower()) != (MODEL,VERSION,AP,MAC):
                raise ValueError("AP 身份核对失败")


def online(ac):
    rows = ac.call("/api/apmgr", {"action":"apsearch","numperpage":100,"pagenum":1})["aplist"]
    match = [r for r in rows if r.get("ip")==AP or r.get("mac","").replace(":","").lower()==MAC.replace(":","")]
    if len(match)!=1:
        raise ValueError("AC 中未找到唯一匹配的目标")
    row = match[0]
    if (row["ip"],row["mac"].replace(":","").lower(),row["model"],row["version"]) != (AP,MAC.replace(":",""),MODEL,VERSION):
        raise ValueError("AC 中的地址、MAC、机型或版本不符")
    return row["online"] == "yes"


# Maintenance operations are fixed, not a command-line shell. Match AP hardware on every stage.
GUARD = f"""set -eu; umask 077
hash() {{ sha256sum "$1" | cut -d' ' -f1; }}
[ "$(cat /sys/class/net/br-lan/address)" = {MAC} ] && [ "$(uname -r)" = 4.4.60 ] || exit 1
[ "$(hash /rom{MODULE})" = {ax.ORIGINAL} ] || exit 1
"""
PRIOR = f"""
prior=CLEAN
if [ -e {BASE} ] || [ -L {BASE} ] || [ -e {HOOK} ] || [ -L {HOOK} ]; then
    prior=UNKNOWN
    if [ -d {BASE} ] && [ ! -L {BASE} ] && [ "$(cat {BASE}/owner67 2>/dev/null)" = {MAC} ] &&
       [ "$(hash {MODULE})" = {ax.ORIGINAL} ] && [ ! -f /tmp/rssi77-bound ] &&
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
for p in /sys/class/net/br-lan/brif/ath*; do [ -e "$p" ] && basename "$p"; done | tr '\n' ' '; echo
df -k /overlay | tail -1 | awk '{{print $4}}'
echo "$prior"
"""


def facts(text):
    serial,boot,driver,api,page,vaps,bridge,free,installation = text.strip().splitlines()
    if not serial.isascii() or not serial.isdecimal() or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", boot):
        raise ValueError("启动或芯片标识异常")
    expected = (ax.ORIGINAL, ax.STOCK_API, ax.STOCK_PAGE)
    if (driver,api,page)!=expected or installation not in ("CLEAN","RETRY"):
        raise ValueError("已有改动或原厂文件不匹配，停止以保留现状")
    if not free.isdecimal() or int(free)<4096:
        raise ValueError("可写空间不足 4 MiB")
    info={"brmac":MAC,"serial":serial,"driver":driver,"vaps":json.loads(vaps),"bridge":bridge.split()}
    rec={"ip":AP,"model":MODEL,"version":VERSION,"mac":MAC.replace(":",""),"facts":info}
    bundle, active=ax.render(rec,PATCHED)
    if len(active) not in (5,6):
        raise ValueError("当前业务接口数量不在已验证的 5–6 个范围")
    return boot,bundle,active


class Installation:
    def __init__(self, ap):
        self.ap=ap
        self.run_id=secrets.token_hex(16)
        self.archive="/tmp/rssi67-"+self.run_id+".tgz"
        self.stage="/etc/gecoos/rssi67-stage-"+self.run_id
        self.boot=""
        self.vaps=[]
        self.digest=""

    def _transport(self, action):
        # The vendor firmware provides no root file-management verb. No command or path comes from user arguments.
        self.ap.call(API+"network/sta_kick", {"mac":"02:00:00:00:00:00",
                     "ifname":"rssi_no_iface >/dev/null 2>&1; "+action+"; #"})

    def _receipt(self, action):
        proof="/rssi67-proof-"+secrets.token_hex(16)+".txt"
        path="/tmp/www"+proof
        try:
            self._transport("umask 077; ( "+GUARD+action+"\necho RSSI67_OK\n) >"+path+" 2>/dev/null")
            result=self.ap.call(proof,raw=True).decode().strip().splitlines()
            if not result or result[-1]!="RSSI67_OK":
                raise ValueError("设备校验或执行失败")
            return "\n".join(result[:-1])
        finally:
            try: self._transport("rm -f "+path)
            except (OSError,ValueError): pass

    def inspect(self):
        return facts(self._receipt(INSPECT))

    def install(self, bundle):
        bundle["build.lua"]=(HERE/"drivers/AP-9/build.lua").read_text(encoding="utf-8-sig")
        bundle["policy.conf"]="-75 -82\n"
        bundle["owner67"]=MAC+"\n"
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode="w:gz") as tar:
            for name,text in bundle.items():
                b=text.encode()
                h=tarfile.TarInfo(name);h.size=len(b);h.mode=0o600
                tar.addfile(h,io.BytesIO(b))
        data=buf.getvalue()
        self.digest=hashlib.sha256(data).hexdigest()
        self._receipt(f'test ! -e {self.archive}; : >{self.archive}')
        for i in range(0,len(data),1200):
            arg=base64.b64encode(data[i:i+1200]).decode()
            self._transport(f"printf %s '{arg}' | base64 -d >>{self.archive}")
        # Serialize device-local module generation with a per-boot lock.
        self._receipt(f"""
test "$(cat /proc/sys/kernel/random/boot_id)" = {self.boot}
{PRIOR}
[ "$prior" != UNKNOWN ] || exit 1
test "$(hash {self.archive})" = {self.digest}
mkdir /tmp/rssi67-install-lock
trap 'rmdir /tmp/rssi67-install-lock; rm -f {self.archive}' EXIT
mkdir -m 700 {self.stage}
cd {self.stage}
tar xzf {self.archive}
cp /tmp/lua_api/api_network.lua api_network.stock.lua
test "$(hash api_network.stock.lua)" = {ax.STOCK_API}
test "$(hash /tmp/www/template/network/wireless_general.html)" = {ax.STOCK_PAGE}
sh -n start.sh
lua -e 'assert(loadfile("rssi_kick_ap.lua")); assert(loadfile("web77/api_network.lua"))'
lua build.lua
test "$(hash /tmp/rssi-umac.ko)" = {PATCHED}
mv /tmp/rssi-umac.ko umac.ko
test "$(hash umac.ko)" = {PATCHED}
printf 'trial\n' >armed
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
(sleep 3; /sbin/reboot) </dev/null >/dev/null 2>&1 &
""")

    def verify(self):
        status=self.ap.call(API+"network/wireless_generalview?rssi_policy=1")
        if (status.get("status"),status.get("applied"),status.get("total"),status.get("admit"),status.get("kick")) != ("running",len(self.vaps),len(self.vaps),-75,-82):
            return False
        commands="\n".join("cfg80211tool "+v+" g_min_asoc_rssi" for v in self.vaps)
        out=self._receipt(f"""
test -f /tmp/rssi77-healthy
test "$(cat /proc/sys/kernel/random/boot_id)" != {self.boot}
test "$(cat {BASE}/booting)" = trial && test ! -e {BASE}/armed || exit 1
test "$(hash {MODULE})" = {PATCHED}
{commands}
for i in ath82 ath88 ath99; do if [ -d /sys/class/net/$i ]; then echo INFRA_$i; cfg80211tool "$i" g_min_asoc_rssi; fi; done
""")
        pairs=dict(re.findall(r"(?m)^(ath\d+)\s+g_min_asoc_rssi:\s*(-\d+)\s*$",out))
        if not all(pairs.get(i)=="-75" for i in self.vaps):
            return False
        infra=re.findall(r"(?m)^INFRA_(ath\d+)$",out)
        return all(pairs.get(i)=="-90" for i in infra)

    def commit(self):
        self._receipt(f"""
test -f /tmp/rssi77-healthy
test "$(cat {BASE}/booting)" = trial && test ! -e {BASE}/armed || exit 1
test "$(hash {MODULE})" = {PATCHED}
printf 'enabled\n' >{BASE}/armed.next
mv {BASE}/armed.next {BASE}/booting
mv {BASE}/booting {BASE}/armed
sync
""")

    def confirmed(self):
        return self._receipt(f'test "$(cat {BASE}/armed)" = enabled; test ! -e {BASE}/booting; test "$(hash {MODULE})" = {PATCHED}; echo COMMITTED')=="COMMITTED"

    def stock_again(self):
        # If the early hook declined to run on a new boot, disarm its still-pending trial.
        return self._receipt(f"""
test "$(cat /proc/sys/kernel/random/boot_id)" != {self.boot}
test -f /tmp/bootok && test -d /sys/module/umac && test ! -e /tmp/rssi77-bound || exit 1
test "$(hash {MODULE})" = {ax.ORIGINAL}
test "$(cat {BASE}/owner67)" = {MAC}
if [ -e {BASE}/armed ]; then
    test "$(cat {BASE}/armed)" = trial
    rm {BASE}/armed
    sync
fi
echo STOCK
""")=="STOCK"


def backup(ap, restore):
    cf=ap.call(API+"system/cfbackup",raw=True)
    m=re.fullmatch(rb"<config_str>([^<]+)</config_str>",cf.strip())
    if not m:
        raise ValueError("配置备份为空")
    decoder=zlib.decompressobj()
    settings=decoder.decompress(base64.b64decode(b"".join(m[1].split()),validate=True), 4*1024*1024)
    if not decoder.eof or "myap" not in json.loads(settings):
        raise ValueError("配置备份格式无效")
    directory=HERE.parents[2]/"./backups"/"jike-ap-1"/(time.strftime("%Y%m%d-%H%M%S")+"-"+secrets.token_hex(3))
    directory.mkdir(parents=True,exist_ok=False)
    (directory/"原配置.cf").write_bytes(cf)
    (directory/"恢复-198.51.101.67.ps1").write_text(restore,encoding="utf-8-sig")
    return directory


def monitor(task,ac,password):
    # The boot watchdog gives a new trial 240 seconds. Never approve a later unverified boot.
    start=time.monotonic()
    commit_requested=False
    while time.monotonic()-start < 380:
        time.sleep(4)
        try:
            # Re-login after reboot and verify that the device under .67 is still this unit.
            task.ap.login(password)
        except (OSError,ValueError,KeyError):
            continue
        if commit_requested:
            try:
                if task.confirmed(): return
            except (OSError,ValueError,KeyError):
                pass
        try:
            if task.stock_again():
                raise RuntimeError("设备已使用原厂驱动回退，请查看本地恢复脚本。")
        except (OSError,ValueError,KeyError):
            pass
        try:
            if task.verify() and online(ac):
                commit_requested=True
                task.commit()
                if task.confirmed(): return
        except (OSError,ValueError,KeyError):
            pass
    raise RuntimeError("未能确认试装或回退。请核对 AP 供电与连线，再按备份内的恢复脚本复核。")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    action=p.add_mutually_exclusive_group()
    action.add_argument("--check",action="store_true",help="只读检查（默认）")
    action.add_argument("--apply",action="store_true",help="备份、试装、重启并验证")
    args=p.parse_args()
    ac,ap=Unit(AC),Unit(AP)
    ac_pw=os.environ.get("JK_AC_PASSWORD") or getpass.getpass("AC 管理密码：")
    ac.login(ac_pw)
    if not online(ac): raise ValueError("AP-1 在 AC 中离线；未改动设备。")
    ap_pw=os.environ.get("JK_AP_PASSWORD") or getpass.getpass("AP-1 管理密码：")
    ap.login(ap_pw)
    task=Installation(ap)
    task.boot,bundle,task.vaps=task.inspect()
    print("身份和原厂文件通过校验。业务接口为 "+"、".join(task.vaps))
    if not args.apply: return
    directory=backup(ap,bundle.pop("restore_stock.ps1"))
    print("配置和回退脚本已保存到 "+str(directory),flush=True)
    # Re-read before writing, in case the AC changed or recreated a VAP during backup.
    boot,current,vaps=task.inspect()
    current.pop("restore_stock.ps1")
    if boot!=task.boot or vaps!=task.vaps or current!=bundle or not online(ac):
        raise ValueError("备份过程中设备状态改变，请重新检查。")
    task.install(bundle)
    print("已安排重启，正在等待试运行结果。",flush=True)
    monitor(task,ac,ap_pw)
    print("已确认重启后通过业务接口回读及 AC 在线检查，策略已持久启用。")


if __name__=="__main__":
    try: main()
    except (OSError,ValueError,RuntimeError,KeyError,zlib.error) as exc:
        print("停止："+str(exc),file=sys.stderr);sys.exit(1)
