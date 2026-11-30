"""192.0.2.119 只读侦察第二轮：Web 服务栈、会话实现、UCI 无线段命名、lua 扩展可用性。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from probe import INVENTORY, Unit, API, TARGET  # noqa: E402

INVENTORY2 = """
echo --PROCESSES--
ps w 2>/dev/null | grep -E 'nginx|uhttpd|lua|lighttpd|dropbear' | grep -v grep
echo --WEBBIN--
ls -l /usr/sbin/nginx /usr/sbin/uhttpd /sbin/nginx 2>/dev/null
echo --LISTEN--
netstat -ltnp 2>/dev/null | head -20
echo --INITD--
ls /etc/init.d/ 2>/dev/null | tr '\\n' ' '; echo
echo --SESSIONS--
ls -ld /tmp/sessions 2>/dev/null
ls /tmp/sessions 2>/dev/null | head -5
head -c 200 /tmp/sessions/* 2>/dev/null | head -6
echo --LUA-MODS--
lua -e 'for _,m in ipairs({"iwinfo","nixio","nixio.fs","cjson.safe","uci","posix.fnmatch"}) do local ok,err=pcall(require,m); print(m, ok and "OK" or ("MISSING "..tostring(err))) end'
echo --UCI-WIRELESS--
uci show wireless | grep -E "wifi-iface|ssid=|mode=|network=|hidden=|disabled=|meshiface|backhaul|wds|athname" | head -80
echo --UCI-SECTION-NAMES--
lua -e 'local c=require("uci"); c:foreach("wireless","wifi-iface",function(s) print(s[".name"], s.ifname, s.device, s.ssid, s.mode, s.network, s.hidden, s.disabled, s.athname, s.meshiface, s.backhaul, s.wds) end)'
echo --CRON--
ls -l /etc/crontabs/ 2>/dev/null; crontab -l 2>/dev/null | head -10
echo --WIFISCRIPT--
ls -l /lib/wifi/ 2>/dev/null
echo --EXISTING--
ls -ld /etc/gecoos/rssi77 /lib/wifi/00-rssi77.sh /tmp/rssi77-state 2>/dev/null
echo --BOOTOK--
ls -l /tmp/bootok /tmp/lua_api/api_network.lua 2>/dev/null
"""


def main():
    password = os.environ.get("JK_AP_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    from probe import receipt
    ap = Unit(TARGET)
    ap.login(password)
    print(receipt(ap, INVENTORY2), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print("停止：" + str(exc), file=sys.stderr)
        sys.exit(1)
