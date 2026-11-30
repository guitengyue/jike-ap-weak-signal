"""192.0.2.119 只读侦察第三轮：传输层的引号转义行为 + 精确复算业务接口集合。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from probe import Unit, API, TARGET, receipt  # noqa: E402

VAPS_LUA = (
    "lua -e 'local c=require(\"uci\").cursor();local v={};c:foreach(\"wireless\",\"wifi-iface\","
    "function(s) if s.mode==\"ap\" and s.network==\"lan\" and s.hidden==\"0\" and s.disabled~=\"1\" "
    "and not s.meshiface and not(s.backhaul and s.backhaul~=\"0\") and s.wds~=\"1\" "
    "and s.ifname==s.athname and s.ifname and s.ifname:match(\"^ath[01]%d?$\") then v[s.ifname]=s.ssid end end);"
    "print(require(\"cjson.safe\").encode(v))'"
)

QUOTES = r"""
echo --Q1-raw-double--
printf '%s\n' "dq:hello world"
echo --Q2-lua-double-inside-single--
lua -e 'print("lua-dq-ok")'
echo --Q3-lua-single-inside-double--
lua -e "print('lua-sq-ok')"
echo --Q4-lua-nested-mixed--
lua -e 'print(("nested"):upper())'
echo --Q5-exact-vaps--
""" + VAPS_LUA + r"""
echo --Q6-uci-names--
lua -e 'local c=require("uci").cursor();c:foreach("wireless","wifi-iface",function(s) print(s[".name"],s.ifname,s.device,s.mode,s.network,s.hidden,s.disabled,s.athname) end)'
echo --Q7-brport--
for i in ath0 ath01 ath1 ath11; do [ -e /sys/class/net/br-lan/brif/$i/port_no ] && echo "BRIF_OK $i"; done
echo --Q8-iwinfo-signal--
lua -e 'local iw=require("iwinfo"); for _,v in ipairs({"ath0","ath01","ath1","ath11","ath88","ath99"}) do local ok,l=pcall(iwinfo.qcawifi.assoclist,v); print(v, ok and (type(l)=="table" and "table" or type(l)) or "ERR") end'
echo --Q9-cfg80211--
for i in ath0 ath01 ath1 ath11 ath88 ath99; do cfg80211tool $i g_min_asoc_rssi 2>&1 | head -1; done
echo --Q10-sed-check--
head -c 300 /tmp/www/template/network/wireless_general.html | tail -c 120
echo
tail -c 60 /tmp/www/template/network/wireless_general.html
echo --Q11-nginx-lua-module--
nginx -V 2>&1 | tr ' ' '\n' | grep -i -E 'lua|with-http' | head -12
echo --Q12-nginx-conf--
grep -n -E 'lua_shared_dict|lua_package|content_by_lua|location|listen' /etc/nginx/nginx.conf | head -30
"""


def main():
    password = os.environ.get("JK_AP_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    ap = Unit(TARGET)
    ap.login(password)
    print(receipt(ap, QUOTES), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print("停止：" + str(exc), file=sys.stderr)
        sys.exit(1)
