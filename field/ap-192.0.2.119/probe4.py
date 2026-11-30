"""192.0.2.119 只读侦察第四轮：部署前置条件核对（md5 lua 模块、base64、nginx -t、路径）。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from probe import Unit, TARGET, receipt  # noqa: E402
from probe import API  # noqa: F401,E402

CHECKS = r"""
echo --LUA-MD5--
lua -e 'local ok,m=pcall(require,"md5"); print(ok, ok and m._VERSION or m)'
lua -e 'local md5=require("md5"); print(md5.sumhexa("abc"))'
ls -l /usr/lib/lua/md5.lua /usr/lib/lua/md5.so /usr/lib/lua/5.1/md5.so /usr/lib/lua/md5/*.lua 2>/dev/null
echo --LUA-PATH--
lua -e 'print(package.path)'
echo --BINARIES--
for b in base64 gzip tar logger seq printf printf sync sha256sum nginx iw cfg80211tool reboot lua cat printf awk cut tr basename; do printf '%s=' "$b"; command -v "$b" || echo MISSING; done
ls -l /sbin/reboot /usr/sbin/nginx 2>/dev/null
echo --NGINX-TEST--
/usr/sbin/nginx -t 2>&1 | tail -3
echo --STORAGE2--
df -k /overlay | tail -1
echo --MD5SUM-OF-STOCK--
md5sum /rom/lib/modules/4.4.60/umac.ko
echo --BUSYBOX--
busybox 2>/dev/null | head -2
echo --SESSION-FILES--
ls /tmp/sessions | wc -l
"""


def main():
    password = os.environ.get("JK_AP_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    ap = Unit(TARGET)
    ap.login(password)
    print(receipt(ap, CHECKS), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print("停止：" + str(exc), file=sys.stderr)
        sys.exit(1)
