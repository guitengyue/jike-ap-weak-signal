"""192.0.2.3 集客 AC 只读侦察：登录、AP 清单、可用 action 探测（含无线终端相关接口）。"""
import hashlib
import http.cookiejar
import json
import os
import urllib.parse
import urllib.request

AC = "192.0.2.3"
ALLOWED = {"/api/login", "/api/apmgr", "/api/parammgr", "/api/statistic", "/api/usermgr", "/api/netmgr"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("AC 意外重定向")


class Ac:
    def __init__(self, host=AC):
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                                  urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.client.addheaders = [("User-Agent", "JIKE-rssi53-audit/1")]

    def call(self, path, form=None):
        if path not in ALLOWED:
            raise ValueError("非预期接口")
        body = None if form is None else urllib.parse.urlencode(form).encode()
        with self.client.open("http://" + AC + path, body, timeout=10) as r:
            data = r.read(3_000_000)
        return json.loads(data)

    def login(self, password):
        def md5(v):
            return hashlib.md5(v.encode()).hexdigest()
        nonce = self.call("/api/login")["msg"]
        result = self.call("/api/login", {"loginid": "admin", "passwd": md5(md5(password) + nonce)})
        if str(result.get("ret")) != "1":
            raise ValueError("AC 登录失败：" + json.dumps(result, ensure_ascii=False))
        return result


def brief(value, limit=700):
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit] + "…(截断)"


def main():
    password = os.environ.get("JK_AC_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AC_PASSWORD")
    ac = Ac()
    print("登录：", brief(ac.login(password)))

    search = ac.call("/api/apmgr", {"action": "apsearch", "numperpage": 100, "pagenum": 1})
    rows = search.get("aplist", [])
    print("AP 条数：", len(rows), " 总数：", search.get("totalnumber"), " ret=", search.get("ret"))
    if rows:
        print("首行字段：", sorted(rows[0]))
        for row in rows:
            print(json.dumps(row, ensure_ascii=False))

    print("=== action 探测 ===")
    actions = ["apsearch", "apinfo", "stat", "status", "stationsearch", "apstation",
               "stationlist", "getstation", "termsearch", "terminal", "users",
               "clientlist", "stasearch", "wireless_search", "statistic", "sysinfo"]
    for action in actions:
        result = ac.call("/api/apmgr", {"action": action, "numperpage": 100, "pagenum": 1})
        text = json.dumps(result, ensure_ascii=False)
        flag = "OK " if str(result.get("ret")) == "1" else "-- "
        print(flag, action, ":", text[:260])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print("停止：" + str(exc))
