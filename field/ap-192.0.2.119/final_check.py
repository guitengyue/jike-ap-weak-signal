"""192.0.2.119 网页回归：面板页可用、原厂“无线基本设置”读写未被破坏、面板接口正常返回。"""
import json
import os
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deploy5119 as d  # noqa: E402

API = d.API
ALLOWED = {"oeminfo", "getrandom", "sysauth", "status/overview?status=1",
           "network/wireless_generalview", "network/wireless_generalview?rssi_policy=1",
           "index.html", "rssi77.html"}


def call(path, form=None):
    tail = path[len(API):] if path.startswith(API) else path.lstrip("/")
    if tail.lstrip("/") in ALLOWED:
        body = None if form is None else urllib.parse.urlencode(form).encode()
        req = urllib.request.Request("http://" + d.TARGET + path, data=body,
                                     headers={"User-Agent": "JIKE-rssi5119-regress/1"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = r.read(300000)
            return r.status, r.headers.get("Content-Type"), data
    raise ValueError("非预期路径")


def main():
    password = os.environ.get("JK_AP_PASSWORD")
    if not password:
        raise SystemExit("请先设置环境变量 JK_AP_PASSWORD")
    ap = d.Unit(d.TARGET)
    ap.login(password)

    status, ctype, body = call("/index.html")
    print("GET /index.html ->", status, ctype, len(body), "bytes")
    status, ctype, body = call("/rssi77.html")
    print("GET /rssi77.html ->", status, ctype, len(body), "bytes",
          "含面板标题" if "弱信号" in body.decode("utf-8", "replace") else "未找到标题")

    for label, path in (("原厂处理（无标记）", API + "network/wireless_generalview"),
                        ("面板处理（rssi_policy=1）", API + "network/wireless_generalview?rssi_policy=1")):
        with ap.client.open("http://" + d.TARGET + path, timeout=8) as r:
            data = json.loads(r.read())
        keys = sorted(data)[:14]
        print(label, "->", json.dumps({k: data[k] for k in keys if k != "ret"}, ensure_ascii=False)[:420])
        print("   ret =", data.get("ret"))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print("停止：" + str(exc), file=sys.stderr)
        sys.exit(1)
