"""Render runtime files for the three identified N3000 APs using the tested pilot tool."""
import json
import re
from pathlib import Path


HERE = Path(__file__).resolve().parent
PILOT = HERE.parent.parent
PUMP = "02:00:00:00:00:08"
PROFILES = {
    "198.51.100.105": ("02:00:00:00:00:09", "7.2_2022111500",
                      {"ath0": "ssid-2", "ath1": "ssid-2", "ath01": "ssid-1", "ath11": "ssid-1", "ath12": "ssid-1-5g"}),
    "198.51.101.131": ("02:00:00:00:00:0a", "8.0_2024061700",
                      {"ath0": "ssid-2", "ath12": "ssid-2", "ath01": "ssid-1", "ath1": "ssid-1", "ath11": "ssid-1-5g"}),
    "198.51.101.139": ("02:00:00:00:00:0b", "8.0_2024061700",
                      {"ath0": "ssid-2", "ath02": "dayinji", "ath01": "ssid-1", "ath1": "ssid-1", "ath11": "ssid-1-5g"}),
}
STOCK = {
    "7.2_2022111500": ("f8f83ac4c34a3eacbd32126785ed0cf61ff945eda09044335192c9fd2e25e0cc",
                       "937976efcde8d7d0f485b8d8b88cf805b82d394a62a626ecb60c70bfd87c6c8b",
                       "81db685214b8d5f7ef876153e49ffa548759b66407b5edb2cc65b436fd8084d1"),
    "8.0_2024061700": ("9ece3e2c6bef524d0ee78fdc4af8363f44618e2b22978ad135631ca9b926cb50",
                       "d0a34a9ac596d8e1dceb59de8dcda42eac662b1dd9b9edf3cbec9068f8a4c1c5",
                       "80873e80b6f8c7f168270b2b3af77c046809b875d096688e4d21b5045f032875"),
}


def render(ip, patched_hash):
    mac, version, vaps = PROFILES[ip]
    if not re.fullmatch(r"[0-9a-f]{64}", patched_hash):
        raise ValueError("Invalid driver hash")
    stock, api_hash, page_hash = STOCK[version]
    profile = (f"mac='{mac}'\nversion='{version}'\nstock='{stock}'\npatched='{patched_hash}'\n"
               f"api_stock='{api_hash}'\npage_stock='{page_hash}'\n")
    def read(name):
        return (PILOT / name).read_text(encoding="utf-8-sig")
    def replace(source, old, new):
        if source.count(old) != 1:
            raise ValueError(f"Versioned source changed near {old!r}")
        return source.replace(old, new)

    guard = read("rssi_kick_ap.lua")
    business = "local business = {" + ", ".join(f"{i}={json.dumps(v)}" for i, v in vaps.items()) + "}"
    guard = replace(guard, next(s for s in guard.splitlines() if s.startswith("local business = ")), business)
    guard = replace(guard, 'local management_mac = "02:00:00:00:00:01"', f'local management_mac = "{mac}"')
    guard = replace(guard, "present == 6", "present == 5")
    guard = replace(guard, "total=6 ", "total=5 ")
    guard = replace(guard, "local protected = {", f'local protected = {{\n    ["{PUMP}"] = true,')
    api = replace(read("web77/api_network.lua"), "02:00:00:00:00:01", mac)
    api = replace(api, "local token = ngx.var.cookie_sysauth",
                  "local token = " + ("ngx.var.http_sysauth" if version.startswith("7.") else "ngx.var.cookie_sysauth"))
    page = read("web77/rssi77.html")
    if version.startswith("7."):
        page = replace(page, "xhr.timeout=8000;",
                       "if(window.sessionStorage.stok) xhr.setRequestHeader('sysauth',window.sessionStorage.stok);\n    xhr.timeout=8000;")
    return {
        "profile.sh": profile, "start.sh": (HERE / "start_n3000.sh").read_text(encoding="utf-8"),
        "rssi_kick_ap.lua": guard, "web/api_network.lua": api, "web/rssi77.html": page,
        "web/fragment.html": read("web77/wireless_general.fragment.html"),
        "web/embed_v8.lua": (HERE / "embed_v8.lua").read_text(encoding="utf-8"),
        "wifi-hook.sh": read("00-rssi77.sh"),
    }
