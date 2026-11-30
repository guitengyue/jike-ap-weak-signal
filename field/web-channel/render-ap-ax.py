"""Create device-specific files for the audited 7.1 firmware from its pilot bundle."""
import ipaddress
import json
import re
from pathlib import Path


HERE = Path(__file__).resolve().parent
PILOT = HERE.parent
ORIGINAL = "54171772269e778d3133174dcb6e5d677539e501a1cef2c975ca6a61fbda2319"
STOCK_API = "2e63747b5e4b3f3e64e6e8349a5c0fb7a8c2b1aaae1a8c3f68faa370be068770"
STOCK_PAGE = "81db685214b8d5f7ef876153e49ffa548759b66407b5edb2cc65b436fd8084d1"
PILOT_HASH = "9b126bc12aa8c3c56dc2d4c227158ae3aa84a994515aa81c64f88969fb801db0"
PUMP = "02:00:00:00:00:08"


def substitute(source, pairs):
    for old, new in pairs:
        if old not in source:
            raise ValueError(f"Unexpected pilot template near {old!r}")
        source = source.replace(old, new)
    return source


def render(device, patched_hash):
    ip, model, facts = device["ip"], device["model"], device["facts"]
    mac, serial = facts["brmac"], facts["serial"]
    if not ipaddress.ip_address(ip).is_private or model not in {"AX5RM", "AX1800MI"}:
        raise ValueError("Unsupported target")
    if device["version"] != "7.1_2022032400" or facts["driver"] != ORIGINAL:
        raise ValueError("Stock firmware mismatch")
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) or mac.replace(":", "") != device["mac"]:
        raise ValueError("MAC mismatch")
    if not serial.isdecimal() or not re.fullmatch(r"[0-9a-f]{64}", patched_hash):
        raise ValueError("Invalid serial or module digest")
    # Use service SSIDs on actual LAN bridge members; a disabled radio can still have UCI entries.
    vaps = {i: name for i, name in facts["vaps"].items() if i in facts["bridge"]}
    if not vaps or any(not re.fullmatch(r"ath[01][0-9]?", i) or not re.fullmatch(r"[\w -]{1,32}", name)
                       for i, name in vaps.items()):
        raise ValueError("Unverified VAP or SSID")

    def load(name):
        return (PILOT / name).read_text(encoding="utf-8-sig")

    count = len(vaps)
    guard = load("rssi_kick_ap.lua")
    business = "local business = {" + ", ".join(
        f"{i}={json.dumps(s, ensure_ascii=False)}" for i, s in sorted(vaps.items())) + "}"
    original_map = next(line for line in guard.splitlines() if line.startswith("local business = "))
    guard = substitute(guard, [(original_map, business), ('local management_mac = "02:00:00:00:00:01"',
                          f'local management_mac = "{mac}"'), ("present == 6", f"present == {count}"),
                          ("total=6 ", f"total={count} "), ("local protected = {", f'local protected = {{\n    ["{PUMP}"] = true,')])
    start = substitute(load("start.sh"), [("900000001", serial), ("02:00:00:00:00:01", mac),
                       (PILOT_HASH, patched_hash), ("/net/ath12", "/net/" + sorted(vaps)[0]),
                       ("applied=6 total=6", f"applied={count} total={count}")])
    api = substitute(load("web77/api_network.lua"), [("02:00:00:00:00:01", mac)])
    restore = substitute(load("restore_stock.ps1"), [("198.51.101.77", ip), ("AX1800MI", model),
                         ("900000001", serial), ("02:00:00:00:00:01", mac)])
    return {
        "start.sh": start, "rssi_kick_ap.lua": guard, "web77/api_network.lua": api,
        "web77/rssi77.html": load("web77/rssi77.html"),
        "web77/wireless_general.fragment.html": load("web77/wireless_general.fragment.html"),
        "wifi-hook.sh": load("00-rssi77.sh"), "restore_stock.ps1": restore,
    }, sorted(vaps)
