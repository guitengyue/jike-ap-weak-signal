"""Shared, strict configuration for one explicitly selected AP."""
import ipaddress
import json
from pathlib import Path
import re

AX = {"stock": "54171772269e778d3133174dcb6e5d677539e501a1cef2c975ca6a61fbda2319",
      "api_stock": "2e63747b5e4b3f3e64e6e8349a5c0fb7a8c2b1aaae1a8c3f68faa370be068770",
      "page_stock": "81db685214b8d5f7ef876153e49ffa548759b66407b5edb2cc65b436fd8084d1",
      "page_path": "/tmp/www/template/network/wireless_general.html"}
FIRMWARE = {
    ("AX1800MI", "7.1_2022032400"): AX,
    ("AX5RM", "7.1_2022032400"): AX,
    ("N3000", "7.2_2022111500"): {
        "stock": "f8f83ac4c34a3eacbd32126785ed0cf61ff945eda09044335192c9fd2e25e0cc",
        "api_stock": "937976efcde8d7d0f485b8d8b88cf805b82d394a62a626ecb60c70bfd87c6c8b",
        "page_stock": AX["page_stock"], "page_path": AX["page_path"]},
    ("N3000", "8.0_2024061700"): {
        "stock": "9ece3e2c6bef524d0ee78fdc4af8363f44618e2b22978ad135631ca9b926cb50",
        "api_stock": "d0a34a9ac596d8e1dceb59de8dcda42eac662b1dd9b9edf3cbec9068f8a4c1c5",
        "page_stock": "80873e80b6f8c7f168270b2b3af77c046809b875d096688e4d21b5045f032875",
        "page_path": "/tmp/www/assets/general-c7155cc3.js"},
}
FIELDS = {"host", "model", "version", "management_mac",
          "serial", "business", "exempt_mac", "admit", "kick"}


def mac(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise ValueError("MAC must contain six colon-separated hexadecimal octets")
    raw = bytes.fromhex(value.replace(":", ""))
    if raw == bytes(6) or raw[0] & 1:
        raise ValueError("MAC must be nonzero and unicast")
    return value.lower()


def private_host(value):
    host = ipaddress.IPv4Address(value)
    if not any(host in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("Choose one AP's RFC1918 IPv4 management address")
    return str(host)


def validate_profile(value, require_business=False):
    if not isinstance(value, dict) or set(value) - FIELDS:
        raise ValueError("Unexpected configuration fields; do not put passwords in this file")
    p = dict(value)
    p["host"] = private_host(p.get("host"))
    if (p.get("model"), p.get("version")) not in FIRMWARE:
        raise ValueError("Unsupported model / exact firmware build")
    p["management_mac"] = mac(p.get("management_mac"))
    p.setdefault("serial", "")
    if not isinstance(p["serial"], str) or (p["serial"] and not re.fullmatch(r"[0-9]{1,32}", p["serial"])):
        raise ValueError("serial must be empty or decimal digits")
    if require_business and p["model"] != "N3000" and not p["serial"]:
        raise ValueError("AX requires the SoC serial captured by inspect")
    p.setdefault("business", {})
    if not isinstance(p["business"], dict) or len(p["business"]) > 32:
        raise ValueError("business must map interface names to SSIDs")
    for iface, ssid in p["business"].items():
        if not re.fullmatch(r"ath[01][0-9]?", iface) or not isinstance(ssid, str):
            raise ValueError("Invalid business interface or SSID")
        if not 1 <= len(ssid.encode("utf-8")) <= 32 or any(ord(c) < 32 or ord(c) == 127 for c in ssid):
            raise ValueError("SSID must contain 1..32 UTF-8 bytes without control characters")
    if require_business and not p["business"]:
        raise ValueError("No reviewed business interfaces selected")
    p.setdefault("exempt_mac", None)
    if p["exempt_mac"] is not None:
        p["exempt_mac"] = mac(p["exempt_mac"])
    p.setdefault("admit", -75)
    p.setdefault("kick", -82)
    a, k = p["admit"], p["kick"]
    if type(a) is not int or type(k) is not int or not ((a == k == 0) or (-89 <= a <= -31 and -110 <= k <= -40 and k < a)):
        raise ValueError("Use 0/0 to disable, or -89 <= admit <= -31 and -110 <= kick <= -40, kick < admit")
    return p


def load_profile(path, require_business=False):
    return validate_profile(json.loads(Path(path).read_text(encoding="utf-8-sig")), require_business)
