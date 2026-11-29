#!/usr/bin/env python3
"""Combine a reviewed target file and AP-local inspect.lua output; never connects to the AP."""
import argparse
import json
from pathlib import Path

from device_profile import FIRMWARE, load_profile, validate_profile


def make_profile(target, facts):
    p = validate_profile(target)
    fw = FIRMWARE[p["model"], p["version"]]
    if facts.get("kernel") != "4.4.60" or facts.get("management_mac") != p["management_mac"]:
        raise ValueError("Kernel or device MAC differs from the selected target")
    if facts.get("existing_installation"):
        raise ValueError("An installation already exists; this workflow never overwrites it")
    if facts.get("stock_sha256") != fw["stock"] or facts.get("live_sha256") != fw["stock"]:
        raise ValueError("ROM/live module differs from the expected factory module")
    if facts.get("api_sha256") != fw["api_stock"]:
        raise ValueError("Factory API differs from the tested version")
    page = "v8_page_sha256" if p["version"].startswith("8.") else "legacy_page_sha256"
    if facts.get(page) != fw["page_stock"]:
        raise ValueError("Factory settings page differs from the tested version")
    if p["model"] == "N3000" and facts.get("device_tree") != "Qualcomm Technologies, Inc. N3000/IPQ5018/AP-MP02.1":
        raise ValueError("N3000 hardware identity mismatch")
    p["serial"] = facts.get("serial", "")
    p["business"] = facts.get("business", {})
    return validate_profile(p, require_business=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    p = make_profile(load_profile(args.target), json.loads(args.inventory.read_text(encoding="utf-8-sig")))
    with args.output.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(p, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print("Profile created. Review each business interface/SSID and the optional exception before building.")


if __name__ == "__main__":
    main()
