#!/usr/bin/env python3
"""Build a private, offline AP runtime bundle; never contacts or changes a device.

Usage: python tools/build_bundle.py profile.json stock.ko NEW_OUTPUT_DIR
The supplied stock module is checked locally and is never included in the bundle.
Generated profiles and archives contain deployment-specific information: keep private.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
import tempfile

from device_profile import FIRMWARE, load_profile

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_FILES = (
    "start.sh", "rssi_kick_ap.lua", "wifi-hook.sh", "lifecycle.sh", "state-lock.sh", "inspect.lua",
    "web/api_network.lua", "web/rssi77.html", "web/fragment.html", "web/embed_v8.lua",
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def lua_string(text):
    """Lua 5.1 byte string; decimal escapes have exactly three digits."""
    return '"' + "".join(chr(b) if 32 <= b <= 126 and b not in (34, 92)
                        else "\\%03d" % b for b in text.encode("utf-8")) + '"'


def render_profile(profile, firmware, patched_hash):
    auth = "header" if profile["version"] == "7.2_2022111500" else "cookie"
    env = {
        "model": profile["model"], "version": profile["version"],
        "mac": profile["management_mac"], "serial": profile["serial"],
        "stock": firmware["stock"], "patched": patched_hash,
        "api_stock": firmware["api_stock"], "page_stock": firmware["page_stock"],
        "page_path": firmware["page_path"], "total": str(len(profile["business"])),
    }
    # Only a restricted alphabet can reach the shell source file. SSIDs never do.
    if any(not re.fullmatch(r"[A-Za-z0-9_./:\-]*", v) for v in env.values()):
        raise ValueError("Unsafe shell profile value")
    shell = "# Generated target identity; keep this file private.\n" + "".join(
        f"{key}='{value}'\n" for key, value in env.items())
    fields = {key: profile[key] for key in ("model", "version", "management_mac", "serial")}
    fields["native_auth"] = auth
    lua = "-- Generated target identity; keep this file private.\nreturn {\n"
    lua += "".join(f"  {key}={lua_string(value)},\n" for key, value in fields.items())
    lua += "  exempt_mac=" + (lua_string(profile["exempt_mac"]) if profile["exempt_mac"] else "nil") + ",\n"
    lua += "  business={\n" + "".join(
        f"    [{lua_string(iface)}]={lua_string(ssid)},\n" for iface, ssid in sorted(profile["business"].items()))
    lua += "  },\n}\n"
    return {
        "profile.env": shell.encode("utf-8"), "profile.lua": lua.encode("utf-8"),
        "policy.conf": f'{profile["admit"]} {profile["kick"]}\n'.encode("ascii"),
        "web/config.js": f"window.RSSI77_AUTH={json.dumps(auth)};\n".encode("ascii"),
    }


def emit_artifacts(stock, outdir, exempt_mac):
    # Import lazily so --help and profile rendering need only the standard library.
    from emit_ap_artifacts import emit
    return emit(stock, outdir, exempt_mac=exempt_mac)


def build(profile_path, stock_path, output):
    profile = load_profile(profile_path, require_business=True)
    firmware = FIRMWARE[(profile["model"], profile["version"])]
    stock_path, output = Path(stock_path), Path(output)
    if output.exists():
        raise FileExistsError("Output directory must not already exist")
    if sha256(stock_path.read_bytes()) != firmware["stock"]:
        raise ValueError("Stock module SHA256 does not match the selected exact firmware")
    members = {}
    for name in RUNTIME_FILES:
        # Normalize text files to LF even when Git checked them out on Windows.
        members[name] = (ROOT / "runtime" / name).read_text(encoding="utf-8-sig").encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="rssi-bundle-") as temporary:
        artifacts = Path(temporary) / "firmware"
        metadata = emit_artifacts(stock_path, artifacts, profile["exempt_mac"])
        patched = metadata.get("patched_sha256", "")
        if metadata.get("stock_sha256") != firmware["stock"] or not re.fullmatch(r"[0-9a-f]{64}", patched):
            raise ValueError("Firmware emitter returned inconsistent identities")
        if metadata.get("exempt_mac") != profile["exempt_mac"]:
            raise ValueError("Firmware exemption does not match the reviewed profile")
        for name in ("build.lua", "native_test.lua", "metadata.json"):
            members[name] = (artifacts / name).read_bytes()
    members.update(render_profile(profile, firmware, patched))
    checksum_names = sorted(name for name in members if name != "policy.conf")
    members["files.sha256"] = "".join(f"{sha256(members[name])}  {name}\n" for name in checksum_names).encode("ascii")
    manifest = {
        "format": 1, "profile": profile, "stock_sha256": firmware["stock"], "patched_sha256": patched,
        "base": "/etc/gecoos/rssi77", "stage": "/etc/gecoos/rssi77-stage",
        "files": {name: {"sha256": sha256(data), "size": len(data),
                         "mode": "0700" if name.endswith(".sh") else "0600"}
                  for name, data in sorted(members.items())},
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    members["manifest.json"] = manifest_bytes
    output.mkdir(parents=True, exist_ok=False)
    # Deterministic archive metadata; the archive contains no links or absolute paths.
    with (output / "bundle.tar.gz").open("xb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for name, data in sorted(members.items()):
                    info = tarfile.TarInfo(name)
                    info.size, info.mtime = len(data), 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    info.mode = 0o700 if name.endswith(".sh") else 0o600
                    archive.addfile(info, io.BytesIO(data))
    with (output / "manifest.json").open("xb") as handle:
        handle.write(manifest_bytes)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("stock", type=Path)
    parser.add_argument("output", type=Path, help="new private output directory")
    args = parser.parse_args()
    manifest = build(args.profile, args.stock, args.output)
    print(f'Created bundle.tar.gz and manifest.json ({len(manifest["files"]) + 1} archive members).')
    print("Keep generated bundles private; they contain the reviewed AP identity and SSIDs.")


if __name__ == "__main__":
    main()
