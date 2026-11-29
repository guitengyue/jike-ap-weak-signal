"""Exercise the installer shell in a rebased temporary filesystem with mock AP tools.

Needs bash (Git Bash is supported). Never reads/writes real AP paths or reboots.
Tests transaction guards and transitions; it does not simulate kernel loading/RF.
"""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which("bash") or ("C:/Program Files/Git/bin/bash.exe" if Path("C:/Program Files/Git/bin/bash.exe").exists() else None)


def unix(path):
    s = str(Path(path).resolve()).replace("\\", "/")
    return "/" + s[0].lower() + s[2:] if len(s) > 2 and s[1] == ":" else s


@unittest.skipUnless(BASH, "bash required")
class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rssi-lifecycle-test-")
        self.root = Path(self.temp.name)
        self.bundle = self.root / "bundle"
        self.base = self.root / "etc/gecoos/rssi77"
        self.stage = self.root / "etc/gecoos/rssi77-stage"
        self.hook = self.root / "lib/wifi/00-rssi77.sh"
        self.mock = self.root / "mock"
        self.mock.mkdir()
        self.bundle.mkdir()
        (self.root / "etc/gecoos").mkdir(parents=True)
        self.hook.parent.mkdir(parents=True)
        self.write("sys/class/net/br-lan/address", "02:00:00:00:00:10\n")
        self.write("sys/devices/soc0/serial_number", "123456\n")
        self.write("proc/sys/kernel/random/boot_id", "first-boot\n")
        self.write("proc/mounts", "")
        for name in ("rom/lib/modules/4.4.60/umac.ko", "lib/modules/4.4.60/umac.ko"):
            self.write(name, "stock")
        self.write("tmp/lua_api/api_network.lua", "api")
        self.write("tmp/www/template/network/wireless_general.html", "page")
        for name, body in {
            "id": "echo 0", "uname": "echo 4.4.60",
            "df": "printf 'Filesystem 1K-blocks Used Available Use%% Mounted\\nmock 50000 10 49990 1%% /overlay\\n'",
            "reboot": 'printf reboot >> "$SIM_ROOT/rebooted"',
            "lua": 'case "$1" in *build.lua) [ ! -e "$3" ] || exit 1; printf patched > "$3";; '
                   '*native_test.lua) if [ "${SIM_EXPIRE:-0}" = 1 ]; then touch "$SIM_ROOT/tmp/rssi77-expired"; '
                   'rm -f "$SIM_ROOT/etc/gecoos/rssi77/booting"; fi;; esac\nexit 0',
        }.items():
            p = self.mock / name
            p.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8", newline="\n")
            p.chmod(0o700)
        source = (ROOT / "runtime/lifecycle.sh").read_text(encoding="utf-8")
        # Rebase only literal filesystem roots. $module expansions need the ROM prefix preserved.
        source = source.replace('"/rom$module"', '"__SIM_ROM_MODULE__"')
        source = re.sub(r"/(?:etc|lib|sys|proc|tmp)/", lambda m: unix(self.root) + m[0], source)
        source = source.replace("__SIM_ROM_MODULE__", unix(self.root) + "/rom/lib/modules/4.4.60/umac.ko")
        source = source.replace("/overlay", unix(self.root) + "/overlay")
        source = source.replace("/usr/bin/lua", unix(self.mock / "lua"))
        source = source.replace("/sbin/reboot", unix(self.mock / "reboot"))
        source = source.replace("$(id -u)", "$(" + unix(self.mock / "id") + " -u)")
        source = source.replace("$(uname -r)", "$(" + unix(self.mock / "uname") + " -r)")
        source = source.replace("$(df -k ", "$(" + unix(self.mock / "df") + " -k ")
        source = re.sub(r"(?m)^here=.*$", 'here="$SIM_HERE"', source)
        (self.bundle / "lifecycle.sh").write_text(source, encoding="utf-8", newline="\n")
        lock = (ROOT / "runtime/state-lock.sh").read_text(encoding="utf-8")
        (self.bundle / "state-lock.sh").write_text(lock.replace("/tmp/", unix(self.root) + "/tmp/"), encoding="utf-8", newline="\n")
        sha = lambda s: hashlib.sha256(s.encode()).hexdigest()
        env = dict(model="AX1800MI", version="7.1_2022032400", mac="02:00:00:00:00:10", serial="123456",
                   stock=sha("stock"), patched=sha("patched"), api_stock=sha("api"), page_stock=sha("page"),
                   page_path=unix(self.root / "tmp/www/template/network/wireless_general.html"), total="1")
        (self.bundle / "profile.env").write_text("".join(f"{k}='{v}'\n" for k,v in env.items()), encoding="utf-8", newline="\n")
        (self.bundle / "start.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (self.bundle / "wifi-hook.sh").write_text("# fixture hook\n", encoding="utf-8")
        self.checksums()
        self.env = dict(os.environ, SIM_ROOT=unix(self.root))

    def tearDown(self):
        self.temp.cleanup()

    def write(self, path, data):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8", newline="\n")

    def checksums(self):
        data = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                       for p in sorted(self.bundle.iterdir()) if p.name != "files.sha256")
        (self.bundle / "files.sha256").write_text(data, encoding="ascii", newline="\n")

    def run_step(self, path, step, success=True):
        # Feed stdin so Windows does not hold an open script handle across the stage rename.
        p = subprocess.run([BASH, "-s", "--", step], env=dict(self.env, SIM_HERE=unix(path)),
                           input=(path / "lifecycle.sh").read_text(encoding="utf-8"),
                           capture_output=True, text=True, timeout=10)
        if success:
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        else:
            self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        return p

    def test_check_does_not_stage_or_reboot(self):
        self.run_step(self.bundle, "check")
        self.assertFalse(self.stage.exists())
        self.assertFalse(self.base.exists())
        self.assertFalse((self.root / "rebooted").exists())

    def test_changed_identity_and_bundle_stop_before_staging(self):
        self.write("sys/class/net/br-lan/address", "02:00:00:00:00:11\n")
        self.run_step(self.bundle, "prepare", False)
        self.assertFalse(self.stage.exists())
        self.write("sys/class/net/br-lan/address", "02:00:00:00:00:10\n")
        (self.bundle / "start.sh").write_text("changed\n", encoding="utf-8")
        self.run_step(self.bundle, "prepare", False)
        self.assertFalse(self.stage.exists())

    def test_prepare_activate_and_restore(self):
        self.run_step(self.bundle, "prepare")
        self.assertEqual((self.stage / "umac.ko").read_text(), "patched")
        self.assertEqual((self.stage / "api_network.stock.lua").read_text(), "api")
        self.assertFalse(self.hook.exists())
        self.run_step(self.stage, "activate")
        self.assertEqual((self.base / "armed").read_text(), "trial\n")
        self.assertTrue(self.hook.exists())
        self.assertEqual((self.root / "rebooted").read_text(), "reboot")
        self.run_step(self.base, "restore")
        self.assertFalse(self.hook.exists())
        self.assertFalse((self.base / "armed").exists())
        self.assertTrue((self.base / "api_network.stock.lua").exists())
        self.write("proc/sys/kernel/random/boot_id", "second-boot\n")
        (self.root / "sys/module/umac").mkdir(parents=True)
        (self.root / "sys/class/net/ath0").mkdir(parents=True)
        self.run_step(self.base, "stock")

    def test_existing_stage_or_hook_is_never_overwritten(self):
        self.stage.mkdir()
        self.run_step(self.bundle, "prepare", False)
        self.stage.rmdir()
        self.hook.write_text("other project's hook", encoding="utf-8")
        self.run_step(self.bundle, "prepare", False)
        self.assertEqual(self.hook.read_text(), "other project's hook")

    def test_reboot_since_prepare_prevents_activate(self):
        self.run_step(self.bundle, "prepare")
        self.write("proc/sys/kernel/random/boot_id", "different-boot\n")
        self.run_step(self.stage, "activate", False)
        self.assertFalse(self.base.exists())
        self.assertFalse(self.hook.exists())

    def healthy_trial(self):
        self.run_step(self.bundle, "prepare")
        self.run_step(self.stage, "activate")
        (self.base / "armed").rename(self.base / "booting")
        self.write("proc/sys/kernel/random/boot_id", "second-boot\n")
        self.write("lib/modules/4.4.60/umac.ko", "patched")
        self.write("proc/mounts", "fixture " + unix(self.root / "lib/modules/4.4.60/umac.ko") + " none bind 0 0\n")
        (self.root / "sys/module/umac").mkdir(parents=True)
        for name in ("rssi77-bound", "rssi77-driver-ready", "rssi77-healthy"):
            self.write("tmp/" + name, "")

    def test_confirm_rearms_only_a_healthy_pending_trial(self):
        self.healthy_trial()
        self.run_step(self.base, "confirm")
        self.assertEqual((self.base / "armed").read_text(), "enabled\n")
        self.assertFalse((self.base / "booting").exists())
        self.run_step(self.base, "confirm", False)

    def test_timeout_during_verification_cannot_rearm(self):
        self.healthy_trial()
        self.env["SIM_EXPIRE"] = "1"
        self.run_step(self.base, "confirm", False)
        self.assertFalse((self.base / "armed").exists())
        self.assertFalse((self.base / "booting").exists())
        self.assertFalse((self.root / "tmp/rssi77-transition-lock").exists())


if __name__ == "__main__":
    unittest.main()
