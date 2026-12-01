"""Exercise root SSH persistence in an isolated filesystem with mock AP commands.

Run: python -m unittest discover -s tests -p test_root_ssh.py
Needs Bash; Git Bash uses MSYS symlink emulation. No real AP, firmware, password,
service, network connection or reboot is used. Only test copies are path-rebased.
These tests cover file transactions and guards, not real procd/Dropbear behavior.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/root-ssh"
BASH = shutil.which("bash") or (
    "C:/Program Files/Git/bin/bash.exe"
    if Path("C:/Program Files/Git/bin/bash.exe").exists() else None
)
OEM_HASH = "7f7d048f6a74b44bc3d7825713a6b63532fda75ae932b768b429435d5bbbaf07"
SHADOW = "root:$6$fixture$original:0:0:99999:7:::\nnobody:*:0:0:99999:7:::\n"
CHANGED_SHADOW = SHADOW.replace("original", "changed-after-install")


def unix(path):
    value = str(Path(path).resolve()).replace("\\", "/")
    return "/" + value[0].lower() + value[2:] if len(value) > 2 and value[1] == ":" else value


@unittest.skipUnless(BASH, "Bash is required")
class RootSshTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="root-ssh-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.prefix = unix(self.root)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.mock = self.root / "mock"
        self.mock.mkdir()
        self.base = self.root / "etc/gecoos/root-ssh"
        for directory in ("etc/gecoos", "etc/init.d", "etc/rc.d", "usr/sbin", "var/run", "tmp"):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        self.write("etc/jikeap_release", "APMODEL=N3000\nAP_VERSION=8.0_2024061700\n")
        self.write("etc/passwd", "root:x:0:0:root:/root:/bin/ash\nnobody:x:65534:65534::/:/bin/false\n")
        self.write("etc/shadow", SHADOW)
        self.write("etc/dropbear/dropbear_rsa_host_key", "synthetic host key\n")
        self.write("lib/functions/procd.sh", "# synthetic procd fixture\n")
        self.write("proc/sys/kernel/random/boot_id", "fixture-boot-before\n")
        self.write("proc/mounts", "overlayfs:fixture / overlay rw 0 0\n" +
                   "fixture " + self.prefix + "/overlay ubifs rw 0 0\n")
        self.write("bin/oem.lua", "#!/bin/sh\nprintf 'temporary-listener\\n' >> \"$SIM_ROOT/listener-starts\"\n", executable=True)
        self.write("etc/rc.common", """#!/bin/sh
case "$2" in
  enable)
    ln -s ../init.d/root-ssh "$SIM_ROOT/etc/rc.d/S99root-ssh"
    [ "${SIM_FAIL_ENABLE:-0}" = 0 ] || exit 9
    ln -s ../init.d/root-ssh "$SIM_ROOT/etc/rc.d/K10root-ssh"
    ;;
  enabled) [ -L "$SIM_ROOT/etc/rc.d/S99root-ssh" ] ;;
  disable) rm -f "$SIM_ROOT/etc/rc.d/S99root-ssh" "$SIM_ROOT/etc/rc.d/K10root-ssh" ;;
  stop) printf 'stop\\n' >> "$SIM_ROOT/service-actions" ;;
  *) printf '%s\\n' "$2" >> "$SIM_ROOT/service-actions" ;;
esac
""", executable=True)
        mocks = {
            "id": 'printf "%s\\n" "${SIM_UID:-0}"',
            "uname": 'case "$1" in -m) echo armv7l;; -r) echo 4.4.60;; *) exit 1;; esac',
            "ubus": 'if [ -n "${SIM_UBUS:-}" ]; then printf "%s\\n" "$SIM_UBUS"; else echo "{}"; fi',
            "netstat": 'cat "$SIM_ROOT/netstat-output" 2>/dev/null || true',
            "sync": 'printf "sync\\n" >> "$SIM_ROOT/sync-calls"',
            "reboot": 'printf "UNEXPECTED REBOOT\\n" >> "$SIM_ROOT/reboot-calls"; exit 99',
            "sha256sum": '''if [ "$#" -eq 1 ] && [ "$1" = "$SIM_ROOT/bin/oem.lua" ]; then
  printf '%s  %s\\n' "$SIM_OEM_HASH" "$1"
else
  /usr/bin/sha256sum "$@"
fi''',
            "rm": '''for item in "$@"; do
  if [ -n "${SIM_FAIL_RM:-}" ] && [ "$item" = "$SIM_ROOT/$SIM_FAIL_RM" ]; then
    echo 'Injected unlink failure' >&2
    exit 7
  fi
done
/usr/bin/rm "$@"''',
        }
        for name, body in mocks.items():
            path = self.mock / name
            path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8", newline="\n")
            path.chmod(0o700)
        for original in SOURCE.iterdir():
            if original.is_file():
                text = original.read_text(encoding="utf-8")
                # Keep the host shell interpreter; rebase all AP filesystem roots.
                text = text.replace("/bin/sh", "__HOST_SHELL__")
                text = re.sub(r"(?<![\w/.-])/(?:etc|proc|tmp|usr|bin|sbin|lib|var|overlay)(?=/|[\s'\"]|$)",
                              lambda match: self.prefix + match[0], text)
                text = text.replace("__HOST_SHELL__", "/bin/sh")
                target = self.bundle / original.name
                target.write_text(text, encoding="utf-8", newline="\n")
                target.chmod(0o700)
        self.env = dict(os.environ, SIM_ROOT=self.prefix, SIM_MOCK=unix(self.mock), SIM_OEM_HASH=OEM_HASH,
                        MSYS="winsymlinks:sys", MSYS_NO_PATHCONV="1")

    def write(self, relative, contents, executable=False):
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(contents, encoding="utf-8", newline="\n")
        target.chmod(0o700 if executable else 0o600)
        return target

    def shell(self, script, **environment):
        return subprocess.run([BASH, "-c", 'export PATH="$SIM_MOCK:/usr/bin:/bin"\n' + script], env=dict(self.env, **environment),
                              capture_output=True, text=True, timeout=10)

    def run_tool(self, name, *arguments, code=0, installed=False, **environment):
        directory = self.base if installed else self.bundle
        result = subprocess.run([BASH, "-c", 'export PATH="$SIM_MOCK:/usr/bin:/bin"\nexec /bin/bash "$@"',
                                 "--", unix(directory / name), *arguments],
                                env=dict(self.env, **environment),
                                capture_output=True, text=True, timeout=10)
        if code is None:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("$6$fixture$", result.stdout + result.stderr)
        return result

    def link_target(self, relative):
        result = self.shell('readlink "$SIM_ROOT/' + relative + '"')
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def read_shadow(self):
        result = self.shell('cat "$SIM_ROOT/etc/shadow"')
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def assert_no_activation(self):
        for name in ("service-actions", "listener-starts", "reboot-calls"):
            self.assertFalse((self.root / name).exists(), name)

    def test_preflight_is_read_only(self):
        self.run_tool("install.sh", "--check")
        self.assertFalse(self.base.exists())
        self.assertEqual(self.read_shadow(), SHADOW)
        self.assert_no_activation()

    def test_install_keeps_authentication_and_does_not_activate(self):
        self.run_tool("install.sh")
        self.assertEqual(self.read_shadow(), SHADOW)
        self.assertEqual((self.base / "backup/shadow.before").read_text(), SHADOW)
        self.assertEqual(self.link_target("etc/shadow"), self.prefix + "/etc/gecoos/root-ssh/shadow")
        self.assertEqual(self.link_target("etc/init.d/root-ssh"), self.prefix + "/etc/gecoos/root-ssh/root-ssh")
        self.assertEqual(self.link_target("etc/rc.d/S99root-ssh"), "../init.d/root-ssh")
        self.assert_no_activation()
        if os.name != "nt":
            self.assertEqual(self.base.stat().st_mode & 0o777, 0o700)
            self.assertEqual((self.base / "shadow").stat().st_mode & 0o777, 0o600)

    def test_incompatible_firmware_and_binary_do_not_write(self):
        self.write("etc/jikeap_release", "APMODEL=UNVERIFIED\nAP_VERSION=8.0_2024061700\n")
        self.run_tool("install.sh", code=None)
        self.assertFalse(self.base.exists())
        self.write("etc/jikeap_release", "APMODEL=N3000\nAP_VERSION=8.0_2024061700\n")
        self.run_tool("install.sh", code=None, SIM_OEM_HASH="0" * 64)
        self.assertFalse(self.base.exists())
        self.assertEqual(self.read_shadow(), SHADOW)

    def test_empty_or_locked_root_password_is_rejected(self):
        for password in ("", "!locked", "*disabled"):
            self.write("etc/shadow", "root:" + password + ":0:0:99999:7:::\n")
            self.run_tool("install.sh", code=None)
            self.assertFalse(self.base.exists())

    def test_existing_paths_are_not_overwritten(self):
        self.write("etc/init.d/root-ssh", "external service\n")
        self.run_tool("install.sh", code=None)
        self.assertFalse(self.base.exists())
        self.assertEqual((self.root / "etc/init.d/root-ssh").read_text(), "external service\n")
        self.assertEqual(self.read_shadow(), SHADOW)

    def test_enable_failure_restores_authentication_and_keeps_backup(self):
        self.run_tool("install.sh", code=None, SIM_FAIL_ENABLE="1")
        self.assertEqual(self.read_shadow(), SHADOW)
        self.assertEqual((self.base / "backup/shadow.before").read_text(), SHADOW)
        self.assertEqual(self.shell('test ! -L "$SIM_ROOT/etc/shadow"').returncode, 0)
        self.assertFalse((self.root / "etc/rc.d/S99root-ssh").exists())
        self.assertFalse((self.root / "etc/init.d/root-ssh").exists())
        self.assert_no_activation()

    def test_status_does_not_claim_autostart_before_reboot(self):
        self.run_tool("install.sh")
        output = self.run_tool("status.sh", installed=True, code=2).stdout
        self.assertIn("PENDING", output)
        self.assert_no_activation()

    def test_changed_boot_without_managed_service_does_not_pass(self):
        self.run_tool("install.sh")
        self.write("proc/sys/kernel/random/boot_id", "fixture-boot-after\n")
        self.write("netstat-output", "tcp 0 0 0.0.0.0:10022 0.0.0.0:* LISTEN 444/dropbear\n")
        self.run_tool("status.sh", installed=True, code=None)
        self.assert_no_activation()

    def managed_service_fixture(self, listener_pid="423"):
        self.write("proc/sys/kernel/random/boot_id", "fixture-boot-after\n")
        self.write("var/run/root-ssh.pid", "423\n")
        command = [self.prefix + "/usr/sbin/dropbear", "-F", "-P", self.prefix + "/var/run/root-ssh.pid",
                   "-p", "10022", "-K", "300", "-r", self.prefix + "/etc/dropbear/dropbear_rsa_host_key"]
        self.write("proc/423/cmdline", "\0".join(command) + "\0")
        self.write("netstat-output", "tcp 0 0 0.0.0.0:10022 0.0.0.0:* LISTEN " + listener_pid + "/dropbear\n")

    def test_status_checks_managed_pid_and_keeps_authentication_claim_separate(self):
        self.run_tool("install.sh")
        self.managed_service_fixture()
        service = '{"root-ssh":{"instances":{"instance1":{"running":true}}}}'
        output = self.run_tool("status.sh", installed=True, SIM_UBUS=service).stdout
        self.assertIn("PASS:", output)
        self.assertIn("Client authentication is NOT checked", output)
        self.managed_service_fixture(listener_pid="1423")
        self.run_tool("status.sh", installed=True, code=None, SIM_UBUS=service)
        self.assert_no_activation()

    def test_uninstall_keeps_later_passwords_backups_and_running_access(self):
        self.run_tool("install.sh")
        (self.base / "shadow").write_text(CHANGED_SHADOW, encoding="utf-8", newline="\n")
        self.run_tool("uninstall.sh", installed=True)
        self.assertEqual(self.read_shadow(), CHANGED_SHADOW)
        self.assertEqual(self.shell('test ! -L "$SIM_ROOT/etc/shadow"').returncode, 0)
        self.assertEqual((self.base / "backup/shadow.before").read_text(), SHADOW)
        backups = list((self.base / "backup").glob("shadow.at-uninstall.*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), CHANGED_SHADOW)
        self.assertEqual((self.base / "state").read_text().strip(), "uninstalled")
        for name in ("etc/init.d/root-ssh", "etc/rc.d/S99root-ssh", "etc/rc.d/K10root-ssh"):
            self.assertFalse((self.root / name).exists())
        self.assertEqual(self.link_target("usr/sbin/dropbear"), self.prefix + "/bin/oem.lua")
        self.assert_no_activation()

    def test_uninstall_refuses_externally_replaced_service(self):
        self.run_tool("install.sh")
        self.write("external-service", "external owner's file\n")
        result = self.shell('rm "$SIM_ROOT/etc/init.d/root-ssh"\nln -s "$SIM_ROOT/external-service" "$SIM_ROOT/etc/init.d/root-ssh"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.run_tool("uninstall.sh", installed=True, code=None)
        self.assertEqual(self.link_target("etc/init.d/root-ssh"), self.prefix + "/external-service")
        self.assertEqual((self.root / "external-service").read_text(), "external owner's file\n")
        self.assertEqual(self.read_shadow(), SHADOW)
        self.assertEqual(self.link_target("etc/shadow"), self.prefix + "/etc/gecoos/root-ssh/shadow")
        self.assert_no_activation()

    def test_uninstall_refuses_replaced_authentication(self):
        self.run_tool("install.sh")
        self.write("replacement-shadow", CHANGED_SHADOW)
        result = self.shell('rm "$SIM_ROOT/etc/shadow"\ncp "$SIM_ROOT/replacement-shadow" "$SIM_ROOT/etc/shadow"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.run_tool("uninstall.sh", installed=True, code=None)
        self.assertEqual(self.read_shadow(), CHANGED_SHADOW)
        self.assertTrue((self.root / "etc/rc.d/S99root-ssh").exists())
        result = self.shell('rm "$SIM_ROOT/etc/shadow"\nln -s "$SIM_ROOT/replacement-shadow" "$SIM_ROOT/etc/shadow"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.run_tool("uninstall.sh", installed=True, code=None)
        self.assertEqual(self.link_target("etc/shadow"), self.prefix + "/replacement-shadow")
        self.assertEqual(self.read_shadow(), CHANGED_SHADOW)
        self.assert_no_activation()

    def test_failed_unlink_does_not_remove_authentication_persistence(self):
        self.run_tool("install.sh")
        self.run_tool("uninstall.sh", installed=True, code=None, SIM_FAIL_RM="etc/rc.d/K10root-ssh")
        self.assertEqual(self.read_shadow(), SHADOW)
        self.assertEqual(self.link_target("etc/shadow"), self.prefix + "/etc/gecoos/root-ssh/shadow")
        self.assertTrue((self.base / "backup/shadow.before").exists())
        self.assert_no_activation()


if __name__ == "__main__":
    unittest.main()
