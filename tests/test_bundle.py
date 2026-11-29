"""Offline bundle integrity tests. Run: python -m unittest discover -s tests -p test_bundle.py

Only the standard library is needed. Firmware generation is replaced by synthetic
artifact bytes here; the real ARM emitter has its own independent tests.
"""
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_bundle as bundle

SYNTHETIC_STOCK = b"synthetic stock fixture, not a kernel module"


def synthetic_profile(model="AX1800MI", version="7.1_2022032400"):
    return {"host": "10.255.255.254",
            "model": model, "version": version, "management_mac": "02:00:00:00:00:02",
            "serial": "123456" if model != "N3000" else "", "business": {"ath0": "test-service"},
            "exempt_mac": None, "admit": -75, "kick": -82}


def fake_emit(stock, outdir, exempt_mac):
    assert stock.read_bytes() == SYNTHETIC_STOCK
    outdir.mkdir(parents=True)
    metadata = {"stock_sha256": hashlib.sha256(SYNTHETIC_STOCK).hexdigest(),
                "patched_sha256": "a" * 64, "exempt_mac": exempt_mac}
    for name in ("build.lua", "native_test.lua"):
        (outdir / name).write_text("-- synthetic emitter fixture\n", encoding="utf-8")
    (outdir / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    return metadata


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.stock = self.root / "stock.ko"
        self.stock.write_bytes(SYNTHETIC_STOCK)
        self.profile = self.root / "profile.json"
        self.data = synthetic_profile()
        self.save_profile()
        self.output = self.root / "out"
        firmware = {key: dict(value, stock=hashlib.sha256(SYNTHETIC_STOCK).hexdigest())
                    for key, value in bundle.FIRMWARE.items()}
        self.addCleanup(patch.stopall)
        patch.object(bundle, "FIRMWARE", firmware).start()
        patch.object(bundle, "emit_artifacts", fake_emit).start()

    def save_profile(self):
        self.profile.write_text(json.dumps(self.data), encoding="utf-8")

    def build(self):
        return bundle.build(self.profile, self.stock, self.output)

    def members(self):
        with tarfile.open(self.output / "bundle.tar.gz") as archive:
            self.assertTrue(all(m.isfile() and not m.name.startswith("/") and ".." not in m.name.split("/")
                                for m in archive.getmembers()))
            return {m.name: archive.extractfile(m).read() for m in archive.getmembers()}

    def test_manifest_and_checksums(self):
        manifest = self.build()
        members = self.members()
        self.assertEqual(members["manifest.json"], (self.output / "manifest.json").read_bytes())
        self.assertEqual(set(members), set(manifest["files"]) | {"manifest.json"})
        for name, spec in manifest["files"].items():
            self.assertEqual(hashlib.sha256(members[name]).hexdigest(), spec["sha256"])
            self.assertEqual(len(members[name]), spec["size"])
        checksums = members["files.sha256"].decode().splitlines()
        hashed_names = set()
        for line in checksums:
            digest, name = line.split("  ", 1)
            hashed_names.add(name)
            self.assertEqual(digest, hashlib.sha256(members[name]).hexdigest())
        self.assertEqual(hashed_names, set(members) - {"policy.conf", "manifest.json", "files.sha256"})
        self.assertIn("policy.conf", manifest["files"])
        self.assertNotIn("umac.ko", members)
        self.assertFalse(any(SYNTHETIC_STOCK in data for data in members.values()))

    def test_no_original_or_host_in_runtime_profile(self):
        self.build()
        members = self.members()
        self.assertNotIn(self.data["host"].encode(), members["profile.lua"])
        self.assertNotIn(self.data["host"].encode(), members["profile.env"])
        self.assertNotIn(str(self.root).encode(), b"\n".join(members.values()))
        self.assertEqual(self.stock.read_bytes(), SYNTHETIC_STOCK)

    def test_deterministic_archive(self):
        self.build()
        first = (self.output / "bundle.tar.gz").read_bytes()
        self.output = self.root / "second"
        self.build()
        self.assertEqual(first, (self.output / "bundle.tar.gz").read_bytes())

    def test_no_overwrite(self):
        self.output.mkdir()
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_wrong_stock(self):
        self.stock.write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            self.build()
        self.assertFalse(self.output.exists())

    def test_rejects_credentials(self):
        self.data["password"] = "synthetic-forbidden-field"
        self.save_profile()
        with self.assertRaises(ValueError):
            self.build()

    def test_all_supported_profiles(self):
        for model, version in bundle.FIRMWARE:
            with self.subTest(model=model, version=version):
                self.data = synthetic_profile(model, version)
                self.save_profile()
                self.output = self.root / (model + version)
                self.build()
                members = self.members()
                auth = b'"header"' if version.startswith("7.2") else b'"cookie"'
                self.assertIn(auth, members["web/config.js"])
                self.assertIn(b"native_auth=" + auth, members["profile.lua"])
                self.assertIn(b"total='1'\n", members["profile.env"])

    def test_strings_cannot_escape_lua_or_shell(self):
        self.data["business"] = {"ath0": 'test "quotes" \\ 9 中文'}
        self.save_profile()
        self.build()
        members = self.members()
        self.assertIn(b'\\034quotes\\034 \\092 9 \\228', members["profile.lua"])
        self.assertNotIn(b"quotes", members["profile.env"])

    def test_exemption_matches_emitted_metadata(self):
        self.data["exempt_mac"] = "02:00:00:00:00:01"
        self.save_profile()
        self.build()
        members = self.members()
        self.assertEqual(json.loads(members["metadata.json"])["exempt_mac"], self.data["exempt_mac"])
        self.assertIn(b'exempt_mac="02:00:00:00:00:01"', members["profile.lua"])

    def test_inconsistent_emitter_is_rejected(self):
        def bad_emit(*args):
            metadata = fake_emit(*args)
            metadata["exempt_mac"] = "02:00:00:00:00:01"
            return metadata
        with patch.object(bundle, "emit_artifacts", bad_emit), self.assertRaises(ValueError):
            self.build()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
