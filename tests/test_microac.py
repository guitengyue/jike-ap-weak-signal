"""Offline checks for stage-2 root: microAC backdoor client and self-built AC replies.

Run: python -m unittest discover -s tests -p test_microac.py
No AP, firmware, password, network connection, device write or reboot is used.
Everything runs against synthetic models, MACs, addresses and payloads.
These tests cover formula parity, payload construction and CLI safety gates,
not real device behaviour.
"""
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
import unittest.mock
import urllib.parse
import zlib
import base64
import contextlib

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/microac"


def load(name):
    path = SOURCE / (name + ".py")
    spec = importlib.util.spec_from_file_location("m_" + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


microac_root = load("microac_root")
acd_god = load("acd_god")

MODEL = "AX1800MI"
MAC = "02:00:00:00:00:07"
IP = "198.51.101.141"
RANDOM = "4c9b7879-704c-40"
# Published vector for the redacted identifier pair, computed with the published formula.
ACCMD_VECTOR = "f66d4519f8bf714a7783a86a8b1d99ce"
REPORT_VECTOR = "30fdbd340403eba0fe5a5204926fa8ea"


class ChecksumTests(unittest.TestCase):
    def test_sumhexa_is_md5_hex(self):
        self.assertEqual(microac_root.md5hex("ABC"), "902fbdd2b1df0c4f70b4a5d23525e932")
        self.assertEqual(microac_root.sumhexa("ABC"), microac_root.md5hex("ABC"))

    def test_accmd_checksum_vector(self):
        self.assertEqual(microac_root.accmd_checksum(MODEL, RANDOM, MAC), ACCMD_VECTOR)

    def test_accmd_checksum_argument_order_matters(self):
        self.assertNotEqual(microac_root.accmd_checksum(MODEL, MAC, RANDOM), ACCMD_VECTOR)
        self.assertNotEqual(microac_root.accmd_checksum(MODEL.lower(), RANDOM, MAC), ACCMD_VECTOR)
        mixed = "02:0a:00:00:00:0b"  # a MAC containing letters: case is significant
        self.assertNotEqual(microac_root.accmd_checksum(MODEL, RANDOM, mixed),
                            microac_root.accmd_checksum(MODEL, RANDOM, mixed.upper()))

    def test_report_checksum_vector(self):
        self.assertEqual(acd_god.report_checksum("N3000", "02:00:00:00:00:04"), REPORT_VECTOR)

    def test_report_checksum_uses_twenty_char_prefix(self):
        import hashlib
        model, mac = "AX5RM", "02:00:00:00:00:03"
        want = hashlib.md5((model + hashlib.md5(mac.encode()).hexdigest()[:20]).encode()).hexdigest()
        self.assertEqual(acd_god.report_checksum(model, mac), want)

    def test_encode_uri_is_not_the_checksum(self):
        # The percent-encoder in the vendor client is encodeURI, not the checksum.
        self.assertEqual(microac_root.encode_uri("a:b"), "a%3Ab")
        self.assertNotEqual(microac_root.encode_uri(MODEL), microac_root.accmd_checksum(MODEL, RANDOM, MAC))

    def test_candidate_checksums_cover_mac_forms_and_model_case(self):
        cands = dict(microac_root.candidate_checksums(MODEL, RANDOM, MAC))
        self.assertEqual(cands["mac#0"], ACCMD_VECTOR)
        self.assertEqual(len(cands), 4)  # 3 MAC forms + one distinct model case
        self.assertIn("model=ax1800mi", cands)
        self.assertEqual(cands["mac#0"], cands["mac#2"])  # this MAC has no letters
        self.assertEqual(len(microac_root.candidate_checksums("ax1800mi", RANDOM, MAC)), 4)


class CryptoTests(unittest.TestCase):
    def test_round_trip_with_fixed_key(self):
        payload = "id > /tmp/ac_god_proof.txt\n"
        cipher = microac_root.jike_encrypt(payload, b"123456")
        self.assertEqual(microac_root.jike_decrypt(cipher), payload)
        self.assertEqual(acd_god.jike_decrypt(acd_god.jike_encrypt(payload)), payload)

    def test_key_is_carried_in_header(self):
        cipher = microac_root.jike_encrypt("id", b"abcdef")
        self.assertEqual(base64.b64decode(cipher)[:6], b"abcdef")

    def test_key_length_is_enforced(self):
        with self.assertRaises(ValueError):
            microac_root.jike_encrypt("id", b"short")
        with self.assertRaises(ValueError):
            acd_god.jike_encrypt("id", b"toolong!")

    def test_md5crypt_shape(self):
        h = acd_god.make_hash("passw0rd", "Ab3dEf7h")
        self.assertTrue(h.startswith("$1$Ab3dEf7h$"))
        self.assertEqual(len(h.split("$")[-1]), 22)


class ConfigPackageTests(unittest.TestCase):
    def package(self, **myap):
        cfg = {"myap": dict({"lanmac": MAC, "private_ac": "198.51.101.11"}, **myap),
               "wireless": {"ssid": "ssid-1"}}
        return microac_root.build_config_package(cfg)

    def test_build_and_load_round_trip(self):
        text = self.package()
        self.assertTrue(text.startswith("<config_str>"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ap.bin"
            path.write_text(text, encoding="utf-8")
            raw, obj = microac_root.load_config_package(str(path))
        self.assertEqual(obj["myap"]["lanmac"], MAC)
        self.assertEqual(raw.decode("utf-8"), text)

    def test_payload_round_trips_through_encrypt(self):
        text = self.package(private_ac="198.51.101.185")
        self.assertEqual(microac_root.jike_decrypt(microac_root.jike_encrypt(text)), text)

    def test_rejects_non_config_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "junk.bin"
            path.write_bytes(b"not a config package")
            with self.assertRaises(SystemExit):
                microac_root.load_config_package(str(path))

    def test_json_is_deflated_and_b64_wrapped(self):
        text = self.package()
        inner = text[len("<config_str>"):-len("</config_str>")]
        obj = json.loads(zlib.decompress(base64.b64decode(inner)).decode("utf-8"))
        self.assertEqual(obj["myap"]["private_ac"], "198.51.101.11")


class ReplyTests(unittest.TestCase):
    def test_dry_reply_has_no_cmd(self):
        reply = acd_god.build_reply(MODEL, MAC, "fp-token", "cipher-text", False)
        self.assertNotIn("cmd", reply)
        self.assertEqual(reply["ret"], 1)
        self.assertEqual(reply["fingerprint"], "fp-token")
        self.assertEqual(reply["config_md5"], "fp-token")
        self.assertRegex(reply["checksum"], r"^[0-9a-f]{32}$")
        self.assertEqual(reply["checksum"], acd_god.report_checksum(MODEL, MAC))

    def test_scoped_reply_carries_god_payload(self):
        reply = acd_god.build_reply(MODEL, MAC, "fp", "cipher-text", True)
        self.assertEqual(reply["cmd"], {"name": "god", "value": "cipher-text"})

    def test_missing_identity_yields_empty_checksum(self):
        self.assertEqual(acd_god.build_reply("", "", "fp", "c", True)["checksum"], "")

    def test_report_body_parsing_shape(self):
        # The report body the device sends: data=<urlencoded json>&mac=..&model=..&fingerprint=..
        body = urllib.parse.urlencode({
            "data": json.dumps({"mac": MAC, "model": MODEL}, ensure_ascii=False),
            "mac": MAC, "model": MODEL, "fingerprint": "tok"})
        fields = dict(p.split("=", 1) for p in body.split("&"))
        self.assertEqual(fields["model"], MODEL)
        self.assertEqual(json.loads(urllib.parse.unquote_plus(fields["data"]))["mac"], MAC)


class PayloadTests(unittest.TestCase):
    def args(self, **kw):
        class A:
            pass
        a = A()
        a.cmd = None
        a.payload_file = None
        a.payload_stdin = False
        a.pass_from_env = False
        a.ssh = False
        a.ssh_port = 10022
        a.salt = None
        for k, v in kw.items():
            setattr(a, k, v)
        return a

    def test_default_payload_is_inert_proof(self):
        payload = acd_god.build_payload(self.args())
        self.assertIn("ac_god_proof.txt", payload)
        self.assertNotIn("shadow", payload)

    def test_cmd_payload(self):
        self.assertIn("id", acd_god.build_payload(self.args(cmd="id")))

    def test_pass_from_env_requires_env_var(self):
        env = {k: v for k, v in os.environ.items() if k != "JK_ROOT_PASSWORD"}
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(SystemExit):
                acd_god.build_payload(self.args(pass_from_env=True))

    def test_pass_payload_uses_supplied_salt(self):
        with unittest.mock.patch.dict(os.environ, {"JK_ROOT_PASSWORD": "s3cr3t"}):
            payload = acd_god.build_payload(self.args(pass_from_env=True, salt="Ab3dEf7h"))
        self.assertIn("sed -i 's|^root:[^:]*:|root:$1$Ab3dEf7h$", payload)
        self.assertNotIn("s3cr3t", payload)

    def test_ssh_payload_targets_configured_port(self):
        payload = acd_god.build_payload(self.args(ssh=True, ssh_port=10022))
        self.assertIn("dropbear", payload)
        self.assertIn("-p 10022", payload)


class CliGateTests(unittest.TestCase):
    """The write path must fail closed before any network access."""

    def test_config_without_data_file(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(microac_root.main(["config", IP, "--lanmac", MAC]), 2)

    def test_config_refuses_without_yes(self):
        def boom(*a, **kw):
            raise AssertionError("network touched before the --yes gate")

        original = microac_root.getrandom
        microac_root.getrandom = boom
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "ap.bin"
                path.write_text(microac_root.build_config_package({"myap": {"lanmac": MAC}}),
                                encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = microac_root.main(["config", IP, "--lanmac", MAC,
                                            "--data-file", str(path),
                                            "--patch-ac", "198.51.101.185"])
        finally:
            microac_root.getrandom = original
        self.assertEqual(rc, 2)

    def test_probe_requires_lanmac(self):
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stdout(io.StringIO()):
                microac_root.main(["probe", IP])

    def test_payload_prints_decryptable_cipher(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = microac_root.main(["payload", IP, "--payload-text", "id > /tmp/x"])
        self.assertEqual(rc, 0)
        self.assertEqual(microac_root.jike_decrypt(out.getvalue().strip()), "id > /tmp/x")

    def test_checksum_mode(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = microac_root.main(["checksum", IP, "--apmodel", MODEL, "--lanmac", MAC,
                                    "--random", RANDOM])
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue().strip(), ACCMD_VECTOR)


if __name__ == "__main__":
    unittest.main()
