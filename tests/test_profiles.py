"""Offline target and inventory tests. No AP or network access."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from device_profile import FIRMWARE, validate_profile
from make_profile import make_profile


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.target = dict(host="10.23.45.67", model="AX1800MI",
                           version="7.1_2022032400", management_mac="02:00:00:00:00:10")
        fw = FIRMWARE["AX1800MI", self.target["version"]]
        self.facts = dict(kernel="4.4.60", management_mac=self.target["management_mac"],
                          serial="123456", stock_sha256=fw["stock"], live_sha256=fw["stock"],
                          api_sha256=fw["api_stock"], legacy_page_sha256=fw["page_stock"],
                          business={"ath0": "Example Network"}, existing_installation=False)

    def test_target_defaults_and_inventory(self):
        p = make_profile(self.target, self.facts)
        self.assertEqual((p["admit"], p["kick"], p["exempt_mac"]), (-75, -82, None))
        self.assertEqual(p["business"], {"ath0": "Example Network"})
        self.assertEqual(p["serial"], "123456")

    def test_refuse_wrong_device_or_modified_firmware(self):
        for field, value in (("kernel", "other"), ("management_mac", "02:00:00:00:00:11"),
                             ("stock_sha256", "0"*64), ("live_sha256", "0"*64),
                             ("api_sha256", "0"*64), ("legacy_page_sha256", "0"*64),
                             ("existing_installation", True), ("serial", ""), ("business", {})):
            with self.subTest(field=field), self.assertRaises(ValueError):
                make_profile(self.target, dict(self.facts, **{field: value}))

    def test_n3000_hardware_and_both_versions(self):
        for version in ("7.2_2022111500", "8.0_2024061700"):
            target = dict(self.target, model="N3000", version=version)
            fw = FIRMWARE["N3000", version]
            facts = dict(self.facts, serial="", stock_sha256=fw["stock"], live_sha256=fw["stock"],
                         api_sha256=fw["api_stock"], legacy_page_sha256=fw["page_stock"],
                         v8_page_sha256=fw["page_stock"],
                         device_tree="Qualcomm Technologies, Inc. N3000/IPQ5018/AP-MP02.1")
            self.assertEqual(make_profile(target, facts)["serial"], "")
            with self.assertRaises(ValueError):
                make_profile(target, dict(facts, device_tree="different hardware"))

    def test_public_host_dns_or_credentials_rejected(self):
        for host in ("192.0.2.10", "127.0.0.1", "8.8.8.8", "ap.example", "10.0.0.1;id", "::1"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                validate_profile(dict(self.target, host=host))
        with self.assertRaises(ValueError):
            validate_profile(dict(self.target, password="not-a-real-secret"))

    def test_unicast_mac(self):
        for address in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:00:00:00:01", "bad"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                validate_profile(dict(self.target, exempt_mac=address))

    def test_threshold_edges_and_disabled(self):
        for a, k in ((-75, -82), (-89, -110), (-31, -40), (0, 0)):
            self.assertEqual(validate_profile(dict(self.target, admit=a, kick=k))["admit"], a)
        for a, k in ((-90, -82), (-75, -75), (-75, -74), (0, -82), (-75, -111), (True, -82)):
            with self.subTest(a=a,k=k), self.assertRaises(ValueError):
                validate_profile(dict(self.target, admit=a, kick=k))

    def test_utf8_ssid_and_interface_constraints(self):
        for name in ("中文网络", 'Example "quote"', "Example's network", "a"*32):
            p = make_profile(self.target, dict(self.facts, business={"ath0": name}))
            self.assertEqual(p["business"]["ath0"], name)
        for business in ({"ath99": "Example"}, {"ath0;id": "Example"}, {"ath0": "x\n"}, {"ath0": "中"*11}):
            with self.subTest(business=business), self.assertRaises(ValueError):
                make_profile(self.target, dict(self.facts, business=business))
        original = copy.deepcopy(self.target)
        make_profile(self.target, self.facts)
        self.assertEqual(self.target, original)


if __name__ == "__main__":
    unittest.main()
