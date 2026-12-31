import base64
import datetime
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import build_unwelcome_ip as build


KEY = bytes(range(32))
NETWORKS = [ipaddress.ip_network("198.51.100.0/24")]


def page(config, key=KEY):
    nonce = b"0" * 12
    blob = base64.b64encode(nonce + AESGCM(key).encrypt(nonce, json.dumps(config).encode(), None))
    text = blob.decode().replace("/", "\\/")
    return f"<script src='/js/web-sdk-v1.js?v=1'></script> encryptedConfig: {{ encryptedData: '{text}' }}"


def config(tracker, ads, **extra):
    return {"domainList": tracker, "adDomainList": ads, "padding": "x" * 200, **extra}


def found(tracker, ads=("198.51.100.200",)):
    return {
        "tracker": {ipaddress.ip_address(a) for a in tracker},
        "ads": {ipaddress.ip_address(a) for a in ads},
    }


class ReadSiteTest(unittest.TestCase):
    def read(self, html, key=KEY):
        script = f'this._secondGcmKeyBase64="{base64.b64encode(key).decode()}"'
        replies = {"https://a.test/": html, "https://a.test/js/web-sdk-v1.js?v=1": script}
        with mock.patch.object(build, "fetch", side_effect=lambda url: (url, replies[url])):
            return build.read_site("https://a.test/")

    def test_reads_ip_literals_and_ignores_host_names(self):
        html = page(config(["https://198.51.100.1:15212", "https://ads.example.com"], ["https://198.51.100.2"]))
        self.assertEqual(self.read(html), found(["198.51.100.1"], ["198.51.100.2"]))

    def test_rejects_a_configuration_the_key_cannot_open(self):
        with self.assertRaisesRegex(ValueError, "no SDK key"):
            self.read(page(config(["https://198.51.100.1"], [])), key=bytes(32))

    def test_rejects_a_page_without_configuration(self):
        with self.assertRaisesRegex(ValueError, "no embedded"):
            self.read("<html></html>")


class DiscoverTest(unittest.TestCase):
    def test_returns_one_https_page_per_site(self):
        pages = [("https://a.one.test/x", "one.test"), ("https://b.one.test/", "one.test"),
                 ("http://two.test/", "two.test"), ("https://three.test/", "three.test")]
        reply = json.dumps({"results": [{"page": {"url": u, "apexDomain": a}} for u, a in pages]})
        with mock.patch.object(build, "fetch", return_value=("", reply)) as fetch:
            sites = build.discover(["198.51.100.1"])
        self.assertEqual(sites, ["https://a.one.test/", "https://three.test/"])
        self.assertEqual(fetch.call_args.args[1], build.API_USER_AGENT)


class SelectTest(unittest.TestCase):
    def test_needs_two_sites_to_agree(self):
        results = [found(["198.51.100.1", "198.51.100.9"]), found(["198.51.100.1"])]
        self.assertEqual(build.select(results, NETWORKS)["tracker"], [ipaddress.ip_address("198.51.100.1")])

    def test_one_site_is_not_enough(self):
        with self.assertRaisesRegex(RuntimeError, "only 1 site"):
            build.select([found(["198.51.100.1"])], NETWORKS)

    def test_refuses_addresses_outside_ec2(self):
        with self.assertRaisesRegex(RuntimeError, "8.8.8.8"):
            build.select([found(["8.8.8.8"])] * 2, NETWORKS)

    def test_refuses_an_empty_or_oversized_list(self):
        many = [f"198.51.100.{i}" for i in range(build.MAX_ADDRESSES + 1)]
        for addresses in ([], many):
            with self.assertRaisesRegex(RuntimeError, "agreed addresses"):
                build.select([found(addresses)] * 2, NETWORKS)


class MainTest(unittest.TestCase):
    def run_main(self, directory, results):
        with mock.patch.object(build, "read_sites", side_effect=results), \
                mock.patch.object(build, "discover", return_value=[]), \
                mock.patch.object(build, "fetch", return_value=("", "")), \
                mock.patch.object(build, "load_ec2_networks", return_value=NETWORKS), \
                mock.patch("sys.argv", ["build", "--directory", str(directory)]):
            build.main()

    def test_failure_keeps_the_saved_lists(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "tracker.txt"
            path.write_text("198.51.100.7\n")
            with self.assertRaises(RuntimeError):
                self.run_main(name, [[], []])
            self.assertEqual(path.read_text(), "198.51.100.7\n")

    def test_success_keeps_an_address_that_left_with_its_date(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "tracker.txt"
            path.write_text("198.51.100.7\n", encoding="utf-8")
            results = [found(["198.51.100.8"])] * 2
            self.run_main(name, [results])
            today = datetime.datetime.now(datetime.timezone.utc).date()
            expected = f"198.51.100.8\n198.51.100.7 # retired {today}\n"
            self.assertEqual(path.read_text(encoding="utf-8"), expected)
            self.run_main(name, [results])
            self.assertEqual(path.read_text(encoding="utf-8"), expected)


class RenderTest(unittest.TestCase):
    def test_retired_addresses_expire_or_return(self):
        today = datetime.date(2026, 12, 31)
        retired = {
            "198.51.100.1": datetime.date(2026, 12, 2),
            "198.51.100.2": datetime.date(2026, 12, 1),
            "198.51.100.3": datetime.date(2026, 12, 20),
        }
        saved = [*retired, "198.51.100.9"]
        current = [ipaddress.ip_address("198.51.100.3"), ipaddress.ip_address("198.51.100.9")]
        self.assertEqual(
            build.render(current, saved, retired, today),
            "198.51.100.3\n198.51.100.9\n198.51.100.1 # retired 2026-12-02\n",
        )


if __name__ == "__main__":
    unittest.main()
