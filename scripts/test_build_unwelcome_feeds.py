import ipaddress
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import build_unwelcome_feeds as build


def nets(*texts):
    return {ipaddress.ip_network(text) for text in texts}


class ParseTest(unittest.TestCase):
    def test_plain_ignores_comments(self):
        self.assertEqual(build.parse_plain("# a\n8.8.4.1 # b\n\n9.9.0.0/24\n"), nets("8.8.4.1", "9.9.0.0/24"))

    def test_surge_takes_address_rules_only(self):
        text = "DOMAIN,a.test\nIP-CIDR,8.8.4.0/24,no-resolve\nIP-CIDR6,2a00::1/128\n# IP-CIDR,1.1.1.1/32\n"
        self.assertEqual(build.parse_surge(text), nets("8.8.4.0/24", "2a00::1"))

    def test_adblock_takes_only_rules_for_the_whole_address(self):
        text = "\n".join([
            "||8.8.4.1^", "||8.8.4.2^$popup", "||8.8.4.3^$all,important",
            "||8.8.4.4^$third-party", "||8.8.4.5/ad.js", "||8.8.4.6:8080^", "||8.8.4.7^$domain=a.test",
            "||8.8.4.8.sslip.io^", "||8.8.4.9^", "@@||8.8.4.9^", "||999.8.4.1^",
        ])
        self.assertEqual(build.parse_adblock(text), nets("8.8.4.1", "8.8.4.2", "8.8.4.3"))


class FetchTest(unittest.TestCase):
    def test_uses_the_second_copy_when_the_first_fails(self):
        reply = mock.MagicMock()
        reply.__enter__.return_value.read.return_value = b"8.8.4.1\n"
        with mock.patch.object(build.urllib.request, "urlopen", side_effect=[OSError("gone"), reply]):
            self.assertEqual(build.fetch("https://a.test/x", "https://b.test/x"), "8.8.4.1\n")
        with mock.patch.object(build.urllib.request, "urlopen", side_effect=OSError("gone")):
            with self.assertRaisesRegex(RuntimeError, "no copy of"):
                build.fetch("https://a.test/x")


class SelectTest(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.dict(build.LIMITS, {"malware": (1, 3)})
        patch.start()
        self.addCleanup(patch.stop)

    def test_leaves_out_shared_and_reserved_addresses(self):
        shared = build.Ranges(nets("8.8.4.0/24", "2a00::/32"))
        kept = build.select("malware", nets("8.8.4.9", "8.8.5.1", "10.0.0.1", "2a00::1", "2a01::1"), shared)
        self.assertEqual(kept, [ipaddress.ip_network("8.8.5.1"), ipaddress.ip_network("2a01::1")])

    def test_leaves_out_a_network_that_contains_a_shared_address(self):
        kept = build.select("malware", nets("8.8.4.0/24", "8.8.6.0/24"), build.Ranges(nets("8.8.4.9")))
        self.assertEqual(kept, [ipaddress.ip_network("8.8.6.0/24")])

    def test_keeps_a_shared_address_from_the_fixed_list(self):
        kept = build.select("malware", nets("8.8.4.1"), build.Ranges(nets("8.8.4.0/24")), nets("8.8.4.2"))
        self.assertEqual(kept, [ipaddress.ip_network("8.8.4.2")])

    def test_refuses_wide_networks_and_implausible_sizes(self):
        nothing = build.Ranges(set())
        with self.assertRaisesRegex(RuntimeError, "too wide"):
            build.select("malware", nets("8.8.0.0/16"), nothing)
        for networks in (set(), nets("8.8.4.1", "8.8.4.2", "8.8.4.3", "8.8.4.4")):
            with self.assertRaisesRegex(RuntimeError, "expected 1 to 3"):
                build.select("malware", networks, nothing)


class MainTest(unittest.TestCase):
    def run_main(self, directory, hagezi):
        def fetch(*urls):
            if urls == build.HAGEZI:
                return hagezi
            return {build.HTTPDNS[0]: "IP-CIDR,8.8.7.1/32\n"}.get(urls[0], "")

        with mock.patch.object(build, "fetch", side_effect=fetch), \
                mock.patch.dict(build.LIMITS, {"httpdns": (1, 9), "malware": (1, 9)}), \
                mock.patch("sys.argv", ["build", "--directory", str(directory)]):
            build.main()

    def test_writes_both_lists_and_keeps_them_when_one_is_implausible(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            (directory / "httpdns-fixed.txt").write_text("8.8.7.2 # b\n", encoding="utf-8")
            self.run_main(directory, "8.8.5.1\n")
            self.assertEqual((directory / "httpdns.txt").read_text(encoding="utf-8"), "8.8.7.1\n8.8.7.2\n")
            self.assertEqual((directory / "malware.txt").read_text(encoding="utf-8"), "8.8.5.1\n")
            (directory / "httpdns-fixed.txt").write_text("8.8.7.3\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                self.run_main(directory, "")
            self.assertEqual((directory / "httpdns.txt").read_text(encoding="utf-8"), "8.8.7.1\n8.8.7.2\n")


if __name__ == "__main__":
    unittest.main()
