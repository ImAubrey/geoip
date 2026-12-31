#!/usr/bin/env python3
"""Refresh the unwelcome-ip lists that come from public blocklists.

httpdns.txt  servers that apps ask for DNS answers over HTTP, by bare address
malware.txt  malware, phishing and malicious advertising servers

A blocklist can name an address that many unrelated sites share. Addresses in
the CDN, Anycast, public DNS and Tor lists this repository publishes are
therefore left out, unless httpdns-fixed.txt names them. On any failure the
saved files stay as they are and the script exits with an error.
"""

import argparse
import bisect
import concurrent.futures
import ipaddress
import re
import sys
import urllib.request
from pathlib import Path


USER_AGENT = "geoip-list-builder/1.0"
MAX_BYTES = 32 * 1024 * 1024
PUBLISHED = "https://raw.githubusercontent.com/ImAubrey/geoip/release/text/{}.txt"
SHARED = (
    "anycast", "apple", "cloudflare", "cloudfront", "common-dns", "facebook", "fastly",
    "google", "netflix", "private", "telegram", "tor", "twitter",
)
HTTPDNS = ("https://raw.githubusercontent.com/VirgilClyne/GetSomeFries/main/ruleset/HTTPDNS.Block.list",)
# The same file on two hosts. The author's GitHub account is gone.
HAGEZI = (
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/ips/tif.txt",
    "https://codeberg.org/hagezi/mirror2/raw/branch/main/dns-blocklists/ips/tif.txt",
)
ADGUARD = "https://filters.adtidy.org/extension/ublock/filters/{}.txt"
# Base, tracking protection, mobile ads, Chinese, DNS filter.
ADGUARD_FILTERS = (2, 3, 11, 224, 15)
# Smallest and largest plausible number of entries.
LIMITS = {"httpdns": (20, 500), "malware": (10_000, 150_000)}
# The widest network a blocklist entry may cover, by IP version.
WIDEST = {4: 24, 6: 48}

SURGE_RULE = re.compile(r"IP-CIDR6?,([^,\s]+)")
# Only rules that block a whole address. Rules with a port, a path, or an option
# that limits them to some requests do not say that the server itself is bad.
ADBLOCK_RULE = re.compile(r"(@@)?\|\|((?:\d{1,3}\.){3}\d{1,3})\^(?:\$(?:all|document|important|popup)(?:,(?:all|document|important|popup))*)?")


def fetch(*urls: str) -> str:
    """Return the first of several equivalent addresses that answers."""
    for position, url in enumerate(urls, 1):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=30) as response:
                body = response.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ValueError("response is too large")
            return body.decode("utf-8")
        except (OSError, ValueError) as error:
            print(f"cannot read {url}: {type(error).__name__}: {error}", file=sys.stderr)
            if position == len(urls):
                raise RuntimeError(f"no copy of {urls[0]} could be read") from error


def parse_plain(text: str) -> set:
    lines = (line.split("#", 1)[0].strip() for line in text.splitlines())
    return {ipaddress.ip_network(line) for line in lines if line}


def parse_surge(text: str) -> set:
    matches = map(SURGE_RULE.match, text.splitlines())
    return {ipaddress.ip_network(match[1]) for match in matches if match}


def parse_adblock(text: str) -> set:
    blocked, allowed = set(), set()
    for match in filter(None, map(ADBLOCK_RULE.fullmatch, map(str.strip, text.splitlines()))):
        try:
            (allowed if match[1] else blocked).add(ipaddress.ip_network(match[2]))
        except ValueError:
            continue
    return blocked - allowed


class Ranges:
    """Answers whether a network overlaps any network of a set."""

    def __init__(self, networks):
        self.spans = {}
        for version in (4, 6):
            merged = list(ipaddress.collapse_addresses(n for n in networks if n.version == version))
            self.spans[version] = ([int(n[0]) for n in merged], [int(n[-1]) for n in merged])

    def overlap(self, network) -> bool:
        starts, ends = self.spans[network.version]
        position = bisect.bisect_right(starts, int(network[-1])) - 1
        return position >= 0 and ends[position] >= int(network[0])


def select(name: str, networks, shared: Ranges, fixed=frozenset()) -> list:
    networks = networks | fixed
    wide = sorted(str(n) for n in networks if n.prefixlen < WIDEST[n.version])
    if wide:
        raise RuntimeError(f"{name}: network too wide, review by hand: {', '.join(wide[:5])}")
    kept = {n for n in networks if n in fixed or (n.is_global and not shared.overlap(n))}
    low, high = LIMITS[name]
    if not low <= len(kept) <= high:
        raise RuntimeError(f"{name}: {len(kept)} entries, expected {low} to {high}")
    print(f"{name}: {len(kept)} entries, {len(networks) - len(kept)} shared or reserved left out")
    return sorted(kept, key=lambda n: (n.version, n))


def render(networks) -> str:
    return "".join(
        f"{n.network_address if n.prefixlen == n.max_prefixlen else n}\n" for n in networks
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Refresh the lists taken from public blocklists.")
    parser.add_argument("--directory", default="custom/unwelcome-ip")
    directory = Path(parser.parse_args().directory)

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        published = [pool.submit(fetch, PUBLISHED.format(name)) for name in SHARED]
        httpdns = pool.submit(fetch, *HTTPDNS)
        hagezi = pool.submit(fetch, *HAGEZI)
        adguard = [pool.submit(fetch, ADGUARD.format(number)) for number in ADGUARD_FILTERS]
        shared = Ranges(set().union(*(parse_plain(f.result()) for f in published)))
        lists = {
            "httpdns": parse_surge(httpdns.result()),
            "malware": parse_plain(hagezi.result()).union(*(parse_adblock(f.result()) for f in adguard)),
        }

    fixed = {"httpdns": parse_plain((directory / "httpdns-fixed.txt").read_text(encoding="utf-8"))}
    # Check every list before writing any of them.
    texts = {
        name: render(select(name, networks, shared, fixed.get(name, frozenset())))
        for name, networks in lists.items()
    }
    for name, text in texts.items():
        path = directory / f"{name}.txt"
        before = set(path.read_text(encoding="utf-8").split()) if path.exists() else set()
        after = set(text.split())
        print(f"{name}: added {len(after - before)}, removed {len(before - after)}")
        if after != before:
            path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"::error::blocklist refresh failed, saved lists kept: {error}", file=sys.stderr)
        sys.exit(1)
