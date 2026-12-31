#!/usr/bin/env python3
"""Refresh custom/unwelcome-ip from the server list embedded in the source sites.

The sites share one tracking and advertising backend. Each page carries the
backend's server list as AES-256-GCM text and the page's web-sdk script carries
the key, so a plain page download is enough to read the current addresses.

The page content is not under our control. An address is accepted only if at
least two sites list it and it belongs to a published Amazon EC2 range. On any
failure the saved files stay as they are and the script exits with an error.

An address that leaves the list stays blocked for RETIRED_DAYS, because pages
that are still open keep using it. Its line carries the date it left.
"""

import argparse
import base64
import collections
import concurrent.futures
import datetime
import ipaddress
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


AWS_RANGES = "https://ip-ranges.amazonaws.com/ip-ranges.json"
URLSCAN_SEARCH = "https://urlscan.io/api/v1/search/"
# urlscan answers scripts that claim to be a browser with an empty result.
API_USER_AGENT = "geoip-list-builder/1.0"
PAGE_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)
MAX_BYTES = 4 * 1024 * 1024
MIN_SITES = 2
MAX_ADDRESSES = 64
RETIRED_DAYS = 30
# Output file name -> field in the decrypted configuration.
CATEGORIES = {"tracker": "domainList", "ads": "adDomainList"}

CIPHERTEXT = re.compile(r"encryptedData[\"']?\s*:\s*[\"']([A-Za-z0-9+/=\\_-]{200,})[\"']")
RETIRED = re.compile(r"(\S+)\s+# retired (\d{4}-\d\d-\d\d)")
SDK_SCRIPT = re.compile(r"<script[^>]+src=[\"']([^\"']*web-sdk[^\"']*\.js[^\"']*)[\"']", re.I)
SDK_KEY = re.compile(r"GcmKeyBase64\s*=\s*[\"']([A-Za-z0-9+/_-]{43}=?)[\"']")


def fetch(url: str, user_agent: str = PAGE_USER_AGENT) -> tuple[str, str]:
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with urllib.request.urlopen(request, timeout=20) as response:
        body = response.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise ValueError("response is too large")
        return response.geturl(), body.decode("utf-8", "replace")


def decode_base64(text: str) -> bytes:
    text = text.replace("\\/", "/").replace("-", "+").replace("_", "/").rstrip("=")
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


def decrypt(ciphertext: str, keys) -> dict:
    blob = decode_base64(ciphertext)
    for key in keys:
        try:
            config = json.loads(AESGCM(decode_base64(key)).decrypt(blob[:12], blob[12:], None))
        except InvalidTag:
            continue
        if isinstance(config, dict) and isinstance(config.get("data"), dict):
            config = config["data"]
        if not isinstance(config, dict):
            raise ValueError("configuration is not an object")
        return config
    raise ValueError("no SDK key opens the configuration")


def literal_addresses(entries) -> set:
    """Return the IP literals among the configured URLs. Host names are skipped."""
    addresses = set()
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, str):
            continue
        try:
            host = urllib.parse.urlsplit(entry if "://" in entry else f"https://{entry}").hostname
            addresses.add(ipaddress.ip_address(host or ""))
        except ValueError:
            continue
    return addresses


def read_site(url: str) -> dict:
    final_url, page = fetch(url)
    ciphertexts = list(dict.fromkeys(CIPHERTEXT.findall(page)))
    scripts = list(dict.fromkeys(SDK_SCRIPT.findall(page)))[:4]
    if not ciphertexts or not scripts:
        raise ValueError("page has no embedded configuration")
    keys = []
    for script in scripts:
        script_url = urllib.parse.urljoin(final_url, script.replace("&amp;", "&"))
        keys.extend(SDK_KEY.findall(fetch(script_url)[1]))
    config = decrypt(ciphertexts[0], dict.fromkeys(keys))
    found = {name: literal_addresses(config.get(field)) for name, field in CATEGORIES.items()}
    if not any(found.values()):
        raise ValueError("configuration lists no addresses")
    return found


def discover(addresses, limit: int = 8) -> list[str]:
    """Find other sites whose public urlscan records contact a known address."""
    sites = {}
    for address in list(addresses)[:2]:
        query = urllib.parse.urlencode({"q": f'ip:"{address}"', "size": 100})
        for result in json.loads(fetch(f"{URLSCAN_SEARCH}?{query}", API_USER_AGENT)[1])["results"]:
            page = result.get("page", {})
            url = urllib.parse.urlsplit(page.get("url") or "")
            if url.scheme == "https" and url.hostname:
                sites.setdefault(page.get("apexDomain") or url.hostname, f"https://{url.hostname}/")
    return list(sites.values())[:limit]


def read_sites(urls) -> list[dict]:
    results = []
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        futures = {pool.submit(read_site, url): url for url in urls}
        for future in concurrent.futures.as_completed(futures):
            host = urllib.parse.urlsplit(futures[future]).hostname
            try:
                found = future.result()
            except Exception as error:  # One broken site must not stop the others.
                print(f"skip {host}: {type(error).__name__}: {error}", file=sys.stderr)
                continue
            print(f"read {host}: " + ", ".join(f"{k}={len(v)}" for k, v in found.items()))
            results.append(found)
    return results


def load_ec2_networks(text: str) -> list:
    data = json.loads(text)
    networks = [
        ipaddress.ip_network(item[key])
        for group, key in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix"))
        for item in data[group]
        if item["service"] == "EC2"
    ]
    if len(networks) < 1000:
        raise RuntimeError("Amazon published too few EC2 ranges")
    return networks


def select(results, networks) -> dict:
    if len(results) < MIN_SITES:
        raise RuntimeError(f"only {len(results)} site(s) could be read, {MIN_SITES} required")
    selected = {}
    for name in CATEGORIES:
        votes = collections.Counter(address for found in results for address in found[name])
        agreed = {address for address, count in votes.items() if count >= MIN_SITES}
        outside = sorted(
            str(a) for a in agreed if not any(a.version == n.version and a in n for n in networks)
        )
        if outside:
            raise RuntimeError(f"{name}: not in Amazon EC2, review by hand: {', '.join(outside)}")
        if not 1 <= len(agreed) <= MAX_ADDRESSES:
            raise RuntimeError(f"{name}: {len(agreed)} agreed addresses, expected 1 to {MAX_ADDRESSES}")
        selected[name] = sorted(agreed, key=lambda a: (a.version, a))
    return selected


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    lines = (line.split("#", 1)[0].strip() for line in path.read_text(encoding="utf-8").splitlines())
    return [line for line in lines if line]


def read_retired(path: Path) -> dict:
    """Return the retired addresses of a saved list with the date each one left."""
    if not path.exists():
        return {}
    matches = map(RETIRED.fullmatch, path.read_text(encoding="utf-8").splitlines())
    return {match[1]: datetime.date.fromisoformat(match[2]) for match in matches if match}


def render(current, saved, retired, today) -> str:
    """List the current addresses, then the recently retired ones with their dates."""
    current = {str(address) for address in current}
    left = {address: retired.get(address, today) for address in saved if address not in current}
    left = {a: day for a, day in left.items() if (today - day).days < RETIRED_DAYS}
    key = ipaddress.ip_address
    order = lambda addresses: sorted(addresses, key=lambda a: (key(a).version, key(a)))
    return "".join(f"{address}\n" for address in order(current)) + "".join(
        f"{address} # retired {left[address]}\n" for address in order(left)
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Refresh the unwelcome-ip address lists.")
    parser.add_argument("--directory", default="custom/unwelcome-ip")
    args = parser.parse_args()
    directory = Path(args.directory)

    results = read_sites(read_lines(directory / "sources.txt"))
    if len(results) < MIN_SITES:
        retired = read_retired(directory / "tracker.txt")
        known = [a for a in read_lines(directory / "tracker.txt") if a not in retired]
        print("too few fixed sites answered, asking urlscan for current ones")
        results += read_sites(discover(known))

    selected = select(results, load_ec2_networks(fetch(AWS_RANGES, API_USER_AGENT)[1]))
    today = datetime.datetime.now(datetime.timezone.utc).date()
    for name, addresses in selected.items():
        path = directory / f"{name}.txt"
        saved, retired = read_lines(path), read_retired(path)
        text = render(addresses, saved, retired, today)
        if not path.exists() or text != path.read_text(encoding="utf-8"):
            path.write_text(text, encoding="utf-8")
        listed, before = {str(a) for a in addresses}, set(saved) - set(retired)
        kept = sorted(read_retired(path))
        print(
            f"{name}: {len(listed)} addresses, added {sorted(listed - before) or 'none'}, "
            f"left {sorted(before - listed) or 'none'}, still blocked {kept or 'none'}"
        )


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"::error::unwelcome-ip refresh failed, saved lists kept: {error}", file=sys.stderr)
        sys.exit(1)
