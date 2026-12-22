import json
import os
import re
import sys
from http.client import HTTPException
from pathlib import Path
from time import sleep
from urllib.request import urlopen

import blocklist_aggregator
import yaml
from dotenv import load_dotenv

load_dotenv()

conf = os.getenv("SCRIPT_BL_CONFIG")
bl_list = os.getenv("BLOCK_LIST")
wl_list = os.getenv("ALLOW_LIST")

DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME = re.compile(rf"(?:{DNS_LABEL}\.)+{DNS_LABEL}")


def load_scamsniffer_domains(url):
    with urlopen(url, timeout=30) as response:
        entries = json.load(response)

    if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
        raise ValueError("ScamSniffer feed must be a JSON array of strings")

    domains = set()
    skipped = 0
    for entry in entries:
        domain = entry.strip().removesuffix(".").lower()
        if len(domain) > 253 or not HOSTNAME.fullmatch(domain) or domain.rsplit(".", 1)[1].isdigit():
            skipped += 1
            continue
        domains.add(domain)

    if not domains:
        raise ValueError("ScamSniffer feed contains no valid hostnames")

    print(f"ScamSniffer: {len(domains)} unique hostnames, {skipped} invalid entries", flush=True)
    return domains


def load_optional_scamsniffer_domains(url):
    attempts = 2
    for attempt in range(1, attempts + 1):
        try:
            return load_scamsniffer_domains(url)
        except (OSError, HTTPException, ValueError) as exc:
            print(f"WARNING: ScamSniffer attempt {attempt}/{attempts} failed: {exc}",
                  file=sys.stderr, flush=True)
            if attempt < attempts:
                sleep(2)

    print("WARNING: ScamSniffer skipped for this build", file=sys.stderr, flush=True)
    return set()


# Functions
# Sort txt files
def sort_file(path):
    file = Path(path)
    file.write_text(
        "\n".join(
            sorted(
                file.read_text().split("\n")
            )
        )
    )
    with open(path, 'r') as original: data = original.read()
    with open(path, 'w') as modified: modified.write("# BLD Agregator sorted file" + data)

# Stage 1
with open(conf, encoding="utf-8") as f:
    config = yaml.safe_load(f)

with open(wl_list, encoding="utf-8") as f:
    overrides = yaml.safe_load(f) or {}

with open(bl_list, encoding="utf-8") as f:
    overrides.update(yaml.safe_load(f) or {})

scamsniffer_domains = load_optional_scamsniffer_domains(config["scamsniffer_url"])
configured_blacklist = overrides.get("blacklist", config.get("blacklist")) or []
overrides["blacklist"] = sorted(set(configured_blacklist) | scamsniffer_domains)
overrides["whitelist"] = sorted(
    set(config.get("whitelist") or []) | set(overrides.get("whitelist") or [])
)
ext_cfg = json.dumps(overrides, ensure_ascii=False)

blocklist_aggregator.save_raw(filename="blocklist.txt", cfg_update=ext_cfg, cfg_filename=conf)
blocklist_aggregator.save_hosts(filename="hosts.txt", cfg_update=ext_cfg, cfg_filename=conf)
blocklist_aggregator.save_cdb(filename="blocklist.cdb", cfg_update=ext_cfg, cfg_filename=conf)

# Stage 2
allow_yaml = """
verbose: true
whitelist: []
blacklist: []
sources:
# Export domain names data
  - urls:
      - https://raw.githubusercontent.com/m0zgen/dns-hole/master/whitelist.txt
      - https://raw.githubusercontent.com/m0zgen/dns-hole/master/vendors-wl/google.txt
      - https://raw.githubusercontent.com/m0zgen/dns-hole/master/vendors-wl/microsoft.txt
      - https://raw.githubusercontent.com/m0zgen/dns-hole/master/vendors-wl/yandex.txt
    pattern: ^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$

# "Export regex data
  - urls:
      - https://raw.githubusercontent.com/m0zgen/dns-hole/master/regex/common-wl.txt
    pattern: ^(\/.*\/)$
"""

unified = blocklist_aggregator.fetch(cfg_update=allow_yaml)
blocklist_aggregator.save_raw(filename="allowlist.txt", cfg_update=allow_yaml)
blocklist_aggregator.save_cdb(filename="allowlist.cdb", cfg_update=allow_yaml)

# Stage 3: separate adult-domain list
porn_yaml = r"""
whitelist: []
blacklist: []
sources:
  - urls:
      - https://raw.githubusercontent.com/blocklistproject/Lists/refs/heads/main/porn.txt
    pattern: '(?i)^(?:0\.0\.0\.0|127\.0\.0\.1)[ \t]+((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)[ \t]*\r?$'
  - urls:
      - https://raw.githubusercontent.com/Bon-Appetit/porn-domains/refs/heads/main/meta.json
    meta:
      key: blocklist.name
      base_url: https://raw.githubusercontent.com/Bon-Appetit/porn-domains/refs/heads/main/
    pattern: '(?i)^((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)[ \t]*\r?$'
"""
porn_domains = sorted({
    domain.lower()
    for domain in blocklist_aggregator.fetch(cfg_filename=conf, cfg_update=porn_yaml)
})
if not porn_domains:
    raise RuntimeError("No domains fetched for porn.txt")
Path("porn.txt").write_text("\n".join(porn_domains) + "\n", encoding="utf-8")

# Sorting
sort_file("blocklist.txt")
sort_file("allowlist.txt")