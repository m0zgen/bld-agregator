import blocklist_aggregator
import os
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()

conf = os.getenv("SCRIPT_BL_CONFIG")
bl_list = os.getenv("BLOCK_LIST")
wl_list = os.getenv("ALLOW_LIST")

ext_cfg = """
"""
# unified = blocklist_aggregator.fetch(cfg_update=ext_cfg)
unified = blocklist_aggregator.fetch(cfg_filename=conf)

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
with open(wl_list) as f:
    ext_cfg += "\n" + f.read()

with open(bl_list) as f:
    ext_cfg += "\n" + f.read()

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