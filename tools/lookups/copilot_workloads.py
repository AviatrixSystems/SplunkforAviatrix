#!/usr/bin/env python3
"""Build the TA's IP -> workload lookup (aviatrix_workloads.csv) from an Aviatrix
CoPilot inventory export, or from any CSV/JSON list of VMs.

    python3 tools/lookups/copilot_workloads.py copilot_vms.csv -o aviatrix_workloads.csv
    python3 tools/lookups/copilot_workloads.py vms.json --owner-tag team --env-tag Environment

Output columns: ip,workload,app,owner,cloud,vpc,env (the TA's lookup schema). Every IP is
written as CIDR (a single address as /32): the lookup uses CIDR matching, which
does not match plain IPs. CIDR rows (a whole subnet -> one app) are kept as is.

Input columns are matched by name, case-insensitively, so exports with slightly
different headers work:
  workload  name, vm name, instance name, hostname
  ip        private ip(s), ip address(es), ips, ip, cidr  (several per cell are split)
  vpc       vpc, vpc id, vnet, vpc/vnet, network
  app       application, app, service, or the --app-tag cloud tag
  owner     owner, team, department, or the --owner-tag cloud tag
  cloud     cloud, cloud type, csp, provider (AWS, Azure, GCP, ...)
  env       environment, env, or the --env-tag cloud tag
  tags      tags: "k:v, k:v", "k=v; k=v", or a JSON object
Public IPs are left out unless --public is given (NAT makes them ambiguous).

Then upload the CSV in Splunk (Settings > Lookups > Lookup table files, app
TA-aviatrix, name aviatrix_workloads.csv), or copy it to
$SPLUNK_HOME/etc/apps/TA-aviatrix/lookups/. Re-upload after upgrading the TA.
"""
import argparse
import csv
import ipaddress
import json
import re
import sys

COLS = {
    "workload": ["name", "vm name", "vm_name", "instance name", "instance_name", "hostname", "workload"],
    "ip": ["private ips", "private ip", "private_ip", "private_ips", "ip addresses", "ip address", "ips", "ip", "cidr"],
    "vpc": ["vpc", "vpc id", "vpc_id", "vnet", "vpc/vnet", "network", "vpc name"],
    "app": ["application", "app", "service"],
    "owner": ["owner", "team", "department"],
    "cloud": ["cloud", "cloud type", "cloud_type", "csp", "provider"],
    "env": ["environment", "env"],
    "tags": ["tags", "labels", "cloud tags"],
}


def pick(row, key):
    lower = {k.strip().lower(): v for k, v in row.items() if k}
    for name in COLS[key]:
        if lower.get(name) not in (None, ""):
            return lower[name]
    return None


def parse_tags(raw):
    if not raw:
        return {}
    if isinstance(raw, dict):
        return {str(k).lower(): str(v) for k, v in raw.items()}
    if isinstance(raw, list):
        out = {}
        for t in raw:
            if isinstance(t, dict) and "Key" in t:
                out[str(t["Key"]).lower()] = str(t.get("Value", ""))
        return out
    try:
        return parse_tags(json.loads(raw))
    except (ValueError, TypeError):
        pass
    out = {}
    for part in re.split(r"[,;]\s*", raw):
        m = re.match(r"\s*([^:=]+?)\s*[:=]\s*(.*)$", part)
        if m:
            out[m.group(1).lower()] = m.group(2).strip()
    return out


def cidrs(raw, public):
    vals = raw if isinstance(raw, list) else re.split(r"[\s,;]+", str(raw or ""))
    for v in vals:
        v = str(v).strip()
        if not v:
            continue
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            continue
        if not public and not net.is_private:
            continue
        yield str(net) if "/" in v else f"{net.network_address}/{net.max_prefixlen}"


def load(path):
    text = open(path, encoding="utf-8-sig").read()
    if text.lstrip().startswith(("[", "{")):
        data = json.loads(text)
        if isinstance(data, dict):
            data = next((v for v in data.values() if isinstance(v, list)), [data])
        return data
    return list(csv.DictReader(text.splitlines()))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", help="CoPilot VM inventory export (CSV or JSON)")
    ap.add_argument("-o", "--output", default="-", help="output CSV (default stdout)")
    ap.add_argument("--app-tag", default="application", help="cloud tag holding the application (default application)")
    ap.add_argument("--owner-tag", default="owner", help="cloud tag holding the owner/team (default owner)")
    ap.add_argument("--env-tag", default="environment", help="cloud tag holding the environment (default environment)")
    ap.add_argument("--public", action="store_true", help="also map public IPs")
    args = ap.parse_args()

    rows, seen = [], set()
    for r in load(args.input):
        tags = parse_tags(pick(r, "tags"))
        name = pick(r, "workload") or tags.get("name")
        if not name:
            continue
        owner = pick(r, "owner") or tags.get(args.owner_tag.lower()) or tags.get("team") or tags.get("department") or ""
        env = pick(r, "env") or tags.get(args.env_tag.lower()) or tags.get("env") or ""
        vpc = pick(r, "vpc") or ""
        cloud = pick(r, "cloud") or ""
        app = pick(r, "app") or tags.get(args.app_tag.lower()) or tags.get("app") or ""
        for ip in cidrs(pick(r, "ip"), args.public):
            if ip in seen:
                continue
            seen.add(ip)
            rows.append({"ip": ip, "workload": name, "app": app, "owner": owner, "cloud": cloud, "vpc": vpc, "env": env})

    out = sys.stdout if args.output == "-" else open(args.output, "w", newline="")
    w = csv.DictWriter(out, fieldnames=["ip", "workload", "app", "owner", "cloud", "vpc", "env"])
    w.writeheader()
    w.writerows(rows)
    if args.output != "-":
        print(f"wrote {len(rows)} rows to {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
