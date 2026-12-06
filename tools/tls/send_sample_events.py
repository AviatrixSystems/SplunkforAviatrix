#!/usr/bin/env python3
"""Send synthetic DCF TLS ClientHello events to Splunk HEC, shaped like the SIEM
connector's output (ECS/OTel tls.client.* + aviatrix.tls.*), for building and
rehearsing the Crypto Posture dashboard before real 10.2 traffic is flowing.

    export SPLUNK_HEC_TOKEN=...
    python3 tools/tls/send_sample_events.py --hec https://host:8088 --backfill 60
    python3 tools/tls/send_sample_events.py --hec https://host:8088 --live --flip-after 120
    python3 tools/tls/send_sample_events.py --print --backfill 1 | head

Personas follow the "DCF Crypto Visibility Demo: Build Plan":
  A payments-api    Go 1.24, hybrid ML-KEM key share                -> pqc_ready
  B billing-batch   OpenSSL 1.0.2 / TLS 1.0 with 3DES                -> legacy
  C orders-svc      OpenSSL 3.0 (x25519 only); --flip-after: 3.5   -> classical, then pqc_ready
  D web-frontend    Chromium, ECH (L7 only)                          -> pqc_ready
  E telemetry-agent boto3, no h2 ALPN (L7)                           -> classical
  F inventory-svc   Go 1.23, draft Kyber                             -> pqc_draft
  B2 billing-batch-2  clone of B, only with --regression-after       -> legacy (fires the alert)
IPs and JA4 values are synthetic. --workloads writes a matching
aviatrix_workloads.csv for the lab (not shipped in the TA).

--no-derived leaves out aviatrix.tls.* so the TA's fallback derivation is exercised.
"""
import argparse
import json
import os
import random
import ssl
import sys
import time
import urllib.request
import uuid

T13 = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
T12 = ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
       "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
       "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"]
SIG = ["ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256", "rsa_pkcs1_sha256", "ecdsa_secp384r1_sha384",
       "rsa_pss_rsae_sha384", "rsa_pkcs1_sha384", "rsa_pss_rsae_sha512", "rsa_pkcs1_sha512"]
LEGACY_CIPHERS = ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA",
                  "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"]
CODES = {"TLSv1.3": "0x0304", "TLSv1.2": "0x0303", "TLSv1.1": "0x0302", "TLSv1": "0x0301",
         "X25519MLKEM768": "0x11ec", "x25519": "0x001d", "secp256r1": "0x0017", "secp384r1": "0x0018",
         "secp521r1": "0x0019", "x448": "0x001e", "ffdhe2048": "0x0100", "X25519Kyber768Draft00": "0x6399"}

TLS_TARGET = ("10.30.2.40", "tls-target.demo.internal")
GW = "GW-app-spoke"


def client(versions, ciphers, groups, key_shares, alpn, ja4=None, ech=None):
    return dict(versions=versions, ciphers=ciphers, groups=groups, key_shares=key_shares, alpn=alpn,
                ja4=ja4, ech=ech)


GO124 = client(["TLSv1.3", "TLSv1.2"], T13 + T12, ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
               ["X25519MLKEM768", "x25519"], ["h2", "http/1.1"], ja4="t13d1311h2_f57a46bbacb6_ab7e3b40a677")
GO123 = client(["TLSv1.3", "TLSv1.2"], T13 + T12, ["X25519Kyber768Draft00", "x25519", "secp256r1", "secp384r1"],
               ["X25519Kyber768Draft00", "x25519"], ["h2", "http/1.1"])
OPENSSL102 = client(["TLSv1"], LEGACY_CIPHERS, ["secp256r1", "secp384r1"], [], [])
OPENSSL30 = client(["TLSv1.3", "TLSv1.2"], T13 + T12, ["x25519", "secp256r1", "x448", "secp521r1", "secp384r1", "ffdhe2048"],
                   ["x25519"], ["http/1.1"], ja4="t13d1715h1_5b57614c22b0_3d5424432f57")
OPENSSL35 = client(["TLSv1.3", "TLSv1.2"], T13 + T12, ["X25519MLKEM768", "x25519", "secp256r1", "x448", "secp384r1"],
                   ["X25519MLKEM768", "x25519"], ["http/1.1"], ja4="t13d1715h1_5b57614c22b0_7f0a4c1e2b9d")
CHROME = client(["TLSv1.3", "TLSv1.2"], T13 + T12, ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
                ["X25519MLKEM768", "x25519"], ["h2", "http/1.1"], ja4="t13d1516h2_8daaf6152771_e5627efa2ab1", ech=True)
BOTO3 = client(["TLSv1.3", "TLSv1.2"], T13 + T12, ["x25519", "secp256r1", "x448", "secp521r1", "secp384r1"],
               ["x25519"], [], ja4="t13d1812h1_85036bcba153_b26ce05bbdaa")

# A modern client configured down to TLS 1.2 / classical for one legacy endpoint.
CLASSIC12 = client(["TLSv1.2"], T12, ["x25519", "secp256r1"], [], ["http/1.1"])
MAINFRAME = ("10.30.9.9", "mainframe-gw.demo.internal")

# name, ip, owner, env, interval (s), [(path, dest_ip, sni, profile)]
PERSONAS = [
    ("payments-api", "10.20.1.15", "payments", "prod", 3,
     [("l7", "104.18.26.120", "pq.cloudflareresearch.com", GO124), ("l4", *TLS_TARGET, GO124)]),
    ("billing-batch", "10.20.1.22", "finance", "prod", 20, [("l4", *TLS_TARGET, OPENSSL102)]),
    ("orders-svc", "10.20.1.30", "commerce", "prod", 3,
     [("l4", *TLS_TARGET, OPENSSL30), ("l7", "140.82.113.6", "api.github.com", OPENSSL30)]),
    ("web-frontend", "10.20.1.60", "web", "prod", 10, [("l7", "104.18.10.118", "cloudflare-ech.com", CHROME)]),
    ("telemetry-agent", "10.20.1.55", "platform", "prod", 2,
     [("l7", "52.219.100.20", "s3.us-east-2.amazonaws.com", BOTO3)]),
    ("inventory-svc", "10.20.1.41", "supply", "prod", 10, [("l4", *TLS_TARGET, GO123)]),
    # both reach tls-target with PQC but offer only TLS 1.2 to the mainframe gateway -> "Check endpoint"
    ("reports-svc", "10.20.1.33", "analytics", "prod", 6,
     [("l4", *TLS_TARGET, OPENSSL35), ("l4", *MAINFRAME, CLASSIC12)]),
    ("settlement-svc", "10.20.1.34", "finance", "prod", 6,
     [("l4", *TLS_TARGET, GO124), ("l4", *MAINFRAME, CLASSIC12)]),
]
B2 = ("billing-batch-2", "10.20.1.23", "finance", "prod", 20, [("l4", *TLS_TARGET, OPENSSL102)])

APPS = {'reports-svc': 'reporting', 'settlement-svc': 'settlement', 'payments-api': 'payments', 'billing-batch': 'billing', 'orders-svc': 'orders', 'web-frontend': 'storefront', 'telemetry-agent': 'observability', 'inventory-svc': 'inventory', 'billing-batch-2': 'billing'}


def derive(c, path):
    """The contract's derivation rules (same as the TA's fallback)."""
    v, ci, sg, ks, sa = c["versions"], c["ciphers"], c["groups"], c["key_shares"], c["sig_algs"]
    if "TLSv1.3" in v or any(x.startswith(("TLS_AES_", "TLS_CHACHA20_POLY1305_SHA256")) for x in ci):
        mx = "TLSv1.3"
    else:
        mx = next((x for x in ("TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3") if x in v), None)
    legacy = any(x in ("SSLv3", "TLSv1", "TLSv1.1") for x in v)
    weak = any(w in x for x in ci for w in ("RC4", "3DES", "_DES_", "_NULL_", "EXPORT", "_anon_"))
    if any("MLKEM" in g for g in ks):
        pqc = "keyshare"
    elif any("MLKEM" in g for g in sg):
        pqc = "offered"
    elif any("Kyber" in g for g in ks + sg):
        pqc = "draft"
    else:
        pqc = "none"
    if legacy or weak:
        posture = "legacy"
    elif pqc == "keyshare":
        posture = "pqc_ready"
    elif pqc == "offered":
        posture = "pqc_capable"
    elif pqc == "draft":
        posture = "pqc_draft"
    elif not (v or ci or sg):
        posture = "unknown"
    else:
        posture = "classical"
    low = path == "l4" and (not ks or 4 in (len(v), len(ci), len(sg), len(ks), len(sa)))
    return {"source": path, "max_version": mx, "offers_legacy": legacy, "weak_cipher": weak, "pqc": pqc,
            "posture": posture, "parse_confidence": "low" if low else "high"}


def event(ts, name, ip, path, dest, sni, prof, derived=True):
    cap = (lambda xs: xs[:4]) if path == "l4" else (lambda xs: xs)  # L4 parser keeps 4 per list
    c = {"versions": cap(prof["versions"]), "ciphers": cap(prof["ciphers"]), "groups": cap(prof["groups"]),
         "key_shares": cap(prof["key_shares"]), "sig_algs": cap(SIG), "alpn": cap(prof["alpn"])}
    tls_client = {"server_name": sni, "supported_versions": c["versions"], "supported_ciphers": c["ciphers"],
                  "supported_groups": c["groups"], "key_share_groups": c["key_shares"],
                  "signature_algorithms": c["sig_algs"], "alpn": c["alpn"]}
    if path == "l7":
        if prof["ja4"]:
            tls_client["ja4"] = prof["ja4"]
        if prof["ech"] is not None:
            tls_client["ech_present"] = prof["ech"]
    tls_client = {k: v for k, v in tls_client.items() if v not in ([], None, "")}
    sport = random.randint(32768, 60999)
    body = {"tls": {"client": tls_client}}
    if derived:
        d = derive(c, path)
        d["client"] = {"codes": {k: [CODES.get(x, x) for x in c[k2]] for k, k2 in
                                 (("versions", "versions"), ("supported_groups", "groups"),
                                  ("key_share_groups", "key_shares"))}}
        body["aviatrix"] = {"tls": d}
    if path == "l4":
        body.update({"timestamp": ts, "src_ip": ip, "dst_ip": dest, "src_port": sport, "dst_port": 443,
                     "proto": "TCP", "action": "PERMIT", "enforced": False,
                     "uuid": "5f0c2a9e-7d41-4c1b-9a3e-2b8f6d1e4a70", "session_event": 3,
                     "session_id": str(random.getrandbits(63)), "gw_hostname": GW})
        st = "aviatrix:firewall:tls"
    else:
        body.update({"timestamp": ts, "priority": "LOG_ALERT", "action": "Permit", "reason": "POLICY", "src": ip,
                     "src_port": sport, "dest": dest, "dest_port": 443, "enforced": True, "stage": "SNI",
                     "sni_hostname": sni, "decided_by": "1b513efd-dcb0-4bb5-8ea7-a43b482cad7a", "proto": "TCP",
                     "session_stage": "start", "session_id": str(uuid.uuid4())})
        st = "aviatrix:firewall:l7"
    return {"time": ts, "host": GW, "source": "avx-tls-sample", "sourcetype": st, "index": "main", "event": body}


def personas_at(t, args, start):
    ps = list(PERSONAS)
    if args.regression_after is not None and t >= start + args.regression_after:
        ps.append(B2)
    out = []
    for name, ip, owner, env, every, targets in ps:
        flipped = args.flip_after is not None and t >= start + args.flip_after
        for path, dest, sni, prof in targets:
            if name == "orders-svc" and flipped:
                prof = OPENSSL35
            out.append((name, ip, every, path, dest, sni, prof))
    return out


def send(batch, args):
    if args.print:
        for e in batch:
            print(json.dumps(e))
        return
    data = "\n".join(json.dumps(e) for e in batch).encode()
    req = urllib.request.Request(args.hec.rstrip("/") + "/services/collector/event", data=data,
                                 headers={"Authorization": "Splunk " + args.token})
    ctx = ssl._create_unverified_context()
    with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
        r.read()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hec", help="HEC base URL, e.g. https://host:8088")
    ap.add_argument("--token", default=os.environ.get("SPLUNK_HEC_TOKEN"))
    ap.add_argument("--print", action="store_true", help="print events instead of sending")
    ap.add_argument("--backfill", type=float, default=0, help="minutes of history to send")
    ap.add_argument("--live", action="store_true", help="keep sending in real time")
    ap.add_argument("--duration", type=float, default=0, help="stop --live after N seconds (0 = forever)")
    ap.add_argument("--flip-after", type=float, help="seconds after start: orders-svc moves to OpenSSL 3.5 (PQC)")
    ap.add_argument("--regression-after", type=float, help="seconds after start: billing-batch-2 starts (legacy)")
    ap.add_argument("--no-derived", action="store_true", help="omit aviatrix.tls.* (tests the TA fallback)")
    ap.add_argument("--workloads", metavar="CSV", help="write a matching aviatrix_workloads.csv and exit")
    ap.add_argument("--dependencies", metavar="CSV", help="write a matching aviatrix_dependencies.csv and exit")
    args = ap.parse_args()

    if args.dependencies:
        with open(args.dependencies, "w") as f:
            f.write("server_name,dependency,kind,provider,owned\n"
                    "s3.us-east-2.amazonaws.com,Amazon S3,cloud_service,AWS,false\n"
                    "api.github.com,GitHub API,third_party,GitHub,false\n"
                    "pq.cloudflareresearch.com,Cloudflare PQ test endpoint,third_party,Cloudflare,false\n"
                    "cloudflare-ech.com,Cloudflare ECH test endpoint,third_party,Cloudflare,false\n"
                    "mainframe-gw.demo.internal,Mainframe gateway,internal,self,true\n"
                    "*.vault.azure.net,Azure Key Vault,cloud_service,Azure,false\n")
        print("wrote", args.dependencies)
        return
    if args.workloads:
        with open(args.workloads, "w") as f:
            f.write("ip,workload,app,owner,cloud,vpc,env\n")
            for name, ip, owner, env, *_ in PERSONAS + [B2]:
                f.write(f"{ip}/32,{name},{APPS[name]},{owner},AWS,spoke-app,{env}\n")
            f.write(f"{TLS_TARGET[0]}/32,tls-target,tls-target,platform,AWS,spoke-data,prod\n")
            f.write(f"{MAINFRAME[0]}/32,mainframe-gw,mainframe,core-banking,AWS,spoke-data,prod\n")
        print("wrote", args.workloads)
        return
    if not args.print and not (args.hec and args.token):
        sys.exit("need --hec and a token (--token or SPLUNK_HEC_TOKEN), or --print")

    derived = not args.no_derived
    now = time.time()
    if args.backfill:
        start = now - args.backfill * 60
        batch, n = [], 0
        for name, ip, every, path, dest, sni, prof in personas_at(start, args, start):
            t = start + random.uniform(0, every)
            while t < now:
                batch.append(event(round(t, 3), name, ip, path, dest, sni, prof, derived))
                t += every * random.uniform(0.8, 1.2)
        batch.sort(key=lambda e: e["time"])
        for i in range(0, len(batch), 500):
            send(batch[i:i + 500], args)
            n += len(batch[i:i + 500])
        print(f"backfilled {n} events over {args.backfill} min", file=sys.stderr)
    if args.live:
        start = time.time()
        due = {}
        print("live: Ctrl-C to stop", file=sys.stderr)
        while not args.duration or time.time() - start < args.duration:
            t = time.time()
            batch = []
            for name, ip, every, path, dest, sni, prof in personas_at(t, args, start):
                key = (name, path, sni)
                if t >= due.get(key, 0):
                    batch.append(event(round(t, 3), name, ip, path, dest, sni, prof, derived))
                    due[key] = t + every * random.uniform(0.8, 1.2)
            if batch:
                send(batch, args)
            time.sleep(0.5)


if __name__ == "__main__":
    main()
