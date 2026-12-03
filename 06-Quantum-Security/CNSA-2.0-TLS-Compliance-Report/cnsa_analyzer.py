#!/usr/bin/env python3
"""
CNSA 2.0 TLS Analyzer

Scans TLS endpoints with the local `openssl s_client`, scores them against CNSA 2.0 and writes an HTML
(or JSON) report organized around the stages in NSA's Dec 2026 post-quantum guidance:
inventory, assess risk, triage and implement.

Usage:
    python3 cnsa_analyzer.py example.com
    python3 cnsa_analyzer.py example.com example.org:8443 -o report.html
    python3 cnsa_analyzer.py -f hosts.txt -w 8
    python3 cnsa_analyzer.py example.com --json > result.json
    python3 cnsa_analyzer.py --attest-template > attest.json    # then fill it in
    python3 cnsa_analyzer.py -f hosts.txt --attest attest.json --inventory-csv inventory.csv

Scan only systems you own or are authorized to test (about ten TLS connections per host).
"""

import argparse
import csv
import html
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.0.0"

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

TIMEOUT = 18

CIPHERS = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"]
CLASSICAL_GROUPS = ["secp384r1", "secp521r1", "x25519", "secp256r1"]
PQ_GROUPS = ["MLKEM1024", "SecP384r1MLKEM1024", "X25519MLKEM768"]
PQ_OK = ["MLKEM1024", "SecP384r1MLKEM1024"]


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def run_openssl(args: List[str], timeout: int = TIMEOUT) -> str:
    try:
        r = subprocess.run(
            ["openssl"] + args,
            input="Q\n",  # str, not bytes: text=True requires str
            capture_output=True,
            timeout=timeout,
            text=True,
            errors="replace",
        )
        return (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


@lru_cache(maxsize=1)
def get_openssl_version() -> str:
    out = run_openssl(["version"])
    return out.strip().splitlines()[0] if out.strip() else "unknown"


@lru_cache(maxsize=1)
def openssl_has_mlkem() -> bool:
    out = run_openssl(["list", "-tls-groups"]).upper()
    if any(x in out for x in ["MLKEM", "ML-KEM", "KYBER"]):
        return True
    m = re.search(r"OPENSSL\s+(\d+)\.(\d+)", get_openssl_version().upper())
    return bool(m and (int(m.group(1)), int(m.group(2))) >= (3, 5)) and "UNKNOWN OPTION" not in out


def extract_pem(output: str) -> Optional[str]:
    m = re.search(r"(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)", output, re.DOTALL)
    return m.group(1) if m else None


def parse_cert(pem: str) -> Dict[str, Any]:
    d: Dict[str, Any] = {}
    if HAS_CRYPTO:
        try:
            cert = x509.load_pem_x509_certificate(pem.encode(), default_backend())
            d["subject"] = cert.subject.rfc4514_string()
            d["issuer"] = cert.issuer.rfc4514_string()
            d["not_before"] = str(getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before)
            d["not_after"] = str(getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after)
            pub = cert.public_key()
            if isinstance(pub, rsa.RSAPublicKey):
                d["public_key_algorithm"] = "RSA"
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                d["public_key_algorithm"] = "EC"
                d["curve"] = pub.curve.name
            else:
                d["public_key_algorithm"] = pub.__class__.__name__.lstrip("_")
            d["public_key_bits"] = getattr(pub, "key_size", 0)
            d["signature_algorithm"] = getattr(cert.signature_algorithm_oid, "_name", str(cert.signature_algorithm_oid))
            try:
                h = cert.signature_hash_algorithm
                d["signature_hash"] = h.name if h else None
            except Exception:
                d["signature_hash"] = None
            return d
        except Exception:
            d = {}  # fall through to openssl (e.g. ML-DSA certs on older cryptography)

    with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as f:
        f.write(pem)
        path = f.name
    try:
        text = run_openssl(["x509", "-in", path, "-noout", "-text", "-nameopt", "RFC2253"])
        patterns = [
            ("public_key_algorithm", r"Public Key Algorithm:\s*(.+)"),
            ("public_key_bits", r"Public-Key:\s*\((\d+)\s*bit\)"),
            ("signature_algorithm", r"Signature Algorithm:\s*(.+)"),
            ("subject", r"Subject:\s*(.+)"),
            ("issuer", r"Issuer:\s*(.+)"),
            ("not_before", r"Not Before:\s*(.+)"),
            ("not_after", r"Not After :\s*(.+)"),
        ]
        for k, pat in patterns:
            m = re.search(pat, text)
            if m:
                v = m.group(1).strip()
                d[k] = int(v) if k == "public_key_bits" else v
        low = str(d.get("public_key_algorithm", "")).lower()
        if "rsa" in low:
            d["public_key_algorithm"] = "RSA"  # rsaEncryption, RSASSA-PSS
        elif "ecpublickey" in low:
            d["public_key_algorithm"] = "EC"  # id-ecPublicKey
            m = re.search(r"ASN1 OID:\s*(\S+)", text)
            if m:
                d["curve"] = {"prime256v1": "secp256r1"}.get(m.group(1), m.group(1))
        m = re.search(r"sha-?(\d+)", d.get("signature_algorithm", ""), re.I)
        d["signature_hash"] = f"sha{m.group(1)}" if m else None
    finally:
        try:
            os.unlink(path)
        except Exception:
            pass
    return d


def parse_handshake(out: str) -> Dict[str, Any]:
    """Parse s_client output. 'Cipher is (NONE)' is printed on FAILED handshakes,
    so success is judged on a real negotiated cipher, not on the string 'Cipher is'."""
    r: Dict[str, Any] = {"ok": False, "client_unsupported": False, "protocol": None,
                         "cipher": None, "group": None, "raw": out}
    if out.startswith("ERROR:"):
        r["invoke_error"] = out.splitlines()[0]
        return r
    if re.search(r"Error with command|set1_groups_list|Unknown option|unknown option", out):
        r["client_unsupported"] = True
        return r
    m = re.search(r"Cipher\s*(?:is|:)\s*(\S+)", out)
    cipher = m.group(1) if m else None
    if cipher in (None, "(NONE)", "0000"):
        cipher = None
    m = re.search(r"Protocol\s*:\s*(\S+)", out) or re.search(r"New,\s*(TLSv[\d.]+)", out)
    proto = m.group(1) if m else None
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    group = m.group(1) if m else None
    if not group:  # OpenSSL < 3.2: "Server Temp Key: ECDH, P-384, 384 bits" / "X25519, 253 bits"
        m = re.search(r"Server Temp Key:\s*(.+)", out)
        if m:
            parts = [p.strip() for p in m.group(1).split(",") if "bit" not in p]
            group = parts[-1] if parts else None
    r.update(protocol=proto, cipher=cipher, group=group,
             ok=bool(cipher and proto and proto != "0"))
    return r


def handshake(host: str, port: int, sni: str, extra: Optional[List[str]] = None) -> Dict[str, Any]:
    cmd = ["s_client", "-connect", f"{host}:{port}", "-servername", sni, "-showcerts"]
    cmd.extend(extra or [])
    return parse_handshake(run_openssl(cmd))


def conn_error(raw: str) -> str:
    m = re.search(r"(connect:errno=\d+|Connection refused|Name or service not known|"
                  r"no protocols available|handshake failure|alert [a-z ]+|ERROR: \w+)", raw or "")
    return f"Connection or handshake failed ({m.group(1)})" if m else "Connection or handshake failed"


def scan_host(host: str, port: int = 443, sni: Optional[str] = None) -> Dict[str, Any]:
    sni = sni or host
    info: Dict[str, Any] = {
        "host": host, "port": port, "sni": sni,
        "openssl_version": get_openssl_version(),
        "openssl_has_mlkem": openssl_has_mlkem(),
        "has_cryptography": HAS_CRYPTO,
        "error": None, "tls_version": None, "tls13_supported": None,
        "cipher": None, "group": None, "cert": {}, "probes": {},
    }

    hs = handshake(host, port, sni, ["-tls1_3"])
    info["tls13_supported"] = hs["ok"]
    if not hs["ok"]:
        # Not TLS 1.3 (or unreachable): retry with 1.2 so the TLS-version check is reachable.
        hs = handshake(host, port, sni, ["-tls1_2"])
        if not hs["ok"]:
            info["error"] = conn_error(hs["raw"])
            return info

    info["tls_version"], info["cipher"], info["group"] = hs["protocol"], hs["cipher"], hs["group"]
    pem = extract_pem(hs["raw"])
    if pem:
        info["cert"] = parse_cert(pem)

    if not info["tls13_supported"]:
        return info  # probes below are TLS 1.3 specific

    jobs: List[Tuple[str, List[str]]] = [(f"supports_{cs}", ["-tls1_3", "-ciphersuites", cs]) for cs in CIPHERS]
    groups = list(CLASSICAL_GROUPS) + (PQ_GROUPS if info["openssl_has_mlkem"] else [])
    jobs += [(f"negotiates_{g}", ["-tls1_3", "-groups", g]) for g in groups]

    def probe(job):
        key, extra = job
        r = handshake(host, port, sni, extra)
        # None = local client cannot offer it (not a server verdict); True/False = server verdict
        return key, (None if r["client_unsupported"] else r["ok"])

    with ThreadPoolExecutor(max_workers=6) as ex:
        info["probes"] = dict(ex.map(probe, jobs))
    return info


NSA_RELEASE_URL = ("https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/"
                   "Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/")
PRIORITY_LABEL = {1: "P1 Fix now", 2: "P2 Next", 3: "P3 Plan PQ transition"}
STATUS_ORDER = {"FAIL": 0, "WARN": 1, "INFO": 2, "PASS": 3}


def groups_tested(info: Dict[str, Any]) -> List[str]:
    return [k[len("negotiates_"):] for k in info.get("probes", {}) if k.startswith("negotiates_")]


ATTEST_FIELDS = {
    "firmware_signature_algorithm": str,
    "hardware_root_of_trust": str,
    "acquisition_requires_cnsa2": bool,
    "vendor_pqc_readiness_verified": bool,
    "validated_product": bool,
    "equipment_plan": str,
    "crypto_agility_headroom": bool,
    "tracked_and_reported": bool,
    "owner": str,
    "notes": str,
}
ATTEST_CHOICES = {
    "hardware_root_of_trust": {"quantum-resistant", "classical", "none", "unknown"},
    "equipment_plan": {"planned", "not_needed", "none"},
}
ATTEST_TEMPLATE = {
    "_help": {
        "scope": "defaults apply to every host, hosts.<host[:port]> overrides them. null means not stated.",
        "firmware_signature_algorithm": "LMS, XMSS or ML-DSA-87 are CNSA 2.0. RSA/ECDSA are classical. HSS and XMSS-MT are not approved.",
        "hardware_root_of_trust": "quantum-resistant | classical | none | unknown",
        "acquisition_requires_cnsa2": "true if the contract or purchase requirement specifies CNSA 2.0",
        "vendor_pqc_readiness_verified": "true if the vendor has demonstrated PQC readiness",
        "validated_product": "true if the product has the relevant validation",
        "equipment_plan": "planned | not_needed | none (transition plan for fielded equipment)",
        "crypto_agility_headroom": "true if CPU, memory and an update path for new algorithms are confirmed",
        "tracked_and_reported": "true if quantum-vulnerable systems are tracked and reported",
        "note": "Everything here is declared by you. The report marks it as attestation, not verified.",
    },
    "defaults": {k: None for k in ATTEST_FIELDS if k not in ("owner", "notes")},
    "hosts": {"example.com:443": {"owner": "network team", "firmware_signature_algorithm": "LMS"}},
}


def load_attestation(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict):
        raise ValueError("attestation file must be a JSON object")
    if "defaults" not in doc and "hosts" not in doc:
        doc = {"defaults": doc}
    blocks = [("defaults", doc.get("defaults") or {})]
    blocks += [(f"hosts.{h}", v) for h, v in (doc.get("hosts") or {}).items()]
    for scope, block in blocks:
        if not isinstance(block, dict):
            raise ValueError(f"{scope}: expected an object")
        for k, v in block.items():
            if k.startswith("_") or v is None:
                continue
            if k not in ATTEST_FIELDS:
                log(f"warning: unknown attestation field {scope}.{k} ignored")
                continue
            if not isinstance(v, ATTEST_FIELDS[k]):
                raise ValueError(f"{scope}.{k}: expected {ATTEST_FIELDS[k].__name__}")
            if k in ATTEST_CHOICES and v.strip().lower() not in ATTEST_CHOICES[k]:
                raise ValueError(f"{scope}.{k}: must be one of {sorted(ATTEST_CHOICES[k])}")
    return doc


def attest_for(doc: Optional[Dict[str, Any]], host: str, port: int) -> Dict[str, Any]:
    if not doc:
        return {}
    hosts = doc.get("hosts") or {}
    merged: Dict[str, Any] = {}
    for block in (doc.get("defaults") or {}, hosts.get(f"{host}:{port}") or hosts.get(host) or {}):
        merged.update({k: (v.strip() if isinstance(v, str) else v) for k, v in block.items()
                       if not k.startswith("_") and v is not None and k in ATTEST_FIELDS})
    return merged


def classify_firmware(alg: str) -> str:
    """resistant | not_approved | vulnerable | unknown, per the CNSA 2.0 FAQ (LMS, XMSS, ML-DSA-87)."""
    s = alg.strip().upper().replace("_", "-").replace(" ", "")
    if s.startswith(("HSS", "XMSS-MT", "XMSSMT", "XMSS^MT")):
        return "not_approved"
    if s in ("ML-DSA-87", "MLDSA87", "ML-DSA87"):
        return "resistant"
    if s.startswith(("ML-DSA", "MLDSA", "SLH-DSA", "SPHINCS", "DILITHIUM", "FALCON", "FN-DSA")):
        return "not_approved"
    if s.startswith(("LMS", "XMSS")):
        return "resistant"
    if any(x in s for x in ("RSA", "ECDSA", "EC", "ED25519", "ED448", "DSA")):
        return "vulnerable"
    return "unknown"


def classify_rot(v: str) -> str:
    return {"quantum-resistant": "resistant", "classical": "vulnerable", "none": "vulnerable"}.get(v.strip().lower(), "unknown")


def _parse_dt(s: Any) -> Optional[datetime]:
    if not s:
        return None
    s = str(s).strip()
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        pass
    try:
        return datetime.strptime(s, "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None


def _tri(a: Dict[str, Any], key: str) -> Optional[bool]:
    v = a.get(key)
    return v if isinstance(v, bool) else None


def _yn(v: Optional[bool]) -> str:
    return "not stated" if v is None else ("yes" if v else "no")


def build_nsa_actions(*, level: str, n_fail: int, n_warn: int, n_vuln: int, has_pq: bool, has_hybrid: bool,
                      hard_gap: bool, attest: Dict[str, Any], lifetime_days: Optional[int]) -> List[Dict[str, Any]]:
    """One entry per action in NSA's 2 Dec 2026 release. source says where the evidence came from."""
    a = attest or {}
    acts: List[Dict[str, Any]] = []

    def add(action: str, status: str, source: str, detail: str, fix: str = "", priority: int = 0) -> None:
        acts.append({"action": action, "status": status, "source": source, "detail": detail,
                     "fix": fix if status in ("Gap", "Verify") else "", "priority": priority})

    strong = level == "CNSA 2.0 Strong"
    add("Prioritize CNSA 2.0", "Met" if strong else "Gap", "Scan",
        "Endpoint meets CNSA 2.0 key establishment" if strong
        else f"{n_fail} failing and {n_warn} interim check(s), see the checks table")

    has_fw = bool(a.get("firmware_signature_algorithm") or a.get("hardware_root_of_trust"))
    add("Inventory quantum-vulnerable dependencies", "Recorded", "Scan + attestation" if has_fw else "Scan",
        f"{n_vuln} dependenc{'y' if n_vuln == 1 else 'ies'} not yet quantum-resistant on this endpoint. "
        + ("Includes the firmware signing and root of trust you declared. " if has_fw
           else "TLS dependencies only: firmware signing and root of trust need an attestation file. ")
        + "--inventory-csv exports the inventory.")

    # firmware and hardware roots of trust: attestation only
    alg, rot = a.get("firmware_signature_algorithm"), a.get("hardware_root_of_trust")
    if not alg and not rot:
        add("Firmware signatures and hardware roots of trust", "Verify", "Not provided",
            "Not visible over TLS. Supply firmware signing and root-of-trust details with --attest.",
            "Provide firmware signing and root-of-trust details (--attest), then move to LMS, XMSS or ML-DSA-87", 3)
    else:
        fc = classify_firmware(alg) if alg else None
        rc = classify_rot(rot) if rot else None
        desc = f"Firmware signing: {alg or 'not stated'}; root of trust: {rot or 'not stated'}"
        if fc == "not_approved":
            desc += " (this algorithm is not CNSA 2.0 approved)"
        if "vulnerable" in (fc, rc) or fc == "not_approved":
            add("Firmware signatures and hardware roots of trust", "Gap", "Attestation", desc,
                "Move firmware signing and hardware roots of trust to LMS, XMSS or ML-DSA-87", 2)
        elif fc == "resistant" and rc == "resistant":
            add("Firmware signatures and hardware roots of trust", "Met", "Attestation", desc)
        else:
            add("Firmware signatures and hardware roots of trust", "Verify", "Attestation", desc,
                "Complete the firmware signing and root-of-trust details", 3)

    # acquisitions
    req, ready, val = (_tri(a, "acquisition_requires_cnsa2"), _tri(a, "vendor_pqc_readiness_verified"),
                       _tri(a, "validated_product"))
    ready_ok = has_pq or ready is True
    answers = {"CNSA 2.0 required in acquisition": req, "vendor PQC readiness": ready_ok, "validated product": val}
    failing = [k for k, v in answers.items() if v is False]
    missing = [k for k, v in answers.items() if v is None]
    used = any(k in a for k in ("acquisition_requires_cnsa2", "vendor_pqc_readiness_verified", "validated_product"))
    src = "Scan + attestation" if used and has_pq else "Attestation" if used else "Scan"
    ready_txt = "yes (ML-KEM-1024 accepted)" if has_pq else "yes (attested, not yet deployed)" if ready else "no ML-KEM-1024 offered"
    detail = f"Contract requires CNSA 2.0: {_yn(req)}; vendor PQC readiness: {ready_txt}; validated product: {_yn(val)}"
    fix = "Write CNSA 2.0 into contracts, verify vendor PQC readiness and favor validated products"
    if failing:
        add("Specify CNSA 2.0 in acquisitions, verify vendor readiness", "Gap", src, detail, fix, 2)
    elif missing:
        add("Specify CNSA 2.0 in acquisitions, verify vendor readiness", "Verify", src, detail,
            "Answer the acquisition questions in the attestation file", 3)
    else:
        add("Specify CNSA 2.0 in acquisitions, verify vendor readiness", "Met", src, detail)

    # fielded equipment
    plan = (a.get("equipment_plan") or "").lower()
    name = "Transition plan for fielded equipment"
    if has_pq:
        add(name, "Met", "Scan", "TLS terminator already offers ML-KEM-1024")
    elif plan == "planned":
        add(name, "Met", "Scan + attestation", "Transition plan attested. The terminator does not offer ML-KEM-1024 yet.")
    elif plan == "none":
        add(name, "Gap", "Scan + attestation", "No transition plan attested and the terminator lacks ML-KEM-1024.",
            "Build a transition plan, including hardware replacement where needed", 2)
    elif plan == "not_needed":
        add(name, "Verify", "Scan + attestation",
            "Attested that no replacement is needed, but the endpoint lacks ML-KEM-1024. Confirm a software upgrade path exists.",
            "Confirm the TLS terminator can be upgraded to ML-KEM-1024 and ML-DSA", 3)
    elif hard_gap:
        add(name, "Gap", "Scan", "Terminator cannot meet even interim CNSA requirements: plan upgrade or replacement.",
            "Build a transition plan, including hardware replacement where needed", 2)
    else:
        add(name, "Verify", "Scan",
            "Confirm whether this terminator (load balancer, gateway, appliance) can take a PQ upgrade or needs replacement.",
            "Confirm whether the TLS terminator can be upgraded or must be replaced", 3)

    # crypto agility
    head = _tri(a, "crypto_agility_headroom")
    life = f" Certificate lifetime: {lifetime_days} days." if lifetime_days else ""
    name = "Crypto agility (capacity for algorithm updates)"
    fix = "Ensure capacity for algorithm updates (CPU, memory, software update path)"
    if head is False:
        add(name, "Gap", "Attestation", "Headroom for algorithm updates attested as missing." + life, fix, 3)
    elif has_pq:
        add(name, "Met", "Scan + attestation" if head else "Scan",
            "ML-KEM-1024 negotiation works, so the platform already takes new algorithms." + life)
    elif head is True:
        add(name, "Met", "Scan + attestation" if has_hybrid else "Attestation",
            "Headroom attested" + (" and ML-KEM-768 negotiation works." if has_hybrid else ".") + life)
    elif has_hybrid:
        add(name, "Verify", "Scan", "Negotiates ML-KEM-768, so the platform takes PQ algorithms. Confirm capacity for ML-KEM-1024 and ML-DSA." + life, fix, 3)
    else:
        add(name, "Verify", "Scan", "No PQ group negotiated. Confirm CPU, memory and a software path for ML-KEM and ML-DSA updates." + life, fix, 3)

    # tracking and reporting
    tr = _tri(a, "tracked_and_reported")
    name = "Track and report quantum-vulnerable systems"
    fix = "Track and report quantum-vulnerable systems (--inventory-csv exports this inventory)"
    if tr is True:
        add(name, "Met", "Attestation", "Attested that quantum-vulnerable systems are tracked and reported.")
    elif tr is False:
        add(name, "Gap", "Attestation", "Attested as not tracked or reported.", fix, 3)
    elif n_vuln:
        add(name, "Verify", "Scan",
            f"{n_vuln} dependenc{'y' if n_vuln == 1 else 'ies'} not yet quantum-resistant. Record this endpoint in your tracking and reporting.",
            fix, 3)
    else:
        add(name, "Met", "Scan", "No quantum-vulnerable dependency observed")
    return acts


def analyze(info: Dict[str, Any], attest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    attest = attest or {}
    score = 100
    checks: List[Dict[str, Any]] = []
    notes: List[str] = []

    def chk(cid, title, status, observed, requirement, fix="", risk="", prio=0, penalty=0):
        nonlocal score
        score -= penalty
        checks.append({"id": cid, "title": title, "status": status, "observed": observed,
                       "requirement": requirement, "fix": fix, "risk": risk, "priority": prio})

    if info.get("error"):
        return {"score": 0, "level": "Unknown", "checks": [], "inventory": [], "nsa_actions": [], "attested": bool(attest),
                "findings": [info["error"]], "risks": ["Unable to assess"],
                "recommendations": ["Check connectivity"], "notes": []}

    probes = info.get("probes", {})

    def acc(*names: str) -> bool:
        return any(probes.get(f"negotiates_{n}") for n in names)

    # --- TLS version
    if info.get("tls13_supported"):
        chk("tls_version", "TLS version", "PASS", "TLS 1.3 negotiated", "TLS 1.3 only")
    else:
        chk("tls_version", "TLS version", "FAIL", f"{info.get('tls_version')} (TLS 1.3 not supported)", "TLS 1.3 only",
            "Enable TLS 1.3 and disable TLS 1.2 and earlier", "Non-TLS-1.3 is not CNSA 2.0 compliant", 1, 50)

    # --- Negotiated cipher
    cipher = (info.get("cipher") or "").upper()
    if "TLS_AES_256_GCM_SHA384" in cipher:
        chk("cipher", "Negotiated cipher", "PASS", info["cipher"], "TLS_AES_256_GCM_SHA384")
    elif "AES_256" in cipher:
        chk("cipher", "Negotiated cipher", "WARN", f"{info['cipher']} (AES-256 but not the CNSA suite)",
            "TLS_AES_256_GCM_SHA384", "Force TLS_AES_256_GCM_SHA384", "Non-preferred cipher suite", 2, 10)
    else:
        chk("cipher", "Negotiated cipher", "FAIL", str(info.get("cipher")), "TLS_AES_256_GCM_SHA384",
            "Force TLS_AES_256_GCM_SHA384", "Weak or non-preferred cipher", 1, 35)

    if info.get("tls13_supported"):
        if probes.get("supports_TLS_AES_256_GCM_SHA384"):
            chk("accepts_256", "AES-256-GCM accepted", "PASS", "Server accepts TLS_AES_256_GCM_SHA384",
                "Must be accepted")
        else:
            chk("accepts_256", "AES-256-GCM accepted", "FAIL", "TLS_AES_256_GCM_SHA384 not confirmed",
                "Must be accepted", "Enable TLS_AES_256_GCM_SHA384", "CNSA suite unavailable", 2, 15)
        if probes.get("supports_TLS_AES_128_GCM_SHA256"):
            chk("accepts_128", "AES-128 rejected", "FAIL", "Server also accepts TLS_AES_128_GCM_SHA256",
                "AES-256 only", "Restrict TLS 1.3 ciphersuites to TLS_AES_256_GCM_SHA384",
                "AES-128 accepted, CNSA allows AES-256 only", 2, 10)
        else:
            chk("accepts_128", "AES-128 rejected", "PASS", "TLS_AES_128_GCM_SHA256 rejected", "AES-256 only")

    # --- Certificate
    cert = info.get("cert", {})
    alg = (cert.get("public_key_algorithm") or "").upper()
    bits = cert.get("public_key_bits") or 0
    curve = cert.get("curve")
    cert_pq = False
    if "RSA" in alg:
        if bits >= 3072:
            chk("cert_key", "Certificate key", "WARN", f"RSA-{bits}", "ML-DSA-87 (RSA-3072+ interim)",
                "Plan ML-DSA-87 certificates when your CA supports them",
                "RSA is quantum-vulnerable (Shor), acceptable only as interim", 3)
        else:
            chk("cert_key", "Certificate key", "FAIL", f"RSA-{bits}", "ML-DSA-87 (RSA-3072+ interim)",
                "Replace with RSA-3072+ or ECDSA P-384 now, ML-DSA-87 as the target",
                "RSA below 3072 is not approved for CNSA", 1, 40)
    elif alg == "EC" or any(x in alg for x in ["ECDSA", "ELLIPTIC", "ID-EC"]):
        label = f"EC {curve}" if curve else "EC"
        if bits >= 384:
            chk("cert_key", "Certificate key", "WARN", f"{label} ({bits} bit)", "ML-DSA-87 (P-384/P-521 interim)",
                "Plan ML-DSA-87 certificates when your CA supports them",
                "ECDSA is quantum-vulnerable (Shor), acceptable only as interim", 3)
        else:
            chk("cert_key", "Certificate key", "FAIL", f"{label} ({bits} bit)", "ML-DSA-87 (P-384/P-521 interim)",
                "Reissue with ECDSA P-384 or P-521", "Curve below CNSA interim minimum", 2, 25)
    elif "ML-DSA" in alg or "MLDSA" in alg or "DILITHIUM" in alg:
        cert_pq = True
        chk("cert_key", "Certificate key", "PASS", f"{cert.get('public_key_algorithm')}", "ML-DSA-87")
    else:
        chk("cert_key", "Certificate key", "INFO", alg or "unknown", "ML-DSA-87 (RSA-3072+/P-384 interim)")

    sig_hash = (cert.get("signature_hash") or "").lower()
    if sig_hash in ("sha256", "sha224", "sha1", "md5"):
        chk("cert_sig", "Certificate signature hash", "FAIL", sig_hash, "SHA-384 or stronger",
            "Reissue the certificate with a SHA-384 signature", "Hash below CNSA minimum", 2, 10)
    elif sig_hash:
        chk("cert_sig", "Certificate signature hash", "PASS", sig_hash, "SHA-384 or stronger")
    lifetime_days: Optional[int] = None
    nb, na = _parse_dt(cert.get("not_before")), _parse_dt(cert.get("not_after"))
    if nb and na:
        try:
            lifetime_days = (na - nb).days
        except TypeError:
            lifetime_days = None
    if lifetime_days is not None:
        if lifetime_days > 200:
            chk("cert_lifetime", "Certificate lifetime", "WARN", f"{lifetime_days} days",
                "Short-lived, automated certificates (agility indicator, not a CNSA rule)",
                "Move to short-lived, automated certificates so a post-quantum certificate swap is cheap",
                "Long-lived certificates slow down algorithm rotation", 3)
        else:
            chk("cert_lifetime", "Certificate lifetime", "PASS", f"{lifetime_days} days",
                "Short-lived, automated certificates (agility indicator, not a CNSA rule)")
    notes.append("Only the leaf certificate is evaluated, not intermediates or root")

    # --- Key establishment
    group = (info.get("group") or "").upper()
    weak_default = ("X25519" in group and "MLKEM" not in group) or any(x in group for x in ["SECP256R1", "P-256", "PRIME256V1"])
    accepted = [g for g in groups_tested(info) if probes.get(f"negotiates_{g}")]
    accepted_pq = [g for g in PQ_OK if probes.get(f"negotiates_{g}")]
    has_pq = bool(accepted_pq) or any(x in group for x in ["MLKEM1024", "SECP384R1MLKEM1024"])
    has_hybrid = acc("X25519MLKEM768") or "MLKEM" in group  # ML-KEM seen, but not the 1024 parameter set
    has_strong_classical = acc("secp384r1", "secp521r1") or any(x in group for x in ["P-384", "SECP384", "P-521", "SECP521"])

    if has_pq:
        chk("kex", "Key exchange", "PASS", f"ML-KEM-1024 class group accepted ({', '.join(accepted_pq) or info.get('group')})",
            "ML-KEM-1024")
    elif has_strong_classical:
        cl = [g for g in accepted if g in ("secp384r1", "secp521r1")] or [info.get("group")]
        chk("kex", "Key exchange", "WARN", (f"ML-KEM-768 hybrid offered, no ML-KEM-1024 (classical accepted: {', '.join(str(c) for c in cl)})" if has_hybrid
             else f"Classical only ({', '.join(str(c) for c in cl)}), no ML-KEM-1024"),
            "ML-KEM-1024 (P-384/P-521 interim)", "Enable ML-KEM-1024 on the TLS terminator",
            ("ML-KEM-768 is below the CNSA 2.0 requirement" if has_hybrid
             else "Classical key exchange: harvest-now-decrypt-later (HNDL) exposure"), 3)
        if weak_default:
            chk("default_group", "Server group preference", "FAIL",
                f"Server selects {info.get('group')} by default although P-384 is accepted",
                "Must not select X25519 or P-256 by default",
                "Remove X25519/P-256 or put P-384/P-521 first in the group preference",
                "Default handshake uses a non-CNSA group", 2, 10)
    elif weak_default or acc("x25519", "secp256r1"):
        chk("kex", "Key exchange", "FAIL", f"{info.get('group') or 'X25519/P-256'}, no P-384/P-521 accepted" + (" (ML-KEM-768 hybrid also offered)" if has_hybrid else ""),
            "ML-KEM-1024 (P-384/P-521 interim)", "Prefer P-384/P-521 and add ML-KEM-1024",
            "X25519 and P-256 are not CNSA groups and are quantum-vulnerable", 1, 30)
    else:
        chk("kex", "Key exchange", "INFO", f"Group: {info.get('group') or 'not reported'}", "ML-KEM-1024")

    if not info["openssl_has_mlkem"]:
        chk("mlkem_probe", "ML-KEM probe", "INFO", "Skipped: local OpenSSL lacks ML-KEM (need 3.5 or later)", "n/a",
            "Rescan from a host with OpenSSL 3.5+ to verify PQ posture")
        notes.append("PQ posture is unverified because ML-KEM probes were skipped")
    if acc("X25519MLKEM768"):
        chk("hybrid768", "ML-KEM-768 hybrid", "WARN", "X25519MLKEM768 accepted",
            "ML-KEM-1024 (768 parameter set is below CNSA 2.0)",
            "Offer ML-KEM-1024 and do not rely on X25519MLKEM768 for NSS",
            "ML-KEM-768 hybrid does not meet CNSA 2.0", 3)
    if any(probes.get(f"negotiates_{g}") is None for g in groups_tested(info)):
        notes.append("Some groups could not be offered by the local client and were not tested")

    if score >= 90 and has_pq:
        level = "CNSA 2.0 Strong"
    elif score >= 70:
        level = "Interim Acceptable"
    elif score >= 45:
        level = "Needs Improvement"
    else:
        level = "Non-compliant"

    # --- Stage 1: inventory of quantum-vulnerable dependencies seen on this endpoint
    sig_alg = cert.get("signature_algorithm") or sig_hash or "unknown"
    group_label = ", ".join(accepted) if accepted else (info.get("group") or "not reported")
    inventory = [
        {"name": "Key exchange", "detail": f"Default {info.get('group') or 'n/a'}; accepted: {group_label}",
         "state": "resistant" if has_pq else "hybrid" if has_hybrid else "vulnerable",
         "vulnerable": not (has_pq or has_hybrid)},
        {"name": "Certificate key", "detail": (f"RSA-{bits}" if "RSA" in alg else
                                               f"EC {curve or ''} {bits} bit".replace("  ", " ") if alg == "EC" else (alg or "unknown")),
         "vulnerable": not cert_pq, "state": "resistant" if cert_pq else "vulnerable"},
        {"name": "Certificate signature", "detail": str(sig_alg), "vulnerable": not cert_pq, "state": "resistant" if cert_pq else "vulnerable"},
        {"name": "Bulk cipher", "detail": info.get("cipher") or "n/a", "vulnerable": False, "state": "resistant"},
    ]
    if attest.get("firmware_signature_algorithm"):
        fc = classify_firmware(attest["firmware_signature_algorithm"])
        inventory.append({"name": "Firmware signing", "detail": attest["firmware_signature_algorithm"],
                          "state": {"resistant": "resistant", "unknown": "unknown"}.get(fc, "vulnerable"),
                          "vulnerable": fc in ("vulnerable", "not_approved")})
    if attest.get("hardware_root_of_trust"):
        rc = classify_rot(attest["hardware_root_of_trust"])
        inventory.append({"name": "Hardware root of trust", "detail": attest["hardware_root_of_trust"],
                          "state": {"resistant": "resistant", "unknown": "unknown"}.get(rc, "vulnerable"),
                          "vulnerable": rc == "vulnerable"})
    n_vuln = sum(1 for i in inventory if i["state"] != "resistant")
    n_fail = sum(1 for c in checks if c["status"] == "FAIL")
    n_warn = sum(1 for c in checks if c["status"] == "WARN")

    # --- Mapping to the action list in the NSA release of 2026-12-02
    hard_gap = any(c["id"] in ("tls_version", "cert_key") and c["status"] == "FAIL" for c in checks)
    nsa_actions = build_nsa_actions(level=level, n_fail=n_fail, n_warn=n_warn, n_vuln=n_vuln, has_pq=has_pq,
                                    has_hybrid=has_hybrid, hard_gap=hard_gap, attest=attest, lifetime_days=lifetime_days)

    # --- Flat lists kept for JSON consumers
    findings = [f"{c['title']}: {c['observed']}" for c in checks]
    risks = [c["risk"] for c in checks if c["status"] in ("FAIL", "WARN") and c["risk"]]
    ordered = sorted((c for c in checks if c["status"] in ("FAIL", "WARN") and c["fix"]), key=lambda c: c["priority"])
    recommendations = list(dict.fromkeys(c["fix"] for c in ordered))
    if not has_pq:
        risks.append("HNDL risk remains until ML-KEM-1024 is used")
        recommendations.append("Target ML-KEM-1024 + ML-DSA-87 for full compliance")
    recommendations.append("New NSS acquisitions require CNSA 2.0 from 2027-01-01 (NSA CNSA 2.0 advisory)")
    notes.append(f"OpenSSL: {info['openssl_version']} | ML-KEM: {info['openssl_has_mlkem']}")

    return {"score": max(0, min(100, score)), "level": level, "checks": checks, "inventory": inventory,
            "nsa_actions": nsa_actions, "attested": bool(attest), "findings": findings, "risks": risks,
            "recommendations": recommendations, "notes": notes}


REPORT_CSS = """
:root { --bg:#0f172a; --card:#1e293b; --line:#334155; --txt:#e2e8f0; --mut:#94a3b8;
        --pass:#4ade80; --warn:#fbbf24; --fail:#f87171; --info:#38bdf8; }
* { box-sizing: border-box; }
body { font-family: system-ui, sans-serif; margin:0; background:var(--bg); color:var(--txt); line-height:1.5; }
.container { max-width:1200px; margin:0 auto; padding:24px 20px 60px; }
h1 { color:var(--info); margin:0 0 4px; }
h2 { margin:36px 0 6px; font-size:1.3em; border-bottom:1px solid var(--line); padding-bottom:6px; }
h3 { margin:20px 0 8px; font-size:1.05em; }
.sub { color:var(--mut); margin:0 0 16px; }
.src { background:var(--card); border-left:4px solid var(--info); border-radius:8px; padding:14px 18px; margin:16px 0; }
.src p { margin:6px 0; }
.src a { color:var(--info); }
.tiles { display:flex; flex-wrap:wrap; gap:12px; margin:16px 0; }
.tile { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:10px 16px; min-width:140px; }
.tile b { font-size:1.8em; display:block; }
.tbl-wrap { overflow-x:auto; }
table { width:100%; border-collapse:collapse; background:var(--card); border-radius:8px; overflow:hidden; font-size:0.93em; }
th, td { text-align:left; padding:8px 12px; border-bottom:1px solid var(--line); vertical-align:top; }
th { background:#172033; color:var(--mut); font-weight:600; white-space:nowrap; }
tr:last-child td { border-bottom:none; }
.badge { display:inline-block; min-width:62px; text-align:center; font-weight:700; font-size:0.78em; letter-spacing:.04em;
         padding:2px 8px; border-radius:4px; border:1px solid currentColor; }
.pass { color:var(--pass); } .warn { color:var(--warn); } .fail { color:var(--fail); } .info { color:var(--info); }
.p1 { color:var(--fail); } .p2 { color:var(--warn); } .p3 { color:var(--info); }
.host { background:var(--card); border:1px solid var(--line); border-radius:12px; margin:18px 0; padding:0 20px 16px; }
.host > summary { cursor:pointer; padding:16px 0; list-style:none; display:flex; flex-wrap:wrap; gap:14px; align-items:baseline; }
.host > summary::-webkit-details-marker { display:none; }
.host .name { font-size:1.2em; font-weight:700; }
.host .score { font-size:1.6em; font-weight:800; }
.host .score small { font-size:0.55em; color:var(--mut); font-weight:400; }
.mut { color:var(--mut); }
.note { color:var(--mut); font-size:0.88em; margin:8px 0 0; }
a { color:var(--info); }
@media print { :root { --bg:#fff; --card:#fff; --line:#cbd5e1; --txt:#0f172a; --mut:#475569;
  --pass:#15803d; --warn:#a16207; --fail:#b91c1c; --info:#0369a1; } th { background:#f1f5f9; } }
"""


STATUS_BADGE = {"Met": "PASS", "Gap": "FAIL", "Verify": "WARN", "Recorded": "INFO"}

NSA_COVERAGE = [
    ("Prioritize CNSA 2.0", "Real check, scored per endpoint against CNSA 2.0 parameters.", "Scan"),
    ("Inventory quantum-vulnerable dependencies",
     "Partial. TLS key exchange, certificate key and signature come from the scan. Firmware signing and hardware root of "
     "trust appear only when you supply them in the attestation file. --inventory-csv exports the inventory.",
     "Scan, partial"),
    ("Firmware signatures and hardware roots of trust",
     "Not visible over TLS. Evaluated only from the attestation file (declared by you, not verified).",
     "Attestation only"),
    ("Specify CNSA 2.0 in acquisitions, verify vendor readiness",
     "The scan shows whether ML-KEM-1024 is offered. Contract language, vendor readiness and product validation come "
     "from the attestation file only.", "Scan + attestation"),
    ("Transition plan for fielded equipment",
     "Inferred from what the TLS terminator offers. The replacement plan comes from the attestation file.",
     "Inference + attestation"),
    ("Crypto agility",
     "Inferred from ML-KEM negotiation and certificate lifetime. Capacity headroom comes from the attestation file.",
     "Inference + attestation"),
    ("Track and report quantum-vulnerable systems",
     "Inferred from the inventory. Tracking status comes from the attestation file. --inventory-csv supports reporting.",
     "Inference + attestation"),
]


def generate_html(results: List[Dict], output: str) -> None:
    def e(v: Any) -> str:
        """Escape everything: server-controlled strings end up in the report."""
        return html.escape(str(v if v is not None else "-"))

    def badge(s: str) -> str:
        return f'<span class="badge {s.lower() if s in STATUS_ORDER else "info"}">{e(s)}</span>'

    def name_of(r: Dict[str, Any]) -> str:
        return f"{r['info']['host']}:{r['info']['port']}"

    level_cls = {"CNSA 2.0 Strong": "pass", "Interim Acceptable": "warn", "Needs Improvement": "warn",
                 "Non-compliant": "fail"}.get

    # fleet tiles
    counts: Dict[str, int] = {}
    for r in results:
        counts[r["analysis"]["level"]] = counts.get(r["analysis"]["level"], 0) + 1
    tiles = "".join(f'<div class="tile"><b class="{level_cls(k, "info")}">{v}</b>{e(k)}</div>' for k, v in counts.items())

    # stage 1: inventory
    present = {x["name"] for r in results for x in r["analysis"]["inventory"]}
    cols = ["Key exchange", "Certificate key", "Certificate signature", "Bulk cipher"]
    cols += [n for n in ("Firmware signing", "Hardware root of trust") if n in present]
    inv_head = "".join(f"<th>{e(c)}</th>" for c in cols)
    tags = {"resistant": '<span class="pass">quantum-resistant</span>',
            "hybrid": '<span class="info">PQ hybrid, below CNSA 2.0</span>',
            "unknown": '<span class="mut">unknown</span>'}
    inv_rows = ""
    for i, r in enumerate(results):
        inv = {x["name"]: x for x in r["analysis"]["inventory"]}  # unreachable hosts get dashes

        def cell(n: str, inv: Dict[str, Any] = inv) -> str:
            x = inv.get(n)
            if not x:
                return '<td class="mut">-</td>'
            tag = tags.get(x.get("state"), '<span class="warn">quantum-vulnerable</span>')
            return f"<td>{e(x['detail'])}<br>{tag}</td>"

        inv_rows += f'<tr><td><a href="#h{i}">{e(name_of(r))}</a></td>' + "".join(cell(c) for c in cols) + "</tr>"

    # stage 2: assessment summary
    asm_rows = ""
    for i, r in enumerate(results):
        a, info = r["analysis"], r["info"]
        nf = sum(1 for c in a["checks"] if c["status"] == "FAIL")
        nw = sum(1 for c in a["checks"] if c["status"] == "WARN")
        asm_rows += (f'<tr><td><a href="#h{i}">{e(name_of(r))}</a></td><td><b class="{level_cls(a["level"], "info")}">{a["score"]}</b>/100</td>'
                     f'<td class="{level_cls(a["level"], "info")}">{e(a["level"])}</td>'
                     f'<td>{e(info.get("tls_version"))}</td><td>{e(info.get("group"))}</td><td>{nf}</td><td>{nw}</td></tr>')

    # stage 3: triage (fleet-wide, grouped by remediation)
    agg: Dict[Tuple[int, str], Dict[str, Any]] = {}
    for r in results:
        for c in r["analysis"]["checks"]:
            if c["status"] in ("FAIL", "WARN") and c["fix"]:
                d = agg.setdefault((c["priority"], c["fix"]), {"hosts": [], "risk": c["risk"], "status": c["status"]})
                d["hosts"].append(name_of(r))
    for r in results:
        for x in r["analysis"]["nsa_actions"]:
            if x["status"] in ("Gap", "Verify") and x.get("fix"):
                d = agg.setdefault((x["priority"], x["fix"]),
                                   {"hosts": [], "risk": f"NSA action: {x['action']}", "status": x["status"]})
                d["hosts"].append(name_of(r))
    triage_rows = ""
    for (prio, fix), d in sorted(agg.items(), key=lambda kv: (kv[0][0], -len(kv[1]["hosts"]), kv[0][1])):
        triage_rows += (f'<tr><td class="p{prio}"><b>{e(PRIORITY_LABEL.get(prio, prio))}</b></td><td>{e(fix)}</td>'
                        f'<td>{e(d["risk"])}</td><td>{len(d["hosts"])}: {e(", ".join(d["hosts"]))}</td></tr>')
    if not triage_rows:
        triage_rows = '<tr><td colspan="4" class="mut">No failing or interim checks.</td></tr>'

    # host details
    cards = ""
    for i, r in enumerate(results):
        info, a = r["info"], r["analysis"]
        lc = level_cls(a["level"], "info")
        checks = sorted(a["checks"], key=lambda c: STATUS_ORDER.get(c["status"], 9))
        crow = ""
        for c in checks:
            action = f'{e(c["fix"])}<br><span class="p{c["priority"]}">{e(PRIORITY_LABEL.get(c["priority"], ""))}</span>' if c["fix"] and c["status"] != "PASS" else '<span class="mut">-</span>'
            crow += (f'<tr><td>{badge(c["status"])}</td><td><b>{e(c["title"])}</b></td><td>{e(c["observed"])}</td>'
                     f'<td>{e(c["requirement"])}</td><td>{action}</td></tr>')
        if not crow:
            crow = f'<tr><td>{badge("FAIL")}</td><td colspan="4">{e(info.get("error") or "No data")}</td></tr>'
        arow = "".join(
            f'<tr><td>{e(x["action"])}</td><td>{badge(STATUS_BADGE.get(x["status"], "INFO"))} '
            f'<span class="mut">{e(x["status"])}</span></td><td>{e(x.get("source"))}</td><td>{e(x["detail"])}</td></tr>'
            for x in a["nsa_actions"])
        actions_block = (f'<h3>Mapping to the NSA action list (release of 2 Dec 2026)</h3><div class="tbl-wrap"><table>'
                         f'<tr><th>NSA action</th><th>Status</th><th>Evidence</th><th>What this shows</th></tr>{arow}</table></div>') if arow else ""
        cards += f"""
<details class="host" id="h{i}" open>
  <summary><span class="name">{e(name_of(r))}</span>
    <span class="score {lc}">{a['score']}<small>/100</small></span>
    <span class="{lc}"><b>{e(a['level'])}</b></span>
    <span class="mut">TLS {e(info.get('tls_version'))} | {e(info.get('cipher'))} | {e(info.get('group'))}</span></summary>
  <h3>Checks (failures first)</h3>
  <div class="tbl-wrap"><table>
    <tr><th>Status</th><th>Check</th><th>Observed</th><th>CNSA 2.0 requirement</th><th>Action</th></tr>{crow}
  </table></div>
  {actions_block}
  <p class="note">{e(' | '.join(a['notes']))}</p>
</details>"""

    attested = any(r["analysis"].get("attested") for r in results)
    stage1_note = ("Public-key and signature dependencies visible from the TLS handshake. Firmware signing and hardware "
                   "root of trust come from your attestation file and are not verified."
                   if "Firmware signing" in present or "Hardware root of trust" in present else
                   "Public-key and signature dependencies visible from the TLS handshake. Firmware and roots of trust "
                   "are not visible here: supply them with --attest.")
    cov_rows = "".join(f"<tr><td>{e(x)}</td><td>{e(c)}</td><td>{e(t)}</td></tr>" for x, c, t in NSA_COVERAGE)
    cov_note = ("An attestation file was supplied. Those answers are declared by you and not verified."
                if attested else
                "No attestation file was supplied, so actions that need your input show Verify. Create one with --attest-template.")
    coverage_block = (f'<h2>NSA action coverage</h2><p class="sub">{e(cov_note)}</p><div class="tbl-wrap"><table>'
                      f'<tr><th>NSA action</th><th>Script coverage</th><th>Evidence</th></tr>{cov_rows}</table></div>')

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CNSA 2.0 TLS Report</title>
<style>{REPORT_CSS}</style>
</head>
<body>
<div class="container">
  <h1>CNSA 2.0 TLS Compliance Report</h1>
  <p class="sub">Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} | Hosts scanned: {len(results)}</p>

  <div class="src">
    <p><b>Framework:</b> <a href="{NSA_RELEASE_URL}">NSA press release, 2 Dec 2026: NSA advises immediate transition to post-quantum cryptography</a></p>
    <p>NSS owners, operators and vendors are told to speed up the move to PQC now. The release lists these actions: prioritize CNSA 2.0, inventory quantum-vulnerable dependencies, prioritize quantum-resistant firmware signatures and hardware roots of trust, specify CNSA 2.0 in acquisitions and verify vendor readiness, plan for fielded equipment, ensure crypto agility, and track and report quantum-vulnerable systems. It frames the work in three stages: inventory, assess risk, triage and implement. This report follows those stages.</p>
    <p class="mut">The release does not itself list algorithms, key sizes or dates. The pass/fail checks use CNSA 2.0 parameters (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, with RSA-3072+ and P-384 as interim) and the 2027-01-01 acquisition date from NSA's CNSA 2.0 advisory. Mapping scan results to the release's action list is this tool's interpretation. Evidence marked Attestation is declared by the operator in the attestation file and is not verified.</p>
  </div>

  <div class="tiles">{tiles}</div>

  {coverage_block}

  <h2>Stage 1: Inventory</h2>
  <p class="sub">{e(stage1_note)}</p>
  <div class="tbl-wrap"><table>
    <tr><th>Endpoint</th>{inv_head}</tr>{inv_rows}
  </table></div>

  <h2>Stage 2: Assess risk</h2>
  <div class="tbl-wrap"><table>
    <tr><th>Endpoint</th><th>Score</th><th>Level</th><th>TLS</th><th>Default group</th><th>Failing checks</th><th>Interim checks</th></tr>{asm_rows}
  </table></div>

  <h2>Stage 3: Triage and implement</h2>
  <p class="sub">Remediations grouped across all endpoints. P1 blocks even interim CNSA compliance, P2 fixes non-compliant settings, P3 is the post-quantum transition itself.</p>
  <div class="tbl-wrap"><table>
    <tr><th>Priority</th><th>Action</th><th>Why</th><th>Endpoints</th></tr>{triage_rows}
  </table></div>

  <h2>Endpoint details</h2>
  {cards}
</div>
</body>
</html>"""
    with open(output, "w", encoding="utf-8") as f:
        f.write(doc)
    log(f"HTML report saved to: {output}")


def parse_target(t: str, default_port: int) -> Tuple[str, int]:
    if t.count(":") == 1:
        h, p = t.rsplit(":", 1)
        if p.isdigit():
            return h, int(p)
    return t, default_port


INVENTORY_TARGET = {
    "Key exchange": "ML-KEM-1024", "Certificate key": "ML-DSA-87 (RSA-3072+/P-384 interim)",
    "Certificate signature": "ML-DSA-87 (SHA-384+ interim)", "Bulk cipher": "AES-256-GCM",
    "Firmware signing": "LMS, XMSS or ML-DSA-87", "Hardware root of trust": "quantum-resistant",
}


def _csv_safe(v: Any) -> str:
    """Server-controlled strings must not become spreadsheet formulas."""
    t = str(v if v is not None else "")
    return "'" + t if t[:1] in ("=", "+", "-", "@", "\t", "\r") else t


def write_inventory_csv(results: List[Dict], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["endpoint", "dependency", "detail", "state", "cnsa_2_0_target", "scan_level", "evidence"])
        for r in results:
            ep = f"{r['info']['host']}:{r['info']['port']}"
            level = r["analysis"]["level"]
            inv = r["analysis"]["inventory"]
            if not inv:
                w.writerow([_csv_safe(ep), "endpoint", "unreachable", "unknown", "", level, "Scan"])
                continue
            for x in inv:
                ev = "Attestation" if x["name"] in ("Firmware signing", "Hardware root of trust") else "Scan"
                w.writerow([_csv_safe(ep), x["name"], _csv_safe(x["detail"]), x.get("state", ""),
                            INVENTORY_TARGET.get(x["name"], ""), level, ev])
    log(f"Inventory CSV saved to: {path}")


def main() -> int:
    parser = argparse.ArgumentParser(prog="cnsa_analyzer.py", description="CNSA 2.0 TLS Analyzer")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("hosts", nargs="*", help="Hostnames to scan (host or host:port)")
    parser.add_argument("-f", "--file", help="File with list of hosts (one per line)")
    parser.add_argument("-p", "--port", type=int, default=443)
    parser.add_argument("--sni", help="SNI (used for single host only)")
    parser.add_argument("-o", "--output", default="cnsa_report.html")
    parser.add_argument("-w", "--workers", type=int, default=4, help="Hosts scanned in parallel")
    parser.add_argument("--json", action="store_true", help="JSON to stdout instead of HTML")
    parser.add_argument("--attest", help="JSON file with firmware, acquisition, equipment, agility and reporting answers")
    parser.add_argument("--attest-template", action="store_true", help="Print an attestation template and exit")
    parser.add_argument("--inventory-csv", help="Write the dependency inventory to this CSV file")
    args = parser.parse_args()

    if args.attest_template:
        print(json.dumps(ATTEST_TEMPLATE, indent=2))
        return 0

    attestation = None
    if args.attest:
        try:
            attestation = load_attestation(args.attest)
        except (OSError, ValueError) as ex:
            log(f"Cannot use attestation file: {ex}")
            return 2

    targets = list(args.hosts)
    if args.file:
        with open(args.file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)

    if not targets:
        log("No hosts provided. Use hostnames or -f file")
        return 1

    def work(t: str) -> Dict[str, Any]:
        host, port = parse_target(t, args.port)
        log(f"Scanning {host}:{port}...")
        info = scan_host(host, port, args.sni if len(targets) == 1 else None)
        analysis = analyze(info, attest_for(attestation, host, port))
        log(f"  {host}:{port} -> {analysis['score']}/100 | {analysis['level']}")
        return {"info": info, "analysis": analysis}

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        results = list(ex.map(work, targets))

    if args.inventory_csv:
        write_inventory_csv(results, args.inventory_csv)
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        generate_html(results, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
