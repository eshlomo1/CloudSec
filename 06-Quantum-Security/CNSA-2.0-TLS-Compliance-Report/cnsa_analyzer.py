#!/usr/bin/env python3
"""
CNSA 2.0 external cryptographic posture scanner

Scans what answers from the scan host (TLS, STARTTLS services, SSH, IPsec IKEv2, OIDC and SAML identity providers,
DNSSEC and email crypto), scores each endpoint against CNSA 2.0 and writes an HTML (or JSON) report organized around
the stages in NSA's Dec 2026 post-quantum guidance: inventory, assess risk, triage and implement. Things a network
scan cannot see (internal CAs, code signing, firmware, data at rest) are declared in an attestation file and marked
as unverified.

Usage:
    python3 cnsa_analyzer.py example.com
    python3 cnsa_analyzer.py example.com ssh://bastion.example.com smtp://mx.example.com ike://vpn.example.com
    python3 cnsa_analyzer.py oidc://login.microsoftonline.com/<tenant>/v2.0 dns://example.com
    python3 cnsa_analyzer.py -f targets.txt -w 8 --all-ips
    python3 cnsa_analyzer.py --discover example.com
    python3 cnsa_analyzer.py example.com --json > result.json
    python3 cnsa_analyzer.py example.com --baseline result.json --require-level interim   # CI gate
    python3 cnsa_analyzer.py --attest-template > attest.json    # then fill it in
    python3 cnsa_analyzer.py -f targets.txt --attest attest.json --inventory-csv inventory.csv --cbom cbom.json

Scan only systems you own or are authorized to test (ten to thirteen TLS connections per TLS target).
"""

import argparse
import base64
import csv
import html
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.1.0"

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    HAS_CRYPTO = True
except BaseException as _ex:  # a broken install can panic instead of raising ImportError
    if isinstance(_ex, (KeyboardInterrupt, SystemExit)):
        raise
    HAS_CRYPTO = False

TIMEOUT = 18

CIPHERS = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"]
CLASSICAL_GROUPS = ["secp384r1", "secp521r1", "x25519", "secp256r1"]
PQ_GROUPS = ["MLKEM1024", "SecP384r1MLKEM1024", "X25519MLKEM768"]
PQ_OK = ["MLKEM1024"]  # pure ML-KEM-1024 only. NSA's SSH profile draft excludes hybrids, so TLS hybrids are reported separately
HYBRID_GROUPS = ["X25519MLKEM768", "SecP384r1MLKEM1024"]
LEGACY_TLS = {"TLSv1.2": "-tls1_2", "TLSv1.1": "-tls1_1", "TLSv1.0": "-tls1"}
# scheme -> (protocol, default port)
SCHEMES = {"tls": ("tls", 443), "https": ("tls", 443), "ssh": ("ssh", 22), "smtp": ("smtp", 25),
           "imap": ("imap", 143), "pop3": ("pop3", 110), "ftp": ("ftp", 21), "ldap": ("ldap", 389),
           "postgres": ("postgres", 5432), "mysql": ("mysql", 3306), "xmpp": ("xmpp", 5222),
           "ike": ("ike", 500), "ipsec": ("ike", 500), "oidc": ("oidc", 443), "saml": ("saml", 443), "dns": ("dns", 0)}
STARTTLS_PROTOCOLS = ("smtp", "imap", "pop3", "ftp", "ldap", "postgres", "mysql", "xmpp")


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


def extract_chain(output: str) -> List[str]:
    """Certificates the server sent, leaf first. s_client prints the leaf twice (chain block and 'Server certificate')."""
    pat = r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----"
    m = re.search(r"Certificate chain(.*?)(?:\nServer certificate|\Z)", output, re.DOTALL)
    pems = re.findall(pat, m.group(1), re.DOTALL) if m else []
    if not pems:
        pems = re.findall(pat, output, re.DOTALL)
    return list(dict.fromkeys(pems))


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
    target = f"[{host}]" if ":" in host else host  # IPv6 literal
    cmd = ["s_client", "-connect", f"{target}:{port}", "-servername", sni, "-showcerts"]
    cmd.extend(extra or [])
    return parse_handshake(run_openssl(cmd))


def conn_error(raw: str) -> str:
    m = re.search(r"(connect:errno=\d+|Connection refused|Name or service not known|"
                  r"no protocols available|handshake failure|alert [a-z ]+|ERROR: \w+)", raw or "")
    return f"Connection or handshake failed ({m.group(1)})" if m else "Connection or handshake failed"


def endpoint_name(info: Dict[str, Any]) -> str:
    proto = info.get("protocol") or "tls"
    addr = f" [{info['address']}]" if info.get("address") else ""
    if proto in ("oidc", "saml", "dns"):
        return f"{proto}://{info['host']}{addr}"
    return f"{'' if proto == 'tls' else proto + '://'}{info['host']}:{info['port']}{addr}"


def scan_host(host: str, port: int = 443, sni: Optional[str] = None, starttls: Optional[str] = None,
              address: Optional[str] = None) -> Dict[str, Any]:
    sni = sni or host
    dial = address or host  # address: scan one specific IP of a multi-address name
    base = ["-starttls", starttls] if starttls else []
    info: Dict[str, Any] = {
        "host": host, "port": port, "sni": sni, "protocol": starttls or "tls", "address": address,
        "openssl_version": get_openssl_version(),
        "openssl_has_mlkem": openssl_has_mlkem(),
        "has_cryptography": HAS_CRYPTO,
        "error": None, "tls_version": None, "tls13_supported": None,
        "cipher": None, "group": None, "cert": {}, "chain": [], "probes": {},
    }

    hs = handshake(dial, port, sni, base + ["-tls1_3"])
    info["tls13_supported"] = hs["ok"]
    if not hs["ok"]:
        # Not TLS 1.3 (or unreachable): retry with 1.2 so the TLS-version check is reachable.
        hs = handshake(dial, port, sni, base + ["-tls1_2"])
        if not hs["ok"]:
            info["error"] = conn_error(hs["raw"])
            return info

    info["tls_version"], info["cipher"], info["group"] = hs["protocol"], hs["cipher"], hs["group"]
    info["chain"] = [parse_cert(p) for p in extract_chain(hs["raw"])]
    if info["chain"]:
        info["cert"] = info["chain"][0]

    jobs: List[Tuple[str, List[str]]] = [
        ("accepts_TLSv1_1", ["-tls1_1", "-cipher", "ALL:@SECLEVEL=0"]),
        ("accepts_TLSv1_0", ["-tls1", "-cipher", "ALL:@SECLEVEL=0"]),
    ]
    if info["tls13_supported"]:
        jobs += [(f"supports_{cs}", ["-tls1_3", "-ciphersuites", cs]) for cs in CIPHERS]
        groups = list(CLASSICAL_GROUPS) + (PQ_GROUPS if info["openssl_has_mlkem"] else [])
        jobs += [(f"negotiates_{g}", ["-tls1_3", "-groups", g]) for g in groups]
        jobs.append(("accepts_TLSv1_2", ["-tls1_2"]))
    else:
        info["probes"]["accepts_TLSv1_2"] = True  # just negotiated

    def probe(job):
        key, extra = job
        r = handshake(dial, port, sni, base + extra)
        # None = local client cannot offer it (not a server verdict); True/False = server verdict
        if r["client_unsupported"] or (key.startswith("accepts_TLSv1_") and not r["ok"]
                                       and "no protocols available" in r["raw"].lower()):
            return key, None
        return key, r["ok"]

    with ThreadPoolExecutor(max_workers=6) as ex:
        info["probes"].update(dict(ex.map(probe, jobs)))
    return info


def _ssh_read(sock: "socket.socket", buf: bytes, n: int) -> bytes:
    while len(buf) < n:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("connection closed during SSH key exchange init")
        buf += chunk
    return buf


def ssh_kexinit(host: str, port: int, timeout: float = 10) -> Tuple[str, Dict[str, List[str]]]:
    """Read the server's unauthenticated SSH_MSG_KEXINIT. No login is attempted."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        buf, banner = b"", None
        while banner is None:
            if len(buf) > 8192:
                raise ValueError("no SSH banner")
            buf = _ssh_read(sock, buf, len(buf) + 1)
            while b"\n" in buf and banner is None:
                line, buf = buf.split(b"\n", 1)
                if line.startswith(b"SSH-"):
                    banner = line.rstrip(b"\r")[:255].decode("ascii", "replace")
        sock.sendall(b"SSH-2.0-cnsa_tls_analyzer\r\n")
        buf = _ssh_read(sock, buf, 5)
        plen = struct.unpack(">I", buf[:4])[0]
        if plen < 20 or plen > 35000:
            raise ValueError("implausible SSH packet length")
        buf = _ssh_read(sock, buf, 4 + plen)
        pkt = buf[4:4 + plen]
        payload = pkt[1:plen - pkt[0]]
        if not payload or payload[0] != 20:
            raise ValueError("first SSH packet is not KEXINIT")
        pos, lists = 17, []  # message type + 16 cookie bytes
        for _ in range(10):
            if pos + 4 > len(payload):
                raise ValueError("truncated KEXINIT")
            n = struct.unpack(">I", payload[pos:pos + 4])[0]
            pos += 4
            if n > len(payload) - pos:
                raise ValueError("truncated KEXINIT")
            raw = payload[pos:pos + n].decode("ascii", "replace")
            lists.append([x for x in raw.split(",") if x][:64])
            pos += n
    names = ["kex", "host_keys", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]
    return banner or "", dict(zip(names, lists))


def scan_ssh(host: str, port: int = 22, address: Optional[str] = None) -> Dict[str, Any]:
    info: Dict[str, Any] = {"host": host, "port": port, "sni": host, "protocol": "ssh", "address": address, "error": None,
                            "banner": None, "kex": [], "host_keys": [], "ciphers": [], "ciphers_s2c": [], "macs": [],
                            "tls_version": None, "tls13_supported": None, "cipher": None, "group": None,
                            "cert": {}, "chain": [], "probes": {}, "openssl_version": get_openssl_version(),
                            "openssl_has_mlkem": openssl_has_mlkem(), "has_cryptography": HAS_CRYPTO}
    try:
        banner, k = ssh_kexinit(address or host, port)
    except (OSError, ValueError) as ex:
        info["error"] = f"SSH probe failed ({type(ex).__name__}: {str(ex)[:80]})"
        return info
    info.update(banner=banner, kex=k["kex"], host_keys=k["host_keys"], ciphers=k["enc_c2s"], ciphers_s2c=k["enc_s2c"],
                macs=sorted(set(k["mac_c2s"]) | set(k["mac_s2c"])))
    ver = re.match(r"SSH-(\d+\.\d+)", banner)
    info["tls_version"] = f"SSH {ver.group(1)}" if ver else "SSH"
    info["group"] = next((x for x in k["kex"] if not x.startswith(("ext-info-", "kex-strict-"))), None)
    info["cipher"] = k["enc_c2s"][0] if k["enc_c2s"] else None
    return info


# ---------------------------------------------------------------- network helpers (stdlib only)

DOH_URL = os.environ.get("CNSA_DOH", "https://cloudflare-dns.com/dns-query")
MAX_FETCH = 1_000_000


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("refusing redirect to a non-https URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get(url: str, timeout: float = 12, accept: str = "*/*") -> bytes:
    """https-only GET with a size cap. Used for OIDC, SAML, MTA-STS, DoH and CT lookups."""
    if urllib.parse.urlparse(url).scheme != "https":
        raise ValueError("only https URLs are fetched")
    req = urllib.request.Request(url, headers={"User-Agent": f"cnsa-analyzer/{__version__}", "Accept": accept})
    opener = urllib.request.build_opener(_HttpsOnly)
    with opener.open(req, timeout=timeout) as r:
        data = r.read(MAX_FETCH + 1)
    if len(data) > MAX_FETCH:
        raise ValueError("response too large")
    return data


def dns_query(name: str, rtype: str) -> Dict[str, Any]:
    """DNS over HTTPS (JSON API). The stdlib has no resolver for TXT, TLSA or DNSKEY."""
    q = urllib.parse.urlencode({"name": name, "type": rtype, "do": "1"})
    return json.loads(http_get(f"{DOH_URL}?{q}", timeout=10, accept="application/dns-json"))


def _txt(data: str) -> str:
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    return "".join(parts) if parts else data


def dns_records(name: str, rtype: str) -> Tuple[List[str], bool]:
    """(record data strings, AD flag). Empty list when the name has no such record or the lookup failed."""
    try:
        d = dns_query(name, rtype)
    except (OSError, ValueError):
        return [], False
    want = {"A": 1, "AAAA": 28, "MX": 15, "TXT": 16, "DS": 43, "DNSKEY": 48, "TLSA": 52, "CAA": 257}.get(rtype)
    out = [a.get("data", "") for a in d.get("Answer", []) if a.get("type") == want]
    return [_txt(x) if rtype == "TXT" else x for x in out], bool(d.get("AD"))


# ---------------------------------------------------------------- IKEv2 / IPsec

# Transform IDs from the IANA IKEv2 registry. ML-KEM ids (35-37) and ADDKE types (6-12) follow RFC 9370 and the
# ML-KEM IKEv2 draft as understood when this was written. Confirm them against the registry for your gateway.
IKE_GROUPS = {2: ("MODP-1024", 128), 14: ("MODP-2048", 256), 19: ("P-256", ("prime256v1", 64)),
              20: ("P-384", ("secp384r1", 96)), 21: ("P-521", ("secp521r1", 132)), 31: ("Curve25519", 32)}
IKE_MLKEM = {36: "ML-KEM-768", 37: "ML-KEM-1024"}
IKE_PROBES = {  # key -> (encryption (id, key bits), prf, dh group, additional key exchange ids)
    "dh2": ((20, 256), 6, 2, []), "dh14": ((20, 256), 6, 14, []), "dh19": ((20, 256), 6, 19, []),
    "dh20": ((20, 256), 6, 20, []), "dh21": ((20, 256), 6, 21, []), "dh31": ((20, 256), 6, 31, []),
    "aes128gcm": ((20, 128), 5, 20, []),
    "addke_mlkem768": ((20, 256), 6, 20, [36]), "addke_mlkem1024": ((20, 256), 6, 20, [37]),
}
IKE_NOTIFY_COOKIE, IKE_NOTIFY_INTERMEDIATE = 16390, 16438


@lru_cache(maxsize=8)
def _ec_public(curve: str, size: int) -> Optional[bytes]:
    """A valid uncompressed point (X||Y) generated with the local openssl, so servers do not reject the KE payload."""
    try:
        key = subprocess.run(["openssl", "ecparam", "-name", curve, "-genkey", "-noout"],
                             capture_output=True, timeout=10).stdout
        der = subprocess.run(["openssl", "ec", "-pubout", "-outform", "DER"], input=key,
                             capture_output=True, timeout=10).stdout
        return der[-size:] if len(der) > size else None
    except (OSError, subprocess.SubprocessError):
        return None


def _ike_ke_data(group: int) -> bytes:
    spec = IKE_GROUPS[group][1]
    if isinstance(spec, tuple):
        return _ec_public(*spec) or os.urandom(spec[1])
    return os.urandom(spec)


def _ike_chain(payloads: List[Tuple[int, bytes]]) -> Tuple[int, bytes]:
    out = b""
    for i, (_, body) in enumerate(payloads):
        nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
        out += struct.pack(">BBH", nxt, 0, 4 + len(body)) + body
    return payloads[0][0], out


def ike_build(ispi: bytes, spec: Tuple, cookie: Optional[bytes] = None) -> bytes:
    (enc_id, enc_bits), prf, group, addke = spec
    tfs: List[Tuple[int, int, Optional[int]]] = [(1, enc_id, enc_bits), (2, prf, None), (4, group, None)]
    tfs += [(6 + i, kid, None) for i, kid in enumerate(addke)]  # ADDKE1.. are transform types 6..12
    body = b""
    for i, (t, tid, bits) in enumerate(tfs):
        attr = struct.pack(">HH", 0x800E, bits) if bits else b""
        body += struct.pack(">BBHBBH", 0 if i == len(tfs) - 1 else 3, 0, 8 + len(attr), t, 0, tid) + attr
    proposal = struct.pack(">BBHBBBB", 0, 0, 8 + len(body), 1, 1, 0, len(tfs)) + body
    payloads: List[Tuple[int, bytes]] = []
    if cookie:
        payloads.append((41, struct.pack(">BBH", 0, 0, IKE_NOTIFY_COOKIE) + cookie))
    payloads += [(33, proposal), (34, struct.pack(">HH", group, 0) + _ike_ke_data(group)), (40, os.urandom(32))]
    if addke:
        payloads.append((41, struct.pack(">BBH", 0, 0, IKE_NOTIFY_INTERMEDIATE)))
    first, chain = _ike_chain(payloads)
    return struct.pack(">8s8sBBBBII", ispi, b"\0" * 8, first, 0x20, 34, 0x08, 0, 28 + len(chain)) + chain


def ike_parse(msg: bytes, ispi: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"valid": False, "notifies": [], "transforms": []}
    if len(msg) < 28 or msg[:8] != ispi or msg[8:16] == b"\0" * 8 or msg[17] >> 4 != 2:
        return out
    out["valid"] = True
    nxt, pos, seen = msg[16], 28, 0
    while nxt and pos + 4 <= len(msg) and seen < 24:
        seen += 1
        pn, _, plen = struct.unpack(">BBH", msg[pos:pos + 4])
        if plen < 4 or pos + plen > len(msg):
            break
        body = msg[pos + 4:pos + plen]
        if nxt == 41 and len(body) >= 4:
            out["notifies"].append((struct.unpack(">H", body[2:4])[0], body[4 + body[1]:]))
        elif nxt == 33 and len(body) >= 8:
            tpos = 8 + body[6]  # proposal header + SPI
            for _ in range(min(body[7], 16)):
                if tpos + 8 > len(body):
                    break
                _, _, tl, tt, _, tid = struct.unpack(">BBHBBH", body[tpos:tpos + 8])
                out["transforms"].append((tt, tid))
                tpos += max(tl, 8)
        nxt, pos = pn, pos + plen
    return out


def ike_probe(host: str, port: int, spec: Tuple, timeout: float = 3.0) -> Optional[bool]:
    """True: proposal accepted. False: refused. None: no usable answer."""
    try:
        fam = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    except OSError:
        return None
    cookie = None
    for _ in range(2):
        ispi = os.urandom(8)
        with socket.socket(fam[0], socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            try:
                sock.sendto(ike_build(ispi, spec, cookie), fam[4])
                data, _ = sock.recvfrom(4096)
            except OSError:
                return None
        r = ike_parse(data, ispi)
        if not r["valid"]:
            return None
        errors = [n for n, _ in r["notifies"] if 0 < n < 16384]
        cookies = [d for n, d in r["notifies"] if n == IKE_NOTIFY_COOKIE]
        if cookies and cookie is None:
            cookie = cookies[0]
            continue
        if errors:
            return False  # NO_PROPOSAL_CHOSEN, INVALID_KE_PAYLOAD, ...
        want = {(4, spec[2])} | {(6 + i, k) for i, k in enumerate(spec[3])}
        return want <= set(r["transforms"]) if r["transforms"] else None
    return None


def scan_ike(host: str, port: int = 500, address: Optional[str] = None) -> Dict[str, Any]:
    dial = address or host
    info: Dict[str, Any] = {"host": host, "port": port, "sni": host, "protocol": "ike", "address": address, "error": None,
                            "tls_version": "IKEv2", "tls13_supported": None, "cipher": None, "group": None,
                            "cert": {}, "chain": [], "probes": {}, "openssl_version": get_openssl_version(),
                            "openssl_has_mlkem": openssl_has_mlkem(), "has_cryptography": HAS_CRYPTO}
    with ThreadPoolExecutor(max_workers=4) as ex:
        res = dict(zip(IKE_PROBES, ex.map(lambda k: ike_probe(dial, port, IKE_PROBES[k]), IKE_PROBES)))
    info["probes"] = res
    if all(v is None for v in res.values()):
        info["error"] = f"No IKEv2 answer on UDP {port} (closed, filtered, or not an IKEv2 responder)"
        return info
    pref = [g for g in (21, 20, 19, 14, 31, 2) if res.get(f"dh{g}")]
    info["group"] = IKE_GROUPS[pref[0]][0] if pref else None
    info["cipher"] = "AES-256-GCM" if pref else None
    return info


# ---------------------------------------------------------------- OIDC, JWKS, SAML metadata

def _b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _split_host_path(host: str) -> Tuple[str, str]:
    h, _, p = host.partition("/")
    return h, ("/" + p.strip("/")) if p.strip("/") else ""


def scan_oidc(target: str) -> Dict[str, Any]:
    """target: host or host/path of the issuer. Reads the discovery document and the JWKS. Public documents only."""
    h, path = _split_host_path(target)
    info: Dict[str, Any] = {"host": target, "port": 443, "sni": h, "protocol": "oidc", "address": None, "error": None,
                            "tls_version": "OIDC", "tls13_supported": None, "cipher": None, "group": None,
                            "cert": {}, "chain": [], "probes": {}, "algs": {}, "jwks": [], "openssl_version": get_openssl_version(),
                            "openssl_has_mlkem": openssl_has_mlkem(), "has_cryptography": HAS_CRYPTO}
    url = f"https://{h}{path}" if path.endswith("openid-configuration") else f"https://{h}{path}/.well-known/openid-configuration"
    try:
        doc = json.loads(http_get(url))
        if not isinstance(doc, dict):
            raise ValueError("discovery document is not a JSON object")
        for k in ("id_token_signing_alg_values_supported", "token_endpoint_auth_signing_alg_values_supported",
                  "userinfo_signing_alg_values_supported", "request_object_signing_alg_values_supported"):
            v = doc.get(k)
            if isinstance(v, list):
                info["algs"][k.replace("_signing_alg_values_supported", "")] = [str(x)[:32] for x in v][:32]
        info["issuer"] = str(doc.get("issuer", ""))[:200]
        jwks_uri = doc.get("jwks_uri")
        if isinstance(jwks_uri, str) and jwks_uri.startswith("https://"):
            keys = json.loads(http_get(jwks_uri)).get("keys", [])
            for k in keys[:50] if isinstance(keys, list) else []:
                if isinstance(k, dict):
                    kty = str(k.get("kty"))[:8]
                    bits = (int.from_bytes(_b64u(k["n"]), "big").bit_length()
                            if kty == "RSA" and isinstance(k.get("n"), str) else None)
                    info["jwks"].append({"kty": kty, "alg": str(k.get("alg", ""))[:24], "use": str(k.get("use", ""))[:12],
                                         "crv": str(k.get("crv", ""))[:12], "bits": bits})
        else:
            info["jwks_error"] = "no https jwks_uri in the discovery document"
    except (OSError, ValueError, KeyError, TypeError) as ex:
        info["error"] = f"OIDC fetch failed ({type(ex).__name__}: {str(ex)[:80]})"
    return info


XMLDSIG = "{http://www.w3.org/2000/09/xmldsig#}"
SAML_MD = "{urn:oasis:names:tc:SAML:2.0:metadata}"


def scan_saml(target: str) -> Dict[str, Any]:
    """target: host/path of a SAML metadata document served over https."""
    h, path = _split_host_path(target)
    info: Dict[str, Any] = {"host": target, "port": 443, "sni": h, "protocol": "saml", "address": None, "error": None,
                            "tls_version": "SAML", "tls13_supported": None, "cipher": None, "group": None,
                            "cert": {}, "chain": [], "probes": {}, "saml_certs": [], "sig_methods": [], "digest_methods": [],
                            "openssl_version": get_openssl_version(), "openssl_has_mlkem": openssl_has_mlkem(),
                            "has_cryptography": HAS_CRYPTO}
    try:
        raw = http_get(f"https://{h}{path}")
        head = raw[:4096].upper()
        if b"<!DOCTYPE" in head or b"<!ENTITY" in raw.upper():
            raise ValueError("metadata uses a DTD or entities, refusing to parse")
        root = ET.fromstring(raw)
        info["entity_id"] = str(root.get("entityID", ""))[:200]
        for kd in root.iter(SAML_MD + "KeyDescriptor"):
            use = kd.get("use") or "signing and encryption"
            for c in kd.iter(XMLDSIG + "X509Certificate"):
                b64 = re.sub(r"\s+", "", c.text or "")
                if not b64 or len(info["saml_certs"]) >= 20:
                    continue
                pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + \
                      "\n-----END CERTIFICATE-----"
                info["saml_certs"].append({"use": use, **parse_cert(pem)})
        info["sig_methods"] = sorted({m.get("Algorithm", "")[-40:] for m in root.iter(XMLDSIG + "SignatureMethod")})[:8]
        info["digest_methods"] = sorted({m.get("Algorithm", "")[-40:] for m in root.iter(XMLDSIG + "DigestMethod")})[:8]
        if not info["saml_certs"]:
            info["error"] = "No X509 certificates found in the SAML metadata"
    except (OSError, ValueError, ET.ParseError) as ex:
        info["error"] = f"SAML metadata fetch failed ({type(ex).__name__}: {str(ex)[:80]})"
    return info


# ---------------------------------------------------------------- DNS, DNSSEC and email crypto

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "s1", "s2", "k1", "k2", "k3", "mail", "dkim", "smtp",
                  "mandrill", "mxvault", "cm", "zendesk1", "zendesk2", "everlytickey1"]
DNSSEC_ALGS = {5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512", 13: "ECDSAP256SHA256",
               14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"}


def _der_item(buf: bytes, pos: int) -> Tuple[int, int, int]:
    tag, ln = buf[pos], buf[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    return tag, pos, ln


def rsa_bits_from_spki(der: bytes) -> Optional[int]:
    """Modulus size from a SubjectPublicKeyInfo, without third-party libraries."""
    try:
        _, pos, _ = _der_item(der, 0)
        _, p, ln = _der_item(der, pos)  # AlgorithmIdentifier
        _, p, ln = _der_item(der, p + ln)  # BIT STRING
        inner = der[p + 1:p + ln]
        _, q, _ = _der_item(inner, 0)
        _, q, n_len = _der_item(inner, q)
        return int.from_bytes(inner[q:q + n_len], "big").bit_length()
    except (IndexError, ValueError):
        return None


def parse_dkim_record(txt: str) -> Dict[str, Any]:
    tags = {}
    for part in txt.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip()] = v.strip()
    p = re.sub(r"\s+", "", tags.get("p", ""))
    if not p:
        return {"type": "revoked", "bits": None}
    kt = tags.get("k", "rsa").lower()
    if kt == "ed25519":
        return {"type": "ed25519", "bits": 256}
    try:
        der = base64.b64decode(p + "=" * (-len(p) % 4))
    except ValueError:
        return {"type": kt, "bits": None}
    return {"type": kt, "bits": rsa_bits_from_spki(der)}


def scan_domain(domain: str) -> Dict[str, Any]:
    """DNSSEC, MX, MTA-STS, TLS-RPT, DANE, DKIM and CAA for one domain, from public DNS (DoH) and the MTA-STS policy URL."""
    info: Dict[str, Any] = {"host": domain, "port": 0, "sni": domain, "protocol": "dns", "address": None, "error": None,
                            "tls_version": "DNS", "tls13_supported": None, "cipher": None, "group": None,
                            "cert": {}, "chain": [], "probes": {}, "openssl_version": get_openssl_version(),
                            "openssl_has_mlkem": openssl_has_mlkem(), "has_cryptography": HAS_CRYPTO}
    jobs = {"dnskey": (domain, "DNSKEY"), "ds": (domain, "DS"), "mx": (domain, "MX"), "txt": (domain, "TXT"),
            "dmarc": (f"_dmarc.{domain}", "TXT"), "sts": (f"_mta-sts.{domain}", "TXT"),
            "rpt": (f"_smtp._tls.{domain}", "TXT"), "caa": (domain, "CAA"), "a": (domain, "A")}
    jobs.update({f"dkim:{s}": (f"{s}._domainkey.{domain}", "TXT") for s in DKIM_SELECTORS})
    with ThreadPoolExecutor(max_workers=8) as ex:
        out = dict(zip(jobs, ex.map(lambda n: dns_records(*jobs[n]), jobs)))
    if not any(recs for recs, _ in out.values()):
        info["error"] = "No DNS answers (check the domain name and that DoH is reachable, see --doh)"
        return info
    algs = sorted({int(r.split()[2]) for r in out["dnskey"][0] if len(r.split()) > 2 and r.split()[2].isdigit()})
    info["dnssec"] = {"signed": bool(out["dnskey"][0]), "ds": bool(out["ds"][0]), "validated": out["dnskey"][1] or out["a"][1],
                      "algorithms": algs}
    info["mx"] = sorted({r.split()[-1].rstrip(".").lower() for r in out["mx"][0] if len(r.split()) == 2})[:10]
    info["spf"] = any(r.lower().startswith("v=spf1") for r in out["txt"][0])
    dm = [r for r in out["dmarc"][0] if r.upper().startswith("V=DMARC1")]
    pol = re.search(r"\bp=(\w+)", dm[0], re.I) if dm else None
    info["dmarc"] = pol.group(1).lower() if pol else ("present" if dm else None)
    info["caa"] = out["caa"][0][:6]
    info["tls_rpt"] = any(r.startswith("v=TLSRPTv1") for r in out["rpt"][0])
    info["mta_sts"] = {"txt": any(r.startswith("v=STSv1") for r in out["sts"][0]), "mode": None, "mx": [], "error": None}
    if info["mta_sts"]["txt"]:
        try:
            pol_txt = http_get(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", timeout=8).decode("utf-8", "replace")
            kv = [ln.split(":", 1) for ln in pol_txt.splitlines() if ":" in ln]
            info["mta_sts"]["mode"] = next((v.strip().lower() for k, v in kv if k.strip().lower() == "mode"), None)
            info["mta_sts"]["mx"] = [v.strip() for k, v in kv if k.strip().lower() == "mx"][:10]
        except (OSError, ValueError) as ex:
            info["mta_sts"]["error"] = f"policy fetch failed ({type(ex).__name__})"
    with ThreadPoolExecutor(max_workers=5) as ex:
        tlsa = list(ex.map(lambda m: dns_records(f"_25._tcp.{m}", "TLSA")[0], info["mx"][:5]))
    info["dane"] = {m: t[:2] for m, t in zip(info["mx"][:5], tlsa)}
    info["dkim"] = []
    for s in DKIM_SELECTORS:
        for rec in out[f"dkim:{s}"][0]:
            if "p=" in rec:
                info["dkim"].append({"selector": s, **parse_dkim_record(rec)})
                break
    return info


# ---------------------------------------------------------------- discovery and expansion

def discover(domain: str, limit: int = 100) -> List[str]:
    """Certificate Transparency (crt.sh) names for a domain that still resolve, plus its MX hosts as smtp:// targets."""
    names: List[str] = []
    try:
        rows = json.loads(http_get("https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"}),
                                   timeout=40))
        seen = set()
        for row in rows if isinstance(rows, list) else []:
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lower().lstrip("*.")
                if re.fullmatch(r"[a-z0-9.-]+", n) and (n == domain or n.endswith("." + domain)):
                    seen.add(n)
        names = sorted(seen)[:limit * 3]
    except (OSError, ValueError) as ex:
        log(f"warning: CT discovery for {domain} failed ({type(ex).__name__}); continuing with DNS data only")

    def resolves(n: str) -> bool:
        try:
            return bool(socket.getaddrinfo(n, 443, type=socket.SOCK_STREAM))
        except OSError:
            return False

    with ThreadPoolExecutor(max_workers=16) as ex:
        live = [n for n, ok in zip(names, ex.map(resolves, names)) if ok][:limit]
    mx = sorted({r.split()[-1].rstrip(".").lower() for r in dns_records(domain, "MX")[0] if len(r.split()) == 2})[:10]
    return live + [f"smtp://{m}" for m in mx] + [f"dns://{domain}"]


def resolve_addresses(host: str, port: int, cap: int = 16) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({i[4][0] for i in infos})[:cap]


def scan_target(proto: str, host: str, port: int, sni: Optional[str] = None,
                address: Optional[str] = None) -> Dict[str, Any]:
    if proto == "ssh":
        return scan_ssh(host, port, address)
    if proto == "ike":
        return scan_ike(host, port, address)
    if proto == "oidc":
        return scan_oidc(host)
    if proto == "saml":
        return scan_saml(host)
    if proto == "dns":
        return scan_domain(host)
    return scan_host(host, port, sni, starttls=proto if proto in STARTTLS_PROTOCOLS else None, address=address)


NSA_RELEASE_URL = ("https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/"
                   "Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/")
PRIORITY_LABEL = {1: "P1 Fix now", 2: "P2 Next", 3: "P3 Plan PQ transition"}
STATUS_ORDER = {"FAIL": 0, "WARN": 1, "INFO": 2, "PASS": 3}


def groups_tested(info: Dict[str, Any]) -> List[str]:
    return [k[len("negotiates_"):] for k in info.get("probes", {}) if k.startswith("negotiates_")]


def _cn(c: Dict[str, Any]) -> str:
    m = re.search(r"CN=([^,/]+)", c.get("subject") or "")
    return (m.group(1) if m else (c.get("subject") or "?"))[:60]


def key_label(c: Dict[str, Any]) -> str:
    a, b = str(c.get("public_key_algorithm") or "unknown"), c.get("public_key_bits") or 0
    if "RSA" in a.upper():
        return f"RSA-{b}"
    if a.upper() == "EC":
        return f"EC {c.get('curve') or ''} {b} bit".replace("  ", " ")
    return a


def is_pq_key(c: Dict[str, Any]) -> bool:
    a = str(c.get("public_key_algorithm") or "").upper()
    return any(x in a for x in ("ML-DSA", "MLDSA", "DILITHIUM"))


def key_below_interim(c: Dict[str, Any]) -> bool:
    a, b = str(c.get("public_key_algorithm") or "").upper(), c.get("public_key_bits") or 0
    return ("RSA" in a and b < 3072) or (a == "EC" and b < 384)


ATTEST_FIELDS = {
    "firmware_signature_algorithm": str,
    "hardware_root_of_trust": str,
    "acquisition_requires_cnsa2": bool,
    "vendor_pqc_readiness_verified": bool,
    "validated_product": bool,
    "equipment_plan": str,
    "crypto_agility_headroom": bool,
    "tracked_and_reported": bool,
    "data_secrecy_years": int,
    "criticality": str,
    "owner": str,
    "notes": str,
}
ATTEST_CHOICES = {
    "hardware_root_of_trust": {"quantum-resistant", "classical", "none", "unknown"},
    "equipment_plan": {"planned", "not_needed", "none"},
    "criticality": {"low", "medium", "high", "critical"},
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
        "data_secrecy_years": "how many years the data on this endpoint must stay secret. 10 or more makes the HNDL exposure High",
        "criticality": "low | medium | high | critical",
        "assets": "Things a scan cannot see. type: pki | code_signing | email_signing | ipsec | data_at_rest | ssh | other. "
                  "algorithm, key_exchange, encryption, key_protection and notes are optional.",
        "note": "Everything here is declared by you. The report marks it as attestation, not verified.",
    },
    "defaults": {k: None for k in ATTEST_FIELDS if k not in ("owner", "notes")},
    "hosts": {"example.com:443": {"owner": "network team", "firmware_signature_algorithm": "LMS"}},
    "assets": [
        {"name": "Internal root CA", "type": "pki", "algorithm": "RSA-4096", "key_protection": "HSM"},
        {"name": "Release signing", "type": "code_signing", "algorithm": "LMS"},
        {"name": "Site-to-site VPN", "type": "ipsec", "key_exchange": "ECDH P-384", "encryption": "AES-256-GCM"},
        {"name": "Backup encryption", "type": "data_at_rest", "encryption": "AES-256-GCM"},
    ],
}


def load_attestation(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict):
        raise ValueError("attestation file must be a JSON object")
    if not any(k in doc for k in ("defaults", "hosts", "assets")):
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
            if not isinstance(v, ATTEST_FIELDS[k]) or (ATTEST_FIELDS[k] is int and isinstance(v, bool)):
                raise ValueError(f"{scope}.{k}: expected {ATTEST_FIELDS[k].__name__}")
            if k in ATTEST_CHOICES and v.strip().lower() not in ATTEST_CHOICES[k]:
                raise ValueError(f"{scope}.{k}: must be one of {sorted(ATTEST_CHOICES[k])}")
    assets = doc.get("assets") or []
    if not isinstance(assets, list):
        raise ValueError("assets: expected a list")
    for i, a in enumerate(assets):
        if not isinstance(a, dict) or not isinstance(a.get("name"), str) or not a["name"].strip():
            raise ValueError(f"assets[{i}]: needs a name")
        if a.get("type") not in ASSET_TYPES:
            raise ValueError(f"assets[{i}].type: must be one of {list(ASSET_TYPES)}")
        for k, v in a.items():
            if k in ASSET_FIELDS and v is not None and not isinstance(v, str):
                raise ValueError(f"assets[{i}].{k}: expected string")
            if k not in ASSET_FIELDS and not k.startswith("_"):
                log(f"warning: unknown asset field assets[{i}].{k} ignored")
    return doc


def attest_for(doc: Optional[Dict[str, Any]], host: str, port: int, proto: str = "tls") -> Dict[str, Any]:
    if not doc:
        return {}
    hosts = doc.get("hosts") or {}
    specific = (hosts.get(f"{proto}://{host}:{port}") or hosts.get(f"{host}:{port}") or hosts.get(host) or {})
    merged: Dict[str, Any] = {}
    for block in (doc.get("defaults") or {}, specific):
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
                      hard_gap: bool, attest: Dict[str, Any], lifetime_days: Optional[int],
                      surface: str = "TLS terminator") -> List[Dict[str, Any]]:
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
           else "Scan-visible dependencies only: firmware signing and root of trust need an attestation file. ")
        + "--inventory-csv exports the inventory.")

    # firmware and hardware roots of trust: attestation only
    alg, rot = a.get("firmware_signature_algorithm"), a.get("hardware_root_of_trust")
    if not alg and not rot:
        add("Firmware signatures and hardware roots of trust", "Verify", "Not provided",
            "Not visible from the network. Supply firmware signing and root-of-trust details with --attest.",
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
        add(name, "Met", "Scan", f"{surface} already offers ML-KEM-1024")
    elif plan == "planned":
        add(name, "Met", "Scan + attestation", f"Transition plan attested. The {surface} does not offer ML-KEM-1024 yet.")
    elif plan == "none":
        add(name, "Gap", "Scan + attestation", f"No transition plan attested and the {surface} lacks ML-KEM-1024.",
            "Build a transition plan, including hardware replacement where needed", 2)
    elif plan == "not_needed":
        add(name, "Verify", "Scan + attestation",
            "Attested that no replacement is needed, but the endpoint lacks ML-KEM-1024. Confirm a software upgrade path exists.",
            f"Confirm the {surface} can be upgraded to ML-KEM-1024 and ML-DSA", 3)
    elif hard_gap:
        add(name, "Gap", "Scan", f"The {surface} cannot meet even interim CNSA requirements: plan upgrade or replacement.",
            "Build a transition plan, including hardware replacement where needed", 2)
    else:
        add(name, "Verify", "Scan",
            f"Confirm whether this {surface} (load balancer, gateway, appliance) can take a PQ upgrade or needs replacement.",
            f"Confirm whether the {surface} can be upgraded or must be replaced", 3)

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
            "Headroom attested" + (" and a PQ hybrid negotiation works." if has_hybrid else ".") + life)
    elif has_hybrid:
        add(name, "Verify", "Scan", "Negotiates a PQ hybrid, so the platform takes PQ algorithms. Confirm capacity for pure ML-KEM-1024 and ML-DSA." + life, fix, 3)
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
                "exposure": None, "findings": [info["error"]], "risks": ["Unable to assess"],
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

    if info.get("tls13_supported"):
        legacy = {v: probes.get("accepts_" + v.replace(".", "_")) for v in LEGACY_TLS}
        old_acc = [v for v, ok in legacy.items() if ok]
        if old_acc:
            very_old = [v for v in old_acc if v != "TLSv1.2"]
            chk("legacy_tls", "TLS 1.2 or earlier accepted", "FAIL", "Server also accepts " + ", ".join(old_acc),
                "TLS 1.3 only", "Disable " + ", ".join(old_acc) + " on the TLS terminator",
                "Older protocol versions allow a downgrade away from TLS 1.3 and are outside CNSA 2.0",
                1 if very_old else 2, 25 if very_old else 15)
        elif all(v is None for v in legacy.values()):
            chk("legacy_tls", "TLS 1.2 or earlier accepted", "INFO", "Not tested", "TLS 1.3 only")
        else:
            tested = [v for v, ok in legacy.items() if ok is False]
            chk("legacy_tls", "TLS 1.2 or earlier accepted", "PASS", ", ".join(tested) + " rejected", "TLS 1.3 only")
        if any(v is None for v in legacy.values()):
            notes.append("Some legacy TLS versions could not be offered by the local client and were not tested")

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
                "Replace the certificate with RSA-3072+ or ECDSA P-384 now, ML-DSA-87 as the target",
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
    elif "ED25519" in alg or "ED448" in alg:
        chk("cert_key", "Certificate key", "FAIL", cert.get("public_key_algorithm"), "ML-DSA-87 (RSA-3072+/P-384 interim)",
            "Reissue with ECDSA P-384 or RSA-3072+ (EdDSA is not a CNSA algorithm)",
            "EdDSA is not on the CNSA list and is quantum-vulnerable", 2, 25)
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
    chain = info.get("chain") or []
    chain_pq = False
    if len(chain) > 1:
        inter = chain[1:]
        chain_pq = all(is_pq_key(c) for c in inter)
        desc = "; ".join(f"{_cn(c)}: {key_label(c)}, {c.get('signature_hash') or 'sig unknown'}" for c in inter)
        weak = [c for c in inter if key_below_interim(c) or (c.get("signature_hash") or "") in ("sha1", "sha256", "md5")]
        if chain_pq:
            chk("cert_chain", "Certificate chain", "PASS", desc, "ML-DSA-87 chain")
        else:
            chk("cert_chain", "Certificate chain", "WARN",
                desc + (" (includes keys or hashes below the CNSA interim minimum)" if weak else ""),
                "ML-DSA-87 chain (RSA-3072+/P-384 interim)",
                "Ask your CA for a post-quantum chain, or use a private CA you control for NSS endpoints",
                "Chain signatures are quantum-vulnerable and the issuing CA controls the migration timeline", 3)
    elif chain:
        chk("cert_chain", "Certificate chain", "INFO", "Server sent only the leaf certificate", "ML-DSA-87 chain",
            "", "", 0)
    notes.append("The root CA is not sent by servers and is not evaluated. Declare it as an asset (type pki) in the attestation file")

    # --- Key establishment
    group = (info.get("group") or "").upper()
    weak_default = ("X25519" in group and "MLKEM" not in group) or any(x in group for x in ["SECP256R1", "P-256", "PRIME256V1"])
    accepted = [g for g in groups_tested(info) if probes.get(f"negotiates_{g}")]
    accepted_pq = [g for g in PQ_OK if probes.get(f"negotiates_{g}")]
    accepted_hybrid = [g for g in HYBRID_GROUPS if probes.get(f"negotiates_{g}")]
    has_pq = bool(accepted_pq) or group == "MLKEM1024"
    has_hybrid = bool(accepted_hybrid) or ("MLKEM" in group and not has_pq)
    has_strong_classical = acc("secp384r1", "secp521r1") or any(x in group for x in ["P-384", "SECP384", "P-521", "SECP521"])

    if has_pq:
        chk("kex", "Key exchange", "PASS", f"Pure ML-KEM-1024 accepted ({', '.join(accepted_pq) or info.get('group')})",
            "ML-KEM-1024")
        if accepted_hybrid:
            chk("hybrid", "Hybrid groups also accepted", "INFO", ", ".join(accepted_hybrid),
                "Pure ML-KEM-1024 must be selected when offered")
    elif has_hybrid:
        hy = ", ".join(accepted_hybrid) or str(info.get("group"))
        chk("kex", "Key exchange", "WARN", f"PQ hybrid offered ({hy}), no pure ML-KEM-1024",
            "ML-KEM-1024 (pure)", "Enable the MLKEM1024 group and prefer it",
            "Hybrids protect against harvest-now-decrypt-later but are not the CNSA 2.0 parameter set", 3)
    elif has_strong_classical:
        cl = [g for g in accepted if g in ("secp384r1", "secp521r1")] or [info.get("group")]
        chk("kex", "Key exchange", "WARN", f"Classical only ({', '.join(str(c) for c in cl)}), no ML-KEM-1024",
            "ML-KEM-1024 (P-384/P-521 interim)", "Enable ML-KEM-1024 on the TLS terminator",
            "Classical key exchange: harvest-now-decrypt-later (HNDL) exposure", 3)
    elif weak_default or acc("x25519", "secp256r1"):
        chk("kex", "Key exchange", "FAIL", f"{info.get('group') or 'X25519/P-256'}, no P-384/P-521 accepted",
            "ML-KEM-1024 (P-384/P-521 interim)", "Prefer P-384/P-521 and add ML-KEM-1024",
            "X25519 and P-256 are not CNSA groups and are quantum-vulnerable", 1, 30)
    else:
        chk("kex", "Key exchange", "INFO", f"Group: {info.get('group') or 'not reported'}", "ML-KEM-1024")
    if not has_pq and has_strong_classical and weak_default:
        chk("default_group", "Server group preference", "FAIL",
            f"Server selects {info.get('group')} by default although P-384 is accepted",
            "Must not select X25519 or P-256 by default",
            "Remove X25519/P-256 or put P-384/P-521 first in the group preference",
            "Default handshake uses a non-CNSA group", 2, 10)

    if not info["openssl_has_mlkem"]:
        chk("mlkem_probe", "ML-KEM probe", "INFO", "Skipped: local OpenSSL lacks ML-KEM (need 3.5 or later)", "n/a",
            "Rescan from a host with OpenSSL 3.5+ to verify PQ posture")
        notes.append("PQ posture is unverified because ML-KEM probes were skipped")
    if any(probes.get(f"negotiates_{g}") is None for g in groups_tested(info)):
        notes.append("Some groups could not be offered by the local client and were not tested")

    # --- Stage 1: inventory of quantum-vulnerable dependencies seen on this endpoint
    sig_alg = cert.get("signature_algorithm") or sig_hash or "unknown"
    group_label = ", ".join(accepted) if accepted else (info.get("group") or "not reported")
    inventory = [
        {"name": "Key exchange", "detail": f"Default {info.get('group') or 'n/a'}; accepted: {group_label}",
         "state": "resistant" if has_pq else "hybrid" if has_hybrid else "vulnerable"},
        {"name": "Certificate key", "detail": key_label(cert), "state": "resistant" if cert_pq else "vulnerable"},
        {"name": "Certificate signature", "detail": str(sig_alg), "state": "resistant" if cert_pq else "vulnerable"},
        {"name": "Bulk cipher", "detail": info.get("cipher") or "n/a",
         "state": "resistant" if "AES_256" in cipher else "below_cnsa"},
    ]
    if len(chain) > 1:
        inventory.insert(3, {"name": "Certificate chain", "detail": "; ".join(f"{_cn(c)} {key_label(c)}" for c in chain[1:]),
                             "state": "resistant" if chain_pq else "vulnerable"})
    inventory += attest_inventory(attest)
    hard_gap = any(c["id"] in ("tls_version", "cert_key") and c["status"] == "FAIL" for c in checks)
    return _finalize(checks=checks, score=score, inventory=inventory, notes=notes, has_pq=has_pq, has_hybrid=has_hybrid,
                     hard_gap=hard_gap, attest=attest, lifetime_days=lifetime_days, surface="TLS terminator",
                     info=info)


def attest_inventory(attest: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    if attest.get("firmware_signature_algorithm"):
        fc = classify_firmware(attest["firmware_signature_algorithm"])
        rows.append({"name": "Firmware signing", "detail": attest["firmware_signature_algorithm"],
                     "state": {"resistant": "resistant", "unknown": "unknown"}.get(fc, "vulnerable")})
    if attest.get("hardware_root_of_trust"):
        rc = classify_rot(attest["hardware_root_of_trust"])
        rows.append({"name": "Hardware root of trust", "detail": attest["hardware_root_of_trust"],
                     "state": {"resistant": "resistant", "unknown": "unknown"}.get(rc, "vulnerable")})
    return rows


def exposure_note(attest: Dict[str, Any], has_pq: bool, kem_surface: bool) -> Optional[str]:
    """HNDL exposure from the declared data lifetime. Needs data_secrecy_years in the attestation file."""
    yrs = attest.get("data_secrecy_years")
    if not isinstance(yrs, int) or isinstance(yrs, bool) or not kem_surface:
        return None
    if has_pq:
        return f"Data kept secret for {yrs} years is protected by pure ML-KEM-1024 on this endpoint"
    level = "High" if yrs >= 10 else "Moderate" if yrs >= 5 else "Low"
    return f"{level} HNDL exposure: traffic protected without pure ML-KEM-1024 must stay secret for {yrs} years"


def _finalize(*, checks: List[Dict[str, Any]], score: int, inventory: List[Dict[str, Any]], notes: List[str],
              has_pq: bool, has_hybrid: bool, hard_gap: bool, attest: Dict[str, Any], lifetime_days: Optional[int],
              surface: str, info: Dict[str, Any], kem_surface: bool = True) -> Dict[str, Any]:
    """Shared tail: level, NSA action mapping, flat lists. has_pq means the surface meets its post-quantum target."""
    if score >= 90 and has_pq:
        level = "CNSA 2.0 Strong"
    elif score >= 70 and not any(c["status"] == "FAIL" and c["priority"] == 1 for c in checks):
        level = "Interim Acceptable"  # a P1 failure blocks even the interim level
    elif score >= 45:
        level = "Needs Improvement"
    else:
        level = "Non-compliant"
    for i in inventory:
        i["vulnerable"] = i["state"] == "vulnerable"
    n_vuln = sum(1 for i in inventory if i["state"] not in ("resistant", "below_cnsa"))
    n_fail = sum(1 for c in checks if c["status"] == "FAIL")
    n_warn = sum(1 for c in checks if c["status"] == "WARN")
    nsa_actions = build_nsa_actions(level=level, n_fail=n_fail, n_warn=n_warn, n_vuln=n_vuln, has_pq=has_pq,
                                    has_hybrid=has_hybrid, hard_gap=hard_gap, attest=attest, lifetime_days=lifetime_days,
                                    surface=surface)
    findings = [f"{c['title']}: {c['observed']}" for c in checks]
    risks = [c["risk"] for c in checks if c["status"] in ("FAIL", "WARN") and c["risk"]]
    ordered = sorted((c for c in checks if c["status"] in ("FAIL", "WARN") and c["fix"]), key=lambda c: c["priority"])
    recommendations = list(dict.fromkeys(c["fix"] for c in ordered))
    if not has_pq and kem_surface:
        risks.append("HNDL risk remains until ML-KEM-1024 is used")
        recommendations.append("Target ML-KEM-1024 + ML-DSA-87 for full compliance")
    recommendations.append("New NSS acquisitions require CNSA 2.0 from 2027-01-01 (NSA CNSA 2.0 advisory)")
    expo = exposure_note(attest, has_pq, kem_surface)
    if expo:
        notes.append(expo)
    notes.append(f"OpenSSL: {info.get('openssl_version')} | ML-KEM: {info.get('openssl_has_mlkem')}")
    return {"score": max(0, min(100, score)), "level": level, "checks": checks, "inventory": inventory,
            "nsa_actions": nsa_actions, "attested": bool(attest), "exposure": expo, "findings": findings,
            "risks": risks, "recommendations": recommendations, "notes": notes}


# ---------------------------------------------------------------- SSH

SSH_HOSTKEY_OK = ("ssh-mldsa87", "ssh-mldsa-87")  # the draft profile spells it both ways
SSH_CIPHER_OK = ("aes256-gcm@openssh.com", "AEAD_AES_256_GCM")


def classify_ssh_kex(name: str) -> str:
    n = name.lower()
    if n.startswith(("ext-info-", "kex-strict-")):
        return "ignore"
    if n == "mlkem1024-sha384":
        return "pure"
    if any(x in n for x in ("mlkem", "kyber", "sntrup", "ntru", "frodo")):
        return "hybrid"
    if n in ("ecdh-sha2-nistp384", "ecdh-sha2-nistp521"):
        return "classical_strong"
    if "sha1" in n:
        return "legacy"
    return "classical"


def classify_ssh_hostkey(name: str) -> str:
    n = name.lower().replace("-cert-v01@openssh.com", "")
    if n in SSH_HOSTKEY_OK:
        return "pq"
    if n.startswith("ssh-mldsa") or n.startswith("ssh-falcon") or n.startswith("ssh-slh"):
        return "pq_other"
    if n in ("ssh-rsa", "ssh-dss"):
        return "legacy"
    if n == "ecdsa-sha2-nistp256":
        return "classical_weak"
    if n in ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
        return "classical_strong"
    return "classical"


def analyze_ssh(info: Dict[str, Any], attest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    attest = attest or {}
    if info.get("error"):
        return {"score": 0, "level": "Unknown", "checks": [], "inventory": [], "nsa_actions": [], "attested": bool(attest),
                "exposure": None, "findings": [info["error"]], "risks": ["Unable to assess"],
                "recommendations": ["Check connectivity"], "notes": []}
    score = 100
    checks: List[Dict[str, Any]] = []
    notes: List[str] = []

    def chk(cid, title, status, observed, requirement, fix="", risk="", prio=0, penalty=0):
        nonlocal score
        score -= penalty
        checks.append({"id": cid, "title": title, "status": status, "observed": observed,
                       "requirement": requirement, "fix": fix, "risk": risk, "priority": prio})

    kex = [k for k in info["kex"] if classify_ssh_kex(k) != "ignore"]
    kc = {k: classify_ssh_kex(k) for k in kex}
    pure = [k for k, c in kc.items() if c == "pure"]
    hybrid = [k for k, c in kc.items() if c == "hybrid"]
    strong = [k for k, c in kc.items() if c == "classical_strong"]
    legacy = [k for k, c in kc.items() if c == "legacy"]
    others = [k for k in kex if kc[k] != "pure"]
    first = kex[0] if kex else None

    ver = re.match(r"SSH-(\d+\.\d+)", info.get("banner") or "")
    if ver and ver.group(1) != "2.0":
        chk("ssh_version", "SSH protocol version", "FAIL", f"Banner announces SSH {ver.group(1)}", "SSH 2.0 only",
            "Disable SSH protocol 1 compatibility", "Protocol 1 is cryptographically broken", 1, 50)

    if pure:
        chk("kex", "Key exchange", "PASS", f"{pure[0]} offered", "mlkem1024-sha384 (pure ML-KEM-1024)")
    elif hybrid:
        chk("kex", "Key exchange", "WARN", f"PQ hybrid offered ({', '.join(hybrid)}), no mlkem1024-sha384",
            "mlkem1024-sha384 (the NSA SSH profile draft allows no hybrids)",
            "Enable mlkem1024-sha384 once your SSH implementation supports it",
            "Hybrids resist harvest-now-decrypt-later but are not the CNSA 2.0 parameter set", 3)
    elif strong:
        chk("kex", "Key exchange", "WARN", f"Classical only ({', '.join(strong)})", "mlkem1024-sha384 (P-384/P-521 interim)",
            "Enable a post-quantum key exchange (mlkem1024-sha384, or a hybrid as a stop-gap)",
            "Classical key exchange: harvest-now-decrypt-later exposure", 3)
    else:
        chk("kex", "Key exchange", "FAIL", ", ".join(kex[:4]) or "none offered", "mlkem1024-sha384 (P-384/P-521 interim)",
            "Offer ecdh-sha2-nistp384 now and mlkem1024-sha384 as the target",
            "No key exchange at or above the CNSA interim level", 1, 30)
    if pure and first not in pure:
        chk("kex_order", "Key exchange order", "FAIL", f"{first} is listed first, {pure[0]} is not",
            "mlkem1024-sha384 listed first", "Put mlkem1024-sha384 first in KexAlgorithms",
            "Clients choose the first mutually supported entry, so a weaker first entry wins", 2, 10)
    elif not pure and kex and kc.get(first) in ("classical", "legacy") and (hybrid or strong):
        chk("kex_order", "Key exchange order", "FAIL", f"{first} is listed first although stronger options exist",
            "Strongest offered algorithm listed first", "Reorder KexAlgorithms with the strongest entry first",
            "Weaker first entry is chosen by most clients", 2, 10)
    if pure and others:
        chk("kex_extra", "Other key exchanges offered", "WARN", ", ".join(others[:6]),
            "mlkem1024-sha384 only",
            "Remove classical and hybrid key exchanges once all clients support mlkem1024-sha384",
            "Fallback algorithms give an attacker a downgrade path", 3)
    if legacy:
        chk("kex_sha1", "SHA-1 key exchange", "FAIL", ", ".join(legacy), "SHA-384 or stronger",
            "Remove SHA-1 based key exchanges", "SHA-1 is below the CNSA hash minimum", 2, 10)

    hk = {k: classify_ssh_hostkey(k) for k in info["host_keys"]}
    hk_pq = [k for k, c in hk.items() if c == "pq"]
    hk_legacy = [k for k, c in hk.items() if c == "legacy"]
    if hk_pq:
        chk("host_key", "Host key", "PASS", f"{hk_pq[0]} offered", "ssh-mldsa87")
        if info["host_keys"] and info["host_keys"][0] not in hk_pq:
            chk("host_key_order", "Host key order", "FAIL", f"{info['host_keys'][0]} is listed first",
                "ssh-mldsa87 listed first", "Put ssh-mldsa87 first in HostKeyAlgorithms",
                "The first host key algorithm a client supports is used", 2, 10)
    elif hk_legacy:
        chk("host_key", "Host key", "FAIL", f"Weak host key algorithm offered ({', '.join(hk_legacy)})", "ssh-mldsa87",
            "Remove ssh-rsa (SHA-1) and ssh-dss host keys", "SHA-1 RSA and DSA host keys are below CNSA", 2, 10)
    elif hk:
        label = ", ".join(info["host_keys"][:4])
        chk("host_key", "Host key", "WARN", f"Classical only ({label})", "ssh-mldsa87 (P-384/P-521 interim)",
            "Plan an ML-DSA-87 host key when your SSH implementation supports it",
            "Classical host keys are quantum-vulnerable (Shor), acceptable only as interim", 3)
    notes.append("RSA host key size is not visible in the key exchange init, so it is not evaluated")

    ciphers = info["ciphers"]
    ok = [c for c in ciphers if c in SSH_CIPHER_OK]
    bad = [c for c in ciphers if c not in SSH_CIPHER_OK]
    if not ok:
        chk("cipher", "Ciphers", "FAIL", ", ".join(ciphers[:4]) or "none", "aes256-gcm@openssh.com",
            "Enable aes256-gcm@openssh.com", "No CNSA 2.0 cipher offered", 1, 35)
    elif bad:
        chk("cipher", "Ciphers", "FAIL", "Also offers " + ", ".join(bad[:6]), "aes256-gcm@openssh.com only",
            "Restrict Ciphers to aes256-gcm@openssh.com", "Ciphers outside AES-256-GCM are not CNSA 2.0", 2, 10)
        if ciphers[0] not in SSH_CIPHER_OK:
            chk("cipher_order", "Cipher order", "FAIL", f"{ciphers[0]} is listed first", "aes256-gcm@openssh.com first",
                "Put aes256-gcm@openssh.com first", "The first mutually supported cipher is used", 2, 10)
    else:
        chk("cipher", "Ciphers", "PASS", ", ".join(ciphers), "aes256-gcm@openssh.com only")

    macs = [m for m in info["macs"] if m not in ("none",)]
    weak_mac = [m for m in macs if any(x in m for x in ("sha1", "md5", "umac-64", "ripemd"))]
    if weak_mac:
        chk("mac", "MACs", "FAIL", ", ".join(weak_mac), "No MAC needed with AEAD ciphers",
            "Remove SHA-1, MD5 and 64-bit MACs", "Weak MACs are below the CNSA hash minimum", 2, 10)
    elif macs and not [c for c in ciphers if c not in SSH_CIPHER_OK]:
        chk("mac", "MACs", "INFO", f"{len(macs)} offered, unused with AEAD ciphers", "Empty MAC list in the NSA profile")
    elif macs:
        chk("mac", "MACs", "INFO", ", ".join(macs[:6]), "Empty MAC list in the NSA profile")
    notes.append(f"Banner: {info.get('banner')}")

    has_pq, has_hybrid = bool(pure), bool(hybrid)
    inventory = [
        {"name": "Key exchange", "detail": f"Default {info.get('group') or 'n/a'}; offered: {', '.join(kex[:6])}",
         "state": "resistant" if has_pq else "hybrid" if has_hybrid else "vulnerable"},
        {"name": "Certificate key", "detail": "Host key: " + (", ".join(info["host_keys"][:3]) or "n/a"),
         "state": "resistant" if hk_pq else "vulnerable"},
        {"name": "Bulk cipher", "detail": ", ".join(ciphers[:3]) or "n/a",
         "state": "resistant" if ok and not bad else "below_cnsa"},
    ] + attest_inventory(attest)
    hard_gap = any(c["id"] in ("kex", "ssh_version") and c["status"] == "FAIL" for c in checks)
    return _finalize(checks=checks, score=score, inventory=inventory, notes=notes, has_pq=has_pq, has_hybrid=has_hybrid,
                     hard_gap=hard_gap, attest=attest, lifetime_days=None, surface="SSH server", info=info)


def analyze_any(info: Dict[str, Any], attest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    proto = info.get("protocol") or "tls"
    fn = ANALYZERS.get(proto, analyze)
    return fn(info, attest)


ANALYZERS: Dict[str, Any] = {"ssh": analyze_ssh}


# ---------------------------------------------------------------- shared helpers for the non-TLS surfaces

class Checker:
    def __init__(self) -> None:
        self.score = 100
        self.checks: List[Dict[str, Any]] = []
        self.notes: List[str] = []

    def add(self, cid: str, title: str, status: str, observed: str, requirement: str, fix: str = "", risk: str = "",
            prio: int = 0, penalty: int = 0) -> None:
        self.score -= penalty
        self.checks.append({"id": cid, "title": title, "status": status, "observed": observed,
                            "requirement": requirement, "fix": fix, "risk": risk, "priority": prio})

    def has_fail(self, *ids: str) -> bool:
        return any(c["id"] in ids and c["status"] == "FAIL" for c in self.checks)


def _unreachable(info: Dict[str, Any], attest: Dict[str, Any]) -> Dict[str, Any]:
    return {"score": 0, "level": "Unknown", "checks": [], "inventory": [], "nsa_actions": [], "attested": bool(attest),
            "exposure": None, "findings": [info["error"]], "risks": ["Unable to assess"],
            "recommendations": ["Check connectivity"], "notes": []}


def rate_keys(ck: Checker, cid: str, title: str, keys: List[Tuple[str, str, Optional[int], Optional[str]]],
              fix_rsa: str, fix_ec: str, requirement: str = "ML-DSA-87 (RSA-3072+/P-384 interim)") -> bool:
    """Same rules as the TLS certificate check. keys: (label, kind, bits, curve), kind in rsa, ec, ed, pq, unknown.
    Returns True when every key is post-quantum."""
    if not keys:
        return False
    label = "; ".join(k[0] for k in keys)[:300]
    sized = lambda k: bool(k[2])  # noqa: E731
    low_rsa = [k for k in keys if k[1] == "rsa" and sized(k) and k[2] < 3072]
    low_ec = [k for k in keys if (k[1] == "ec" and sized(k) and k[2] < 384) or k[1] == "ed"]
    unknown = [k for k in keys if k[1] == "unknown" or (k[1] == "rsa" and not sized(k))]
    if all(k[1] == "pq" for k in keys):
        ck.add(cid, title, "PASS", label, requirement)
        return True
    if low_rsa:
        ck.add(cid, title, "FAIL", label, requirement, fix_rsa, "RSA below 3072 bits is not approved for CNSA", 1, 40)
    elif low_ec:
        ck.add(cid, title, "FAIL", label, requirement, fix_ec,
               "Curve or algorithm below the CNSA interim minimum (P-384)", 2, 25)
    elif len(unknown) == len(keys):
        ck.add(cid, title, "INFO", label + " (size not determined)", requirement)
    else:
        ck.add(cid, title, "WARN", label, requirement, "Plan ML-DSA-87 keys when the provider supports them",
               "Classical signature keys are quantum-vulnerable (Shor), acceptable only as interim", 3)
    return False


def _kind_of(c: Dict[str, Any]) -> str:
    a = str(c.get("public_key_algorithm") or "").upper()
    if is_pq_key(c):
        return "pq"
    if "RSA" in a:
        return "rsa"
    if a == "EC":
        return "ec"
    return "ed" if "ED" in a else "unknown"


# ---------------------------------------------------------------- IPsec

def analyze_ike(info: Dict[str, Any], attest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    attest = attest or {}
    if info.get("error"):
        return _unreachable(info, attest)
    ck, pr = Checker(), info["probes"]
    ml1024, ml768 = pr.get("addke_mlkem1024"), pr.get("addke_mlkem768")
    strong = [IKE_GROUPS[g][0] for g in (20, 21) if pr.get(f"dh{g}")]
    weak = [IKE_GROUPS[g][0] for g in (2, 14, 19, 31) if pr.get(f"dh{g}")]
    if ml1024:
        ck.add("kex", "Key exchange", "PASS", "ML-KEM-1024 accepted as an additional key exchange (RFC 9370)",
               "ML-KEM-1024 as additional key exchange")
    elif ml768:
        ck.add("kex", "Key exchange", "WARN", "ML-KEM-768 additional key exchange accepted, no ML-KEM-1024",
               "ML-KEM-1024 as additional key exchange", "Enable ML-KEM-1024 as an additional key exchange",
               "ML-KEM-768 is below the CNSA 2.0 requirement", 3)
    elif strong:
        ck.add("kex", "Key exchange", "WARN", f"Classical only ({', '.join(strong)}), no ML-KEM additional key exchange",
               "ML-KEM-1024 additional key exchange (P-384/P-521 interim)",
               "Enable ML-KEM-1024 as an additional key exchange (RFC 9370) on the gateway",
               "Classical IKE key exchange: harvest-now-decrypt-later exposure", 3)
    elif weak:
        ck.add("kex", "Key exchange", "FAIL", f"Only non-CNSA groups accepted ({', '.join(weak)})",
               "ML-KEM-1024 additional key exchange (P-384/P-521 interim)",
               "Offer DH group 20 (P-384) or 21 (P-521) now and add ML-KEM-1024", "No CNSA-grade IKE group accepted", 1, 30)
    else:
        ck.add("kex", "Key exchange", "INFO", "No proposal with AES-256-GCM was accepted",
               "ML-KEM-1024 additional key exchange")
    if weak and (strong or ml1024 or ml768):
        ck.add("ike_weak_groups", "Weak DH groups accepted", "FAIL", ", ".join(weak), "No groups below P-384",
               "Remove " + ", ".join(weak) + " from the IKE proposals", "Weaker groups give a downgrade path",
               1 if pr.get("dh2") else 2, 10)
    if pr.get("aes128gcm"):
        ck.add("ike_aes128", "AES-128 accepted", "FAIL", "AES-128-GCM proposal accepted", "AES-256-GCM only",
               "Restrict IKE and ESP proposals to AES-256-GCM", "AES-128 is below the CNSA 2.0 minimum", 2, 10)
    elif pr.get("aes128gcm") is False and any(pr.get(f"dh{g}") for g in IKE_GROUPS):
        ck.add("ike_aes128", "AES-128 accepted", "PASS", "AES-128-GCM proposal rejected", "AES-256-GCM only")
    if any(v is None for v in pr.values()):
        ck.notes.append("Some IKE probes got no usable answer and are not counted")
    ck.notes.append("IKE_SA_INIT proposals only: no SA is established and no credentials are used. The ML-KEM transform ids "
                    "follow RFC 9370 and the ML-KEM IKEv2 draft, confirm them against your gateway documentation")
    accepted = [IKE_GROUPS[g][0] for g in IKE_GROUPS if pr.get(f"dh{g}")]
    inv = [{"name": "Key exchange", "detail": "Groups accepted: " + (", ".join(accepted) or "none") +
            f"; ML-KEM-1024 additional key exchange: {'yes' if ml1024 else 'no' if ml1024 is False else 'no answer'}",
            "state": "resistant" if ml1024 else "hybrid" if ml768 else "vulnerable"},
           {"name": "Bulk cipher", "detail": "AES-256-GCM" + (" and AES-128-GCM" if pr.get("aes128gcm") else ""),
            "state": "below_cnsa" if pr.get("aes128gcm") else "resistant"}] + attest_inventory(attest)
    return _finalize(checks=ck.checks, score=ck.score, inventory=inv, notes=ck.notes, has_pq=bool(ml1024),
                     has_hybrid=bool(ml768), hard_gap=ck.has_fail("kex"), attest=attest, lifetime_days=None,
                     surface="IPsec gateway", info=info)


# ---------------------------------------------------------------- OIDC / JWKS

def classify_jose(alg: str) -> str:
    a = alg.upper()
    if a == "NONE":
        return "none"
    if a.startswith("HS"):
        return "mac"
    if a == "ML-DSA-87":
        return "pq"
    if a.startswith(("ML-DSA", "SLH-DSA", "FN-DSA")):
        return "pq_other"
    if a in ("RS256", "PS256", "ES256", "ES256K"):
        return "classical_weak"
    if a in ("RS384", "RS512", "PS384", "PS512", "ES384", "ES512", "EDDSA"):
        return "classical"
    return "unknown"


def analyze_oidc(info: Dict[str, Any], attest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    attest = attest or {}
    if info.get("error"):
        return _unreachable(info, attest)
    ck = Checker()
    algs = info.get("algs", {}).get("id_token", [])
    cls = {a: classify_jose(a) for a in algs}
    if "none" in cls.values():
        ck.add("oidc_none", "Unsigned ID tokens", "FAIL", "Issuer advertises alg none", "Signed tokens only",
               "Remove alg none from the supported ID token algorithms", "Tokens without a signature can be forged", 1, 30)
    if algs:
        pq = [a for a, c in cls.items() if c == "pq"]
        if pq:
            ck.add("oidc_algs", "ID token signing algorithms", "PASS", ", ".join(algs), "ML-DSA-87")
        else:
            ck.add("oidc_algs", "ID token signing algorithms", "WARN", ", ".join(algs),
                   "ML-DSA-87 (RSA-3072+/P-384 interim)",
                   "Plan ML-DSA-87 ID token signing when the IdP and relying parties support it",
                   "Classical token signatures are quantum-vulnerable (Shor)", 3)
    else:
        ck.add("oidc_algs", "ID token signing algorithms", "INFO", "Not advertised", "ML-DSA-87")
    keys = []
    for k in info.get("jwks", []):
        if k["kty"] == "RSA":
            keys.append((f"RSA-{k['bits'] or '?'}", "rsa", k["bits"], None))
        elif k["kty"] == "EC":
            bits = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256}.get(k["crv"], 0)
            keys.append((f"EC {k['crv']}", "ec", bits, k["crv"]))
        elif k["kty"] == "OKP":
            keys.append((f"{k['crv'] or 'OKP'}", "ed", 256, k["crv"]))
        elif k["kty"] in ("AKP", "ML-DSA") or k["alg"].upper().startswith("ML-DSA"):
            keys.append((k["alg"] or "ML-DSA", "pq", None, None))
        else:
            keys.append((k["kty"], "unknown", None, None))
    keys = list(dict.fromkeys(keys))
    all_pq = rate_keys(ck, "oidc_keys", "JWKS signing keys", keys,
                       "Publish RSA-3072+ or P-384 signing keys, then ML-DSA-87", "Publish P-384 or P-521 signing keys")
    if not keys:
        ck.add("oidc_keys", "JWKS signing keys", "INFO", info.get("jwks_error") or "No keys published", "ML-DSA-87")
    ck.notes.append(f"Issuer: {info.get('issuer')}. Public discovery document and JWKS only. The issuer's TLS endpoint "
                    "is scanned separately as a TLS target")
    inv = [{"name": "Token signature algorithms", "detail": ", ".join(algs) or "not advertised",
            "state": "resistant" if any(c == "pq" for c in cls.values()) and all_pq else "vulnerable"},
           {"name": "Signing keys (JWKS)", "detail": "; ".join(k[0] for k in keys) or "none",
            "state": "resistant" if all_pq else "vulnerable" if keys else "unknown"}] + attest_inventory(attest)
    return _finalize(checks=ck.checks, score=ck.score, inventory=inv, notes=ck.notes, has_pq=all_pq, has_hybrid=False,
                     hard_gap=ck.has_fail("oidc_keys"), attest=attest, lifetime_days=None, surface="identity provider",
                     info=info, kem_surface=False)


# ---------------------------------------------------------------- SAML metadata

def analyze_saml(info: Dict[str, Any], attest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    attest = attest or {}
    if info.get("error"):
        return _unreachable(info, attest)
    ck = Checker()
    certs = info["saml_certs"]
    keys = list(dict.fromkeys((f"{c['use']}: {key_label(c)}", _kind_of(c), c.get("public_key_bits"), c.get("curve"))
                              for c in certs))
    all_pq = rate_keys(ck, "saml_keys", "SAML certificates", keys,
                       "Reissue the SAML signing certificate with RSA-3072+ or P-384",
                       "Reissue the SAML signing certificate with P-384")
    old = [c for c in certs if (c.get("signature_hash") or "") in ("sha1", "md5")]
    sha1_methods = [m for m in info["sig_methods"] + info["digest_methods"] if "sha1" in m.lower()]
    if old or sha1_methods:
        ck.add("saml_sha1", "SHA-1 in SAML metadata", "FAIL", "SHA-1 used in a certificate signature or XML signature method",
               "SHA-384 or stronger", "Move SAML signing and digest methods to SHA-384 or stronger",
               "SHA-1 is below the CNSA hash minimum", 2, 10)
    elif certs:
        ck.add("saml_sha1", "SHA-1 in SAML metadata", "PASS", "No SHA-1 seen", "SHA-384 or stronger")
    life = None
    nb, na = _parse_dt(certs[0].get("not_before")), _parse_dt(certs[0].get("not_after"))
    if nb and na:
        try:
            life = (na - nb).days
            if na < datetime.now(na.tzinfo):
                ck.add("saml_expired", "SAML certificate expiry", "WARN", f"Expired {na.date()}", "Valid certificate",
                       "Rotate the expired SAML certificate", "Expired certificates break SSO and signal weak rotation", 2)
        except TypeError:
            life = None
    ck.notes.append(f"Entity: {info.get('entity_id')}. Signature methods: {', '.join(info['sig_methods']) or 'none listed'}")
    inv = [{"name": "Signing keys (SAML)", "detail": "; ".join(k[0] for k in keys) or "none",
            "state": "resistant" if all_pq else "vulnerable"}] + attest_inventory(attest)
    return _finalize(checks=ck.checks, score=ck.score, inventory=inv, notes=ck.notes, has_pq=all_pq, has_hybrid=False,
                     hard_gap=ck.has_fail("saml_keys"), attest=attest, lifetime_days=life, surface="identity provider",
                     info=info, kem_surface=False)


# ---------------------------------------------------------------- DNSSEC and email

def analyze_domain(info: Dict[str, Any], attest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    attest = attest or {}
    if info.get("error"):
        return _unreachable(info, attest)
    ck = Checker()
    ds = info["dnssec"]
    names = [f"{DNSSEC_ALGS.get(a, 'alg ' + str(a))} ({a})" for a in ds["algorithms"]]
    if not ds["signed"]:
        ck.add("dnssec", "DNSSEC", "INFO", "Zone is not signed", "Signed zone with ECDSAP384SHA384 (interim)",
               "Sign the zone (ECDSAP384SHA384). DANE and strong MTA-STS assurance depend on it", "", 3)
    elif any(a in (5, 7) for a in ds["algorithms"]):
        ck.add("dnssec", "DNSSEC", "FAIL", ", ".join(names), "SHA-384 or stronger signing algorithm",
               "Roll the DNSSEC keys to ECDSAP384SHA384 (14)", "SHA-1 based DNSSEC algorithms are below CNSA", 2, 10)
    elif 14 in ds["algorithms"]:
        ck.add("dnssec", "DNSSEC", "WARN", ", ".join(names), "Post-quantum DNSSEC (none standardized yet)",
               "Track post-quantum DNSSEC algorithms", "ECDSA P-384 is classical and quantum-vulnerable (interim only)", 3)
    else:
        ck.add("dnssec", "DNSSEC", "WARN", ", ".join(names), "ECDSAP384SHA384 (14) as interim",
               "Roll to ECDSAP384SHA384 (14) when your DNS provider supports it",
               "Classical DNSSEC algorithm below the CNSA interim curve, and quantum-vulnerable", 3)
    if info["mx"]:
        mode = info["mta_sts"]["mode"]
        if mode == "enforce":
            ck.add("mta_sts", "MTA-STS", "PASS", "Policy in enforce mode", "MTA-STS enforce")
        elif info["mta_sts"]["txt"]:
            ck.add("mta_sts", "MTA-STS", "WARN", f"Policy mode: {mode or info['mta_sts']['error'] or 'unreadable'}",
                   "MTA-STS enforce", "Move the MTA-STS policy to mode enforce",
                   "Without enforcement a TLS downgrade on inbound SMTP stays possible", 2, 5)
        else:
            ck.add("mta_sts", "MTA-STS", "WARN", "No MTA-STS policy", "MTA-STS enforce",
                   "Publish an MTA-STS policy and move it to enforce",
                   "Opportunistic SMTP TLS can be downgraded by an active attacker", 2, 5)
        dane = [m for m, t in info["dane"].items() if t]
        ck.add("dane", "DANE (TLSA) for MX", "PASS" if dane and ds["signed"] else "INFO",
               (f"TLSA published for {', '.join(dane)}" if dane else "No TLSA records for the MX hosts")
               + ("" if ds["signed"] or not dane else " (zone not signed, DANE is not usable)"),
               "Optional, pins the MX certificate through DNSSEC")
        ck.add("tls_rpt", "TLS-RPT", "PASS" if info["tls_rpt"] else "INFO",
               "Reporting enabled" if info["tls_rpt"] else "No TLS-RPT record", "Optional, shows TLS failures to senders")
        ck.notes.append("MX hosts: " + ", ".join(info["mx"]) + ". Each is scanned as an smtp:// target unless --no-follow-mx is set")
    keys = [(f"{d['selector']}: " + (f"RSA-{d['bits']}" if d["type"] == "rsa" and d["bits"] else d["type"]),
             "rsa" if d["type"] == "rsa" else "ed" if d["type"] == "ed25519" else "unknown", d["bits"], None)
            for d in info["dkim"] if d["type"] != "revoked"]
    all_pq = False
    if keys:
        rate_keys(ck, "dkim", "DKIM keys", keys, "Publish RSA-3072 DKIM keys (DKIM allows only RSA and Ed25519, so there is "
                  "no P-384 or post-quantum option yet)", "Publish RSA-3072 DKIM keys (Ed25519 is not a CNSA algorithm)")
    else:
        ck.add("dkim", "DKIM keys", "INFO", "No key found under the common selectors tried", "RSA-3072+ (interim)")
        ck.notes.append("DKIM selectors cannot be enumerated: only common ones were tried")
    ck.add("auth", "SPF and DMARC", "INFO", f"SPF: {'yes' if info['spf'] else 'no'}; DMARC: {info['dmarc'] or 'no'}",
           "Email authentication context, not a CNSA rule")
    if info["caa"]:
        ck.add("caa", "CAA", "INFO", "; ".join(info["caa"][:4]), "Restricts which CAs may issue certificates")
    inv: List[Dict[str, Any]] = []
    if ds["signed"]:
        inv.append({"name": "DNSSEC signing", "detail": ", ".join(names) or "signed", "state": "vulnerable"})
    if keys:
        inv.append({"name": "Email signing (DKIM)", "detail": "; ".join(k[0] for k in keys), "state": "vulnerable"})
    inv += attest_inventory(attest)
    return _finalize(checks=ck.checks, score=ck.score, inventory=inv, notes=ck.notes, has_pq=all_pq, has_hybrid=False,
                     hard_gap=False, attest=attest, lifetime_days=None, surface="DNS and mail service", info=info,
                     kem_surface=False)


ANALYZERS.update({"ike": analyze_ike, "oidc": analyze_oidc, "saml": analyze_saml, "dns": analyze_domain})


# ---------------------------------------------------------------- declared assets (attestation only)

ASSET_TYPES = ("pki", "code_signing", "email_signing", "ipsec", "data_at_rest", "ssh", "other")
ASSET_FIELDS = {"name": str, "type": str, "algorithm": str, "key_exchange": str, "encryption": str,
                "key_protection": str, "notes": str}
_RANK = {"resistant": 0, "unknown": 1, "interim": 2, "hybrid": 2, "below_cnsa": 3, "vulnerable": 4, "not_approved": 5}


def classify_signature(alg: str, allow_hash_based: bool = False) -> str:
    s = alg.strip().upper().replace("_", "-").replace(" ", "")
    if s.startswith(("HSS", "XMSS-MT", "XMSSMT")):
        return "not_approved"
    if s in ("ML-DSA-87", "MLDSA87"):
        return "resistant"
    if s.startswith(("ML-DSA", "MLDSA", "SLH-DSA", "SPHINCS", "DILITHIUM", "FALCON", "FN-DSA")):
        return "not_approved"
    if s.startswith(("LMS", "XMSS")):
        return "resistant" if allow_hash_based else "not_approved"  # CNSA 2.0 limits these to firmware and software signing
    m = re.search(r"RSA-?(\d{3,5})", s)
    if m:
        return "interim" if int(m.group(1)) >= 3072 else "vulnerable"
    if "RSA" in s:
        return "unknown"
    if re.search(r"P-?(384|521)|SECP(384|521)", s):
        return "interim"
    if any(x in s for x in ("ECDSA", "P-256", "ED25519", "ED448", "DSA")):
        return "vulnerable"
    return "unknown"


def classify_kex_name(alg: str) -> str:
    s = alg.strip().upper().replace("_", "-").replace(" ", "")
    if "MLKEM" in s or "ML-KEM" in s or "KYBER" in s:
        classical = any(x in s for x in ("X25519", "25519", "ECDH", "P-256", "P-384", "P-521", "SECP"))
        if "1024" in s:
            return "hybrid" if "25519" in s else "resistant"  # ECDH P-384 plus ML-KEM-1024 is the IPsec profile
        return "hybrid" if classical else "not_approved"
    if re.search(r"P-?(384|521)|SECP(384|521)", s):
        return "interim"
    if any(x in s for x in ("X25519", "P-256", "DH", "RSA")):
        return "vulnerable"
    return "unknown"


def classify_cipher_name(alg: str) -> str:
    s = alg.strip().upper().replace("_", "-").replace(" ", "")
    if "AES-256" in s or "AES256" in s:
        return "resistant"
    if any(x in s for x in ("AES", "3DES", "CHACHA", "DES")):
        return "below_cnsa"
    return "unknown"


ASSET_FIX = {
    "code_signing": ("Move code signing to LMS, XMSS or ML-DSA-87", 2),
    "ipsec": ("Enable ML-KEM-1024 as an additional key exchange (RFC 9370) with AES-256-GCM", 2),
    "ssh": ("Move SSH to mlkem1024-sha384, an ML-DSA-87 host key and aes256-gcm", 2),
    "pki": ("Plan an ML-DSA-87 CA hierarchy and shorten certificate lifetimes", 3),
    "email_signing": ("Use RSA-3072+ now and plan ML-DSA-87 signing for S/MIME and DKIM", 3),
    "data_at_rest": ("Use AES-256 for data at rest and plan ML-KEM-1024 for key wrapping", 3),
    "other": ("Move to CNSA 2.0 algorithms", 3),
}


def evaluate_asset(a: Dict[str, Any]) -> Dict[str, Any]:
    t = a["type"]
    parts: List[Tuple[str, str]] = []
    if a.get("algorithm"):
        parts.append((a["algorithm"], classify_signature(a["algorithm"], t == "code_signing")
                      if t in ("pki", "code_signing", "email_signing", "ssh", "other") else
                      classify_kex_name(a["algorithm"]) if t == "ipsec" else classify_cipher_name(a["algorithm"])))
    if a.get("key_exchange"):
        parts.append((a["key_exchange"], classify_kex_name(a["key_exchange"])))
    if a.get("encryption"):
        parts.append((a["encryption"], classify_cipher_name(a["encryption"])))
    worst = max((c for _, c in parts), key=lambda c: _RANK[c]) if parts else "unknown"
    detail = "; ".join(f"{x} ({c.replace('_', ' ')})" for x, c in parts) or "no algorithm stated"
    if a.get("key_protection"):
        detail += f"; key protection: {a['key_protection']}"
    status = "Met" if worst == "resistant" else "Gap" if worst in ("vulnerable", "not_approved", "below_cnsa") else "Verify"
    fix, prio = ASSET_FIX[t]
    if t == "data_at_rest" and worst == "below_cnsa":
        prio = 2
    state = {"resistant": "resistant", "hybrid": "hybrid", "unknown": "unknown", "below_cnsa": "below_cnsa"}.get(worst, "vulnerable")
    return {"name": a["name"], "type": t, "detail": detail, "state": state, "status": status, "evidence": "Attestation",
            "fix": fix if status != "Met" else "", "priority": prio, "vulnerable": state == "vulnerable"}


def evaluate_assets(doc: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [evaluate_asset(a) for a in (doc or {}).get("assets", [])]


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
.sum ul { margin:6px 0 10px; padding-left:20px; } .sum li { margin:4px 0; }
.note { color:var(--mut); font-size:0.88em; margin:8px 0 0; }
a { color:var(--info); }
@media print { :root { --bg:#fff; --card:#fff; --line:#cbd5e1; --txt:#0f172a; --mut:#475569;
  --pass:#15803d; --warn:#a16207; --fail:#b91c1c; --info:#0369a1; } th { background:#f1f5f9; } }
"""


STATUS_BADGE = {"Met": "PASS", "Gap": "FAIL", "Verify": "WARN", "Recorded": "INFO"}

NSA_COVERAGE = [
    ("Prioritize CNSA 2.0", "Real check, scored per endpoint against CNSA 2.0 parameters.", "Scan"),
    ("Inventory quantum-vulnerable dependencies",
     "Partial. Key exchange, keys and signatures come from the scan for TLS, STARTTLS, SSH, IPsec, identity providers and DNS. "
     "Firmware signing, hardware roots of trust and other assets (PKI, code signing, data at rest) come from the attestation "
     "file. --inventory-csv exports the inventory.",
     "Scan, partial"),
    ("Firmware signatures and hardware roots of trust",
     "Not visible from the network. Evaluated only from the attestation file (declared by you, not verified).",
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


# ---------------------------------------------------------------- run-level helpers: expansion, consistency, baseline, CBOM

LEVEL_RANK = {"CNSA 2.0 Strong": 0, "Interim Acceptable": 1, "Needs Improvement": 2, "Non-compliant": 3, "Unknown": 4}
REQUIRE_LEVEL = {"strong": 0, "interim": 1, "needs-improvement": 2}
Target = Tuple[str, str, int, Optional[str]]


def expand_targets(raw: List[str], default_port: int, all_ips: bool = False) -> List[Target]:
    out: List[Target] = []
    seen = set()

    def add(t: Target) -> None:
        if t not in seen:
            seen.add(t)
            out.append(t)

    for t in raw:
        proto, host, port = parse_target(t, default_port)
        addrs: List[str] = []
        if all_ips and proto not in ("oidc", "saml", "dns"):
            try:
                socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
            except OSError:
                addrs = resolve_addresses(host, port)
        if len(addrs) > 1:
            for a in addrs:
                add((proto, host, port, a))
        else:
            add((proto, host, port, None))
    return out


def consistency_findings(results: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Names that resolve to several addresses with different TLS or SSH behaviour (CDN edges, mixed fleets)."""
    groups: Dict[Tuple[str, str, int], List[Dict[str, Any]]] = {}
    for r in results:
        i = r["info"]
        if i.get("address"):
            groups.setdefault((i.get("protocol"), i["host"], i["port"]), []).append(r)
    out = []
    for (proto, host, port), rs in groups.items():
        sig = {(r["analysis"]["level"], r["info"].get("tls_version"), r["info"].get("group")) for r in rs}
        if len(sig) > 1:
            lv = sorted({r["analysis"]["level"] for r in rs}, key=lambda x: LEVEL_RANK.get(x, 9))
            out.append({"endpoint": f"{'' if proto == 'tls' else proto + '://'}{host}:{port}", "addresses": str(len(rs)),
                        "detail": "Addresses behind one name behave differently: " + ", ".join(lv) +
                                  ". Clients get whichever address DNS returns, so the weakest one sets the real posture."})
    return out


def load_baseline(path: str) -> Dict[str, Dict[str, Any]]:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    rows = doc.get("results") if isinstance(doc, dict) else doc
    if not isinstance(rows, list):
        raise ValueError("baseline must be a JSON report produced by --json")
    out = {}
    for r in rows:
        try:
            a = r["analysis"]
            out[endpoint_name(r["info"])] = {"score": a["score"], "level": a["level"],
                                             "fails": sorted(c["id"] for c in a["checks"] if c["status"] == "FAIL")}
        except (KeyError, TypeError):
            continue
    return out


def diff_results(results: List[Dict[str, Any]], base: Dict[str, Dict[str, Any]]) -> List[Dict[str, str]]:
    rows = []
    now = {endpoint_name(r["info"]): r for r in results}
    for name, r in now.items():
        a = r["analysis"]
        fails = sorted(c["id"] for c in a["checks"] if c["status"] == "FAIL")
        if name not in base:
            rows.append({"endpoint": name, "change": "New endpoint", "detail": f"{a['score']}/100, {a['level']}"})
            continue
        b = base[name]
        notes = []
        if a["score"] != b["score"]:
            notes.append(f"score {b['score']} to {a['score']}")
        if a["level"] != b["level"]:
            notes.append(f"level {b['level']} to {a['level']}")
        new, fixed = sorted(set(fails) - set(b["fails"])), sorted(set(b["fails"]) - set(fails))
        if new:
            notes.append("new failures: " + ", ".join(new))
        if fixed:
            notes.append("resolved: " + ", ".join(fixed))
        if notes:
            ln, lb = LEVEL_RANK.get(a["level"], 9), LEVEL_RANK.get(b["level"], 9)
            worse = ln > lb or bool(new) or (ln == lb and a["score"] < b["score"])
            rows.append({"endpoint": name, "change": "Regressed" if worse else "Improved", "detail": "; ".join(notes)})
    for name in base:
        if name not in now:
            rows.append({"endpoint": name, "change": "Not scanned", "detail": "Present in the baseline, absent from this run"})
    return rows


def build_cbom(results: List[Dict[str, Any]], assets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """CycloneDX 1.6 cryptographic bill of materials for what the scan observed. A subset of the CBOM fields,
    not validated against the CycloneDX schema."""
    comps: List[Dict[str, Any]] = []
    deps: List[Dict[str, Any]] = []
    seen: Dict[str, str] = {}

    def algo(name: str, primitive: str, **extra: Any) -> str:
        ref = "algo:" + re.sub(r"[^A-Za-z0-9._-]+", "-", name)
        if ref not in seen:
            seen[ref] = ref
            props: Dict[str, Any] = {"primitive": primitive}
            props.update(extra)
            comps.append({"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                          "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props}})
        return ref

    for n, r in enumerate(results):
        i, a = r["info"], r["analysis"]
        if not a["inventory"]:
            continue
        refs = []
        for item in a["inventory"]:
            nm = item["name"]
            if nm in ("Key exchange", "Bulk cipher", "Certificate key", "Certificate signature", "Certificate chain"):
                prim = {"Key exchange": "key-agree", "Bulk cipher": "ae"}.get(nm, "signature")
                label = f"{nm}: {item['detail']}"[:120]
                quantum = {"resistant": 5}.get(item["state"])
                refs.append(algo(label, prim, **({"nistQuantumSecurityLevel": quantum} if quantum else {})))
        pref = f"endpoint:{n}"
        ptype = {"ssh": "ssh", "ike": "ipsec", "tls": "tls"}.get(i.get("protocol"), "tls" if i.get("protocol") in STARTTLS_PROTOCOLS else "other")
        comps.append({"type": "cryptographic-asset", "bom-ref": pref, "name": endpoint_name(i),
                      "cryptoProperties": {"assetType": "protocol",
                                           "protocolProperties": {"type": ptype, "version": str(i.get("tls_version") or "unknown")}},
                      "properties": [{"name": "cnsa:level", "value": a["level"]}, {"name": "cnsa:score", "value": str(a["score"])}]})
        deps.append({"ref": pref, "dependsOn": refs})
        for c in i.get("chain", []) or ([i["cert"]] if i.get("cert") else []):
            comps.append({"type": "cryptographic-asset", "bom-ref": f"cert:{n}:{len(comps)}", "name": _cn(c),
                          "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                              "subjectName": str(c.get("subject", ""))[:200], "issuerName": str(c.get("issuer", ""))[:200],
                              "notValidBefore": str(c.get("not_before", "")), "notValidAfter": str(c.get("not_after", ""))}}})
    for x in assets:
        comps.append({"type": "cryptographic-asset", "bom-ref": "asset:" + re.sub(r"\W+", "-", x["name"]), "name": x["name"],
                      "description": f"Declared asset ({x['type']}), not verified: {x['detail']}",
                      "cryptoProperties": {"assetType": "related-crypto-material"}})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "tools": {"components": [{"type": "application", "name": "cnsa_analyzer", "version": __version__}]}},
            "components": comps, "dependencies": deps}


# ---------------------------------------------------------------- report blocks

def _e(v: Any) -> str:
    return html.escape(str(v if v is not None else "-"))


SURFACES = [
    ("TLS endpoints", ("tls",), "Handshake, protocol versions (1.0 to 1.3), ciphers, key-exchange groups incl. ML-KEM, "
                                "certificate and the chain the server sends"),
    ("STARTTLS services (SMTP, IMAP, POP3, FTP, LDAP, XMPP, PostgreSQL, MySQL)", STARTTLS_PROTOCOLS,
     "The same TLS probes after the STARTTLS upgrade"),
    ("SSH servers", ("ssh",), "Server key exchange init: key exchange, host key algorithms, ciphers and MACs. No login attempted"),
    ("IPsec gateways", ("ike",), "IKE_SA_INIT proposals over UDP: DH groups, AES-256-GCM, ML-KEM additional key exchange. "
                                "No SA is established"),
    ("Identity providers", ("oidc", "saml"), "OIDC discovery document and JWKS, SAML metadata signing keys"),
    ("DNSSEC and email crypto", ("dns",), "DNSSEC algorithms, DKIM keys under common selectors, MTA-STS, TLS-RPT, DANE"),
]
ATTEST_ONLY = [
    ("PKI: internal CAs and root certificates", "pki", "Not sent by servers. Declare as assets"),
    ("Code signing", "code_signing", "Not visible from the network. Declare as assets"),
    ("Email signing (S/MIME)", "email_signing", "Not visible from the network. DKIM is scanned separately"),
    ("VPN and IPsec not reachable from the scan host", "ipsec", "Internal gateways need an internal scan or a declaration"),
    ("Data at rest", "data_at_rest", "Storage encryption is not visible from the network"),
    ("Firmware signing and hardware roots of trust", None, "Declared per host in the attestation file"),
]


def surface_table(results: List[Dict[str, Any]], assets: List[Dict[str, Any]]) -> str:
    rows = ""
    for name, protos, sees in SURFACES:
        n = sum(1 for r in results if (r["info"].get("protocol") or "tls") in protos)
        cell = f"<b>{n} scanned</b>" if n else '<span class="mut">not in this run</span>'
        rows += f"<tr><td>{_e(name)}</td><td>{_e(sees)}</td><td>Scan</td><td>{cell}</td></tr>"
    for name, typ, why in ATTEST_ONLY:
        if typ:
            n = sum(1 for x in assets if x["type"] == typ)
        else:
            n = sum(1 for r in results if any(i["name"] in ("Firmware signing", "Hardware root of trust")
                                               for i in r["analysis"]["inventory"]))
        cell = f"<b>{n} declared</b>" if n else '<span class="warn">not provided</span>'
        rows += f"<tr><td>{_e(name)}</td><td>{_e(why)}</td><td>Attestation only</td><td>{cell}</td></tr>"
    return ('<h2>Inventory coverage by surface</h2><p class="sub">An external scan sees what is reachable and answers. '
            "Everything else is declared by you and marked as such.</p><div class=\"tbl-wrap\"><table>"
            "<tr><th>Surface</th><th>What is checked</th><th>Evidence</th><th>This run</th></tr>" + rows + "</table></div>")


def exec_summary(results: List[Dict[str, Any]], assets: List[Dict[str, Any]], top: List[Tuple[int, str, int]]) -> str:
    n = len(results)
    reach = [r for r in results if r["analysis"]["level"] != "Unknown"]
    kex = [next((x for x in r["analysis"]["inventory"] if x["name"] == "Key exchange"), None) for r in reach]
    kex = [k for k in kex if k]
    pure = sum(1 for k in kex if k["state"] == "resistant")
    hyb = sum(1 for k in kex if k["state"] == "hybrid")
    classical = sum(1 for k in kex if k["state"] not in ("resistant", "hybrid"))
    tally = {"Met": 0, "Gap": 0, "Verify": 0}
    for r in results:
        for x in r["analysis"]["nsa_actions"]:
            if x["status"] in tally:
                tally[x["status"]] += 1
    high = [endpoint_name(r["info"]) for r in results if (r["analysis"].get("exposure") or "").startswith("High")]
    worst = sorted(reach, key=lambda r: r["analysis"]["score"])[:3]
    lines = [f"<li><b>{len(reach)} of {n}</b> endpoints answered"
             + (f", {n - len(reach)} did not (unreachable or filtered)" if n != len(reach) else "") + ".</li>"]
    if kex:
        lines.append(f"<li>Post-quantum key establishment: <b>{pure}</b> pure ML-KEM-1024, <b>{hyb}</b> hybrid only, "
                     f"<b>{classical}</b> classical only. Classical and hybrid traffic recorded today can be decrypted later.</li>")
    lines.append(f"<li>NSA action mapping across endpoints: {tally['Met']} met, {tally['Gap']} gaps, {tally['Verify']} to verify.</li>")
    gaps = [x for x in assets if x["status"] == "Gap"]
    if assets:
        lines.append(f"<li>Declared assets: {len(assets)} recorded, {len(gaps)} with gaps (attestation, not verified).</li>")
    if high:
        lines.append(f"<li>High HNDL exposure (data kept secret 10+ years without pure ML-KEM-1024): {_e(', '.join(high[:6]))}.</li>")
    if worst:
        lines.append("<li>Lowest scores: " + _e(", ".join(f"{endpoint_name(r['info'])} ({r['analysis']['score']})" for r in worst)) + ".</li>")
    acts = "".join(f"<li class=\"p{p}\"><b>{_e(PRIORITY_LABEL.get(p, p))}</b> <span style=\"color:var(--txt)\">{_e(fix)} "
                   f"<span class=\"mut\">({cnt} endpoint{'s' if cnt != 1 else ''})</span></span></li>" for p, fix, cnt in top)
    return ('<h2>Summary</h2><div class="src sum"><ul>' + "".join(lines) + "</ul>"
            + (f"<p><b>Do first</b></p><ul>{acts}</ul>" if acts else "") + "</div>")


def diff_block(rows: List[Dict[str, str]]) -> str:
    if not rows:
        return '<h2>Changes since baseline</h2><p class="sub">No changes against the baseline.</p>'
    cls = {"Regressed": "fail", "Improved": "pass", "New endpoint": "info", "Not scanned": "warn"}
    body = "".join(f'<tr><td>{_e(r["endpoint"])}</td><td class="{cls.get(r["change"], "info")}"><b>{_e(r["change"])}</b></td>'
                   f'<td>{_e(r["detail"])}</td></tr>' for r in rows)
    return ('<h2>Changes since baseline</h2><div class="tbl-wrap"><table><tr><th>Endpoint</th><th>Change</th><th>Detail</th></tr>'
            + body + "</table></div>")


def consistency_block(rows: List[Dict[str, str]]) -> str:
    if not rows:
        return ""
    body = "".join(f'<tr><td>{_e(r["endpoint"])}</td><td>{_e(r["addresses"])}</td><td>{_e(r["detail"])}</td></tr>' for r in rows)
    return ('<h2>Inconsistent addresses</h2><div class="tbl-wrap"><table><tr><th>Name</th><th>Addresses</th><th>Finding</th></tr>'
            + body + "</table></div>")


def method_block(results: List[Dict[str, Any]], meta: Dict[str, Any]) -> str:
    first = results[0]["info"] if results else {}
    rows = [("Tool", f"cnsa_analyzer {__version__}"), ("OpenSSL", first.get("openssl_version")),
            ("ML-KEM probes", "enabled" if first.get("openssl_has_mlkem") else "skipped: local OpenSSL older than 3.5"),
            ("Certificate parsing", "cryptography library" if first.get("has_cryptography") else "openssl x509 fallback"),
            ("DNS lookups", meta.get("doh") or "not used"), ("Scan host view", "External: only what answers from this host"),
            ("All addresses scanned", "yes" if meta.get("all_ips") else "no, the resolver's first address per name")]
    tbl = "".join(f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>" for k, v in rows)
    return f"""<h2>Scope and method</h2>
<div class="tbl-wrap"><table><tr><th>Item</th><th>Value</th></tr>{tbl}</table></div>
<div class="src"><p><b>Evidence.</b> Scan means observed on the wire or in public DNS or metadata. Attestation means declared by
the operator and not verified. Not provided means the action needs input the scan cannot produce.</p>
<p><b>Limits.</b> No authenticated checks and no credentials. Internal systems that do not answer from the scan host are not
seen. A load balancer can answer differently per address or per client. SSH RSA host key size, server-side software signing,
data at rest and internal PKI are not observable externally. DKIM selectors cannot be enumerated, so only common ones are tried.
DNSSEC and email findings are informational where no post-quantum option exists yet. IKEv2 transform ids for ML-KEM should be
confirmed against the IANA registry and your gateway documentation.</p></div>"""


def generate_html(results: List[Dict], output: str, assets: Optional[List[Dict[str, Any]]] = None,
                  diff: Optional[List[Dict[str, str]]] = None, consistency: Optional[List[Dict[str, str]]] = None,
                  meta: Optional[Dict[str, Any]] = None) -> None:
    assets = assets or []
    meta = meta or {}
    def e(v: Any) -> str:
        """Escape everything: server-controlled strings end up in the report."""
        return html.escape(str(v if v is not None else "-"))

    def badge(s: str) -> str:
        return f'<span class="badge {s.lower() if s in STATUS_ORDER else "info"}">{e(s)}</span>'

    def name_of(r: Dict[str, Any]) -> str:
        return endpoint_name(r["info"])

    level_cls = {"CNSA 2.0 Strong": "pass", "Interim Acceptable": "warn", "Needs Improvement": "warn",
                 "Non-compliant": "fail"}.get

    # fleet tiles
    counts: Dict[str, int] = {}
    for r in results:
        counts[r["analysis"]["level"]] = counts.get(r["analysis"]["level"], 0) + 1
    tiles = "".join(f'<div class="tile"><b class="{level_cls(k, "info")}">{v}</b>{e(k)}</div>' for k, v in counts.items())

    # stage 1: inventory
    present = {x["name"] for r in results for x in r["analysis"]["inventory"]}
    cols = ["Key exchange", "Certificate key", "Certificate signature"]
    cols += [n for n in ("Certificate chain",) if n in present]
    cols += ["Bulk cipher"]
    cols += [n for n in ("Firmware signing", "Hardware root of trust") if n in present]
    cols += sorted(n for n in present if n not in cols)
    inv_head = "".join(f"<th>{e(c)}</th>" for c in cols)
    tags = {"resistant": '<span class="pass">quantum-resistant</span>',
            "below_cnsa": '<span class="warn">below CNSA 2.0 (not a PQ issue)</span>',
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

    vuln_tag = '<span class="warn">quantum-vulnerable</span>'
    asset_rows = "".join(
        f'<tr><td>{e(x["name"])}</td><td>{e(x["type"])}</td><td>{e(x["detail"])}</td>'
        f'<td>{tags.get(x["state"], vuln_tag)}</td><td>{badge(STATUS_BADGE[x["status"]])}</td></tr>' for x in assets)
    assets_block = (f'<h3>Other cryptographic assets (declared, not verified)</h3><div class="tbl-wrap"><table>'
                    f'<tr><th>Asset</th><th>Type</th><th>Declared algorithms</th><th>State</th><th>Status</th></tr>'
                    f'{asset_rows}</table></div>') if assets else ""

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
    for x in assets:
        if x["status"] in ("Gap", "Verify") and x.get("fix"):
            d = agg.setdefault((x["priority"], x["fix"]), {"hosts": [], "risk": f"Declared asset: {x['type']}", "status": x["status"]})
            d["hosts"].append(f"{x['name']} (declared)")
    ranked = sorted(agg.items(), key=lambda kv: (kv[0][0], -len(kv[1]["hosts"]), kv[0][1]))
    top = [(prio, fix, len(d["hosts"])) for (prio, fix), d in ranked][:5]
    triage_rows = ""
    for (prio, fix), d in ranked:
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
    <span class="mut">{e(info.get('tls_version'))} | {e(info.get('cipher'))} | {e(info.get('group'))}</span></summary>
  <h3>Checks (failures first)</h3>
  <div class="tbl-wrap"><table>
    <tr><th>Status</th><th>Check</th><th>Observed</th><th>CNSA 2.0 requirement</th><th>Action</th></tr>{crow}
  </table></div>
  {actions_block}
  <p class="note">{e(' | '.join(a['notes']))}</p>
</details>"""

    attested = any(r["analysis"].get("attested") for r in results)
    stage1_note = ("Public-key and signature dependencies visible from the scan. Firmware signing and hardware "
                   "root of trust come from your attestation file and are not verified."
                   if "Firmware signing" in present or "Hardware root of trust" in present else
                   "Public-key and signature dependencies visible from the scan. Firmware and roots of trust "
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
<title>CNSA 2.0 Cryptographic Posture Report</title>
<style>{REPORT_CSS}</style>
</head>
<body>
<div class="container">
  <h1>CNSA 2.0 Cryptographic Posture Report</h1>
  <p class="sub">Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} | Endpoints scanned: {len(results)}</p>

  <div class="src">
    <p><b>Framework:</b> <a href="{NSA_RELEASE_URL}">NSA press release, 2 Dec 2026: NSA advises immediate transition to post-quantum cryptography</a></p>
    <p>NSS owners, operators and vendors are told to speed up the move to PQC now. The release lists these actions: prioritize CNSA 2.0, inventory quantum-vulnerable dependencies, prioritize quantum-resistant firmware signatures and hardware roots of trust, specify CNSA 2.0 in acquisitions and verify vendor readiness, plan for fielded equipment, ensure crypto agility, and track and report quantum-vulnerable systems. It frames the work in three stages: inventory, assess risk, triage and implement. This report follows those stages.</p>
    <p class="mut">The release does not itself list algorithms, key sizes or dates. The pass/fail checks use CNSA 2.0 parameters (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, with RSA-3072+ and P-384 as interim) and the 2027-01-01 acquisition date from NSA's CNSA 2.0 advisory. Mapping scan results to the release's action list is this tool's interpretation. Evidence marked Attestation is declared by the operator in the attestation file and is not verified.</p>
  </div>

  <div class="tiles">{tiles}</div>

  {exec_summary(results, assets, top)}

  {diff_block(diff) if diff is not None else ''}

  {coverage_block}

  {surface_table(results, assets)}

  <h2>Stage 1: Inventory</h2>
  <p class="sub">{e(stage1_note)}</p>
  <div class="tbl-wrap"><table>
    <tr><th>Endpoint</th>{inv_head}</tr>{inv_rows}
  </table></div>
  {assets_block}

  <h2>Stage 2: Assess risk</h2>
  <div class="tbl-wrap"><table>
    <tr><th>Endpoint</th><th>Score</th><th>Level</th><th>Protocol</th><th>Default key exchange</th><th>Failing checks</th><th>Interim checks</th></tr>{asm_rows}
  </table></div>

  {consistency_block(consistency or [])}

  <h2>Stage 3: Triage and implement</h2>
  <p class="sub">Remediations grouped across all endpoints. P1 blocks even interim CNSA compliance, P2 fixes non-compliant settings, P3 is the post-quantum transition itself.</p>
  <div class="tbl-wrap"><table>
    <tr><th>Priority</th><th>Action</th><th>Why</th><th>Endpoints</th></tr>{triage_rows}
  </table></div>

  <h2>Endpoint details</h2>
  {cards}

  {method_block(results, meta)}
</div>
</body>
</html>"""
    with open(output, "w", encoding="utf-8") as f:
        f.write(doc)
    log(f"HTML report saved to: {output}")


def parse_target(t: str, default_port: int) -> Tuple[str, str, int]:
    """Returns (protocol, host, port). Accepts host, host:port and scheme://host[:port] (ssh, smtp, imap, pop3, ftp, tls)."""
    proto, port, rest = "tls", default_port, t.strip()
    if "://" in rest:
        scheme, rest = rest.split("://", 1)
        if scheme.lower() not in SCHEMES:
            raise ValueError(f"unknown scheme '{scheme}' in {t!r} (use one of {', '.join(sorted(SCHEMES))})")
        proto, port = SCHEMES[scheme.lower()]
        rest = rest.rstrip("/")
    if rest.count(":") == 1:
        h, p = rest.rsplit(":", 1)
        if p.isdigit():
            return proto, h, int(p)
    return proto, rest, port


INVENTORY_TARGET = {
    "Key exchange": "ML-KEM-1024", "Certificate key": "ML-DSA-87 (RSA-3072+/P-384 interim)",
    "Certificate signature": "ML-DSA-87 (SHA-384+ interim)", "Certificate chain": "ML-DSA-87 (RSA-3072+/P-384 interim)",
    "Bulk cipher": "AES-256-GCM", "Token signature algorithms": "ML-DSA-87",
    "Signing keys (JWKS)": "ML-DSA-87 (RSA-3072+/P-384 interim)", "Signing keys (SAML)": "ML-DSA-87 (RSA-3072+/P-384 interim)",
    "DNSSEC signing": "Post-quantum DNSSEC (none standardized yet)",
    "Email signing (DKIM)": "RSA-3072+ (interim, no post-quantum option yet)",
    "Firmware signing": "LMS, XMSS or ML-DSA-87", "Hardware root of trust": "quantum-resistant",
}


def _csv_safe(v: Any) -> str:
    """Server-controlled strings must not become spreadsheet formulas."""
    t = str(v if v is not None else "")
    return "'" + t if t[:1] in ("=", "+", "-", "@", "\t", "\r") else t


def write_inventory_csv(results: List[Dict], path: str, assets: Optional[List[Dict[str, Any]]] = None) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["endpoint", "dependency", "detail", "state", "cnsa_2_0_target", "scan_level", "evidence"])
        for r in results:
            ep = endpoint_name(r["info"])
            level = r["analysis"]["level"]
            inv = r["analysis"]["inventory"]
            if not inv:
                w.writerow([_csv_safe(ep), "endpoint", "unreachable", "unknown", "", level, "Scan"])
                continue
            for x in inv:
                ev = "Attestation" if x["name"] in ("Firmware signing", "Hardware root of trust") else "Scan"
                w.writerow([_csv_safe(ep), x["name"], _csv_safe(x["detail"]), x.get("state", ""),
                            INVENTORY_TARGET.get(x["name"], ""), level, ev])
        for x in assets or []:
            w.writerow([_csv_safe(f"(declared) {x['name']}"), x["type"], _csv_safe(x["detail"]), x["state"], "", "-", "Attestation"])
    log(f"Inventory CSV saved to: {path}")


def main() -> int:
    global DOH_URL
    parser = argparse.ArgumentParser(prog="cnsa_analyzer.py", description="CNSA 2.0 external cryptographic posture scanner")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("hosts", nargs="*", help="host, host:port or scheme://host[:port] (tls, ssh, smtp, imap, pop3, ftp, "
                        "ldap, postgres, mysql, xmpp, ike, oidc, saml, dns)")
    parser.add_argument("-f", "--file", help="File with targets (one per line, # for comments)")
    parser.add_argument("-p", "--port", type=int, default=443, help="Default port for targets without one (TLS)")
    parser.add_argument("--sni", help="SNI (used for single target only)")
    parser.add_argument("-o", "--output", default="cnsa_report.html")
    parser.add_argument("-w", "--workers", type=int, default=4, help="Targets scanned in parallel")
    parser.add_argument("--json", action="store_true", help="JSON to stdout instead of HTML")
    parser.add_argument("--all-ips", action="store_true", help="Scan every A/AAAA address of a name, not only the first")
    parser.add_argument("--discover", action="append", default=[], metavar="DOMAIN",
                        help="Add hosts found in Certificate Transparency logs, MX hosts and the domain itself (repeatable)")
    parser.add_argument("--discover-limit", type=int, default=100, help="Maximum hosts added per discovered domain")
    parser.add_argument("--no-follow-mx", action="store_true", help="Do not scan the MX hosts of dns:// targets")
    parser.add_argument("--doh", help=f"DNS-over-HTTPS JSON endpoint (default {DOH_URL})")
    parser.add_argument("--attest", help="JSON file with declared answers and assets")
    parser.add_argument("--attest-template", action="store_true", help="Print an attestation template and exit")
    parser.add_argument("--inventory-csv", help="Write the dependency inventory to this CSV file")
    parser.add_argument("--cbom", help="Write a CycloneDX 1.6 cryptographic bill of materials (subset) to this file")
    parser.add_argument("--baseline", help="Earlier --json output to compare against")
    parser.add_argument("--fail-under", type=int, metavar="SCORE", help="Exit 3 if any endpoint scores below SCORE")
    parser.add_argument("--require-level", choices=sorted(REQUIRE_LEVEL), help="Exit 3 if any endpoint is below this level "
                        "(unreachable endpoints count as failing)")
    args = parser.parse_args()

    if args.attest_template:
        print(json.dumps(ATTEST_TEMPLATE, indent=2))
        return 0
    if args.doh:
        if not args.doh.lower().startswith("https://"):
            log("--doh must be an https URL")
            return 2
        DOH_URL = args.doh

    attestation = None
    if args.attest:
        try:
            attestation = load_attestation(args.attest)
        except (OSError, ValueError) as ex:
            log(f"Cannot use attestation file: {ex}")
            return 2
    baseline = None
    if args.baseline:
        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError) as ex:
            log(f"Cannot use baseline file: {ex}")
            return 2

    raw = list(args.hosts)
    if args.file:
        with open(args.file) as f:
            raw += [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    for dom in args.discover:
        log(f"Discovering hosts for {dom}...")
        found = discover(dom.strip().lower(), args.discover_limit)
        log(f"  {len(found)} target(s) added")
        raw += found
    if not raw:
        log("No targets provided. Use hostnames, -f file or --discover DOMAIN")
        return 1
    try:
        targets = expand_targets(raw, args.port, args.all_ips)
    except ValueError as ex:
        log(str(ex))
        return 1

    single = len(targets) == 1

    def work(t: Target) -> Dict[str, Any]:
        proto, host, port, addr = t
        label = endpoint_name({"protocol": proto, "host": host, "port": port, "address": addr})
        log(f"Scanning {label}...")
        info = scan_target(proto, host, port, args.sni if single else None, addr)
        analysis = analyze_any(info, attest_for(attestation, host, port, proto))
        log(f"  {label} -> {analysis['score']}/100 | {analysis['level']}")
        return {"info": info, "analysis": analysis}

    def wave(ts: List[Target]) -> List[Dict[str, Any]]:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
            return list(ex.map(work, ts))

    results = wave(targets)
    if not args.no_follow_mx:
        have = {(p, h, po) for p, h, po, _ in targets}
        extra: List[Target] = []
        for r in results:
            if r["info"].get("protocol") == "dns":
                for mx in r["info"].get("mx", [])[:5]:
                    if ("smtp", mx, 25) not in have:
                        have.add(("smtp", mx, 25))
                        extra.append(("smtp", mx, 25, None))
        if extra:
            log(f"Following {len(extra)} MX host(s) over SMTP STARTTLS...")
            results += wave(extra)

    assets = evaluate_assets(attestation)
    consistency = consistency_findings(results)
    diff = diff_results(results, baseline) if baseline is not None else None
    uses_dns = any(r["info"].get("protocol") == "dns" for r in results) or bool(args.discover)
    meta = {"doh": DOH_URL if uses_dns else None, "all_ips": args.all_ips}

    if args.inventory_csv:
        write_inventory_csv(results, args.inventory_csv, assets)
    if args.cbom:
        with open(args.cbom, "w", encoding="utf-8") as f:
            json.dump(build_cbom(results, assets), f, indent=2, default=str)
        log(f"CBOM saved to: {args.cbom}")
    if args.json:
        print(json.dumps({"tool": "cnsa_analyzer", "version": __version__,
                          "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                          "results": results, "assets": assets, "consistency": consistency, "diff": diff},
                         indent=2, default=str))
    else:
        generate_html(results, args.output, assets, diff, consistency, meta)

    failed = []
    if args.fail_under is not None:
        failed += [endpoint_name(r["info"]) for r in results if r["analysis"]["score"] < args.fail_under]
    if args.require_level:
        need = REQUIRE_LEVEL[args.require_level]
        failed += [endpoint_name(r["info"]) for r in results if LEVEL_RANK.get(r["analysis"]["level"], 9) > need]
    if failed:
        log(f"Threshold not met by {len(set(failed))} endpoint(s): {', '.join(sorted(set(failed))[:8])}")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
