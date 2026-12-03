# CNSA 2.0 External Cryptographic Posture Scanner

Single-file scanner that checks everything an external scan can see against CNSA 2.0 and writes an HTML or JSON report organized around the stages in [NSA's December 2026 post-quantum guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/): inventory, assess risk, triage and implement.

Covered from the network: TLS, STARTTLS services, SSH, IPsec (IKEv2), OIDC and SAML identity providers, DNSSEC and email crypto (DKIM, MTA-STS, DANE). Things a scan cannot see (internal CAs, code signing, firmware, data at rest) are declared in an attestation file and marked unverified everywhere they appear.

Not an NSA product and not a compliance certification.

**Authorized use only.** Scan only systems you own or are allowed to test. A TLS target gets ten to thirteen short connections, an IKE target nine UDP packets, an SSH target one connection that stops at the key exchange init (no login).

## Requirements

- Python 3.9+ and `openssl` on PATH. No pip dependencies.
- OpenSSL 3.5+ to probe ML-KEM groups. On older builds those probes are skipped and the report says PQ posture is unverified.
- Optional: `pip install cryptography` for native certificate parsing. Without it the script falls back to `openssl x509`.
- DNS, OIDC, SAML, MTA-STS and discovery use HTTPS only: DNS-over-HTTPS (default `cloudflare-dns.com`, change with `--doh`) and, for `--discover`, crt.sh.

## Targets

| Target | Default port | What is checked |
|---|---|---|
| `host`, `host:port`, `tls://host`, `https://host` | 443 | TLS handshake, protocol versions 1.0 to 1.3, ciphers, key-exchange groups including ML-KEM, certificate, the chain the server sends |
| `smtp://`, `imap://`, `pop3://`, `ftp://`, `ldap://`, `xmpp://`, `postgres://`, `mysql://` | 25, 143, 110, 21, 389, 5222, 5432, 3306 | The same TLS probes after the STARTTLS upgrade |
| `ssh://host[:port]` | 22 | Server key exchange init: key exchange, host key algorithms, ciphers, MACs |
| `ike://host[:port]` (also `ipsec://`) | 500 | IKE_SA_INIT proposals over UDP: DH groups, AES-256-GCM, ML-KEM additional key exchange (RFC 9370). No SA is established |
| `oidc://host[/issuer-path]` | 443 | Discovery document and JWKS: advertised algorithms and signing keys. Example: `oidc://login.microsoftonline.com/<tenant>/v2.0` |
| `saml://host/path/to/metadata` | 443 | SAML metadata: signing and encryption certificates, signature and digest methods |
| `dns://domain` | - | DNSSEC algorithms, DKIM keys (common selectors), MTA-STS, TLS-RPT, DANE for the MX hosts, SPF, DMARC, CAA. MX hosts are then scanned over SMTP unless `--no-follow-mx` |

## Usage

```bash
python3 cnsa_analyzer.py example.com
python3 cnsa_analyzer.py example.com ssh://bastion.example.com smtp://mx.example.com ike://vpn.example.com -o report.html
python3 cnsa_analyzer.py oidc://login.microsoftonline.com/<tenant>/v2.0 dns://example.com
python3 cnsa_analyzer.py -f targets.txt -w 8 --all-ips
python3 cnsa_analyzer.py --discover example.com
python3 cnsa_analyzer.py 10.0.0.5 --sni app.example.com
python3 cnsa_analyzer.py example.com --json > result.json
python3 cnsa_analyzer.py example.com --baseline result.json --require-level interim
python3 cnsa_analyzer.py --attest-template > attest.json
python3 cnsa_analyzer.py -f targets.txt --attest attest.json --inventory-csv inventory.csv --cbom cbom.json
```

| Option | Meaning |
|---|---|
| `-f, --file` | File with one target per line, `#` comments allowed |
| `-p, --port` | Default port for plain TLS targets, 443 |
| `--sni` | SNI override, single target only |
| `-o, --output` | HTML path, default `cnsa_report.html` |
| `-w, --workers` | Targets scanned in parallel, default 4 |
| `--json` | JSON to stdout instead of HTML |
| `--all-ips` | Scan every A/AAAA address of a name. Differences between addresses are reported |
| `--discover DOMAIN` | Add hosts from Certificate Transparency (crt.sh) that still resolve, the MX hosts, and `dns://DOMAIN`. Repeatable. `--discover-limit N` caps it, default 100 |
| `--no-follow-mx` | Do not scan the MX hosts of `dns://` targets |
| `--doh URL` | DNS-over-HTTPS JSON endpoint (https only) |
| `--attest FILE`, `--attest-template` | Declared answers and assets (see below) |
| `--inventory-csv FILE` | Inventory as CSV. Server-supplied values starting with `=`, `+`, `-` or `@` are prefixed with `'` so they cannot run as spreadsheet formulas |
| `--cbom FILE` | CycloneDX 1.6 cryptographic bill of materials. A subset of the CBOM fields, not validated against the CycloneDX schema |
| `--baseline FILE` | Earlier `--json` output. The report gets a "Changes since baseline" section |
| `--fail-under SCORE` | Exit 3 if any endpoint scores below SCORE |
| `--require-level strong\|interim\|needs-improvement` | Exit 3 if any endpoint is below that level. Unreachable endpoints count as failing |

Exit codes: 0 ok, 1 no or invalid targets, 2 unusable attestation, baseline or `--doh` value, 3 threshold not met.

## What it checks

The same key rules apply on every surface: RSA under 3072 bits fails (P1, penalty 40), EC below P-384 and EdDSA fail (P2, penalty 25), RSA-3072+ and P-384/P-521 are interim (warning, no penalty), ML-DSA-87 passes. Hash-based and SHA-1 algorithms are flagged where they appear. Interim means acceptable for now, still quantum-vulnerable.

**TLS and STARTTLS**

| Check | Requirement used | Penalty |
|---|---|---|
| TLS version | TLS 1.3 negotiated | 50 |
| Older versions accepted | TLS 1.2, 1.1 and 1.0 probed even when 1.3 works | 15 for 1.2, 25 and P1 for 1.1 or 1.0 |
| Negotiated cipher | `TLS_AES_256_GCM_SHA384` | 35 (10 for another AES-256 suite) |
| AES-256-GCM accepted / AES-128 rejected | AES-256 only | 15 / 10 |
| Certificate key and signature hash | see key rules, SHA-384 or stronger | 40, 25, 10 |
| Certificate chain | intermediates are classical today, shown as a warning because the issuing CA controls them | 0 |
| Key exchange | pure `MLKEM1024` passes. A PQ hybrid (`X25519MLKEM768`, `SecP384r1MLKEM1024`) is a warning. P-384/P-521 classical is a warning. X25519 and P-256 only fail | 30 |
| Server group preference | must not pick X25519 or P-256 by default when P-384 is accepted | 10 |
| Certificate lifetime | agility indicator, over 200 days flagged | 0 |

**SSH** (NSA's draft SSH profile): key exchange `mlkem1024-sha384` and nothing else, listed first. Hybrid names are a warning because the profile allows none. Host key `ssh-mldsa87`, listed first. Cipher `aes256-gcm@openssh.com` only, empty MAC list. Penalties: no CNSA-grade key exchange 30, wrong order 10, SHA-1 key exchange 10, `ssh-rsa` or `ssh-dss` host key 10, extra ciphers 10, cipher order 10, SHA-1/MD5 MACs 10, SSH 1.x banner 50. RSA host key size is not visible in the key exchange init.

**IPsec**: ML-KEM-1024 accepted as an additional key exchange passes. ML-KEM-768 is a warning. P-384/P-521 only is a warning. Only other groups fails (30). Weak groups accepted next to strong ones fail (10, P1 for MODP-1024). AES-128-GCM accepted fails (10).

**OIDC and SAML**: advertised ID token algorithms (`none` fails, 30), JWKS or SAML certificate keys by the key rules, SHA-1 in SAML signature or digest methods fails (10), expired SAML certificate warns.

**DNS and email**: DNSSEC algorithms (SHA-1 based fails, ECDSAP384SHA384 is the interim best, unsigned is informational), DKIM keys by the key rules (DKIM only allows RSA and Ed25519, so RSA-3072 is the best option today), MTA-STS missing or not enforced (warning, penalty 5), DANE, TLS-RPT, SPF, DMARC and CAA as context.

Levels: `CNSA 2.0 Strong` (90+ and the surface meets its post-quantum target), `Interim Acceptable` (70+ with no P1 failure), `Needs Improvement` (45+), `Non-compliant`. OIDC, SAML and DNS top out at Interim Acceptable until they publish ML-DSA-87 keys, because no post-quantum option exists for DKIM or DNSSEC yet.

## NSA action coverage

The report maps results onto the seven actions in NSA's release. Each status carries an evidence source: **Scan** (observed), **Attestation** (declared by you, not verified) or **Not provided**.

| NSA action | Script coverage | Evidence |
|---|---|---|
| Prioritize CNSA 2.0 | Real check, scored per endpoint | Scan |
| Inventory quantum-vulnerable dependencies | Partial: key exchange, keys and signatures from the scan. Firmware, roots of trust and other assets from the attestation file. `--inventory-csv` and `--cbom` export it | Scan, partial |
| Firmware signatures and hardware roots of trust | Not visible from the network. Attestation file only | Attestation only |
| Specify CNSA 2.0 in acquisitions, verify vendor readiness | Scan shows whether ML-KEM-1024 is offered. Contract language, vendor readiness and validation come from the attestation file | Scan + attestation |
| Transition plan for fielded equipment | Inferred from what the endpoint offers. The replacement plan comes from the attestation file | Inference + attestation |
| Crypto agility | Inferred from ML-KEM negotiation and certificate lifetime. Capacity headroom comes from the attestation file | Inference + attestation |
| Track and report quantum-vulnerable systems | Inferred from the inventory. Tracking status comes from the attestation file | Inference + attestation |

Statuses are `Met`, `Gap`, `Verify` (not enough evidence) and `Recorded`. Without an attestation file the firmware action stays `Verify` and the acquisition action cannot reach `Met`, because a scan cannot know your contracts.

### Attestation file

`--attest-template` prints a template. `defaults` applies to every target, `hosts.<host[:port]>` or `hosts.<scheme://host:port>` overrides it, `assets` lists things no scan can reach. `null` means not stated. All fields are optional.

| Field | Values |
|---|---|
| `firmware_signature_algorithm` | `LMS`, `XMSS` or `ML-DSA-87` count as CNSA 2.0. RSA and ECDSA are classical. `HSS`, `XMSS-MT` and other ML-DSA sizes are flagged as not approved |
| `hardware_root_of_trust` | `quantum-resistant`, `classical`, `none`, `unknown` |
| `acquisition_requires_cnsa2`, `vendor_pqc_readiness_verified`, `validated_product` | `true` or `false` |
| `equipment_plan` | `planned`, `not_needed`, `none` |
| `crypto_agility_headroom`, `tracked_and_reported` | `true` or `false` |
| `data_secrecy_years` | Integer. With 10 or more and no pure ML-KEM-1024 the endpoint is flagged as High harvest-now-decrypt-later exposure |
| `criticality` | `low`, `medium`, `high`, `critical` |
| `owner`, `notes` | free text |
| `assets[]` | `name`, `type` (`pki`, `code_signing`, `email_signing`, `ipsec`, `data_at_rest`, `ssh`, `other`), and optional `algorithm`, `key_exchange`, `encryption`, `key_protection`, `notes` |

Assets are classified by algorithm name: `ML-DSA-87` meets the target, `LMS` and `XMSS` meet it for `code_signing` only, RSA-3072+ and P-384 are interim, anything smaller or classical is a gap, and `ECDH P-384 + ML-KEM-1024` counts for IPsec. They appear in their own Stage 1 table, in triage, in the CSV and in the CBOM.

The script does not verify any of these answers.

## Report

1. **Executive summary:** endpoints answered, pure ML-KEM-1024 versus hybrid versus classical, NSA action tally, declared asset gaps, High HNDL exposure, lowest scores and the top fixes.
2. **Changes since baseline** (with `--baseline`), **NSA action coverage** and **Inventory coverage by surface** (what was scanned, what is attestation only, what was not provided).
3. **Stage 1, Inventory:** key exchange, keys, signatures and cipher per endpoint, tagged quantum-resistant, PQ hybrid, below CNSA 2.0 (AES-128 class, not a PQ issue) or quantum-vulnerable. Declared assets in a second table.
4. **Stage 2, Assess risk:** score, level, failing and interim counts. **Inconsistent addresses** when `--all-ips` finds one name behaving differently per address.
5. **Stage 3, Triage and implement:** remediations grouped across endpoints and assets, ranked P1 (blocks even interim compliance), P2 (non-compliant setting), P3 (post-quantum transition).
6. **Endpoint details** with the per-endpoint NSA action table, then **Scope and method** (tool versions, what was and was not seen).

Server-supplied strings are HTML-escaped. In `--json` output (`{"tool","version","generated","results","assets","consistency","diff"}`), probe values `true` and `false` are server verdicts and `null` means the local client could not offer that option.

## Limitations

- External view only. Anything that does not answer from the scan host is not seen, and a load balancer can answer differently per address or per client (use `--all-ips`).
- Probes test what a server accepts when offered one option, which only partly shows its preference.
- The root CA is not sent by servers. Intermediates are shown but the issuing CA controls them.
- SSH RSA host key size, server-side software signing, data at rest and internal PKI are not observable. DKIM selectors cannot be enumerated: only common ones are tried.
- The IKEv2 probe sends IKE_SA_INIT proposals only. The ML-KEM transform ids (36 and 37) and the additional key exchange transform types follow RFC 9370 and the ML-KEM IKEv2 draft as understood when this was written. Confirm them against the IANA registry and your gateway documentation. It was tested against a simulated responder, not against strongSwan or a vendor gateway.
- ML-KEM probes need OpenSSL 3.5+ and were not exercised against a live post-quantum server during development. The DNS-over-HTTPS and crt.sh paths were tested with canned responses.
- Strict reading of hybrids: only pure ML-KEM-1024 meets the key establishment requirement. NSA's SSH profile draft allows no hybrids, and the TLS check follows the same reading. Confirm against current NSA guidance.
- NSA's release does not list algorithms, key sizes or dates. The checks use CNSA 2.0 advisory parameters (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, acquisition date 2027-01-01). Mapping results to the release's action list is this tool's interpretation.
- Firmware algorithm rules follow the CNSA 2.0 FAQ: LMS and XMSS for firmware and software signing, ML-DSA-87 for any signature use. Other PQ schemes, including HSS and XMSS-MT, are reported as not approved.
- No QUIC or DTLS. Cloud inventory imports and CBOM import are not part of an external scan and are not included.

## License

MIT, see [LICENSE](LICENSE).
