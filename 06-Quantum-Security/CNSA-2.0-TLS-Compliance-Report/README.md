# cnsa-tls-analyzer

Single-file scanner that checks TLS endpoints against CNSA 2.0 and writes an HTML or JSON report organized around the stages in [NSA's December 2026 post-quantum guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/): inventory, assess risk, triage and implement.

It runs the local `openssl s_client`, so the only traffic is the handshakes to the targets you name. Not an NSA product and not a compliance certification.

**Authorized use only.** Each host gets about ten short TLS connections. Scan only systems you own or are allowed to test.

## Requirements

- Python 3.9+ and `openssl` on PATH. No pip dependencies.
- OpenSSL 3.5+ to probe ML-KEM groups. On older builds those probes are skipped and the report says PQ posture is unverified.
- Optional: `pip install cryptography` for native certificate parsing. Without it the script falls back to `openssl x509`.

## Usage

```bash
python3 cnsa_analyzer.py example.com
python3 cnsa_analyzer.py example.com example.org:8443 -o report.html
python3 cnsa_analyzer.py -f hosts.txt -w 8
python3 cnsa_analyzer.py example.com --json > result.json
python3 cnsa_analyzer.py 10.0.0.5 --sni app.example.com
```

| Option | Meaning |
|---|---|
| `hosts` | `host` or `host:port` |
| `-f, --file` | File with one target per line, `#` comments allowed |
| `-p, --port` | Default port, 443 |
| `--sni` | SNI override, single target only |
| `-o, --output` | HTML path, default `cnsa_report.html` |
| `-w, --workers` | Hosts scanned in parallel, default 4 |
| `--json` | JSON to stdout instead of HTML |

## What it checks

| Check | Requirement used | Penalty |
|---|---|---|
| TLS version | TLS 1.3 only | 50 |
| Negotiated cipher | `TLS_AES_256_GCM_SHA384` | 35 (10 for another AES-256 suite) |
| AES-256-GCM accepted | must be accepted | 15 |
| AES-128 rejected | AES-256 only | 10 |
| Certificate key | ML-DSA-87 target, RSA-3072+ and ECDSA P-384/P-521 interim. RSA under 3072 fails | 40 (RSA), 25 (EC under 384 bit) |
| Certificate signature hash | SHA-384 or stronger | 10 |
| Key exchange | ML-KEM-1024, P-384/P-521 interim. X25519 and P-256 fail | 30 |
| Server group preference | must not pick X25519 or P-256 by default when P-384 is accepted | 10 |
| ML-KEM-768 hybrid | `X25519MLKEM768` accepted is flagged, not penalized | 0 |

Levels: `CNSA 2.0 Strong` (90+ and ML-KEM-1024 accepted), `Interim Acceptable` (70+), `Needs Improvement` (45+), `Non-compliant`. A host without ML-KEM-1024 can never reach Strong.

## Report

1. **Stage 1, Inventory:** key exchange, certificate key, certificate signature and bulk cipher per endpoint, tagged quantum-resistant, PQ hybrid (below CNSA 2.0) or quantum-vulnerable.
2. **Stage 2, Assess risk:** score, level, failing and interim check counts.
3. **Stage 3, Triage and implement:** remediations grouped across endpoints, ranked P1 (blocks even interim compliance), P2 (non-compliant setting), P3 (post-quantum transition).
4. **Endpoint details:** checks table plus a mapping to each action in NSA's release.

Server-supplied strings are HTML-escaped. In `--json` output, probe values `true` and `false` are server verdicts and `null` means the local client could not offer that option.

## Limitations

- Leaf certificate only, not the chain.
- Probes test what a server accepts when offered one option, which only partly shows its preference.
- Firmware signatures and hardware roots of trust are not visible over TLS and are marked out of scope.
- `SecP384r1MLKEM1024` counts as meeting the ML-KEM-1024 requirement. Confirm against current NSA guidance.
- NSA's release does not list algorithms, key sizes or dates. The checks use CNSA 2.0 advisory parameters (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, acquisition date 2027-01-01). Mapping results to the release's action list is this tool's interpretation.
- TLS 1.3 over TCP only. No STARTTLS, QUIC or DTLS.

## License

MIT, see [LICENSE](LICENSE).
