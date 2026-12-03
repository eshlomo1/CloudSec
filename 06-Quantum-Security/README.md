# Quantum Security

## Overview

This section contains laboratory guides and reference material for evaluating quantum-safe cryptography and post-quantum security in a controlled environment.

The current focus is post-quantum cryptography for TLS 1.3, with emphasis on hybrid key exchanges, OpenSSL provider configuration, Apache integration, handshake validation, and packet inspection.

## Labs

| Lab | Description |
| --- | --- |
| [06-Quantum-Security-Lab](06-Quantum-Security-Lab/README.md) | Build and test a post-quantum TLS 1.3 environment with OpenSSL 3, Apache, `liboqs`, and `oqs-provider`. |

## Lab Resources

- [Post-Quantum Cryptography Lab Commands](06-Quantum-Security-Lab/post_quantum_cryptography_lab_commands.md) - Setup, build, configuration, verification, packet capture, and troubleshooting commands.

## Covered Technologies

- OpenSSL 3
- Transport Layer Security (TLS) 1.3
- Hybrid key exchange groups, including `X25519MLKEM768`
- `liboqs`
- Open Quantum Safe (`oqs-provider`)
- Apache TLS configuration
- `tcpdump` and `tshark` packet analysis

## Recommended Workflow

1. Establish a classical TLS 1.3 baseline.
2. Build and install `liboqs` and `oqs-provider`.
3. Configure OpenSSL and Apache to enable the quantum-safe provider.
4. Test hybrid key-exchange negotiation.
5. Capture and inspect the ClientHello and ServerHello handshake.
6. Compare classical and post-quantum behavior and troubleshoot compatibility issues.

## Prerequisites

- Ubuntu or another Linux distribution with administrative access
- OpenSSL 3 and Apache
- Build tools and development dependencies
- Network tools such as `tcpdump` and `tshark` for optional packet analysis

## Responsible Use

Use these resources only on systems and networks you own or are explicitly authorized to assess. Post-quantum algorithm and provider support varies by library, operating system, and application version. Verify compatibility with the installed OpenSSL and Apache builds before using a configuration outside a lab.

## NSA Action and Script Coverage

| NSA action | Script coverage |
| --- | --- |
| Prioritize CNSA 2.0 | Real check, scored per endpoint |
| Inventory quantum-vulnerable dependencies | Partial: only the TLS key exchange, certificate key, and signature |
| Firmware signatures and hardware roots of trust | Not checked, marked out of scope |
| Specify CNSA 2.0 in acquisitions, verify vendor readiness | Not checked. The report only infers a gap when ML-KEM-1024 is missing |
| Plan for fielded equipment | Inference only |
| Crypto agility | Inference only |
| Track and report quantum-vulnerable systems | Inference only |
