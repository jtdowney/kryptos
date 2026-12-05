# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.x.y   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

To report a security vulnerability, please use [GitHub Security Advisories](https://github.com/jtdowney/kryptos/security/advisories/new).

**Please do not report security vulnerabilities through public GitHub issues.**

When reporting, include:

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Any suggested fixes (optional)

You can expect an initial response within 48 hours. We will work with you to understand the issue and coordinate disclosure.

## Security Model

Kryptos is a **wrapper library** that delegates all cryptographic operations to platform-native implementations:

- **Erlang target**: OTP `:crypto` and `:public_key` modules (OpenSSL/LibreSSL)
- **JavaScript target**: Node.js `crypto` module (OpenSSL)

This library does not implement any cryptographic primitives itself. Security depends on the underlying platform implementations being correct and up to date.

## Algorithm Guidance

### Recommended Algorithms

| Use Case             | Recommended                                          |
| -------------------- | ---------------------------------------------------- |
| Hashing              | SHA-256, SHA-384, SHA-512, SHA3-256                  |
| HMAC                 | HMAC-SHA-256 or stronger                             |
| Key Derivation       | HKDF                                                 |
| Symmetric Encryption | AES-GCM, ChaCha20-Poly1305                           |
| Signing              | ML-DSA, EdDSA (Ed448), ECDSA (P-384, P-521), RSA-PSS |
| Encryption           | RSA-OAEP                                             |
| Key Agreement        | X448, ECDH (P-384, P-521)                            |

### Legacy Algorithms (Use with Caution)

The following are included for compatibility with existing systems but are not recommended for new applications:

- MD5 and SHA-1 are broken for collision resistance.
- AES-ECB leaks patterns in plaintext.
- AES-CBC and AES-CTR have no authentication; prefer AEAD modes.
- RSA PKCS#1 v1.5 encryption is vulnerable to padding oracle attacks.
- RSA PKCS#1 v1.5 signing has no provable-security reduction; PSS is the modern choice.
- 256-bit elliptic curves (P-256, secp256k1, Ed25519, X25519) are no longer considered secure; prefer ML-DSA (for signatures), P-384, P-521, Ed448, or X448.

## Runtime Requirements

### Node.js

**Recommended: Node.js 22 or later**

Node.js 20.x has a known vulnerability ([CVE-2023-46809](https://nvd.nist.gov/vuln/detail/CVE-2023-46809)) affecting RSA PKCS#1 v1.5 decryption (Marvin attack). This library disables PKCS#1 v1.5 decryption on affected versions.

### Erlang/OTP

Use a currently supported OTP version with up-to-date OpenSSL/LibreSSL.
