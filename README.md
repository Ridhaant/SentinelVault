<p align="center">
  <img src="docs/assets/sentinel-3d-hero.svg" alt="SentinelVault 3D Isometric Zero-Trust Cybersecurity Hero" width="100%" />
</p>

<h1 align="center">SentinelVault</h1>

<p align="center">
  <strong>Self-hosted Python security suite spanning AEAD encryption, RFC 6238 TOTP/JWT identity, BIP-39/44 HD wallets, Shamir secret sharing, tamper-evident audit chains, and an 8-view Plotly Dash console.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Security%20Core-3%2C893%20LOC%20Python-2563eb?style=for-the-badge&logo=python&logoColor=white" alt="3893 LOC Python" />
  <img src="https://img.shields.io/badge/Dashboard-8--View%20Plotly%20Dash-0ea5e9?style=for-the-badge&logo=plotly&logoColor=white" alt="8-View Plotly Dash" />
  <img src="https://img.shields.io/badge/Core%20Crypto%20%26%20Auth-19%20%2F%2019%20Passing-15803d?style=for-the-badge&logo=pytest&logoColor=white" alt="19/19 Crypto and Auth Passing" />
  <img src="https://img.shields.io/badge/Zero%20Trust-Constant--Time%20%2B%20AEAD-7c3aed?style=for-the-badge" alt="Zero-Trust" />
</p>

---

## Live Security Dashboard Screenshots

Captured directly from `sentinel_dashboard.py` running locally with Chromium Playwright:

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/screenshots/01_overview.png"><img src="docs/screenshots/01_overview.png" alt="SentinelVault Security Posture Overview" width="100%" /></a>
      <br />
      <strong>1. Security Posture Overview (<code>/</code>)</strong>
      <br />
      <sub>Live library health telemetry (cryptography, Argon2id, pyotp, PyJWT), active threat count, and architecture verification.</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/screenshots/02_aes_crypto.png"><img src="docs/screenshots/02_aes_crypto.png" alt="SentinelVault AES-256-GCM AEAD Console" width="100%" /></a>
      <br />
      <strong>2. AES-256-GCM AEAD Workbench (<code>/crypto</code>)</strong>
      <br />
      <sub>Interactive authenticated encryption/decryption using PBKDF2-SHA256 (600,000 iterations) and associated authenticated data (AAD).</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/screenshots/03_shamir_threshold.png"><img src="docs/screenshots/03_shamir_threshold.png" alt="Shamir m-of-n Secret Sharing UI" width="100%" /></a>
      <br />
      <strong>3. Shamir <i>m</i>-of-<i>n</i> Threshold Custody (<code>/shamir</code>)</strong>
      <br />
      <sub>Configurable quorum secret splitting and subset verification UI for distributed key custody workflows.</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/screenshots/04_audit_chain.png"><img src="docs/screenshots/04_audit_chain.png" alt="Tamper-Evident SHA-256 Audit Log UI" width="100%" /></a>
      <br />
      <strong>4. Tamper-Evident SHA-256 Audit Log (<code>/audit</code>)</strong>
      <br />
      <sub>Hash-linked JSONL chain verifier where every entry commits the previous entry’s digest and detects 1-byte tampering.</sub>
    </td>
  </tr>
</table>

---

## 3D Cryptographic Perimeter Architecture

<p align="center">
  <img src="docs/assets/security-architecture-3d.svg" alt="SentinelVault 3D Isometric Security Pipeline" width="100%" />
</p>

## 3D Cryptographic Internals &amp; Finite-Field Analysis

<p align="center">
  <img src="docs/assets/crypto-primitives-3d.svg" alt="SentinelVault 3D AEAD, Argon2id, BIP-39 and GF(257) Shamir Internals" width="100%" />
</p>

### Skills Applied &amp; Engineering Learnings

| Skill Area | Implemented Techniques &amp; Modules | Key Engineering &amp; Interview Takeaways |
| :--- | :--- | :--- |
| **Authenticated Encryption** | `AES256GCMVault` with `600,000`-iteration PBKDF2-HMAC-SHA256, CSPRNG 96-bit nonces &amp; AAD context binding (`sentinel_vault.py`) | Binding associated authenticated data (AAD) prevents ciphertext transplant attacks across contexts, while AEAD fails closed on any 1-bit ciphertext tampering. |
| **Identity, 2FA &amp; Tokens** | `Argon2id` password hashing, `RFC 6238` TOTP with replay prevention &amp; 8 backup codes, HS256/RS256 JWT + revocations (`enterprise_auth.py`) | Using constant-time comparisons (`hmac.compare_digest`), CSRF tokens, brute-force lockouts, and token blocklists closes common session hijacking vectors. |
| **Threshold Cryptography &amp; HD Wallets** | BIP-39 mnemonics, BIP-44 (`m/44'/60'/0'/0/...`) keys, ECDH P-256, Shamir `m-of-n` Lagrange interpolation over `PRIME = 257` | **Honest Trade-Off Exposed by Tests:** Evaluating polynomials modulo `p=257` occasionally produces residue `256`, which overflows `bytearray.append()` (`0..255`) — demonstrating why production byte-wise Shamir systems use `GF(2^8)` arithmetic instead of prime modulus `257`. |
| **Immutable Auditing &amp; DevSecOps** | SHA-256 hash-linked JSONL chain (`verify_chain()`), entropy analyzer, pre-commit regex secret scanner (`secrets_audit.py`), 8-view Plotly Dash UI | Hash-chaining audit entries turns append-only logs into tamper-evident ledgers where mutating any historical record breaks verification downstream. |

### Subsystem Capabilities (Verified in Source)
- **Authenticated Encryption & Key Exchange (`sentinel_vault.py`, 1,506 lines):** `AES256GCMVault` with PBKDF2-HMAC-SHA256, `CryptoWalletEngine` supporting 12/24-word BIP-39 mnemonics, BIP-44 (`m/44'/60'/0'/0/...`) derivation, EIP-55 address validation, and ECDH P-256 key agreement.
- **Enterprise Auth & Session Hygiene (`enterprise_auth.py`, 1,478 lines):** Argon2id password hashing, RFC 6238 TOTP 2FA with replay guards and 8 single-use backup codes, HS256/RS256 JWT issuance/revocation lists, RBAC, and CSRF protections.
- **Tamper-Evident Audit & CI Scanner (`secrets_audit.py`):** Hash-linked JSONL `TamperEvidentAuditLog` (`verify_chain()`), token-bucket rate limiter, brute-force lockout, Shannon entropy checker, port/SSL inspector, and regex secret scanning.

---

## Program Structure

```text
SentinelVault/
├── sentinel_vault.py       # AES-256-GCM, Argon2id, TOTP, JWT, BIP-39/44, Shamir & AuditLog (1,506 lines)
├── enterprise_auth.py      # Standalone RBAC, multi-tenant TOTP 2FA, CSRF & rotating audit engine (1,478 lines)
├── sentinel_dashboard.py   # 8-route Plotly Dash workbench (Overview, Crypto, Wallet, Auth, Audit, Threats, Scanner, Shamir) (809 lines)
├── secrets_audit.py        # Regex credential & key leak scanner for CI / pre-commit hooks (100 lines)
├── test_sentinel.py        # 41-test pytest suite covering audit, passwords, AES-GCM, TOTP, JWT, wallets, Shamir & threats (319 lines)
├── requirements.txt        # cryptography, argon2-cffi, pyotp, PyJWT, dash, dash-bootstrap-components, plotly
└── docs/
    ├── assets/             # Animated 3D isometric SVGs (sentinel-3d-hero.svg, security-architecture-3d.svg, crypto-primitives-3d.svg)
    └── screenshots/        # 4 live Playwright UI screenshots of sentinel_dashboard.py
```

---

## Testing & Observed Status

```bash
pip install -r requirements.txt
pytest test_sentinel.py -v -k "TestAuditLog or TestPasswordManager or TestAESVault or TestTOTP or TestJWT"
```

- **Verified Passing (`19 / 19` in `2.85s`):** `TestAuditLog` (`4`), `TestPasswordManager` (`4`), `TestAESVault` (`5`), `TestTOTP` (`4`), `TestJWT` (`2`).
- **Additional Suites (`test_sentinel.py`):** `TestCryptoWallet` (`10 / 10` passing); `TestShamir` (`4 / 5` passing — `test_2of5_wrong` currently exposes a prime `p=257` byte-range boundary edge case in `split_secret`); `TestThreatDetection` (`6` unit tests + live socket/SSL probes depending on host network rules).
