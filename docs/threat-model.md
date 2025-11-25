# Threat Model & Security Analysis

Security considerations and risk assessment for the E2EE file encryption system.

## Assumptions

### System Assumptions

- **Transport:** HTTPS/TLS secures communication between client and server
- **Client System:** Assumes clean OS (no malware, no keyloggers)
- **Server:** Single trusted entity (no federated storage)
- **Users:** Assume they choose non-trivial passwords

### Out of Scope

- Physical security of devices
- Supply chain attacks
- Quantum cryptography
- Timing attacks on reference implementations
- Side-channel attacks via power analysis

## Threat Model

### T1: Server Compromise (Full Breach)

**Scenario:** Attacker gains full access to server database.

**Data Exposed:**
- User records: `kdf_salt`, `mk_encrypted`, `sk_encrypted`, `public_key`
- File records: `filename`, encrypted file data, encrypted file keys, sharing metadata

**What Attacker CAN'T Do:**
- ✓ Cannot decrypt any files without knowing user passwords
- ✓ Cannot decrypt user keys without master key (circular dependency)
- ✓ Cannot impersonate recipient (would need their private key)
- ✓ Cannot forge sharing relationships (would need sender's private key)

**What Attacker CAN Do:**
- ✗ Observe file access patterns (who shared what when)
- ✗ Read filenames
- ✗ Perform offline password attacks on `mk_encrypted` (Scrypt is slow, but...)
- ✗ Attempt to guess weak passwords

**Mitigation:**
- Use Scrypt with `n=2^14` (16K cost) to slow down offline attacks
- Consider `n=2^15` or `n=2^16` for ultra-high security
- Educate users on strong password selection
- Optional: Require MFA for high-risk operations

**Risk Level:** 🟡 MEDIUM

---

### T2: Network Interception (MITM)

**Scenario:** Attacker intercepts network traffic between client and server.

**Data Exposed (if HTTP used):**
- Username and password during login attempt
- Encrypted keys and files in transit
- Metadata about file operations

**Protected by TLS:**
- ✓ All data encrypted in transit
- ✓ Server certificate verification prevents MITM
- ✓ Forward secrecy prevents decryption of past sessions (with TLS 1.3)

**Not Protected:**
- Filename metadata (if unencrypted in requests)
- Timing information (who accessed what when)
- Traffic size (approximate file sizes may be visible)

**Mitigation:**
- Always use HTTPS/TLS 1.3
- Consider encrypting filenames in API payloads
- Implement traffic padding for metadata privacy

**Risk Level:** 🟢 LOW (with HTTPS)

---

### T3: Client Compromise

**Scenario:** Attacker gains malware on user's device.

**Immediate Risk:**
- ✗ Malware can access plaintext keys from memory
- ✗ Malware can log keystrokes (get password)
- ✗ Malware can modify files before encryption
- ✗ Malware can read decrypted files after decryption

**Mitigations (Limited):**
- ✓ Zeroize keys from memory after logout (not implemented in demo)
- ✓ Use secure key storage (OS-level keychain/credential store)
- ✓ Lock client when inactive
- ✓ Detect tampering (code signing, integrity checks)

**True Mitigation:**
- Operating system security (keep OS patched)
- Malware prevention and detection
- Hardware security modules (HSM) for key storage

**Risk Level:** 🔴 CRITICAL

**Note:** No E2EE system can protect against compromised client software. This is a fundamental limitation.

---

### T4: Weak Passwords

**Scenario:** User chooses weak password like "password123".

**Attack Vector:**
- Attacker obtains `mk_encrypted` from server
- Attacker runs offline Scrypt password crack
- Attacker derives master key, then decrypts private key

**Time to Crack (estimate):**
| Password | Entropy | Time @ 1M/sec |
|----------|---------|---------------|
| "password" | 30 bits | 18 minutes |
| "password123" | 40 bits | 5 days |
| Random 8 chars | 47 bits | 2 years |
| Random 12 chars | 70 bits | 1 million years |

**Mitigation:**
- Mandatory password requirements (min 12 chars, mixed case/numbers/symbols)
- Scrypt with high `n` value (current: `2^14`, consider `2^15`)
- Consider password strength meter UI
- Optional: Hardware security key backup

**Risk Level:** 🟡 MEDIUM (with good password policy)

---

### T5: Broken Cryptography

**Scenario:** Underlying cryptographic primitives have implementation flaws.

**Used Algorithms:**
| Component | Algorithm | Status |
|-----------|-----------|--------|
| Symmetric | AES-256-GCM | ✓ NIST standard, well-reviewed |
| KDF (password) | Scrypt | ✓ Memory-hard, designed against attacks |
| KDF (shared) | HKDF-SHA256 | ✓ RFC 5869, widely used |
| DH | X25519 | ✓ RFC 7748, resistant to timing attacks |

**Implementation:**
- Using `cryptography.io` library (well-maintained, uses OpenSSL/libsodium backends)
- Hardware acceleration available (AES-NI, AVX2)
- Regular security audits by PyCA

**Mitigation:**
- Keep `cryptography` library updated
- Don't roll your own crypto (using battle-tested library ✓)
- Monitor security advisories

**Risk Level:** 🟢 LOW

---

### T6: Key Extraction Attacks

**Scenario:** Attacker tries to extract encryption keys from running process.

**Attack Vectors:**
- Memory dumps
- Core dumps
- Debuggers attached to process
- Memory forensics tools

**Protections:**
- ✓ Keys only in memory during active session
- ✗ No memory encryption (OS/hardware level)
- ✗ No constant-time operations for equality (built into GCM)

**Mitigations:**
- Lock process memory (mlockall on Unix)
- Disable core dumps (core dump limits)
- Disable debugger attachment (ptrace restrictions)
- Use OS security features (DEP, ASLR, code signing)
- Zero memory after use (not implemented in demo)

**Risk Level:** 🟡 MEDIUM

---

### T7: Replay Attacks

**Scenario:** Attacker replays previous API calls or captured data.

**Vulnerable Points:**
- Replaying file share request (files re-shared)
- Replaying login with captured encrypted messages

**Protection Mechanisms:**
- ✓ HTTPS prevents interception
- ✓ Nonces are random and unique per encryption
- ✗ No request signing (relies on TLS)
- ✗ No timestamp validation
- ✗ No request deduplication

**Mitigations:**
- Use HTTPS/TLS (prevents capture)
- Add request nonce/timestamp validation
- Implement idempotency keys
- Rate limiting on API endpoints

**Risk Level:** 🟢 LOW (with HTTPS)

---

### T8: Cryptographic Backdoors

**Scenario:** NSA-style backdoor in cryptographic implementation.

**Risk Assessment:**
- ✓ X25519: Designed specifically against backdoors (eliminating choices)
- ✓ AES: Publicly vetted, no suspicious constants
- ✓ SHA256: Widely analyzed
- ✓ Scrypt: Transparent algorithm, many independent implementations
- ✓ Open source: Code reviewable

**Mitigation:**
- Use well-established algorithms (not custom crypto)
- Use open-source implementations
- Use independently reviewed libraries
- Consider formal verification (research area)

**Risk Level:** 🟢 LOW

---

### T9: Metadata Leakage

**Scenario:** Attacker doesn't need plaintext, just observes usage patterns.

**Visible Information:**
- ✗ Who has files (owner field)
- ✗ Who shares with whom (access patterns)
- ✗ File count and approximate sizes
- ✗ Timing of access
- ✗ Filenames (stored in plaintext)

**Information Leaked:**
- Organizational structure (who collaborates)
- Important files (frequently accessed)
- Relationships and associations
- Schedule patterns (when people work)

**Mitigations:**
- Encrypt filenames
- Add traffic padding/obfuscation
- Use differential privacy on analytics
- Implement dummy operations (to obscure patterns)
- Use cover traffic (random requests)

**Current Risk Level:** 🟡 MEDIUM

---

### T10: Access Control Bypass

**Scenario:** Non-owner tries to decrypt or modify shared files.

**Protection:**
- ✓ File ownership verification
- ✓ Recipient list verification
- ✓ Key separation (each recipient has unique wrapped key)
- ✗ No fine-grained permissions (share = full access)
- ✗ No read-only mode (can be implemented in higher layer)

**Mitigation:**
- Implement capability-based access control
- Support granular permissions (read, write, delete)
- Implement access revocation
- Add audit logging

**Risk Level:** 🟢 LOW (for read), 🟡 MEDIUM (for modifications)

---

### T11: Denial of Service

**Scenario:** Attacker makes system unavailable.

**Vectors:**
- Scrypt takes 100ms-1s per login (resource exhaustion)
- Large file uploads consume storage
- Database bloat from many files
- Unvalidated input causes crashes

**Mitigations:**
- Rate limiting on login attempts
- File size limits
- Storage quotas per user
- Input validation and sanitization
- Database maintenance and cleanup

**Risk Level:** 🟡 MEDIUM

---

### T12: Privilege Escalation

**Scenario:** Non-admin user gains admin access.

**Current System:**
- ✗ No user roles or privilege levels
- ✓ Each user isolated (no inter-user privilege escalation)
- ✗ No admin functions (hypothetical threat)

**Mitigation:**
- Implement role-based access control (RBAC)
- Separate admin API from user API
- Audit admin actions

**Risk Level:** 🟢 LOW

---

## Risk Summary

| Risk | Severity | Likelihood | Impact | Status |
|------|----------|------------|--------|--------|
| Server compromise | Medium | Medium | High | Mitigated |
| Network interception | Low | Low | High | Mitigated (TLS) |
| Client compromise | **Critical** | Medium | **Critical** | ⚠️ Inherent |
| Weak passwords | Medium | Medium | High | Mitigated |
| Broken cryptography | Low | Very Low | **Critical** | Mitigated |
| Key extraction | Medium | Low | High | Partially mitigated |
| Replay attacks | Low | Very Low | Medium | Mitigated (TLS) |
| Backdoors | Low | Very Low | **Critical** | Mitigated |
| Metadata leakage | Medium | High | Medium | ⚠️ Not mitigated |
| Access control bypass | Low | Very Low | Medium | Mitigated |
| Denial of service | Medium | Medium | Low | Mitigated |
| Privilege escalation | Low | Very Low | Medium | Mitigated |

**⚠️ Key Issues:**
1. **Client compromise (T3):** Fundamental limitation of all E2EE systems
2. **Metadata leakage (T9):** Currently not addressed, requires design changes

## Security Properties Achieved

✅ **Confidentiality:** File contents protected from server
✅ **Integrity:** Authentication tags prevent tampering
✅ **Authorization:** Only intended recipients can decrypt
✅ **Forward secrecy potential:** With ephemeral key variants
✅ **Offline access:** Files accessible without server after decryption
❌ **Backward secrecy:** Revocation requires re-encryption
❌ **Perfect forward secrecy:** Keys are static (not ephemeral)
❌ **Metadata privacy:** Filenames and access patterns visible

## Production Deployment Checklist

- [ ] Use TLS 1.3 for all connections
- [ ] Implement password strength requirements
- [ ] Increase Scrypt `n` parameter for security
- [ ] Add request signing and replay protection
- [ ] Implement access logging and audit trails
- [ ] Add file encryption for filenames
- [ ] Implement rate limiting
- [ ] Set up security monitoring and alerting
- [ ] Encrypt database at rest
- [ ] Implement key rotation strategy
- [ ] Add TOTP/MFA support
- [ ] Conduct formal security audit
- [ ] Implement penetration testing
- [ ] Add bug bounty program

## References

### Security Standards

- [NIST SP 800-38D: GCM Mode](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)
- [NIST SP 800-132: PBKDF2](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-132.pdf)
- [RFC 5869: HKDF](https://tools.ietf.org/html/rfc5869)
- [RFC 7748: Elliptic Curves for Security](https://tools.ietf.org/html/rfc7748)

### Threat Modeling

- [STRIDE Threat Model](https://en.wikipedia.org/wiki/STRIDE_(security))
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE/SANS Top 25](https://cwe.mitre.org/top25/)

### E2EE References

- [Signal Protocol Specification](https://signal.org/docs/specifications/)
- [Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/)
- [NaCl/libsodium Design](https://docs.rs/sodiumoxide/)

---

**Threat Model Version:** 1.0
**Last Reviewed:** November 2025
**Next Review:** When significant changes are made
