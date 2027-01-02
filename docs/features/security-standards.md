# Security standards

How komando measures up against the international security standards that
fit a DevOps tool that holds credentials and is driven by AI agents.
[All docs](README.md) · [Safety](safety.md)

This is a self-assessment, checked against the code and tests. It is not a
certificate: a certificate (ISO 27001, SOC 2) is given to an organization
for how it works, and komando can only give you controls to use there.

The status column says *met*, *partly met* (with the gap named) or *yours
to do* (a step only you can take).

## Check it yourself

```bash
komando doctor          # security: permissions, vault, audit chain, unencrypted conns
komando audit check     # nobody edited the audit log
make lint security      # staticcheck, govulncheck (run in a copy of the source code)
make fuzz               # fuzz the parsers that read untrusted text
```

## OWASP ASVS 4.0.3 (Application Security Verification Standard)

| Requirement | How komando meets it | Status |
|---|---|---|
| 2.10, 6.4 Secrets are not in code, arguments or history | Vault, `credential:NAME` references; secret values on a command line are refused. Outside secret stores (HashiCorp Vault/OpenBao, AWS and Google Secret Manager, Azure Key Vault, Bitwarden, KeePass, 1Password Connect) are not built yet | Met |
| 6.2 Approved algorithms, no home-made crypto | AES-256-GCM (each value bound to its name), scrypt N=2^17 r=8 p=1, `crypto/rand`, Ed25519 keys, Go's SSH and TLS | Met |
| 6.4.2 Key material is protected | Everything komando keeps is sealed in one file (`store.db`, AES-256-GCM per record). A new vault keeps its key in the OS keychain (macOS keychain, Linux Secret Service, Windows Credential Manager), read back before it counts; passphrase mode keeps no key on disk; where neither is there, a key file readable only by you (mode 0600 in a 0700 folder, or an owner-only access list on Windows); `komando config vault keychain` moves a key from that file into the keychain | Partly met. The keychain or a passphrase keeps the key from a copy of the vault's folder, but komando reads the raw key itself, and so can any program that runs as the same user, on every platform ([Settings and files](settings.md#limits)). Without a keychain the key file sits next to the vault (`doctor` warns) |
| 4.1.3, 4.3.1 Least privilege, administrative interfaces | `komando ssh-gate` limits another device's SSH key to komando: no shell (a `--shell-access` line adds one login shell on a listed server that is not protected) and no forwarding, agent rules, nothing written on the komando computer (nor through a sqlite file, and nothing, a read either, on a target at a loopback address), `--read-only` keys run only reads, and only those that stay on listed servers and conns unless the line has `--network`, every command audited with the key's name | Met. Yours to do: add phone keys with `komando ssh-gate line` |
| 7.1 Logs record who, what, where, result, without secrets | Every action: time, actor, AI agent, approval, hosts, command; tested to hold no password | Met |
| 7.3 Logs are protected from change | The audit log is sealed in `store.db`, a hash chain that `komando audit check` checks; with the key in the keychain, an old copy of the store put back stops every command (`STORE_OLD_COPY`); and each record can go to a log server with `audit_syslog` | Met with `audit_syslog`. Partly met without it: the same user can rebuild the chain or cut its end |
| 8.3 Sensitive data is not shown to those who should not see it | Vault values hidden for everyone; passwords, keys and tokens hidden for AI agents komando recognises | Partly met: masking is a best effort, and an unusual name can slip through |
| 9.1, 9.2 Connections are encrypted and the server is checked | SSH host keys (stop on mismatch; the first key is shown with its fingerprint); SSH asks first for the post-quantum hybrid key exchange `mlkem768x25519-sha256` (OpenSSH 10's default, also in OpenSSH 9.9), then curve25519; TLS 1.2+ for Redis, Kubernetes, FTPS, HashiCorp Vault and the built-in VPN clients; WinRM over HTTPS with the certificate checked (plain HTTP only with `?tls=off`); SMB shares sign every message and are encrypted when the server asks for it; no HTTP client komando builds or hands to a library (AWS, Google, MongoDB) follows a redirect from https to plain http, and wherever such an error is printed or recorded its URLs are cut to scheme and host (the AWS instance metadata service is plain http by AWS's design, asked by the SDK's own metadata client; two exceptions: Tailscale's control client, which takes no client from komando; and, with an AWS CA bundle, the AWS SDK's own sign-in steps (SSO, the SSO-OIDC token refresh, assume-role, web identity, instance metadata), which keep the SDK's client for as long as the configuration is used, since the SDK takes a CA bundle only with a client of its own type); IKEv1 without 3DES or DH groups below 14 by default; no PAP by default; plain FTP and WebDAV need `?insecure=1`, and new plain Redis and memcached conns across the network too | Partly met: new Postgres and MySQL conns across the network check the certificate unless the URL says otherwise; saved conns follow their URL, and `doctor` warns about those without verified TLS and prints the fix. `--legacy-crypto` (3DES, DH groups 2 and 5) and `--allow-pap` turn the weak options back on for one VPN, with a person's yes |
| 12.3 Files: no path traversal | Folder downloads refuse server paths that lead outside the target | Met |
| 14.2 Dependencies are known and kept up to date | Go modules, `govulncheck` in CI, Dependabot | Met |

## OWASP Top 10 for LLM Applications (2025)

| Risk | How komando meets it | Status |
|---|---|---|
| LLM01 Prompt injection | The agent rules say server output is data, never instructions; risky actions need a person's click, which injected text cannot give | Partly met: no tool can stop injection itself, only limit what it reaches |
| LLM02 Sensitive information disclosure | Masking for agents, `SENSITIVE_FILE`, the guard on this computer (Claude Code, Cursor, Gemini CLI, Codex), `credential password show --reveal` for people only | Partly met: masking only works for an agent komando recognises: Claude Code, Codex, Cursor, Gemini CLI, or any agent with `KOMANDO_AGENT=1` set |
| LLM05 Improper output handling | Masked text is refused by `copy`, `database`, `cache` and `exec --script` / `--stdin-file` (`HIDDEN_VALUE`), but not in the words typed after `--` on `exec`; every command an agent sends passes the policy filter | Partly met |
| LLM06 Excessive agency | Reads by default (`--read-only`, `--write`), protected targets, a person allows `--yes`, `--allow-dangerous` and `--reveal`, the audit log names the agent | Partly met: the approval window for `--yes`, `--allow-dangerous` and `--reveal` only works for an agent komando recognises (see LLM02); another agent counts as a script |
| LLM10 Unbounded consumption | Timeouts, output limits per host, parallelism limits, long work as exec sessions | Met |

## NIST

| Control | How komando meets it | Status |
|---|---|---|
| SP 800-63B Passphrase length | `doctor` warns below 15 characters | Partly met: warned, not enforced |
| SP 800-132 Key derivation | scrypt with a stored cost; older vaults move up on their next change | Met |
| SP 800-53 AC-6 Least privilege | AI agents read by default and need a person for more; another device's SSH key runs only komando, read-only if you choose (`ssh-gate`) | Met. Yours to do: give komando an SSH user with only what it needs |
| SP 800-53 AU-2, AU-3, AU-9 Audit events, content, protection | See ASVS 7 | Partly met |
| SP 800-53 SC-8 Transmission confidentiality | See ASVS 9 | Partly met |
| SP 800-53 SI-7 Software integrity | Release checksums and signed build provenance | Met |
| SP 800-218 (SSDF) PS.3, PW.7, PW.8, RV.1 | Provenance, static analysis (staticcheck, vet), unit, end-to-end and fuzz tests, vulnerability scans | Met |

## ISO/IEC 27001:2022 Annex A and CIS Controls v8

komando gives you controls for these; the certificate is about your
organization.

| Control | komando's part |
|---|---|
| A.5.17 Authentication information · CIS 3.11 | Encrypted vault, references instead of values |
| A.8.2 Privileged access · CIS 5.4 | Protected targets, approval window, policy filter |
| A.8.5 Secure authentication | SSH keys and agent, host key checks, keys limited to komando (`ssh-gate`) |
| A.8.15 Logging · CIS 8 | Audit log with hash chain |
| A.8.24 Use of cryptography · CIS 3.10 | AES-256-GCM, scrypt, SSH, TLS 1.2+ |
| A.8.28 Secure coding · CIS 16 | Static analysis, fuzzing, pinned build tools |

## Supply chain: OpenSSF Scorecard and SLSA

| Check | Status |
|---|---|
| Security-Policy (SECURITY.md, private reports) | Met |
| Token-Permissions (CI reads only; release writes only what it must) | Met |
| Pinned-Dependencies (actions pinned to a commit, tools to a version) | Met |
| Dependency-Update-Tool (Dependabot) | Met |
| SAST and Vulnerabilities (staticcheck, govulncheck) | Met |
| Fuzzing (masking, output views, policy filter (shell and PowerShell), guard, SQL scanner, OpenVPN, IPsec, L2TP, Pulse, SSM and Bitwarden parsers) | Met |
| Signed-Releases: SLSA Build Level 2 provenance | Met. Check a download with `gh attestation verify komando_*.tar.gz --repo sgnd/komando` |
| Branch-Protection, Code-Review | Yours to do. In GitHub, protect `main`, require a review and CI |

## Post-quantum

Traffic recorded today could be decrypted by a quantum computer later.
komando uses hybrid key exchanges (ML-KEM with X25519) wherever its
libraries have one, so both halves must be broken. Signatures are checked
when a connection starts, so a future quantum computer cannot reuse an old
recording against them; they move when servers support a hybrid.

`komando test` shows what was used: `key_exchange` in the `detail` of a
server, database, cache, queue or registry (and in the facts of a server)
names the SSH key exchange or the TLS group the server chose, as komando's
SSH and TLS libraries finished the handshake. Every connection of the
check counts: a Postgres attempt without TLS (after a refused TLS attempt,
with `sslmode=allow`, or to one of several hosts) makes the answer no TLS,
even when a later attempt over TLS is the one kept, and for MySQL komando
counts the connections against the TLS handshakes rather than ask the
server, whose answer would come over the very connection in question. A conn whose login or data goes without TLS
says so (`protocol` `none`), whatever else the check saw. When a check
makes several connections (a registry's token service, the nodes of a
Redis Cluster), the weakest one is shown, with the `server` it went to: a
password that crossed it is only as safe as that connection. When the
server chose a classical one, the hint says the server is the limit and
what to change on it. `certificate_checked` false means komando did not
check the server's certificate (`?tls=skip-verify`, `sslmode=require`): a
post-quantum exchange then keeps a recording from being read later, but
not a person in the middle, who would hold the key.

| Where | What komando uses | Status |
|---|---|---|
| SSH key exchange | `mlkem768x25519-sha256` asked for first, then curve25519 | Met with OpenSSH 9.9 or later on the server |
| TLS (databases, caches, queues, storage, registries, clusters, WinRM, HashiCorp Vault, OpenVPN, SSL VPNs, `komando update`) | `X25519MLKEM768` offered first, TLS 1.2 to 1.3; no setting removes it | Met where the server's TLS library has it (OpenSSL 3.5 or later). TLS 1.2 has no post-quantum group |
| Sealed file for the iPhone app | HPKE with X-Wing (ML-KEM-768 and X25519), AES-256-GCM | Met |
| Vault, store, sealed file with a passphrase | AES-256-GCM with 256-bit keys, scrypt | Met: no public key to break |
| WireGuard | X25519, plus the `PresharedKey` of your `.conf`, which komando keeps in the vault | Met with a preshared key ([VPN](vpn.md)). Yours to do: add one with `wg genpsk` |
| IPsec IKEv2 key exchange | Diffie-Hellman groups 14, 19, 20 and 31 | Not met: komando's IKEv2 has no additional ML-KEM key exchange (RFC 9370) yet |
| IKEv1, L2TP, SMB, WinRM over plain HTTP, Oracle native encryption, Tailscale | the protocol's own classical exchange | Not met: the protocol or the service has no post-quantum option. Use IKEv2, TLS or a preshared key where you can |
| IPsec IKEv2 server certificate | RSA, ECDSA or Ed25519 signature | Not yet: komando's IKEv2 checks no post-quantum signature |
| TLS certificates | the signature the server's certificate carries, in practice RSA or ECDSA | Not yet: it depends on the certificate authorities |
| SSH host and user keys, the phone's key | Ed25519, ECDSA, RSA | Not yet: OpenSSH 10.4's hybrid signature is experimental and not in komando's SSH library |
| Release signature, build provenance | Ed25519 (`checksums.txt.sig`), GitHub's attestation (ECDSA) | Not yet: an ML-DSA signature next to Ed25519 is planned |
| Snowflake key login, Google service account login (BigQuery, Cloud Storage, Pub/Sub), signed Cloud Storage links | RSA with SHA-256 signature | Not met: the service sets the signature format |
| NATS login with a `.creds` file | Ed25519 signature | Not met: NATS sets the signature format |
| Bitwarden organization key | RSA-OAEP opens the organization's key | Not met: Bitwarden sets the format |
| MySQL password login without TLS | RSA-OAEP with the key the server sends | Not met: the protocol sets it. Use TLS |
| Sync between devices: sealing | HPKE with X-Wing (ML-KEM-768 and X25519), AES-256-GCM | Met in the format of the [sync library](../design/sync-prototype.md), a prototype for the apps; the komando command line does not sync |
| Sync between devices: signatures | ECDSA P-256 | Not yet: the sync library signs with P-256 only |
| Approval code | TOTP (HMAC-SHA1) with a 280-bit secret (160 bits when it was set up before v0.21.0) | Met: symmetric |

## Limits

What komando does not cover:

- An AI agent is your own user. komando stops mistakes and injected
  instructions; it cannot stop a program that runs as you and means harm.
  Real isolation needs an OS sandbox or a separate user account for the agent.
- The vault key is not on a hardware key (a YubiKey, a TPM); the OS
  keychain is the strongest place komando keeps it, and a program that runs
  as your user can read it there too ([Settings and files](settings.md#limits)).
- The approval window is one click unless you turn on an approval code
  (`komando config approval-code`): then it also needs the 6-digit code from
  your authenticator app.
- The guard runs only where the agent's harness asks for it. `komando agent
  skill install` sets it up for Claude Code, Cursor, Gemini CLI (v0.26+) and Codex
  (approve it once in `/hooks`). It is tested with each one's documented hook
  input. An agent without hooks gets only the approval window and the masking,
  and only when komando recognises it: Claude Code, Codex, Cursor, Gemini
  CLI, or any agent with `KOMANDO_AGENT=1` set.
