# dev-harden.sh

Audit and harden your global git configuration with security-focused defaults.

Protects against history rewriting, supply chain attacks, credential theft, and malicious repository exploitation. Runs on macOS and Linux.

## Quick Start

```bash
# Clone and run
git clone https://github.com/YOUR_ORG/git-hardening.git
cd git-hardening
chmod +x dev-harden.sh

# Audit your current config (no changes)
./dev-harden.sh --audit

# Interactive mode — review and approve each change
./dev-harden.sh

# Apply all recommended defaults without prompting
./dev-harden.sh -y
```

On first interactive run, the script asks you to confirm you've reviewed it for safety. If you haven't, it prints instructions for piping it to Claude Code or Antigravity CLI for an automated review.

## What It Does

The script runs in two phases:

1. **Audit** — scans your current `git config --global` and `~/.ssh/config`, prints a color-coded report:
   - `[OK]` already set to the recommended value
   - `[WARN]` set to a non-recommended value
   - `[MISS]` not configured
2. **Apply** — for each non-OK setting, shows what it does and prompts you to accept or skip (or auto-applies with `-y`)

### Settings Applied

| Category | What it does |
|---|---|
| **Identity** | `user.useConfigOnly=true` — prevents commits without explicit identity |
| **Git version** | Checks the installed git against every upstream client-side security release (May 2024 clone RCE, Jan 2025 credential leaks, Jul 2025 submodule RCE) with per-track minimums. Vendor builds such as Apple Git are judged by their upstream base. Config cannot make up for an unpatched git, so this is security tier. Distro-packaged git (dpkg/rpm/apk/pacman) is hygiene tier, since distributions backport fixes without changing the version |
| **Object integrity** | `fsckObjects` on transfer/fetch/receive, `transfer.bundleURI=false`, `fetch.prune=true` |
| **Protocol restrictions** | Default-deny policy: only HTTPS and SSH. Blocks `git://` and `ext://`. The audit computes each protocol's *effective* policy, so an unset key that git already defaults safely is not a finding. `protocol.version=2` is pinned as a preference only |
| **Filesystem protection** | `core.protectNTFS`, `core.protectHFS` (hygiene: they only matter on foreign volumes). `core.symlinks=false` is offered only while git lacks the CVE-2024-32002 fix, interactively, default No. `core.fsmonitor` is no longer pinned; `true` (git's built-in daemon) is fine |
| **Hook control** | Redirects `core.hooksPath` to `~/.config/git/hooks` so hooks planted in a git dir don't run. Trust-gated dispatch stubs forward to a repository's own hooks **only after you opt that repository in** with `git config dev-harden.trustLocalHooks true`. Local config is never transferred by clone. Stubs read hooks from the common git dir, so linked worktrees work |
| **Pre-commit / pre-push hooks** | gitleaks scans the staged diff on commit and **every pushed commit** on push (which catches `--no-verify`, IDE commits, amends and rebases). A new branch is compared against the remote being pushed to, so commits another remote already has are still scanned. Both warn loudly if gitleaks is absent, honour `SKIP_GITLEAKS=1`, then use the same trust-gated dispatch |
| **Repository safety** | `safe.bareRepository=explicit`, `submodule.recurse=false`, detects/removes `safe.directory=*` in any scope |
| **Pull hardening** | `pull.ff=only` — refuses non-fast-forward pulls. (`merge.ff=only` is no longer set: it blocks ordinary merges and protects against nothing `pull.ff` misses) |
| **Transport security** | Rewrites `http://` to `https://`, enforces `http.sslVerify=true`, flags URL-scoped `http.<url>.sslVerify=false`. Reports whether the TLS library behind git's HTTPS transport can do post-quantum key exchange (advisory: on macOS it cannot) |
| **Post-quantum key exchange** | Audits the effective SSH `KexAlgorithms` and puts the hybrid exchanges (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) first, keeping the classical fallback. Refusing classical exchange outright is an interactive opt-in that `-y` never applies, because it locks out servers without one. See [Post-quantum readiness](#post-quantum-readiness) |
| **Environment overrides** | Flags `GIT_SSL_NO_VERIFY`, a `GIT_ALLOW_PROTOCOL` listing anything but `https`/`ssh`, a `GIT_SSH_COMMAND` (or `core.sshCommand`) that disables host key checking, and injected config (`GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`) that silently defeat these settings, in the live environment and in shell rc files |
| **Credential storage** | Platform-detected secure helper (`osxkeychain` on macOS, `libsecret` on Linux). Audits **every** helper git will run, from the system and global scopes and URL-scoped `credential.<url>.helper` entries, and replaces a plaintext `store` wherever it comes from |
| **Secret inventory** | Scans for plaintext developer credentials beyond SSH keys (AWS keys in `credentials` *and* `config`, gcloud's `credentials.db`, Azure CLI token cache, Vault, rclone, wrangler, Netlify, Vercel, Fly.io, registry tokens, kubeconfig, Docker, DB passwords, tokens embedded in `~/.gitconfig`, secrets pasted into shell history, `~/.git-credentials`, `~/.netrc`, `.env` …); reports kind+path only, offers `chmod 600`, prints 1Password migration steps (see below) |
| **Global gitignore** | Creates `~/.config/git/ignore` with patterns for secrets, credentials, and OS/IDE artifacts. An existing global gitignore (including git's default location with `core.excludesFile` unset) is never overwritten; missing secret patterns are appended |
| **Write protection** | Flags the hooks directory, hooks, `~/.ssh` and global git config files when other users can write to them, and removes that write access on apply |
| **Defaults** | `init.defaultBranch=main` |
| **Forensic readiness** | Extended reflog retention (`gc.reflogExpire=180.days`, `gc.reflogExpireUnreachable=90.days`). Trade-off: a secret amended or rebased away also stays recoverable for longer, so rotate it and expire the reflog in that repo |
| **Commit signing** | SSH-based signing; interactive wizard lets you pick any key from a connected agent (1Password/Bitwarden/gpg) or disk — hardware-backed first — or generate one. Afterwards it tells you to register the key as a **Signing key** on GitHub/GitLab (otherwise commits show "Unverified"). `--reset-signing` can revoke the old key locally via `gpg.ssh.revocationFile` |
| **SSH hardening** | `StrictHostKeyChecking=accept-new`, `HashKnownHosts=yes`, `IdentitiesOnly=yes` (guarded against dangling `IdentityFile`/agent lockout), `ForwardAgent=no`, `AddKeysToAgent 8h` (file keys leave the agent after a working day), optional `IdentityAgent` for a vault socket that actually holds keys. `PubkeyAcceptedAlgorithms` is no longer set: it only picks algorithms for your own keys, so it offered no downgrade protection |
| **SSH key hygiene** | Audits on-disk and agent-held keys for weak types (DSA, ECDSA, short RSA) and labels each key as classical or post-quantum hybrid (`mldsa44-ed25519`); flags unencrypted on-disk private keys (FIDO `-sk` handles are recognised as hardware-backed, not plaintext) |
| **Visibility** | `log.showSignature=true` |

A config backup is saved to `~/.config/git/pre-harden-backup-<timestamp>.txt` before any changes.

### Signing Setup

The interactive wizard presents **one list of every signing key it can find** and lets you choose:

- **Existing keys** — held in a connected SSH agent (1Password, Bitwarden, gpg-agent, or a forwarded agent) *and* on disk (`~/.ssh/*.pub` plus `IdentityFile`-referenced keys), with **hardware-backed (`-sk`) keys listed first**. Pick one by number.
- **Generate** — a new software `ed25519` key, a hardware-backed FIDO2 (`ed25519-sk`/`ecdsa-sk`) key with touch-to-sign, or, on OpenSSH 10.6+, a post-quantum hybrid `mldsa44-ed25519` key. If no hardware-backed key exists, that option is flagged as recommended. The hybrid key is offered, not recommended: forges and vault agents are still adding support for it.

It then configures `user.signingkey` (a literal `key::ssh-ed25519 …` value for agent keys, so no private key file is needed on disk), `commit.gpgsign`, `tag.gpgsign`, and `tag.forceSignAnnotated`; writes `~/.config/git/allowed_signers` for local verification; and offers a sign/verify round-trip check.

Signing is **agent-aware**: git signs commits with the agent at `SSH_AUTH_SOCK`, so if you pick a key held in a *different* agent (e.g. a Bitwarden key while `SSH_AUTH_SOCK` points at 1Password), the wizard warns you with the exact `export SSH_AUTH_SOCK=…` needed for signing to work. Tested FIDO2 hardware is listed under [Signing with FIDO2 hardware keys](#signing-with-fido2-hardware-keys) below.

With `-y`, the script adopts a single available key non-interactively when there is exactly one; otherwise it prepares signing config without enabling it (so commits aren't broken).

**Privacy note:** The signing wizard warns that reusing the same signing key across personal and work accounts enables cross-platform identity correlation (OSINT risk). For identity separation, generate dedicated keys per context and use git's `includeIf` for per-org config.

### Agent-Backed Keys (1Password / Bitwarden) — Quick Start

The goal: working signing **and** authentication with **zero plaintext private keys on disk**. The private key stays inside your vault's SSH agent; the script audits and configures around it. (Background and threat model: [`docs/REASONING.md` → "Agent-Backed Keys"](docs/REASONING.md).)

1. **Enable the SSH agent in your vault app.**
   - **1Password:** Settings → Developer → "Use the SSH agent". 1Password exposes a socket and asks for biometric/Touch ID approval per use.
   - **Bitwarden:** Settings → enable "SSH agent". Bitwarden exposes `~/.bitwarden-ssh-agent.sock`.

2. **Point ssh at the vault socket.** Add to `~/.ssh/config` (or let your vault app manage it):
   ```
   # 1Password (macOS)
   Host *
     IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
   ```
   On Linux/Bitwarden, set `SSH_AUTH_SOCK` (or `IdentityAgent`) to the agent socket your app prints.

3. **Confirm the agent holds your key** (read-only; never exposes private material):
   ```bash
   ssh-add -L          # lists public keys the agent can sign with
   ```

4. **Run the audit.** The script probes reachable agents read-only, lists their keys, and configures signing without needing any `~/.ssh/id_*` private file:
   ```bash
   ./dev-harden.sh --audit      # then drop --audit to apply
   ```
   - Signing is configured with `user.signingkey = key::ssh-ed25519 …` (the literal public key — no file on disk).
   - Before applying `IdentitiesOnly yes`, the script offers to write **public-key stubs** (`~/.ssh/<name>.pub`, public material only) so agent keys keep being offered. Decline and it skips the directive rather than locking you out.

5. **(Optional) migrate an existing on-disk key into the vault** with `--migrate`: it prints the import steps, and *after* the agent shows the imported key, offers to remove the plaintext private file (interactive only, default **No**, never in `-y`; the `.pub` stub is kept).

**Inside a forwarded SSH session** (`SSH_AUTH_SOCK` set with `SSH_CONNECTION`/`SSH_TTY`), the script labels the agent "forwarded" and makes no file-based assumptions. Forward your agent only to hosts you trust — anyone who can read the forwarded socket can borrow (not extract) your key for the life of the connection.

## Moving secrets into 1Password

`dev-harden.sh` includes a **Secret Inventory** that scans for plaintext developer credentials beyond SSH keys — `~/.aws/credentials`, cloud-CLI tokens, package-registry tokens, kubeconfigs, database passwords, and `.env` files. For each it reports the **kind and path** (never the value), offers to `chmod 600` any group/world-readable file, and prints the exact 1Password next step. It never reads a secret value into output, never creates vault items, and never deletes a credential file. (Rationale: [`docs/REASONING.md` → "Plaintext Secret Inventory"](docs/REASONING.md).)

```bash
# Read-only: list plaintext credentials and their migration steps
./dev-harden.sh --audit

# Deeper project trees? Raise the .env walk depth (default 4)
./dev-harden.sh --audit --scan-depth 6
```

The advisor tailors each step to whether the 1Password CLI (`op`) is installed:

- **Shell-plugin CLIs** (`aws`, `gh`, `glab`, `terraform`, `vault`, `stripe`, `openai`, `vercel`, `circleci`) — initialize the 1Password shell plugin, then delete the plaintext:
  ```bash
  op plugin init aws          # authenticates the CLI through 1Password
  rm ~/.aws/credentials       # printed as a follow-up — you run it
  ```
- **Config-file CLIs** (kubeconfig, docker, npm, pypi, netrc, pgpass, maven, cargo, composer, rubygems, gcloud) — use a 1Password secret-reference template so the config reads from the vault at runtime:
  ```bash
  # Replace the literal token with an op:// reference, then run the tool via op
  op inject -i ~/.npmrc.tpl -o ~/.npmrc      # ‡ idiomatic — confirm with op --help
  ```
- **`.env` / dotfile tokens** — keep secrets out of the file with `op run`:
  ```bash
  op run --env-file=.env -- your-command     # values resolved from op:// references
  ```
- **SSH / GPG keys** — use the agent path above, not a file.

If `op` is not installed, the advisor prints the install pointer (<https://developer.1password.com/docs/cli/get-started/>) and still prints each per-finding step. The inventory's `.env`/dotfile findings are hygiene-tier and do **not** fail `--audit`; long-lived cloud and registry credentials are security-tier and do.

## Usage

```
dev-harden.sh [OPTIONS]

Options:
  --audit          Audit only, no changes (exit code 2 if security issues found)
  -y, --yes        Auto-apply all recommended defaults (never deletes anything)
  --reset-signing  Remove signing config (interactive deletion of *_signing keys)
  --migrate        Guided migration of on-disk private keys to a vault SSH agent
  --scan-depth N   Depth below $HOME for the .env secret-inventory walk (default 4)
  --help, -h       Show help
  --version        Show version
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | All OK, or changes applied successfully |
| 1 | Error (missing dependencies, etc.) |
| 2 | Audit found security-tier issues (`--audit` mode). Hygiene and preference items are reported but never fail the gate, and nothing `-y` deliberately skips counts as security tier, so `-y` followed by `--audit` passes on a machine without plaintext credentials |

## Requirements

- `git` >= 2.34.0 (required for SSH signing)
- `ssh-keygen`
- Bash 3.2+ (compatible with macOS default bash)

Optional:
- `gitleaks` for pre-commit secret scanning (hook is installed regardless; scans run only if gitleaks is on `$PATH`)
- `ykman` or `fido2-token` for FIDO2 hardware key detection

## Threat Model

### What this protects against

- **History rewriting** — `pull.ff=only` refuses non-fast-forward pulls, making force-pushed changes visible
- **Object injection** — `fsckObjects` validates every object transferred, catching corruption or malicious payloads
- **Protocol downgrade** — blocks plaintext `git://` and dangerous `ext://` protocol
- **Hook-based RCE** — redirects hook execution away from repo-local `.git/hooks/`; a repository's own hooks run only after you trust that repository (`git config dev-harden.trustLocalHooks true`). This blocks hooks dropped by clone-time file-write bugs. It cannot stop a hostile `.git/config` you unpacked yourself from a tarball, which can set `core.fsmonitor` or a local `core.hooksPath`. Never run git inside a git dir you did not create
- **Known git CVEs** — flags a git older than its track's security-release minimum (Apple's bundled git included)
- **Submodule attacks** — disables auto-recursion; submodules must be explicitly initialized
- **Credential theft** — ensures secure credential storage, warns about plaintext `store`, and runs a Secret Inventory that detects plaintext developer credentials beyond SSH keys (`~/.aws/credentials`, cloud-CLI and registry tokens, kubeconfigs, database passwords, `.env` files), tightens their permissions, and prints 1Password migration steps
- **Plaintext private keys** — flags unencrypted `~/.ssh` private keys and steers toward vault-backed SSH agents (1Password/Bitwarden) so no plaintext key need live on disk
- **Secret leakage** — gitleaks blocks commits containing secrets before they enter git history, and blocks pushes whose commits contain one (the last client-side gate)
- **Commit impersonation** — SSH signing proves key possession (anyone can fake `user.name`/`user.email`)
- **Filesystem tricks** — NTFS/HFS+ path protections for checkouts onto foreign volumes, and `core.symlinks=false` as a stopgap on a git too old for the CVE-2024-32002 fix
- **Weak SSH keys** — audits and warns about DSA, ECDSA, and short RSA keys
- **Recorded SSH sessions decrypted later** — prefers a hybrid post-quantum key exchange, and can refuse classical exchange on request

### What this does NOT protect against

- A compromised machine (malware can use cached keys)
- Malicious code from an authorized signer
- Historical unsigned commits (signing is not retroactive)
- Server-side misconfigurations (see admin recommendations printed by the script)
- A future forgery of classical signatures: ed25519 and FIDO2 keys are not post-quantum, and no hardware-backed post-quantum SSH key exists yet
- Recorded HTTPS traffic where the TLS library or the server lacks a hybrid key exchange (git on macOS, and github.com over HTTPS as probed in December 2026)

## Post-quantum readiness

A session recorded today can be decrypted once its classical key exchange is broken, so key exchange is where post-quantum cryptography matters first. dev-harden handles it in three steps:

| Step | Behaviour |
|---|---|
| **Prefer** | The audit reads the effective SSH `KexAlgorithms`. If a hybrid exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) is supported but not first, that is a security-tier finding and apply (including `-y`) puts it first. The classical fallback stays. |
| **Enforce** | Interactively you can refuse classical key exchange for every host. The prompt defaults to No and `-y` never applies it: in December 2026 Azure DevOps and AWS CodeCommit offered no hybrid exchange, so they need a per-host exception first. |
| **Report** | A client without any hybrid exchange (OpenSSH before 8.5) is a hygiene finding. Whether git's HTTPS library can do a hybrid exchange is printed as an advisory. |

Signing and authentication keys are a slower migration, because a signature cannot be forged retroactively. The hybrid `mldsa44-ed25519` key type from OpenSSH 10.6 is recognised everywhere and can be generated from the signing wizard. It is not the default: no security key or vault agent holds one yet, and not every forge accepts it. Existing ed25519 and FIDO2 keys stay `[OK]` and are labelled "classical".

OpenSSH's hybrids use ML-KEM-768 and ML-DSA-44, which is below the ML-KEM-1024 and ML-DSA-87 that CNSA 2.0 asks for. dev-harden does not make a machine CNSA 2.0 compliant. The reasoning and the probe results are in [docs/REASONING.md](docs/REASONING.md#post-quantum-readiness).

## Admin Recommendations

The script prints (but does not apply) server/org-level recommendations:

- Restrict force-pushes server-side
- Use fine-grained, short-lived tokens in CI/CD
- Clone untrusted repos with `--no-recurse-submodules`

The signing-specific recommendations below are printed **only when you have a signing key configured**:

- Enable "require signed commits" on protected branches
- Enable GitHub/GitLab vigilant mode
- Maintain an allowed signers file in repos
- Use separate signing keys per org to prevent cross-platform identity correlation (OSINT)

## Signing with FIDO2 hardware keys

The signing wizard (see [Signing Setup](#signing-setup)) can generate a hardware-backed `ed25519-sk`/`ecdsa-sk` key with touch-to-sign when a FIDO2 authenticator is detected (via `ykman`, `fido2-token`, or USB/HID probing). These combinations of hardware and OS have been tested:

| Hardware | Firmware | OS | works? |
|----------|----------|----|--------|
| [Yubico Security Key USB C NFC](https://support.yubico.com/s/article/Security-Key-C-NFC) | 5.4.3 | macOS Tahoe | Yes |
| [Yubico Security Key USB C NFC](https://support.yubico.com/s/article/Security-Key-C-NFC) | 5.4.3 | Debian 13 Trixie |  |
| [Yubico Security Key USB C NFC](https://support.yubico.com/s/article/Security-Key-C-NFC) | 5.4.3 | Fedora 42 | Yes |
| [Yubico Security Key USB A NFC](https://support.yubico.com/s/article/Security-Key-NFC) | 5.4.3 | macOS Tahoe | Yes |
| [Yubico Security Key USB A NFC](https://support.yubico.com/s/article/Security-Key-NFC) | 5.4.3 | Debian 13 Trixie |  |
| [Yubico Security Key USB A NFC](https://support.yubico.com/s/article/Security-Key-NFC) | 5.4.3 | Fedora 42 | Yes |
| [Yubico Security Key USB A NFC](https://www.yubico.com/products/security-key-by-yubico/usb-a-nfc/) | 5.0.2 | macOS Tahoe | Yes |
| [Yubico Security Key USB A NFC](https://www.yubico.com/products/security-key-by-yubico/usb-a-nfc/) | 5.0.2 | Debian 13 Trixie |  |
| [Yubico Security Key USB A NFC](https://www.yubico.com/products/security-key-by-yubico/usb-a-nfc/) | 5.0.2 | Fedora 42 | Yes |
| [Yubico YubiKey 5C nano](https://support.yubico.com/s/article/YubiKey-5C-Nano) | 5.4.3 | macOS Tahoe | Yes |
| [Yubico YubiKey 5C nano](https://support.yubico.com/s/article/YubiKey-5C-Nano) | 5.4.3 | Debian 13 Trixie | Yes |
| [Yubico YubiKey 5C nano](https://support.yubico.com/s/article/YubiKey-5C-Nano) | 5.4.3 | Fedora 42 | Yes |
| [Yubico YubiKey 5 NFC](https://support.yubico.com/s/article/YubiKey-5-NFC) | 5.1.2 | macOS Tahoe | Yes |
| [Yubico YubiKey 5 NFC](https://support.yubico.com/s/article/YubiKey-5-NFC) | 5.1.2 | Debian 13 Trixie| Yes  |
| [Yubico YubiKey 5 NFC](https://support.yubico.com/s/article/YubiKey-5-NFC) | 5.1.2 | Fedora 42| Yes |
| [SoloKeys Solo 1 Tap USB-A](https://solokeys.com/collections/all/products/solo-tap-usb-a-preorder) |  | Ubuntu 24.04 | Yes |
| [SoloKeys Solo 1 Tap USB-A](https://solokeys.com/collections/all/products/solo-tap-usb-a-preorder) |  | Debian 13 Trixie | Yes |
| [SoloKeys Solo 1 Tap USB-A](https://solokeys.com/collections/all/products/solo-tap-usb-a-preorder) |  | Fedora 42 | Yes |
| [SoloKeys Solo 1 Tap USB-A](https://solokeys.com/collections/all/products/solo-tap-usb-a-preorder) |  | macOS Tahoe | Yes |
| [HYPERSECU HyperFIDO mini](https://033c2a7e-e1da-473d-a255-6132a1d3aa6e.filesusr.com/ugd/5aae8d_f4e8a196a99f45b1859e201a7cb40962.pdf) |  | macOS Tahoe | Yes |
| [HYPERSECU HyperFIDO mini](https://033c2a7e-e1da-473d-a255-6132a1d3aa6e.filesusr.com/ugd/5aae8d_f4e8a196a99f45b1859e201a7cb40962.pdf) |  | Ubuntu 24.04 | Yes |
| [HYPERSECU HyperFIDO mini](https://033c2a7e-e1da-473d-a255-6132a1d3aa6e.filesusr.com/ugd/5aae8d_f4e8a196a99f45b1859e201a7cb40962.pdf) |  | Debian 13 Trixie | |
| [HYPERSECU HyperFIDO mini](https://033c2a7e-e1da-473d-a255-6132a1d3aa6e.filesusr.com/ugd/5aae8d_f4e8a196a99f45b1859e201a7cb40962.pdf) |  | Fedora 42 | Yes |


## Running Tests

```bash
# Init test framework submodules (first time only)
git submodule update --init --recursive

# Unit tests (BATS) — runs in isolated $HOME, never touches real config
./test/run.sh

# Interactive tests (tmux) — tests the full interactive flow on macOS/Linux
./test/run-interactive.sh

# Guide doctests — every fenced block in the EC2/1Password guide
./test/guide/doctest.sh

# Instance tier — verify TPM sealing claims on a real NitroTPM EC2 box (billable)
./test/instance/create-test-instance.sh --create --region us-east-2   # stand one up
./test/instance/run-instance-tests.sh   --region us-east-2            # run the tests
./test/instance/create-test-instance.sh --destroy --region us-east-2  # tear it down

# Full e2e matrix — containers + interactive tests across distros
# Requires docker or podman
./test/e2e.sh                                    # All distros + host
./test/e2e.sh --skip-host ubuntu                 # Single distro, skip host
./test/e2e.sh --runtime podman --skip-host       # All distros via podman
./test/e2e.sh --rebuild alpine                   # Force image rebuild
```

| Test tier | What it covers | Requirements |
|-----------|---------------|--------------|
| `test/run.sh` | 346 BATS unit tests — config audit, apply, hooks, git version, signing, agent/key detection, secret inventory, migration | `bats-core` submodule |
| `test/run-interactive.sh` | 5 tmux-driven tests — full accept, identity guard, safety gate, signing generate/skip | `tmux` |
| `test/guide/doctest.sh` | 22 doctests — every fenced block in the EC2/1Password guide is parsed, linted, or executed against stub `op`/`secretspec`/`aws`/`ssh` with secret-leak assertions ([details](test/guide/README.md)) | `ssh`; optional `shellcheck`, `python3`, `systemd-analyze` |
| `test/instance/` | 24 checks on a real NitroTPM instance — TPM seal/unseal round-trip, `LoadCredentialEncrypted` delivery, `$CREDENTIALS_DIRECTORY` ramfs/privacy, IMDSv2, Parameter-Store Deny — run over SSM, no inbound ports ([details](test/instance/README.md)) | AWS creds; the box is billable |
| `test/e2e.sh` | Container matrix (Ubuntu, Debian, Fedora, Alpine, Arch) + host interactive | `docker` or `podman` |

All tests run in isolated environments and never modify your real git or SSH configuration.

## License

MIT
