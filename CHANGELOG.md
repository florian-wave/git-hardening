# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

Addresses two external reviews of the 1.0.0 baseline. The first: the hook redirect was undone by its own dispatch stubs, `-y` followed by `--audit` could never pass, and the audit lacked a patched-git check. The second: paths with spaces broke `~/.ssh/config`, commented `Host *` blocks hid insecure SSH settings, the pre-push scan could be sidestepped through a second remote, and apply could overwrite a gitignore or stall under `-y`.

### Security
- **Dispatch stubs no longer run hooks planted in a git dir.** Every stub forwarded to `.git/hooks/<name>` unconditionally, so a hook dropped by a clone-time file-write bug ran exactly as if `core.hooksPath` were unset. Stubs, and the pre-commit hook, now forward only when the repository opted in through local config (`git config dev-harden.trustLocalHooks true`), which clone never transfers. Untrusted repositories print a one-line notice instead. The audit flags pre-1.1 stubs at security tier, and apply upgrades every hook this script installed (including those from the `git-harden.sh` era) while leaving user-managed hooks alone
- Stubs look up hooks via `git rev-parse --git-common-dir`, so linked worktrees reach the repository's hooks
- **New git version check (security tier).** The installed git is compared against the May 2024, January 2025 and July 2025 upstream security releases using per-track minimums (for example 2.43.7 or 2.50.1). Apple's bundled git is judged by its upstream base, with an upgrade hint. Distro-packaged git is reported at hygiene tier with its package version, because distributions backport fixes without changing git's version string
- **New pre-push gitleaks hook** that scans every commit being pushed, catching `--no-verify`, IDE commits, amends and rebases that the pre-commit scan never sees. `SKIP_GITLEAKS=1` bypasses it once
- **Environment overrides are audited.** `GIT_SSL_NO_VERIFY`, `GIT_ALLOW_PROTOCOL` and injected config (`GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`) are flagged in the live environment and in bash/zsh/fish startup files. Injected config is matched by key name and values are never printed
- **Credential helpers, `safe.directory`, `http.sslVerify`, protocol policy and `core.hooksPath` are audited across the system and global scopes** with git's reset rule. A plaintext `store` in the system gitconfig, or a URL-scoped `credential.<url>.helper=store`, is now visible, and apply neutralises a system-scope store with an empty reset entry in `~/.gitconfig`
- `http.<url>.sslVerify=false` entries are flagged
- The audit reads **both** global config files: `~/.config/git/config` and then `~/.gitconfig`. `git config --global --get` silently reads only one of them, so settings (including a plaintext `store` or `sslVerify=false`) in the XDG file were invisible whenever `~/.gitconfig` existed
- Credential-helper and `safe.directory` repairs remove only the offending values from every global file (URL-scoped stores included), keep the user's other helpers and reset entries in order, and re-check the effective result. A store left in an included or system file is reported instead of claimed fixed
- Inline `!` credential helpers are never printed, and URL userinfo (`user:token@`) is redacted from printed keys, so `--audit` output cannot leak a token
- **The pre-push scan is scoped to the remote being pushed to.** A new branch was compared against every remote's tracking refs, so a commit already pushed to a private fork was skipped when the same branch went to a public remote. Only the target remote's refs are excluded now, and a push to a bare URL scans the whole branch
- **One parser decides what is global in `~/.ssh/config`.** `Host * # comment`, `Host *` with trailing whitespace, `Host "*"` and `Match all` were treated as host-specific: `ForwardAgent yes` under such a block was reported as unset, and apply appended a second `Host *` block that ssh never reached while the audit passed
- **Write protection.** The hooks directory, hooks, `~/.ssh`, `~/.ssh/config` and global git config files are flagged (security tier) when other users can write to them, and apply removes that access. Group write under the user's private group is accepted
- A `GIT_SSH_COMMAND` or `core.sshCommand` that disables host key checking (`StrictHostKeyChecking=no`, `UserKnownHostsFile=/dev/null`) is flagged, in the environment, in shell rc files and in config
- `GIT_ALLOW_PROTOCOL` is judged against an allowlist: anything other than `https` and `ssh` is flagged. Listing `file` re-enables file-based submodule clones
- Injected config that touches signing (`commit.gpgsign`, `tag.gpgsign`, `gpg.*`, `user.signingkey`) is flagged, and a `GIT_CONFIG_COUNT` beyond the 1000 inspected keys is reported instead of silently truncated
- Credentials embedded in files pulled in by `include.path` / `includeIf.*.path` are found (one level)
- `fsck.<id> = ignore` overrides for the checks that block malicious repositories (`gitmodules*`, `hasDot*`, symlinked dot-files) are reported
- A template directory whose `config` sets `dev-harden.trustLocalHooks` is reported: it pre-trusts every new repository
- Private keys in `~/.ssh` readable by group/other are flagged and fixed with the other permission findings

### Added — Post-quantum readiness
- **SSH key exchange is audited and hardened.** The audit reads the effective `KexAlgorithms` with `ssh -G`. A client that supports a hybrid post-quantum exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) but does not prefer it is a security-tier finding, and apply, including `-y`, puts the hybrid exchanges first while keeping the classical fallback. A client with no hybrid exchange (OpenSSH before 8.5) is hygiene tier
- **Post-quantum-only key exchange is an interactive opt-in.** The prompt defaults to No and `-y` never applies it, because it locks out servers without a hybrid exchange (Azure DevOps and AWS CodeCommit in December 2026)
- A global `WarnWeakCrypto no` is flagged, and host blocks that pin a classical key exchange are listed
- **git over HTTPS advisory.** The audit reports whether the TLS library behind `git-remote-https` can do a hybrid key exchange. On macOS it cannot: Apple's and Homebrew's git both link Apple's libcurl (LibreSSL)
- **The hybrid `ssh-mldsa44-ed25519` key type (OpenSSH 10.6) is recognised** in the key hygiene audit, the signing pickers, `allowed_signers` handling and `--reset-signing`. Before, it was reported as an unknown type and could not be selected for signing
- The signing wizard can generate a hybrid `mldsa44-ed25519` signing key (option `p`, OpenSSH 10.6+). A hardware-backed key stays the recommendation, and the wizard warns that forges may not accept the hybrid key yet
- On macOS, `gpg.ssh.program` is pinned for a hybrid signing key when Apple's `ssh-keygen` cannot read it, as it already is for security keys
- The EC2 guide pins a post-quantum-only key exchange on the `prov-*` hosts that carry secrets

### Added
- Secret inventory covers gcloud's `credentials.db`/`access_tokens.db`, static AWS keys in `~/.aws/config`, the Azure CLI token cache, `~/.vault-token`, unencrypted `rclone.conf`, wrangler, Netlify, Vercel and Fly.io login tokens, credentials embedded in the global git config (URL passwords, `Authorization` extraHeader, inline helper secrets) and secret-shaped strings in shell history. Detections need a non-empty value, so logged-out configs are not flagged
- After enabling signing, the wizard explains how to register the key as a **Signing key** on GitHub, GitLab and Gitea/Forgejo, and prints the public key
- `--reset-signing` can revoke the retired key for local verification via `gpg.ssh.revocationFile` (interactive only, default No)
- Five SVG diagrams in the EC2/1Password zero-plaintext guide (`docs/guides/assets/`), each embedded with descriptive alt text: the **secret lifecycle** (vault → `op read` → pipe → SSH-over-SSM → `systemd-creds` seal → TPM-sealed blob → PID 1 unseal → ramfs `$CREDENTIALS_DIRECTORY`), the **two authorization anchors** (biometric laptop door vs. AWS/IAM control-plane door, which reaches the same instance with zero biometrics), the **transport stack** (the eight hops of `ssh prov-i-…` and what credential each consumes), the **Track A vs. Track B blast radius** (the forwarded agent socket as a signing oracle), and the **`--with-key=host` variant** (key file and ciphertext on the same EBS volume — the at-rest guarantee is gone). Diagrams use literal colors only: CSS custom properties and `@media` queries render black in resvg-based previews (Zed)

### Changed
- SSH key hygiene labels ed25519 and FIDO2 keys "classical, not post-quantum" (still `[OK]`), and no longer tells RSA, DSA and ECDSA holders that ed25519 is the end state: the advice names the hybrid type where the client supports it
- **`-y` followed by `--audit` now passes.** Missing signing with no key configured, `core.symlinks`, and `IdentitiesOnly` when it would lock out agent keys are hygiene tier, because `-y` deliberately does not apply them. A configured-but-broken signing key stays security tier
- Settings whose git default already is the recommended value (`transfer.bundleURI`, `submodule.recurse`, `protocol.ext.allow`, `protocol.file.allow`, `protocol.version`) count as OK when unset. Protocols are judged by their effective policy, and `fetch`/`receive.fsckObjects` inherit `transfer.fsckObjects`
- `core.symlinks=false` is only offered while git predates the CVE-2024-32002 fix, interactively, defaulting to No
- `-y` writes a global `IdentityAgent` only when the vault agent holds at least one key
- `AddKeysToAgent` is set to an `8h` lifetime instead of `yes` (OpenSSH >= 8.2). Bounded values such as `confirm` are accepted and kept
- `protocol.version` moved to preference tier; `core.protectNTFS`/`protectHFS` moved to hygiene tier
- The default secret-inventory scan depth is 4 instead of 2
- The 1Password advisor's `op item create` example reads the secret with `read -rs` and pipes a template into `op item create -`, so it never lands in argv or shell history
- The reflog-retention prompt and docs state the trade-off: amended-away secrets stay recoverable for longer
- **Symlinked credential files are read through the link.** Fixed-path inventory entries, the global git config and shell rc files managed by Home Manager, Stow or chezmoi were reported unread, which flagged every clean symlinked `~/.gitconfig` as "embedded credentials" and failed `--audit` for good. Permissions are judged by the link's target, and links are never queued for `chmod`. The `$HOME` walk still does not follow links
- SSH key algorithm findings (ECDSA, RSA, DSA) are hygiene tier: `-y` cannot change a key, so they no longer fail `--audit`
- The audit accepts git's default global gitignore (`$XDG_CONFIG_HOME/git/ignore`) when `core.excludesFile` is unset, and `core.hooksPath` / `gpg.ssh.allowedSignersFile` written as an absolute path instead of `~/…`
- `url."https://".insteadOf` is treated as the multi-valued key it is: `http://` is added next to existing rewrites
- A file-based `user.signingkey` is checked against `allowed_signers` like an agent key

### Removed
- `PubkeyAcceptedAlgorithms` is no longer applied. It only restricts the client's own key algorithms, so it gave no downgrade protection and could lock out RSA users. Existing lines are left in place
- `merge.ff=only` is no longer applied (it blocked ordinary merges; `pull.ff=only` already guards pulls). The audit mentions a leftover value
- `core.fsmonitor=false` is no longer applied; `core.fsmonitor=true` (git's built-in daemon) is accepted

### Fixed
- FIDO security-key handles (`sk-ssh-ed25519`, `sk-ecdsa`) are no longer reported as "unencrypted private key, import into a vault"
- Several test assertions of the form `! grep …` could never fail under bash 3.2; they now use `run` + `assert_failure`
- **`IdentityAgent` and `IdentityFile` values containing a space are written quoted.** The 1Password socket path on macOS (`…/Group Containers/…`) was written bare, and ssh then refused the whole config. Quoted values followed by whitespace or a comment are read back correctly, and an existing `IdentityAgent "~/…"` no longer counts as a different agent than the same expanded path
- **Apply never overwrites an existing global gitignore.** With `core.excludesFile` unset, a populated `~/.config/git/ignore` was replaced by the template. Missing secret patterns are appended instead
- **`-y` never reads from the terminal.** A missing `user.name`/`user.email` made `-y` wait for input; it now skips `user.useConfigOnly` with a warning. The identity is also found when it lives in `~/.config/git/config` or the system scope
- Apply no longer aborts (exit 5) on a key that appears more than once in the global config, or on `pull.rebase` set outside `~/.gitconfig`
- A URL-scoped credential helper cleared by a later empty value is no longer reported as an active plaintext store
- `setup_allowed_signers` adds the current address when the key is only listed under another one
- `--reset-signing` removes a `key::` agent key from `allowed_signers`, and clears signing settings from both global config files
- Dispatch stubs that lost their executable bit are reported and repaired
- The config backup covers every global file, wherever `XDG_CONFIG_HOME` or `GIT_CONFIG_GLOBAL` put it
- Temp files are removed on every exit, including Ctrl-C at a key touch or passphrase prompt
- **Security-key signing on macOS pins a FIDO-capable `ssh-keygen`.** Apple's `/usr/bin/ssh-keygen` cannot sign with an `sk-*` key ("No FIDO SecurityKeyProvider specified"), and it is the one GUI clients and IDEs get. Enabling signing with a security key now sets `gpg.ssh.program` to Homebrew's binary unless a program is already chosen, the audit reports the gap, and the signing smoke test runs the program git will run

## [1.0.0] - 2026-06-29

First stable release: consolidates agent-backed keys (v0.7) and the plaintext secret inventory + 1Password migration advisor (v0.8), plus a round of UX and multi-agent correctness fixes. Tracking: issues #56, #57.

### Changed
- The SSH signing wizard now lets you **select any existing key** — from a connected agent (1Password/Bitwarden/gpg) or on disk (`~/.ssh/*.pub` and `IdentityFile`-referenced keys) — instead of only offering the one auto-detected key with yes/no. Hardware-backed (`-sk`) keys are listed first, and if none exist the "generate a hardware-backed key" option is flagged as recommended. Modern algorithms only (RSA/DSA excluded from the picker)
- The migration advisor now handles **credential-helper / auto-consumed files (`~/.git-credentials`, `~/.netrc`) explicitly** instead of the generic "store in 1Password / `op read`" advice — which would have broken git auth. It explains these are read automatically by git, and advises switching `credential.helper` to the OS keychain (`osxkeychain`/`git-credential-libsecret`), re-authenticating, and only *then* deleting the file; for GitHub/GitLab tokens it points to `op plugin init gh`/`glab`
- **Renamed the tool `git-harden` → `dev-harden`** (script, test suite, container images, and living docs) to reflect its scope beyond git config — it now also inventories plaintext dev credentials, agent-backed keys, and 1Password migration. The dated specs/research under `docs/` keep the historical name
- Replaced the **Gemini CLI** safety-review hint with the **Antigravity CLI** (`agy -p`), and brought the README in line with current behavior (hook dispatch stubs, secret inventory, agent-aware signing, accurate test counts)
- Admin/Org-Level Recommendations now print the **signing-specific items (vigilant mode, require-signed-commits, per-org signing keys) only when a signing key is actually configured**; the non-signing org guidance always shows
- 1Password migration advisor now shows the full move-then-use workflow for each detected secret: how to **store** it in 1Password (`op item create`) and how to **use** it via `op` when needed (`op read` / `op run` / `op inject`). The generic path prints explicit `store:`/`use:` steps (#57)
- When the `op` CLI is not installed, the advisor prints **concrete, platform/distro-aware install commands** (`brew install 1password-cli`, Arch AUR, Homebrew-on-Linux, and the official repo steps for Debian/Fedora) instead of only a documentation URL (#57)
- The SSH-key import instructions (`--migrate`) point to the 1Password app's **Watchtower → "Developer credentials on disk"** for bulk-importing every on-disk key at once (#57)
- Internal: converted all `[ … ]` test conditionals to `[[ … ]]` per the project shell standard (AGENTS.md), and use block-scoped `local IFS` in `version_gte`. Semantics-preserving — there were no `-a`/`-o` or unquoted-glob-RHS cases (those constructs were already `[[ … ]]`); verified by `shellcheck` and the full test suite
- `readonly VERSION` bumped to `1.0.0`

### Fixed
- **Dangling `IdentityFile` entries are now caught before `IdentitiesOnly yes`.** A configured `IdentityFile` (any scope, including `Include`-d files) whose key file *and* `.pub` are both missing makes ssh fail ("no such identity") under `IdentitiesOnly yes` instead of falling back to the agent — which broke pushes after a key was moved into a vault agent. The guard now scans for these, offers to reconstruct the missing `.pub` stub from a matching agent key (key comment == file basename), and otherwise skips `IdentitiesOnly` rather than locking you out; the audit reports them at hygiene tier
- **Multi-agent signing was mixed up.** The signing wizard aggregates keys across every reachable agent (1Password, Bitwarden, gpg), but signing/verification only ever used the agent at `SSH_AUTH_SOCK` — so choosing a key from one vault (e.g. Bitwarden) while `SSH_AUTH_SOCK` pointed at another (1Password) failed with "Couldn't find key in agent". Now each candidate is labelled with its agent (`[agent:bitwarden]`), the chosen key's holding socket is tracked, verification signs against *that* socket, and the wizard warns — with the exact `export SSH_AUTH_SOCK=…` — when the key's agent isn't the one git will sign commits with
- The `IdentityAgent` offer no longer blindly picks the first detected vault agent. It now **prefers the agent that holds your signing key**, offers to repair an existing `IdentityAgent` that points at the wrong agent, and declines to auto-set one when multiple vault agents are present (a wrong pick can break ssh auth). Clarified that `IdentityAgent` governs ssh authentication, not commit signing (which uses `SSH_AUTH_SOCK`)

## [0.8.0] - 2026-06-24

Two features land together: **agent-backed keys** (v0.7,
[`docs/specs/2026-06-09-agent-backed-keys.md`](docs/specs/2026-06-09-agent-backed-keys.md))
and the **plaintext secret inventory + 1Password migration advisor** (v0.8,
[`docs/specs/2026-06-23-1password-secret-migration.md`](docs/specs/2026-06-23-1password-secret-migration.md)).
Tracking: issue #56.

### Added — Agent-backed keys (v0.7)
- A machine can now pass the full audit and sign/authenticate with **zero plaintext private keys on disk**: keys live in a vault SSH agent (1Password, Bitwarden), a gpg-agent, or a forwarded upstream agent
- Read-only agent discovery: probes `SSH_AUTH_SOCK` (labeled "forwarded" when `SSH_CONNECTION`/`SSH_TTY` indicate a forwarded session), the 1Password and Bitwarden socket paths, and gpg-agent; lists their public keys via `ssh-add -L` without ever writing to the socket
- `audit_ssh_key_hygiene` merges and de-duplicates on-disk and agent-held keys; an **unencrypted** on-disk private key is a security-tier finding, an encrypted one is not flagged red
- Signing supports `user.signingkey = key::ssh-ed25519 …` (literal inline public key, no file); the audit accepts it and verifies the same blob is in `allowed_signers`
- `IdentitiesOnly yes` guard: before applying it, ensures a global `IdentityFile` or on-disk public-key stubs exist; for agent-only users it offers to write `~/.ssh/<name>.pub` stubs + `IdentityFile` lines, or skips the directive with a warning rather than causing a lockout
- `--migrate`: guided move of an on-disk private key into a vault agent — prints import steps, and only after the agent shows the imported key offers to remove the plaintext private file (interactive only, default No, never in `-y`, keeps the `.pub` stub)

### Added — Plaintext secret inventory + 1Password advisor (v0.8)
- New **Secret Inventory** section: a fixed registry of plaintext / trivially-recoverable developer credentials beyond SSH keys — AWS/GCP/DigitalOcean/Terraform credentials, GitHub/GitLab CLI tokens, npm/yarn/PyPI/pip/RubyGems/Cargo/Composer/Maven registry tokens, Docker/kubeconfig auth, PostgreSQL/MySQL passwords, `.netrc`, and `.env` files. Each finding reports **kind and path only — never a value**
- Minimal-read discipline: all content detection goes through one `scan_quiet` helper (ripgrep preferred, `grep -qEm1` fallback, quiet/first-match, `LC_ALL=C`); patterns match the credential key plus at most one value byte (no `.+`/`.*`/capture groups), and no matched line is ever captured into the shell process
- Explicit per-finding tiering: long-lived cloud/registry credentials are **security**-tier (fail `--audit`); `.env`, gradle, and the secret-shaped-assignment heuristic are **hygiene**, GPG keys are **info** — noisy findings never gate the audit exit code
- Bounded `.env`/JSON walk: a single NUL-safe `find` over `$HOME` to `--scan-depth N` (default 2, covers `~/projects/<repo>/.env`) plus the cwd root, with a fixed prune allowlist (`node_modules`, `.git`, `Library`, …) and an `[INFO]` line naming the depth and skipped dirs (no silent caps)
- Portable `chmod 600` apply for group/world-readable findings: a single grouped prompt (default Yes; auto under `-y`), skipping symlinks, directories, and not-owned/not-writable targets without aborting under `errexit`
- 1Password migration advisor: per-finding tailored next steps — `op plugin init <cli>` for shell-plugin CLIs, `op inject`/`op run` templates for config-file CLIs, `op run --env-file` for dotfiles, the agent path for keys — tailored to whether `op` is on `PATH`, with a gitignore cross-reference. Never runs `op`, never requires a session, never reads a value
- New `--scan-depth N` flag (non-negative integer, validated as a string before any arithmetic so a bad value `die`s cleanly); documented in `usage()`/`--help`

### Changed
- `readonly VERSION` bumped to `0.8.0`
- Signing wizard "Skip" option now clarifies the agent-container use case (humans sign at PR merge)
- The old `audit_credential_hygiene` checks (`.git-credentials`, `.netrc`, `.npmrc`, `.pypirc`) are subsumed by the Secret Inventory registry and the standalone function removed to avoid double-reporting

### Docs
- `docs/REASONING.md`: new "Agent-Backed Keys" section (why vault agents beat on-disk keys, the forwarded-agent threat model, `key::` signing, the public-key-stub pattern for `IdentitiesOnly`) and "Plaintext Secret Inventory" section (the five solution shapes, why audit-only + chmod-only, the bounded-depth/prune rationale, the minimal-read discipline and its honest floor)
- `README.md`: agent-backed-keys quick-start for 1Password/Bitwarden users and a "Moving secrets into 1Password" walkthrough

## [0.6.0] - 2026-06-09

Fixes for the critical and high findings of an external security review, plus audit tiering.

### Security / Critical fixes
- `--reset-signing` no longer lists general-purpose keys (`id_ed25519`, `id_ed25519_sk`, `id_ecdsa_sk`) for deletion — they are likely SSH **authentication** keys. Only dedicated `*_signing` keys (and a configured key matching that convention) are candidates
- `--reset-signing` deletion prompt now defaults to **No**, offers delete / rename-to-.bak / leave-untouched, and **never deletes files in `-y` mode**
- FIDO2 key generation: "insert key and retry" actually retries the same attempt (a `for`-loop reassignment bug silently advanced to the next fallback type instead)
- `core.hooksPath` redirection no longer silently disables repo-local hooks: dispatch stubs are installed for all client-side hook types, forwarding to `.git/hooks/<name>` when present. The pre-commit hook combines the gitleaks scan with dispatch, and existing pre-dispatch hooks are offered an upgrade
- Pre-commit hook now **warns loudly** when gitleaks is missing instead of silently skipping the secret scan (still fail-open by design)
- Private key material can no longer end up in `allowed_signers` or `user.signingkey`: public-key validation everywhere a key path is consumed; a `user.signingkey` pointing at a private key is recovered to its `.pub` neighbor
- Config backups (`pre-harden-backup-*.txt`) are created with mode 600 — the gitconfig dump can contain tokens (`http.extraHeader`, `insteadOf` URLs)

### SSH config handling (high fixes)
- Audit and apply are now **scope-aware**: only directives in global scope (top-level or `Host *`) count; a directive set only in a host-specific block is reported as "no global default" instead of a false OK
- Replacements only touch global-scope occurrences and preserve indentation; host-specific values are never rewritten
- New directives are appended in a `Host *` block at **EOF** (previously prepended/inserted at top, which shadowed host-specific blocks under ssh's first-obtained-wins rule)
- `Include`-d config files are scanned for `IdentityFile` keys (one level); audit prints a notice that included directives are not audited/modified
- Pubkey algorithm restriction is guarded: skipped with a warning when the only available keys (on disk or in the SSH agent) are RSA/DSA (lockout risk; default-No override, never applied in `-y`), and the directive name is chosen per OpenSSH version (`PubkeyAcceptedKeyTypes` before 8.5; skipped for unknown/ancient clients where it would break every ssh invocation)

### Added
- Audit tiers: every item is classified security / hygiene / preference; the summary reports per-tier counts and `--audit` exit code 2 now reflects **security-tier issues only**
- Signing smoke test after enabling signing: signs a test message and verifies it against `allowed_signers` with the recorded principal, catching "No principal matched" at setup time
- `http.sslVerify` audit distinguishes unset (OK — git default is true) from an explicit insecure override

### Tests
- 14 new BATS tests (126 total): reset-signing safety, private-key guards, dispatch stubs, pre-commit dispatch and gitleaks warning, SSH scope handling, audit tiers, version bump

## [0.5.0] - 2026-04-05

### Added
- Identity guard: prompt for `user.name`/`user.email` before enabling `user.useConfigOnly=true` to prevent commit lockout
- Apply phase offers to unset `pull.rebase` when it conflicts with `pull.ff=only`
- SSH config backup (`~/.ssh/config.pre-harden-*`) before applying SSH directives
- `core.hooksPath` gets its own prompt with explicit warning about overriding per-repo hooks (husky, lefthook, pre-commit)
- Allowed signers setup prompts for email when `user.email` is not configured globally

### Changed
- Signing keys use dedicated names (`id_ed25519_signing`, `id_ed25519_sk_signing`, `id_ecdsa_sk_signing`) to avoid colliding with existing authentication keys
- "Key already exists" messages changed from `[WARN]` to `[INFO]` with clearer guidance ("using existing key")
- New SSH directives are placed inside a `Host *` block instead of appended bare to EOF
- `--reset-signing` now cleans the actual configured `user.signingkey` path in addition to well-known key names

### Removed
- Qubes OS CTAP2/vhci_hcd warning (PIN-protected keys work over USB passthrough)

### Fixed
- `readonly VERSION` variable conflict when sourcing `/etc/os-release` (replaced `.` with `sed` parse)
- FIDO2 key generation now offers retry when security key is not plugged in ("device not found")
- Admin recommendations suppressed when signing setup was skipped or failed

### Tests
- 20 new BATS tests (112 total) covering identity guard, pull.rebase unset, SSH `Host *` placement, SSH config backup, dedicated signing key names, core.hooksPath separation, reset-signing with configured paths
- New interactive test: identity guard flow (missing name/email prompts)
- Updated existing tests for dedicated signing key names and inter-test isolation

## [0.4.0] - 2026-04-04

### Added
- GCM (Git Credential Manager) detection — preferred cross-platform credential helper
- `is_keychain_credential_helper()` recognizes osxkeychain, GCM, libsecret, and gnome-keyring
- Distro-specific install hints when no keychain-backed credential helper is found (Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE, Alpine)
- Audit labels keychain-backed helpers as `(keychain-backed)` for clarity

### Changed
- Harden step skips credential.helper prompt when user already has a keychain-backed helper
- Audit messaging improved: clearer descriptions for missing, insecure, and unknown helpers
- FIDO2 signing wizard, grouped SSH config directives, REASONING.md (prior unreleased work)

## [0.2.3] - 2026-03-31

### Fixed
- Fix e2e.sh distro loop not splitting on spaces (#39)
- FIDO2 key generation on macOS — detect Homebrew's openssh via `ssh-sk-helper` (no freeze), use its `ssh-keygen` binary for hardware key generation
- Linux gitleaks install hint now shows `apt`/`dnf` instead of `brew`
- e2e test runner distro loop broken by `IFS` setting — use bash array

### Changed
- Group interactive apply prompts into 6 categories with one-line explanations (replaces ~25 individual prompts)

## [0.2.0] - 2026-03-31

### Added
- Add REASONING.md documenting trade-offs for each hardening default (#48)
- Gitleaks pre-commit hook installation — creates `~/.config/git/hooks/pre-commit` with `SKIP_GITLEAKS` bypass
- Global gitignore creation (`~/.config/git/ignore`) with security patterns (`.env`, `*.pem`, `*.key`, credentials, Terraform state)
- Audit of existing global gitignore for missing security patterns
- 8 new git config settings: `user.useConfigOnly`, `protocol.version=2`, `transfer.bundleURI=false`, `init.defaultBranch=main`, `core.symlinks=false` (interactive-only), `fetch.prune=true`, `gc.reflogExpire=180.days`, `gc.reflogExpireUnreachable=90.days`
- Combined signing enablement into single prompt (replaces 3 individual prompts)
- 26 new BATS tests (90 total)

### Security
- SSH key hygiene audit — scans `~/.ssh/*.pub` and `IdentityFile` entries, warns about DSA/ECDSA/weak RSA keys
- Plaintext credential file detection — warns about `~/.git-credentials`, `~/.netrc`, `~/.npmrc` (auth tokens), `~/.pypirc` (passwords)
- `safe.directory = *` wildcard detection and removal (CVE-2022-24765)

### Fixed
- `ssh-keygen` calls fail on macOS with `--` end-of-options separator (removed)
- Interactive tests fail on macOS due to tmux resetting `HOME` in login shells
- Interactive tests race condition with tmux session cleanup between tests

## [0.1.0] - 2026-03-30

### Added
- Interactive shell script that audits and hardens global git config
- Audit mode (`--audit`) with color-coded report and CI-friendly exit codes
- Auto-apply mode (`-y`) for unattended hardening
- Object integrity checks (`transfer.fsckObjects`, `fetch.fsckObjects`, `receive.fsckObjects`)
- Protocol restrictions with default-deny policy (blocks `git://` and `ext://`)
- Filesystem protection (`core.protectNTFS`, `core.protectHFS`, `core.fsmonitor=false`)
- Hook execution control via `core.hooksPath` redirection
- Repository safety (`safe.bareRepository=explicit`, `submodule.recurse=false`)
- Pull/merge hardening (`pull.ff=only`, `merge.ff=only`) with `pull.rebase` conflict detection
- Transport security (HTTP-to-HTTPS rewrite, `http.sslVerify=true`)
- Platform-detected credential helper (`osxkeychain` on macOS, `libsecret` on Linux)
- SSH signing setup wizard with two tiers: software ed25519 and FIDO2 hardware keys
- SSH config hardening (`StrictHostKeyChecking`, `HashKnownHosts`, `IdentitiesOnly`, algorithm restrictions)
- Allowed signers file management
- Pre-execution safety review gate with AI assistant review instructions
- OSINT privacy advisory about signing key reuse across orgs
- Admin/org-level recommendations printed at end of every run
- Config backup before applying changes
- BATS test suite with 64 tests

### Security
- Safe tilde expansion without `eval`
- SSH config value parsing handles inline comments and quoted paths
- Version comparison uses base-10 arithmetic to prevent octal interpretation
- Temp file cleanup trap in SSH config updates
