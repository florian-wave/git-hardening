# Reasoning: Why Each Default Was Chosen

Every setting `dev-harden.sh` audits or applies exists because of a specific attack vector or operational risk. This document explains the trade-off behind each one.

Settings are grouped the same way they appear in the script's audit output.

## Audit Tiers

Not every audited item carries the same weight, so each one belongs to one of three tiers:

- **security** — protects against a concrete attack vector (protocol restrictions, object integrity, hook control, credential storage, signing, …)
- **hygiene** — operational robustness and forensic readiness (reflog retention, `fetch.prune`, `user.useConfigOnly`, `pull.ff`, …)
- **preference** — ecosystem alignment with no security impact (`init.defaultBranch`, `log.showSignature`)

The audit summary reports issue counts per tier. In `--audit` mode, **only security-tier issues produce exit code 2** — hygiene and preference findings are reported but never fail a CI or fleet-compliance check. This keeps the exit code meaningful as a gate: a machine that fails the audit has an actual attack-surface problem, not a branch-naming opinion.

Two rules keep the gate honest:

- **Unset is OK when git's default already is the recommended value.** `transfer.bundleURI`, `submodule.recurse`, `protocol.ext.allow`, `protocol.file.allow` (git >= 2.38.1) and `protocol.version` are pinned on apply, but an unset key is not a finding. Protocols are judged by their *effective* policy (explicit key, then `protocol.allow`, then the built-in default), so `protocol.allow=always` correctly turns an unset `ext` into a finding.
- **Anything `-y` deliberately refuses to apply is not security tier.** Signing without a configured key, `core.symlinks`, and `IdentitiesOnly` when it would lock out agent-held keys are all reported, but at hygiene tier. A configured-but-broken signing key stays security tier. `-y` followed by `--audit` therefore passes on a machine with no plaintext credentials, and a test enforces that.

Settings are read from the **system and global scopes** with includes followed, because that is what git applies. The global scope is two files, read in order: `~/.config/git/config`, then `~/.gitconfig` (or only `$GIT_CONFIG_GLOBAL`). `git config --global --get` reads just one of them, so each file is read explicitly. Values that could carry secrets are never printed: inline `!` helpers are shown as "inline shell helper", and URL userinfo is redacted. Multi-valued keys (`credential.helper`, `safe.directory`) are evaluated with git's reset rule: an empty value clears everything read before it.

---

## Git Version

**What it checks:** The installed git against every upstream client-side security release since May 2024, using the first patched version on each maintained track:

| Release | Fixes | Patched tracks |
|---|---|---|
| 2024-05 | CVE-2024-32002, -32004, -32465: clone-time code execution | 2.39.4, 2.40.2, 2.41.1, 2.42.2, 2.43.4, 2.44.1, 2.45.1 |
| 2025-01 | CVE-2024-52006, CVE-2024-50349: credentials sent to the wrong host or phished | 2.40.4 … 2.47.2, 2.48.1 |
| 2025-07 | CVE-2025-48384, -48385: submodule clone code execution, bundle-uri file writes | 2.43.7 … 2.49.1, 2.50.1 |

A track older than the oldest backport has to move to a newer track; a track newer than the newest one shipped after the fix. Vendor builds are judged by the upstream base in `git --version`: Apple Git-154 (2.39.5) fails, and Apple Git-155 (2.50.1, Xcode 26) passes. Apple's own advisory lists CVE-2025-48384 as fixed in Xcode 26. Sources: upstream RelNotes, GHSA-8h77-4q3w-gfgv, GHSA-r5ph-xg7q-xfrp, GHSA-vwqx-4fm8-6qc9. There was no upstream security release between July 2025 and this check's writing (October 2026).

**Distro packages:** Debian, Ubuntu, RHEL and Alpine backport security fixes without changing git's upstream version. Ubuntu 24.04 reports `2.43.0` while its package (`1:2.43.0-1ubuntu7.3`) carries the 2025 fixes. When a package manager (dpkg, rpm, apk, pacman) owns the git binary and the version looks old, the audit names the package and reports it at **hygiene** tier with advice to keep it current, because the version string cannot prove either way. Homebrew, Nix, Apple and self-built git are judged by version at security tier.

**Why security tier:** Every config control here assumes git itself parses repositories correctly. The 2024-05 and 2025-07 bugs ran attacker code during a plain `git clone --recursive`, which no config except `core.symlinks=false` (2024-05 only) could stop. Upgrading git is the single most valuable fix a developer machine can get.

**Maintenance:** Add a row to `GIT_SECURITY_RELEASES` for each new coordinated security release.

---

## Identity

### `user.useConfigOnly = true`

**What it does:** Prevents git from falling back to system-level identity (hostname, login name) when `user.name` and `user.email` aren't set in `.gitconfig`.

**Attack/risk mitigated:** Accidental commits as `root@localhost` or `builduser@ci-runner-7` that pollute history with unattributable authorship. Common on fresh VMs, containers, and CI environments.

**What could break:** Commits will fail if you haven't run `git config user.name` and `git config user.email`. This is intentional friction — the first commit on a new machine requires explicit identity setup.

**Why this default:** The cost of one extra setup step is negligible. The cost of unattributable commits in a regulated codebase is an audit finding.

---

## Object Integrity

### `transfer.fsckObjects = true` / `fetch.fsckObjects = true` / `receive.fsckObjects = true`

**What it does:** Forces git to validate the structural integrity and hash consistency of every object (blob, tree, commit, tag) during transfer, fetch, and receive operations. Malformed objects are rejected.

**Attack/risk mitigated:** Malicious or corrupted packfiles that exploit parsing vulnerabilities in the git binary. Historical CVEs include integer overflows in packfile handling and crafted objects that trigger code execution. Also catches silent data corruption from disk/network errors.

**What could break:** Adds ~5-10% overhead to clone and fetch operations on large repositories. More importantly: a meaningful number of popular, actively maintained repositories contain historic objects that are technically malformed but benign (zero-padded file modes, missing tagger lines, malformed committer dates) — cloning those will **fail**, not just warn. This is not a rare-edge-case setting.

**Mitigation when it bites:** Don't turn fsck back off globally. Downgrade the specific, known-benign message class instead, e.g.:

```
git config --global fetch.fsck.zeroPaddedFilemode ignore
git config --global fetch.fsck.badTimezone ignore
git config --global fetch.fsck.missingTaggerEntry ignore
```

This keeps structural/hash validation intact while tolerating the legacy quirk you actually hit.

**Why this default:** The performance cost is small and the failure mode is loud and fixable per message class. The alternative — silently accepting corrupted or malicious objects — has no upside.

### `transfer.bundleURI = false`

**What it does:** Disables the bundle URI mechanism, which allows git servers to redirect clients to pre-packaged bundle files for faster initial clones.

**Attack/risk mitigated:** Reduces attack surface. Bundle URIs could redirect clients to attacker-controlled servers serving malicious bundles. The feature is relatively new (Git 2.39+) and not widely audited.

**What could break:** Initial clone performance for repositories hosted behind CDN-backed bundle URIs. GitHub does not currently use this feature for public repositories.

**Why this default:** No measurable benefit for most users. The feature's security properties are still maturing.

### `fetch.prune = true`

**What it does:** Automatically removes local remote-tracking references (e.g., `origin/feature-x`) when the corresponding remote branch has been deleted.

**Attack/risk mitigated:** Stale remote refs can be confusing and misleading. In a security context, a deleted branch that still appears locally may cause a developer to base work on abandoned or reverted code.

**What could break:** Pruning only affects remote-tracking refs, not local branches. One caveat: when a remote-tracking ref was the *only* reference to some commits, pruning makes them unreachable and therefore eligible for garbage collection once the reflog entries expire. The extended reflog retention configured under Forensic Readiness keeps that window long (90+ days), but "zero downside" would overstate it.

**Why this default:** Hygiene with a negligible, reflog-mitigated downside. Tier: hygiene.

---

## Protocol Restrictions

### `protocol.version = 2`

**What it does:** Uses Git wire protocol v2 for client-server communication. Protocol v2 is more efficient (the server doesn't advertise all refs upfront) and has a smaller attack surface.

**Attack/risk mitigated:** Protocol v0/v1 sends the full ref advertisement on every connection, which leaks information about all branches and tags. Protocol v2 uses a capability-based negotiation that only transfers requested data.

**What could break:** Nothing in practice. Protocol v2 has been supported since Git 2.26 (April 2020) and all major hosting platforms support it. The client falls back gracefully if the server doesn't support v2.

**Why this default:** No known compatibility issues with any major git host. Tier: **preference**. v2 is the default since Git 2.26 and brings no client-side security benefit beyond the smaller ref advertisement, so an unset key counts as OK.

### `protocol.allow = never` (default-deny)

### `protocol.https.allow = always` / `protocol.ssh.allow = always`

### `protocol.file.allow = user` / `protocol.git.allow = never` / `protocol.ext.allow = never`

**What it does:** Implements a default-deny protocol policy. Only HTTPS and SSH are permitted. The `file://` protocol is restricted to user-initiated operations. The unencrypted `git://` protocol and the `ext://` external transport helper are blocked entirely.

**Attack/risk mitigated:**
- `git://` transmits data unencrypted and unauthenticated — trivial MITM.
- `ext://` allows arbitrary command execution via transport helpers — this is by design, not a bug, but it's a dangerous capability that submodule URLs can exploit (e.g., CVE-2023-29007).
- `file://` is restricted because embedded bare repositories in cloned repos can be used for attacks (CVE-2022-39253).

**What could break:** Repositories that use `git://` URLs for remotes (rare — GitHub deprecated `git://` in 2022). The `url.https://.insteadOf` rewrite handles this automatically for HTTP URLs.

**Why this default:** The blocked protocols have no legitimate use case that can't be served by HTTPS or SSH. The risk/benefit ratio is extreme.

**How the audit judges it:** by the effective policy git would apply. `ext` defaults to `never` and `file` to `user` (since 2.38.1) while `protocol.allow` is unset or `never`, so those keys being unset is fine. Setting `protocol.allow=always` silently re-enables `ext`, and the audit reports it. `GIT_ALLOW_PROTOCOL` replaces all of this at runtime; see Environment Overrides.

---

## Filesystem Protection

### `core.protectNTFS = true` / `core.protectHFS = true`

**What it does:** Blocks path manipulation attacks that exploit NTFS 8.3 short-name aliases (e.g., `GIT~1` resolving to `.git`) and HFS+ Unicode normalization (e.g., `.git` composed differently). Enabled on all platforms, not just Windows/macOS.

**Attack/risk mitigated:** CVE-2019-1352 (NTFS), various HFS+ attacks. A malicious repository can craft filenames that resolve to `.git/hooks/` on case-insensitive or normalizing filesystems, achieving code execution on clone.

**What could break:** Repositories containing filenames that happen to collide with NTFS 8.3 short names (extremely rare outside deliberate attacks).

**Why this default:** Enabled even on Linux because developers may clone repos onto external drives. Tier: **hygiene**. Both settings only matter when a checkout lands on an NTFS or HFS+ volume, and `protectNTFS` already defaults to true (and `protectHFS` on macOS). Client config cannot protect collaborators on other machines.

### `core.fsmonitor` (no longer pinned)

**What changed:** Earlier releases set `core.fsmonitor=false`. That protected little: a repository's own `.git/config` overrides the global value, so a planted git dir with a hostile `core.fsmonitor` command still runs it. `core.fsmonitor=true` selects git's built-in daemon, which runs no external command. The audit now accepts unset, `false` and `true`, and only asks you to confirm a value that names an external command (hygiene tier).

### `core.symlinks = false` (only while git is unpatched)

**What it does:** Tells git to not create symbolic links in the working tree. Instead, symlinks are stored as plain text files containing the link target path.

**Attack/risk mitigated:** CVE-2024-32002, clone-time code execution via symlinked submodules on case-insensitive filesystems. The bug is fixed in the May 2024 security release (2.45.1 and backports).

**What could break:** Any project that relies on symlinks: Nix and devenv profiles, Node.js monorepos, shared configuration files, many build systems. On a Nix machine it breaks nearly every checkout.

**Why this default:** On a patched git it buys nothing, so it is neither offered nor audited as a gap there. It is only offered while git predates the fix, interactively, defaulting to **No**, and never in `-y` mode. The real fix is upgrading git, which the Git Version check reports at security tier.

---

## Hook Control

### `core.hooksPath = ~/.config/git/hooks`

**What it does:** Redirects git hook execution from each repository's `.git/hooks/` directory to a centralized, user-controlled directory.

**Attack/risk mitigated:** Several clone-time bugs (CVE-2024-32002, CVE-2025-48384) work by writing an executable file into a git dir's `hooks/` directory, which git then runs during the same clone. With the hooks path redirected, git never looks there.

**Trust-gated dispatch:** Redirecting hooks would otherwise silently disable every repo-local hook, including lint and security hooks teams install deliberately (lefthook, the `pre-commit` framework). The script therefore installs dispatch stubs for all client-side hook types. A stub forwards to the repository's own hook **only when that repository opted in**:

```bash
git config dev-harden.trustLocalHooks true    # inside a repository you trust
```

The key is read from the repository's *local* config only (`git config --local`), which clone never transfers, so a freshly cloned repository can never trust itself, and setting the key globally trusts nothing. Untrusted repositories with an executable hook print a one-line notice naming the hook and the opt-in command. Releases before 1.1 forwarded unconditionally, which re-enabled exactly the planted-hook execution the redirect exists to block. The audit flags those old stubs at security tier, and apply upgrades every stub this script installed (it recognises both the `dev-harden.sh` and old `git-harden.sh` markers) while never touching user-managed hooks.

Stubs locate hooks with `git rev-parse --git-common-dir`. Linked worktrees share the main repository's hooks, which live in the common dir, not the per-worktree git dir. (Repos that set `core.hooksPath` locally, as husky v9 does, override the global value entirely and are unaffected.)

**Limits:** A hostile `.git/config` that you unpack yourself (a tarball or zip containing a `.git` directory) can still set `core.fsmonitor`, a local `core.hooksPath`, or the trust key itself. No global setting can win against local config. That case is handled by not running git inside git dirs you did not create, and by git's ownership check for directories owned by other users.

**What could break:** Repo-local hooks no longer run until you trust the repository, once per clone. Tools that verify their hook is "installed" by checking the effective `core.hooksPath` may complain.

**Why this default:** The attack is trivial to execute and devastating (arbitrary code execution). One opt-in command per trusted repository is a small price.

---

## Pre-commit Hook (gitleaks)

### Gitleaks pre-commit hook installation

**What it does:** Installs a pre-commit hook at `~/.config/git/hooks/pre-commit` that runs `gitleaks protect --staged` before every commit, scanning the staged diff for secrets (API keys, passwords, private keys, etc.).

**Attack/risk mitigated:** Secret leakage — the single most exploited vulnerability class in git. GitGuardian's 2026 report found 29 million new secrets on public GitHub in 2025. Median time-to-discovery by attackers: 20 seconds.

**What could break:** False positives on test fixtures or example credentials may require bypassing with `SKIP_GITLEAKS=1 git commit`. Adds ~1-2 seconds to each commit.

**Fail-open by design, but loudly:** If gitleaks is not installed, the hook does not block commits — but it prints a clearly visible "secret scan SKIPPED" warning on every commit instead of silently doing nothing. Failing *closed* (blocking all commits until gitleaks is installed) was considered and rejected: it punishes machines the user doesn't fully control and trains people to delete the hook. A loud warning preserves the signal without the lockout.

**Why this default:** Both research reports rank pre-commit secret scanning as the #1 workstation-level defense. The `SKIP_GITLEAKS` bypass avoids the need for `--no-verify` which skips ALL hooks. After scanning, the hook dispatches to the repository's own `pre-commit` hook if that repository is trusted (see Hook Control above).

### Gitleaks pre-push hook

**What it does:** Runs gitleaks over every commit being pushed: `<remote sha>..<local sha>` for an updated branch, and, for a new branch or an unfetched remote tip, every commit the **target** remote is not known to have (`<local sha> --not --remotes=<that remote>`). Only the target's tracking refs are excluded: a commit already pushed to a private fork is still new to the public remote and gets scanned. A push to a bare URL has no tracking refs, so the whole branch is scanned. Branch deletions are skipped. The push is refused if gitleaks reports a finding. The hook buffers git's stdin so a trusted repository's own `pre-push` hook still receives the ref list.

**Attack/risk mitigated:** The pre-commit hook never sees commits made with `--no-verify`, from an IDE that bypasses hooks, by `--amend`, or by rebases and cherry-picks. Push is the last client-side moment before a secret leaves the machine, and scanning the full pushed range catches all of those.

**What could break:** Pushes of large new branches take longer. False positives are bypassed per push with `SKIP_GITLEAKS=1 git push`. Like pre-commit, it fails open (with a loud warning) when gitleaks is missing.

---

## Repository Safety

### `safe.bareRepository = explicit`

**What it does:** Requires `--git-dir` to be explicitly specified when working with bare repositories. Prevents git from automatically detecting bare repositories in the current directory tree.

**Attack/risk mitigated:** An attacker who can write to a shared filesystem (e.g., `/tmp`, network drives) can plant a bare `.git` directory that git will auto-detect, allowing them to influence git operations of other users in that directory.

**What could break:** Scripts or workflows that `cd` into bare repositories without specifying `--git-dir`. Server-side hooks on self-hosted git servers may need adjustment.

**Why this default:** Bare repository auto-detection in untrusted directories is a documented attack vector. Most developers never interact with bare repos directly.

### `submodule.recurse = false`

**What it does:** Prevents git from automatically initializing and updating submodules during clone, checkout, and pull operations.

**Attack/risk mitigated:** CVE-2024-32002 (clone-time RCE via crafted submodules), CVE-2023-29007 (config injection via overlong submodule URLs), and the general risk of pulling untrusted code automatically. Submodules are the primary vector for filesystem-based git attacks.

**What could break:** Projects using submodules require manual `git submodule update --init`. This is a one-time setup cost per clone.

**Why this default:** Submodule auto-recursion is the enabler for multiple critical CVEs. Explicit initialization is a small price for eliminating an entire attack class.

### `safe.directory = *` detection and removal

**What it does:** Detects and offers to remove the `safe.directory = *` wildcard, which completely disables git's directory ownership safety check.

**Attack/risk mitigated:** CVE-2022-24765 — on shared systems, any user can plant a `.git` directory in a location another user will `cd` into, achieving arbitrary config injection and potentially code execution via hooks.

**What could break:** Removing the wildcard may surface ownership errors for repositories on network drives or external media. These should be added individually: `safe.directory = /path/to/specific/repo`.

**Why this default:** The wildcard is always wrong. It exists because people encounter the ownership error and google a quick fix without understanding what they're disabling.

---

## Pull Hardening

### `pull.ff = only`

**What it does:** Refuses non-fast-forward pulls. If the remote branch has diverged, git will error instead of creating a merge commit or silently rebasing.

**Attack/risk mitigated:** Force-pushed branches (rewritten history) are surfaced as errors rather than silently merged. This makes history rewriting attacks visible — the developer must explicitly decide how to handle the divergence.

**What could break:** `git pull` on a diverged branch needs an explicit `--rebase` or `--no-ff`.

**Why this default:** Silent non-fast-forward pulls hide potentially dangerous history rewrites.

### `merge.ff = only` (removed)

Earlier releases also set `merge.ff=only`. No force-push scenario involves a local merge (pulls are already covered), and the setting breaks every ordinary feature-branch merge. It is no longer applied. The audit mentions a leftover value without counting it, with the command to remove it.

---

## Transport Security

### `url."https://".insteadOf = http://`

**What it does:** Automatically rewrites any `http://` remote URL to `https://`, ensuring all HTTP-based git operations use TLS encryption.

**Attack/risk mitigated:** Plaintext HTTP transmits credentials and code in the clear, enabling trivial MITM attacks on any network between the developer and the git server.

**What could break:** Repositories hosted on servers that genuinely only support HTTP (no TLS). This is increasingly rare and is itself a security concern.

**Why this default:** There is no legitimate reason to use unencrypted HTTP for git operations in 2026.

### `http.sslVerify = true`

**What it does:** Enforces TLS certificate verification for all HTTPS git operations. This is git's default, but the script audits it because `http.sslVerify = false` is a common "quick fix" that people forget to undo.

**Attack/risk mitigated:** Disabling SSL verification allows MITM attacks even over HTTPS — the attacker presents any certificate and git accepts it.

**Audit semantics:** Unset is **not** the same as overridden. The audit reports an unset `http.sslVerify` as OK (git's built-in default is `true`) and only flags an explicit insecure override. The apply phase still pins it to `true` when other changes are being made, as a guard against future overrides in lower-precedence scopes.

**What could break:** Self-signed certificates on internal git servers. The proper fix is to add the CA certificate to git's trust store (`http.sslCAInfo`), not to disable verification globally.

**Why this default:** Ensuring the default hasn't been overridden. This is a safety net, not a new restriction.

---

## Credential Storage

### Platform-specific credential helper (`osxkeychain` / `libsecret`)

**What it does:** Configures git to store credentials in the OS keychain (macOS Keychain, Linux libsecret/GNOME Keyring) instead of plaintext files.

**Attack/risk mitigated:** `git-credential-store` writes passwords to `~/.git-credentials` in plaintext. Modern infostealer malware specifically targets this file. OS keychains encrypt at rest and require authentication to access.

**What could break:** Nothing. Credential helpers are transparent to git operations. The only friction is initial keychain authentication on first use.

**Every scope counts:** git runs every configured helper in order: the system file, then the global one, plus `credential.<url>.helper` entries for matching hosts. A `store` in the system gitconfig keeps writing plaintext even if `~/.gitconfig` names a keychain. The audit therefore lists every effective helper with its scope. When the plaintext store comes from the system file, apply writes an empty `credential.helper` entry at the top of the global list (git's reset rule), then the user's other non-plaintext global helpers, then the keychain helper. No root access is needed.

**Why this default:** Plaintext credential storage is the #1 workstation-level credential theft vector according to both research reports.

---

## Credential Hygiene (audit-only)

### Plaintext file detection (`~/.git-credentials`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`)

**What it does:** Warns if plaintext credential files exist on the filesystem. Does not modify or delete them.

**Attack/risk mitigated:** These files are primary targets for infostealer malware and are trivially readable by any process running as the user.

**What could break:** Nothing — audit only.

**Why audit-only:** Deleting credential files could lock the user out of services. The script warns and lets the user decide.

---

## Global Gitignore

### `core.excludesFile = ~/.config/git/ignore`

**What it does:** Creates a global gitignore with patterns for common secret files (`.env`, `*.pem`, `*.key`, `credentials.json`), Terraform state (`*.tfstate`), and OS/IDE artifacts.

**Existing files are never overwritten.** The file git reads is `core.excludesFile`, or `$XDG_CONFIG_HOME/git/ignore` when that key is unset, so a populated default file with the key unset is a working gitignore and the audit accepts it. When the file exists but lacks the secret patterns, apply appends that block and leaves everything else as it was. A file that is not writable (a dotfile manager's symlink into a read-only store) is reported instead.

**Attack/risk mitigated:** Accidental commits of secrets and credentials. No amount of scanning catches what was never tracked in the first place.

**What could break:** Nothing — `.gitignore` only affects untracked files. Files already tracked are unaffected. The `!.env.example` negation allows committing example env files.

**Why this default:** A global gitignore is the simplest possible defense against the most common category of git security incidents.

---

## Defaults

### `init.defaultBranch = main`

**What it does:** Sets the default branch name for new repositories to `main` instead of `master`.

**Attack/risk mitigated:** None directly. This is an industry standardization that reduces confusion and aligns with GitHub's default (changed in October 2020).

**What could break:** Scripts that hardcode `master`. These should be updated regardless.

**Why this default:** Consistency with the ecosystem. Every major git hosting platform now defaults to `main`.

---

## Forensic Readiness

### `gc.reflogExpire = 180.days` / `gc.reflogExpireUnreachable = 90.days`

**What it does:** Extends git's reflog retention from the defaults (90 days reachable / 30 days unreachable) to 180/90 days. The reflog records every HEAD movement — commits, checkouts, resets, rebases.

**Attack/risk mitigated:** In a post-compromise investigation, the reflog is the primary tool for reconstructing what happened. Extended retention gives incident responders more time to discover and investigate force-push attacks, unauthorized commits, and branch manipulation.

**What could break:** Slightly more disk usage from retained reflog entries. The impact is negligible — reflogs are small text records.

**Trade-off:** Longer retention also doubles how long a secret survives on disk after it was amended or rebased away: the old commit stays reachable from the reflog for 90 days instead of 30. A leaked secret must be rotated anyway. After removing one, expire it explicitly in that repository with `git reflog expire --expire-unreachable=now --all && git gc --prune=now`. The apply prompt says so.

**Why this default:** The Claude research report specifically recommends this for forensic readiness. The disk cost is trivial compared to the investigative value.

---

## Visibility

### `log.showSignature = true`

**What it does:** Shows GPG/SSH signature verification status in `git log` output by default.

**Attack/risk mitigated:** Makes unsigned or invalid signatures visible in normal workflow. Without this, developers must remember to use `git log --show-signature` to check.

**What could break:** More than "slightly more verbose" — be honest about this one:

- **Anything that parses `git log` output breaks.** Scripts, release tooling, and integrations that read log output without `--no-show-signature` get signature blocks interleaved with the text they expect to parse.
- **Every log invocation pays a verification cost** (an `ssh-keygen`/`gpg` call per displayed commit), which is noticeable on large histories.
- **Without a matching allowed_signers entry, every entry shows "No principal matched"** noise — which is why the script now smoke-tests the signature round-trip at setup time.

Scripts you control should use `git log --no-show-signature` or `git -c log.showSignature=false`. Tier: preference — turn it off if it fights your tooling; verification on the hosting platform is unaffected.

**Why this default:** Signature verification is only useful if people see the results. Making it visible by default closes the gap between "we sign commits" and "we verify signatures."

---

## Signing Configuration

### `gpg.format = ssh`

**What it does:** Uses SSH keys (instead of GPG) for commit and tag signing.

**Attack/risk mitigated:** Same as GPG signing — proves key possession at commit time, preventing commit author impersonation (the PHP git server compromise of 2021 is the canonical example).

**Why SSH over GPG:** SSH keys are already managed by every developer. GPG requires a separate keyring, key server interaction, and has a notoriously steep learning curve. SSH signing (available since Git 2.34) provides equivalent cryptographic guarantees with dramatically less operational friction.

**Trade-off:** SSH signing keys have no built-in expiry. Revocation exists in two places. Locally, git honours `gpg.ssh.revocationFile` (an OpenSSH KRL or a plain list of revoked public keys), so `git verify-commit` and `git log --show-signature` reject signatures by a revoked key. `--reset-signing` offers to add the retired key to `~/.config/git/revoked_signers` and set that option (interactive only, default No). On the forge, delete the key from the account's signing keys. Forges differ in whether old signatures then flip from "Verified".

**Forge registration:** A signature only shows as "Verified" when the public key is registered as a *signing* key: GitHub → Settings → SSH and GPG keys → New SSH key → Key type **Signing Key**; GitLab → Preferences → SSH Keys → Usage type **Signing** (or Authentication & Signing). An authentication-only entry does not count. The wizard prints these steps and the key after enabling signing.

### `commit.gpgsign = true` / `tag.gpgsign = true` / `tag.forceSignAnnotated = true`

**What it does:** Automatically signs all commits and tags with the configured signing key.

**Attack/risk mitigated:** Without signing, anyone who can push to a repository can impersonate any other developer by setting `user.name` and `user.email` to their values. Signed commits prove the private key holder created the commit.

**What could break:** Commits will fail if no signing key is configured. The script only enables these settings when a key is available.

**Why this default:** Commit signing is an accountability control. In the PHP compromise, malicious commits were attributed to Rasmus Lerdorf and Nikita Popov — signing would have immediately flagged them as forgeries.

### `gpg.ssh.allowedSignersFile = ~/.config/git/allowed_signers`

**What it does:** Points git to a local file mapping email addresses to their authorized public keys, enabling local signature verification without a network round-trip.

**What could break:** Nothing — the file is additive. Without it, local verification simply doesn't work (signatures are only verified on the hosting platform).

**The "No principal matched" trap:** verification matches the *committer email* against the principals in this file. If a repo overrides `user.email` (work vs. personal identities) or the entry was written with a different address, `git log` shows "Good signature … No principal matched" on every commit. To catch this at setup time instead of in every future log, the script offers a signing smoke test after enabling signing: it signs a test message with the configured key and verifies it against allowed_signers with the recorded principal. Per-identity setups need one allowed_signers line per email (the same key can appear on multiple lines).

---

## SSH Configuration

**How the script reads and writes `~/.ssh/config`:** ssh resolves options with *first-obtained-wins* semantics, and a directive inside a `Host github.com` block does not apply globally. The audit therefore only counts directives in **global scope** (top-level lines or a `Host *` block) — a directive that exists only in host-specific blocks is reported as "no global default". When applying, the script replaces values in global scope only, and appends new directives in a `Host *` block at the **end** of the file, so existing host-specific settings always keep precedence. `Include`-d files are scanned for keys (one level deep) but their directives are not audited or modified; the audit prints a notice when Includes are present.

### `StrictHostKeyChecking = accept-new`

**What it does:** Automatically accepts host keys on first connection (TOFU — Trust On First Use) but rejects changed keys on subsequent connections.

**Trade-off:** `ask` (the default) prompts on every new host — most users blindly type "yes" without verifying the fingerprint, providing no real security benefit. `no` accepts anything, including MITM attacks. `accept-new` is the pragmatic middle ground: it stops the prompt fatigue while still detecting host key changes (the actual attack scenario).

### `HashKnownHosts = yes`

**What it does:** Stores host entries in `~/.ssh/known_hosts` as hashed values instead of plaintext hostnames.

**Attack/risk mitigated:** If the known_hosts file is exfiltrated, the attacker cannot enumerate which servers the developer connects to. Hashing makes the file useless for reconnaissance.

**What could break:** Manual inspection of `known_hosts` becomes impossible. `ssh-keygen -F hostname` still works for lookups.

### `IdentitiesOnly = yes`

**What it does:** Only offers SSH keys explicitly configured in `~/.ssh/config` (via `IdentityFile`) or specified on the command line. Without this, ssh-agent offers ALL loaded keys to every server.

**Attack/risk mitigated:** A malicious SSH server can enumerate which keys a client holds by observing which public keys are offered during authentication. With many keys loaded, this leaks information about which services the developer has access to.

**What could break:** Connections that rely on ssh-agent offering the right key automatically will need explicit `IdentityFile` entries in `~/.ssh/config`. This is good practice regardless.

### `AddKeysToAgent = 8h`

**What it does:** Automatically adds file-based keys to the SSH agent on first use, so the passphrase is entered once, and removes them again after eight hours.

**Why this default:** Reduces friction for passphrase-protected keys; without it developers either skip passphrases or work around them. With plain `yes` a key stays in the agent until the agent exits, often for weeks on a laptop. The lifetime bounds that window to a working day. `confirm` would bound use even better but needs an `ssh-askpass` program, which macOS does not ship, so every signature would fail there. The audit accepts any bounded value (`confirm`, `no`, or another interval) and flags `yes` and `ask`: `ask` only confirms adding the key, which then stays in the agent like `yes`. OpenSSH older than 8.2 does not know the interval form, so it keeps `yes`. Vault agents (1Password, Bitwarden) manage their own approval and are unaffected.

### `PubkeyAcceptedAlgorithms` (removed)

Earlier releases restricted `PubkeyAcceptedAlgorithms` to ed25519 and ECDSA. That directive only selects which signature algorithms the client uses for **its own** keys. A server cannot downgrade a client that holds only ed25519 keys, so it offered no protection. Its only effect was locking out RSA key holders, which is why two guards had to be built around it. It also allowed ECDSA while the key hygiene audit warns about ECDSA. It is no longer applied. An existing line is left in place and mentioned in the audit. A crypto policy belongs in `HostKeyAlgorithms` and `KexAlgorithms`, which bind the server side; [Post-Quantum Readiness](#post-quantum-readiness) covers the `KexAlgorithms` one dev-harden now applies.

### `IdentityAgent` (vault socket)

Values containing whitespace are written double-quoted. The 1Password socket on macOS lives under `~/Library/Group Containers/…`, and ssh rejects the whole config file on an unquoted path with a space. An existing `IdentityAgent "~/…"` is compared with `~` expanded, so it equals the same socket spelled out in full.

`-y` only writes a global `IdentityAgent` when the detected vault agent actually holds at least one key. Pointing every ssh connection at an empty agent would break key authentication everywhere. Interactively, an empty agent is still offered, with a warning and a default of No.

---

## SSH Key Hygiene (audit-only)

### Weak key detection (DSA, ECDSA, short RSA)

**What it does:** Scans `~/.ssh/*.pub` and keys referenced in `~/.ssh/config` for deprecated or weak key types, and labels every key as classical or post-quantum hybrid. ed25519 and security-key types stay OK; see [Post-Quantum Readiness](#post-quantum-readiness) for why.

**Why audit-only:** Key migration requires generating new keys, updating authorized_keys on all servers, and reconfiguring services. This is too impactful to automate.

**Why hygiene tier:** no setting can change a key, so `-y` cannot fix these findings and they must not fail the `--audit` gate. The section pins its own tier for that reason.

### FIDO security-key handles

The unencrypted-key probe derives the public key with an empty passphrase. That also succeeds for `sk-ssh-ed25519` and `sk-ecdsa` key files, but those files are only handles: the private key never leaves the hardware token, and a handle cannot be imported into a vault. The audit recognises them by their derived key type and reports them as OK.

---

## Post-Quantum Readiness

In December 2026 the NSA told owners of national security systems to accelerate the move to post-quantum cryptography, after frontier AI companies disclosed discoveries affecting some cryptography in use. No algorithm was named and no deadline changed. dev-harden treats that as a reason to check what a developer workstation can already do, in the order the risk arrives.

### Key exchange comes first

A session recorded today can be decrypted once its key exchange is broken, so confidentiality is the part with a deadline in the past. Signatures have no such problem: nobody can forge one retroactively.

**What the audit checks:** the *effective* `KexAlgorithms` of the client, read with `ssh -G` for a host name that only global blocks match. Reading the effective value catches a client too old to offer a hybrid exchange, a `KexAlgorithms` line an older hardening guide pinned to classical algorithms, and a line that lists a classical exchange first. A global `WarnWeakCrypto no` is reported, and host blocks that pin a classical exchange are listed for information.

**Tiers:** a client that supports a hybrid exchange but does not prefer it is security tier, because one line fixes it and `-y` writes that line. A client with no hybrid exchange at all (OpenSSH before 8.5) is hygiene: only an upgrade helps, and a gate that can never pass on RHEL 8 or Debian 11 would gate nothing.

**What apply writes:** with no global `KexAlgorithms` line it writes `KexAlgorithms ^<hybrid exchanges>`. The `^` form prepends to ssh's default set and keeps following it across upgrades. That matters on OpenSSH 8.5 to 8.9, where `sntrup761x25519-sha512@openssh.com` exists but is not offered by default. An explicit list the user wrote is kept, in order, behind the hybrid exchanges. Either way the classical fallback stays, so no server stops working. If ssh still prefers a classical exchange afterwards, the value comes from an included or system-wide file and the script says so.

**Why post-quantum-only is opt-in:** listing only hybrid exchanges makes ssh fail instead of falling back, which is the stronger setting and a lockout. Probed on 2026-12-11, Azure DevOps and AWS CodeCommit offered finite-field Diffie-Hellman only; GitHub, GitLab, Bitbucket, Codeberg and sourcehut offered `mlkem768x25519-sha256`. The prompt defaults to No, `-y` never applies it, and it prints the per-host exception block to place above the global line.

**Which config is read:** ssh takes the home directory from the account database, not from `$HOME`. When the two agree, `ssh -G` is run plain and sees the user config, included files and the system-wide config. When they differ (containers, `sudo -E`, the test sandbox), the config this script manages is named with `-F`, which leaves the system-wide file out.

### git over HTTPS

git has no setting for TLS key-exchange groups, so this is an advisory line and never a finding. The script finds the libcurl that `git-remote-https` is linked against and asks the curl built on that same library for its TLS backend. The curl on `PATH` is often a different build. OpenSSL offers the hybrid group `X25519MLKEM768` by default from 3.5. On macOS 27 both Apple's git and Homebrew's git link `/usr/lib/libcurl`, which uses LibreSSL 3.3.6 and cannot negotiate it: a handshake against a server that accepts only the hybrid group fails. Other libraries are reported as undetermined rather than guessed from a version table.

Capability is half the answer. On 2026-12-11 github.com negotiated X25519 over HTTPS even with a client that offered the hybrid group first, while its SSH endpoint negotiated `mlkem768x25519-sha256`. For GitHub the post-quantum transport is SSH.

### Signing and authentication keys

`ssh-mldsa44-ed25519` (ML-DSA-44 combined with Ed25519, enabled in OpenSSH 10.6) is recognised everywhere a key type is matched: the hygiene audit, the signing pickers, `allowed_signers` and `--reset-signing`. Only the final name counts. OpenSSH 10.4 and 10.5 carried an experimental variant under an `@openssh.com` suffix, and 10.6 does not read those keys.

**Why ed25519 and security keys stay `[OK]`:** they hold against today's attackers. The audit labels them "classical, not post-quantum" so the inventory shows what is left to move, and RSA, DSA and ECDSA holders are pointed at the hybrid type where the client has it.

**Why the hybrid key is offered and not recommended:** key theft is the realistic threat to a signing key today, and a hardware-backed or vault-held key answers it. In December 2026 no security key could hold a post-quantum SSH key (OpenSSH has no `-sk` variant), 1Password's agent did not serve one, and GitHub reportedly rejected the key on upload. A hybrid key therefore means a key file on disk and commits that show as unverified on some forges. The wizard offers it as option `p` on OpenSSH 10.6+ and says so; a hardware-backed key remains the recommendation. A hybrid signature is about 5 KB per commit, against about 300 bytes for ed25519.

On macOS the same `PATH` problem as with security keys applies: Apple's `ssh-keygen` (OpenSSH 10.3 on macOS 27) cannot read the key, so `gpg.ssh.program` is pinned to the `ssh-keygen` that can.

### What this is not

OpenSSH's hybrids use ML-KEM-768 and ML-DSA-44. CNSA 2.0 asks for ML-KEM-1024 and ML-DSA-87, so nothing here makes a workstation CNSA 2.0 compliant, and the output never says so. Host keys are left alone: forging one needs a real-time break, and in December 2026 only Codeberg offered a post-quantum host key. git's SHA-1 object IDs are a separate matter. They are not a quantum problem, and they are not something a client-side setting changes for an existing repository.

---

## Agent-Backed Keys

The end state the agent path targets: **a machine can pass the full audit and have working signing + authentication with zero plaintext private keys on disk.** The private key lives inside a vault SSH agent (1Password, Bitwarden) or a forwarded upstream agent; the on-disk footprint is at most a public-key stub.

### Why vault agents beat on-disk keys

A plaintext `~/.ssh/id_ed25519` is a single file an attacker who gets *any* code execution as your user can read and exfiltrate. A passphrase helps only while the key is at rest — the moment `ssh-agent` (or a long-lived `ssh` process) holds the decrypted key, it is recoverable from process memory. A vault-backed agent changes the trust boundary:

- The private key never leaves the vault's process. `ssh-add -L` and a signing request return a *signature*, never the key. There is no decrypted-key-on-disk and no plaintext file to steal.
- Each use can require an explicit, per-operation approval (1Password's biometric/Touch ID prompt, Bitwarden's unlock). An infostealer that reads files finds nothing; an attacker who wants a signature has to defeat an interactive approval, not copy a file.
- Revocation and rotation happen in one place (the vault), not across scattered `~/.ssh` directories.

This is why the audit treats an **unencrypted** private key in `~/.ssh` as a security-tier finding while leaving an encrypted one un-flagged, and why the signing wizard offers the agent path before offering to generate a file-based key.

### Forwarded-agent threat model

`SSH_AUTH_SOCK` is a generic agent endpoint. When it is set *alongside* `SSH_CONNECTION`/`SSH_TTY`, you are almost certainly inside an SSH session with **agent forwarding** (`ForwardAgent yes`) — your local agent's socket is exposed on the remote host. The script detects this and labels the socket "forwarded" rather than assuming a local vault agent.

The risk is concrete: **root (or any process able to read the forwarded socket) on the remote host can use your agent to authenticate as you, anywhere, for the lifetime of the connection.** They cannot extract the key, but they can borrow it. The mitigations the docs steer toward:

- Forward an agent only to hosts you fully trust, and prefer `ForwardAgent` scoped to a specific `Host` block over a global default.
- Prefer per-use approval (a vault agent makes each forwarded signature an interactive prompt on *your* machine, so a silent remote abuse is visible).
- For build/CI containers, a vault agent on the host with a narrowly forwarded socket beats copying a key file into the image.

Because a forwarded session has no local key files, the audit must not make file-based assumptions there: key inventory comes from probing reachable agents read-only (`ssh-add -L`), never from requiring an `~/.ssh/id_*` file to exist.

### `key::` signing — a literal public key, no file

Git 2.34+ with `gpg.format=ssh` accepts a `user.signingkey` of the form `key::ssh-ed25519 AAAA… comment`: the **literal public key**, inline, with no file path. This is the natural fit for an agent-only machine — the signing key is identified by its public material (which the agent will sign for), and nothing private touches disk. The audit understands this form: it accepts a `key::` value, and verifies the same public blob is present in `allowed_signers` so local verification round-trips.

### The public-key-stub pattern for `IdentitiesOnly`

`IdentitiesOnly yes` (which the SSH hardening applies) tells ssh to offer **only** the keys named by `IdentityFile`, instead of throwing every agent key at the server. That is good hygiene — it stops ssh from leaking *which* keys you hold to every host — but it has a sharp edge for agent-only users: with no `IdentityFile` lines, `IdentitiesOnly yes` would offer *nothing* and lock you out.

The resolution is the **public-key stub**: write `~/.ssh/<name>.pub` (public material only — consistent with the zero-plaintext goal) and a matching `IdentityFile ~/.ssh/<name>` line. ssh reads the `.pub` to know *which* identity to request, then asks the agent to do the actual signing; the private half stays in the vault. So before applying `IdentitiesOnly yes` the script checks that either a global `IdentityFile` exists or on-disk stubs match the agent keys; if the user is agent-only with no stubs, it offers to write the stubs (or, if declined, skips the directive with a warning rather than applying a lockout). `IdentitiesOnly yes` is never applied in a state that would stop agent keys from being offered.

---

## Plaintext Secret Inventory

Beyond SSH keys, a developer machine accumulates long-lived plaintext credentials: `~/.aws/credentials`, cloud-CLI tokens, package-registry tokens, kubeconfigs, database passwords, and `.env` files. These are the highest-value, lowest-effort target for an attacker who gets any code execution as the user — no exploitation required, just a file read. The Secret Inventory generalizes the four files the script already audited (`~/.git-credentials`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`) into a comprehensive, fixed registry and attaches concrete 1Password migration steps so each finding is actionable rather than merely alarming.

### The five solution shapes (and why this one)

When deciding *what* the tool should do about a plaintext secret, five shapes were on the table:

- **Shape A — audit-only (report path + kind).** Names the exposure; changes nothing.
- **Shape B — audit + `chmod 600`.** Additionally tightens permissions so other local accounts can't read it.
- **Shape C — drive the vault CLI** (`op item create`, `op plugin init`) on the user's behalf to migrate the secret.
- **Shape D — delete/rename the plaintext** after migration.
- **Shape E — rewrite the consuming config** to read from the vault (`op inject`/`op run` templates).

The feature ships **A + B only**, and *prints* C/D/E as next steps. The reasoning:

- **Never read or print a value.** Output is path + kind. A tool whose job is to reduce secret exposure must not become a new exposure by echoing secrets into a terminal or a log. (See "minimal-read discipline" below.)
- **Driving the vault CLI (C) is out of scope.** It would require an authenticated `op` session, the `op` command surface drifts between versions, and a tool that creates vault items on your behalf is one bug away from putting the *wrong* thing in your vault. Printing the exact `op plugin init aws` / `op inject` command is the honest line: actionable, but the user stays in control.
- **Deleting the plaintext (D) is the user's call.** Deleting a credential file that a still-running tool depends on can break a working setup; the script never deletes credential files (consistent with the v0.6 rule that `-y` never deletes anything). The "delete the plaintext after migrating" step is printed for the user to perform.
- **`chmod 600` (B) is the one safe mutation.** It only ever *tightens* permissions on a regular file the user owns; it never loosens, never recurses, never touches directories. That makes it safe to apply by default (interactive default-Yes, auto under `-y`) — it is additive hardening, categorically different from deletion.

### Why audit-only + chmod-only

The dividing line is reversibility and blast radius. `chmod 600` is reversible and cannot lose data, so it is applied. Everything that could *lose* a secret (delete), *create* the wrong vault item (drive `op`), or *break a working config* (rewrite the consumer) is left to the user with an exact printed command. This keeps the tool's own failure modes bounded: the worst thing a bug here can do is over-tighten a file's permissions or print a finding for a file that isn't really a secret — never destroy a credential or leak one.

### Bounded-depth walk and the prune list

`.env` files don't live at fixed paths — they sit in project trees (`~/projects/<repo>/.env`). Finding them needs a walk, but an unbounded `$HOME` scan on a machine with millions of files (think `node_modules`) would be slow enough that users disable the section, and following symlinks could wander out of `$HOME` entirely.

So the walk is **bounded and explicit**:

- **`--scan-depth N` (default 4)** means: scan files whose parent directory is at most N directory hops below `$HOME`. Default 4 covers layouts like `~/src/<org>/<group>/<repo>/.env`; the old default of 2 missed common nested project trees. On a developer home with tens of thousands of directories the depth-4 walk takes a few seconds. The cap is *visible* — an `[INFO]` line names the depth and the skipped directories, honoring the "no silent caps" principle.
- **A fixed prune allowlist** (`node_modules`, `.git`, `vendor`, `.cache`, `.cargo`, `.rustup`, `.npm`, `Library`, `.Trash`, `.terraform`, `pkg`) is `-prune`d before the file-match branch. This is a fixed list, not a "skip any dot-dir" heuristic — the heuristic was rejected as both ambiguous and in conflict with discovering GCP service-account JSON, which can legitimately sit under a config dir.
- **A single `find` invocation**, NUL-delimited (`-print0` consumed by `read -r -d ''`) so filenames with spaces/tabs/newlines are safe, with symlinks never followed (`-type f`, no `-L`). The performance target — under 3 seconds on a 200k-file home dir dominated by pruned trees — is guaranteed by `maxdepth` + the prune list, not by opportunistically scanning fewer files.

### Minimal-read discipline and its honest floor

Scanning a file for a secret is itself a sensitive act, so every content detection is constrained to ascertain *presence* while holding as little of the secret as technically possible:

- **Match the key/marker, not the value.** A detection regex anchors on the credential's identifying key (`aws_secret_access_key`, `_authToken=`, `oauth_token:`) and matches **at most one byte** of the value — solely to prove it is non-empty (`_authToken=[^[:space:]]`, never `_authToken=.+`). No `.+`/`.*`/`{n,}`/capture groups are applied to the value region.
- **Presence, never validation.** The script does not check that a token "looks real" (length, charset, checksum) — that would require reading the whole value. Key + non-empty value is enough to warn.
- **Quiet match, discarded output.** All scanning goes through one helper (`scan_quiet`) in quiet/first-match mode (`rg -q --max-count=1`, or `grep -qEm1`); the matched text is never captured into a variable, never piped through `sed`/`awk`/`cut`, never printed. One function is the single enforcement point, so auditing it audits the whole feature's read discipline.

**The honest floor:** both `rg` and `grep` read input a line at a time, so the *line* containing a secret transiently exists inside the **scanner's** process buffer for the duration of one match — `-m1` stops at the first matching *line*, not the first byte. This is the minimum achievable with line-oriented tooling. The guarantee the feature makes is precisely scoped: **the bash process never captures, stores, or emits the value**, and no detection pattern deliberately consumes past the first value byte. It does *not* claim a bounded number of bytes is read from the file — claiming otherwise would be dishonest. (One registry entry, URL-embedded credentials in `pip.conf`, must span `:`…`@` across the password by necessity; it is the documented exception, still never captured or printed.)

There is also one ambient-state hazard worth recording: the audit-tier global is *sticky*. Because the inventory runs after other sections (which leave the tier at `security`), every finding sets its own tier immediately before emitting — a forgotten `set_tier hygiene` would silently push `.env`/gradle noise into the security count and fail `--audit`. Noisy detectors (`.env`, `gradle.properties`, the secret-shaped-assignment heuristic) live in **hygiene**/**info** and never gate the audit exit code, so `--audit` flags real exposure without drowning in false positives.

---

### CLI login stores, git config tokens and shell history

Several cloud and deploy CLIs keep login tokens in plaintext files by default. Paths and markers below come from each tool's own source code. Each check needs a **non-empty** credential value, because logout usually leaves the key with an empty value.

| Store | Path (env override) | Tier |
|---|---|---|
| gcloud | `credentials.db` (refresh tokens, keys), `access_tokens.db` (short-lived) in `$CLOUDSDK_CONFIG` or `~/.config/gcloud`. Plaintext SQLite; only a row count is queried | security / hygiene |
| AWS | static keys in `~/.aws/config` profiles (`$AWS_CONFIG_FILE`), besides `credentials` | security |
| Azure CLI | `msal_token_cache.json`, `service_principal_entries.json`, legacy `accessTokens.json` in `$AZURE_CONFIG_DIR` or `~/.azure` (plaintext on macOS and Linux) | security |
| Vault | `~/.vault-token` | security |
| rclone | `rclone.conf` unless rclone config encryption is on; obscured passwords are reversible | security |
| wrangler | `.wrangler/config/*.toml` (legacy `~/.wrangler` wins; macOS `~/Library/Preferences`) | security |
| Netlify, Vercel, Fly.io | `netlify/config.json`, `com.vercel.cli/auth.json`, `~/.fly/config.yml` | security |

The global git config is scanned for a password embedded in a URL (`url.*.insteadOf` rewrites), an `Authorization` `http.extraHeader`, and literal secrets echoed by an inline `!` credential helper. The backup code already treated the file as sensitive; now the audit does too. Shell history files (bash, zsh including macOS per-session histories, fish) are scanned for well-known token shapes and secret assignments at hygiene tier, because pasted secrets live there indefinitely.

The advisor's "store it in 1Password" example now pipes an item template into `op item create -` from the bash builtin `printf`, after `read -rs SECRET`. The secret never appears in a process argument list or in shell history, unlike an `credential=…` assignment argument.

---

## Security-Key Signing on macOS

git signs by running `gpg.ssh.program`, or the first `ssh-keygen` on `PATH` when that is unset. Apple's `/usr/bin/ssh-keygen` ships an `ssh-sk-helper` built without libfido2, so it fails on an `sk-*` key with "No FIDO SecurityKeyProvider specified". A terminal with Homebrew first on `PATH` hides this; a GUI client or IDE gets Apple's binary and every signed commit fails there.

When signing is enabled with a file-based security key on macOS and `gpg.ssh.program` is unset, the script sets it to Homebrew's `ssh-keygen` (detected by the libexec helper beside it, never by running it). A program the user already chose, such as 1Password's `op-ssh-sign`, is kept. The audit reports the unset case at hygiene tier: signing does work in one context, and apply fixes it. Agent-held keys are not affected, because the agent performs the FIDO operation.

---

## SSH Config Scope

ssh uses the first value it obtains for a directive, so the script has to know which blocks apply to every host. One parser decides that for the audit, the append path and the rewrite path: a block is global when it is `Host` with a `*` pattern and no negated pattern, or `Match all`. Trailing comments (`Host * # defaults`), trailing whitespace and quoted patterns (`Host "*"`) are accepted, as ssh accepts them. Before this was unified, a commented `Host *` block was treated as host-specific: its `ForwardAgent yes` was reported as unset, and apply appended a second `Host *` block that ssh never reached.

---

## Write Protection

**What it checks:** whether anyone but the owner can write to the global hooks directory, a hook in it, `~/.ssh`, `~/.ssh/config`, or a global git config file. Group write is ignored when the owning group is the user's private group (umask 002 is the default on Fedora and Debian-family systems).

**Why security tier:** write access to any of these is code execution as the user on the next git or ssh command. `-y` removes the group/other write bit, so the finding never outlives an apply. Symlinks and files owned by someone else are reported and left alone.

Private keys get the ordinary permission check (group/other *readable*, hygiene tier, fixed with `chmod 600`): ssh refuses to use such a key, but the file stays readable to other users.

---

## Symlinked Credential Files

Fixed-path entries of the secret inventory, the global git config files and shell rc files are read **through** a symlink. Dotfile managers (Home Manager, GNU Stow, chezmoi) symlink exactly these paths, and the tool that owns each file reads through the link too. Reporting a link without looking at it flagged every clean symlinked `~/.gitconfig` as "embedded credentials" and failed `--audit` permanently. The permission check judges a link by its target's mode and never queues it for `chmod`. The bounded `$HOME` walk still refuses to follow links, which is what keeps it inside `$HOME`.

---

## Environment Overrides

**What it checks:** `GIT_SSL_NO_VERIFY` (any value disables TLS verification), `GIT_ALLOW_PROTOCOL` (replaces every `protocol.*.allow` policy; flagged when it lists anything other than `https` and `ssh`, because a listed protocol becomes `always` and `file` there re-enables file-based submodule clones), `GIT_SSH_COMMAND` when its command line switches off host key verification (`StrictHostKeyChecking=no`, `UserKnownHostsFile=/dev/null`), and injected config via `GIT_CONFIG_PARAMETERS` or `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_<n>`. Injected config is flagged when it touches a key this script manages (signing keys included: an injected `commit.gpgsign=false` undoes signing), by key name only; values are never printed because they can carry tokens. The live environment is checked, and so are the shell startup files that would export these variables (bash, zsh, fish), with commented lines skipped.

**Why:** These variables outrank every config file, so they defeat the hardened settings silently. `GIT_SSL_NO_VERIFY` exported from a rc file is security tier; other persisted overrides are hygiene, because some (an `https:ssh` allowlist) are themselves hardening. `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM` and `GIT_CONFIG_NOSYSTEM` are reported as information so it is clear which files were audited.

---

## Not adopted: pinned host keys

Pinning the published host keys of github.com and gitlab.com would remove trust-on-first-use for the two hosts where it is avoidable. It needs a maintained key list. GitHub rotated its RSA host key in March 2023, and a stale pinned key turns into a hard failure, or into users trained to delete `known_hosts` entries. dev-harden leaves this to `ssh-keyscan` plus out-of-band fingerprint checks against each forge's documentation.

---

## Admin Recommendations (informational only)

These settings require server/org-level access and cannot be applied by a workstation tool:

- **Branch protection rules** — prevent direct pushes to main
- **Vigilant mode** — flag unsigned commits visibly on the hosting platform
- **Force-push restrictions** — prevent history rewriting on protected branches
- **Fine-grained, short-lived tokens** — reduce blast radius of token compromise
- **Signed commit requirements** — enforce signing at the server level
- **Separate signing keys per org** — prevent cross-platform identity correlation (OSINT)
