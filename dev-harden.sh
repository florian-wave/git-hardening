#!/usr/bin/env bash
# dev-harden.sh — Audit and harden global git configuration
# Usage: dev-harden.sh [--audit] [-y] [--reset-signing] [--help]

set -o errexit
set -o nounset
set -o pipefail
IFS=$'\n\t'

# ------------------------------------------------------------------------------
# Constants
# ------------------------------------------------------------------------------
readonly VERSION="1.0.0"
readonly BACKUP_DIR="${HOME}/.config/git"
readonly HOOKS_DIR="${HOME}/.config/git/hooks"
readonly ALLOWED_SIGNERS_FILE="${HOME}/.config/git/allowed_signers"
readonly REVOKED_SIGNERS_FILE="${HOME}/.config/git/revoked_signers"
readonly GLOBAL_GITIGNORE="${HOME}/.config/git/ignore"
readonly SSH_DIR="${HOME}/.ssh"
readonly SSH_CONFIG="${SSH_DIR}/config"

# Lifetime applied via AddKeysToAgent so a key loaded from a file leaves the
# agent after a working day instead of staying until the agent exits. Needs
# OpenSSH >= 8.2 (time-interval form); older clients fall back to "yes".
readonly SSH_AGENT_KEY_LIFETIME="8h"

# The hybrid post-quantum signature key type OpenSSH 10.6 enabled (ML-DSA-44
# combined with Ed25519): its name in a public key, and its ssh-keygen -t name.
readonly PQ_SIGNATURE_KEY_TYPE="ssh-mldsa44-ed25519"
readonly PQ_SIGNATURE_KEYGEN_TYPE="${PQ_SIGNATURE_KEY_TYPE#ssh-}"

# Hybrid post-quantum key exchanges dev-harden asks ssh for, best first:
# ML-KEM-768 with X25519 (OpenSSH 9.9+), then sntrup761 with X25519 under its
# standard name (9.0+) and its original vendor name (8.5+).
readonly PQ_KEX_PREFERENCE=(
    "mlkem768x25519-sha256"
    "sntrup761x25519-sha512"
    "sntrup761x25519-sha512@openssh.com"
)

# A host name no real Host block matches, so "ssh -G" resolves global scope.
readonly SSH_PROBE_HOST="dev-harden-probe.invalid"

# Generic secret-assignment heuristic (v0.8 FR1). Catches FOO_TOKEN=…,
# export API_KEY=… style assignments in shell rc files. Hygiene-tier only.
# Keyword adjacency-anchored to the =/: separator (denoise), matches exactly
# one non-space/non-quote value byte (FR1.1 — never spans the value), and
# excludes $-references via the final [^[:space:]"'$] class. Common rg↔grep
# subset only (no \b/\d/\w/\s). Run case-insensitively via scan_quiet -i.
readonly SECRET_ASSIGN_ERE="(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)[[:space:]]*[:=][[:space:]]*[\"']?[^[:space:]\"'\$]"

# Client-side hooks that get a dispatch stub when core.hooksPath is redirected,
# so repo-local hooks keep working in repositories that opt in. pre-commit and
# pre-push are handled separately (gitleaks scan + dispatch combined).
readonly DISPATCH_HOOK_NAMES=(
    applypatch-msg pre-applypatch post-applypatch
    pre-merge-commit prepare-commit-msg commit-msg post-commit
    pre-rebase post-checkout post-merge post-rewrite
    pre-auto-gc sendemail-validate post-index-change
)

# Repository-LOCAL config key that opts a repository into running its own
# hooks through the dispatch stubs. Clone never transfers local config, so a
# hook planted in a git dir (e.g. by a clone-time file-write CVE) stays inert
# until the user runs `git config dev-harden.trustLocalHooks true` in that repo.
readonly HOOK_TRUST_KEY="dev-harden.trustLocalHooks"

# Marker written into every hook this script installs. Used to tell our hooks
# (safe to upgrade in place) from user-managed ones (never touched). The ERE
# also matches hooks from releases published under the old git-harden.sh name.
readonly HOOK_OWNER_ERE="Installed by (dev|git)-harden\\.sh"

# Color codes (empty if not a terminal)
if [[ -t 2 ]]; then
    readonly RED='\033[0;31m'
    readonly GREEN='\033[0;32m'
    readonly YELLOW='\033[0;33m'
    readonly BLUE='\033[0;34m'
    readonly BOLD='\033[1m'
    readonly RESET='\033[0m'
else
    readonly RED=''
    readonly GREEN=''
    readonly YELLOW=''
    readonly BLUE=''
    readonly BOLD=''
    readonly RESET=''
fi

# Mode flags (mutable — set by parse_args)
AUTO_YES=false
AUDIT_ONLY=false
RESET_SIGNING=false
MIGRATE=false
PLATFORM=""

# Bounded .env/JSON walk depth for the secret inventory (v0.8 FR2/FR5).
# Meaning: scan files whose parent directory is at most this many levels below
# $HOME (find -maxdepth is SCAN_DEPTH+1). Validated as a string before any
# arithmetic by parse_args (FR5).
SCAN_DEPTH=4

# Files flagged group/other-readable by the FR3 permission audit during the
# secret inventory. Populated by secret_perm_check; the apply phase offers a
# single grouped `chmod 600` over this list. De-duplicated by absolute path so
# a file surfaced by several detection methods is only listed once.
SECRET_PERM_FLAGGED=()

# Findings recorded by the secret inventory for the v0.8 FR4 1Password advisor.
# Each entry is "<advisor-key>\t<path>" (TAB-separated). The advisor consumes
# this after the inventory in both --audit and apply phases, mapping the key to
# a tailored migration step. Reset at the top of audit_secret_inventory so a
# re-run does not accumulate stale findings. The path is the absolute file path
# (or directory, for the GPG-keys finding) of the credential.
SECRET_FINDINGS=()

# Hook, SSH and git config paths other users can write to, collected during
# the audit and offered for `chmod go-w` in the apply phase.
WRITE_EXPOSED=()

# Temp files and directories to remove when the script exits, however it
# exits (see install_temp_cleanup).
TEMP_PATHS=()

# Audit counters
AUDIT_OK=0
AUDIT_WARN=0
AUDIT_MISS=0

# Per-tier issue counters. Every audited item belongs to one tier:
#   security   — protects against a concrete attack vector
#   hygiene    — operational robustness / forensic readiness
#   preference — ecosystem alignment, no security impact
# Only security-tier issues drive the --audit exit code.
AUDIT_TIER="security"
TIER_SECURITY_ISSUES=0
TIER_HYGIENE_ISSUES=0
TIER_PREFERENCE_ISSUES=0

# Whether signing key was found
SIGNING_KEY_FOUND=false

SIGNING_PUB_PATH=""

# Principal (email) written to allowed_signers — used for the signing smoke test
SIGNING_PRINCIPAL=""

# OpenSSH client version (major.minor), empty when unknown
OPENSSH_VERSION=""

# Credential helper detected for this platform
DETECTED_CRED_HELPER=""

# Optional tool availability
HAS_YKMAN=false
HAS_FIDO2_TOKEN=false

# Set when a dependency is missing — suppresses trailing output so install
# instructions remain visible
MISSING_DEPENDENCY=false

# Installed git version (x.y.z) and the full `git --version` line, set by
# check_dependencies. The full line keeps vendor suffixes like "(Apple Git-155)".
GIT_VERSION=""
GIT_VERSION_STRING=""

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

die() {
    printf '%bError:%b %s\n' "$RED" "$RESET" "$1" >&2
    exit 1
}

# Quiet, first-match content scan with ripgrep preferred and a grep fallback.
# Returns only a status: 0 = matched, 1 = no match, >=2 = error. The matched
# text is discarded by both engines and never emitted. A no-match (1) is an
# expected, non-fatal outcome, so call sites must guard this (if/||).
# Usage: scan_quiet [-i] <ere> <file>
scan_quiet() {
    local ignore_case=false
    if [[ "$1" == "-i" ]]; then
        ignore_case=true
        shift
    fi
    local ere="$1"
    local file="$2"

    if command -v rg >/dev/null 2>&1; then
        if [[ "$ignore_case" == true ]]; then
            LC_ALL=C rg --quiet --max-count=1 --no-config --ignore-case -e "$ere" -- "$file"
        else
            LC_ALL=C rg --quiet --max-count=1 --no-config -e "$ere" -- "$file"
        fi
        return $?
    fi

    if [[ "$ignore_case" == true ]]; then
        LC_ALL=C grep -qElim1 -e "$ere" -- "$file"
    else
        LC_ALL=C grep -qElm1 -e "$ere" -- "$file"
    fi
    return $?
}

# Strip inline comments and surrounding quotes from an SSH config value.
# Handles: value # comment, "value", 'value', "value" # comment — with any
# whitespace around them. A quoted value ends at its closing quote, so a
# trailing comment or stray whitespace after it is dropped.
strip_ssh_value() {
    local val="$1"
    val="${val#"${val%%[![:space:]]*}"}"
    case "$val" in
        \"*)
            val="${val#\"}"
            printf '%s' "${val%%\"*}"
            return 0
            ;;
        \'*)
            val="${val#\'}"
            printf '%s' "${val%%\'*}"
            return 0
            ;;
    esac
    # Unquoted: a comment starts at whitespace followed by '#'.
    val="$(printf '%s' "$val" | sed 's/[[:space:]]\{1,\}#.*$//;s/[[:space:]]*$//')"
    printf '%s' "$val"
}

# Format a value for writing into the SSH config: ssh splits arguments on
# whitespace, so a value containing any must be double-quoted (a 1Password
# socket path under "Group Containers" otherwise breaks every ssh call).
ssh_quote_value() {
    local value="$1"
    case "$value" in
        \"*\") printf '%s' "$value" ;;
        *[[:space:]]*) printf '"%s"' "$value" ;;
        *) printf '%s' "$value" ;;
    esac
}

# List SSH config files to scan: the main config plus one level of Include
# expansion (globs and ~ resolved; relative paths resolve to ~/.ssh/).
# Deeper nesting is not followed — audit_ssh_config warns when Includes exist.
ssh_config_files() {
    [[ -f "$SSH_CONFIG" ]] || return 0
    printf '%s\n' "$SSH_CONFIG"

    local inc_line
    while IFS= read -r inc_line; do
        inc_line="$(strip_ssh_value "$inc_line")"
        [[ -z "$inc_line" ]] && continue
        local IFS_SAVE="$IFS"
        IFS=' 	'
        local pattern f
        for pattern in $inc_line; do
            pattern="${pattern/#\~/$HOME}"
            case "$pattern" in
                /*) ;;
                *) pattern="${SSH_DIR}/${pattern}" ;;
            esac
            # shellcheck disable=SC2086 # Intentional: Include values may glob
            for f in $pattern; do
                if [[ -f "$f" ]]; then
                    printf '%s\n' "$f"
                fi
            done
        done
        IFS="$IFS_SAVE"
    done <<EOF
$(grep -i '^[[:space:]]*include[[:space:]=]' "$SSH_CONFIG" 2>/dev/null | sed 's/^[[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]=]*//')
EOF
}

# Print raw IdentityFile values from the main SSH config and one level of
# included files.
list_identity_files() {
    local cfg
    while IFS= read -r cfg; do
        [[ -n "$cfg" ]] || continue
        grep -i '^[[:space:]]*IdentityFile[[:space:]=]' "$cfg" 2>/dev/null | \
            sed 's/^[[:space:]]*[Ii][Dd][Ee][Nn][Tt][Ii][Tt][Yy][Ff][Ii][Ll][Ee][[:space:]=]*//' || true
    done <<EOF
$(ssh_config_files)
EOF
}

# Set the tier attributed to subsequent print_warn/print_miss calls.
set_tier() {
    AUDIT_TIER="$1"
}

count_tier_issue() {
    case "$AUDIT_TIER" in
        security)   TIER_SECURITY_ISSUES=$((TIER_SECURITY_ISSUES + 1)) ;;
        hygiene)    TIER_HYGIENE_ISSUES=$((TIER_HYGIENE_ISSUES + 1)) ;;
        preference) TIER_PREFERENCE_ISSUES=$((TIER_PREFERENCE_ISSUES + 1)) ;;
    esac
}

print_ok() {
    printf '%b[OK]%b   %s\n' "$GREEN" "$RESET" "$1" >&2
    AUDIT_OK=$((AUDIT_OK + 1))
}

print_warn() {
    printf '%b[WARN]%b %s\n' "$YELLOW" "$RESET" "$1" >&2
    AUDIT_WARN=$((AUDIT_WARN + 1))
    count_tier_issue
}

print_miss() {
    printf '%b[MISS]%b %s\n' "$RED" "$RESET" "$1" >&2
    AUDIT_MISS=$((AUDIT_MISS + 1))
    count_tier_issue
}

# True if the file's first line looks like an SSH *public* key. Guards against
# private key material ending up in allowed_signers or git config.
is_public_key_file() {
    local f="$1"
    [[ -f "$f" ]] || return 1
    local first
    first="$(head -1 "$f" 2>/dev/null || true)"
    is_public_key_material "$first"
}

# True when the given STRING is OpenSSH public-key material (a key line, not a
# file). Used to guard against ever writing private material into
# allowed_signers when the key comes from an agent rather than a file.
is_public_key_material() {
    local line="$1"
    case "$line" in
        ssh-ed25519\ *|ssh-rsa\ *|ssh-dss\ *|ecdsa-sha2-*\ *|sk-ssh-ed25519*|sk-ecdsa-sha2*|ssh-mldsa44-ed25519\ *)
            return 0 ;;
        *)
            return 1 ;;
    esac
}

# True for the public-key TYPES the signing wizard offers: ed25519 and ECDSA
# (software or security key) and the hybrid post-quantum type. RSA and DSA are
# left out.
is_signing_key_type() {
    case "$1" in
        ssh-ed25519|sk-ssh-ed25519*|ecdsa-sha2-*|sk-ecdsa-sha2*|ssh-mldsa44-ed25519)
            return 0 ;;
    esac
    return 1
}

print_info() {
    printf '%b[INFO]%b %s\n' "$BLUE" "$RESET" "$1" >&2
}

print_header() {
    printf '\n%b── %s ──%b\n' "$BOLD" "$1" "$RESET" >&2
}

prompt_yn() {
    local prompt="$1"
    local default="${2:-y}"

    if [[ "$AUTO_YES" = true ]]; then
        return 0
    fi

    local yn_hint
    if [[ "$default" = "y" ]]; then
        yn_hint="[Y/n]"
    else
        yn_hint="[y/N]"
    fi

    local answer
    printf '%s %s ' "$prompt" "$yn_hint" >&2
    read -r answer </dev/tty || answer=""

    case "$answer" in
        [Yy]*) return 0 ;;
        [Nn]*) return 1 ;;
        "")
            if [[ "$default" = "y" ]]; then
                return 0
            else
                return 1
            fi
            ;;
        *) return 1 ;;
    esac
}

# Remember a mktemp path for removal on exit. Call it in the main shell, right
# after mktemp: an array filled inside $(...) is lost with the subshell.
register_temp_path() {
    TEMP_PATHS+=("$1")
}

cleanup_temp_paths() {
    local path
    for path in ${TEMP_PATHS[@]+"${TEMP_PATHS[@]}"}; do
        rm -rf -- "$path"
    done
    TEMP_PATHS=()
}

# Remove registered temp paths on every exit, including Ctrl-C at a hardware
# touch or passphrase prompt. The signal traps turn the signal into an exit
# so the EXIT handler runs.
install_temp_cleanup() {
    trap cleanup_temp_paths EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

# Ask for one line of free text on the terminal and print it on stdout (empty
# when the user just presses Enter). Never asks under -y: an unattended run
# must not block on a terminal read, so callers get the empty "skipped" answer.
prompt_line() {
    local prompt="$1" answer=""
    if [[ "$AUTO_YES" = true ]]; then
        return 0
    fi
    printf '%s' "$prompt" >&2
    read -r answer </dev/tty || answer=""
    printf '%s' "$answer"
}

# ------------------------------------------------------------------------------
# Argument parsing
# ------------------------------------------------------------------------------

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -y|--yes)
                AUTO_YES=true
                shift
                ;;
            --audit)
                AUDIT_ONLY=true
                shift
                ;;
            --reset-signing)
                RESET_SIGNING=true
                shift
                ;;
            --migrate)
                MIGRATE=true
                shift
                ;;
            --scan-depth)
                if [[ $# -lt 2 ]]; then
                    die "--scan-depth requires a non-negative integer argument. Use --help for usage."
                fi
                # Validate as a STRING regex BEFORE any arithmetic: a bad value
                # must cleanly die with usage, never abort on an arithmetic
                # error inside (( ... )) under errexit (FR5).
                if [[ ! "$2" =~ ^[0-9]+$ ]]; then
                    die "--scan-depth must be a non-negative integer (got '$2'). Use --help for usage."
                fi
                SCAN_DEPTH="$2"
                shift 2
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            --version)
                printf 'dev-harden.sh %s\n' "$VERSION"
                exit 0
                ;;
            *)
                die "Unknown option: $1. Use --help for usage."
                ;;
        esac
    done
}

usage() {
    cat >&2 <<'EOF'
Usage: dev-harden.sh [OPTIONS]

Audit and harden your global git configuration.

Options:
  --audit           Run audit only (no changes), exit 0 if no security issues,
                    2 if security-tier issues found (hygiene/preference issues
                    are reported but do not affect the exit code)
  -y, --yes         Auto-apply all recommended settings (no prompts).
                    Never deletes files or keys.
  --reset-signing   Remove signing key config and optionally delete dedicated
                    signing key files (interactive only — never deletes in -y)
  --migrate         Guided migration of on-disk private keys to a vault SSH
                    agent (1Password/Bitwarden). Prints import instructions,
                    then offers to remove migrated plaintext keys. Interactive
                    only — never runs or deletes anything in -y mode.
  --scan-depth N    Depth (directory levels below $HOME) for the bounded
                    .env/JSON secret-inventory walk. Non-negative integer,
                    default 4 (covers ~/src/<org>/<group>/<repo>/.env). Composes with
                    --audit and -y.
  --help, -h        Show this help message
  --version         Show version

Exit codes:
  0  No security issues, or changes successfully applied
  1  Error (missing dependencies, etc.)
  2  Audit found security-tier issues (--audit mode only)
EOF
}

# ------------------------------------------------------------------------------
# Platform detection
# ------------------------------------------------------------------------------

detect_platform() {
    local uname_out
    uname_out="$(uname -s)"
    case "$uname_out" in
        Darwin*) PLATFORM="macos" ;;
        Linux*)  PLATFORM="linux" ;;
        *)       die "Unsupported platform: $uname_out" ;;
    esac
}

# Compare version strings: returns 0 if $1 >= $2
version_gte() {
    # Block-scoped IFS: split on "." for the set -- below; restored on return.
    local IFS='.'
    # shellcheck disable=SC2086
    set -- $1 $2
    # Force base-10 interpretation to avoid octal issues with leading zeros
    local a1=$((10#${1:-0})) a2=$((10#${2:-0})) a3=$((10#${3:-0}))
    local b1=$((10#${4:-0})) b2=$((10#${5:-0})) b3=$((10#${6:-0}))

    if [[ "$a1" -gt "$b1" ]]; then return 0; fi
    if [[ "$a1" -lt "$b1" ]]; then return 1; fi
    if [[ "$a2" -gt "$b2" ]]; then return 0; fi
    if [[ "$a2" -lt "$b2" ]]; then return 1; fi
    if [[ "$a3" -ge "$b3" ]]; then return 0; fi
    return 1
}

# Upstream git security releases that fixed client-side code execution, file
# writes or credential leaks. Each row: "<id>|<first patched version on every
# maintained track>|<what an unpatched git exposes>". A track older than the
# oldest listed one got no backport and must move to a newer track; a track
# newer than the newest listed one shipped after the fix. Sources: upstream
# RelNotes and GitHub advisories (GHSA-8h77-4q3w-gfgv, GHSA-r5ph-xg7q-xfrp,
# GHSA-vwqx-4fm8-6qc9). Add a row for each new security release.
readonly GIT_SECURITY_RELEASES=(
    "2024-05|2.39.4 2.40.2 2.41.1 2.42.2 2.43.4 2.44.1 2.45.1|clone-time code execution (CVE-2024-32002, CVE-2024-32004, CVE-2024-32465)"
    "2025-01|2.40.4 2.41.3 2.42.4 2.43.6 2.44.3 2.45.3 2.46.3 2.47.2 2.48.1|credentials sent to the wrong host or phished via crafted URLs (CVE-2024-52006, CVE-2024-50349)"
    "2025-07|2.43.7 2.44.4 2.45.4 2.46.4 2.47.3 2.48.2 2.49.1 2.50.1|submodule clone code execution and bundle-uri file writes (CVE-2025-48384, CVE-2025-48385)"
)

# True when <version> includes a fix whose patched versions per track are the
# space-separated <tracks> list.
git_version_has_fix() {
    local version="$1" tracks="$2"
    local track="${version%.*}" entry newest=""
    local IFS=' '
    # shellcheck disable=SC2086 # Intentional: split the track list on spaces
    for entry in $tracks; do
        newest="$entry"
        if [[ "${entry%.*}" == "$track" ]]; then
            version_gte "$version" "$entry"
            return $?
        fi
    done
    # No backport for this track: fixed only when the track is newer than the
    # newest patched release.
    [[ -n "$newest" ]] || return 1
    version_gte "${track}.0" "$newest"
}

# True when the installed git includes security release <id> (see table).
git_has_security_fix() {
    local wanted="$1" row
    for row in "${GIT_SECURITY_RELEASES[@]}"; do
        [[ "${row%%|*}" == "$wanted" ]] || continue
        local rest="${row#*|}"
        git_version_has_fix "$GIT_VERSION" "${rest%%|*}"
        return $?
    done
    return 1
}

# The version to upgrade to for one release row: the patched version on the
# installed track, or the newest track's when this track got no backport.
git_fix_target() {
    local version="$1" tracks="$2"
    local track="${version%.*}" entry newest=""
    local IFS=' '
    # shellcheck disable=SC2086 # Intentional: split the track list on spaces
    for entry in $tracks; do
        newest="$entry"
        if [[ "${entry%.*}" == "$track" ]]; then
            printf '%s' "$entry"
            return 0
        fi
    done
    printf '%s' "$newest"
}

# Print the distribution package that owns the git binary ("name version"),
# or nothing when git is not distro-packaged (Homebrew, Nix, Apple, self-built)
# or on macOS. Distributions backport security fixes WITHOUT changing git's
# upstream version (Ubuntu 24.04 ships "2.43.0" with the 2025 fixes), so for
# these builds the version table cannot tell patched from unpatched.
git_distro_package() {
    [[ "$PLATFORM" == "linux" ]] || return 0
    local bin out name
    bin="$(command -v git 2>/dev/null)" || return 0
    bin="$(readlink -f "$bin" 2>/dev/null || printf '%s' "$bin")"

    if command -v dpkg-query >/dev/null 2>&1 && out="$(dpkg -S "$bin" 2>/dev/null)"; then
        name="${out%%:*}"
        # shellcheck disable=SC2016 # Intentional: dpkg-query format string, not a shell expansion
        printf '%s %s' "$name" "$(dpkg-query -W -f='${Version}' "$name" 2>/dev/null || true)"
    elif command -v rpm >/dev/null 2>&1 && out="$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}' "$bin" 2>/dev/null)"; then
        printf '%s' "$out"
    elif command -v apk >/dev/null 2>&1 && out="$(apk info --who-owns "$bin" 2>/dev/null)" && [[ "$out" == *"owned by "* ]]; then
        printf '%s' "${out##*owned by }"
    elif command -v pacman >/dev/null 2>&1 && out="$(pacman -Qo "$bin" 2>/dev/null)" && [[ "$out" == *"owned by "* ]]; then
        printf '%s' "${out##*owned by }"
    fi
    return 0
}

# Audit the installed git against every known client-side security release.
# Config hardening cannot make up for an unpatched git, so this is security
# tier. Vendor builds (Apple Git) are judged by their upstream base version.
# A distro-packaged git whose upstream version looks old is reported at
# hygiene tier instead: its fixes may be backported, which the version string
# does not reveal.
audit_git_version() {
    print_header "Git Version"
    set_tier security

    local row id rest tracks impact missing_ids="" missing=0 last_id=""
    local package
    package="$(git_distro_package)"
    for row in "${GIT_SECURITY_RELEASES[@]}"; do
        id="${row%%|*}"
        last_id="$id"
        rest="${row#*|}"
        tracks="${rest%%|*}"
        impact="${rest#*|}"
        git_version_has_fix "$GIT_VERSION" "$tracks" && continue
        missing=$((missing + 1))
        missing_ids="${missing_ids:+${missing_ids}, }${id}"
        [[ -z "$package" ]] || continue
        print_warn "git ${GIT_VERSION} lacks the ${id} security release: ${impact} — upgrade to git >= $(git_fix_target "$GIT_VERSION" "$tracks")"
    done

    if (( missing == 0 )); then
        print_ok "git ${GIT_VERSION} includes every known client-side security fix (through the ${last_id} release)"
        return 0
    fi
    if [[ -n "$package" ]]; then
        set_tier hygiene
        print_warn "git ${GIT_VERSION} (distro package ${package}) predates the upstream fixes from the ${missing_ids} security release(s). Distributions backport fixes without changing git's version, so this cannot be confirmed here: keep the package current (apt/dnf/apk/pacman upgrade) and check your distribution's tracker for CVE-2025-48384"
        set_tier security
        return 0
    fi
    case "$GIT_VERSION_STRING" in
        *"Apple Git"*)
            print_info "Apple's bundled git lags upstream. Update the Xcode Command Line Tools, or install current git (brew install git) and put it first on PATH."
            ;;
    esac
}

check_dependencies() {
    # git required
    if ! command -v git >/dev/null 2>&1; then
        die "git is not installed"
    fi

    GIT_VERSION_STRING="$(git --version)"
    GIT_VERSION="$(printf '%s' "$GIT_VERSION_STRING" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
    if [[ -z "$GIT_VERSION" ]]; then
        die "Could not parse git version from: $GIT_VERSION_STRING"
    fi
    if ! version_gte "$GIT_VERSION" "2.34.0"; then
        die "git >= 2.34.0 required (found $GIT_VERSION)"
    fi

    # ssh-keygen required
    if ! command -v ssh-keygen >/dev/null 2>&1; then
        die "ssh-keygen is not installed"
    fi

    detect_openssh_version

    # Optional: ykman
    if command -v ykman >/dev/null 2>&1; then
        HAS_YKMAN=true
    fi

    # Optional: fido2-token
    if command -v fido2-token >/dev/null 2>&1; then
        HAS_FIDO2_TOKEN=true
    fi

    # Detect credential helper
    detect_credential_helper
}

# Parse the OpenSSH client version (major.minor) into OPENSSH_VERSION. Left
# empty for a missing or non-OpenSSH client; version-dependent directives then
# fall back to their most compatible spelling.
detect_openssh_version() {
    command -v ssh >/dev/null 2>&1 || return 0
    local ver_out
    ver_out="$(ssh -V 2>&1 || true)"
    if [[ "$ver_out" =~ OpenSSH_([0-9]+)\.([0-9]+) ]]; then
        OPENSSH_VERSION="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
    fi
    return 0
}

# True when the ssh binary <path> (default: the ssh on PATH) lists the hybrid
# post-quantum signature key type. Matching the exact name matters: OpenSSH
# 10.4 and 10.5 carried an experimental variant under an "@openssh.com" suffix
# whose keys 10.6 no longer reads.
ssh_binary_supports_pq_signatures() {
    local ssh_bin="${1:-ssh}" types
    types="$("$ssh_bin" -Q key 2>/dev/null || true)"
    case $'\n'"${types}"$'\n' in
        *$'\n'"${PQ_SIGNATURE_KEY_TYPE}"$'\n'*) return 0 ;;
    esac
    return 1
}

ssh_supports_pq_signatures() {
    ssh_binary_supports_pq_signatures ssh
}

# What a holder of an RSA, DSA or ECDSA key should move to on this client.
ssh_key_migration_advice() {
    if ssh_supports_pq_signatures; then
        printf 'migrate to a post-quantum hybrid key (ssh-keygen -t %s) where your servers accept it, otherwise ed25519' "$PQ_SIGNATURE_KEYGEN_TYPE"
    else
        printf 'migrate to ed25519 now, and to a post-quantum hybrid key (%s) once your client is OpenSSH 10.6+' "$PQ_SIGNATURE_KEYGEN_TYPE"
    fi
}

# The AddKeysToAgent value dev-harden recommends for this client.
recommended_add_keys_to_agent() {
    if [[ -n "$OPENSSH_VERSION" ]] && version_gte "${OPENSSH_VERSION}.0" "8.2.0"; then
        printf '%s' "$SSH_AGENT_KEY_LIFETIME"
    else
        printf 'yes'
    fi
}

# True for AddKeysToAgent values that do not hold keys indefinitely: no,
# confirm (optionally with an interval) or a time interval such as 8h or 1h30m.
# "ask" only confirms the ADD; the key then stays like "yes".
add_keys_value_is_bounded() {
    local value
    value="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
    case "$value" in
        no|confirm|"confirm "*) return 0 ;;
    esac
    [[ "$value" =~ ^([0-9]+[smhdw]?)+$ ]]
}

# Check if a credential.helper value corresponds to a keychain-backed store.
# Returns 0 (true) if the helper stores credentials in the OS keychain.
is_keychain_credential_helper() {
    local helper="$1"
    case "$helper" in
        osxkeychain|manager|manager-core|wincred) return 0 ;;
        *git-credential-osxkeychain*)     return 0 ;;
        *git-credential-manager*)         return 0 ;;
        *git-credential-libsecret*)       return 0 ;;
        *git-credential-gnome-keyring*)   return 0 ;;
        *)                                return 1 ;;
    esac
}

detect_credential_helper() {
    # Git Credential Manager (GCM) — cross-platform, preferred when available
    if command -v git-credential-manager >/dev/null 2>&1; then
        DETECTED_CRED_HELPER="manager"
        return
    fi

    case "$PLATFORM" in
        macos)
            DETECTED_CRED_HELPER="osxkeychain"
            ;;
        linux)
            # Try libsecret (GNOME Keyring / KDE Wallet / any Secret Service provider)
            local libsecret_path=""
            for path in \
                /usr/lib/git-core/git-credential-libsecret \
                /usr/libexec/git-core/git-credential-libsecret \
                /usr/lib/git/git-credential-libsecret; do
                if [[ -x "$path" ]]; then
                    libsecret_path="$path"
                    break
                fi
            done

            if [[ -n "$libsecret_path" ]]; then
                DETECTED_CRED_HELPER="$libsecret_path"
                return
            fi

            # Fallback: in-memory cache (not persistent across reboots)
            DETECTED_CRED_HELPER="cache --timeout=3600"
            print_info "No keychain-backed credential helper found; falling back to in-memory cache (1h TTL)"
            credential_install_hint
            ;;
    esac
}

# Print distro-specific install hints for keychain credential storage.
credential_install_hint() {
    local distro_id=""
    if [[ -f /etc/os-release ]]; then
        distro_id="$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')"
    fi

    printf '  %bTo store credentials in the OS keychain, install one of:%b\n' "$YELLOW" "$RESET" >&2
    case "$distro_id" in
        ubuntu|debian|pop|linuxmint)
            printf '    • libsecret:  sudo apt install libsecret-1-dev git make && cd /usr/share/doc/git/contrib/credential/libsecret && sudo make\n' >&2
            printf '    • GCM:        https://github.com/git-ecosystem/git-credential-manager/releases\n' >&2
            ;;
        fedora|rhel|centos|rocky|alma)
            printf '    • libsecret:  sudo dnf install git-credential-libsecret\n' >&2
            printf '    • GCM:        https://github.com/git-ecosystem/git-credential-manager/releases\n' >&2
            ;;
        arch|manjaro|endeavouros)
            printf '    • libsecret:  sudo pacman -S libsecret\n' >&2
            printf '    • GCM:        https://github.com/git-ecosystem/git-credential-manager/releases\n' >&2
            ;;
        opensuse*|suse*)
            printf '    • libsecret:  sudo zypper install git-credential-libsecret\n' >&2
            printf '    • GCM:        https://github.com/git-ecosystem/git-credential-manager/releases\n' >&2
            ;;
        alpine)
            printf '    • GCM:        https://github.com/git-ecosystem/git-credential-manager/releases\n' >&2
            ;;
        *)
            printf '    • libsecret:  install git-credential-libsecret via your package manager\n' >&2
            printf '    • GCM:        https://github.com/git-ecosystem/git-credential-manager/releases\n' >&2
            ;;
    esac
}

# ------------------------------------------------------------------------------
# Effective git configuration (system + global scopes)
# ------------------------------------------------------------------------------
#
# The audit judges what git will actually do, not only what ~/.gitconfig says.
# git reads the system file, then the global one: for single-valued keys the
# later value wins, while multi-valued keys such as credential.helper collect
# values from every scope. include.path directives are followed. Repository
# and worktree scopes are left out on purpose: the audit describes the user's
# defaults and may run from inside any checkout.

# True for git's spellings of boolean true.
is_truthy() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes|on) return 0 ;;
    esac
    return 1
}

# Global config files in git's read order (later wins): the XDG file, then
# ~/.gitconfig. GIT_CONFIG_GLOBAL replaces both. `git config --global --get`
# reads only ONE of the two, so the audit reads each file explicitly.
global_gitconfig_files() {
    if [[ -n "${GIT_CONFIG_GLOBAL:-}" ]]; then
        printf '%s\n' "$GIT_CONFIG_GLOBAL"
        return 0
    fi
    printf '%s\n' "${XDG_CONFIG_HOME:-${HOME}/.config}/git/config" "${HOME}/.gitconfig"
}

# Config sources the audit reads, in git's read order, as "scope<TAB>file"
# lines. The system source has an empty file field (read via --system, which
# honours GIT_CONFIG_SYSTEM); global sources are only listed when they exist.
git_cfg_sources() {
    if ! is_truthy "${GIT_CONFIG_NOSYSTEM:-}"; then
        printf 'system\t\n'
    fi
    local f
    while IFS= read -r f; do
        [[ -f "$f" ]] && printf 'global\t%s\n' "$f"
    done < <(global_gitconfig_files)
    return 0
}

# Run `git config <args>` against one source (see git_cfg_sources).
git_cfg_from_source() {
    local scope="$1" file="$2"
    shift 2
    if [[ "$scope" == "system" ]]; then
        git config --system --includes "$@" 2>/dev/null || true
    else
        git config --file "$file" --includes "$@" 2>/dev/null || true
    fi
}

# Print every value of <key> as "scope<TAB>value", in read order.
git_cfg_scoped_all() {
    local key="$1" scope file value
    while IFS=$'\t' read -r scope file; do
        while IFS= read -r value; do
            printf '%s\t%s\n' "$scope" "$value"
        done < <(git_cfg_from_source "$scope" "$file" --get-all "$key")
    done < <(git_cfg_sources)
}

# Print "scope<TAB>key value" for every key matching <regexp>, in read order.
git_cfg_scoped_regexp() {
    local regexp="$1" scope file line
    while IFS=$'\t' read -r scope file; do
        while IFS= read -r line; do
            printf '%s\t%s\n' "$scope" "$line"
        done < <(git_cfg_from_source "$scope" "$file" --get-regexp "$regexp")
    done < <(git_cfg_sources)
}

# Hide the userinfo part of any URL in <text> (https://user:token@host →
# https://***@host) so keys and values can be printed without leaking tokens.
redact_url_userinfo() {
    printf '%s' "$1" | sed -E 's#://[^/@[:space:]]+@#://***@#g'
}

# Print the effective "scope<TAB>value" of a single-valued <key>: the last
# value git reads. Prints nothing when the key is unset in every scope.
git_cfg_last() {
    local key="$1" line last=""
    while IFS= read -r line; do
        last="$line"
    done < <(git_cfg_scoped_all "$key")
    printf '%s' "$last"
}

# Effective value of a single-valued <key> (empty when unset).
git_cfg_get() {
    local last
    last="$(git_cfg_last "$1")"
    printf '%s' "${last#*$'\t'}"
}

# Effective value of a single-valued <key> in the GLOBAL files only (empty
# when unset there). Use this where the caller is about to edit the global
# config; `git config --global --get` would read just one of the two files.
git_cfg_global_get() {
    local key="$1" scope value last=""
    while IFS=$'\t' read -r scope value; do
        [[ "$scope" == "global" ]] && last="$value"
    done < <(git_cfg_scoped_all "$key")
    printf '%s' "$last"
}

# True when plain http:// URLs are rewritten to https://. The key is
# multi-valued: git:// or other prefixes may be mapped alongside.
https_rewrites_http() {
    local scope value
    while IFS=$'\t' read -r scope value; do
        [[ "$value" == "http://" ]] && return 0
    done < <(git_cfg_scoped_all 'url.https://.insteadOf')
    return 1
}

# URL-scoped credential.<url>.helper entries after git's reset rule, as
# "scope<TAB>key value" lines in read order. Each URL key keeps its own list:
# an empty value discards the helpers read before it for THAT key only (gh
# writes one ahead of its own helper).
git_cfg_effective_url_helpers() {
    git_cfg_scoped_regexp '^credential\..+\.helper$' | awk -F '\t' '
        {
            sep = index($2, " ")
            key = sep ? substr($2, 1, sep - 1) : $2
            value = sep ? substr($2, sep + 1) : ""
            if (value == "") {
                for (i = 1; i <= count; i++) if (keys[i] == key) dropped[i] = 1
                next
            }
            count++
            keys[count] = key
            lines[count] = $0
        }
        END { for (i = 1; i <= count; i++) if (!dropped[i]) print lines[i] }
    '
}

# Values of a multi-valued <key> after git's reset rule: an empty value
# discards every value read before it, across scopes. "scope<TAB>value" lines.
git_cfg_effective_list() {
    local key="$1" line acc=""
    while IFS= read -r line; do
        if [[ -z "${line#*$'\t'}" ]]; then
            acc=""
            continue
        fi
        acc="${acc}${line}"$'\n'
    done < <(git_cfg_scoped_all "$key")
    printf '%s' "$acc"
}

# Normalise a boolean-looking config value so "yes"/"on"/"1" compare equal to
# "true" (and "no"/"off"/"0" to "false"). Other values pass through unchanged.
normalize_cfg_value() {
    local value="$1"
    case "$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')" in
        true|yes|on|1)  printf 'true' ;;
        false|no|off|0) printf 'false' ;;
        *)              printf '%s' "$value" ;;
    esac
}

# " (system scope)" when <scope> is not the global file, else nothing.
scope_suffix() {
    local scope="$1"
    if [[ -n "$scope" ]] && [[ "$scope" != "global" ]]; then
        printf ' (%s scope)' "$scope"
    fi
}

# True when config value <current> satisfies <expected>. An expected path
# written with a leading ~ also matches the same path spelled out in full:
# git expands both to the same file.
cfg_value_matches() {
    local current="$1" expected="$2"
    [[ "$current" == "$expected" ]] && return 0
    [[ "$expected" == \~/* ]] || return 1
    [[ "${current/#\~/$HOME}" == "${expected/#\~/$HOME}" ]]
}

# ------------------------------------------------------------------------------
# Audit functions
# ------------------------------------------------------------------------------

# Check a single git config key against its expected value, using the
# effective value across the system and global scopes.
audit_git_setting() {
    local key="$1"
    local expected="$2"
    local label="${3:-$key}"

    local last scope current
    last="$(git_cfg_last "$key")"
    scope="${last%%$'\t'*}"
    current="${last#*$'\t'}"
    if [[ "$expected" == "true" || "$expected" == "false" ]]; then
        current="$(normalize_cfg_value "$current")"
    fi

    if [[ -z "$current" ]]; then
        print_miss "$label (expected: $expected)"
    elif cfg_value_matches "$current" "$expected"; then
        print_ok "$label = ${current}$(scope_suffix "$scope")"
    else
        print_warn "$label = ${current}$(scope_suffix "$scope") (expected: $expected)"
    fi
}

# Like audit_git_setting, for keys whose git default already equals the
# recommended value: unset is OK. dev-harden still pins them on apply, but an
# unset key must not count as an issue.
audit_git_default_setting() {
    local key="$1"
    local expected="$2"

    if [[ -z "$(git_cfg_get "$key")" ]]; then
        print_ok "$key unset (git default: $expected)"
        return 0
    fi
    audit_git_setting "$key" "$expected"
}

# fetch.fsckObjects / receive.fsckObjects fall back to transfer.fsckObjects
# when unset, so an unset key under transfer.fsckObjects=true is already on.
audit_fsck_setting() {
    local key="$1"
    local transfer
    transfer="$(normalize_cfg_value "$(git_cfg_get transfer.fsckObjects)")"
    if [[ -z "$(git_cfg_get "$key")" ]] && [[ "$transfer" == "true" ]]; then
        print_ok "$key unset (inherits transfer.fsckObjects = true)"
        return 0
    fi
    audit_git_setting "$key" "true"
}

# Print the policy git applies to protocol <name> as "policy<TAB>source",
# following git's lookup: protocol.<name>.allow, then protocol.allow, then the
# built-in default (http/https/git/ssh always, ext never, everything else
# user; before git 2.38.1, file was also "always").
protocol_effective_policy() {
    local name="$1" value
    value="$(git_cfg_get "protocol.${name}.allow")"
    if [[ -n "$value" ]]; then
        printf '%s\tprotocol.%s.allow' "$value" "$name"
        return 0
    fi
    value="$(git_cfg_get protocol.allow)"
    if [[ -n "$value" ]]; then
        printf '%s\tprotocol.allow' "$value"
        return 0
    fi
    case "$name" in
        http|https|git|ssh) value="always" ;;
        ext)                value="never" ;;
        file)
            if version_gte "$GIT_VERSION" "2.38.1"; then
                value="user"
            else
                value="always"
            fi
            ;;
        *)                  value="user" ;;
    esac
    printf '%s\tgit default' "$value"
}

# Audit the effective policy of one protocol against a space-separated list of
# acceptable policies. The first acceptable policy is the one dev-harden sets.
audit_protocol_policy() {
    local name="$1" accepted="$2"
    local result policy origin wanted
    result="$(protocol_effective_policy "$name")"
    policy="${result%%$'\t'*}"
    origin="${result#*$'\t'}"
    wanted="${accepted%% *}"

    case " ${accepted} " in
        *" ${policy} "*)
            print_ok "protocol ${name}: ${policy} (${origin})"
            ;;
        *)
            print_warn "protocol ${name}: ${policy} via ${origin} (expected: ${wanted} — set protocol.${name}.allow ${wanted})"
            ;;
    esac
}

# core.fsmonitor: unset, false and true (git's built-in daemon) are all fine.
# Only a hook command deserves a look — it runs on every status/diff.
audit_fsmonitor() {
    local last scope value
    last="$(git_cfg_last core.fsmonitor)"
    scope="${last%%$'\t'*}"
    value="${last#*$'\t'}"
    case "$(normalize_cfg_value "$value")" in
        "")    print_ok "core.fsmonitor unset (no filesystem monitor)" ;;
        false) print_ok "core.fsmonitor = false" ;;
        true)  print_ok "core.fsmonitor = true (git's built-in daemon)" ;;
        *)     print_warn "core.fsmonitor = ${value}$(scope_suffix "$scope") runs an external command on every status — confirm you installed it" ;;
    esac
}

# core.symlinks=false mitigates CVE-2024-32002 (clone RCE via symlinked
# submodules). The fix shipped in the May 2024 security release, so on a
# patched git the setting only breaks symlink-heavy checkouts (Nix, devenv,
# monorepos). Only recommend it while git itself is unpatched — the git
# version check reports that as the security issue.
audit_symlinks() {
    local value
    value="$(normalize_cfg_value "$(git_cfg_get core.symlinks)")"
    if [[ "$value" == "false" ]]; then
        print_ok "core.symlinks = false"
        return 0
    fi
    if git_has_security_fix "2024-05"; then
        print_ok "core.symlinks not needed (git ${GIT_VERSION} includes the CVE-2024-32002 fix)"
        return 0
    fi
    print_miss "core.symlinks (expected: false until git is upgraded past CVE-2024-32002)"
}

# safe.directory=* disables the repository ownership check (CVE-2022-24765).
# Values accumulate across scopes and an empty value resets the list.
audit_safe_directory() {
    local line scope value flagged=false
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        scope="${line%%$'\t'*}"
        value="${line#*$'\t'}"
        if [[ "$value" == "*" ]]; then
            print_warn "safe.directory = *$(scope_suffix "$scope") disables ownership checks (CVE-2022-24765). Remove this setting."
            flagged=true
        fi
    done <<EOF
$(git_cfg_effective_list safe.directory)
EOF
    [[ "$flagged" == true ]] || print_ok "safe.directory has no * wildcard"
}

# --- git over HTTPS: can the TLS library do a post-quantum key exchange? ---
# git has no setting for TLS key-exchange groups, so this is detection only.
# The answer comes from the libcurl that git's HTTPS helper is linked against,
# which is often not the libcurl behind the curl on PATH.

# Print the first libcurl path in the output of otool -L or ldd.
libcurl_path_from() {
    local line word
    while IFS= read -r line; do
        [[ "$line" == *libcurl* ]] || continue
        while IFS=' ' read -r -d ' ' word; do
            if [[ "$word" == /*libcurl* ]]; then
                printf '%s' "$word"
                return 0
            fi
        done <<<"${line//$'\t'/ } "
    done <<<"$1"
    return 0
}

# Print the libcurl the binary <path> is dynamically linked against. Empty
# for a static build or when neither otool nor ldd is available.
linked_libcurl() {
    local binary="$1" listing=""
    if command -v otool >/dev/null 2>&1; then
        listing="$(otool -L "$binary" 2>/dev/null || true)"
    elif command -v ldd >/dev/null 2>&1; then
        listing="$(ldd "$binary" 2>/dev/null || true)"
    fi
    libcurl_path_from "$listing"
}

# Print the TLS library named in the first line of "curl -V", e.g.
# LibreSSL/3.3.6. Empty when none of the known names appears.
parse_curl_tls_backend() {
    local word
    while IFS=' ' read -r -d ' ' word; do
        case "$word" in
            OpenSSL/*|LibreSSL/*|GnuTLS/*|BoringSSL*|AWS-LC/*|wolfSSL/*|mbedTLS/*|rustls-ffi/*|quictls/*)
                printf '%s' "$word"
                return 0
                ;;
        esac
    done <<<"$1 "
    return 0
}

# Print yes, no or unknown: can the TLS library <name/version> negotiate the
# hybrid X25519MLKEM768 group? OpenSSL offers it by default from 3.5. Apple's
# LibreSSL (3.3.x on macOS 27) has no ML-KEM. Everything else is left unknown
# rather than guessed from a version table that would go stale.
tls_backend_pq_capable() {
    local backend="$1" version=""
    if [[ "$backend" =~ ([0-9]+\.[0-9]+\.[0-9]+) ]]; then
        version="${BASH_REMATCH[1]}"
    fi
    case "$backend" in
        OpenSSL/*)
            if [[ -n "$version" ]] && version_gte "$version" "3.5.0"; then
                printf 'yes'
            elif [[ -n "$version" ]]; then
                printf 'no'
            else
                printf 'unknown'
            fi
            ;;
        LibreSSL/*)
            if [[ -n "$version" ]] && ! version_gte "$version" "4.1.0"; then
                printf 'no'
            else
                printf 'unknown'
            fi
            ;;
        *) printf 'unknown' ;;
    esac
}

# Print a curl executable linked against the libcurl <path>: the one installed
# beside that library, else the curl on PATH. Empty when neither matches.
curl_binary_for() {
    local libcurl="$1" candidate
    for candidate in "${libcurl%/lib/*}/bin/curl" "$(command -v curl 2>/dev/null || true)"; do
        [[ -x "$candidate" ]] || continue
        if [[ "$(linked_libcurl "$candidate")" == "$libcurl" ]]; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 0
}

# Print the TLS library behind git's HTTPS transport (e.g. LibreSSL/3.3.6),
# or nothing when it cannot be determined.
git_https_tls_backend() {
    local helper libcurl own_curl version_line
    helper="$(git --exec-path 2>/dev/null || true)/git-remote-https"
    [[ -f "$helper" ]] || return 0
    libcurl="$(linked_libcurl "$helper")"
    [[ -n "$libcurl" ]] || return 0
    # Debian and Ubuntu link git against the GnuTLS flavour of libcurl, which
    # no curl binary reports on.
    if [[ "$libcurl" == *libcurl-gnutls* ]]; then
        printf 'GnuTLS'
        return 0
    fi
    own_curl="$(curl_binary_for "$libcurl")"
    [[ -n "$own_curl" ]] || return 0
    version_line="$("$own_curl" -V 2>/dev/null || true)"
    parse_curl_tls_backend "${version_line%%$'\n'*}"
}

# An advisory, never a finding: no git or ssh setting changes the TLS library,
# and on macOS every git links Apple's libcurl, so a warning could not be
# cleared. Capability is also only half the answer — the server has to offer
# the hybrid group too.
audit_https_pq() {
    local backend
    backend="$(git_https_tls_backend)"
    case "$(tls_backend_pq_capable "$backend")" in
        yes)
            print_ok "git over HTTPS: ${backend} can do post-quantum key exchange (X25519MLKEM768) — whether a session uses it depends on the server"
            ;;
        no)
            print_info "git over HTTPS: ${backend} cannot do post-quantum key exchange — HTTPS fetches and pushes can be recorded now and decrypted later; prefer SSH remotes for private repositories, or a git built against OpenSSL 3.5+"
            ;;
        *)
            print_info "git over HTTPS: could not tell whether the TLS library${backend:+ (${backend})} supports post-quantum key exchange"
            ;;
    esac
}

# http.sslVerify defaults to true, so unset is fine; only an explicit false
# (in any scope, or for any URL) is a MITM hole.
audit_ssl_verify() {
    local last scope value
    last="$(git_cfg_last http.sslVerify)"
    scope="${last%%$'\t'*}"
    value="$(normalize_cfg_value "${last#*$'\t'}")"
    if [[ -z "$value" ]]; then
        print_ok "http.sslVerify unset (git default: true — not overridden)"
    elif [[ "$value" = "true" ]]; then
        print_ok "http.sslVerify = true$(scope_suffix "$scope")"
    else
        print_warn "http.sslVerify = ${value}$(scope_suffix "$scope") (MITM risk — remove this override)"
    fi

    local line key_value key
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        scope="${line%%$'\t'*}"
        key_value="${line#*$'\t'}"
        key="${key_value%% *}"
        value="$(normalize_cfg_value "${key_value#* }")"
        [[ "$value" == "false" ]] || continue
        print_warn "$(redact_url_userinfo "$key") = false$(scope_suffix "$scope") — TLS verification disabled for that URL (MITM risk)"
    done <<EOF
$(git_cfg_scoped_regexp '^http\..+\.sslverify$')
EOF
}

# core.sshCommand replaces the ssh git runs. Options on its command line
# outrank ~/.ssh/config, so one that disables host key checking silently
# undoes StrictHostKeyChecking. Any other value is the user's business.
audit_ssh_command_setting() {
    local last
    last="$(git_cfg_last core.sshCommand)"
    ssh_command_bypasses_hostkeys "${last#*$'\t'}" || return 0
    print_warn "core.sshCommand disables SSH host key verification$(scope_suffix "${last%%$'\t'*}") (MITM risk) — remove the StrictHostKeyChecking/UserKnownHostsFile options"
}

# fsck message ids that reject the repository shapes behind git's clone-time
# code-execution bugs (malicious .gitmodules, .git/.. path tricks, symlinked
# dot-files). Lower-case ERE matched against the <msg-id> part of a key.
readonly FSCK_CRITICAL_ID_ERE='^(gitmodules|hasdot|gitattributessymlink|gitignoresymlink|mailmapsymlink)'

# [fetch.|receive.]fsck.<msg-id> = ignore switches one object check off again
# under transfer.fsckObjects. Common overrides for sloppy history
# (zeroPaddedFilemode, badTimezone, …) are harmless and not mentioned; the ids
# above are the checks that matter.
audit_fsck_overrides() {
    local line scope key_value key msg_id
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        scope="${line%%$'\t'*}"
        key_value="${line#*$'\t'}"
        key="${key_value%% *}"
        [[ "$(printf '%s' "${key_value#* }" | tr '[:upper:]' '[:lower:]')" == "ignore" ]] || continue
        msg_id="${key##*.}"
        printf '%s' "$msg_id" | grep -qE "$FSCK_CRITICAL_ID_ERE" || continue
        print_warn "${key} = ignore$(scope_suffix "$scope") switches off an object check that blocks malicious repositories — remove it"
    done <<EOF
$(git_cfg_scoped_regexp '^(fetch\.|receive\.)?fsck\.')
EOF
}

# Classify a credential.helper value: plaintext, keychain, memory, cli, other.
credential_helper_kind() {
    local helper="$1"
    case "$helper" in
        store|"store "*|*git-credential-store*)
            printf 'plaintext' ;;
        *"gh auth git-credential"*|*"glab auth git-credential"*)
            printf 'cli' ;;
        cache|"cache "*|*git-credential-cache*)
            printf 'memory' ;;
        *)
            if is_keychain_credential_helper "$helper"; then
                printf 'keychain'
            else
                printf 'other'
            fi
            ;;
    esac
}

# Report one effective credential helper (from <scope>) by its kind. Inline
# "!" helpers are never printed (they can echo a literal password), and URLs
# in keys and values have their userinfo redacted.
audit_one_credential_helper() {
    local scope="$1" key="$2" helper="$3"
    local where
    where="$(scope_suffix "$scope")"
    key="$(redact_url_userinfo "$key")"
    case "$(credential_helper_kind "$helper")" in
        plaintext)
            print_warn "${key} = ${helper}${where} (INSECURE: stores passwords in plaintext, e.g. ~/.git-credentials)" ;;
        keychain)
            print_ok "${key} = ${helper}${where} (keychain-backed)" ;;
        memory)
            print_ok "${key} = ${helper}${where} (in-memory cache, nothing written to disk)" ;;
        cli)
            print_ok "${key} = ${helper}${where} (delegates to the forge CLI's credential store)" ;;
        *)
            if [[ "$helper" == "$DETECTED_CRED_HELPER" ]]; then
                print_ok "${key} = ${helper}${where}"
            elif [[ "$helper" == "!"* ]]; then
                print_warn "${key} = (inline shell helper, not shown)${where} — not a known keychain-backed helper"
            else
                print_warn "${key} = $(redact_url_userinfo "$helper")${where} (not a known keychain-backed helper)"
            fi
            ;;
    esac
}

# git runs EVERY credential helper from every scope, in order (an empty value
# resets the list), plus URL-scoped credential.<url>.helper entries for
# matching hosts. A plaintext store in the system file is as dangerous as one
# in ~/.gitconfig, so all of them are audited.
audit_credential_helpers() {
    print_header "Credential Storage"

    local helpers line scope
    helpers="$(git_cfg_effective_list credential.helper)"
    if [[ -z "$helpers" ]]; then
        set_tier hygiene
        print_miss "credential.helper not set (credentials won't be cached)"
        set_tier security
    else
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            scope="${line%%$'\t'*}"
            audit_one_credential_helper "$scope" "credential.helper" "${line#*$'\t'}"
        done <<EOF
$helpers
EOF
    fi

    local key_value
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        scope="${line%%$'\t'*}"
        key_value="${line#*$'\t'}"
        audit_one_credential_helper "$scope" "${key_value%% *}" "${key_value#* }"
    done <<EOF
$(git_cfg_effective_url_helpers)
EOF
}

audit_git_config() {
    print_header "Identity"
    set_tier hygiene
    audit_git_setting "user.useConfigOnly" "true"

    # Warn if useConfigOnly would lock out commits (no global identity)
    local has_name has_email
    has_name="$(git_cfg_get user.name)"
    has_email="$(git_cfg_get user.email)"
    if [[ -z "$has_name" || -z "$has_email" ]]; then
        print_warn "user.name/user.email not set globally — useConfigOnly=true will block commits outside configured repos"
    fi

    audit_git_version

    print_header "Object Integrity"
    set_tier security
    audit_git_setting "transfer.fsckObjects" "true"
    audit_fsck_setting "fetch.fsckObjects"
    audit_fsck_setting "receive.fsckObjects"
    audit_git_default_setting "transfer.bundleURI" "false"
    set_tier hygiene
    audit_fsck_overrides
    audit_git_setting "fetch.prune" "true"

    print_header "Protocol Restrictions"
    set_tier security
    audit_git_setting "protocol.allow" "never"
    audit_protocol_policy file "user never"
    audit_protocol_policy git "never"
    audit_protocol_policy ext "never"
    set_tier hygiene
    audit_protocol_policy https "always"
    audit_protocol_policy ssh "always"
    set_tier preference
    audit_git_default_setting "protocol.version" "2"

    print_header "Filesystem Protection"
    set_tier hygiene
    audit_git_default_setting "core.protectNTFS" "true"
    if [[ "$PLATFORM" == "macos" ]]; then
        audit_git_default_setting "core.protectHFS" "true"
    else
        audit_git_setting "core.protectHFS" "true"
    fi
    audit_fsmonitor
    audit_symlinks

    print_header "Hook Control"
    set_tier security
    # shellcheck disable=SC2088 # Intentional: git config stores literal ~
    audit_git_setting "core.hooksPath" "~/.config/git/hooks"

    print_header "Repository Safety"
    audit_git_setting "safe.bareRepository" "explicit"
    audit_git_default_setting "submodule.recurse" "false"
    audit_safe_directory

    print_header "Pull Hardening"
    set_tier hygiene
    audit_git_setting "pull.ff" "only"

    # pull.rebase conflicts with pull.ff=only
    local pull_rebase
    pull_rebase="$(git_cfg_get pull.rebase)"
    if [[ -n "$pull_rebase" ]]; then
        print_warn "pull.rebase = $pull_rebase (conflicts with pull.ff=only — consider unsetting)"
    fi
    # Earlier releases pinned merge.ff=only. It protects against no attack
    # (pulls are already covered) and blocks ordinary feature-branch merges.
    if [[ "$(git_cfg_get merge.ff)" == "only" ]]; then
        print_info "merge.ff = only is no longer recommended (blocks ordinary merges; pull.ff=only already guards pulls). Remove it with: git config --global --unset merge.ff"
    fi

    print_header "Transport Security"
    set_tier security
    if https_rewrites_http; then
        print_ok "url.\"https://\".insteadOf includes http://"
    else
        print_miss "url.\"https://\".insteadOf (expected: http://)"
    fi
    audit_ssl_verify
    audit_ssh_command_setting
    audit_https_pq

    audit_credential_helpers

    print_header "Defaults"
    set_tier preference
    audit_git_setting "init.defaultBranch" "main"

    print_header "Forensic Readiness"
    set_tier hygiene
    audit_git_setting "gc.reflogExpire" "180.days"
    audit_git_setting "gc.reflogExpireUnreachable" "90.days"

    print_header "Visibility"
    set_tier preference
    audit_git_setting "log.showSignature" "true"
    set_tier security
}

# Audit one of our scanning hooks (pre-commit or pre-push) in HOOKS_DIR.
audit_scanning_hook() {
    local name="$1"
    local hook_path="${HOOKS_DIR}/${name}"
    set_tier security

    if [[ ! -f "$hook_path" ]]; then
        print_miss "No ${name} hook at $hook_path"
        return 0
    fi
    if [[ ! -x "$hook_path" ]]; then
        print_warn "${name} hook exists but is not executable: $hook_path"
        return 0
    fi
    # Our own older hooks first: an old pre-push dispatch stub has no
    # gitleaks scan but is still ours to upgrade, not "user-managed".
    if hook_dispatches_untrusted "$hook_path"; then
        print_warn "${name} hook runs ANY repo-local ${name} hook, including one planted in a cloned git dir — re-run without --audit to upgrade to trust-gated dispatch"
        return 0
    fi
    if ! grep -q 'gitleaks' "$hook_path" 2>/dev/null; then
        print_warn "${name} hook exists but does not reference gitleaks (user-managed)"
        return 0
    fi
    if hook_needs_trust_upgrade "$hook_path"; then
        set_tier hygiene
        print_warn "${name} hook predates repo-local dispatch — re-run without --audit to upgrade"
        set_tier security
        return 0
    fi
    print_ok "${name} hook with gitleaks at $hook_path"
}

# git copies <template dir>/config into every repository it creates or clones.
# A template that sets the hook trust key there opts every new repository in
# before anyone looked at it, which is exactly what the per-repository opt-in
# exists to prevent. The template's own hooks are not the concern.
audit_template_hook_trust() {
    local template_dir trusted
    template_dir="${GIT_TEMPLATE_DIR:-$(git_cfg_get init.templateDir)}"
    template_dir="${template_dir/#\~/$HOME}"
    [[ -n "$template_dir" ]] && [[ -f "${template_dir}/config" ]] || return 0
    trusted="$(git config --file "${template_dir}/config" --type=bool --get "$HOOK_TRUST_KEY" 2>/dev/null || true)"
    [[ "$trusted" == "true" ]] || return 0
    set_tier hygiene
    print_warn "Template directory ${template_dir} pre-trusts the hooks of every repository you create or clone (${HOOK_TRUST_KEY} in its config) — remove the key and opt in per repository"
    set_tier security
}

# Audit the global hooks directory: the two scanning hooks plus the dispatch
# stubs that keep trusted repositories' own hooks working.
audit_global_hooks() {
    print_header "Global Hooks"
    audit_scanning_hook pre-commit
    audit_scanning_hook pre-push
    audit_template_hook_trust

    local hooks_path_cfg
    hooks_path_cfg="$(git_cfg_get core.hooksPath)"
    [[ -n "$hooks_path_cfg" ]] || return 0

    local missing=0 untrusted=0 not_executable=0 name f
    for name in "${DISPATCH_HOOK_NAMES[@]}"; do
        f="${HOOKS_DIR}/${name}"
        if [[ ! -f "$f" ]]; then
            missing=$((missing + 1))
        elif hook_dispatches_untrusted "$f"; then
            untrusted=$((untrusted + 1))
        elif stub_lost_executable_bit "$f"; then
            not_executable=$((not_executable + 1))
        fi
    done

    if (( untrusted > 0 )); then
        set_tier security
        print_warn "${untrusted} dispatch stub(s) run ANY repo-local hook, including one planted in a cloned git dir — re-run without --audit to install trust-gated stubs"
    fi
    if (( missing > 0 )); then
        set_tier hygiene
        print_warn "core.hooksPath is set but ${missing} dispatch stub(s) are missing — trusted repositories' own hooks (lefthook, pre-commit framework) will not run"
    fi
    if (( not_executable > 0 )); then
        set_tier hygiene
        print_warn "${not_executable} dispatch stub(s) are not executable — git skips them, so trusted repositories' own hooks will not run; re-run without --audit to repair"
    fi
    if (( untrusted == 0 && missing == 0 && not_executable == 0 )); then
        print_ok "Trust-gated dispatch stubs present for ${#DISPATCH_HOOK_NAMES[@]} hook types (opt in per repo: git config ${HOOK_TRUST_KEY} true)"
    fi
    set_tier security
}

# --- Paths other users can write to -----------------------------------------
#
# Whoever can write to the global hooks directory, a hook in it, ~/.ssh or a
# global git config file runs code as this user on the next git or ssh
# command. Reading is harmless here; only WRITE access by others is flagged.

# True when permission <mode> lets someone other than the owner write. Group
# write does not count when the owning group is the user's private group (the
# default on Fedora/Debian-family systems, where umask 002 is normal).
mode_grants_others_write() {
    local mode="$1" group="$2" user="$3"
    local stripped="${mode#"${mode%%[!0]*}"}"
    [[ -n "$stripped" ]] || stripped=0
    local low3="${stripped: -3}"
    (( 8#${low3} & 8#002 )) && return 0
    (( 8#${low3} & 8#020 )) && [[ "$group" != "$user" ]] && return 0
    return 1
}

# Print the name of the group owning <file> (following a symlink).
file_group() {
    local f="$1"
    case "$PLATFORM" in
        macos) stat -L -f '%Sg' -- "$f" 2>/dev/null || true ;;
        *)     stat -L -c '%G' -- "$f" 2>/dev/null || true ;;
    esac
}

# Paths whose write permission decides what git and ssh execute.
write_sensitive_paths() {
    local f
    for f in "$HOOKS_DIR" "$HOOKS_DIR"/* "$SSH_DIR" "$SSH_CONFIG"; do
        [[ -e "$f" ]] && printf '%s\n' "$f"
    done
    existing_global_gitconfig_files
}

audit_write_exposure() {
    print_header "Write Protection"
    set_tier security
    WRITE_EXPOSED=()

    # No hard dependency on id(1): with the name unknown, group write simply
    # counts as exposure.
    local user path mode
    user="$(id -un 2>/dev/null || printf '%s' "${USER:-${LOGNAME:-}}")"
    while IFS= read -r path; do
        [[ -n "$path" ]] || continue
        mode="$(file_mode "$path")" || continue
        mode_grants_others_write "$mode" "$(file_group "$path")" "$user" || continue
        print_warn "${path} is writable by other users (mode ${mode}) — they can change what git or ssh runs as you"
        WRITE_EXPOSED+=("$path")
    done < <(write_sensitive_paths)

    if (( ${#WRITE_EXPOSED[@]} == 0 )); then
        print_ok "Hooks, ~/.ssh and git config are writable only by you"
    fi
}

# Take write permission away from group and other on the paths the audit
# flagged. Symlinks and paths owned by someone else are reported, not changed.
apply_write_protection() {
    (( ${#WRITE_EXPOSED[@]} > 0 )) || return 0

    print_header "Write Protection"
    local path
    for path in "${WRITE_EXPOSED[@]}"; do
        printf '    chmod go-w %s\n' "$path" >&2
    done
    printf '\n' >&2
    prompt_yn "Remove group/other write permission from these ${#WRITE_EXPOSED[@]} path(s)?" || return 0

    for path in "${WRITE_EXPOSED[@]}"; do
        if [[ -L "$path" ]] || [[ ! -O "$path" ]]; then
            print_warn "Skipped ${path}: a symlink or not owned by you — fix it where it is managed"
            continue
        fi
        chmod go-w "$path" 2>/dev/null || print_warn "Skipped ${path}: chmod failed"
    done
    print_info "Removed group/other write permission"
}

# --- Environment overrides --------------------------------------------------
#
# A few environment variables silently replace the config-based controls this
# script sets: GIT_SSL_NO_VERIFY disables TLS checks, GIT_ALLOW_PROTOCOL
# replaces every protocol.*.allow policy, and GIT_CONFIG_PARAMETERS /
# GIT_CONFIG_COUNT inject config that outranks ~/.gitconfig. Values are never
# printed for the config injectors (they can carry tokens).

# Variables checked in the live environment and in shell rc files.
readonly GIT_ENV_OVERRIDE_VARS=(
    GIT_SSL_NO_VERIFY GIT_ALLOW_PROTOCOL GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT
)

# Config keys whose override would defeat a control dev-harden manages
# (case-insensitive ERE over key names). Signing is one of those controls:
# an injected commit.gpgsign=false or a swapped allowed-signers file undoes it.
readonly GUARDED_CONFIG_ERE='(http\.([^ =]+\.)?sslverify|protocol\.|core\.hookspath|core\.fsmonitor|core\.sshcommand|credential\.|safe\.directory|safe\.barerepository|(transfer|fetch|receive)\.fsckobjects|url\.|(commit|tag)\.gpgsign|tag\.forcesignannotated|gpg\.|user\.signingkey)'

# ssh options that switch off host key verification when passed on the command
# line, where they outrank ~/.ssh/config (case-insensitive ERE). Seen in
# GIT_SSH_COMMAND and core.sshCommand, usually pasted from a CI recipe.
readonly SSH_HOSTKEY_BYPASS_ERE='(stricthostkeychecking[= ]+(no|off)|userknownhostsfile[= ]+/dev/null)'

# Upper bound for walking GIT_CONFIG_KEY_<n> (git itself accepts any count;
# this only bounds the audit loop on a corrupt value).
readonly GIT_CONFIG_COUNT_MAX=1000

# Shell startup files that can export the override variables.
shell_rc_files() {
    local f
    for f in "${HOME}/.bashrc" "${HOME}/.bash_profile" "${HOME}/.bash_login" \
             "${HOME}/.profile" "${HOME}/.zshrc" "${HOME}/.zshenv" \
             "${HOME}/.zprofile" "${HOME}/.zlogin" \
             "${XDG_CONFIG_HOME:-${HOME}/.config}/fish/config.fish"; do
        [[ -f "$f" ]] && printf '%s\n' "$f"
    done
    return 0
}

# Report GIT_ALLOW_PROTOCOL from the live environment. Returns 0 if reported.
audit_env_allow_protocol() {
    [[ -n "${GIT_ALLOW_PROTOCOL:-}" ]] || return 1
    local p risky=""
    local IFS=':'
    for p in $GIT_ALLOW_PROTOCOL; do
        # Listed protocols become "always", submodules included. Only the two
        # encrypted, authenticated transports are expected here; anything
        # else (file, ext, git, http, ftp, …) widens the policy.
        case "$p" in
            https|ssh|"") ;;
            *) risky="${risky} ${p}" ;;
        esac
    done
    if [[ -n "$risky" ]]; then
        print_warn "GIT_ALLOW_PROTOCOL=${GIT_ALLOW_PROTOCOL} replaces every protocol.*.allow policy and allows:${risky}"
    else
        print_info "GIT_ALLOW_PROTOCOL=${GIT_ALLOW_PROTOCOL} replaces the protocol.*.allow config (only https and ssh listed)"
    fi
    return 0
}

# True when ssh command line <text> switches off host key verification.
ssh_command_bypasses_hostkeys() {
    printf '%s' "$1" | grep -qiE "$SSH_HOSTKEY_BYPASS_ERE"
}

# Report GIT_SSH_COMMAND from the live environment when it defeats the
# StrictHostKeyChecking control. A command that only picks a key or a config
# file is ordinary use and is not mentioned. Returns 0 if reported.
audit_env_ssh_command() {
    ssh_command_bypasses_hostkeys "${GIT_SSH_COMMAND:-}" || return 1
    print_warn "GIT_SSH_COMMAND disables SSH host key verification for every git command (MITM risk) — remove the StrictHostKeyChecking/UserKnownHostsFile options"
    return 0
}

# Report injected config (GIT_CONFIG_PARAMETERS, GIT_CONFIG_COUNT/KEY_n) from
# the live environment. Only key names are matched; values are never shown.
# Returns 0 if anything was reported.
audit_env_injected_config() {
    local reported=1
    if [[ -n "${GIT_CONFIG_PARAMETERS:-}" ]]; then
        reported=0
        if printf '%s' "$GIT_CONFIG_PARAMETERS" | grep -qiE "$GUARDED_CONFIG_ERE"; then
            print_warn "GIT_CONFIG_PARAMETERS injects config that overrides security settings (values not shown) — find where it is exported"
        else
            print_info "GIT_CONFIG_PARAMETERS injects config into every git command (no security-relevant keys)"
        fi
    fi

    local count="${GIT_CONFIG_COUNT:-}"
    [[ "$count" =~ ^[0-9]+$ ]] || return "$reported"
    if (( count > GIT_CONFIG_COUNT_MAX )); then
        reported=0
        print_warn "GIT_CONFIG_COUNT=${count}: only the first ${GIT_CONFIG_COUNT_MAX} injected keys are inspected"
        count="$GIT_CONFIG_COUNT_MAX"
    fi
    local i var key
    for (( i = 0; i < count; i++ )); do
        var="GIT_CONFIG_KEY_${i}"
        key="${!var:-}"
        [[ -n "$key" ]] || continue
        if printf '%s' "$key" | grep -qiE "$GUARDED_CONFIG_ERE"; then
            reported=0
            print_warn "${var} overrides $(redact_url_userinfo "$key") for every git command (via GIT_CONFIG_COUNT)"
        fi
    done
    return "$reported"
}

# Report override variables assigned in shell rc files (persisted overrides).
# Returns 0 if anything was reported.
audit_rc_env_overrides() {
    local reported=1 f var ere
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        for var in "${GIT_ENV_OVERRIDE_VARS[@]}"; do
            # sh: [export] VAR=…   fish: set [-flags] VAR …   (comments skipped)
            ere="^([^#]*[[:space:];])?(export[[:space:]]+)?${var}=|^([^#]*[[:space:];])?set[[:space:]]+([^#]*[[:space:]])?${var}([[:space:]]|\$)"
            scan_quiet "$ere" "$f" || continue
            reported=0
            if [[ "$var" == "GIT_SSL_NO_VERIFY" ]]; then
                set_tier security
                print_warn "${var} is set in ${f} — git skips TLS certificate checks in every shell (MITM risk)"
            else
                set_tier hygiene
                print_warn "${var} is set in ${f} — it overrides git config in every shell; review it"
            fi
        done
        if scan_quiet -i "GIT_SSH_COMMAND.*${SSH_HOSTKEY_BYPASS_ERE}" "$f"; then
            reported=0
            set_tier security
            print_warn "GIT_SSH_COMMAND in ${f} disables SSH host key verification in every shell (MITM risk)"
        fi
    done <<EOF
$(shell_rc_files)
EOF
    set_tier security
    return "$reported"
}

audit_git_env_overrides() {
    print_header "Environment Overrides"
    set_tier security
    local found=false

    # git checks only that the variable EXISTS (getenv), so even an empty
    # value disables verification.
    if [[ -n "${GIT_SSL_NO_VERIFY+set}" ]]; then
        print_warn "GIT_SSL_NO_VERIFY is set in this environment — git skips TLS certificate checks (MITM risk)"
        found=true
    fi
    audit_env_allow_protocol && found=true
    audit_env_ssh_command && found=true
    audit_env_injected_config && found=true
    audit_rc_env_overrides && found=true

    # Informational: the audit (and git) read relocated or skipped files.
    if [[ -n "${GIT_CONFIG_GLOBAL:-}" ]]; then
        print_info "GIT_CONFIG_GLOBAL relocates the global config to ${GIT_CONFIG_GLOBAL}"
    fi
    if [[ -n "${GIT_CONFIG_SYSTEM:-}" ]]; then
        print_info "GIT_CONFIG_SYSTEM relocates the system config to ${GIT_CONFIG_SYSTEM}"
    fi
    if is_truthy "${GIT_CONFIG_NOSYSTEM:-}"; then
        print_info "GIT_CONFIG_NOSYSTEM is set — the system gitconfig is ignored"
    fi

    [[ "$found" == true ]] || print_ok "No environment overrides of git security settings"
}

# Path of the global gitignore git actually reads: core.excludesFile when set,
# otherwise git's built-in default $XDG_CONFIG_HOME/git/ignore. A user who
# relies on the default has a working gitignore with the key unset.
global_gitignore_path() {
    local configured
    configured="$(git_cfg_get core.excludesFile)"
    if [[ -n "$configured" ]]; then
        printf '%s' "${configured/#\~/$HOME}"
        return 0
    fi
    printf '%s' "${XDG_CONFIG_HOME:-${HOME}/.config}/git/ignore"
}

# True when <file> ignores the two patterns that catch most leaked secrets.
gitignore_has_secret_patterns() {
    local file="$1"
    grep -q '\.env' "$file" 2>/dev/null && grep -q '\*\.pem' "$file" 2>/dev/null
}

audit_global_gitignore() {
    print_header "Global Gitignore"
    set_tier security

    local configured path label
    configured="$(git_cfg_get core.excludesFile)"
    path="$(global_gitignore_path)"
    label="core.excludesFile = ${configured}"
    [[ -n "$configured" ]] || label="core.excludesFile unset (git default: ${path})"

    if [[ ! -f "$path" ]]; then
        if [[ -n "$configured" ]]; then
            print_warn "${label} (file does not exist)"
        else
            print_miss "core.excludesFile (no global gitignore configured)"
        fi
        return 0
    fi

    if gitignore_has_secret_patterns "$path"; then
        print_ok "${label} (contains security patterns)"
    else
        print_warn "${label} (lacks secret patterns: .env, *.pem, *.key — re-run without --audit to append them)"
    fi
}

# --- Secret inventory (v0.8 FR1) -------------------------------------------
#
# A fixed registry of plaintext / trivially-recoverable developer credentials
# beyond SSH keys. Each finding reports only its KIND and PATH at an explicit
# tier — never a value. Content detections go through the FR1.2 scan_quiet
# helper (ripgrep preferred, grep fallback, quiet/first-match), which is the
# single enforcement point for the FR1.1 minimal-read discipline. Phase 1
# covers fixed paths only; the bounded $HOME .env/JSON walk is Phase 2.

# Portable permission-bits query (FR3). Prints the file's octal mode string on
# stdout (e.g. 644, 0600, 4755) and returns 0; returns non-zero (printing
# nothing) when stat is unavailable or produces output that is not a 3- or
# 4-digit octal string, so the caller can WARN and skip the permission check
# while still reporting the finding. Linux uses `stat -c '%a'`; macOS/BSD uses
# `stat -f '%Lp'` (BSD %Lp emits no leading zero — handled by FR3 base-8 mask).
# -L follows a symlink: the mode that matters is the target's, a link's own
# mode is meaningless (777 on Linux, 755 on macOS).
file_mode() {
    local f="$1"
    local mode=""
    case "$PLATFORM" in
        macos)
            mode="$(stat -L -f '%Lp' -- "$f" 2>/dev/null || true)"
            ;;
        linux)
            mode="$(stat -L -c '%a' -- "$f" 2>/dev/null || true)"
            ;;
        *)
            # Best-effort for an undetected platform: try GNU then BSD form.
            mode="$(stat -L -c '%a' -- "$f" 2>/dev/null || stat -L -f '%Lp' -- "$f" 2>/dev/null || true)"
            ;;
    esac
    if [[ ! "$mode" =~ ^[0-7]{3,4}$ ]]; then
        return 1
    fi
    printf '%s\n' "$mode"
}

# FR3 permission audit for one file finding. Computes the mode via file_mode,
# forces base-8 interpretation, and masks against 077 (group/other bits). A
# non-zero result records a hygiene finding "<path> is mode <NNN> (group/other
# readable)" and adds the file to SECRET_PERM_FLAGGED for the apply phase.
# stat failure → WARN and skip (the finding itself is already reported by the
# caller). A symlink is judged by its target's mode and reported, but never
# queued: the apply phase does not chmod through links (the target belongs to
# a dotfile manager or the Nix store).
secret_perm_check() {
    local f="$1"
    # Only regular files have meaningful 600-able perms; directories (e.g. the
    # gcloud legacy dir, ~/.gnupg/...) are not chmod'd by this feature.
    [[ -f "$f" ]] || return 0

    local mode
    if ! mode="$(file_mode "$f")"; then
        print_warn "could not determine permissions of ${f} (stat unavailable/unexpected output) — permission check skipped"
        return 0
    fi

    # Force base-8: strip leading zeros (so 0600 is not read as a bad octal
    # literal), default an all-zero strip to 0, then mask the low 3 octal
    # digits against group/other (077). Decimal interpretation here would be a
    # silent correctness bug on the BSD no-leading-zero form (FR3).
    local stripped="${mode#"${mode%%[!0]*}"}"
    [[ -n "$stripped" ]] || stripped=0
    local low3="${stripped: -3}"
    if (( 8#${low3} & 8#77 )); then
        set_tier hygiene
        if [[ -L "$f" ]]; then
            print_warn "${f} is a symlink to a file of mode ${mode} (group/other readable) — tighten it where the target is managed"
            return 0
        fi
        print_warn "${f} is mode ${mode} (group/other readable)"
        # De-duplicate: a file can be surfaced by multiple detection methods.
        local seen
        for seen in ${SECRET_PERM_FLAGGED[@]+"${SECRET_PERM_FLAGGED[@]}"}; do
            [[ "$seen" == "$f" ]] && return 0
        done
        SECRET_PERM_FLAGGED+=("$f")
    fi
}

# Record one inventory finding for the FR4 1Password advisor: append
# "<advisor-key>\t<path>" to SECRET_FINDINGS. De-duplicated by the (key, path)
# pair so a file surfaced by several detection methods yields one advisor step.
# The advisor key selects the migration mechanism (plugin:<cli>, config:<tool>,
# env-dotfile, agent-key, generic); it is NEVER derived from secret content.
secret_record_finding() {
    local key="$1" path="$2"
    local entry="${key}"$'\t'"${path}"
    local existing
    for existing in ${SECRET_FINDINGS[@]+"${SECRET_FINDINGS[@]}"}; do
        [[ "$existing" == "$entry" ]] && return 0
    done
    SECRET_FINDINGS+=("$entry")
}

# Emit an "exists" finding for a fixed-path file at the given tier.
# Reports the absolute path; never reads the file's contents. The trailing
# advisor-key argument records the finding for the FR4 1Password advisor.
secret_report_exists() {
    local tier="$1" kind="$2" file="$3" advisor_key="$4"
    [[ -e "$file" ]] || return 0
    set_tier "$tier"
    print_warn "${kind}: ${file}"
    secret_perm_check "$file"
    secret_record_finding "$advisor_key" "$file"
}

# Emit a content-gated finding: present AND scan_quiet matches <ere>. A
# fixed-path entry that is a symlink is read through, like the tool that owns
# the file does: dotfile managers (Home Manager, Stow, chezmoi) symlink these
# paths, and reporting a link without looking would flag every clean one.
# Only the bounded $HOME walk refuses to follow links.
# Usage: secret_report_content [-i] <tier> <kind> <file> <ere> <advisor-key>
secret_report_content() {
    local scan_flags=()
    if [[ "$1" == "-i" ]]; then
        scan_flags=(-i)
        shift
    fi
    local tier="$1" kind="$2" file="$3" ere="$4" advisor_key="$5"
    [[ -f "$file" ]] || return 0
    scan_quiet ${scan_flags[@]+"${scan_flags[@]}"} "$ere" "$file" || return 0
    set_tier "$tier"
    print_warn "${kind}: ${file}"
    secret_perm_check "$file"
    secret_record_finding "$advisor_key" "$file"
}

# Docker registry auth: a non-empty embedded "auth" string AND no external
# credential store (credsStore/credHelpers). The base64 blob is recoverable by
# any local process, so the wording avoids "plaintext".
secret_report_docker() {
    local file="${HOME}/.docker/config.json"
    [[ -f "$file" ]] || return 0
    if scan_quiet '"auth":[[:space:]]*"[^"]' "$file" \
        && ! scan_quiet '(credsStore|credHelpers)' "$file"; then
        set_tier security
        print_warn "Docker registry auth (recoverable by any local process): ${file}"
        secret_perm_check "$file"
        secret_record_finding "config:docker" "$file"
    fi
}

# GCP service-account JSON via the two-pass json-marker method: first the
# "service_account" type marker, then (only if that matched) "private_key".
# Neither pass captures content (FR1.1). Phase 1 applies this to the fixed
# gcloud legacy_credentials directory if present.
secret_report_json_marker() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    if scan_quiet '"type"[[:space:]]*:[[:space:]]*"service_account"' "$file" \
        && scan_quiet '"private_key"' "$file"; then
        set_tier security
        print_warn "GCP service-account key: ${file}"
        secret_perm_check "$file"
        secret_record_finding "config:gcloud" "$file"
    fi
}

# Generic secret-assignment heuristic, hygiene-tier only, applied solely to
# files the script already reads (shell rc files). Findings are worded
# "secret-shaped assignment" — a heuristic signal, never "plaintext secret".
audit_secret_assign_files() {
    local f
    for f in "${HOME}/.zshrc" "${HOME}/.bashrc" "${HOME}/.bash_profile" \
             "${HOME}/.profile" "${HOME}/.zshenv"; do
        [[ -f "$f" ]] || continue
        if scan_quiet -i "$SECRET_ASSIGN_ERE" "$f"; then
            set_tier hygiene
            print_warn "secret-shaped assignment in ${f}"
            secret_perm_check "$f"
            secret_record_finding "env-dotfile" "$f"
        fi
    done
}

# --- CLI login stores (v1.1) ------------------------------------------------
#
# Cloud and deploy CLIs that persist login tokens in plaintext files by
# default. Each detection is content-gated on a NON-EMPTY credential value,
# because logout usually leaves the key behind with an empty value. Paths and
# markers come from each tool's own source (see docs/REASONING.md).

# Non-empty rows in a SQLite table (prints the count, 0 when unknown). Only a
# count is selected; no credential value is ever read. Without the sqlite3
# CLI a non-empty file counts as one row.
sqlite_row_count() {
    local db="$1" table="$2" count
    [[ -s "$db" ]] || { printf '0'; return 0; }
    if ! command -v sqlite3 >/dev/null 2>&1; then
        printf '1'
        return 0
    fi
    count="$(sqlite3 -readonly "$db" "SELECT count(*) FROM ${table};" 2>/dev/null || true)"
    [[ "$count" =~ ^[0-9]+$ ]] || count=1
    printf '%s' "$count"
}

# gcloud keeps refresh tokens and service-account keys in credentials.db and
# short-lived access tokens in access_tokens.db (plaintext SQLite, no keyring
# support). CLOUDSDK_CONFIG relocates the directory; XDG is not honoured.
audit_gcloud_store() {
    local dir="${CLOUDSDK_CONFIG:-${HOME}/.config/gcloud}"
    secret_report_exists security "GCP application-default credentials" "${dir}/application_default_credentials.json" config:gcloud

    if (( $(sqlite_row_count "${dir}/credentials.db" credentials) > 0 )); then
        set_tier security
        print_warn "gcloud CLI credentials (refresh tokens / keys, plaintext SQLite): ${dir}/credentials.db"
        secret_perm_check "${dir}/credentials.db"
        secret_record_finding "config:gcloud-login" "${dir}/credentials.db"
    fi
    if (( $(sqlite_row_count "${dir}/access_tokens.db" access_tokens) > 0 )); then
        set_tier hygiene
        print_warn "gcloud CLI access tokens (short-lived, plaintext SQLite): ${dir}/access_tokens.db"
        secret_perm_check "${dir}/access_tokens.db"
        secret_record_finding "config:gcloud-login" "${dir}/access_tokens.db"
    fi

    # GCP service-account JSON in the legacy credentials dir (json-marker).
    local legacy_dir="${dir}/legacy_credentials"
    if [[ -d "$legacy_dir" ]]; then
        local jf
        for jf in "$legacy_dir"/*/adc.json "$legacy_dir"/*.json; do
            secret_report_json_marker "$jf"
        done
    fi
}

# rclone.conf is plaintext unless rclone's own config encryption is on (the
# first non-comment line is then RCLONE_ENCRYPT_V0:). Its pass/password values
# are only obscured, which rclone itself can reverse.
audit_rclone_config() {
    local f
    for f in "${RCLONE_CONFIG:-${XDG_CONFIG_HOME:-${HOME}/.config}/rclone/rclone.conf}" "${HOME}/.rclone.conf"; do
        [[ -f "$f" ]] || continue
        scan_quiet '^RCLONE_ENCRYPT_V0:' "$f" && continue
        secret_report_content security "rclone remote credentials (unencrypted rclone.conf)" "$f" \
            '^[[:space:]]*(token|pass|password|secret_access_key|client_secret|key)[[:space:]]*=[[:space:]]*[^[:space:]]' config:rclone
    done
}

# Print the wrangler config dir: the legacy ~/.wrangler wins when it exists.
wrangler_config_dir() {
    if [[ -d "${HOME}/.wrangler" ]]; then
        printf '%s' "${HOME}/.wrangler/config"
    elif [[ "$PLATFORM" == "macos" ]]; then
        printf '%s' "${XDG_CONFIG_HOME:-${HOME}/Library/Preferences}/.wrangler/config"
    else
        printf '%s' "${XDG_CONFIG_HOME:-${HOME}/.config}/.wrangler/config"
    fi
}

audit_cloud_cli_tokens() {
    local azure_dir="${AZURE_CONFIG_DIR:-${HOME}/.azure}"
    secret_report_content security "Azure CLI token cache (plaintext on macOS/Linux)" "${azure_dir}/msal_token_cache.json" '"secret"[[:space:]]*:[[:space:]]*"[^"]' config:azure
    secret_report_content security "Azure CLI service principal secret" "${azure_dir}/service_principal_entries.json" '"client_secret"[[:space:]]*:[[:space:]]*"[^"]' config:azure
    secret_report_content security "Azure CLI legacy token cache" "${azure_dir}/accessTokens.json" '"(refreshToken|accessToken)"[[:space:]]*:[[:space:]]*"[^"]' config:azure

    secret_report_content security "HashiCorp Vault token" "${HOME}/.vault-token" '[^[:space:]]' plugin:vault

    audit_rclone_config

    local wdir tf
    wdir="$(wrangler_config_dir)"
    for tf in "$wdir"/*.toml; do
        secret_report_content security "Cloudflare wrangler token" "$tf" '^[[:space:]]*(oauth_token|refresh_token|api_token)[[:space:]]*=[[:space:]]*"[^"]' config:wrangler
    done

    local netlify_cfg vercel_dir
    if [[ "$PLATFORM" == "macos" ]]; then
        netlify_cfg="${HOME}/Library/Preferences/netlify/config.json"
        vercel_dir="${XDG_DATA_HOME:-${HOME}/Library/Application Support}/com.vercel.cli"
    else
        netlify_cfg="${XDG_CONFIG_HOME:-${HOME}/.config}/netlify/config.json"
        vercel_dir="${XDG_DATA_HOME:-${HOME}/.local/share}/com.vercel.cli"
    fi
    local nf
    for nf in "$netlify_cfg" "${HOME}/.netlify/config.json"; do
        secret_report_content security "Netlify CLI token" "$nf" '"token"[[:space:]]*:[[:space:]]*"[^"]' config:netlify
    done
    local vf
    for vf in "${vercel_dir}/auth.json" "${HOME}/.now/auth.json"; do
        secret_report_content security "Vercel CLI token" "$vf" '"(token|refreshToken)"[[:space:]]*:[[:space:]]*"[^"]' plugin:vercel
    done

    secret_report_content security "Fly.io flyctl token" "${FLY_CONFIG_DIR:-${HOME}/.fly}/config.yml" "^[[:space:]]*access_token:[[:space:]]*[\"']?[^\"'[:space:]]" config:fly
}

# Credentials embedded in the global git config: a password in a URL (url.*
# insteadOf rewrites, remotes), an Authorization http.extraHeader, or a
# literal password/token echoed by an inline "!" credential helper. git sends
# these on every matching request and the file is rarely treated as secret.
readonly GITCONFIG_SECRET_ERE='://[^/[:space:]@:]+:[^@/[:space:]]+@|extraheader[[:space:]]*=.*(authorization|bearer|basic |private-token|token)|helper[[:space:]]*=[[:space:]]*"?!.*(password|token|secret)[[:space:]]*=[[:space:]]*[^$[:space:]"]'

# Print the files named by include.path / includeIf.<cond>.path in config
# file <file>, one per line: ~ expanded, relative paths resolved next to the
# including file (git's rule). One level only, like the SSH Include handling.
# Conditional includes are listed whatever their condition: work-only configs
# are where tokens in URLs tend to live.
gitconfig_included_files() {
    local file="$1" entry path
    while IFS= read -r -d '' entry; do
        path="${entry#*$'\n'}"
        path="${path/#\~/$HOME}"
        [[ "$path" == /* ]] || path="$(dirname "$file")/${path}"
        printf '%s\n' "$path"
    done < <(git config --file "$file" -z --get-regexp '^include(if\..+)?\.path$' 2>/dev/null || true)
}

# Global git config files plus the files they include, without duplicates.
gitconfig_secret_scan_files() {
    local f included seen=""
    while IFS= read -r f; do
        [[ -f "$f" ]] || continue
        printf '%s\n' "$f"
        seen="${seen}|${f}|"
        while IFS= read -r included; do
            [[ -f "$included" ]] || continue
            [[ "$seen" == *"|${included}|"* ]] && continue
            printf '%s\n' "$included"
            seen="${seen}|${included}|"
        done < <(gitconfig_included_files "$f")
    done < <(global_gitconfig_files)
}

audit_gitconfig_secrets() {
    local f
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        secret_report_content -i security "git config with embedded credentials (URL password, auth header or inline helper secret)" "$f" "$GITCONFIG_SECRET_ERE" gitconfig
    done <<EOF
$(gitconfig_secret_scan_files)
EOF
}

# Well-known token shapes (GitHub, GitLab, AWS access key id, Slack). Used
# only for shell history, where secrets get pasted on the command line.
readonly TOKEN_SHAPE_ERE='(ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[abpors]-[A-Za-z0-9-]{10,}'

# Shell history files, including macOS Terminal per-session histories.
shell_history_files() {
    local f
    for f in "${HOME}/.bash_history" "${HOME}/.zsh_history" "${HOME}/.zhistory" \
             "${XDG_DATA_HOME:-${HOME}/.local/share}/fish/fish_history" \
             "${HOME}"/.zsh_sessions/*.history "${HOME}"/.bash_sessions/*.history; do
        [[ -f "$f" ]] && printf '%s\n' "$f"
    done
    return 0
}

# Secrets pasted on the command line survive in shell history. Heuristic,
# hygiene tier, reported per file without showing the matching line.
audit_shell_history() {
    local f
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        if scan_quiet "$TOKEN_SHAPE_ERE" "$f" || scan_quiet -i "$SECRET_ASSIGN_ERE" "$f"; then
            set_tier hygiene
            print_warn "secret-shaped string in shell history: ${f}"
            secret_perm_check "$f"
            secret_record_finding "history" "$f"
        fi
    done <<EOF
$(shell_history_files)
EOF
}

# Fixed prune allowlist for the FR2 walk (directory basenames). This is a
# fixed allowlist, NOT a "dot-dir at depth >= 2" heuristic — anything outside
# this list within the depth bound is scanned. The same set is used to build
# the find predicate and to name the skipped dirs in the [INFO] coverage line.
# An array (not a space-joined string) so the elements survive IFS=$'\n\t'.
readonly SECRET_WALK_PRUNE_DIRS=(
    node_modules .git vendor .cache .cargo .rustup .npm
    Library .Trash .terraform pkg
)

# Canonical absolute path for de-duplication. Prefers realpath; falls back to
# cd&&pwd of the parent plus the basename (handles a non-existent realpath and
# stays correct for files). Prints the canonical path on stdout (data).
canonical_path() {
    local p="$1"
    if command -v realpath >/dev/null 2>&1; then
        local rp
        if rp="$(realpath -- "$p" 2>/dev/null)"; then
            printf '%s\n' "$rp"
            return 0
        fi
    fi
    local dir base
    dir="$(dirname -- "$p")"
    base="$(basename -- "$p")"
    local cdir
    if cdir="$(cd -- "$dir" 2>/dev/null && pwd)"; then
        if [[ "$cdir" == "/" ]]; then
            printf '/%s\n' "$base"
        else
            printf '%s/%s\n' "$cdir" "$base"
        fi
        return 0
    fi
    # Last resort: emit the path unchanged so a finding is never dropped.
    printf '%s\n' "$p"
}

# Run a single NUL-safe find pass and emit matching file paths NUL-delimited on
# stdout. BSD + GNU compatible: -maxdepth is given first (BSD requires global
# options before predicates); the fixed prune-dir allowlist is matched and
# -pruned BEFORE the file-match branch via grouped -o. Symlinks are not
# followed (no -L/-follow; file matches use -type f). find stderr (permission
# denied on unreadable subtrees) is suppressed.
# Usage: secret_walk_find <root> <maxdepth>
secret_walk_find() {
    local root="$1" maxdepth="$2"
    local prune
    # Build the directory-name prune predicate from the fixed allowlist.
    local -a name_pred=()
    local first=true
    for prune in "${SECRET_WALK_PRUNE_DIRS[@]}"; do
        if [[ "$first" == true ]]; then
            name_pred+=(-name "$prune")
            first=false
        else
            name_pred+=(-o -name "$prune")
        fi
    done

    LC_ALL=C find "$root" -maxdepth "$maxdepth" \
        \( -type d \( "${name_pred[@]}" \) -prune \) \
        -o \( -type f \( -name '.env' -o -name '.env.*' -o -name '*.json' \) -print0 \) \
        2>/dev/null
}

# Classify and report a single walked candidate file. .env / .env.*
# (excluding *.example/*.sample/*.template/*.dist) are hygiene-tier "exists"
# findings. *.json files are returned (status 2) for the batched json-marker
# pass so only genuine GCP service-account keys are reported.
secret_walk_classify() {
    local f="$1"
    local base="${f##*/}"
    case "$base" in
        *.example|*.sample|*.template|*.dist)
            return 0
            ;;
        .env|.env.*)
            set_tier hygiene
            print_warn ".env file: ${f}"
            secret_perm_check "$f"
            secret_record_finding "env-dotfile" "$f"
            ;;
        *.json)
            return 2
            ;;
    esac
    return 0
}

# Read NUL-delimited file paths on stdin and print, NUL-delimited, those whose
# content matches <ere>. One scanner process per batch instead of one per
# file. /dev/null is always passed so an empty batch never scans the cwd.
scan_files_matching() {
    local ere="$1"
    if command -v rg >/dev/null 2>&1; then
        LC_ALL=C xargs -0 rg --files-with-matches --null --no-config -e "$ere" -- /dev/null 2>/dev/null || true
    else
        LC_ALL=C xargs -0 grep -lE --null -e "$ere" -- /dev/null 2>/dev/null || true
    fi
}

# Batched FR1 json-marker pass over walked *.json files (NUL-delimited on
# stdin): service_account type marker first, then private_key on the matches.
secret_report_json_batch() {
    local f
    while IFS= read -r -d '' f; do
        [[ -n "$f" ]] || continue
        if scan_quiet '"private_key"' "$f"; then
            set_tier security
            print_warn "GCP service-account key: ${f}"
            secret_perm_check "$f"
            secret_record_finding "config:gcloud" "$f"
        fi
    done < <(scan_files_matching '"type"[[:space:]]*:[[:space:]]*"service_account"')
}

# True when the $HOME walk already covered canonical file path <canon>: it
# lies under the canonical $HOME, within <maxdepth>, and outside pruned dirs.
secret_walk_covers() {
    local canon="$1" home_canon="$2" maxdepth="$3"
    local rel="${canon#"${home_canon}"/}"
    [[ "$rel" != "$canon" ]] || return 1
    local dir_part="${rel%/*}" slashes="${rel//[!\/]/}"
    (( ${#slashes} + 1 <= maxdepth )) || return 1
    [[ "$dir_part" != "$rel" ]] || return 0
    local seg prune
    local IFS='/'
    for seg in $dir_part; do
        for prune in "${SECRET_WALK_PRUNE_DIRS[@]}"; do
            [[ "$seg" == "$prune" ]] && return 1
        done
    done
    return 0
}

# FR2 bounded walk: a single NUL-safe find over $HOME (to the configured depth)
# plus the current working directory's direct children (depth 0, even outside
# $HOME). A cwd file the $HOME walk already covered is skipped, so nothing is
# reported twice. JSON candidates are scanned in one batch at the end. Prints
# the [INFO] coverage line naming the depth and pruned dirs (no silent caps).
audit_secret_walk() {
    local maxdepth=$(( SCAN_DEPTH + 1 ))

    # Coverage line — explicit depth + pruned dirs (v0.6.0 "no silent caps").
    local pruned_list="" d
    for d in "${SECRET_WALK_PRUNE_DIRS[@]}"; do
        if [[ -z "$pruned_list" ]]; then
            pruned_list="$d"
        else
            pruned_list="${pruned_list}, ${d}"
        fi
    done
    print_info "scanned ~/ to depth ${SCAN_DEPTH}; skipped ${pruned_list}"

    local json_files=() f status
    # 1. $HOME walk to maxdepth = SCAN_DEPTH + 1. find never follows symlinks,
    #    so every path it emits is unique.
    while IFS= read -r -d '' f; do
        status=0
        secret_walk_classify "$f" || status=$?
        (( status == 2 )) && json_files+=("$f")
    done < <(secret_walk_find "$HOME" "$maxdepth")

    # 2. Current working directory's direct children (depth 0), even if outside
    #    $HOME, so a developer running inside a checked-out repo sees its .env.
    local cwd home_canon
    cwd="$(pwd 2>/dev/null || true)"
    home_canon="$(canonical_path "$HOME")"
    if [[ -n "$cwd" ]]; then
        while IFS= read -r -d '' f; do
            secret_walk_covers "$(canonical_path "$f")" "$home_canon" "$maxdepth" && continue
            status=0
            secret_walk_classify "$f" || status=$?
            (( status == 2 )) && json_files+=("$f")
        done < <(secret_walk_find "$cwd" 1)
    fi

    (( ${#json_files[@]} > 0 )) || return 0
    secret_report_json_batch < <(printf '%s\0' "${json_files[@]}")
}

audit_secret_inventory() {
    print_header "Secret Inventory"

    local before_warn="$AUDIT_WARN"

    # Reset the FR3 permission-flagged list and the FR4 advisor finding list so
    # a re-run does not accumulate stale entries (the apply phase and the
    # advisor each consume their list once after the audit).
    SECRET_PERM_FLAGGED=()
    SECRET_FINDINGS=()

    # --- Clear-cut credentials (tier = security) ---------------------------
    secret_report_exists security "git credentials (plaintext)" "${HOME}/.git-credentials" cred-helper
    secret_report_content security "AWS static keys" "${AWS_SHARED_CREDENTIALS_FILE:-${HOME}/.aws/credentials}" '^[[:space:]]*aws_secret_access_key[[:space:]]*=[[:space:]]*[^[:space:]]' plugin:aws
    # botocore also honours static keys placed in a profile of ~/.aws/config.
    secret_report_content security "AWS static keys in config" "${AWS_CONFIG_FILE:-${HOME}/.aws/config}" '^[[:space:]]*aws_secret_access_key[[:space:]]*=[[:space:]]*[^[:space:]]' plugin:aws
    audit_gcloud_store
    secret_report_content security "DigitalOcean token" "${HOME}/.config/doctl/config.yaml" 'access-token:' generic
    secret_report_exists security "Terraform Cloud token" "${HOME}/.terraform.d/credentials.tfrc.json" plugin:terraform
    secret_report_content security "Terraform Cloud token" "${HOME}/.terraformrc" 'credentials' plugin:terraform
    secret_report_content security "GitHub CLI token" "${HOME}/.config/gh/hosts.yml" 'oauth_token:' plugin:gh
    secret_report_content security "GitLab CLI token" "${HOME}/.config/glab-cli/config.yml" 'token:' plugin:glab
    secret_report_content security "npm token" "${HOME}/.npmrc" '_authToken=[^[:space:]]' config:npm
    secret_report_content security "Yarn token" "${HOME}/.yarnrc.yml" '^[[:space:]]*npmAuthToken:[[:space:]]*[^[:space:]#]' config:npm
    secret_report_content security "PyPI password/token" "${HOME}/.pypirc" '^[[:space:]]*password[[:space:]]*=[[:space:]]*[^[:space:]]' config:pypi
    # URL-embedded exception (FR1.1): spans : to @ by necessity.
    secret_report_content security "pip URL credentials (credentials embedded in a URL)" "${HOME}/.config/pip/pip.conf" '://[^/[:space:]]+:[^@/[:space:]]+@' config:pypi
    secret_report_exists security "RubyGems key" "${HOME}/.gem/credentials" config:rubygems
    secret_report_exists security "Cargo token" "${HOME}/.cargo/credentials.toml" config:cargo
    secret_report_exists security "Composer auth" "${HOME}/.config/composer/auth.json" config:composer
    secret_report_content security "Maven server password" "${HOME}/.m2/settings.xml" '<password>[^<$%]' config:maven
    secret_report_docker
    secret_report_content security "kubeconfig" "${HOME}/.kube/config" '(client-key-data:[[:space:]]*[^[:space:]]|[[:space:]]token:[[:space:]]*[^[:space:]])' config:kubeconfig
    secret_report_exists security "PostgreSQL password (.pgpass)" "${HOME}/.pgpass" config:pgpass
    secret_report_content security "MySQL password (.my.cnf)" "${HOME}/.my.cnf" 'password[[:space:]]*=' generic
    secret_report_exists security "MySQL login-path (recoverable by any local process)" "${HOME}/.mylogin.cnf" generic
    secret_report_exists security "Network credentials (.netrc)" "${HOME}/.netrc" cred-helper

    audit_cloud_cli_tokens
    audit_gitconfig_secrets

    # --- Noisy / heuristic credentials (tier = hygiene) --------------------
    secret_report_content hygiene "NuGet password" "${HOME}/.config/NuGet/NuGet.Config" 'ClearTextPassword' generic
    secret_report_content hygiene "Gradle properties" "${HOME}/.gradle/gradle.properties" '(password|signing\.(key|password)|apiKey)' generic
    audit_secret_assign_files
    audit_shell_history

    # --- Bounded .env / scanned-JSON walk (FR2) ----------------------------
    audit_secret_walk

    # --- Informational ------------------------------------------------------
    local gpg_priv="${HOME}/.gnupg/private-keys-v1.d"
    if [[ -d "$gpg_priv" ]] && [[ -n "$(ls -A "$gpg_priv" 2>/dev/null || true)" ]]; then
        set_tier info
        print_info "GPG private keys present: ${gpg_priv}"
        secret_record_finding "agent-key" "$gpg_priv"
    fi

    # All-clear only when nothing at all was recorded — including info-tier
    # findings like GPG keys (which use print_info and don't bump AUDIT_WARN).
    # Otherwise we'd print "nothing detected" and then an advisor block for the
    # very finding we just claimed wasn't there.
    if (( AUDIT_WARN == before_warn )) && [[ "${#SECRET_FINDINGS[@]}" -eq 0 ]]; then
        set_tier security
        print_ok "No plaintext dev credentials detected"
    fi

    set_tier security
}

# --- 1Password migration advisor (v0.8 FR4) --------------------------------
#
# Runs after the inventory in BOTH --audit (print-only) and apply phases. It
# never calls `op` or requires an authenticated 1Password session; it only
# detects `op` via `command -v` to tailor the wording. Output is built solely
# from SECRET_FINDINGS (advisor-key + path recorded during the inventory) — it
# never re-reads any credential file. Prints NOTHING when the inventory found
# nothing. All printed paths are escaped with `printf %q` (display-only, never
# eval'd) so a path containing a quote/space cannot break the example.

# 1Password 'op plugin init' shell-plugin CLIs (FR4 fixed lookup table — single
# source of truth shared with the research doc). Adding a CLI means adding a row.
readonly OP_SHELL_PLUGIN_CLIS=(
    aws gh glab terraform vault stripe openai vercel circleci
)

# The install pointer printed once when `op` is absent (FR4).
readonly OP_INSTALL_URL="https://developer.1password.com/docs/cli/get-started/"

# Print concrete, platform/distro-specific install commands for the 1Password
# CLI (op). The Debian/Fedora installs require adding 1Password's signed
# package repository (a multi-step sequence that drifts), so for those we point
# at the official page rather than shipping a stale apt-key incantation; macOS
# and Arch have stable one-liners. The authoritative URL is always printed.
op_install_hint() {
    local distro_id=""
    if [[ -f /etc/os-release ]]; then
        distro_id="$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')"
    fi

    printf '  %bInstall the 1Password CLI (op):%b\n' "$YELLOW" "$RESET" >&2
    case "$PLATFORM" in
        macos)
            printf '    • Homebrew:   brew install 1password-cli\n' >&2
            printf '    • Or enable it in the 1Password app: Settings → Developer → "Use the CLI"\n' >&2
            ;;
        linux)
            case "$distro_id" in
                ubuntu|debian|pop|linuxmint)
                    printf '    • apt (1Password repo):  follow the Debian/Ubuntu steps at %s\n' "$OP_INSTALL_URL" >&2
                    ;;
                fedora|rhel|centos|rocky|alma)
                    printf '    • dnf (1Password repo):  follow the RHEL/Fedora steps at %s\n' "$OP_INSTALL_URL" >&2
                    ;;
                arch|manjaro|endeavouros)
                    printf '    • AUR:        yay -S 1password-cli   (or another AUR helper)\n' >&2
                    ;;
                *)
                    printf '    • See %s for your distribution\n' "$OP_INSTALL_URL" >&2
                    ;;
            esac
            printf '    • Or Homebrew on Linux:  brew install 1password-cli\n' >&2
            ;;
    esac
    printf '    • All platforms / details:  %s\n' "$OP_INSTALL_URL" >&2
}

# Return " (also gitignored)" when the managed global gitignore
# (core.excludesFile) contains a pattern matching the finding's basename;
# otherwise the empty string. Display-only hint for the advisor (FR4). The
# excludesFile is read with a quiet, fixed-string match on the basename so a
# pattern like `.env` or `*.json` listed there is recognised.
secret_gitignored_suffix() {
    local path="$1"
    local expanded base
    expanded="$(global_gitignore_path)"
    [[ -f "$expanded" ]] || return 0
    base="$(basename -- "$path")"
    # Match the literal basename (e.g. `.env`) anywhere in a gitignore line,
    # which also covers a bare `.env` entry or an `*.env`/`.env*` glob row.
    if LC_ALL=C grep -qF -- "$base" "$expanded" 2>/dev/null; then
        printf ' (also gitignored)'
    fi
}

# Print the per-file config-template / op-run example for a config-file CLI.
# The example is marked "‡ idiomatic — confirm with op --help" per FR4 because
# the exact op inject/op run invocation can drift between tool versions. Paths
# are %q-escaped. <config-key> is the advisor key minus its "config:" prefix.
secret_advisor_config_example() {
    local cli="$1" path="$2"
    local qpath
    qpath="$(printf '%q' "$path")"
    case "$cli" in
        kubeconfig)
            printf '    op inject -i %s.tpl -o %s   # replace tokens/keys with op:// refs\n' "$qpath" "$qpath" >&2
            ;;
        docker)
            printf '    op inject -i %s.tpl -o %s   # store the registry auth in a vault, reference it via op://\n' "$qpath" "$qpath" >&2
            ;;
        npm)
            printf '    op run -- npm publish   # with //registry/:_authToken=op://vault/item/token in %s\n' "$qpath" >&2
            ;;
        pypi)
            printf '    op run -- twine upload dist/*   # with password=op://vault/item/token in %s\n' "$qpath" >&2
            ;;
        pgpass)
            printf '    op inject -i %s.tpl -o %s   # host:port:db:user:op://vault/item/password\n' "$qpath" "$qpath" >&2
            ;;
        maven)
            printf '    op inject -i %s.tpl -o %s   # <password>op://vault/item/password</password>\n' "$qpath" "$qpath" >&2
            ;;
        cargo)
            printf '    op run -- cargo publish   # with token = "op://vault/item/token" in %s\n' "$qpath" >&2
            ;;
        composer)
            printf '    op inject -i %s.tpl -o %s   # store the auth.json token as an op:// ref\n' "$qpath" "$qpath" >&2
            ;;
        rubygems)
            printf '    op inject -i %s.tpl -o %s   # :rubygems_api_key: op://vault/item/key\n' "$qpath" "$qpath" >&2
            ;;
        gcloud)
            printf '    op document create %s   # store the service-account JSON as a vault document, then remove the file\n' "$qpath" >&2
            ;;
        gcloud-login)
            printf '    gcloud has no keyring mode: prefer short sessions (gcloud auth revoke when done)\n' >&2
            printf '    or service-account impersonation over long-lived keys; %s stays plaintext\n' "$qpath" >&2
            ;;
        azure)
            printf '    op run --env-file=azure.env -- az login --service-principal ...   # secret as op:// ref\n' >&2
            printf '    then az logout to clear %s\n' "$qpath" >&2
            ;;
        rclone)
            printf '    rclone config   # s) Set configuration password — encrypts %s\n' "$qpath" >&2
            printf '    export RCLONE_PASSWORD_COMMAND="op read op://vault/rclone/password"\n' >&2
            ;;
        wrangler)
            printf '    op run -- wrangler deploy   # with CLOUDFLARE_API_TOKEN=op://vault/item/token; then wrangler logout\n' >&2
            ;;
        netlify)
            printf '    op run -- netlify deploy   # with NETLIFY_AUTH_TOKEN=op://vault/item/token; then netlify logout\n' >&2
            ;;
        fly)
            printf '    op run -- fly deploy   # with FLY_API_TOKEN=op://vault/item/token; then fly auth logout\n' >&2
            ;;
        *)
            printf '    op inject -i %s.tpl -o %s\n' "$qpath" "$qpath" >&2
            ;;
    esac
    printf '    ‡ idiomatic — confirm with op --help\n' >&2
}

# FR4 advisor. Consumes SECRET_FINDINGS; prints a tailored 1Password migration
# step per distinct finding. Shell-plugin CLIs get `op plugin init <cli>` (one
# block per CLI); config-file CLIs get the op inject/op run example for that
# file; generic .env/dotfiles get the op run --env-file pattern; SSH/GPG keys
# point at the v0.7 agent path (no duplication). When `op` is absent, the
# install URL prints once and the per-finding steps still print.
secret_advisor() {
    # Nothing found → print nothing (FR4).
    if (( ${#SECRET_FINDINGS[@]} == 0 )); then
        return 0
    fi

    print_header "1Password Migration Advisor"

    local op_present=true
    if ! command -v op >/dev/null 2>&1; then
        op_present=false
        print_info "The 1Password CLI (op) is not installed."
        op_install_hint
        printf '\n' >&2
    fi

    # The two-step model, shown once: move each secret INTO 1Password, then use
    # op to make it available where it's needed (so no plaintext stays on disk).
    print_info "Move each secret into 1Password, then reference it with op — never commit plaintext:"
    printf '    1. Store:  read -rs SECRET    # paste it: not echoed, not saved in shell history\n' >&2
    print_op_stdin_create "NAME" "       "
    printf '               (or paste it into the 1Password app)\n' >&2
    printf '    2. Use:    op read "op://vault/NAME/credential"  # fetch one value on demand\n' >&2
    printf '               op run --env-file=prod.env -- your-cmd  # inject many as env vars\n' >&2
    printf '               op inject -i config.tpl -o config       # render a config file\n' >&2
    printf '    Then delete the plaintext file. Per-credential next steps:\n\n' >&2

    # Track which shell-plugin CLIs we have already advised so a CLI surfaced by
    # several files (e.g. ~/.terraformrc and credentials.tfrc.json) prints once.
    local plugins_done=$'\n'
    local entry key path cli is_plugin

    for entry in "${SECRET_FINDINGS[@]}"; do
        key="${entry%%$'\t'*}"
        path="${entry#*$'\t'}"

        case "$key" in
            plugin:*)
                cli="${key#plugin:}"
                # Validate against the fixed lookup table; only advise plugin
                # init for a CLI that actually has a 1Password shell plugin.
                is_plugin=false
                local p
                for p in "${OP_SHELL_PLUGIN_CLIS[@]}"; do
                    [[ "$p" == "$cli" ]] && { is_plugin=true; break; }
                done
                if [[ "$is_plugin" != true ]]; then
                    # Unknown plugin key — fall back to the generic principle.
                    secret_advisor_generic "$path"
                    continue
                fi
                case "$plugins_done" in
                    *$'\n'"$cli"$'\n'*) continue ;;
                esac
                plugins_done="${plugins_done}${cli}"$'\n'
                print_info "${cli}: use the 1Password shell plugin"
                printf '    op plugin init %s\n' "$cli" >&2
                printf '    then delete the plaintext file%s\n' "$(secret_gitignored_suffix "$path")" >&2
                ;;
            config:*)
                cli="${key#config:}"
                print_info "$(printf '%s: template the credential into 1Password%s' "$cli" "$(secret_gitignored_suffix "$path")")"
                secret_advisor_config_example "$cli" "$path"
                ;;
            cred-helper)
                # Credential-helper / auto-consumed files (.git-credentials,
                # .netrc): git reads these automatically, so the right move is to
                # switch the credential BACKEND, not op-read the file by hand.
                secret_advisor_cred_helper "$path"
                ;;
            env-dotfile)
                local qpath
                qpath="$(printf '%q' "$path")"
                print_info "$(printf 'dotfile/.env: load secrets from 1Password at runtime%s' "$(secret_gitignored_suffix "$path")")"
                printf '    op run --env-file=%s -- your-command   # values as op://vault/item/field\n' "$qpath" >&2
                printf '    or import it as a 1Password Environment (Developer → Environments)\n' >&2
                ;;
            gitconfig)
                print_info "$(printf 'git config: move embedded credentials out of %s' "$(printf '%q' "$path")")"
                printf '    Drop user:password@ from URLs and http.extraHeader auth; let a keychain\n' >&2
                printf '    credential helper prompt once, or use op plugin init gh for GitHub tokens.\n' >&2
                printf '    Rotate the token afterwards: it was readable by anything that reads ~/.gitconfig.\n' >&2
                ;;
            history)
                print_info "$(printf 'shell history: %s contains a secret-shaped string' "$(printf '%q' "$path")")"
                printf '    Rotate the secret, delete the line from the history file, and prefix\n' >&2
                printf '    sensitive commands with a space (HISTCONTROL=ignorespace / setopt HIST_IGNORE_SPACE).\n' >&2
                ;;
            agent-key)
                print_info "SSH/GPG keys: ${path}"
                printf '    Use the agent-backed key path (run dev-harden.sh and accept the\n' >&2
                printf '    SSH-agent migration) so private keys live in 1Password, not on disk.\n' >&2
                ;;
            *)
                secret_advisor_generic "$path"
                ;;
        esac
    done

    if [[ "$op_present" == true ]]; then
        printf '\n' >&2
        print_info "Advisor only prints commands; it never runs op or touches your vault."
    fi
}

# Print an `op item create` line that reads the item from stdin, filled by the
# bash builtin printf: the secret never appears in any process's argv (unlike
# an "credential=..." assignment argument) or in shell history.
print_op_stdin_create() {
    local title="$1" indent="$2"
    # shellcheck disable=SC2016 # Intentional: prints literal shell code for the user to run
    printf '%s    SECRET=${SECRET//\\\\/\\\\\\\\}; SECRET=${SECRET//\\\"/\\\\\\\"}   # JSON-escape \\ and "\n' "$indent" >&2
    # shellcheck disable=SC2016 # Intentional: prints a literal "$SECRET" for the user to run
    printf '%s    printf '\''{"title":"%s","category":"API_CREDENTIAL","fields":[{"id":"credential","type":"CONCEALED","value":"%%s"}]}'\'' "$SECRET" \\\n' "$indent" "$title" >&2
    printf '%s      | op item create - && unset SECRET\n' "$indent" >&2
}

# Generic 1Password principle for a credential with no dedicated plugin or
# config-template path: store it in a vault and reference it via op://.
secret_advisor_generic() {
    local path="$1"
    local qpath title
    qpath="$(printf '%q' "$path")"
    title="$(basename -- "$path")"
    print_info "$(printf 'credential: store in 1Password, reference via op://%s' "$(secret_gitignored_suffix "$path")")"
    printf '    store:  read -rs SECRET   # paste it: not echoed, not saved in shell history\n' >&2
    print_op_stdin_create "$title" "    "
    printf '    use:    op read "op://vault/%s/credential"   # then delete %s\n' "$title" "$qpath" >&2
}

# Advice for credential-helper / auto-consumed files (.git-credentials, .netrc).
# These are NOT loose secrets: git (and curl, for .netrc) read them
# automatically via the credential subsystem. Storing the value as a vault item
# and `op read`-ing it does NOT keep git working — git never calls op, and
# deleting the file while credential.helper=store is set breaks authentication.
# The correct migration switches the credential BACKEND to the OS keychain
# (which dev-harden also configures in its Credential Storage step), then
# removes the plaintext file.
secret_advisor_cred_helper() {
    local path="$1"
    local qpath base helper
    qpath="$(printf '%q' "$path")"
    base="$(basename -- "$path")"
    # Platform-appropriate keychain-backed git credential helper.
    if [[ "$PLATFORM" = "macos" ]]; then
        helper="osxkeychain"
    else
        helper="git-credential-libsecret"
    fi

    case "$base" in
        .git-credentials)
            print_info "$(printf '%s: git'\''s credential.helper=store backend — git reads it automatically%s' "$base" "$(secret_gitignored_suffix "$path")")"
            printf '    Migrate the credential HELPER, not the file (op read is not what git calls):\n' >&2
            printf '    1. git config --global credential.helper %s\n' "$helper" >&2
            printf '       (dev-harden also offers this in its Credential Storage step)\n' >&2
            printf '    2. Re-authenticate on your next push/fetch; the keychain stores it encrypted.\n' >&2
            printf '    3. THEN delete %s (removing it earlier would break git auth).\n' "$qpath" >&2
            printf '    For GitHub/GitLab tokens: op plugin init gh (or glab) routes auth through 1Password.\n' >&2
            ;;
        .netrc)
            print_info "$(printf '%s: read automatically by git and curl/other tools%s' "$base" "$(secret_gitignored_suffix "$path")")"
            printf '    For git HTTPS hosts: switch to a keychain helper and drop the git entries:\n' >&2
            printf '    1. git config --global credential.helper %s\n' "$helper" >&2
            printf '    For other tools: render .netrc from 1Password at runtime instead of storing it:\n' >&2
            printf '    2. op inject -i .netrc.tpl -o %s   # machine … password op://vault/item/token\n' "$qpath" >&2
            printf '       ‡ idiomatic — confirm with op --help; delete the rendered file when done.\n' >&2
            ;;
        *)
            secret_advisor_generic "$path"
            ;;
    esac
}

# FR3 apply: offer a single grouped `chmod 600` over the files the permission
# audit flagged as group/other-readable. Interactive presents one prompt
# listing every file, default Yes (safe hardening, never destructive); -y
# applies automatically. Each chmod is guarded: a not-owned, not-writable,
# symlink, or directory target is skipped with a [WARN] and the run continues
# (must never abort under errexit). Not reached in --audit mode (read-only).
apply_secret_permissions() {
    # Nothing flagged → nothing to do (also covers an empty array under set -u).
    if (( ${#SECRET_PERM_FLAGGED[@]} == 0 )); then
        return 0
    fi

    print_header "Secret File Permissions"
    printf '  These files are readable by group/other. Tightening to 0600\n' >&2
    printf '  (owner read/write only) reduces the blast radius of a local\n' >&2
    printf '  compromise. This only tightens permissions; it never loosens.\n\n' >&2

    local f
    for f in "${SECRET_PERM_FLAGGED[@]}"; do
        printf '    chmod 600 %s\n' "$f" >&2
    done
    printf '\n' >&2

    if ! prompt_yn "Tighten these ${#SECRET_PERM_FLAGGED[@]} file(s) to 0600?" "y"; then
        print_info "Left file permissions unchanged."
        return 0
    fi

    local fixed=0
    for f in "${SECRET_PERM_FLAGGED[@]}"; do
        # Re-validate at apply time: the target must be a regular file, not a
        # symlink, owned by us, and writable. Any failure → WARN + skip, never
        # abort (set -o errexit is active in the apply phase).
        if [[ -L "$f" ]]; then
            print_warn "Skipped ${f}: is a symlink (not chmod'd)"
            continue
        fi
        if [[ ! -f "$f" ]]; then
            print_warn "Skipped ${f}: not a regular file"
            continue
        fi
        if [[ ! -O "$f" ]]; then
            print_warn "Skipped ${f}: not owned by the current user"
            continue
        fi
        if [[ ! -w "$f" ]]; then
            print_warn "Skipped ${f}: not writable"
            continue
        fi
        if chmod 600 "$f" 2>/dev/null; then
            fixed=$((fixed + 1))
        else
            print_warn "Skipped ${f}: chmod failed"
        fi
    done

    print_info "Tightened ${fixed} file(s) to 0600."
}

# Print candidate SSH agent sockets as "type<TAB>socket" lines (data, stdout).
# Sources, in order: SSH_AUTH_SOCK (generic, marked "forwarded" when a remote
# session is also indicated), 1Password, Bitwarden, gpg-agent. Sockets are only
# listed here; reachability is probed separately and read-only. No socket that
# does not exist as a path is emitted, EXCEPT SSH_AUTH_SOCK which may be an
# abstract/agent endpoint we still want to probe.
list_ssh_agent_sockets() {
    local seen=""
    local emit_type

    # 1. SSH_AUTH_SOCK — generic agent endpoint. A set SSH_CONNECTION or
    #    SSH_TTY alongside it indicates a forwarded agent.
    if [[ -n "${SSH_AUTH_SOCK:-}" ]]; then
        if [[ -n "${SSH_CONNECTION:-}" || -n "${SSH_TTY:-}" ]]; then
            emit_type="forwarded"
        else
            emit_type="ssh-auth-sock"
        fi
        printf '%s\t%s\n' "$emit_type" "${SSH_AUTH_SOCK}"
        seen="${seen}|${SSH_AUTH_SOCK}|"
    fi

    # 2. 1Password agent socket (macOS group container path, Linux dotfile path)
    local op_sock
    for op_sock in \
        "${HOME}/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock" \
        "${HOME}/.1password/agent.sock"; do
        if [[ -S "$op_sock" ]] && [[ "$seen" != *"|${op_sock}|"* ]]; then
            printf '1password\t%s\n' "$op_sock"
            seen="${seen}|${op_sock}|"
        fi
    done

    # 3. Bitwarden agent socket (default plus App Store / Snap / Flatpak paths)
    local bw_sock
    for bw_sock in \
        "${HOME}/.bitwarden-ssh-agent.sock" \
        "${HOME}/Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock" \
        "${HOME}/snap/bitwarden/current/.bitwarden-ssh-agent.sock" \
        "${HOME}/.var/app/com.bitwarden.desktop/data/.bitwarden-ssh-agent.sock"; do
        if [[ -S "$bw_sock" ]] && [[ "$seen" != *"|${bw_sock}|"* ]]; then
            printf 'bitwarden\t%s\n' "$bw_sock"
            seen="${seen}|${bw_sock}|"
        fi
    done

    # 4. gpg-agent SSH socket (path reported by gpgconf)
    if command -v gpgconf >/dev/null 2>&1; then
        local gpg_sock
        gpg_sock="$(gpgconf --list-dirs agent-ssh-socket 2>/dev/null || true)"
        if [[ -n "$gpg_sock" ]] && [[ -S "$gpg_sock" ]] && [[ "$seen" != *"|${gpg_sock}|"* ]]; then
            printf 'gpg-agent\t%s\n' "$gpg_sock"
            seen="${seen}|${gpg_sock}|"
        fi
    fi
}

# Probe one agent socket READ-ONLY and print its public keys (one per line).
# Never writes to the socket: ssh-add -L only lists. Emits nothing if the agent
# is unreachable or empty.
agent_list_keys() {
    local sock="$1"
    command -v ssh-add >/dev/null 2>&1 || return 0
    local raw line
    raw="$(SSH_AUTH_SOCK="$sock" ssh-add -L 2>/dev/null || true)"
    # A reachable-but-empty agent prints the sentinel "The agent has no
    # identities." to STDOUT (not stderr) and exits 1. Keep only real public
    # key lines (those beginning with a known key-type token) so an empty agent
    # yields empty output and is not miscounted as holding one key.
    while IFS= read -r line; do
        case "$line" in
            ssh-*|ecdsa-*|sk-*) printf '%s\n' "$line" ;;
        esac
    done <<EOF
$raw
EOF
}

# List modern-algorithm public keys held by ALL reachable agents, deduplicated
# by key blob. One full public-key line per row ("<keytype> <blob> <comment>"),
# exactly as ssh-add -L prints it. Only the types is_signing_key_type accepts
# are emitted (ed25519, ECDSA, their -sk forms, hybrid post-quantum). Output
# is data, so it goes to stdout; this is the picker source for the wizard. The
# probe is read-only (ssh-add -L never writes to the socket).
list_modern_agent_keys() {
    local agent_type sock key blob seen=""
    while IFS=$'\t' read -r agent_type sock; do
        [[ -n "$sock" ]] || continue
        while IFS= read -r key; do
            [[ -n "$key" ]] || continue
            is_signing_key_type "${key%% *}" || continue
            # Dedup by the base64 blob (field 2): the same key can surface
            # through several agents/sockets at once.
            blob="$(printf '%s' "$key" | awk '{print $2}')"
            [[ -n "$blob" ]] || continue
            if [[ "$seen" != *"|${blob}|"* ]]; then
                printf '%s\n' "$key"
                seen="${seen}|${blob}|"
            fi
        done <<INNER_EOF
$(agent_list_keys "$sock")
INNER_EOF
    done <<OUTER_EOF
$(list_ssh_agent_sockets)
OUTER_EOF
}

# Report every reachable SSH agent: type, reachability, key count. Read-only.
audit_ssh_agents() {
    print_header "SSH Agents"
    set_tier hygiene

    local found=false
    local line agent_type sock keys key_count
    while IFS=$'\t' read -r agent_type sock; do
        [[ -n "$agent_type" ]] || continue
        found=true
        keys="$(agent_list_keys "$sock")"
        if [[ -z "$keys" ]]; then
            # Distinguish unreachable from reachable-but-empty: ssh-add exit 2
            # means it could not contact the agent.
            if command -v ssh-add >/dev/null 2>&1; then
                # Put the probe in a tested context (|| rc=$?) so a nonzero exit
                # does not trip errexit and abort the whole audit. ssh-add exits
                # 2 when it cannot contact the agent (unreachable socket).
                local rc=0
                SSH_AUTH_SOCK="$sock" ssh-add -L >/dev/null 2>&1 || rc=$?
                if (( rc == 2 )); then
                    print_warn "SSH agent (${agent_type}) at ${sock} is unreachable"
                    continue
                fi
            fi
            print_info "SSH agent (${agent_type}) reachable at ${sock} — 0 keys loaded"
            continue
        fi
        # grep -c exits 1 when it counts zero lines; guard so a future caller
        # that reaches here with empty $keys cannot abort the audit under errexit.
        key_count="$(printf '%s\n' "$keys" | grep -c . || true)"
        print_ok "SSH agent (${agent_type}) reachable at ${sock} — ${key_count} key(s)"
    done <<EOF
$(list_ssh_agent_sockets)
EOF

    if [[ "$found" == false ]]; then
        print_info "No SSH agents detected"
    fi
    set_tier security
}

# True for every key type a quantum computer could forge: all of them except
# the hybrid post-quantum type. Unknown types are not judged.
is_classical_key_type() {
    case "$1" in
        ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-*|sk-ssh-ed25519*|sk-ecdsa-sha2*) return 0 ;;
    esac
    return 1
}

# Apply the weak-algorithm hygiene checks to a single public key.
# Arguments: key_type, label, bit_source_file (path to a .pub file used only to
# count RSA bits; may be empty for keys with no file, in which case the bit
# count is reported as unknown).
report_ssh_key_hygiene() {
    local key_type="$1"
    local label="$2"
    local bit_source="$3"
    local bits

    # ed25519 and security-key types stay OK: they are sound against today's
    # attackers, and a hardware-backed key has no post-quantum equivalent yet.
    # They are labelled classical so the inventory shows what is left to move.
    case "$key_type" in
        "$PQ_SIGNATURE_KEY_TYPE")
            print_ok "SSH key $label (${PQ_SIGNATURE_KEYGEN_TYPE}, post-quantum hybrid)"
            ;;
        ssh-ed25519)
            print_ok "SSH key $label (ed25519 — classical, not post-quantum)"
            ;;
        sk-ssh-ed25519@openssh.com|sk-ssh-ed25519*)
            print_ok "SSH key $label (ed25519-sk, hardware-backed — classical, not post-quantum)"
            ;;
        sk-ecdsa-sha2-nistp256@openssh.com|sk-ecdsa-sha2*)
            print_ok "SSH key $label (ecdsa-sk, hardware-backed — classical, not post-quantum)"
            ;;
        ssh-rsa)
            bits=""
            if [[ -n "$bit_source" ]] && [[ -f "$bit_source" ]]; then
                bits="$(ssh-keygen -l -f "$bit_source" 2>/dev/null | awk '{print $1}' || true)"
            fi
            if [[ -n "$bits" ]] && [[ "$bits" -lt 2048 ]] 2>/dev/null; then
                print_warn "SSH key $label (RSA ${bits}-bit — weak, replace it now: $(ssh_key_migration_advice))"
            else
                print_warn "SSH key $label (RSA ${bits:-?}-bit — classical; $(ssh_key_migration_advice))"
            fi
            ;;
        ssh-dss)
            print_warn "SSH key $label (DSA — deprecated; $(ssh_key_migration_advice))"
            ;;
        ecdsa-sha2-*)
            print_warn "SSH key $label (ECDSA — classical; $(ssh_key_migration_advice))"
            ;;
        *)
            print_info "SSH key $label (unknown type: $key_type)"
            ;;
    esac
}

audit_ssh_key_hygiene() {
    print_header "SSH Key Hygiene"
    # Key algorithms are advice: no setting can change a key, so -y cannot fix
    # these and they must never fail the --audit gate.
    set_tier hygiene

    local pub_files=()
    local seen_files=""

    # Collect ~/.ssh/*.pub files
    local f
    for f in "${SSH_DIR}"/*.pub; do
        [[ -f "$f" ]] || continue
        pub_files+=("$f")
        seen_files="${seen_files}|${f}"
    done

    # Also collect keys from IdentityFile directives in ~/.ssh/config and
    # one level of Include-d files
    local identity_path
    while IFS= read -r identity_path; do
        identity_path="$(strip_ssh_value "$identity_path")"
        [[ -z "$identity_path" ]] && continue
        identity_path="${identity_path/#\~/$HOME}"
        local pub_path="${identity_path}.pub"
        if [[ -f "$pub_path" ]]; then
            # Skip if already seen
            case "$seen_files" in
                *"|${pub_path}"*) continue ;;
            esac
            pub_files+=("$pub_path")
            seen_files="${seen_files}|${pub_path}"
        fi
    done <<EOF
$(list_identity_files)
EOF

    # Track key blobs already reported (from disk) so agent keys holding the
    # same public key are deduplicated rather than listed twice.
    local seen_blobs=""
    local reported=false
    local classical_seen=false

    local key_type label blob
    if (( ${#pub_files[@]} > 0 )); then
        for f in "${pub_files[@]}"; do
            key_type="$(awk '{print $1}' "$f" 2>/dev/null || true)"
            blob="$(awk '{print $2}' "$f" 2>/dev/null || true)"
            label="$(basename "$f")"
            report_ssh_key_hygiene "$key_type" "$label" "$f"
            reported=true
            if is_classical_key_type "$key_type"; then
                classical_seen=true
            fi
            if [[ -n "$blob" ]]; then
                seen_blobs="${seen_blobs}|${blob}|"
            fi
        done
    fi

    # Merge agent-held keys, deduplicated against on-disk keys by key blob.
    local agent_type sock keys keyline tmppub
    while IFS=$'\t' read -r agent_type sock; do
        [[ -n "$agent_type" ]] || continue
        keys="$(agent_list_keys "$sock")"
        [[ -n "$keys" ]] || continue
        while IFS= read -r keyline; do
            [[ -n "$keyline" ]] || continue
            key_type="$(printf '%s' "$keyline" | awk '{print $1}')"
            blob="$(printf '%s' "$keyline" | awk '{print $2}')"
            # Dedupe against disk keys (and earlier agent keys) by blob
            if [[ -n "$blob" ]] && [[ "$seen_blobs" == *"|${blob}|"* ]]; then
                continue
            fi
            # Count RSA bits via a throwaway public-key file (read-only).
            tmppub="$(mktemp -t dev-harden-agentkey.XXXXXX)"
            register_temp_path "$tmppub"
            printf '%s\n' "$keyline" > "$tmppub"
            report_ssh_key_hygiene "$key_type" "(agent: ${agent_type})" "$tmppub"
            rm -f "$tmppub"
            reported=true
            if is_classical_key_type "$key_type"; then
                classical_seen=true
            fi
            if [[ -n "$blob" ]]; then
                seen_blobs="${seen_blobs}|${blob}|"
            fi
        done <<INNER_EOF
$keys
INNER_EOF
    done <<EOF
$(list_ssh_agent_sockets)
EOF

    if [[ "$reported" == false ]]; then
        print_info "No SSH public keys found"
    fi
    if [[ "$classical_seen" == true ]]; then
        print_info "Classical keys are not post-quantum. A signature cannot be forged retroactively, unlike recorded traffic that can be decrypted later, so plan this move rather than rush it: a hybrid ${PQ_SIGNATURE_KEYGEN_TYPE} key needs OpenSSH 10.6+ on both ends and a forge that accepts it"
    fi
    set_tier security
}

# True if the file's first line is an OpenSSH or PEM private-key header. This
# identifies private keys by CONTENT, never by filename, so oddly-named keys
# are still caught and pubkeys/configs are never misclassified.
is_private_key_file() {
    local f="$1"
    [[ -f "$f" ]] || return 1
    local first
    first="$(head -1 "$f" 2>/dev/null || true)"
    # One glob covers every PEM/OpenSSH private-key header (OPENSSH/RSA/DSA/EC/
    # ENCRYPTED and the bare PKCS#8 form): "BEGIN " optionally a key-type word,
    # then "PRIVATE KEY-----". Written as a glob (not the literal headers) so it
    # stays a content marker rather than tripping secret scanners.
    case "$first" in
        "-----BEGIN "*"PRIVATE KEY-----")
            return 0 ;;
        *)
            return 1 ;;
    esac
}

# Print the key type of a private key file whose public half can be derived
# without a passphrase (e.g. ssh-ed25519, sk-ssh-ed25519@openssh.com). Prints
# nothing for an encrypted key. Read-only, batch mode (no /dev/tty prompt).
private_key_type() {
    local key="$1" pub
    pub="$(ssh-keygen -y -P "" -f "$key" </dev/null 2>/dev/null || true)"
    printf '%s' "${pub%% *}"
}

# True if a private key file is UNENCRYPTED. We probe with the empty
# passphrase: `ssh-keygen -y -P "" -f <key>` derives the public key and
# succeeds only when no passphrase is needed. Runs in batch mode (no /dev/tty),
# so an encrypted key fails immediately instead of prompting. Read-only.
private_key_is_unencrypted() {
    local key="$1"
    ssh-keygen -y -P "" -f "$key" </dev/null >/dev/null 2>&1
}

# Audit: plaintext (unencrypted) private keys on disk in ~/.ssh.
# Candidates are enumerated by private-key header (never by filename). An
# unencrypted key is a security-tier WARN. An encrypted key whose public half
# is also held by an agent is an INFO (cleanup candidate). Audit-only: never
# modifies or deletes anything.
audit_ssh_private_keys() {
    print_header "On-disk Private Keys"
    set_tier security

    [[ -d "$SSH_DIR" ]] || { print_info "No ~/.ssh directory"; return; }

    # Build the set of public-key blobs held by all reachable agents so we can
    # flag encrypted on-disk keys that already live in an agent.
    local agent_blobs=""
    local agent_type sock keys keyline blob
    while IFS=$'\t' read -r agent_type sock; do
        [[ -n "$agent_type" ]] || continue
        keys="$(agent_list_keys "$sock")"
        [[ -n "$keys" ]] || continue
        while IFS= read -r keyline; do
            [[ -n "$keyline" ]] || continue
            blob="$(printf '%s' "$keyline" | awk '{print $2}')"
            [[ -n "$blob" ]] && agent_blobs="${agent_blobs}|${blob}|"
        done <<INNER_EOF
$keys
INNER_EOF
    done <<EOF
$(list_ssh_agent_sockets)
EOF

    local found=false
    local f label pub_blob
    for f in "${SSH_DIR}"/*; do
        [[ -f "$f" ]] || continue
        is_private_key_file "$f" || continue
        found=true
        label="$(basename "$f")"

        # ssh refuses to USE a key others can read, but the file stays exposed
        # to them (and an encrypted key to offline passphrase guessing). The
        # check reports at hygiene tier, so restore this section's tier after.
        secret_perm_check "$f"
        set_tier security

        # FIDO security-key handles (sk-*) derive with an empty passphrase
        # too, but the file is only a handle: the private key never leaves
        # the hardware token, and a handle cannot be imported into a vault.
        case "$(private_key_type "$f")" in
            sk-*)
                print_ok "Security-key handle ${label} (private key stays on the FIDO token)"
                continue
                ;;
        esac

        if private_key_is_unencrypted "$f"; then
            print_warn "Unencrypted private key on disk: ${f} — import into a vault/agent (1Password, Bitwarden) or add a passphrase, then remove the plaintext key"
            continue
        fi

        # Encrypted key. If its public half is held by an agent, it is a
        # candidate for cleanup once migration is confirmed.
        pub_blob=""
        if [[ -f "${f}.pub" ]]; then
            pub_blob="$(awk '{print $2}' "${f}.pub" 2>/dev/null || true)"
        fi
        if [[ -n "$pub_blob" ]] && [[ "$agent_blobs" == *"|${pub_blob}|"* ]]; then
            print_info "Encrypted private key ${label} is also held by an agent — candidate for cleanup once migration is confirmed"
        else
            print_ok "Private key ${label} is encrypted (passphrase-protected)"
        fi
    done

    if [[ "$found" == false ]]; then
        print_info "No private keys found on disk in ~/.ssh"
    fi
}

# Audit a fileless signing key (inline "ssh-*" value or the public-key material
# behind a "key::" value). Reports OK, then confirms allowed_signers carries the
# same public-key blob so verification will actually match a principal.
audit_inline_signing_key() {
    local key_material="$1"
    local label="$2"

    if ! is_public_key_material "$key_material"; then
        print_warn "user.signingkey = $label but the value is not valid SSH public-key material"
        return
    fi

    local blob
    blob="$(printf '%s' "$key_material" | awk '{print $2}')"

    if [[ -n "$blob" ]] && [[ -f "$ALLOWED_SIGNERS_FILE" ]] && \
       grep -qF "$blob" "$ALLOWED_SIGNERS_FILE" 2>/dev/null; then
        print_ok "user.signingkey = $label — present in allowed_signers"
    else
        print_warn "user.signingkey = $label but its key is not in allowed_signers (verification will show 'No principal matched')"
    fi
}

# Audit a configured user.signingkey of any form: agent literal, inline key,
# or a key file. Every form ends in the same allowed_signers check — a key
# that signs but cannot be verified is a broken control.
audit_configured_signing_key() {
    local signing_key="$1" expanded material
    case "$signing_key" in
        key::*)
            # Agent-backed literal key (Git 2.34+): no file on disk.
            audit_inline_signing_key "${signing_key#key::}" "(agent key)"
            return 0
            ;;
        ssh-*|ecdsa-*|sk-*)
            audit_inline_signing_key "$signing_key" "(inline key)"
            return 0
            ;;
    esac

    expanded="${signing_key/#\~/$HOME}"
    if [[ ! -f "$expanded" ]]; then
        print_warn "user.signingkey = $signing_key (file not found)"
        return 0
    fi
    material="$(signing_key_file_material "$expanded")"
    if [[ -z "$material" ]]; then
        # A private-key path without a .pub beside it: nothing to compare.
        print_ok "user.signingkey = $signing_key"
        return 0
    fi
    audit_inline_signing_key "$material" "$signing_key"
}

audit_signing() {
    print_header "Signing Configuration"

    # Pin the tier explicitly: set_tier is sticky, and a prior section may have
    # left it at hygiene. Without this, the "key:: not in allowed_signers" WARN
    # (via audit_inline_signing_key) could be miscounted as hygiene and let a
    # misconfigured-signing machine pass --audit.
    set_tier security

    audit_git_setting "gpg.format" "ssh"
    # shellcheck disable=SC2088 # Intentional: git config stores literal ~
    audit_git_setting "gpg.ssh.allowedSignersFile" "~/.config/git/allowed_signers"

    # Check signing key. Without one, signing is a recommendation rather than
    # a broken control: -y never invents a key, so its absence is hygiene and
    # must not fail the --audit gate. A key that IS configured but cannot
    # verify, or is not enforced, stays security tier.
    local signing_key
    signing_key="$(git_cfg_get user.signingkey)"
    if [[ -z "$signing_key" ]]; then
        set_tier hygiene
        print_miss "user.signingkey (no signing key configured — run dev-harden.sh interactively to set one up)"
    else
        audit_configured_signing_key "$signing_key"
        audit_fido_signing_program "${signing_key/#\~/$HOME}"
        audit_pq_signing_program "$signing_key"
    fi

    audit_git_setting "commit.gpgsign" "true"
    audit_git_setting "tag.gpgsign" "true"
    audit_git_setting "tag.forceSignAnnotated" "true"

    local revocation
    revocation="$(git_cfg_get gpg.ssh.revocationFile)"
    if [[ -n "$revocation" ]] && [[ ! -f "${revocation/#\~/$HOME}" ]]; then
        print_warn "gpg.ssh.revocationFile = ${revocation} (file not found — git will fail to verify signatures)"
    fi
    set_tier security
}

# ------------------------------------------------------------------------------
# Post-quantum key exchange
# ------------------------------------------------------------------------------

# True for a hybrid post-quantum key exchange name (ML-KEM or sntrup based).
kex_is_pq() {
    [[ "$1" =~ ^(mlkem|sntrup)[0-9] ]]
}

# True when ssh reads its per-user config from $HOME. ssh takes the home
# directory from the account database and ignores $HOME, so the two differ
# under sudo -E, in containers and in test sandboxes. Recent clients print
# their default known_hosts path expanded, which reveals the directory they
# use; a client that prints it unexpanded is treated as "cannot tell".
ssh_reads_home_config() {
    local defaults known_hosts
    defaults="$(ssh -F /dev/null -G "$SSH_PROBE_HOST" </dev/null 2>/dev/null || true)"
    known_hosts="$(ssh_config_option "$defaults" userknownhostsfile)"
    [[ "${known_hosts%% *}" == "${HOME}/.ssh/known_hosts" ]]
}

# Print the effective client configuration ("ssh -G") for a host that only
# global blocks match. When ssh reads its config from $HOME, this is exactly
# what ssh uses: user config, Include-d files and the system-wide config.
# Otherwise ssh would read someone else's file, so the config this script
# manages is named explicitly (which leaves the system-wide one out).
ssh_effective_config() {
    command -v ssh >/dev/null 2>&1 || return 0
    if ssh_reads_home_config; then
        ssh -G "$SSH_PROBE_HOST" </dev/null 2>/dev/null || true
    elif [[ -f "$SSH_CONFIG" ]]; then
        ssh -F "$SSH_CONFIG" -G "$SSH_PROBE_HOST" </dev/null 2>/dev/null || true
    else
        ssh -F /dev/null -G "$SSH_PROBE_HOST" </dev/null 2>/dev/null || true
    fi
}

# Print the value of <option> (lower case, as "ssh -G" prints it) from the
# "ssh -G" output <config>. Empty when absent.
ssh_config_option() {
    local config="$1" option="$2" key value
    while IFS=' ' read -r key value; do
        if [[ "$key" == "$option" ]]; then
            printf '%s' "$value"
            return 0
        fi
    done <<EOF
$config
EOF
    return 0
}

# Classify a comma-separated KexAlgorithms list: pq-only, pq-first (hybrid
# preferred, classical fallback present), classical-first or no-pq.
kex_list_state() {
    local list="$1"
    [[ -n "$list" ]] || return 0
    local names=() name has_pq=false has_classical=false
    IFS=',' read -r -a names <<<"$list"
    for name in "${names[@]}"; do
        if kex_is_pq "$name"; then
            has_pq=true
        else
            has_classical=true
        fi
    done
    if [[ "$has_pq" == false ]]; then
        printf 'no-pq'
    elif [[ "$has_classical" == false ]]; then
        printf 'pq-only'
    elif kex_is_pq "${names[0]}"; then
        printf 'pq-first'
    else
        printf 'classical-first'
    fi
}

# Print the hybrid key exchanges this ssh client supports, one per line, in
# PQ_KEX_PREFERENCE order. Empty for a client without any (before 8.5).
ssh_client_pq_kex() {
    local supported name
    supported="$(ssh -Q kex 2>/dev/null || true)"
    for name in "${PQ_KEX_PREFERENCE[@]}"; do
        case $'\n'"${supported}"$'\n' in
            *$'\n'"${name}"$'\n'*) printf '%s\n' "$name" ;;
        esac
    done
}

# Print the Host/Match patterns of every host-specific block in the ssh
# config whose KexAlgorithms names no hybrid exchange. Lists starting with "+"
# or "-" only adjust the default set and are skipped.
list_classical_kex_hosts() {
    [[ -f "$SSH_CONFIG" ]] || return 0
    awk "${SSH_SCOPE_AWK}"'
        { line = ltrim($0); lower = tolower(line) }
        opens_block(lower) {
            in_global = block_is_global(lower)
            header = line
            if (lower ~ /^host[ \t=]/) sub(/^[^ \t=]+[ \t=]+/, "", header)
            sub(/[ \t]+#.*$/, "", header)
            next
        }
        in_global { next }
        is_directive(lower, "kexalgorithms") {
            val = substr(lower, length("kexalgorithms") + 1)
            sub(/^[ \t=]+/, "", val)
            if (val ~ /^[+-]/) next
            if (val ~ /(mlkem|sntrup)[0-9]/) next
            print header
        }
    ' "$SSH_CONFIG" 2>/dev/null || true
}

# Key exchange is where post-quantum matters today: a recorded session can be
# decrypted once the classical exchange is broken. A setting can fix a client
# that supports a hybrid exchange but does not put it first (security tier,
# and -y applies it). Nothing but an upgrade fixes a client without one, so
# that is hygiene and does not fail the --audit gate.
audit_ssh_kex() {
    local config effective supported state first hosts
    config="$(ssh_effective_config)"
    effective="$(ssh_config_option "$config" kexalgorithms)"
    if [[ -z "$effective" ]]; then
        print_info "SSH: could not read the effective KexAlgorithms (ssh -G gave nothing) — post-quantum key exchange not checked"
        return 0
    fi
    supported="$(ssh_client_pq_kex)"
    first="${effective%%,*}"
    state="$(kex_list_state "$effective")"

    case "$state" in
        pq-only)
            print_ok "SSH: post-quantum key exchange enforced (${first}; no classical fallback)"
            ;;
        pq-first)
            print_ok "SSH: post-quantum key exchange preferred (${first}); classical fallback stays allowed for servers without it"
            ;;
        classical-first)
            set_tier security
            print_warn "SSH: KexAlgorithms prefers classical ${first} over a post-quantum key exchange — a recorded session can be decrypted later (expected: a hybrid exchange first)"
            ;;
        no-pq)
            if [[ -z "$supported" ]]; then
                set_tier hygiene
                print_warn "SSH: OpenSSH ${OPENSSH_VERSION:-(version unknown)} has no post-quantum key exchange — every session can be recorded now and decrypted later; upgrade to OpenSSH 9.0 or newer"
            else
                set_tier security
                print_warn "SSH: no post-quantum key exchange is offered (KexAlgorithms starts with ${first}) — a recorded session can be decrypted later (expected: ${supported%%$'\n'*} first)"
            fi
            ;;
    esac

    set_tier hygiene
    if [[ "$(ssh_config_option "$config" warnweakcrypto)" == "no" ]]; then
        print_warn "SSH: WarnWeakCrypto is switched off for every host — ssh no longer warns when a session falls back to classical key exchange; scope it to the hosts that need it (Match host …)"
    fi
    hosts="$(list_classical_kex_hosts)"
    if [[ -n "$hosts" ]]; then
        print_info "SSH: classical key exchange is pinned for: ${hosts//$'\n'/, } — sessions to these hosts are not post-quantum"
    fi
    set_tier security
}

audit_ssh_directive() {
    local directive="$1"
    local expected="$2"

    # Only values in global scope count: top-level (before any Host/Match
    # block) or inside a "Host *" block. A directive buried in a
    # host-specific block does NOT apply globally.
    local current
    current="$(get_ssh_directive_value "$directive")"

    if [[ -z "$current" ]]; then
        if grep -qi "^[[:space:]]*${directive}[[:space:]=]" "$SSH_CONFIG" 2>/dev/null; then
            print_warn "SSH: $directive set only in host-specific blocks — no global default (expected: $expected)"
        else
            print_miss "SSH: $directive (expected: $expected)"
        fi
    elif [[ "$current" = "$expected" ]]; then
        print_ok "SSH: $directive = $current"
    else
        print_warn "SSH: $directive = $current (expected: $expected)"
    fi
}

# IdentitiesOnly yes is security tier, except when applying it would lock out
# agent-held keys: -y deliberately skips it then, so the audit reports the
# same condition as hygiene with the interactive fix instead of failing.
audit_identities_only() {
    if [[ "$(get_ssh_directive_value "IdentitiesOnly")" != "yes" ]] && identities_only_would_lock_out; then
        set_tier hygiene
        print_warn "SSH: IdentitiesOnly not set — enabling it now would stop your agent-held keys being offered; run dev-harden.sh interactively to write public-key stubs first"
        set_tier security
        return 0
    fi
    audit_ssh_directive "IdentitiesOnly" "yes"
}

# AddKeysToAgent: any bounded value is fine; "yes" keeps file keys in the
# agent until it exits.
audit_add_keys_to_agent() {
    local current recommended
    current="$(get_ssh_directive_value "AddKeysToAgent")"
    recommended="$(recommended_add_keys_to_agent)"
    if [[ -z "$current" ]]; then
        audit_ssh_directive "AddKeysToAgent" "$recommended"
    elif add_keys_value_is_bounded "$current" || [[ "$current" == "$recommended" ]]; then
        print_ok "SSH: AddKeysToAgent = $current"
    else
        print_warn "SSH: AddKeysToAgent = $current holds file keys until the agent exits (expected: $recommended, confirm, or another lifetime)"
    fi
}

audit_ssh_config() {
    print_header "SSH Configuration"

    if [[ ! -f "$SSH_CONFIG" ]]; then
        set_tier security
        print_miss "$SSH_CONFIG does not exist"
        audit_ssh_kex
        return
    fi

    if grep -qiE '^[[:space:]]*include[[:space:]=]' "$SSH_CONFIG" 2>/dev/null; then
        print_info "SSH config uses Include — directives inside included files are not audited or modified (key files in them are scanned)"
    fi

    set_tier security
    audit_ssh_directive "StrictHostKeyChecking" "accept-new"
    set_tier hygiene
    audit_ssh_directive "HashKnownHosts" "yes"
    set_tier security
    audit_identities_only
    set_tier hygiene
    audit_add_keys_to_agent
    audit_ssh_kex

    # Earlier releases pinned PubkeyAcceptedAlgorithms. It only picks the
    # signature algorithms the client uses for its OWN keys — a server cannot
    # downgrade a client holding only ed25519 keys — so it protected nothing
    # and could lock out RSA users. dev-harden no longer manages it.
    local algo_directive
    for algo_directive in PubkeyAcceptedAlgorithms PubkeyAcceptedKeyTypes; do
        if [[ -n "$(get_ssh_directive_value "$algo_directive")" ]]; then
            print_info "SSH: ${algo_directive} is set globally — dev-harden no longer manages it (no downgrade protection for client keys); keep or remove it as you prefer"
        fi
    done

    # ForwardAgent: safe default is unset or "no" globally. "yes" in global
    # scope lets any root user on every host you connect to use your keys for
    # the duration of the session.
    set_tier security
    local fa
    fa="$(get_ssh_directive_value "ForwardAgent")"
    case "$fa" in
        "")
            print_ok "SSH: ForwardAgent unset globally (agent not forwarded by default)"
            ;;
        no|No|NO)
            print_ok "SSH: ForwardAgent = $fa"
            ;;
        yes|Yes|YES)
            print_warn "SSH: ForwardAgent = $fa globally — any root user on a host you connect to can use your keys while connected; scope it per-host and prefer a confirmation-prompting agent (1Password, ssh-add -c)"
            ;;
        *)
            print_warn "SSH: ForwardAgent = $fa (expected: no or unset globally)"
            ;;
    esac

    # Dangling IdentityFile entries: a configured key (any scope, incl. Include'd
    # files) whose file and .pub are both gone. Harmless on its own, but under
    # "IdentitiesOnly yes" ssh fails for those hosts instead of using the agent.
    set_tier hygiene
    local io_set="" df
    io_set="$(get_ssh_directive_value "IdentitiesOnly")"
    while IFS= read -r df; do
        [[ -n "$df" ]] || continue
        if [[ "$io_set" = "yes" ]]; then
            print_warn "SSH: IdentityFile ${df} references a missing key (no file, no .pub) — with IdentitiesOnly yes, ssh will fail for hosts using it; restore its .pub stub (e.g. from your agent) or remove the entry"
        else
            print_warn "SSH: IdentityFile ${df} references a missing key (no file, no .pub) — stale entry; it would break ssh if IdentitiesOnly yes is enabled"
        fi
    done <<EOF
$(list_dangling_identityfiles)
EOF
    set_tier security
}

print_audit_report() {
    print_header "Audit Summary"
    printf '%b  %d OK  /  %d WARN  /  %d MISS%b\n' \
        "$BOLD" "$AUDIT_OK" "$AUDIT_WARN" "$AUDIT_MISS" "$RESET" >&2
    printf '  by tier:  %bsecurity: %d%b  /  hygiene: %d  /  preference: %d\n' \
        "$( (( TIER_SECURITY_ISSUES > 0 )) && printf '%s' "$RED" )" \
        "$TIER_SECURITY_ISSUES" "$RESET" \
        "$TIER_HYGIENE_ISSUES" "$TIER_PREFERENCE_ISSUES" >&2

    if [[ $((AUDIT_WARN + AUDIT_MISS)) -gt 0 ]]; then
        return 2
    fi
    return 0
}

# ------------------------------------------------------------------------------
# Apply functions
# ------------------------------------------------------------------------------

backup_git_config() {
    mkdir -p "$BACKUP_DIR"

    local timestamp
    timestamp="$(date +%Y%m%d-%H%M%S)"
    local backup_file="${BACKUP_DIR}/pre-harden-backup-${timestamp}.txt"

    # The config dump can contain secrets (http.extraHeader auth, tokens in
    # insteadOf URLs) — restrict permissions before writing any content
    touch "$backup_file"
    chmod 600 "$backup_file"

    # Every global file git reads, wherever XDG_CONFIG_HOME or
    # GIT_CONFIG_GLOBAL put it.
    local f
    {
        printf '# dev-harden.sh backup — %s\n' "$timestamp"
        printf '# Global git config snapshot\n\n'
        while IFS= read -r f; do
            [[ -n "$f" ]] || continue
            printf '## %s\n' "$f"
            cat "$f"
            printf '\n'
        done < <(existing_global_gitconfig_files)
        printf '## git config --global --list\n'
        git config --global --list 2>/dev/null || printf '(no global config)\n'
    } > "$backup_file"

    print_info "Config backed up to $backup_file"
}

# Set a single-valued key in the global config. --replace-all collapses a key
# that appears more than once; a plain set aborts on those with exit 5.
git_cfg_set_global() {
    git config --global --replace-all "$1" "$2"
}

# Remove every value of <key> from each global config file that has one.
# `git config --global --unset` exits 5 when the key is absent or repeated.
git_cfg_unset_global() {
    local key="$1" f
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        git config --file "$f" --unset-all "$key" 2>/dev/null || true
    done < <(existing_global_gitconfig_files)
}

# Check if a git config setting needs changing. Returns 0 if it does.
setting_needs_change() {
    local key="$1"
    local value="$2"
    local current
    current="$(git_cfg_get "$key")"
    if [[ "$value" == "true" || "$value" == "false" ]]; then
        current="$(normalize_cfg_value "$current")"
    fi
    ! cfg_value_matches "$current" "$value"
}

# Apply a group of git config settings with a single prompt.
# Arguments: group_name description key1 value1 explanation1 key2 value2 explanation2 ...
apply_setting_group() {
    local group_name="$1"
    local description="$2"
    shift 2

    # Collect pending changes (settings that need updating)
    local pending_keys=()
    local pending_vals=()
    local pending_explanations=()

    while [[ $# -ge 3 ]]; do
        local key="$1" value="$2" explanation="$3"
        shift 3
        if setting_needs_change "$key" "$value"; then
            pending_keys+=("$key")
            pending_vals+=("$value")
            pending_explanations+=("$explanation")
        fi
    done

    local count="${#pending_keys[@]}"

    # Nothing to do
    if [[ "$count" -eq 0 ]]; then
        return 0
    fi

    print_header "$group_name"
    printf '  %s\n\n' "$description" >&2

    # Show what will change
    local i
    for ((i = 0; i < count; i++)); do
        printf '    %-40s %s\n' "${pending_keys[$i]} = ${pending_vals[$i]}" "# ${pending_explanations[$i]}" >&2
    done
    printf '\n' >&2

    if prompt_yn "Apply these ${count} settings?"; then
        for ((i = 0; i < count; i++)); do
            git_cfg_set_global "${pending_keys[$i]}" "${pending_vals[$i]}"
        done
        print_info "Applied ${count} settings"
    fi
}

# core.symlinks=false: offered only while git lacks the CVE-2024-32002 fix,
# interactively, default No. On a patched git it only breaks checkouts that
# rely on symlinks (Nix, devenv, many monorepos), so it is never offered there.
apply_symlinks_mitigation() {
    [[ "$AUTO_YES" = false ]] || return 0
    git_has_security_fix "2024-05" && return 0
    [[ "$(normalize_cfg_value "$(git_cfg_get core.symlinks)")" != "false" ]] || return 0

    printf '\n  git %s predates the CVE-2024-32002 fix (clone-time code execution via\n' "$GIT_VERSION" >&2
    printf '  symlinked submodules). Upgrading git is the real fix; core.symlinks=false\n' >&2
    printf '  is a stopgap that breaks repositories which rely on symlinks.\n\n' >&2
    if prompt_yn "Disable symlinks until git is upgraded?" "n"; then
        git_cfg_set_global core.symlinks false
        print_info "Set core.symlinks = false (remove it after upgrading git)"
    fi
}

# Value pattern (git config --unset-all <key> <value-regex>) matching the
# plaintext credential helpers credential_helper_kind classifies as such.
readonly PLAINTEXT_HELPER_VALUE_RE='^(store( .*)?|.*git-credential-store.*)$'

# Existing global config files, in read order (see global_gitconfig_files).
existing_global_gitconfig_files() {
    local f
    while IFS= read -r f; do
        [[ -f "$f" ]] && printf '%s\n' "$f"
    done < <(global_gitconfig_files)
    return 0
}

# Remove safe.directory = * from every global file. A wildcard in the system
# file needs root, so it is reported with the command instead of edited. The
# effective list is re-read afterwards, so success is only claimed when it
# holds (a wildcard in an include.path file survives and is reported).
apply_safe_directory_fix() {
    has_effective_safe_directory_star || return 0
    prompt_yn "Remove dangerous safe.directory = * (disables ownership checks, CVE-2022-24765)?" || return 0

    local f
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        git config --file "$f" --unset-all safe.directory '^\*$' 2>/dev/null || true
    done < <(existing_global_gitconfig_files)

    local remaining
    remaining="$(effective_safe_directory_star_scopes)"
    if [[ -z "$remaining" ]]; then
        print_info "Removed safe.directory = *"
    elif [[ "$remaining" == *system* ]]; then
        print_warn "safe.directory = * is set in the system gitconfig — remove it as root:"
        printf '    sudo git config --system --unset-all safe.directory '\''^\\*$'\''\n' >&2
    else
        print_warn "safe.directory = * is still effective (set in an included config file) — remove it there"
    fi
}

# Scopes ("system"/"global", one per line) that supply an effective
# safe.directory = * entry.
effective_safe_directory_star_scopes() {
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        [[ "${line#*$'\t'}" == "*" ]] && printf '%s\n' "${line%%$'\t'*}"
    done <<EOF
$(git_cfg_effective_list safe.directory)
EOF
    return 0
}

has_effective_safe_directory_star() {
    [[ -n "$(effective_safe_directory_star_scopes)" ]]
}

# Print "scope<TAB>key" for every plaintext credential helper git would run:
# the main credential.helper list (after reset rules) and URL-scoped entries.
effective_plaintext_helpers() {
    local line scope key_value
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        [[ "$(credential_helper_kind "${line#*$'\t'}")" == "plaintext" ]] || continue
        printf '%s\tcredential.helper\n' "${line%%$'\t'*}"
    done <<EOF
$(git_cfg_effective_list credential.helper)
EOF
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        scope="${line%%$'\t'*}"
        key_value="${line#*$'\t'}"
        [[ "$(credential_helper_kind "${key_value#* }")" == "plaintext" ]] || continue
        printf '%s\t%s\n' "$scope" "${key_value%% *}"
    done <<EOF
$(git_cfg_effective_url_helpers)
EOF
    return 0
}

# True when a keychain, in-memory, forge-CLI or detected helper is effective.
has_effective_safe_helper() {
    local line helper
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        helper="${line#*$'\t'}"
        case "$(credential_helper_kind "$helper")" in
            keychain|memory|cli) return 0 ;;
        esac
        [[ "$helper" == "$DETECTED_CRED_HELPER" ]] && return 0
    done <<EOF
$(git_cfg_effective_list credential.helper)
EOF
    return 1
}

# Put an empty credential.helper entry at the top of the first global file's
# helper list: git's reset rule then discards helpers inherited from the
# system file, while the user's own global helpers keep their order.
prepend_credential_helper_reset() {
    local first values=() value
    first="$(existing_global_gitconfig_files | head -1)"
    if [[ -z "$first" ]]; then
        git config --global --add credential.helper ""
        return 0
    fi
    while IFS= read -r value; do
        values+=("$value")
    done < <(git config --file "$first" --get-all credential.helper 2>/dev/null || true)
    git config --file "$first" --unset-all credential.helper 2>/dev/null || true
    git config --file "$first" --add credential.helper ""
    for value in ${values[@]+"${values[@]}"}; do
        git config --file "$first" --add credential.helper "$value"
    done
}

# Replace plaintext credential helpers. git runs every helper from every
# scope (plus URL-scoped ones), so a `store` anywhere keeps writing plaintext.
# Plaintext values are removed from every global file (other helpers, and
# any empty reset entries the user wrote, keep their order); a system-scope
# store is neutralised with a reset entry; a keychain helper is added when
# none is effective. The result is re-checked rather than assumed.
apply_credential_helper() {
    local plaintext
    plaintext="$(effective_plaintext_helpers)"

    if [[ -z "$plaintext" ]]; then
        has_effective_safe_helper && return 0
        if prompt_yn "Set credential.helper = $DETECTED_CRED_HELPER?"; then
            git config --global --add credential.helper "$DETECTED_CRED_HELPER"
            print_info "Set credential.helper = $DETECTED_CRED_HELPER"
        fi
        return 0
    fi

    prompt_yn "Replace INSECURE plaintext credential.helper=store with $DETECTED_CRED_HELPER?" || return 0

    local f key
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        git config --file "$f" --unset-all credential.helper "$PLAINTEXT_HELPER_VALUE_RE" 2>/dev/null || true
        while IFS= read -r key; do
            [[ -n "$key" ]] || continue
            git config --file "$f" --unset-all "$key" "$PLAINTEXT_HELPER_VALUE_RE" 2>/dev/null || true
        done < <(git config --file "$f" --name-only --get-regexp '^credential\..+\.helper$' 2>/dev/null || true)
    done < <(existing_global_gitconfig_files)

    if effective_plaintext_helpers | grep -q "^system"$'\t'"credential.helper$"; then
        prepend_credential_helper_reset
    fi
    has_effective_safe_helper || git config --global --add credential.helper "$DETECTED_CRED_HELPER"

    local remaining line
    remaining="$(effective_plaintext_helpers)"
    if [[ -z "$remaining" ]]; then
        print_info "Plaintext credential helper removed; credential.helper = $DETECTED_CRED_HELPER"
        return 0
    fi
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        print_warn "$(redact_url_userinfo "${line#*$'\t'}") = store is still effective ($(printf '%s' "${line%%$'\t'*}") scope: the system file or an included file) — remove it there"
    done <<EOF
$remaining
EOF
}

# user.useConfigOnly=true blocks commits without an explicit identity, so it
# is only set once user.name and user.email exist (in any global file or the
# system scope). Interactive runs can supply the missing half; -y never asks.
apply_use_config_only() {
    local has_name has_email
    has_name="$(git_cfg_get user.name)"
    has_email="$(git_cfg_get user.email)"

    if [[ -n "$has_name" && -n "$has_email" ]]; then
        if prompt_yn "Set user.useConfigOnly = true? (block commits without explicit identity)"; then
            git_cfg_set_global user.useConfigOnly true
            print_info "Set user.useConfigOnly = true"
        fi
        return 0
    fi

    print_header "Identity Guard"
    printf '  %buseConfigOnly=true blocks commits without user.name and user.email.%b\n' "$YELLOW" "$RESET" >&2
    printf '  You are missing: %s\n\n' \
        "$( [[ -z "$has_name" ]] && printf 'user.name '; [[ -z "$has_email" ]] && printf 'user.email' )" >&2
    if [[ -z "$has_name" ]]; then
        has_name="$(prompt_line '  Enter your name (or press Enter to skip): ')"
        if [[ -n "$has_name" ]]; then
            git_cfg_set_global user.name "$has_name"
            print_info "Set user.name = $has_name"
        fi
    fi
    if [[ -z "$has_email" ]]; then
        has_email="$(prompt_line '  Enter your email (or press Enter to skip): ')"
        if [[ -n "$has_email" ]]; then
            git_cfg_set_global user.email "$has_email"
            print_info "Set user.email = $has_email"
        fi
    fi
    if [[ -z "$has_name" || -z "$has_email" ]]; then
        print_warn "Skipping user.useConfigOnly — set user.name and user.email first to avoid being locked out"
        return 0
    fi
    git_cfg_set_global user.useConfigOnly true
    print_info "Set user.useConfigOnly = true"
}

apply_git_config() {

    # --- Group 1: Object Integrity ---
    apply_setting_group "Object Integrity" \
        "Validate all transferred git objects to catch corruption or malicious payloads." \
        "transfer.fsckObjects"  "true"       "Verify objects on transfer" \
        "fetch.fsckObjects"     "true"       "Verify objects on fetch" \
        "receive.fsckObjects"   "true"       "Verify objects on receive" \
        "transfer.bundleURI"    "false"      "Disable bundle URI fetching (attack surface)" \
        "fetch.prune"           "true"       "Auto-remove stale remote tracking refs"

    # --- Group 2: Protocol Restrictions ---
    apply_setting_group "Protocol Restrictions" \
        "Default-deny policy: only HTTPS and SSH allowed." \
        "protocol.version"      "2"          "Use wire protocol v2 (faster, smaller surface)" \
        "protocol.allow"        "never"      "Default-deny all protocols" \
        "protocol.https.allow"  "always"     "Allow HTTPS" \
        "protocol.ssh.allow"    "always"     "Allow SSH" \
        "protocol.file.allow"   "user"       "Allow local file protocol (user-initiated only)" \
        "protocol.git.allow"    "never"      "Block unencrypted git:// protocol" \
        "protocol.ext.allow"    "never"      "Block ext:// (arbitrary command execution)"

    # --- Group 3: Filesystem & Repository Safety ---
    # shellcheck disable=SC2088 # Intentional: git config stores literal ~
    local hooks_path_val="~/.config/git/hooks"

    apply_setting_group "Filesystem & Repository Safety" \
        "Prevent path traversal, malicious hooks, and unsafe repo configurations." \
        "core.protectNTFS"      "true"              "Block NTFS 8.3 short-name attacks" \
        "core.protectHFS"       "true"              "Block HFS+ Unicode normalization attacks" \
        "safe.bareRepository"   "explicit"          "Require --git-dir for bare repos" \
        "submodule.recurse"     "false"             "Don't auto-recurse into submodules"

    # core.hooksPath: separate prompt — this overrides ALL per-repo hooks
    if setting_needs_change "core.hooksPath" "$hooks_path_val"; then
        print_header "Global Hooks Path"
        printf '  %bWarning:%b Setting core.hooksPath redirects ALL hook execution to a\n' "$YELLOW" "$RESET" >&2
        printf '  central directory, so per-repo hooks (.git/hooks/) no longer run directly.\n' >&2
        printf '  To keep frameworks like husky, lefthook, and pre-commit working, this\n' >&2
        printf '  script installs dispatch stubs there that forward every hook type to the\n' >&2
        printf '  repository'\''s own hooks (offered in the next step).\n\n' >&2
        printf '    core.hooksPath = %s\n\n' "$hooks_path_val" >&2
        if prompt_yn "Set core.hooksPath? (overrides per-repo hooks)"; then
            git_cfg_set_global core.hooksPath "$hooks_path_val"
            print_info "Set core.hooksPath = $hooks_path_val"
        fi
    fi

    apply_symlinks_mitigation
    apply_safe_directory_fix

    mkdir -p "$HOOKS_DIR"

    # --- Group 4: Pull/Merge & Transport ---
    apply_setting_group "Pull & Transport Security" \
        "Refuse non-fast-forward pulls and force HTTPS." \
        "pull.ff"               "only"       "Reject non-fast-forward pulls" \
        "http.sslVerify"        "true"       "Enforce TLS certificate validation"

    # The url rewrite is multi-valued (several prefixes may map to https://),
    # so the http:// one is ADDED next to whatever is already there.
    if ! https_rewrites_http; then
        if prompt_yn "Rewrite http:// URLs to https:// automatically?"; then
            git config --global --add 'url.https://.insteadOf' 'http://'
            print_info "Set url.\"https://\".insteadOf = http://"
        fi
    fi

    # pull.rebase conflicts with pull.ff=only — offer to unset. Only the
    # global files are editable here; a system-scope value is left to root.
    local pull_rebase
    pull_rebase="$(git_cfg_global_get pull.rebase)"
    if [[ -n "$pull_rebase" ]]; then
        printf '\n  %bpull.rebase = %s conflicts with pull.ff = only%b\n' "$YELLOW" "$pull_rebase" "$RESET" >&2
        printf '  With pull.ff=only, git already refuses non-fast-forward pulls.\n' >&2
        printf '  Having pull.rebase set alongside it causes confusing errors.\n\n' >&2
        if prompt_yn "Unset pull.rebase?"; then
            git_cfg_unset_global pull.rebase
            print_info "Unset pull.rebase"
        fi
    fi

    # --- Group 5: Credential, Identity & Defaults ---
    apply_setting_group "Defaults & Visibility" \
        "Sensible defaults for new repositories and log output." \
        "init.defaultBranch"    "main"       "Default branch name for new repos" \
        "log.showSignature"     "true"       "Show signature status in git log"

    if setting_needs_change "user.useConfigOnly" "true"; then
        apply_use_config_only
    fi

    apply_credential_helper

    # --- Group 6: Forensic Readiness ---
    apply_setting_group "Forensic Readiness" \
        "Extend reflog retention for post-incident investigation. Trade-off: a
  secret committed and then amended or rebased away also stays recoverable
  from the reflog for longer — rotate leaked secrets, and run
  'git reflog expire --expire-unreachable=now --all && git gc --prune=now'
  in that repository after removing one." \
        "gc.reflogExpire"              "180.days"  "Keep reachable reflog 180 days (default: 90)" \
        "gc.reflogExpireUnreachable"   "90.days"   "Keep unreachable reflog 90 days (default: 30)"
}

# --- Global hooks (core.hooksPath) -------------------------------------------
#
# Every hook this script installs shares one trust-gated dispatch function.
# A repository's own hooks run ONLY after the repository opted in through its
# LOCAL config (HOOK_TRUST_KEY), which clone never transfers. Without the gate,
# the stubs would re-enable exactly the planted-hook code execution that
# redirecting core.hooksPath is meant to block.

# Print the shell function every installed hook uses to locate a trusted
# repo-local hook. Data on stdout (hook source text).
hook_dispatch_function() {
    cat << 'DISPATCH_FN_EOF'
# Print the repository's own hook for <name> when it exists, is executable
# and the repository opted in via LOCAL config (never transferred by clone):
#     git config dev-harden.trustLocalHooks true
# Hooks live in the COMMON git dir, shared by all linked worktrees. The path is
# built directly: `git rev-parse --git-path hooks` would resolve back to the
# global hooks directory and recurse.
dispatch_target() {
    local hook_name="$1" common_dir local_hook trusted
    common_dir="$(git rev-parse --git-common-dir 2>/dev/null)" || return 1
    local_hook="${common_dir}/hooks/${hook_name}"
    [[ -x "$local_hook" ]] || return 1
    trusted="$(git config --local --type=bool --get dev-harden.trustLocalHooks 2>/dev/null || true)"
    if [[ "$trusted" != "true" ]]; then
        printf 'dev-harden: skipped untrusted repo-local hook %s\n' "$local_hook" >&2
        printf '  If you trust this repository'\''s hooks: git config dev-harden.trustLocalHooks true\n' >&2
        return 1
    fi
    printf '%s\n' "$local_hook"
}
DISPATCH_FN_EOF
}

# True when <file> is a hook this script installed that predates the trust
# gate (it would forward to repo-local hooks unconditionally, or not at all).
hook_needs_trust_upgrade() {
    local f="$1"
    hook_is_ours "$f" || return 1
    ! grep -qF "$HOOK_TRUST_KEY" "$f" 2>/dev/null
}

# True when <file> is one of our hooks that git would silently skip because
# it is no longer executable. A user-managed hook parked that way is theirs.
stub_lost_executable_bit() {
    local f="$1"
    hook_is_ours "$f" && [[ ! -x "$f" ]]
}

# True when <file> is a hook installed by this script (any release).
hook_is_ours() {
    local f="$1"
    [[ -f "$f" ]] || return 1
    grep -qE "$HOOK_OWNER_ERE" "$f" 2>/dev/null
}

# True when <file> is an old hook of ours that forwards to repo-local hooks
# WITHOUT the trust gate (the planted-hook execution path).
hook_dispatches_untrusted() {
    local f="$1"
    hook_needs_trust_upgrade "$f" || return 1
    grep -q 'local_hook' "$f" 2>/dev/null
}

# Write the combined gitleaks + trust-gated dispatch pre-commit hook.
write_precommit_hook() {
    local hook_path="$1"
    mkdir -p "$HOOKS_DIR"
    {
        cat << 'HOOK_EOF'
#!/usr/bin/env bash
# Installed by dev-harden.sh — global pre-commit: secret scan + dispatch.
# Runs gitleaks on the staged diff, then dispatches to the repository's own
# pre-commit hook when the repository trusts its hooks (see dispatch_target).
# To bypass the secret scan for a single commit: SKIP_GITLEAKS=1 git commit
set -o errexit
set -o nounset
set -o pipefail

if [[ "${SKIP_GITLEAKS:-0}" = "1" ]]; then
    :
elif command -v gitleaks >/dev/null 2>&1; then
    gitleaks protect --staged --redact --verbose
else
    printf 'dev-harden pre-commit: gitleaks not installed — secret scan SKIPPED\n' >&2
    printf '  Install it: brew install gitleaks (macOS) or https://github.com/gitleaks/gitleaks\n' >&2
fi

HOOK_EOF
        hook_dispatch_function
        cat << 'HOOK_EOF'

local_hook="$(dispatch_target pre-commit)" || exit 0
exec "$local_hook" "$@"
HOOK_EOF
    } > "$hook_path"
    chmod +x "$hook_path"
    print_info "Installed gitleaks + dispatch pre-commit hook at $hook_path"
}

# Write the combined gitleaks + trust-gated dispatch pre-push hook. pre-commit
# is skipped by --no-verify, IDE commits, amends and rebases; scanning the
# commits actually being pushed is the last client-side gate before a secret
# leaves the machine.
write_prepush_hook() {
    local hook_path="$1"
    mkdir -p "$HOOKS_DIR"
    {
        cat << 'HOOK_EOF'
#!/usr/bin/env bash
# Installed by dev-harden.sh — global pre-push: secret scan + dispatch.
# Runs gitleaks over every commit being pushed (not just the last staged
# diff), then dispatches to the repository's own pre-push hook when the
# repository trusts its hooks (see dispatch_target).
# To bypass the secret scan for a single push: SKIP_GITLEAKS=1 git push
set -o nounset
set -o pipefail

# git feeds "<local ref> <local sha> <remote ref> <remote sha>" lines on
# stdin. Buffer them: both the scan and the repo-local hook need them.
push_updates="$(cat)"

# $1 is the remote's name, or its URL when pushing to a bare URL.
push_remote="${1:-}"

# Print the rev-list arguments naming commits the TARGET remote lacks, for a
# push that creates a ref (or updates one whose tip was never fetched). Only
# this remote's tracking refs are excluded: a commit already pushed to some
# other remote (a private fork) is still new to this one and must be scanned.
# A bare URL has no tracking refs, so every reachable commit is scanned.
unpushed_range() {
    local local_sha="$1"
    if [[ -n "$push_remote" ]] && git config --get "remote.${push_remote}.url" >/dev/null 2>&1; then
        printf '%s --not --remotes=%s' "$local_sha" "$push_remote"
        return 0
    fi
    printf '%s' "$local_sha"
}

gitleaks_scan_range() {
    local range="$1"
    if gitleaks git --help >/dev/null 2>&1; then
        gitleaks git --log-opts="$range" --redact --verbose
    else
        gitleaks detect --source . --log-opts="$range" --redact --verbose
    fi
}

scan_pushed_commits() {
    local _local_ref local_sha remote_ref remote_sha range
    while read -r _local_ref local_sha remote_ref remote_sha; do
        [[ -n "${local_sha:-}" ]] || continue
        # All-zero local sha = branch deletion: nothing is uploaded.
        [[ "$local_sha" =~ ^0+$ ]] && continue
        if [[ "$remote_sha" =~ ^0+$ ]] || \
           ! git cat-file -e "${remote_sha}^{commit}" 2>/dev/null; then
            # New branch, or a remote tip we have not fetched: scan every
            # commit the target remote is not known to have.
            range="$(unpushed_range "$local_sha")"
        else
            range="${remote_sha}..${local_sha}"
        fi
        if ! gitleaks_scan_range "$range"; then
            printf 'dev-harden pre-push: gitleaks flagged commits bound for %s — push blocked\n' "$remote_ref" >&2
            printf '  Remove the secret from those commits and rotate it, or bypass once: SKIP_GITLEAKS=1 git push\n' >&2
            return 1
        fi
    done << UPDATES_EOF
$push_updates
UPDATES_EOF
}

if [[ "${SKIP_GITLEAKS:-0}" = "1" ]]; then
    :
elif command -v gitleaks >/dev/null 2>&1; then
    scan_pushed_commits || exit 1
else
    printf 'dev-harden pre-push: gitleaks not installed — secret scan SKIPPED\n' >&2
    printf '  Install it: brew install gitleaks (macOS) or https://github.com/gitleaks/gitleaks\n' >&2
fi

HOOK_EOF
        hook_dispatch_function
        cat << 'HOOK_EOF'

local_hook="$(dispatch_target pre-push)" || exit 0
if [[ -z "$push_updates" ]]; then
    exec "$local_hook" "$@" < /dev/null
fi
exec "$local_hook" "$@" << UPDATES_EOF
$push_updates
UPDATES_EOF
HOOK_EOF
    } > "$hook_path"
    chmod +x "$hook_path"
    print_info "Installed gitleaks + dispatch pre-push hook at $hook_path"
}

# Write one trust-gated dispatch stub (any hook type without a secret scan).
write_dispatch_stub() {
    local hook_path="$1"
    {
        cat << 'DISPATCH_EOF'
#!/usr/bin/env bash
# Installed by dev-harden.sh — dispatch stub.
# core.hooksPath redirects all hooks to this directory; this stub forwards to
# the repository's own hook when the repository trusts its hooks.
set -o nounset

DISPATCH_EOF
        hook_dispatch_function
        cat << 'DISPATCH_EOF'

local_hook="$(dispatch_target "$(basename "$0")")" || exit 0
exec "$local_hook" "$@"
DISPATCH_EOF
    } > "$hook_path"
    chmod +x "$hook_path"
}

# Print the gitleaks install hint shown when a scanning hook is offered.
gitleaks_install_hint() {
    print_warn "gitleaks not found — install it for secret scanning in git hooks:"
    printf '    macOS:  brew install gitleaks\n' >&2
    printf '    Linux:  apt install gitleaks / dnf install gitleaks (or download from GitHub releases)\n' >&2
}

# Offer to install or upgrade one of our scanning hooks (pre-commit/pre-push).
# Arguments: hook name, writer function, one-line purpose for the prompt.
apply_scanning_hook() {
    local name="$1" writer="$2" purpose="$3"
    local hook_path="${HOOKS_DIR}/${name}"

    if [[ -f "$hook_path" ]]; then
        if hook_needs_trust_upgrade "$hook_path"; then
            if prompt_yn "Upgrade the dev-harden ${name} hook (${purpose}, trust-gated repo-local dispatch)?"; then
                "$writer" "$hook_path"
            fi
            return 0
        fi
        hook_is_ours "$hook_path" || \
            print_info "Existing ${name} hook found — not overwriting (user-managed)"
        return 0
    fi

    command -v gitleaks >/dev/null 2>&1 || gitleaks_install_hint

    if prompt_yn "Install gitleaks ${name} hook at ${hook_path} (${purpose})?"; then
        "$writer" "$hook_path"
    fi
}

apply_precommit_hook() {
    print_header "Pre-commit Hook (gitleaks)"
    apply_scanning_hook pre-commit write_precommit_hook "scans the staged diff"
}

apply_prepush_hook() {
    print_header "Pre-push Hook (gitleaks)"
    apply_scanning_hook pre-push write_prepush_hook "scans every commit being pushed"
}

# Install trust-gated dispatch stubs for every other client-side hook type so
# redirecting core.hooksPath does not silently disable repo-local hooks in
# repositories that opt in. Also upgrades our own pre-trust-gate stubs, which
# forwarded to ANY repo-local hook (the planted-hook execution path).
apply_dispatch_hooks() {
    # Only relevant when hooks are globally redirected to our directory
    local hooks_path_cfg
    hooks_path_cfg="$(git_cfg_get core.hooksPath)"
    local expanded_cfg="${hooks_path_cfg/#\~/$HOME}"
    if [[ "$expanded_cfg" != "$HOOKS_DIR" ]]; then
        return 0
    fi

    local pending=() name f
    for name in "${DISPATCH_HOOK_NAMES[@]}"; do
        f="${HOOKS_DIR}/${name}"
        if [[ ! -f "$f" ]] || hook_needs_trust_upgrade "$f" || stub_lost_executable_bit "$f"; then
            pending+=("$name")
        fi
    done

    if [[ ${#pending[@]} -eq 0 ]]; then
        return 0
    fi

    print_header "Repo-local Hook Dispatch"
    printf '  core.hooksPath redirects ALL hooks to %s.\n' "$HOOKS_DIR" >&2
    printf '  Dispatch stubs forward each hook type to the repository'\''s own hooks\n' >&2
    printf '  (lefthook, pre-commit framework) ONLY in repositories you trust:\n' >&2
    printf '      git config %s true      # run inside the repository\n' "$HOOK_TRUST_KEY" >&2
    printf '  Untrusted repositories never run their own hooks, so a hook planted in a\n' >&2
    printf '  git dir stays inert. Stubs to install or upgrade: %d\n\n' "${#pending[@]}" >&2

    if ! prompt_yn "Install trust-gated dispatch stubs for ${#pending[@]} hook type(s)?"; then
        print_warn "Without dispatch stubs, repo-local hooks will NOT run while core.hooksPath is set"
        return 0
    fi

    mkdir -p "$HOOKS_DIR"
    for name in "${pending[@]}"; do
        write_dispatch_stub "${HOOKS_DIR}/${name}"
    done
    print_info "Installed ${#pending[@]} trust-gated dispatch stub(s) in $HOOKS_DIR"
}

# Print the secret-pattern block of the global gitignore (data, stdout). It
# is written into a new file and appended to an existing one that lacks it.
gitignore_secret_block() {
    cat << 'GITIGNORE_EOF'
# === Security: secrets & credentials (dev-harden.sh) ===
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
*.jks
credentials.json
service-account*.json
.git-credentials
.netrc
.npmrc
.pypirc

# === Security: Terraform state (contains secrets) ===
*.tfstate
*.tfstate.backup
GITIGNORE_EOF
}

# Print the OS/IDE convenience block, only used for a freshly created file.
gitignore_artifact_block() {
    cat << 'GITIGNORE_EOF'

# === OS artifacts ===
.DS_Store
Thumbs.db
Desktop.ini

# === IDE artifacts ===
.idea/
.vscode/
*.swp
*.swo
*~
GITIGNORE_EOF
}

# Make sure the global gitignore git reads carries the secret patterns. An
# existing file is only ever APPENDED to — it is the user's, and may sit at
# git's default location with core.excludesFile unset.
apply_global_gitignore() {
    print_header "Global Gitignore"

    local configured path
    configured="$(git_cfg_get core.excludesFile)"
    path="$(global_gitignore_path)"

    if [[ -f "$path" ]]; then
        if gitignore_has_secret_patterns "$path"; then
            print_info "Global gitignore ${path} already has the secret patterns"
            return 0
        fi
        if [[ ! -w "$path" ]]; then
            print_warn "Global gitignore ${path} lacks secret patterns (.env, *.pem, *.key) and is not writable — add them where it is managed"
            return 0
        fi
        if prompt_yn "Append secret patterns to your existing global gitignore at ${path}?"; then
            { printf '\n'; gitignore_secret_block; } >> "$path"
            print_info "Appended secret patterns to ${path}"
        fi
        return 0
    fi

    prompt_yn "Create global gitignore with security patterns at ${path}?" || return 0
    if ! mkdir -p "$(dirname "$path")" 2>/dev/null; then
        print_warn "Cannot create $(dirname "$path") for the global gitignore — fix core.excludesFile (${configured})"
        return 0
    fi
    { gitignore_secret_block; gitignore_artifact_block; } > "$path"
    print_info "Created ${path}"

    # Unset is fine when the file sits at git's default location; pin the key
    # only for the classic path, in the literal ~ form git expands itself.
    if [[ -z "$configured" ]] && [[ "$path" == "$GLOBAL_GITIGNORE" ]]; then
        # shellcheck disable=SC2088 # Intentional: git config stores literal ~
        git_cfg_set_global core.excludesFile "~/.config/git/ignore"
        print_info "Set core.excludesFile = ~/.config/git/ignore"
    fi
}

apply_signing_config() {
    print_header "Signing Configuration"

    # Always safe to set format and allowed signers
    if setting_needs_change "gpg.format" "ssh"; then
        git_cfg_set_global gpg.format ssh
        print_info "Set gpg.format = ssh"
    fi
    # shellcheck disable=SC2088 # Intentional: git config stores literal ~
    local signers_path="~/.config/git/allowed_signers"
    if setting_needs_change "gpg.ssh.allowedSignersFile" "$signers_path"; then
        git_cfg_set_global gpg.ssh.allowedSignersFile "$signers_path"
        print_info "Set gpg.ssh.allowedSignersFile = $signers_path"
    fi

    # Detect existing signing key
    detect_existing_keys

    if [[ "$AUTO_YES" = true ]]; then
        # In -y mode: only enable signing if key exists
        if [[ "$SIGNING_KEY_FOUND" = true ]] && [[ -n "$SIGNING_PUB_PATH" ]] && [[ -f "$SIGNING_PUB_PATH" ]]; then
            enable_signing "$SIGNING_PUB_PATH"
        else
            # No file-based key. If EXACTLY ONE modern key is loaded in an
            # agent, adopt it (mirrors the file-based "found existing key"
            # auto-pick); otherwise stay passive. The smoke test is always
            # skipped in -y mode, so no agent approval prompt can block.
            local agent_keys agent_key_count
            agent_keys="$(list_modern_agent_keys)"
            agent_key_count="$(printf '%s' "$agent_keys" | grep -c . || true)"
            if [[ -n "$agent_keys" ]] && [[ "$agent_key_count" -eq 1 ]]; then
                enable_signing_agent_key "$agent_keys"
            else
                print_info "No SSH signing key found. Skipping commit.gpgsign and tag.gpgsign."
                print_info "Run dev-harden.sh interactively (without -y) to set up signing."
            fi
        fi
    else
        # Interactive mode: run the wizard
        signing_wizard
    fi
}

detect_existing_keys() {
    SIGNING_KEY_FOUND=false

    SIGNING_PUB_PATH=""

    # Check if a signing key is already configured
    local configured_key
    configured_key="$(git_cfg_get user.signingkey)"
    if [[ -n "$configured_key" ]]; then
        local expanded_key
        expanded_key="${configured_key/#\~/$HOME}"
        # git accepts a PRIVATE key path in user.signingkey — never treat one
        # as the public key (it would end up cat'ed into allowed_signers)
        if is_public_key_file "$expanded_key"; then
            SIGNING_KEY_FOUND=true
            SIGNING_PUB_PATH="$expanded_key"
            return
        fi
        if [[ -f "$expanded_key" ]] && is_public_key_file "${expanded_key}.pub"; then
            print_warn "user.signingkey points to a private key — using ${expanded_key}.pub instead"
            SIGNING_KEY_FOUND=true
            SIGNING_PUB_PATH="${expanded_key}.pub"
            return
        fi
        if [[ -f "$expanded_key" ]]; then
            print_warn "user.signingkey = $configured_key is not a public key file — ignoring it"
        fi
    fi

    # Check common key locations: dedicated signing keys first (hardware-backed,
    # then hybrid post-quantum, then ed25519), then general-purpose keys. A
    # general-purpose hybrid key comes last: forges may not accept it yet, so
    # it is only picked when nothing classical exists.
    local priv_path pub_path
    for key_type in id_ed25519_sk_signing id_ecdsa_sk_signing id_mldsa44_ed25519_signing id_ed25519_signing id_ed25519_sk id_ed25519 id_mldsa44_ed25519; do
        priv_path="${SSH_DIR}/${key_type}"
        pub_path="${priv_path}.pub"
        if [[ -f "$pub_path" ]]; then
            SIGNING_KEY_FOUND=true

            SIGNING_PUB_PATH="$pub_path"
            return
        fi
    done

    # Check IdentityFile directives in ~/.ssh/config (and one level of
    # Include-d files) for custom-named keys
    local identity_path
    while IFS= read -r identity_path; do
        # Strip inline comments and quotes
        identity_path="$(strip_ssh_value "$identity_path")"
        [[ -z "$identity_path" ]] && continue
        # Expand tilde safely
        identity_path="${identity_path/#\~/$HOME}"

        pub_path="${identity_path}.pub"
        if [[ -f "$pub_path" ]]; then
            # Only use ed25519, ed25519-sk, ecdsa-sk or hybrid post-quantum
            # keys for signing
            local key_type_str
            key_type_str="$(head -1 "$pub_path" 2>/dev/null || true)"
            case "$key_type_str" in
                ssh-ed25519*|sk-ssh-ed25519*|sk-ecdsa-sha2*|ssh-mldsa44-ed25519\ *)
                    SIGNING_KEY_FOUND=true

                    SIGNING_PUB_PATH="$pub_path"
                    return
                    ;;
            esac
        fi
    done <<EOF
$(list_identity_files)
EOF
}

detect_fido2_hardware() {
    # Check via ykman (cross-platform)
    if [[ "$HAS_YKMAN" = true ]]; then
        if ykman info >/dev/null 2>&1; then
            return 0
        fi
    fi
    # Check via fido2-token (Linux)
    if [[ "$HAS_FIDO2_TOKEN" = true ]]; then
        if fido2-token -L 2>/dev/null | grep -q .; then
            return 0
        fi
    fi
    # macOS: check IOKit USB registry for FIDO devices (works without ykman)
    if [[ "$PLATFORM" = "macos" ]]; then
        if ioreg -p IOUSB -l 2>/dev/null | grep -qi "fido\|yubikey\|security key\|titan"; then
            return 0
        fi
    fi
    # Linux: check hidraw report descriptors for the FIDO HID usage page (0xF1D0).
    # Bytes 06 d0 f1 at the start of the descriptor = HID usage page 0xF1D0.
    # This works for any FIDO key vendor (Yubico, SoloKeys, Google Titan, etc.).
    if [[ "$PLATFORM" = "linux" ]]; then
        local rdesc
        for rdesc in /sys/class/hidraw/hidraw*/device/report_descriptor; do
            [[ -f "$rdesc" ]] || continue
            if od -A n -t x1 -N 3 "$rdesc" 2>/dev/null | grep -qi '06 d0 f1'; then
                return 0
            fi
        done
    fi
    return 1
}

# Return the agent socket that currently holds a given public-key BLOB (field 2
# of an ssh public key), or empty. Read-only probe of each detected agent.
# git signs commits with the agent at SSH_AUTH_SOCK, so callers use this to tell
# whether a chosen signing key is reachable for actual signing.
agent_socket_for_blob() {
    local target="$1"
    [[ -n "$target" ]] || return 0
    local agent_type sock
    while IFS=$'\t' read -r agent_type sock; do
        [[ -n "$sock" ]] || continue
        if agent_list_keys "$sock" | awk '{print $2}' | grep -qxF -- "$target"; then
            printf '%s' "$sock"
            return 0
        fi
    done <<EOF
$(list_ssh_agent_sockets)
EOF
}

# Emit every selectable signing-key candidate, one per line, TAB-separated as
#   <kind>\t<sk>\t<value>\t<label>\t<sock>
# kind = agent|disk; sk = 1 for a hardware-backed (sk-*) key else 0; value is
# the agent public-key line (kind=agent) or the .pub file path (kind=disk);
# label is a human display string; sock is the agent socket holding the key
# (kind=agent) or empty (kind=disk). git signs with the agent at SSH_AUTH_SOCK,
# so the holding socket is carried through to warn/verify against the RIGHT
# agent. Hardware-backed (sk) keys are listed FIRST, then hybrid post-quantum
# keys, then the remaining software keys. Modern algorithms only. A
# disk key whose blob already lives in an agent is omitted (prefer the agent).
list_signing_candidates() {
    local agent_blobs
    agent_blobs="$(list_agent_pub_blobs)"

    local sk_out="" pq_out="" other_out=""
    local keytype label rec blob

    # Agent-held keys — iterate sockets directly so each key carries the socket
    # that holds it (dedup by blob across agents; first agent wins).
    local agent_type sock key seen_blobs=""
    while IFS=$'\t' read -r agent_type sock; do
        [[ -n "$sock" ]] || continue
        while IFS= read -r key; do
            [[ -n "$key" ]] || continue
            is_signing_key_type "${key%% *}" || continue
            blob="$(printf '%s' "$key" | awk '{print $2}')"
            [[ -n "$blob" ]] || continue
            case "$seen_blobs" in *"|${blob}|"*) continue ;; esac
            seen_blobs="${seen_blobs}|${blob}|"
            keytype="$(printf '%s' "$key" | awk '{print $1}')"
            label="[agent:${agent_type}] $(agent_key_label "$key")"
            case "$keytype" in
                sk-*) printf -v rec '%s\t%s\t%s\t%s\t%s\n' agent 1 "$key" "$label" "$sock"; sk_out="${sk_out}${rec}" ;;
                "$PQ_SIGNATURE_KEY_TYPE")
                      printf -v rec '%s\t%s\t%s\t%s\t%s\n' agent 0 "$key" "$label" "$sock"; pq_out="${pq_out}${rec}" ;;
                *)    printf -v rec '%s\t%s\t%s\t%s\t%s\n' agent 0 "$key" "$label" "$sock"; other_out="${other_out}${rec}" ;;
            esac
        done <<INNER_EOF
$(agent_list_keys "$sock")
INNER_EOF
    done <<OUTER_EOF
$(list_ssh_agent_sockets)
OUTER_EOF

    # Candidate on-disk .pub paths: ~/.ssh/*.pub plus IdentityFile-referenced.
    local pubpaths="" f ip
    for f in "${SSH_DIR}"/*.pub; do
        [[ -f "$f" ]] && pubpaths="${pubpaths}${f}"$'\n'
    done
    while IFS= read -r ip; do
        ip="$(strip_ssh_value "$ip")"
        [[ -n "$ip" ]] || continue
        ip="${ip/#\~/$HOME}"
        [[ -f "${ip}.pub" ]] && pubpaths="${pubpaths}${ip}.pub"$'\n'
    done <<EOF
$(list_identity_files)
EOF

    local seen_paths="" path comment base
    while IFS= read -r path; do
        [[ -n "$path" ]] || continue
        case "$seen_paths" in *"|${path}|"*) continue ;; esac
        seen_paths="${seen_paths}|${path}|"
        is_public_key_file "$path" || continue
        keytype="$(awk 'NR==1{print $1}' "$path" 2>/dev/null || true)"
        is_signing_key_type "$keytype" || continue
        blob="$(awk 'NR==1{print $2}' "$path" 2>/dev/null || true)"
        if [[ -n "$blob" ]]; then
            case "$agent_blobs" in *"$blob"*) continue ;; esac
        fi
        base="$(basename -- "$path")"
        comment="$(awk 'NR==1{$1="";$2="";sub(/^[ \t]+/,"");print}' "$path" 2>/dev/null || true)"
        label="[disk] ${keytype} ${base}"
        [[ -n "$comment" ]] && label="${label} (${comment})"
        case "$keytype" in
            sk-*) printf -v rec '%s\t%s\t%s\t%s\t%s\n' disk 1 "$path" "$label" ""; sk_out="${sk_out}${rec}" ;;
            "$PQ_SIGNATURE_KEY_TYPE")
                  printf -v rec '%s\t%s\t%s\t%s\t%s\n' disk 0 "$path" "$label" ""; pq_out="${pq_out}${rec}" ;;
            *)    printf -v rec '%s\t%s\t%s\t%s\t%s\n' disk 0 "$path" "$label" ""; other_out="${other_out}${rec}" ;;
        esac
    done <<EOF
$pubpaths
EOF

    printf '%s%s%s' "$sk_out" "$pq_out" "$other_out"
}

# Print the generate/skip choices of the signing wizard. <any_sk> is true when
# a hardware-backed key already exists. A hardware-backed key stays the
# recommendation: key theft is the realistic threat to a signing key today,
# and no security key can hold a post-quantum SSH key yet. The hybrid type is
# offered, not recommended, while forges and vault agents catch up. Keep the
# literal "Signing key options:" header — interactive tests anchor on it.
print_signing_generation_options() {
    local any_sk="$1"
    printf '\n  Signing key options:\n' >&2
    printf '    g) Generate a new ed25519 SSH key (software)\n' >&2
    if ssh_supports_pq_signatures; then
        printf '    p) Generate a post-quantum hybrid (%s) SSH key (software) — your forge and SSH agent may not accept it yet\n' "$PQ_SIGNATURE_KEYGEN_TYPE" >&2
    fi
    if [[ "$any_sk" = true ]]; then
        printf '    h) Generate a hardware-backed (-sk) SSH key (FIDO2/security key)\n' >&2
    else
        printf '    h) Generate a hardware-backed (-sk) SSH key (FIDO2/security key) — recommended; none found\n' >&2
    fi
    printf '    s) Skip signing setup (e.g. in an agent container where humans sign at PR merge)\n' >&2
}

signing_wizard() {
    print_header "SSH Signing Setup Wizard"

    printf '\n  %bPrivacy note:%b Your signing key is public — it appears in every signed\n' "$YELLOW" "$RESET" >&2
    printf '  commit and on your GitHub/GitLab profile. Using the same key across\n' >&2
    printf '  personal and work accounts links those identities (OSINT risk). If\n' >&2
    printf '  identity separation matters, generate a dedicated key per context and\n' >&2
    printf '  use git'\''s includeIf to configure per-org signing keys.\n' >&2

    # Build a unified, selectable list of existing keys (agent + disk), sk first.
    local kinds=() sks=() values=() labels=() socks=()
    local kind sk value label sock
    while IFS=$'\t' read -r kind sk value label sock; do
        [[ -n "$kind" ]] || continue
        kinds+=("$kind"); sks+=("$sk"); values+=("$value"); labels+=("$label"); socks+=("$sock")
    done <<EOF
$(list_signing_candidates)
EOF

    local n=${#kinds[@]} any_sk=false i
    for (( i = 0; i < n; i++ )); do
        [[ "${sks[$i]}" = 1 ]] && { any_sk=true; break; }
    done

    if (( n > 0 )); then
        printf '\n  Available signing keys (hardware-backed shown first):\n' >&2
        for (( i = 0; i < n; i++ )); do
            printf '    %d) %s\n' "$(( i + 1 ))" "${labels[$i]}" >&2
        done
    else
        printf '\n  No existing SSH keys found in your agents or on disk.\n' >&2
    fi

    print_signing_generation_options "$any_sk"

    local choice prompt letters="g/h/s"
    if ssh_supports_pq_signatures; then
        letters="g/p/h/s"
    fi
    if (( n > 0 )); then
        prompt="Choose a key [1-${n}] or [${letters}]: "
    else
        prompt="Choose [${letters}]: "
    fi
    printf '\n  %s' "$prompt" >&2
    read -r choice </dev/tty || choice="s"

    case "$choice" in
        g|G) SIGNING_KEY_FOUND=false; generate_ssh_key ;;
        p|P)
            if ! ssh_supports_pq_signatures; then
                print_info "This OpenSSH client cannot generate a ${PQ_SIGNATURE_KEYGEN_TYPE} key (needs 10.6+) — skipping signing setup."
                return
            fi
            SIGNING_KEY_FOUND=false
            generate_ssh_key "$PQ_SIGNATURE_KEYGEN_TYPE"
            ;;
        h|H) SIGNING_KEY_FOUND=false; generate_fido2_key ;;
        s|S|"") print_info "Skipping signing setup."; return ;;
        *)
            if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= n )); then
                i=$(( choice - 1 ))
                if [[ "${kinds[$i]}" = agent ]]; then
                    enable_signing_agent_key "${values[$i]}" "${socks[$i]}"
                else
                    enable_signing "${values[$i]}"
                fi
                return
            fi
            print_info "No valid choice — skipping signing setup."
            return
            ;;
    esac

    # Generation paths set SIGNING_KEY_FOUND/SIGNING_PUB_PATH on success.
    if [[ "$SIGNING_KEY_FOUND" = true ]]; then
        if prompt_yn "Enable commit and tag signing with this key?"; then
            enable_signing "$SIGNING_PUB_PATH"
        fi
    fi
}

# Render a human-readable label for an agent public-key line: "<keytype>
# <comment> (<fingerprint-prefix>)". Falls back gracefully when no comment.
agent_key_label() {
    local key="$1"
    local keytype comment
    keytype="$(printf '%s' "$key" | awk '{print $1}')"
    comment="$(printf '%s' "$key" | awk '{$1=""; $2=""; sub(/^[ \t]+/, ""); print}')"
    if [[ -n "$comment" ]]; then
        printf '%s %s' "$keytype" "$comment"
    else
        printf '%s (no comment)' "$keytype"
    fi
}

# Print the base64 key blobs (field 2) of every public key held by all
# reachable agents, one per line (data, stdout). Read-only probe. Used by the
# migration assistant to tell whether an on-disk key already lives in an agent.
list_agent_pub_blobs() {
    local agent_type sock keys keyline blob
    while IFS=$'\t' read -r agent_type sock; do
        [[ -n "$agent_type" ]] || continue
        keys="$(agent_list_keys "$sock")"
        [[ -n "$keys" ]] || continue
        while IFS= read -r keyline; do
            [[ -n "$keyline" ]] || continue
            blob="$(printf '%s' "$keyline" | awk '{print $2}')"
            [[ -n "$blob" ]] && printf '%s\n' "$blob"
        done <<INNER_EOF
$keys
INNER_EOF
    done <<EOF
$(list_ssh_agent_sockets)
EOF
}

# Derive the public-key blob (field 2) for an on-disk private key. Prefers a
# sibling .pub file; falls back to deriving the public half with
# `ssh-keygen -y` in batch mode (works only for an unencrypted key — an
# encrypted one fails silently and yields an empty blob without prompting).
# Read-only. Emits nothing when the blob cannot be determined.
private_key_pub_blob() {
    local key="$1"
    local blob=""
    if [[ -f "${key}.pub" ]]; then
        blob="$(awk 'NR==1{print $2}' "${key}.pub" 2>/dev/null || true)"
    fi
    if [[ -z "$blob" ]]; then
        blob="$(ssh-keygen -y -P "" -f "$key" </dev/null 2>/dev/null | awk 'NR==1{print $2}' || true)"
    fi
    [[ -n "$blob" ]] && printf '%s' "$blob"
}

# Print vault-import instructions for the detected agent type(s). PRINT ONLY:
# never invokes op/bw/bws — their CLIs change and require auth sessions. The
# agent type comes from list_ssh_agent_sockets (1password, bitwarden, …); when
# no vault agent is detected, generic guidance for both is printed.
print_vault_import_instructions() {
    local key="$1"
    local saw_vault=false
    local agent_type sock
    while IFS=$'\t' read -r agent_type sock; do
        [[ -n "$agent_type" ]] || continue
        case "$agent_type" in
            1password)
                saw_vault=true
                printf '\n  %b1Password%b — import %s:\n' "$BOLD" "$RESET" "$key" >&2
                printf '    1. Open the 1Password app → Watchtower →\n' >&2
                printf '         "Developer credentials on disk" and import the keys it lists there.\n' >&2
                printf '    2. Select %s (the private key file).\n' "$key" >&2
                printf '    3. Settings → Developer → enable "Use the SSH agent".\n' >&2
                printf '    4. Ensure SSH_AUTH_SOCK points at the 1Password agent socket\n' >&2
                printf '       (or set IdentityAgent — re-run dev-harden without --migrate to apply it).\n' >&2
                ;;
            bitwarden)
                saw_vault=true
                printf '\n  %bBitwarden%b — import %s:\n' "$BOLD" "$RESET" "$key" >&2
                printf '    1. Open the Bitwarden desktop app → New Item → SSH Key.\n' >&2
                printf '    2. Paste the private key contents of %s into the "Private key" field\n' "$key" >&2
                printf '       (the app derives the public key and fingerprint).\n' >&2
                printf '    3. Settings → enable "Use SSH agent".\n' >&2
                printf '    4. Point SSH_AUTH_SOCK at ~/.bitwarden-ssh-agent.sock.\n' >&2
                ;;
        esac
    done <<EOF
$(list_ssh_agent_sockets)
EOF

    if [[ "$saw_vault" = false ]]; then
        printf '\n  No 1Password/Bitwarden agent detected. Import %s into your vault of choice:\n' "$key" >&2
        printf '    • 1Password: app → New Item → SSH Key → Import a private key, then enable\n' >&2
        printf '      the SSH agent under Settings → Developer. To import every on-disk key\n' >&2
        printf '      at once, use Watchtower → "Developer credentials on disk".\n' >&2
        printf '    • Bitwarden: app → New Item → SSH Key, paste the private key, then enable\n' >&2
        printf '      "Use SSH agent" under Settings.\n' >&2
        printf '  Re-run "dev-harden --migrate" once the agent is running so it can confirm\n' >&2
        printf '  the key and offer to remove the plaintext copy.\n' >&2
    fi
}

# Offer to remove a migrated on-disk private key under the v0.6.0 reset-signing
# safety rules: interactive only (never in -y), default No, with a rename-to-.bak
# middle option, and the .pub stub is ALWAYS kept so IdentitiesOnly keeps
# offering the now-agent-held key. Removes only the private half.
migration_offer_delete() {
    local key="$1"

    # Deleting key material is irreversible — never without an explicit,
    # interactive yes (prompt_yn auto-accepts in -y, so guard AUTO_YES first).
    if [[ "$AUTO_YES" = true ]]; then
        print_info "Key files left in place (-y mode never deletes keys)."
        return
    fi

    local backup_suffix
    backup_suffix=".bak.$(date +%Y%m%dT%H%M%S)"

    printf '\n  The agent now holds this key. The on-disk private key %s is redundant.\n' "$key" >&2
    printf '  Its .pub stub will be KEPT so IdentitiesOnly keeps offering the agent key.\n' >&2

    if prompt_yn "Delete the on-disk private key ${key}? (irreversible)" "n"; then
        rm -f "$key"
        print_info "Deleted private key $key (kept ${key}.pub stub)"
    elif prompt_yn "Rename it to ${key}${backup_suffix} instead? (No = leave untouched)" "n"; then
        mv "$key" "${key}${backup_suffix}"
        print_info "Renamed private key to ${key}${backup_suffix} (kept ${key}.pub stub)"
    else
        print_info "Left $key in place"
    fi
}

# Migration assistant (v0.7 Phase 4). Interactive only, opt-in via --migrate.
# Walks a file-based user toward zero plaintext private keys on disk:
#   1. Inventory on-disk private keys; show which are already held by an agent.
#   2. Print per-agent vault-import instructions (print only — never drives CLIs).
#   3. After the user confirms a key is imported AND the agent probe shows its
#      public key, offer deletion under the v0.6.0 reset-signing safety rules.
#   4. Re-run the relevant audits to show the end state.
run_migration() {
    print_header "Key Migration Assistant"

    # AC-2 belt-and-braces: this path is interactive only and must never run
    # under -y. main() already gates this, but guard here too.
    if [[ "$AUTO_YES" = true ]]; then
        print_info "Migration is interactive only and never runs in -y mode. Re-run without -y."
        return
    fi

    if [[ ! -d "$SSH_DIR" ]]; then
        print_info "No ~/.ssh directory — nothing to migrate."
        return
    fi

    # Inventory on-disk private keys (by content, never by filename).
    local priv_keys=()
    local f
    for f in "${SSH_DIR}"/*; do
        [[ -f "$f" ]] || continue
        is_private_key_file "$f" || continue
        priv_keys+=("$f")
    done

    if (( ${#priv_keys[@]} == 0 )); then
        print_info "No on-disk private keys found in ~/.ssh — already at zero plaintext keys."
        return
    fi

    # Snapshot the public blobs currently held by all reachable agents.
    local agent_blobs=""
    local blob
    while IFS= read -r blob; do
        [[ -n "$blob" ]] || continue
        agent_blobs="${agent_blobs}|${blob}|"
    done <<EOF
$(list_agent_pub_blobs)
EOF

    printf '\n  On-disk private keys in %s:\n' "$SSH_DIR" >&2
    local key pub_blob in_agent
    for key in "${priv_keys[@]}"; do
        pub_blob="$(private_key_pub_blob "$key")"
        if [[ -n "$pub_blob" ]] && [[ "$agent_blobs" == *"|${pub_blob}|"* ]]; then
            printf '    %s  (already in an agent)\n' "$key" >&2
        else
            printf '    %s\n' "$key" >&2
        fi
    done

    # Walk each key: print import instructions, confirm import + agent probe,
    # then offer deletion.
    for key in "${priv_keys[@]}"; do
        printf '\n%b── %s ──%b\n' "$BOLD" "$key" "$RESET" >&2

        pub_blob="$(private_key_pub_blob "$key")"
        in_agent=false
        if [[ -n "$pub_blob" ]] && [[ "$agent_blobs" == *"|${pub_blob}|"* ]]; then
            in_agent=true
        fi

        if [[ "$in_agent" = false ]]; then
            print_vault_import_instructions "$key"
            if ! prompt_yn "Have you imported ${key} into a vault agent?" "n"; then
                print_info "Skipping ${key} — import it, then re-run --migrate."
                continue
            fi
            # Re-probe the agent: the import is only confirmed once the agent
            # actually holds this key's public half.
            agent_blobs=""
            while IFS= read -r blob; do
                [[ -n "$blob" ]] || continue
                agent_blobs="${agent_blobs}|${blob}|"
            done <<EOF
$(list_agent_pub_blobs)
EOF
            pub_blob="$(private_key_pub_blob "$key")"
            if [[ -z "$pub_blob" ]] || [[ "$agent_blobs" != *"|${pub_blob}|"* ]]; then
                print_warn "The agent does not yet hold ${key}'s public key — not offering deletion. Verify the import and that the agent is running."
                continue
            fi
            print_info "Confirmed: the agent now holds ${key}'s public key."
        else
            print_info "${key} is already held by an agent."
        fi

        migration_offer_delete "$key"
    done

    # Re-run the relevant audits to show the end state.
    print_header "Migration End State"
    set_tier security
    audit_ssh_agents
    audit_ssh_key_hygiene
    audit_ssh_private_keys
}

# Public-key material behind a user.signingkey value (key:: literal, inline
# key, or a .pub path). Prints nothing when it cannot be resolved.
signing_key_material() {
    local signing_key="$1" line
    case "$signing_key" in
        key::*) line="${signing_key#key::}" ;;
        ssh-*|ecdsa-*|sk-*) line="$signing_key" ;;
        *)
            signing_key_file_material "${signing_key/#\~/$HOME}"
            return 0
            ;;
    esac
    is_public_key_material "$line" && printf '%s\n' "$line"
    return 0
}

# Print the public-key line behind a signing key FILE: the file itself when
# it is a .pub, otherwise the .pub next to a private-key path (git accepts
# both for user.signingkey). Prints nothing when neither holds public
# material; private key content is never printed.
signing_key_file_material() {
    local key_path="$1" candidate line
    for candidate in "$key_path" "${key_path}.pub"; do
        [[ -f "$candidate" ]] || continue
        line="$(head -1 "$candidate" 2>/dev/null || true)"
        if is_public_key_material "$line"; then
            printf '%s\n' "$line"
            return 0
        fi
    done
    return 0
}

# True when allowed_signers has a line that lists <email> among its
# principals AND carries the key <blob>. A key listed only under another
# address does not verify commits made as <email>.
allowed_signers_lists() {
    local email="$1" blob="$2"
    [[ -f "$ALLOWED_SIGNERS_FILE" ]] || return 1
    awk -v email="$email" -v blob="$blob" '
        {
            listed = 0
            count = split($1, principals, ",")
            for (i = 1; i <= count; i++) if (principals[i] == email) listed = 1
            if (!listed) next
            for (i = 2; i <= NF; i++) if ($i == blob) { found = 1; exit }
        }
        END { exit found ? 0 : 1 }
    ' "$ALLOWED_SIGNERS_FILE"
}

# Offer to revoke the signing key being retired. SSH signatures have no
# expiry, but git honours gpg.ssh.revocationFile (an OpenSSH KRL or a plain
# list of revoked public keys): local verification then rejects anything
# signed with the old key, e.g. by someone who stole it. Forge-side
# verification is separate — delete the key there too.
offer_signing_key_revocation() {
    local signing_key="$1" material
    material="$(signing_key_material "$signing_key")"
    [[ -n "$material" ]] || return 0

    # shellcheck disable=SC2088 # Intentional: git config stores literal ~
    local cfg_path="~/.config/git/revoked_signers"
    if [[ "$AUTO_YES" = true ]]; then
        print_info "Not revoking the old key in -y mode (old signatures would stop verifying). Re-run interactively to revoke it."
        return 0
    fi
    if ! prompt_yn "Revoke the old key for local signature verification (adds it to ${REVOKED_SIGNERS_FILE})?" "n"; then
        return 0
    fi
    mkdir -p "$(dirname "$REVOKED_SIGNERS_FILE")"
    if ! grep -qF "$(printf '%s' "$material" | awk '{print $2}')" "$REVOKED_SIGNERS_FILE" 2>/dev/null; then
        printf '%s\n' "$(printf '%s' "$material" | awk '{print $1" "$2}')" >> "$REVOKED_SIGNERS_FILE"
    fi
    chmod 644 "$REVOKED_SIGNERS_FILE"
    git_cfg_set_global gpg.ssh.revocationFile "$cfg_path"
    print_info "Revoked: signatures by that key now fail local verification (gpg.ssh.revocationFile = ${cfg_path})"
    print_info "Also delete the key from your forge's Signing keys list so the forge stops showing it as Verified."
}

# Drop every allowed_signers line carrying the retired signing key, whatever
# form user.signingkey had (key file, inline key, or key:: agent literal).
# The file is rewritten in place so its permissions (or symlink) survive.
remove_from_allowed_signers() {
    local signing_key="$1" blob tmpfile
    [[ -f "$ALLOWED_SIGNERS_FILE" ]] || return 0
    blob="$(signing_key_material "$signing_key" | awk '{print $2}')"
    [[ -n "$blob" ]] || return 0
    grep -qF "$blob" "$ALLOWED_SIGNERS_FILE" 2>/dev/null || return 0

    tmpfile="$(mktemp -t dev-harden-signers.XXXXXX)"
    register_temp_path "$tmpfile"
    grep -vF "$blob" "$ALLOWED_SIGNERS_FILE" > "$tmpfile" 2>/dev/null || true
    cat "$tmpfile" > "$ALLOWED_SIGNERS_FILE"
    rm -f "$tmpfile"
    print_info "Removed key from $ALLOWED_SIGNERS_FILE"
}

reset_signing() {
    print_header "Reset Signing Configuration"

    local signing_key
    signing_key="$(git_cfg_get user.signingkey)"

    if [[ -n "$signing_key" ]]; then
        printf '  Current signing key: %s\n' "$signing_key" >&2

        # Remove git config entries
        git_cfg_unset_global user.signingkey
        git_cfg_unset_global commit.gpgsign
        git_cfg_unset_global tag.gpgsign
        git_cfg_unset_global tag.forceSignAnnotated
        print_info "Removed signing configuration from git config"

        offer_signing_key_revocation "$signing_key"

        remove_from_allowed_signers "$signing_key"
    else
        print_info "No signing key in git config"
    fi

    # Collect key files eligible for removal. ONLY dedicated signing keys
    # (*_signing naming convention) are candidates — general-purpose keys like
    # id_ed25519 may be the user's SSH AUTHENTICATION key and deleting them
    # would lock the user out of every server that key authenticates to.
    local key_files=()
    local candidate
    local seen_paths=""

    # Include the configured key only when it is a dedicated signing key
    if [[ -n "$signing_key" ]]; then
        local configured_path="${signing_key/#\~/$HOME}"
        local configured_base
        configured_base="$(basename "$configured_path")"
        if [[ "$configured_base" == *_signing* ]]; then
            for candidate in "$configured_path" "${configured_path%.pub}"; do
                if [[ -f "$candidate" ]] && [[ "$seen_paths" != *"|${candidate}|"* ]]; then
                    key_files+=("$candidate")
                    seen_paths="${seen_paths}|${candidate}|"
                fi
            done
        elif [[ -f "$configured_path" ]]; then
            print_info "Configured key $signing_key is not a dedicated signing key (may be used for SSH authentication) — leaving its files in place"
        fi
    fi

    # Also check well-known dedicated signing key names
    for candidate in \
        "${SSH_DIR}/id_ed25519_sk_signing" "${SSH_DIR}/id_ed25519_sk_signing.pub" \
        "${SSH_DIR}/id_ecdsa_sk_signing"   "${SSH_DIR}/id_ecdsa_sk_signing.pub" \
        "${SSH_DIR}/id_mldsa44_ed25519_signing" "${SSH_DIR}/id_mldsa44_ed25519_signing.pub" \
        "${SSH_DIR}/id_ed25519_signing"    "${SSH_DIR}/id_ed25519_signing.pub"; do
        if [[ -f "$candidate" ]] && [[ "$seen_paths" != *"|${candidate}|"* ]]; then
            key_files+=("$candidate")
            seen_paths="${seen_paths}|${candidate}|"
        fi
    done

    if (( ${#key_files[@]} > 0 )); then
        local backup_suffix
        backup_suffix=".bak.$(date +%Y%m%dT%H%M%S)"

        printf '\n  Signing key files found:\n' >&2
        local kf
        for kf in "${key_files[@]}"; do
            printf '    %s\n' "$kf" >&2
        done

        # Deleting keys is irreversible — never do it without an explicit,
        # interactive yes (prompt_yn auto-accepts in -y mode, so guard first)
        if [[ "$AUTO_YES" = true ]]; then
            print_info "Key files left in place (-y mode never deletes keys). Re-run interactively to remove them."
        elif prompt_yn "Delete these key files? (irreversible)" "n"; then
            for kf in "${key_files[@]}"; do
                rm -f "$kf"
            done
            print_info "Key files deleted"
        elif prompt_yn "Rename them with a ${backup_suffix} suffix instead? (No = leave untouched)" "n"; then
            for kf in "${key_files[@]}"; do
                mv "$kf" "${kf}${backup_suffix}"
            done
            print_info "Key files renamed with suffix ${backup_suffix}"
        else
            print_info "Key files left untouched"
        fi
    else
        print_info "No dedicated signing key files found"
    fi
}

# Enable signing with a given public key path. Sets signingkey, gpgsign,
# and forceSignAnnotated in one step (no individual prompts).
enable_signing() {
    local pub_path="$1"
    if ! is_public_key_file "$pub_path"; then
        print_warn "$pub_path does not look like an SSH public key — not enabling signing"
        return
    fi
    git_cfg_set_global user.signingkey "$pub_path"
    git_cfg_set_global commit.gpgsign true
    git_cfg_set_global tag.gpgsign true
    git_cfg_set_global tag.forceSignAnnotated true
    print_info "Signing enabled: commits and tags will be signed with $pub_path"
    pin_fido_signing_program "$pub_path"
    pin_pq_signing_program "$pub_path"
    setup_allowed_signers
    verify_signing_setup "$pub_path"
    print_forge_registration "$(head -1 "$pub_path" 2>/dev/null || true)"
}

# Tell the user to register the public key as a SIGNING key on their forge.
# Without that step every commit shows "Unverified" even though signing works.
print_forge_registration() {
    local pub_key="$1"
    printf '\n  %bRegister this key on your forge as a SIGNING key%b (otherwise commits show\n' "$BOLD" "$RESET" >&2
    printf '  "Unverified"). An authentication key entry does not count:\n' >&2
    printf '    • GitHub:  Settings → SSH and GPG keys → New SSH key → Key type: Signing Key\n' >&2
    printf '    • GitLab:  Preferences → SSH Keys → Usage type: Signing (or Authentication & Signing)\n' >&2
    printf '    • Gitea/Forgejo: Settings → SSH / GPG Keys → Add Key, then Verify\n' >&2
    if [[ -n "$pub_key" ]] && is_public_key_material "$pub_key"; then
        printf '  Public key to paste:\n    %s\n' "$pub_key" >&2
    fi
    if [[ "${pub_key%% *}" == "$PQ_SIGNATURE_KEY_TYPE" ]]; then
        printf '  %bNote:%b your forge may not accept this key type yet. If it rejects the key,\n' "$YELLOW" "$RESET" >&2
        printf '  commits stay "Unverified" there while local verification keeps working.\n' >&2
    fi
}

# Enable signing with an agent-held public key (no file on disk). Sets
# user.signingkey to the literal "key::<keytype> <blob> <comment>" form Git
# 2.34+ understands for gpg.format=ssh, writes the matching allowed_signers
# entry from the same material, then smoke-tests through the agent.
enable_signing_agent_key() {
    local pub_key="$1"
    local sock="${2:-}"
    if ! is_public_key_material "$pub_key"; then
        print_warn "Selected agent key does not look like an SSH public key — not enabling signing"
        return
    fi
    git_cfg_set_global user.signingkey "key::${pub_key}"
    git_cfg_set_global commit.gpgsign true
    git_cfg_set_global tag.gpgsign true
    git_cfg_set_global tag.forceSignAnnotated true
    print_info "Signing enabled: commits and tags will be signed with an agent-held key (no key file on disk)"
    pin_pq_signing_program "key::${pub_key}"
    setup_allowed_signers "$pub_key"
    print_forge_registration "$pub_key"

    # git signs commits via the agent at SSH_AUTH_SOCK. If this key lives in a
    # DIFFERENT agent (e.g. picked from Bitwarden while SSH_AUTH_SOCK points at
    # 1Password), signing will fail with "Couldn't find key in agent" until the
    # two match. Derive the holding socket if the caller didn't pass it, then
    # warn with the exact export the user needs.
    if [[ -z "$sock" ]]; then
        local blob
        blob="$(printf '%s' "$pub_key" | awk '{print $2}')"
        sock="$(agent_socket_for_blob "$blob")"
    fi
    if [[ -n "$sock" ]] && [[ "${SSH_AUTH_SOCK:-}" != "$sock" ]]; then
        print_warn "This signing key lives in the SSH agent at:"
        printf '    %s\n' "$sock" >&2
        if [[ -n "${SSH_AUTH_SOCK:-}" ]]; then
            printf '  but SSH_AUTH_SOCK points elsewhere (%s).\n' "$SSH_AUTH_SOCK" >&2
        else
            printf '  but SSH_AUTH_SOCK is unset.\n' >&2
        fi
        printf '  git signs commits via SSH_AUTH_SOCK, so commit signing will fail until\n' >&2
        printf '  they match. Point your shell at this agent (add to your shell rc to persist):\n' >&2
        printf '    export SSH_AUTH_SOCK=%s\n' "$(printf '%q' "$sock")" >&2
    fi

    verify_signing_setup "" "$pub_key" "$sock"
}

# Smoke-test the signing setup: sign a test message and verify it against
# allowed_signers with the recorded principal. Catches the "Good signature
# but No principal matched" misconfiguration at setup time instead of in
# every future `git log`.
verify_signing_setup() {
    local pub_path="$1"
    local pub_key="${2:-}"
    local sock="${3:-}"
    local priv_path="${pub_path%.pub}"

    # Signing may require a hardware-key touch or a passphrase — never
    # attempt it in non-interactive mode
    if [[ "$AUTO_YES" = true ]]; then
        return 0
    fi
    if [[ -z "$SIGNING_PRINCIPAL" ]] || [[ ! -f "$ALLOWED_SIGNERS_FILE" ]]; then
        return 0
    fi

    # Two paths: a private key file next to the .pub (file-based), or an
    # agent-held key (the private half lives in the agent — sign with -U).
    local agent_mode=false
    if [[ -n "$pub_key" ]]; then
        agent_mode=true
    elif [[ ! -f "$priv_path" ]]; then
        return 0
    fi

    if ! prompt_yn "Verify signing works now? (may require a key touch, passphrase, or agent approval)"; then
        return 0
    fi

    local tmpdir
    tmpdir="$(mktemp -d -t dev-harden-verify.XXXXXX)"
    register_temp_path "$tmpdir"
    printf 'dev-harden signing verification\n' > "${tmpdir}/msg"

    # Sign and verify with the program git itself will run, so the test fails
    # here when git would fail later.
    local keygen
    keygen="$(signing_program)"

    local verify_ok=false
    # Keep sign stderr visible — it carries the touch/passphrase/approval prompts
    if [[ "$agent_mode" = true ]]; then
        # The private half lives in the agent: write the public key to a temp
        # file and sign with -U (use the agent for the matching private key).
        # Target the socket that actually holds the key (the chosen key may live
        # in a different agent than the ambient SSH_AUTH_SOCK).
        printf '%s\n' "$pub_key" > "${tmpdir}/key.pub"
        if SSH_AUTH_SOCK="${sock:-${SSH_AUTH_SOCK:-}}" \
               "$keygen" -Y sign -U -n git -f "${tmpdir}/key.pub" "${tmpdir}/msg" >/dev/null && \
           "$keygen" -Y verify -n git -f "$ALLOWED_SIGNERS_FILE" -I "$SIGNING_PRINCIPAL" \
               -s "${tmpdir}/msg.sig" < "${tmpdir}/msg" >/dev/null 2>&1; then
            verify_ok=true
        fi
    elif "$keygen" -Y sign -n git -f "$priv_path" "${tmpdir}/msg" >/dev/null && \
       "$keygen" -Y verify -n git -f "$ALLOWED_SIGNERS_FILE" -I "$SIGNING_PRINCIPAL" \
           -s "${tmpdir}/msg.sig" < "${tmpdir}/msg" >/dev/null 2>&1; then
        verify_ok=true
    fi
    rm -rf "$tmpdir"

    if [[ "$verify_ok" = true ]]; then
        print_info "Signature round-trip verified: key signs and allowed_signers matches principal ${SIGNING_PRINCIPAL}"
    else
        print_warn "Signature verification failed — commits will be signed, but verification will show 'No principal matched'"
        printf '  Check that the email in %s matches the email on your commits\n' "$ALLOWED_SIGNERS_FILE" >&2
        printf '  (repos overriding user.email need their own allowed_signers entry).\n' >&2
    fi
}

# ssh-keygen needs the terminal for the passphrase prompt; stdin may be a pipe
# (curl | bash).
run_keygen_interactive() {
    ssh-keygen "$@" </dev/tty
}

# Generate a software signing key of <keygen type> (default ed25519) under its
# dedicated name, ~/.ssh/id_<type>_signing.
generate_ssh_key() {
    local keygen_type="${1:-ed25519}"
    local key_path="${SSH_DIR}/id_${keygen_type//-/_}_signing"

    if [[ -f "$key_path" ]]; then
        print_info "$key_path already exists — using existing key"
        SIGNING_KEY_FOUND=true
        SIGNING_PUB_PATH="${key_path}.pub"
        return
    fi

    printf '  Generating %s SSH key...\n' "$keygen_type" >&2

    local email
    email="$(git_cfg_get user.email)"
    if [[ -z "$email" ]]; then
        email="$(prompt_line '  Enter email for key comment: ')"
        [[ -n "$email" ]] || email="git-signing"
    fi

    mkdir -p "$SSH_DIR"
    chmod 700 "$SSH_DIR"

    run_keygen_interactive -t "$keygen_type" -C "$email" -f "$key_path" || true

    if [[ -f "${key_path}.pub" ]]; then
        SIGNING_KEY_FOUND=true

        SIGNING_PUB_PATH="${key_path}.pub"
        print_info "Key generated: ${key_path}.pub"
    else
        print_warn "Key generation may have failed — ${key_path}.pub not found"
    fi
}

detect_fido2_sk_type() {
    # Determine whether the security key supports ed25519-sk (FIDO2) or only
    # ecdsa-sk (FIDO U2F). Prints "ed25519-sk" or "ecdsa-sk" to stdout.
    #
    # Detection order:
    #   1. ykman — checks for FIDO2 application support (vs U2F-only)
    #   2. fido2-token — probes device for ed25519 algorithm support
    #   3. Default to ed25519-sk — ssh-keygen will fail fast if unsupported
    if [[ "$HAS_YKMAN" = true ]]; then
        local ykman_out
        ykman_out="$(ykman info 2>/dev/null || true)"
        if printf '%s' "$ykman_out" | grep -qi 'FIDO2'; then
            printf 'ed25519-sk'
            return
        fi
        if printf '%s' "$ykman_out" | grep -qi 'FIDO\|U2F'; then
            printf 'ecdsa-sk'
            return
        fi
    fi
    if [[ "$HAS_FIDO2_TOKEN" = true ]]; then
        local device
        device="$(fido2-token -L 2>/dev/null | head -1 | cut -d: -f1-2 || true)"
        if [[ -n "$device" ]] && fido2-token -I "$device" 2>/dev/null | grep -qi 'ed25519'; then
            printf 'ed25519-sk'
            return
        fi
        if [[ -n "$device" ]]; then
            printf 'ecdsa-sk'
            return
        fi
    fi
    # Default — try ed25519-sk; generate_fido2_key handles the fallback
    printf 'ed25519-sk'
}

# Print the path of an ssh-keygen on macOS that can talk to a FIDO security
# key, or nothing. Apple's /usr/bin/ssh-keygen ships an ssh-sk-helper built
# without libfido2 ("No FIDO SecurityKeyProvider specified"); Homebrew's
# openssh links it in. Detected by the helper next to the resolved binary —
# NOT by running ssh-keygen, which would block waiting for a touch.
macos_fido_keygen() {
    local brew_path real_path brew_dir
    for brew_path in /opt/homebrew/bin/ssh-keygen /usr/local/bin/ssh-keygen; do
        [[ -x "$brew_path" ]] || continue
        real_path="$(readlink "$brew_path" 2>/dev/null || true)"
        [[ -n "$real_path" ]] || continue
        # Relative symlink: resolve against the parent directory.
        brew_dir="$(cd "$(dirname "$brew_path")" && cd "$(dirname "$real_path")" && pwd)"
        if [[ -x "${brew_dir}/../libexec/ssh-sk-helper" ]]; then
            printf '%s' "$brew_path"
            return 0
        fi
    done
    return 0
}

# True when the signing key FILE <file> (a .pub, or a private-key path with a
# .pub beside it) is a FIDO security-key (sk-*) key.
is_security_key_pub() {
    case "$(signing_key_file_material "$1")" in
        sk-*) return 0 ;;
    esac
    return 1
}

# Print the program git runs to sign and verify with SSH keys:
# gpg.ssh.program when set, otherwise the first ssh-keygen on PATH.
signing_program() {
    local program
    program="$(git_cfg_get gpg.ssh.program)"
    program="${program/#\~/$HOME}"
    printf '%s' "${program:-ssh-keygen}"
}

# git signs with whichever ssh-keygen is first on PATH. On macOS that is
# Apple's for every GUI client and IDE (their PATH has no Homebrew), and
# Apple's cannot use a security key, so signing fails there even though it
# works in a terminal. Pin the FIDO-capable binary for sk-* signing keys. A
# program the user already chose (1Password's op-ssh-sign) is left alone.
pin_fido_signing_program() {
    local pub_path="$1" program
    [[ "$PLATFORM" == "macos" ]] || return 0
    is_security_key_pub "$pub_path" || return 0
    [[ -z "$(git_cfg_get gpg.ssh.program)" ]] || return 0

    program="$(macos_fido_keygen)"
    if [[ -z "$program" ]]; then
        print_warn "Signing with a security key needs a FIDO-capable ssh-keygen, and macOS's own is not — run: brew install openssh, then re-run this script"
        return 0
    fi
    git_cfg_set_global gpg.ssh.program "$program"
    print_info "Set gpg.ssh.program = ${program} (macOS's own ssh-keygen cannot sign with a security key)"
}

# True when the signing key <user.signingkey value or key file> is a hybrid
# post-quantum key.
is_pq_signing_key() {
    case "$(signing_key_material "$1")" in
        "${PQ_SIGNATURE_KEY_TYPE} "*) return 0 ;;
    esac
    return 1
}

# The same PATH problem as pin_fido_signing_program, for a hybrid post-quantum
# signing key: until Apple ships OpenSSH 10.6, macOS's own ssh-keygen cannot
# read the key, so GUI clients and IDEs fail to sign. Pin the ssh-keygen on
# PATH when it can and Apple's cannot. A program the user chose is left alone.
pin_pq_signing_program() {
    local signing_key="$1" keygen
    [[ "$PLATFORM" == "macos" ]] || return 0
    is_pq_signing_key "$signing_key" || return 0
    [[ -z "$(git_cfg_get gpg.ssh.program)" ]] || return 0
    ! ssh_binary_supports_pq_signatures /usr/bin/ssh || return 0

    keygen="$(command -v ssh-keygen 2>/dev/null || true)"
    if [[ "$keygen" != /* ]] || [[ "$keygen" == /usr/bin/ssh-keygen ]] \
        || ! ssh_binary_supports_pq_signatures "${keygen%/*}/ssh"; then
        print_warn "Signing with a ${PQ_SIGNATURE_KEYGEN_TYPE} key needs OpenSSH 10.6+, and no ssh-keygen on PATH has it — run: brew install openssh, then re-run this script"
        return 0
    fi
    git_cfg_set_global gpg.ssh.program "$keygen"
    print_info "Set gpg.ssh.program = ${keygen} (macOS's own ssh-keygen cannot sign with a ${PQ_SIGNATURE_KEYGEN_TYPE} key)"
}

# Audit counterpart of pin_pq_signing_program. Hygiene tier for the same
# reason as audit_fido_signing_program.
audit_pq_signing_program() {
    local signing_key="$1"
    [[ "$PLATFORM" == "macos" ]] || return 0
    is_pq_signing_key "$signing_key" || return 0
    [[ -z "$(git_cfg_get gpg.ssh.program)" ]] || return 0
    ! ssh_binary_supports_pq_signatures /usr/bin/ssh || return 0
    set_tier hygiene
    print_warn "user.signingkey is a ${PQ_SIGNATURE_KEYGEN_TYPE} key but gpg.ssh.program is not set — macOS's own ssh-keygen cannot sign with it, so signing fails wherever a newer OpenSSH is not first on PATH (GUI clients, IDEs); re-run without --audit to pin it"
    set_tier security
}

# Audit counterpart of pin_fido_signing_program: a security-key signing key
# on macOS with no pinned program signs in a terminal and fails elsewhere.
# Hygiene tier — signing works in at least one context, and apply pins it.
audit_fido_signing_program() {
    local pub_path="$1"
    [[ "$PLATFORM" == "macos" ]] || return 0
    is_security_key_pub "$pub_path" || return 0
    [[ -z "$(git_cfg_get gpg.ssh.program)" ]] || return 0
    set_tier hygiene
    print_warn "user.signingkey is a security key but gpg.ssh.program is not set — macOS's own ssh-keygen cannot sign with it, so signing fails wherever Homebrew is not first on PATH (GUI clients, IDEs); re-run without --audit to pin it"
    set_tier security
}

generate_fido2_key() {
    # Check for existing hardware-backed signing keys (both types)
    local key_path_ed="${SSH_DIR}/id_ed25519_sk_signing"
    local key_path_ec="${SSH_DIR}/id_ecdsa_sk_signing"

    if [[ -f "$key_path_ed" ]]; then
        print_info "$key_path_ed already exists — using existing key"
        SIGNING_KEY_FOUND=true
        SIGNING_PUB_PATH="${key_path_ed}.pub"
        return
    fi
    if [[ -f "$key_path_ec" ]]; then
        print_info "$key_path_ec already exists — using existing key"
        SIGNING_KEY_FOUND=true
        SIGNING_PUB_PATH="${key_path_ec}.pub"
        return
    fi

    if ! detect_fido2_hardware; then
        printf '\n  No FIDO2 security key detected.\n' >&2
        printf '  Please insert your security key and press Enter to continue (or q to go back): ' >&2
        local reply
        read -r reply </dev/tty || reply="q"
        if [[ "$reply" = "q" ]]; then
            return
        fi
        if ! detect_fido2_hardware; then
            print_warn "Still no FIDO2 hardware detected. Skipping."
            return
        fi
    fi

    # On Linux, ssh-keygen needs libfido2 for hardware-backed keys.
    # Check ldconfig cache first, then fall back to dpkg/rpm query.
    if [[ "$PLATFORM" = "linux" ]]; then
        local has_libfido2=false
        if ldconfig -p 2>/dev/null | grep -q libfido2; then
            has_libfido2=true
        elif command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W libfido2-1 >/dev/null 2>&1; then
            has_libfido2=true
        elif command -v rpm >/dev/null 2>&1 && rpm -q libfido2 >/dev/null 2>&1; then
            has_libfido2=true
        fi
        if [[ "$has_libfido2" = false ]]; then
            print_warn "libfido2 is not installed (required for hardware-backed SSH keys)."
            printf '  Install it with:\n' >&2
            if command -v apt-get >/dev/null 2>&1; then
                printf '    sudo apt-get install libfido2-1\n' >&2
            elif command -v dnf >/dev/null 2>&1; then
                printf '    sudo dnf install libfido2\n' >&2
            elif command -v pacman >/dev/null 2>&1; then
                printf '    sudo pacman -S libfido2\n' >&2
            else
                printf '    Install the libfido2 package for your distribution\n' >&2
            fi
            printf '  Then re-run this script.\n' >&2
            MISSING_DEPENDENCY=true
            return
        fi
    fi

    # On macOS only Homebrew's ssh-keygen can talk to a security key.
    local keygen_cmd="ssh-keygen"
    if [[ "$PLATFORM" = "macos" ]]; then
        keygen_cmd="$(macos_fido_keygen)"
        if [[ -z "$keygen_cmd" ]]; then
            print_warn "macOS system ssh-keygen lacks FIDO2 support."
            printf '  Install Homebrew OpenSSH (includes built-in FIDO2):\n' >&2
            printf '    brew install openssh\n' >&2
            printf '  Then re-run this script.\n' >&2
            MISSING_DEPENDENCY=true
            return
        fi
    fi

    # Detect best key type for this hardware
    local sk_type
    sk_type="$(detect_fido2_sk_type)"

    local email
    email="$(git_cfg_get user.email)"
    if [[ -z "$email" ]]; then
        email="$(prompt_line '  Enter email for key comment: ')"
        [[ -n "$email" ]] || email="git-signing"
    fi

    mkdir -p "$SSH_DIR"
    chmod 700 "$SSH_DIR"

    # Build an ordered list of key generation attempts as parallel arrays.
    # Each index holds one attempt: type, path, and whether to use -O resident.
    local attempt_types=() attempt_paths=() attempt_resident=()
    if [[ "$sk_type" = "ecdsa-sk" ]]; then
        attempt_types+=("ecdsa-sk")   attempt_paths+=("$key_path_ec") attempt_resident+=(false)
        attempt_types+=("ecdsa-sk")   attempt_paths+=("$key_path_ec") attempt_resident+=(true)
    else
        attempt_types+=("ed25519-sk") attempt_paths+=("$key_path_ed") attempt_resident+=(false)
        attempt_types+=("ecdsa-sk")   attempt_paths+=("$key_path_ec") attempt_resident+=(false)
        attempt_types+=("ecdsa-sk")   attempt_paths+=("$key_path_ec") attempt_resident+=(true)
    fi

    local key_path="" key_type_label="" resident=""
    local keygen_stderr keygen_rc
    local attempt_num=0
    # While loop with a manual index: "retry the same attempt" must NOT
    # advance to the next fallback (a for-in loop reassigns its variable on
    # every iteration, which silently broke the retry)
    local i=0
    local num_attempts=${#attempt_types[@]}

    while (( i < num_attempts )); do
        key_type_label="${attempt_types[$i]}"
        key_path="${attempt_paths[$i]}"
        resident="${attempt_resident[$i]}"

        attempt_num=$((attempt_num + 1))
        if (( attempt_num > 1 )); then
            local fallback_desc="$key_type_label"
            if [[ "$resident" = true ]]; then
                fallback_desc="${key_type_label} (-O resident)"
            fi
            print_warn "Falling back to ${fallback_desc}"
        fi

        local label="$key_type_label"
        if [[ "$resident" = true ]]; then
            label="${key_type_label} resident"
        fi
        printf '  Generating %s SSH key (touch your security key when prompted)...\n' "$label" >&2

        # Do NOT suppress stderr — per AC-7
        # Capture stderr to detect recoverable failures while still showing it
        local tmpstderr keygen_args
        tmpstderr="$(mktemp -t dev-harden-keygen.XXXXXX)"
        register_temp_path "$tmpstderr"
        keygen_args=(-t "$key_type_label" -C "$email" -f "$key_path")
        if [[ "$resident" = true ]]; then
            keygen_args+=(-O resident)
        fi
        "$keygen_cmd" "${keygen_args[@]}" </dev/tty 2>"$tmpstderr" && keygen_rc=0 || keygen_rc=$?
        keygen_stderr="$(cat "$tmpstderr")"
        rm -f "$tmpstderr"

        if [[ -n "$keygen_stderr" ]]; then
            printf '%s\n' "$keygen_stderr" >&2
        fi

        # Success
        if (( keygen_rc == 0 )) && [[ -f "${key_path}.pub" ]]; then
            break
        fi

        # Device not found — offer to plug in and retry the same attempt
        if printf '%s' "$keygen_stderr" | grep -qi 'device not found\|no device'; then
            rm -f "$key_path" "${key_path}.pub"
            printf '\n  Security key not detected.\n' >&2
            printf '  Please insert your security key and press Enter to retry (or q to skip): ' >&2
            local retry_reply
            read -r retry_reply </dev/tty || retry_reply="q"
            if [[ "$retry_reply" = "q" ]]; then
                return
            fi
            # Retry the same attempt: leave i unchanged
            attempt_num=$((attempt_num - 1))
            continue
        fi

        # Check for recoverable errors worth retrying with the next attempt
        if printf '%s' "$keygen_stderr" | grep -qi 'feature not supported\|unknown key type\|not supported\|invalid format'; then
            # Clean up any partial files before next attempt
            rm -f "$key_path" "${key_path}.pub"
            # Brief pause to let the authenticator reset its CTAP2 state
            # (back-to-back requests can cause spurious "invalid format")
            sleep 1
            i=$((i + 1))
            continue
        fi

        # Non-recoverable failure (user cancelled, wrong PIN, etc.)
        break
    done

    if [[ -f "${key_path}.pub" ]]; then
        SIGNING_KEY_FOUND=true
        SIGNING_PUB_PATH="${key_path}.pub"
        print_info "Key generated: ${key_path}.pub"
    else
        print_warn "Key generation failed. Common causes:"
        printf '  • Security key firmware does not support SSH key enrollment\n' >&2
        printf '  • Container/VM without full USB passthrough to the FIDO device\n' >&2
        printf '  • Outdated libfido2 — try updating to the latest version\n' >&2
        printf '  You can generate a software ed25519 key instead (option 1).\n' >&2
    fi
}

# Add the signing key to allowed_signers. Accepts EITHER:
#   - no argument: read public-key material from the file at $SIGNING_PUB_PATH
#   - one argument: a literal public-key line (agent-held key, no file on disk)
# In both cases the material is validated as a public key before it is written,
# so private material can never leak into allowed_signers.
setup_allowed_signers() {
    local pub_key="${1:-}"

    if [[ -n "$pub_key" ]]; then
        if ! is_public_key_material "$pub_key"; then
            print_warn "Provided signing key material is not an SSH public key — refusing to add it to allowed_signers"
            return
        fi
    else
        if [[ -z "$SIGNING_PUB_PATH" ]] || [[ ! -f "$SIGNING_PUB_PATH" ]]; then
            return
        fi
        # Never write anything but public key material into allowed_signers
        if ! is_public_key_file "$SIGNING_PUB_PATH"; then
            print_warn "$SIGNING_PUB_PATH does not look like an SSH public key — refusing to add it to allowed_signers"
            return
        fi
        pub_key="$(cat "$SIGNING_PUB_PATH")"
    fi

    local email
    email="$(git_cfg_get user.email)"
    if [[ -z "$email" ]]; then
        printf '  %ballowed_signers requires an email to match signatures.%b\n' "$YELLOW" "$RESET" >&2
        email="$(prompt_line '  Enter your email (or press Enter to skip): ')"
        if [[ -z "$email" ]]; then
            print_warn "No email provided — skipping allowed_signers (signature verification will show 'No principal matched')"
            return
        fi
    fi

    SIGNING_PRINCIPAL="$email"

    mkdir -p "$(dirname "$ALLOWED_SIGNERS_FILE")"

    # Already listed for THIS address? The same key under an old address does
    # not count: verification matches the principal, then the key.
    if allowed_signers_lists "$email" "$(printf '%s' "$pub_key" | awk '{print $2}')"; then
        print_info "Signing key already in allowed_signers"
        return
    fi

    printf '%s %s\n' "$email" "$pub_key" >> "$ALLOWED_SIGNERS_FILE"
    print_info "Added signing key to $ALLOWED_SIGNERS_FILE"
}

# ------------------------------------------------------------------------------
# SSH config hardening
# ------------------------------------------------------------------------------

# awk functions shared by every reader and writer of the SSH config, so they
# agree on what "global scope" means. ssh applies a block to every host when
# it is "Host" with a "*" pattern and no negation, or "Match all"; the line
# may carry a trailing comment, trailing whitespace or quoted patterns.
# Scripts using this start in global scope (in_global = 1 in BEGIN).
# shellcheck disable=SC2016 # awk source, not shell: $0 must stay literal
readonly SSH_SCOPE_AWK='
    BEGIN { in_global = 1 }
    function ltrim(s) { sub(/^[ \t]+/, "", s); return s }
    function opens_block(lower) { return lower ~ /^(host|match)[ \t=]/ }
    function is_directive(lower, name,    sep) {
        if (index(lower, name) != 1) return 0
        sep = substr(lower, length(name) + 1, 1)
        return sep == " " || sep == "\t" || sep == "="
    }
    function block_is_global(lower,    args, n, i, has_star, is_match, pattern) {
        is_match = (lower ~ /^match/)
        sub(/^(host|match)[ \t=]+/, "", lower)
        sub(/[ \t]+#.*$/, "", lower)
        gsub(/"/, "", lower)
        n = split(lower, args, /[ \t]+/)
        if (is_match) return (n == 1 && args[1] == "all")
        has_star = 0
        for (i = 1; i <= n; i++) {
            pattern = args[i]
            if (pattern == "") continue
            if (substr(pattern, 1, 1) == "!") return 0
            if (pattern == "*") has_star = 1
        }
        return has_star
    }
'

# Read the current GLOBAL value of an SSH config directive (empty if absent).
# Global scope = top-level lines (before any Host/Match block) or lines inside
# a "Host *" block. Directives inside host-specific blocks do not apply
# globally and are deliberately ignored here.
get_ssh_directive_value() {
    local directive="$1"
    [[ -f "$SSH_CONFIG" ]] || return 0
    local raw
    raw="$(awk -v d="$(printf '%s' "$directive" | tr '[:upper:]' '[:lower:]')" "${SSH_SCOPE_AWK}"'
        { line = ltrim($0); lower = tolower(line) }
        opens_block(lower) { in_global = block_is_global(lower); next }
        !in_global { next }
        is_directive(lower, d) {
            val = substr(line, length(d) + 1)
            sub(/^[ \t=]+/, "", val)
            print val
            exit
        }
    ' "$SSH_CONFIG" 2>/dev/null || true)"
    strip_ssh_value "$raw"
}

# True if the last Host/Match block in the SSH config applies to every host
# (meaning new directives can be appended at EOF and land in global scope).
last_host_block_is_global() {
    awk "${SSH_SCOPE_AWK}"'
        { lower = tolower(ltrim($0)) }
        opens_block(lower) { in_global = block_is_global(lower) }
        END { exit in_global ? 0 : 1 }
    ' "$SSH_CONFIG" 2>/dev/null
}

ssh_directive_needs_change() {
    local directive="$1"
    local value="$2"
    [[ "$(get_ssh_directive_value "$directive")" != "$value" ]]
}

# Append a directive line at global scope (top-level, or a "Host *" block at
# EOF) WITHOUT replacing any existing occurrence. Use this for multi-valued
# directives such as IdentityFile, where several lines are legitimate and the
# single-value replace logic of apply_single_ssh_directive would collapse them
# into one (re-introducing an agent-key lockout). ssh uses first-obtained-wins
# semantics, so appending keeps earlier host-specific/Host * settings
# authoritative.
append_ssh_directive() {
    local directive="$1"
    local value
    value="$(ssh_quote_value "$2")"

    # Make sure the file ends with a newline before appending.
    if [[ -s "$SSH_CONFIG" ]] && [[ -n "$(tail -c 1 "$SSH_CONFIG")" ]]; then
        printf '\n' >> "$SSH_CONFIG"
    fi

    if ! grep -qiE '^[[:space:]]*(host|match)[[:space:]=]' "$SSH_CONFIG" 2>/dev/null; then
        # No blocks at all — safe to append bare (top-level = global)
        printf '%s %s\n' "$directive" "$value" >> "$SSH_CONFIG"
    elif last_host_block_is_global; then
        # File ends inside a "Host *" block — appending lands in global scope
        printf '    %s %s\n' "$directive" "$value" >> "$SSH_CONFIG"
    else
        # Start a new global defaults block at EOF
        {
            printf '\n# Added by dev-harden.sh — global defaults (blocks above take precedence)\n'
            printf 'Host *\n'
            printf '    %s %s\n' "$directive" "$value"
        } >> "$SSH_CONFIG"
    fi
    chmod 600 "$SSH_CONFIG"
}

apply_single_ssh_directive() {
    local directive="$1"
    local value="$2"

    if [[ -z "$(get_ssh_directive_value "$directive")" ]]; then
        # Directive not set globally — append at EOF (single-value fill-the-gap).
        append_ssh_directive "$directive" "$value"
        return 0
    fi

    # Replace the first GLOBAL-scope occurrence (top-level or inside a block
    # that applies to every host). Occurrences inside host-specific blocks are
    # left alone — rewriting those would change behavior for that host only
    # while the global default stayed unset. The value travels through the
    # environment: awk -v would interpret its backslashes.
    local tmpfile
    tmpfile="$(mktemp "${SSH_CONFIG}.XXXXXX")"
    register_temp_path "$tmpfile"
    SSH_NEW_VALUE="$(ssh_quote_value "$value")" \
        awk -v name="$directive" "${SSH_SCOPE_AWK}"'
        { lower = tolower(ltrim($0)) }
        opens_block(lower) { in_global = block_is_global(lower); print; next }
        !replaced && in_global && is_directive(lower, tolower(name)) {
            indent = $0
            sub(/[^ \t].*$/, "", indent)
            print indent name " " ENVIRON["SSH_NEW_VALUE"]
            replaced = 1
            next
        }
        { print }
    ' "$SSH_CONFIG" > "$tmpfile"
    mv "$tmpfile" "$SSH_CONFIG"
    chmod 600 "$SSH_CONFIG"
}

apply_ssh_directive_group() {
    local group_name="$1"
    local description="$2"
    shift 2

    # Collect pending changes (directives that need updating)
    local pending_keys=()
    local pending_vals=()
    local pending_explanations=()

    while [[ $# -ge 3 ]]; do
        local key="$1" value="$2" explanation="$3"
        shift 3
        if ssh_directive_needs_change "$key" "$value"; then
            pending_keys+=("$key")
            pending_vals+=("$value")
            pending_explanations+=("$explanation")
        fi
    done

    local count="${#pending_keys[@]}"

    if [[ "$count" -eq 0 ]]; then
        return 0
    fi

    printf '\n  %b%s%b\n' "$BOLD" "$group_name" "$RESET" >&2
    printf '  %s\n\n' "$description" >&2

    local i
    for ((i = 0; i < count; i++)); do
        printf '    %-45s %s\n' "${pending_keys[$i]} ${pending_vals[$i]}" "# ${pending_explanations[$i]}" >&2
    done
    printf '\n' >&2

    if prompt_yn "Apply these ${count} directives?"; then
        for ((i = 0; i < count; i++)); do
            apply_single_ssh_directive "${pending_keys[$i]}" "${pending_vals[$i]}"
        done
        print_info "Applied ${count} SSH directives"
    fi
}

# Print the base64 key blobs (field 2) of every on-disk .pub file in ~/.ssh,
# one per line (data, stdout). Used to decide whether IdentitiesOnly has any
# file-based identity to fall back on.
list_disk_pub_blobs() {
    local f blob
    for f in "${SSH_DIR}"/*.pub; do
        [[ -f "$f" ]] || continue
        is_public_key_file "$f" || continue
        blob="$(awk 'NR==1{print $2}' "$f" 2>/dev/null || true)"
        [[ -n "$blob" ]] && printf '%s\n' "$blob"
    done
}

# True when at least one on-disk .pub stub carries the same key blob as a key
# held by a reachable agent. In that state IdentitiesOnly yes still offers the
# agent key (ssh matches the on-disk pubkey, then signs through the agent), so
# the guard does not need to write stubs.
ssh_pub_stubs_match_agent() {
    local disk_blobs agent_blob
    disk_blobs="$(list_disk_pub_blobs)"
    [[ -n "$disk_blobs" ]] || return 1
    while IFS= read -r agent_blob; do
        agent_blob="$(printf '%s' "$agent_blob" | awk '{print $2}')"
        [[ -n "$agent_blob" ]] || continue
        case "|$(printf '%s' "$disk_blobs" | tr '\n' '|')|" in
            *"|${agent_blob}|"*) return 0 ;;
        esac
    done <<EOF
$(list_modern_agent_keys)
EOF
    return 1
}

# Sanitize an SSH key comment into a safe filename stem: keep [A-Za-z0-9._-],
# collapse everything else to '_', trim leading/trailing '_'. Echoes nothing
# when the result is empty (caller falls back to a fingerprint-based name).
sanitize_stub_name() {
    local raw="$1"
    local out
    out="$(printf '%s' "$raw" | LC_ALL=C tr -c 'A-Za-z0-9._-' '_')"
    # Collapse runs of underscores and trim them from the ends.
    out="$(printf '%s' "$out" | sed 's/__*/_/g; s/^_//; s/_$//')"
    printf '%s' "$out"
}

# Derive the .pub stub filename for an agent key line. Prefers a sanitized
# comment; falls back to agent_<fingerprint-prefix> when there is no usable
# comment. The fingerprint prefix is taken from ssh-keygen -lf (SHA256:...),
# itself sanitized, so the name is always filesystem-safe.
agent_key_stub_name() {
    local key="$1"
    local comment stem fp
    comment="$(printf '%s' "$key" | awk '{$1=""; $2=""; sub(/^[ \t]+/, ""); print}')"
    stem="$(sanitize_stub_name "$comment")"
    if [[ -n "$stem" ]]; then
        printf '%s' "$stem"
        return 0
    fi
    # Fallback: agent_<fingerprint-prefix>. Compute the fingerprint from the
    # literal public key via a temp file (ssh-keygen -lf needs a file).
    fp=""
    if command -v ssh-keygen >/dev/null 2>&1; then
        local tmp
        tmp="$(mktemp -t dev-harden-stub.XXXXXX)"
        printf '%s\n' "$key" > "$tmp"
        fp="$(ssh-keygen -lf "$tmp" 2>/dev/null | awk '{print $2}' || true)"
        rm -f "$tmp"
    fi
    fp="$(sanitize_stub_name "$fp")"
    # Keep only a short prefix so names stay readable (strip the SHA256_ tag).
    fp="${fp#SHA256_}"
    fp="$(printf '%s' "$fp" | cut -c1-16)"
    if [[ -n "$fp" ]]; then
        printf 'agent_%s' "$fp"
    else
        printf 'agent_key'
    fi
}

# Emit each IdentityFile path (from the main config and one level of Include,
# any Host/Match scope) that is DANGLING: neither the private key file nor a
# sibling .pub exists. Under "IdentitiesOnly yes", ssh offers only the keys
# named by an IdentityFile and will not fall back to the agent — so a dangling
# entry makes ssh fail ("no such identity ... No such file") for hosts using
# it, before the agent is ever tried. Paths are ~-expanded and de-duplicated.
list_dangling_identityfiles() {
    local raw path seen=""
    while IFS= read -r raw; do
        path="$(strip_ssh_value "$raw")"
        [[ -n "$path" ]] || continue
        path="${path/#\~/$HOME}"
        case "$seen" in *"|${path}|"*) continue ;; esac
        seen="${seen}|${path}|"
        # ssh accepts either the private key file or, with the key in an agent,
        # a sibling .pub. Dangling only when BOTH are absent.
        if [[ ! -e "$path" ]] && [[ ! -e "${path}.pub" ]]; then
            printf '%s\n' "$path"
        fi
    done <<EOF
$(list_identity_files)
EOF
}

# Print the full agent public-key line whose comment exactly equals $1 (e.g. an
# IdentityFile basename), or empty. Used to reconstruct a missing .pub stub from
# the matching key in a reachable agent. $2 is an optional pre-fetched agent key
# list (newline-separated) to avoid re-probing the agent.
agent_key_by_comment() {
    local want="$1"
    local keys="${2:-}"
    [[ -n "$want" ]] || return 0
    [[ -n "$keys" ]] || keys="$(list_modern_agent_keys)"
    local line comment
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        comment="$(printf '%s' "$line" | awk '{$1="";$2="";sub(/^[ \t]+/,"");print}')"
        if [[ "$comment" = "$want" ]]; then
            printf '%s' "$line"
            return 0
        fi
    done <<EOF
$keys
EOF
}

# Handle dangling IdentityFile paths before "IdentitiesOnly yes" is applied.
# For each, if a reachable agent holds a key whose comment matches the file's
# basename, offer to reconstruct the missing <path>.pub stub from it (so ssh can
# match the agent key). Returns 0 if all are resolved (or the user opts to apply
# anyway), 1 if unresolved entries remain and the user declines — so the caller
# skips IdentitiesOnly rather than silently breaking ssh.
resolve_dangling_identityfiles() {
    local dangling="$1"
    local agent_keys
    agent_keys="$(list_modern_agent_keys)"

    print_warn "IdentitiesOnly yes will break ssh for IdentityFile entries whose key is missing:"
    local path base keyline dir unresolved=()
    while IFS= read -r path; do
        [[ -n "$path" ]] || continue
        printf '    %s (no key file and no %s.pub)\n' "$path" "$path" >&2
        base="$(basename -- "$path")"
        keyline="$(agent_key_by_comment "$base" "$agent_keys")"
        dir="$(dirname -- "$path")"
        if [[ -n "$keyline" ]] && is_public_key_material "$keyline" && [[ -d "$dir" ]] && [[ "$AUTO_YES" = false ]]; then
            if prompt_yn "  Reconstruct ${path}.pub from the agent key commented '${base}'?" "y"; then
                printf '%s\n' "$keyline" > "${path}.pub"
                chmod 600 "${path}.pub"
                print_info "Wrote ${path}.pub (public material only)"
                continue
            fi
        fi
        unresolved+=("$path")
    done <<EOF
$dangling
EOF

    if (( ${#unresolved[@]} == 0 )); then
        return 0
    fi

    print_warn "${#unresolved[@]} IdentityFile path(s) still point at a missing key."
    if [[ "$AUTO_YES" = true ]]; then
        print_info "Skipping IdentitiesOnly in -y mode (unresolved dangling IdentityFile)."
        return 1
    fi
    if prompt_yn "Apply IdentitiesOnly yes anyway? (ssh will fail for those hosts until you fix them)" "n"; then
        return 0
    fi
    print_warn "Skipping IdentitiesOnly yes — fix the missing IdentityFile entries first"
    return 1
}

# IdentitiesOnly guard (v0.7 3a). Returns 0 when "IdentitiesOnly yes" is SAFE to
# apply, 1 when it must be SKIPPED to avoid locking out the user.
#
# Safe when: no dangling IdentityFile entries remain (those would fail under
# IdentitiesOnly), AND (a global IdentityFile already exists, OR an on-disk .pub
# stub matches an agent key, OR there are no agents holding keys at all). When
# the user is agent-only with no matching stubs, offer to write PUBLIC-KEY stubs
# plus matching IdentityFile lines; decline (or -y mode) => skip with a warning.
# True when "IdentitiesOnly yes" would stop keys from being offered right
# now: a configured IdentityFile is dangling, or keys live only in an agent
# with neither a global IdentityFile nor a matching .pub stub. Read-only — the
# shared precondition behind identities_only_guard and the audit.
identities_only_would_lock_out() {
    [[ -z "$(list_dangling_identityfiles)" ]] || return 0
    [[ -z "$(get_ssh_directive_value "IdentityFile")" ]] || return 1
    [[ -n "$(list_modern_agent_keys)" ]] || return 1
    ! ssh_pub_stubs_match_agent
}

identities_only_guard() {
    # First: any IdentityFile (any scope, incl. Include'd) that points at a
    # missing key would make ssh fail under IdentitiesOnly. Resolve or skip.
    local dangling
    dangling="$(list_dangling_identityfiles)"
    if [[ -n "$dangling" ]]; then
        resolve_dangling_identityfiles "$dangling" || return 1
    fi

    # An explicit global IdentityFile already gives IdentitiesOnly something to
    # offer — nothing to guard against.
    if [[ -n "$(get_ssh_directive_value "IdentityFile")" ]]; then
        return 0
    fi

    local agent_keys
    agent_keys="$(list_modern_agent_keys)"
    if [[ -z "$agent_keys" ]]; then
        # No agent keys to lock out. If there are also no on-disk stubs the user
        # has no global identities at all, but that is the pre-existing behavior
        # (algorithm/key-file path already governs); IdentitiesOnly is harmless.
        return 0
    fi

    # Agent keys exist. If an on-disk stub already matches one of them,
    # IdentitiesOnly yes keeps offering it.
    if ssh_pub_stubs_match_agent; then
        return 0
    fi

    # Agent-only with no matching stubs: applying IdentitiesOnly yes now would
    # stop the agent keys from being offered. Never silently lock out.
    print_warn "IdentitiesOnly yes would stop your agent-held key(s) from being offered — no matching IdentityFile or .pub stub exists"

    if [[ "$AUTO_YES" = true ]]; then
        print_info "Skipping IdentitiesOnly in -y mode (agent-only setup, no stubs). Re-run interactively to write public-key stubs."
        return 1
    fi

    printf '\n  Your keys live only in an SSH agent (e.g. 1Password/Bitwarden), with no\n' >&2
    printf '  IdentityFile on disk. IdentitiesOnly yes only offers keys named by an\n' >&2
    printf '  IdentityFile, so it would silently stop offering your agent keys.\n' >&2
    printf '  Writing PUBLIC-KEY stubs (~/.ssh/<name>.pub — public material only, no\n' >&2
    printf '  private key) plus matching IdentityFile lines keeps IdentitiesOnly\n' >&2
    printf '  working with the agent.\n\n' >&2

    if ! prompt_yn "Write public-key stubs + IdentityFile lines so IdentitiesOnly stays safe?" "y"; then
        print_warn "Skipping IdentitiesOnly yes — applying it now would lock out your agent keys"
        return 1
    fi

    # Write a .pub stub + IdentityFile line per agent key.
    local key stem stub_path priv_path written=0
    while IFS= read -r key; do
        [[ -n "$key" ]] || continue
        # Guard: only ever write PUBLIC material to disk.
        is_public_key_material "$key" || continue
        stem="$(agent_key_stub_name "$key")"
        stub_path="${SSH_DIR}/${stem}.pub"
        # Avoid clobbering an existing file; suffix until free.
        local n=1
        while [[ -e "$stub_path" ]]; do
            stub_path="${SSH_DIR}/${stem}_${n}.pub"
            n=$((n + 1))
        done
        printf '%s\n' "$key" > "$stub_path"
        chmod 600 "$stub_path"
        print_info "Wrote public-key stub $stub_path"
        # IdentityFile points at the private-key path (stub minus .pub), which is
        # how ssh names an identity; the agent supplies the private half.
        # APPEND (not replace) — multiple agent keys need multiple IdentityFile
        # lines; apply_single_ssh_directive would collapse them into one and
        # re-introduce the very lockout this guard prevents.
        priv_path="${stub_path%.pub}"
        append_ssh_directive "IdentityFile" "$priv_path"
        written=$((written + 1))
    done <<EOF
$agent_keys
EOF

    if (( written == 0 )); then
        print_warn "No public-key stubs written — skipping IdentitiesOnly yes to avoid a lockout"
        return 1
    fi

    print_info "Wrote ${written} public-key stub(s); IdentitiesOnly yes is now safe"
    return 0
}

# IdentityAgent offering (v0.7 3b). When a 1Password/Bitwarden socket is
# detected and SSH_AUTH_SOCK does not already point at it, offer a global
# IdentityAgent <socket> directive (append-at-EOF semantics). Never overwrites
# an existing IdentityAgent.
apply_identity_agent_offer() {
    # The agent that holds the configured signing key (if it is a key:: agent
    # key). IdentityAgent controls which agent ssh AUTHENTICATES with — keeping
    # it consistent with the signing key's agent avoids the confusing mismatch
    # where, e.g., signing uses Bitwarden but IdentityAgent points at 1Password.
    local signing_key signing_blob preferred=""
    signing_key="$(git_cfg_get user.signingkey)"
    case "$signing_key" in
        key::*)
            signing_blob="$(printf '%s' "${signing_key#key::}" | awk '{print $2}')"
            preferred="$(agent_socket_for_blob "$signing_blob")"
            ;;
    esac

    local existing
    existing="$(get_ssh_directive_value "IdentityAgent")"
    if [[ -n "$existing" ]]; then
        # Already set. Only act if it conflicts with the agent holding the
        # signing key — surface it as an opt-in fix (default No) rather than
        # silently leaving a setup that can't sign / may break ssh auth.
        if [[ -n "$preferred" ]] && [[ "${existing/#\~/$HOME}" != "$preferred" ]]; then
            printf '\n  %bIdentityAgent%b (ssh authentication; does NOT affect commit signing)\n' "$BOLD" "$RESET" >&2
            print_warn "IdentityAgent is set to ${existing},"
            printf '  but your signing key lives in the agent at:\n    %s\n' "$preferred" >&2
            printf '  Pointing ssh at an agent that lacks your keys can break auth to some hosts.\n\n' >&2
            if prompt_yn "Update IdentityAgent to ${preferred}?" "n"; then
                apply_single_ssh_directive "IdentityAgent" "$preferred"
                print_info "Updated IdentityAgent to $preferred"
            fi
        fi
        return 0
    fi

    # No IdentityAgent yet. Choose a socket to offer:
    #   - the agent holding the signing key, if known and not already current;
    #   - otherwise a single detected vault agent;
    #   - if several vault agents exist and none is preferred, do NOT guess
    #     (a wrong pick can break ssh) — leave it to the user.
    local agent_type sock vault_socks=()
    while IFS=$'\t' read -r agent_type sock; do
        [[ -n "$sock" ]] || continue
        case "$agent_type" in 1password|bitwarden) ;; *) continue ;; esac
        [[ "${SSH_AUTH_SOCK:-}" = "$sock" ]] && continue
        vault_socks+=("$sock")
    done <<EOF
$(list_ssh_agent_sockets)
EOF

    local chosen="" reason=""
    if [[ -n "$preferred" ]] && [[ "${SSH_AUTH_SOCK:-}" != "$preferred" ]]; then
        chosen="$preferred"
        reason=" (this is the agent that holds your signing key)"
    elif (( ${#vault_socks[@]} == 1 )); then
        chosen="${vault_socks[0]}"
    elif (( ${#vault_socks[@]} > 1 )); then
        print_info "Multiple vault SSH agents detected — not setting IdentityAgent automatically (a wrong pick can break ssh auth). Set it manually if you want one."
        return 0
    fi

    [[ -n "$chosen" ]] || return 0

    # An empty vault agent would redirect ALL ssh authentication to a socket
    # with nothing to offer. Never do that unattended.
    local default_answer="y"
    if [[ -z "$(agent_list_keys "$chosen")" ]]; then
        if [[ "$AUTO_YES" = true ]]; then
            print_info "Vault agent at ${chosen} holds no keys — not setting IdentityAgent in -y mode"
            return 0
        fi
        print_warn "The vault agent at ${chosen} currently holds no keys — pointing ssh at it would break key authentication until you add some"
        default_answer="n"
    fi

    printf '\n  %bIdentityAgent%b (controls which agent ssh uses to AUTHENTICATE to hosts;\n' "$BOLD" "$RESET" >&2
    printf '  this does NOT affect git commit signing, which uses SSH_AUTH_SOCK)\n' >&2
    printf '  Detected a vault agent socket at:\n    %s%s\n' "$chosen" "$reason" >&2
    printf '  Setting IdentityAgent makes ssh use this agent for every host.\n\n' >&2

    if prompt_yn "Add global IdentityAgent ${chosen}?" "$default_answer"; then
        apply_single_ssh_directive "IdentityAgent" "$chosen"
        print_info "Applied IdentityAgent $chosen"
    fi
}

# AddKeysToAgent reduces passphrase fatigue so people keep passphrases on
# their keys; a lifetime makes the agent forget them after a working day.
# Only fills a gap or replaces the unbounded "yes" — a bounded value the user
# chose (confirm, ask, another interval) is left alone.
apply_add_keys_to_agent() {
    local current recommended
    current="$(get_ssh_directive_value "AddKeysToAgent")"
    recommended="$(recommended_add_keys_to_agent)"
    [[ "$current" != "$recommended" ]] || return 0
    if [[ -n "$current" ]] && add_keys_value_is_bounded "$current"; then
        return 0
    fi

    printf '\n  %bAgent Convenience%b\n' "$BOLD" "$RESET" >&2
    printf '  AddKeysToAgent loads a key into ssh-agent on first use, so you type the\n' >&2
    printf '  passphrase once. With a lifetime the agent drops it again afterwards.\n\n' >&2
    printf '    %-45s %s\n\n' "AddKeysToAgent ${recommended}" "# auto-add keys, forget them after ${recommended}" >&2
    if prompt_yn "Apply AddKeysToAgent ${recommended}?"; then
        apply_single_ssh_directive "AddKeysToAgent" "$recommended"
        print_info "Applied AddKeysToAgent ${recommended}"
    fi
}

# The KexAlgorithms value that puts the <supported> hybrid exchanges (newline
# list) ahead of the <effective> list. With no global KexAlgorithms line the
# "^" form is used: it prepends to ssh's default set and keeps following it
# across upgrades. An explicit list the user already wrote is kept in order
# behind the hybrid exchanges.
pq_first_kex_value() {
    local effective="$1" supported="$2"
    local pq_csv="${supported//$'\n'/,}"
    if [[ -z "$(get_ssh_directive_value "KexAlgorithms")" ]]; then
        printf '^%s' "$pq_csv"
        return 0
    fi
    local names=() name out="$pq_csv"
    IFS=',' read -r -a names <<<"$effective"
    for name in "${names[@]}"; do
        case ",${pq_csv}," in
            *",${name},"*) continue ;;
        esac
        out="${out},${name}"
    done
    printf '%s' "$out"
}

# Refusing classical key exchange outright is the stronger setting and a
# lockout risk: ssh then fails for every server without a hybrid exchange.
# Offered with a default of No and never applied by -y.
offer_pq_only_kex() {
    local supported="$1" state="$2"
    [[ "$state" == "pq-first" ]] || return 0
    if [[ "$AUTO_YES" = true ]]; then
        print_info "Post-quantum-only key exchange is opt-in and never applied by -y: it locks out servers without it. Run dev-harden.sh interactively to enforce it"
        return 0
    fi

    local value="${supported//$'\n'/,}"
    printf '\n  %bPost-quantum-only key exchange%b\n' "$BOLD" "$RESET" >&2
    printf '  ssh already prefers a post-quantum key exchange. Listing ONLY those makes\n' >&2
    printf '  ssh refuse a server that cannot do one, instead of silently falling back\n' >&2
    printf '  to a classical exchange that can be recorded now and decrypted later.\n' >&2
    printf '  This locks you out of servers without one. In December 2026 that included\n' >&2
    printf '  Azure DevOps and AWS CodeCommit. Give such a host its own block ABOVE the\n' >&2
    printf '  global KexAlgorithms line, for example:\n' >&2
    printf '      Host ssh.dev.azure.com\n' >&2
    printf '          KexAlgorithms diffie-hellman-group16-sha512,diffie-hellman-group14-sha256\n\n' >&2
    printf '    KexAlgorithms %s\n\n' "$value" >&2
    if prompt_yn "Refuse classical key exchange for every host (post-quantum only)?" "n"; then
        apply_single_ssh_directive "KexAlgorithms" "$value"
        print_info "Applied KexAlgorithms ${value} (post-quantum only)"
    fi
}

# Put a hybrid post-quantum key exchange first when the client supports one
# and does not already prefer it, then offer the post-quantum-only setting.
apply_ssh_kex() {
    local supported effective state value
    supported="$(ssh_client_pq_kex)"
    [[ -n "$supported" ]] || return 0
    effective="$(ssh_config_option "$(ssh_effective_config)" kexalgorithms)"
    [[ -n "$effective" ]] || return 0
    state="$(kex_list_state "$effective")"

    if [[ "$state" == "no-pq" ]] || [[ "$state" == "classical-first" ]]; then
        value="$(pq_first_kex_value "$effective" "$supported")"
        printf '\n  %bPost-quantum key exchange%b\n' "$BOLD" "$RESET" >&2
        printf '  ssh is not offering a post-quantum key exchange first, so a session\n' >&2
        printf '  recorded today can be decrypted once the classical exchange is broken.\n' >&2
        printf '  This puts the hybrid exchanges first and keeps the classical ones as a\n' >&2
        printf '  fallback, so no server stops working.\n\n' >&2
        printf '    KexAlgorithms %s\n\n' "$value" >&2
        if prompt_yn "Prefer post-quantum key exchange (classical fallback kept)?"; then
            apply_single_ssh_directive "KexAlgorithms" "$value"
            effective="$(ssh_config_option "$(ssh_effective_config)" kexalgorithms)"
            state="$(kex_list_state "$effective")"
            if [[ "$state" == "no-pq" ]] || [[ "$state" == "classical-first" ]]; then
                print_warn "KexAlgorithms was written, but ssh still prefers classical key exchange — an included or system-wide file sets it first, and dev-harden does not edit those"
            else
                print_info "Applied KexAlgorithms ${value}"
            fi
        fi
    fi

    offer_pq_only_kex "$supported" "$state"
}

apply_ssh_config() {
    print_header "SSH Config Hardening"

    # Ensure ~/.ssh/ exists with correct permissions
    if [[ ! -d "$SSH_DIR" ]]; then
        mkdir -p "$SSH_DIR"
        chmod 700 "$SSH_DIR"
        print_info "Created $SSH_DIR with mode 700"
    fi

    # Ensure ~/.ssh/config exists with correct permissions
    if [[ ! -f "$SSH_CONFIG" ]]; then
        touch "$SSH_CONFIG"
        chmod 600 "$SSH_CONFIG"
        print_info "Created $SSH_CONFIG with mode 600"
    else
        # Back up existing SSH config before modifying
        local timestamp
        timestamp="$(date +%Y%m%d-%H%M%S)"
        local ssh_backup="${SSH_CONFIG}.pre-harden-${timestamp}"
        cp -p "$SSH_CONFIG" "$ssh_backup"
        print_info "SSH config backed up to $ssh_backup"
    fi

    apply_ssh_directive_group "Host Verification" \
        "Trust-on-first-use (TOFU): accept new host keys automatically, but reject
  changed keys (the actual MITM scenario). The default 'ask' just trains users
  to blindly type 'yes'. Hashing known_hosts prevents hostname enumeration if
  the file is exfiltrated." \
        "StrictHostKeyChecking"  "accept-new"  "Auto-accept new hosts, reject changed keys" \
        "HashKnownHosts"         "yes"          "Hash hostnames in known_hosts (privacy)"

    apply_ssh_kex

    # IdentitiesOnly is gated by a guard (v0.7 3a): applying it blindly can lock
    # out an agent-only user whose keys are not named by any IdentityFile/stub.
    # The guard may write public-key stubs (or skip the directive) before we get
    # here, so apply it separately from the always-safe AddKeysToAgent.
    apply_add_keys_to_agent

    # IdentityAgent (v0.7 3b): point ssh at a detected vault agent socket.
    apply_identity_agent_offer

    # IdentitiesOnly (v0.7 3a): only attempt when it is currently unset, and only
    # apply it when the guard confirms it will not lock out agent-held keys.
    if ssh_directive_needs_change "IdentitiesOnly" "yes"; then
        printf '\n  %bKey Offering (IdentitiesOnly)%b\n' "$BOLD" "$RESET" >&2
        printf '  Without IdentitiesOnly, ssh-agent offers ALL loaded keys to every server\n' >&2
        printf '  — a malicious server can enumerate which services you have access to.\n\n' >&2
        if identities_only_guard; then
            if prompt_yn "Apply IdentitiesOnly yes (only offer explicitly configured keys)?"; then
                apply_single_ssh_directive "IdentitiesOnly" "yes"
                print_info "Applied IdentitiesOnly yes"
            fi
        fi
    fi

    # ForwardAgent no as an applied global default (v0.7 3c). Forwarding lets any
    # root user on a host you connect to use your keys for the session.
    if ssh_directive_needs_change "ForwardAgent" "no"; then
        printf '\n  %bForwardAgent%b\n' "$BOLD" "$RESET" >&2
        printf '  Setting ForwardAgent no globally stops your agent being forwarded by\n' >&2
        printf '  default. Override per-host with "ForwardAgent yes" inside a Host block,\n' >&2
        printf '  and prefer a confirmation-prompting agent (1Password, ssh-add -c) when\n' >&2
        printf '  forwarding is unavoidable.\n\n' >&2
        if prompt_yn "Apply ForwardAgent no globally (per-host override stays possible)?"; then
            apply_single_ssh_directive "ForwardAgent" "no"
            print_info "Applied ForwardAgent no"
        fi
    fi
}

# ------------------------------------------------------------------------------
# Admin recommendations
# ------------------------------------------------------------------------------

print_admin_recommendations() {
    print_header "Admin / Org-Level Recommendations"
    printf '  These are informational and cannot be applied by this script:\n\n' >&2
    printf '  • Enable branch protection rules on main branches\n' >&2
    printf '  • Restrict force-pushes (disable or limit to admins)\n' >&2
    printf '  • Rotate personal access tokens regularly; prefer fine-grained tokens\n' >&2
    printf '  • Use short-lived credentials (GitHub App tokens, OIDC) in CI/CD\n' >&2
    printf '  • Audit deploy keys and service account access quarterly\n' >&2
    printf '  • If using hook frameworks (husky, lefthook, pre-commit), pin versions and review changes\n' >&2

    # Signing-specific guidance is only actionable once a signing key is
    # actually configured — otherwise "require signed commits" / "vigilant mode"
    # are noise the user cannot follow through on. Gate them on the real config.
    local signing_key
    signing_key="$(git_cfg_get user.signingkey)"
    if [[ -n "$signing_key" ]]; then
        printf '  • Enable GitHub vigilant mode (Settings → SSH and GPG keys → Flag unsigned commits)\n' >&2
        printf '  • Require signed commits via branch protection (Require signed commits)\n' >&2
        printf '  • Use separate signing keys per org to prevent cross-platform identity correlation (OSINT)\n' >&2
        printf '    Use git includeIf with gitdir: or hasconfig:remote.*.url: for per-org signing keys\n' >&2
    fi
    printf '\n' >&2
}

# ------------------------------------------------------------------------------
# Safety review gate
# ------------------------------------------------------------------------------

safety_review_gate() {
    # Skip in -y mode (user takes responsibility) or --audit (read-only)
    if [[ "$AUTO_YES" = true ]] || [[ "$AUDIT_ONLY" = true ]]; then
        return
    fi

    local script_path
    script_path="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

    printf '\n%b── Safety Review ──%b\n' "$BOLD" "$RESET" >&2
    printf '  Before running scripts that modify your system configuration,\n' >&2
    printf '  you should review them with a tool you trust.\n\n' >&2

    if ! prompt_yn "Have you reviewed this script (or had an AI assistant review it) for safety?" "n"; then
        local review_prompt="Review this shell script for security issues. Check that it only modifies git and SSH config, makes no network calls, and does not exfiltrate data. List every file it writes to."
        printf '\n  You can review this script by piping it to an AI coding assistant:\n\n' >&2
        printf '  %bClaude Code:%b\n' "$BOLD" "$RESET" >&2
        printf '    cat "%s" | claude "%s"\n\n' "$script_path" "$review_prompt" >&2
        printf '  %bAntigravity CLI:%b\n' "$BOLD" "$RESET" >&2
        printf '    cat "%s" | agy -p "%s"\n\n' "$script_path" "$review_prompt" >&2
        printf '  %bManual review:%b\n' "$BOLD" "$RESET" >&2
        printf '    less "%s"\n\n' "$script_path" >&2
        exit 0
    fi
}

# ------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------

main() {
    install_temp_cleanup
    parse_args "$@"
    safety_review_gate
    detect_platform
    check_dependencies

    if [[ "$RESET_SIGNING" = true ]]; then
        reset_signing
        exit 0
    fi

    if [[ "$MIGRATE" = true ]]; then
        # Migration is interactive only and never runs under -y (AC-2).
        if [[ "$AUTO_YES" = true ]]; then
            die "--migrate is interactive only and cannot be combined with -y."
        fi
        run_migration
        exit 0
    fi

    # --- Audit phase ---
    AUDIT_OK=0
    AUDIT_WARN=0
    AUDIT_MISS=0
    TIER_SECURITY_ISSUES=0
    TIER_HYGIENE_ISSUES=0
    TIER_PREFERENCE_ISSUES=0
    set_tier security

    audit_git_config
    audit_git_env_overrides
    audit_global_hooks
    audit_write_exposure
    audit_global_gitignore
    audit_secret_inventory
    # FR4 advisor runs after the inventory in both --audit and apply phases
    # (the audit always precedes apply, so a single call here covers both). It
    # prints nothing when the inventory found no credentials.
    secret_advisor
    audit_signing
    audit_ssh_config
    audit_ssh_agents
    audit_ssh_key_hygiene
    audit_ssh_private_keys

    local audit_exit=0
    print_audit_report || audit_exit=$?

    if [[ "$AUDIT_ONLY" = true ]]; then
        # Only security-tier issues fail the audit — hygiene and preference
        # items are reported but don't gate CI/compliance checks
        if (( TIER_SECURITY_ISSUES > 0 )); then
            exit 2
        fi
        exit 0
    fi

    # If everything is already OK, nothing to do
    if [[ "$audit_exit" -eq 0 ]]; then
        print_info "All settings already match recommendations. Nothing to do."
        if [[ "$MISSING_DEPENDENCY" = false ]]; then
            print_admin_recommendations
        fi
        exit 0
    fi

    # --- Apply phase ---
    if [[ "$AUTO_YES" = false ]]; then
        printf '\n' >&2
        if ! prompt_yn "Proceed with hardening?"; then
            print_info "Aborted."
            exit 0
        fi
    fi

    backup_git_config
    apply_git_config
    apply_precommit_hook
    apply_prepush_hook
    apply_dispatch_hooks
    apply_write_protection
    apply_global_gitignore
    apply_secret_permissions
    apply_signing_config
    apply_ssh_config

    # Show admin recommendations unless a dependency was missing. The
    # signing-specific items inside are gated on an actual signing key, so a
    # user who skipped signing still gets the non-signing org guidance.
    if [[ "$MISSING_DEPENDENCY" = false ]]; then
        print_admin_recommendations
    fi

    print_info "Hardening complete. Re-run with --audit to verify."
}

main "$@"
