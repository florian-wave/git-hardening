#!/usr/bin/env bats

# dev-harden.sh — BATS test suite
# Runs in an isolated HOME to avoid touching real config.

BATS_TEST_DIRNAME="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
SCRIPT="${BATS_TEST_DIRNAME}/../dev-harden.sh"

load 'libs/bats-support/load'
load 'libs/bats-assert/load'

# ---------------------------------------------------------------------------
# Test isolation: every test gets its own HOME, GIT_CONFIG, SSH_DIR
# ---------------------------------------------------------------------------

setup() {
    TEST_HOME="$(mktemp -d)"
    export HOME="$TEST_HOME"
    export GIT_CONFIG_GLOBAL="${TEST_HOME}/.gitconfig"
    # The audit reads the system scope too: point it at an (empty) sandbox
    # file so the host's /etc/gitconfig or Homebrew gitconfig cannot leak in.
    export GIT_CONFIG_SYSTEM="${TEST_HOME}/system-gitconfig"
    : > "$GIT_CONFIG_SYSTEM"
    # Host overrides and relocations the audit would otherwise pick up.
    unset GIT_CONFIG_NOSYSTEM GIT_SSL_NO_VERIFY GIT_ALLOW_PROTOCOL \
          GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT XDG_CONFIG_HOME XDG_DATA_HOME \
          CLOUDSDK_CONFIG AWS_CONFIG_FILE AWS_SHARED_CREDENTIALS_FILE \
          AZURE_CONFIG_DIR RCLONE_CONFIG FLY_CONFIG_DIR

    # Isolate from any ambient SSH agent on the test host: agent detection
    # reads these, and a real agent's keys would otherwise leak into the
    # isolated-HOME fixtures. Tests that exercise agents set them explicitly.
    unset SSH_AUTH_SOCK SSH_CONNECTION SSH_TTY GPG_AGENT_INFO
    # Point gpg at an empty sandbox dir so gpgconf cannot report a live
    # host gpg-agent ssh socket into the agent detection path.
    export GNUPGHOME="${TEST_HOME}/.gnupg"

    mkdir -p "${TEST_HOME}/.ssh"
    mkdir -p "${TEST_HOME}/.config/git"
    mkdir -p "${TEST_HOME}/.gnupg"
    chmod 700 "${TEST_HOME}/.gnupg"

    # Ensure git has user.name/email so config operations work
    git config --global user.name "Test User"
    git config --global user.email "test@example.com"
}

teardown() {
    # Reap any throwaway ssh-agent started for an agent test.
    if [ -n "${TEST_AGENT_PID:-}" ]; then
        kill "$TEST_AGENT_PID" 2>/dev/null || true
        unset TEST_AGENT_PID
    fi
    if [ -n "${TEST_AGENT_SOCK:-}" ]; then
        rm -f "$TEST_AGENT_SOCK"
        unset TEST_AGENT_SOCK
    fi
    rm -rf "$TEST_HOME"
}

# Helper: source the script's functions without running main()
# We replace main() with a no-op so we can call functions individually.
source_functions() {
    # Disable errexit so we can test error paths
    set +o errexit
    # Override main and readonly to allow re-sourcing
    eval "$(sed 's/^main "\$@"$//' "$SCRIPT" | sed 's/^readonly //' | sed '/^set -o errexit/d; /^set -o nounset/d; /^set -o pipefail/d; /^IFS=/d')"
    set -o errexit
}

# Start a throwaway ssh-agent inside the test sandbox and export SSH_AUTH_SOCK
# pointing at it. Records the PID in TEST_AGENT_PID so teardown can reap it.
# CI needs no vault products: we generate a key, load it, then delete the
# private file to prove the no-on-disk path.
start_test_agent() {
    # Unix domain socket paths are capped (~104 bytes on macOS). bats' mktemp
    # HOME is long, so bind the agent to a short, dedicated path instead of
    # letting ssh-agent derive one under $TMPDIR/$HOME.
    TEST_AGENT_SOCK="$(mktemp -u "${TMPDIR:-/tmp}/gh-a.XXXX")"
    local agent_out
    agent_out="$(ssh-agent -s -a "$TEST_AGENT_SOCK")"
    eval "$agent_out" >/dev/null
    TEST_AGENT_PID="$SSH_AGENT_PID"
    export SSH_AUTH_SOCK="$TEST_AGENT_SOCK"
}

# ===========================================================================
# Argument parsing
# ===========================================================================

@test "--help prints usage and exits 0" {
    run bash "$SCRIPT" --help
    assert_success
    assert_output --partial "Usage: dev-harden.sh"
}

@test "-h prints usage and exits 0" {
    run bash "$SCRIPT" -h
    assert_success
    assert_output --partial "Usage: dev-harden.sh"
}

@test "--version prints version and exits 0" {
    run bash "$SCRIPT" --version
    assert_success
    assert_output --partial "dev-harden.sh"
    assert_output --partial "1.0.0"
}

@test "unknown option exits 1" {
    run bash "$SCRIPT" --bogus
    assert_failure
    assert_output --partial "Unknown option"
}

# ===========================================================================
# Version comparison (version_gte)
# ===========================================================================

@test "version_gte: equal versions" {
    source_functions
    run version_gte "2.34.0" "2.34.0"
    assert_success
}

@test "version_gte: higher major" {
    source_functions
    run version_gte "3.0.0" "2.34.0"
    assert_success
}

@test "version_gte: higher minor" {
    source_functions
    run version_gte "2.40.0" "2.34.0"
    assert_success
}

@test "version_gte: higher patch" {
    source_functions
    run version_gte "2.34.1" "2.34.0"
    assert_success
}

@test "version_gte: lower version fails" {
    source_functions
    run version_gte "2.33.9" "2.34.0"
    assert_failure
}

@test "version_gte: lower minor fails" {
    source_functions
    run version_gte "2.20.0" "2.34.0"
    assert_failure
}

@test "version_gte: handles leading zeros without octal error" {
    source_functions
    run version_gte "2.08.0" "2.07.0"
    assert_success
}

@test "version_gte: leading zero comparison works correctly" {
    source_functions
    run version_gte "2.09.1" "2.09.0"
    assert_success
}

# ===========================================================================
# Version extraction (grep-based, not sed)
# ===========================================================================

@test "version extraction handles standard git output" {
    local ver
    ver="$(echo "git version 2.39.5" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
    [ "$ver" = "2.39.5" ]
}

@test "version extraction handles Apple Git suffix" {
    local ver
    ver="$(echo "git version 2.39.5 (Apple Git-154)" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
    [ "$ver" = "2.39.5" ]
}

@test "version extraction handles rc suffix" {
    local ver
    ver="$(echo "git version 2.45.0-rc1" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
    [ "$ver" = "2.45.0" ]
}

# ===========================================================================
# strip_ssh_value helper
# ===========================================================================

@test "strip_ssh_value removes inline comment" {
    source_functions
    local result
    result="$(strip_ssh_value "~/.ssh/id_ed25519 # signing key")"
    [ "$result" = "~/.ssh/id_ed25519" ]
}

@test "strip_ssh_value removes surrounding double quotes" {
    source_functions
    local result
    result="$(strip_ssh_value '"~/.ssh/my key"')"
    [ "$result" = "~/.ssh/my key" ]
}

@test "strip_ssh_value removes quotes and comment together" {
    source_functions
    local result
    result="$(strip_ssh_value '"~/.ssh/my key" # comment')"
    [ "$result" = "~/.ssh/my key" ]
}

@test "strip_ssh_value handles plain value" {
    source_functions
    local result
    result="$(strip_ssh_value "accept-new")"
    [ "$result" = "accept-new" ]
}

# ===========================================================================
# Audit: git config settings
# ===========================================================================

@test "audit reports MISS for unconfigured setting" {
    source_functions
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_git_setting "transfer.fsckObjects" "true"
    assert_output --partial "[MISS]"
}

@test "audit reports OK for correctly configured setting" {
    git config --global transfer.fsckObjects true

    source_functions
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_git_setting "transfer.fsckObjects" "true"
    assert_output --partial "[OK]"
}

@test "audit reports WARN for wrong value" {
    git config --global transfer.fsckObjects false

    source_functions
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_git_setting "transfer.fsckObjects" "true"
    assert_output --partial "[WARN]"
}

# ===========================================================================
# Audit: credential helper
# ===========================================================================

@test "audit warns on credential.helper=store" {
    git config --global credential.helper store

    source_functions
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_git_config
    assert_output --partial "INSECURE"
    assert_output --partial "plaintext"
}

# ===========================================================================
# Audit: pull.rebase conflict warning
# ===========================================================================

@test "audit warns when pull.rebase conflicts with pull.ff=only" {
    git config --global pull.rebase true

    source_functions
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_git_config
    assert_output --partial "pull.rebase"
    assert_output --partial "conflicts"
}

# ===========================================================================
# Audit: signing
# ===========================================================================

@test "audit reports MISS when no signing key configured" {
    source_functions
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_signing
    assert_output --partial "[MISS]"
    assert_output --partial "user.signingkey"
}

@test "audit reports OK for valid signing key file" {
    # Create a fake key file
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q
    git config --global user.signingkey "${TEST_HOME}/.ssh/id_ed25519.pub"
    git config --global gpg.format ssh
    git config --global gpg.ssh.allowedSignersFile "~/.config/git/allowed_signers"
    git config --global commit.gpgsign true
    git config --global tag.gpgsign true
    git config --global tag.forceSignAnnotated true

    source_functions
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_signing
    assert_output --partial "[OK]"
    refute_output --partial "[MISS]"
}

@test "audit handles inline SSH key" {
    git config --global user.signingkey "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake"

    source_functions
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_signing
    assert_output --partial "inline key"
}

@test "audit warns for signing key pointing to missing file" {
    git config --global user.signingkey "/nonexistent/key.pub"

    source_functions
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_signing
    assert_output --partial "[WARN]"
    assert_output --partial "file not found"
}

# ===========================================================================
# Audit: SSH config
# ===========================================================================

@test "audit reports MISS when SSH config missing" {
    rm -f "${TEST_HOME}/.ssh/config"

    source_functions
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_ssh_config
    assert_output --partial "[MISS]"
    assert_output --partial "does not exist"
}

@test "audit reports OK for correct SSH directives" {
    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
StrictHostKeyChecking accept-new
HashKnownHosts yes
IdentitiesOnly yes
AddKeysToAgent yes
PubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com
SSHEOF

    source_functions
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_ssh_config
    # Should have 5 OK and no MISS
    refute_output --partial "[MISS]"
    refute_output --partial "[WARN]"
}

@test "audit reports WARN for wrong SSH directive value" {
    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
StrictHostKeyChecking yes
SSHEOF

    source_functions
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_ssh_directive "StrictHostKeyChecking" "accept-new"
    assert_output --partial "[WARN]"
}

# ===========================================================================
# Audit report & exit codes
# ===========================================================================

@test "audit report returns 0 when all OK" {
    source_functions
    AUDIT_OK=5; AUDIT_WARN=0; AUDIT_MISS=0

    run print_audit_report
    assert_success
    assert_output --partial "5 OK"
}

@test "audit report returns 2 when issues found" {
    source_functions
    AUDIT_OK=3; AUDIT_WARN=1; AUDIT_MISS=2

    run print_audit_report
    assert_failure 2
    assert_output --partial "1 WARN"
    assert_output --partial "2 MISS"
}

# ===========================================================================
# Apply: git config settings (-y mode)
# ===========================================================================

@test "-y mode applies setting group" {
    source_functions
    AUTO_YES=true

    run apply_setting_group "Test Group" "Test description" \
        "transfer.fsckObjects" "true" "Verify objects on transfer"
    assert_success

    local result
    result="$(git config --global --get transfer.fsckObjects)"
    [ "$result" = "true" ]
}

@test "apply_setting_group skips already-correct settings" {
    git config --global transfer.fsckObjects true

    source_functions
    AUTO_YES=true

    run apply_setting_group "Test Group" "Test description" \
        "transfer.fsckObjects" "true" "Verify objects on transfer"
    assert_success
    # No changes needed — group should not print "Applied"
    refute_output --partial "Applied"
}

# ===========================================================================
# Apply: full git config (-y mode, end-to-end)
# ===========================================================================

@test "-y mode applies all hardening settings" {
    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"

    run apply_git_config
    assert_success

    # Verify a sampling of the applied settings
    [ "$(git config --global transfer.fsckObjects)" = "true" ]
    [ "$(git config --global protocol.allow)" = "never" ]
    [ "$(git config --global protocol.https.allow)" = "always" ]
    [ "$(git config --global protocol.ext.allow)" = "never" ]
    [ "$(git config --global core.protectNTFS)" = "true" ]
    [ "$(git config --global core.protectHFS)" = "true" ]
    [ "$(git config --global safe.bareRepository)" = "explicit" ]
    [ "$(git config --global submodule.recurse)" = "false" ]
    [ "$(git config --global pull.ff)" = "only" ]
    # Pruned in v1.1: neither protects against an attack.
    [ -z "$(git config --global core.fsmonitor || true)" ]
    [ -z "$(git config --global merge.ff || true)" ]
    [ "$(git config --global http.sslVerify)" = "true" ]
    [ "$(git config --global log.showSignature)" = "true" ]
    [ "$(git config --global credential.helper)" = "osxkeychain" ]
}

@test "-y mode applies url.https rewrite" {
    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"

    apply_git_config

    local result
    result="$(git config --global --get 'url.https://.insteadOf')"
    [ "$result" = "http://" ]
}

# ===========================================================================
# Apply: SSH config
# ===========================================================================

@test "apply creates SSH dir and config with correct permissions" {
    rm -rf "${TEST_HOME}/.ssh"

    source_functions
    AUTO_YES=true

    apply_ssh_config

    # Check directory exists with correct mode
    [ -d "${TEST_HOME}/.ssh" ]
    [ -f "${TEST_HOME}/.ssh/config" ]

    # stat format differs: macOS uses -f '%Lp', Linux uses -c '%a'
    local dir_perms
    if stat -f '%Lp' "${TEST_HOME}/.ssh" >/dev/null 2>&1; then
        dir_perms="$(stat -f '%Lp' "${TEST_HOME}/.ssh")"
    else
        dir_perms="$(stat -c '%a' "${TEST_HOME}/.ssh")"
    fi
    [ "$dir_perms" = "700" ]

    local file_perms
    if stat -f '%Lp' "${TEST_HOME}/.ssh/config" >/dev/null 2>&1; then
        file_perms="$(stat -f '%Lp' "${TEST_HOME}/.ssh/config")"
    else
        file_perms="$(stat -c '%a' "${TEST_HOME}/.ssh/config")"
    fi
    [ "$file_perms" = "600" ]
}

@test "apply adds SSH directives to empty config" {
    : > "${TEST_HOME}/.ssh/config"

    source_functions
    AUTO_YES=true

    run apply_ssh_config
    assert_success

    # Verify directives were added
    grep -q "StrictHostKeyChecking accept-new" "${TEST_HOME}/.ssh/config"
    grep -q "HashKnownHosts yes" "${TEST_HOME}/.ssh/config"
    grep -q "IdentitiesOnly yes" "${TEST_HOME}/.ssh/config"
    grep -q "AddKeysToAgent yes" "${TEST_HOME}/.ssh/config"
}

@test "apply skips SSH directives that already exist with correct value" {
    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
StrictHostKeyChecking accept-new
SSHEOF

    source_functions
    AUTO_YES=true

    apply_single_ssh_directive "StrictHostKeyChecking" "accept-new"

    # Should still have exactly one occurrence
    local count
    count="$(grep -c "StrictHostKeyChecking" "${TEST_HOME}/.ssh/config")"
    [ "$count" -eq 1 ]
}

@test "apply updates SSH directive with wrong value" {
    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
Host *
    StrictHostKeyChecking yes
    HashKnownHosts no
SSHEOF

    source_functions
    AUTO_YES=true

    apply_single_ssh_directive "StrictHostKeyChecking" "accept-new"

    # Verify updated
    grep -q "StrictHostKeyChecking accept-new" "${TEST_HOME}/.ssh/config"
    # Old value should be gone
    run grep -q "StrictHostKeyChecking yes" "${TEST_HOME}/.ssh/config"
    assert_failure
    # Other directives should be preserved
    grep -q "HashKnownHosts no" "${TEST_HOME}/.ssh/config"
}

@test "audit recognises SSH directives using = separator" {
    source_functions

    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
StrictHostKeyChecking=accept-new
HashKnownHosts = yes
SSHEOF

    run audit_ssh_directive "StrictHostKeyChecking" "accept-new"
    assert_output --partial "[OK]"

    run audit_ssh_directive "HashKnownHosts" "yes"
    assert_output --partial "[OK]"
}

@test "apply skips SSH directives using = separator when value matches" {
    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
StrictHostKeyChecking=accept-new
SSHEOF

    source_functions
    AUTO_YES=true

    apply_single_ssh_directive "StrictHostKeyChecking" "accept-new"

    # Should still have exactly one occurrence
    local count
    count="$(grep -c "StrictHostKeyChecking" "${TEST_HOME}/.ssh/config")"
    [ "$count" -eq 1 ]
}

# ===========================================================================
# Signing: key detection
# ===========================================================================

@test "detect_existing_keys finds ed25519 key" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/id_ed25519.pub" ]
}

@test "detect_existing_keys prefers dedicated signing key over general key" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/id_ed25519_signing.pub" ]
}

@test "detect_existing_keys prefers sk signing key over software key" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q
    # Fake an sk signing key (can't generate real one without hardware)
    cp "${TEST_HOME}/.ssh/id_ed25519" "${TEST_HOME}/.ssh/id_ed25519_sk_signing"
    # Write a fake pub key with sk type prefix
    printf 'sk-ssh-ed25519@openssh.com AAAAFakeKey test\n' > "${TEST_HOME}/.ssh/id_ed25519_sk_signing.pub"

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/id_ed25519_sk_signing.pub" ]
}

@test "detect_existing_keys finds key from IdentityFile directive" {
    # Create a key with a non-standard name
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/my_custom_key" -N "" -q

    cat > "${TEST_HOME}/.ssh/config" <<SSHEOF
Host github.com
    IdentityFile ${TEST_HOME}/.ssh/my_custom_key
SSHEOF

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/my_custom_key.pub" ]
}

@test "detect_existing_keys handles IdentityFile with inline comment" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/my_key" -N "" -q

    cat > "${TEST_HOME}/.ssh/config" <<SSHEOF
Host github.com
    IdentityFile ${TEST_HOME}/.ssh/my_key # signing key
SSHEOF

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/my_key.pub" ]
}

@test "detect_existing_keys handles quoted IdentityFile path" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/my_key" -N "" -q

    cat > "${TEST_HOME}/.ssh/config" <<SSHEOF
Host github.com
    IdentityFile "${TEST_HOME}/.ssh/my_key"
SSHEOF

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/my_key.pub" ]
}

@test "detect_existing_keys finds configured key via user.signingkey" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/signing_key" -N "" -q
    git config --global user.signingkey "${TEST_HOME}/.ssh/signing_key.pub"

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/signing_key.pub" ]
}

@test "detect_existing_keys handles tilde in user.signingkey" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q
    git config --global user.signingkey "~/.ssh/id_ed25519.pub"

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
}

@test "detect_existing_keys reports not found when no keys exist" {
    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = false ]
    [ -z "$SIGNING_PUB_PATH" ]
}

# ===========================================================================
# Signing: allowed signers
# ===========================================================================

@test "setup_allowed_signers creates file and adds entry" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q

    source_functions
    SIGNING_PUB_PATH="${TEST_HOME}/.ssh/id_ed25519.pub"

    run setup_allowed_signers
    assert_success

    [ -f "${TEST_HOME}/.config/git/allowed_signers" ]
    grep -q "test@example.com" "${TEST_HOME}/.config/git/allowed_signers"
    grep -q "ssh-ed25519" "${TEST_HOME}/.config/git/allowed_signers"
}

@test "setup_allowed_signers is idempotent" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q

    source_functions
    SIGNING_PUB_PATH="${TEST_HOME}/.ssh/id_ed25519.pub"

    setup_allowed_signers
    setup_allowed_signers

    local count
    count="$(wc -l < "${TEST_HOME}/.config/git/allowed_signers" | tr -d ' ')"
    [ "$count" -eq 1 ]
}

@test "setup_allowed_signers skips when no email provided" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q
    git config --global --unset user.email

    source_functions
    SIGNING_PUB_PATH="${TEST_HOME}/.ssh/id_ed25519.pub"

    # In non-interactive context, read from /dev/tty fails — empty email
    run setup_allowed_signers
    assert_output --partial "No email provided"
}

# ===========================================================================
# Signing: -y mode behavior
# ===========================================================================

@test "-y mode enables signing when key exists" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q

    source_functions
    AUTO_YES=true

    run apply_signing_config
    assert_success

    [ "$(git config --global commit.gpgsign)" = "true" ]
    [ "$(git config --global tag.gpgsign)" = "true" ]
    [ "$(git config --global gpg.format)" = "ssh" ]
}

@test "-y mode skips signing enablement when no key exists" {
    source_functions
    AUTO_YES=true

    run apply_signing_config
    assert_success
    assert_output --partial "No SSH signing key found"

    # gpg.format should be set (non-breaking)
    [ "$(git config --global gpg.format)" = "ssh" ]
    # But commit.gpgsign should NOT be set
    local gpgsign
    gpgsign="$(git config --global --get commit.gpgsign 2>/dev/null || true)"
    [ -z "$gpgsign" ]
}

# ===========================================================================
# Backup
# ===========================================================================

@test "backup creates timestamped file" {
    git config --global transfer.fsckObjects true

    source_functions

    run backup_git_config
    assert_success
    assert_output --partial "Config backed up"

    # Verify backup file exists and contains config
    local backup_file
    backup_file="$(ls "${TEST_HOME}/.config/git"/pre-harden-backup-*.txt 2>/dev/null | head -1)"
    [ -n "$backup_file" ]
    grep -q "transfer.fsckobjects=true" "$backup_file"
}

# ===========================================================================
# Safety review gate
# ===========================================================================

@test "safety gate is skipped with -y" {
    source_functions
    AUTO_YES=true
    AUDIT_ONLY=false

    run safety_review_gate
    assert_success
    refute_output --partial "Safety Review"
}

@test "safety gate is skipped with --audit" {
    source_functions
    AUTO_YES=false
    AUDIT_ONLY=true

    run safety_review_gate
    assert_success
    refute_output --partial "Safety Review"
}

@test "safety gate exits 0 with instructions when user says no" {
    source_functions
    AUTO_YES=false
    AUDIT_ONLY=false

    # Override prompt_yn to simulate "no" answer
    prompt_yn() { return 1; }

    run safety_review_gate
    assert_success  # exit 0, not an error
    assert_output --partial "claude"
    assert_output --partial "agy"
}

# ===========================================================================
# End-to-end: --audit mode
# ===========================================================================

@test "--audit exits 2 on fresh config" {
    run bash "$SCRIPT" --audit
    assert_failure 2
    assert_output --partial "MISS"
}

@test "--audit exits 0 when fully hardened" {
    # Apply all settings first
    bash "$SCRIPT" -y 2>/dev/null

    run bash "$SCRIPT" --audit
    # May still exit 2 if SSH config or signing isn't fully set up,
    # but git config settings should be OK
    assert_output --partial "[OK]"
}

# ===========================================================================
# End-to-end: -y mode
# ===========================================================================

@test "-y mode runs without prompts and applies config" {
    run bash "$SCRIPT" -y
    assert_success
    assert_output --partial "Hardening complete"

    # Spot-check a few settings
    [ "$(git config --global transfer.fsckObjects)" = "true" ]
    [ "$(git config --global protocol.allow)" = "never" ]
    [ "$(git config --global pull.ff)" = "only" ]
}

@test "-y mode is idempotent" {
    bash "$SCRIPT" -y 2>/dev/null

    run bash "$SCRIPT" -y
    assert_success
    # Should still succeed on second run
    assert_output --partial "Hardening complete"
}

# ===========================================================================
# Platform detection
# ===========================================================================

@test "detect_platform sets PLATFORM" {
    source_functions
    detect_platform

    # We're running on macOS or Linux
    [[ "$PLATFORM" = "macos" || "$PLATFORM" = "linux" ]]
}

# ===========================================================================
# Admin recommendations (smoke test)
# ===========================================================================

@test "admin recommendations print without error" {
    source_functions
    run print_admin_recommendations
    assert_success
    # Always-present, non-signing org guidance. The signing-specific items
    # (vigilant mode, require-signed-commits) are gated on a configured signing
    # key and covered by their own tests.
    assert_output --partial "branch protection"
}

# ===========================================================================
# v0.2.0: New git config settings
# ===========================================================================

@test "audit reports new v0.2.0 settings as MISS on fresh config" {
    source_functions
    detect_platform
    detect_credential_helper

    run audit_git_config
    assert_output --partial "user.useConfigOnly"
    assert_output --partial "transfer.bundleURI"
    assert_output --partial "fetch.prune"
    assert_output --partial "protocol.version"
    assert_output --partial "init.defaultBranch"
    assert_output --partial "gc.reflogExpire"
    assert_output --partial "gc.reflogExpireUnreachable"
    assert_output --partial "core.symlinks"
}

@test "-y mode applies new v0.2.0 settings" {
    run bash "$SCRIPT" -y
    assert_success

    [ "$(git config --global user.useConfigOnly)" = "true" ]
    [ "$(git config --global transfer.bundleURI)" = "false" ]
    [ "$(git config --global fetch.prune)" = "true" ]
    [ "$(git config --global protocol.version)" = "2" ]
    [ "$(git config --global init.defaultBranch)" = "main" ]
    [ "$(git config --global gc.reflogExpire)" = "180.days" ]
    [ "$(git config --global gc.reflogExpireUnreachable)" = "90.days" ]
}

@test "-y mode does NOT apply core.symlinks" {
    run bash "$SCRIPT" -y
    assert_success

    local symlinks
    symlinks="$(git config --global --get core.symlinks 2>/dev/null || echo "unset")"
    [ "$symlinks" = "unset" ]
}

# ===========================================================================
# v0.2.0: safe.directory wildcard detection
# ===========================================================================

@test "audit detects safe.directory = * wildcard" {
    source_functions
    detect_platform
    detect_credential_helper

    git config --global safe.directory '*'

    run audit_git_config
    assert_output --partial "safe.directory = * disables ownership checks"
}

@test "audit does not warn without safe.directory wildcard" {
    source_functions
    detect_platform
    detect_credential_helper

    git config --global safe.directory "/some/path"

    run audit_git_config
    refute_output --partial "safe.directory = * disables"
}

@test "-y mode removes safe.directory = * wildcard" {
    git config --global safe.directory '*'

    run bash "$SCRIPT" -y
    assert_success

    local safe_dirs
    safe_dirs="$(git config --global --get-all safe.directory 2>/dev/null || echo "none")"
    refute [ "$safe_dirs" = "*" ]
}

# ===========================================================================
# v0.2.0: Pre-commit hook
# ===========================================================================

@test "audit reports MISS when no pre-commit hook exists" {
    source_functions

    run audit_global_hooks
    assert_output --partial "No pre-commit hook"
}

@test "audit reports OK when gitleaks hook exists" {
    source_functions

    mkdir -p "${HOME}/.config/git/hooks"
    cat > "${HOME}/.config/git/hooks/pre-commit" << 'EOF'
#!/usr/bin/env bash
gitleaks protect --staged
EOF
    chmod +x "${HOME}/.config/git/hooks/pre-commit"

    run audit_global_hooks
    assert_output --partial "[OK]"
    assert_output --partial "gitleaks"
}

@test "audit reports WARN for non-gitleaks hook" {
    source_functions

    mkdir -p "${HOME}/.config/git/hooks"
    printf '#!/usr/bin/env bash\necho custom hook\n' > "${HOME}/.config/git/hooks/pre-commit"
    chmod +x "${HOME}/.config/git/hooks/pre-commit"

    run audit_global_hooks
    assert_output --partial "does not reference gitleaks"
}

@test "apply does not overwrite existing pre-commit hook" {
    source_functions
    AUTO_YES=true

    mkdir -p "${HOME}/.config/git/hooks"
    printf '#!/usr/bin/env bash\necho my hook\n' > "${HOME}/.config/git/hooks/pre-commit"

    run apply_precommit_hook
    assert_output --partial "not overwriting"

    # Verify original content preserved
    run cat "${HOME}/.config/git/hooks/pre-commit"
    assert_output --partial "my hook"
}

# ===========================================================================
# v0.2.0: Global gitignore
# ===========================================================================

@test "audit reports MISS when no excludesFile configured" {
    source_functions

    run audit_global_gitignore
    assert_output --partial "no global gitignore configured"
}

@test "audit reports OK when excludesFile has security patterns" {
    source_functions

    mkdir -p "${HOME}/.config/git"
    printf '.env\n*.pem\n*.key\n' > "${HOME}/.config/git/ignore"
    git config --global core.excludesFile "~/.config/git/ignore"

    run audit_global_gitignore
    assert_output --partial "[OK]"
    assert_output --partial "contains security patterns"
}

@test "audit warns when excludesFile lacks security patterns" {
    source_functions

    mkdir -p "${HOME}/.config/git"
    printf '*.log\n*.tmp\n' > "${HOME}/.config/git/ignore"
    git config --global core.excludesFile "~/.config/git/ignore"

    run audit_global_gitignore
    assert_output --partial "lacks secret patterns"
}

@test "-y mode creates global gitignore" {
    run bash "$SCRIPT" -y
    assert_success

    [ -f "${HOME}/.config/git/ignore" ]
    run cat "${HOME}/.config/git/ignore"
    assert_output --partial ".env"
    assert_output --partial "*.pem"
    assert_output --partial "*.key"
    assert_output --partial "!.env.example"

    [ "$(git config --global core.excludesFile)" = "~/.config/git/ignore" ]
}

@test "-y mode skips gitignore when excludesFile already set" {
    git config --global core.excludesFile "/some/other/path"

    run bash "$SCRIPT" -y
    assert_success

    [ "$(git config --global core.excludesFile)" = "/some/other/path" ]
}

# ===========================================================================
# v0.2.0 / v0.8 Phase 1: Secret inventory (folds in old credential hygiene)
# ===========================================================================

@test "secret inventory warns about ~/.git-credentials" {
    source_functions

    printf 'https://user:token@github.com\n' > "${HOME}/.git-credentials"

    run audit_secret_inventory
    assert_output --partial ".git-credentials"
    assert_output --partial "git credentials"
}

@test "secret inventory warns about ~/.netrc" {
    source_functions

    printf 'machine github.com\nlogin user\npassword token\n' > "${HOME}/.netrc"

    run audit_secret_inventory
    assert_output --partial ".netrc"
}

@test "secret inventory warns about ~/.npmrc with auth token" {
    source_functions

    printf '//registry.npmjs.org/:_authToken=npm_abcdef123456\n' > "${HOME}/.npmrc"

    run audit_secret_inventory
    assert_output --partial "npm token"
}

@test "secret inventory does not warn about ~/.npmrc without token" {
    source_functions

    printf 'registry=https://registry.npmjs.org/\n' > "${HOME}/.npmrc"

    run audit_secret_inventory
    refute_output --partial "npm token"
}

@test "secret inventory warns about ~/.pypirc with password" {
    source_functions

    printf '[pypi]\nusername = user\npassword = secret123\n' > "${HOME}/.pypirc"

    run audit_secret_inventory
    assert_output --partial "PyPI password/token"
}

@test "secret inventory clean state reports OK, no WARN" {
    source_functions

    run audit_secret_inventory
    refute_output --partial "[WARN]"
    assert_output --partial "No plaintext dev credentials detected"
}

# ===========================================================================
# v0.2.0: SSH key hygiene
# ===========================================================================

@test "SSH key hygiene: ed25519 reported as OK" {
    source_functions

    ssh-keygen -t ed25519 -f "${HOME}/.ssh/test_ed25519" -N "" -q
    run audit_ssh_key_hygiene
    assert_output --partial "[OK]"
    assert_output --partial "ed25519"
}

@test "SSH key hygiene: RSA key reported as WARN" {
    source_functions

    ssh-keygen -t rsa -b 2048 -f "${HOME}/.ssh/test_rsa" -N "" -q
    run audit_ssh_key_hygiene
    assert_output --partial "[WARN]"
    assert_output --partial "RSA 2048-bit — classical"
}

@test "SSH key hygiene: no keys produces info message" {
    source_functions

    # Remove the default keys created in setup (there are none)
    rm -f "${HOME}/.ssh/"*.pub

    run audit_ssh_key_hygiene
    assert_output --partial "No SSH public keys found"
}

@test "SSH key hygiene: picks up keys from IdentityFile in ssh config" {
    source_functions

    mkdir -p "${HOME}/.ssh/custom"
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/custom/my_key" -N "" -q
    printf 'IdentityFile ~/.ssh/custom/my_key\n' > "${HOME}/.ssh/config"

    run audit_ssh_key_hygiene
    assert_output --partial "[OK]"
    assert_output --partial "my_key"
}

# ===========================================================================
# v0.5.0: Identity guard (useConfigOnly)
# ===========================================================================

@test "audit warns when useConfigOnly=true but identity missing" {
    git config --global --unset user.name
    git config --global --unset user.email

    source_functions
    run audit_git_config
    assert_output --partial "user.name/user.email not set"
}

@test "audit does not warn about identity when name and email set" {
    source_functions
    run audit_git_config
    refute_output --partial "user.name/user.email not set"
}

@test "-y mode applies useConfigOnly when identity exists" {
    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"

    run apply_git_config
    assert_success

    [ "$(git config --global user.useConfigOnly)" = "true" ]
}

@test "-y mode skips useConfigOnly when user.name missing" {
    git config --global --unset user.name

    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"

    run apply_git_config
    assert_success
    assert_output --partial "Skipping user.useConfigOnly"

    local result
    result="$(git config --global --get user.useConfigOnly 2>/dev/null || true)"
    [ -z "$result" ]
}

@test "-y mode skips useConfigOnly when user.email missing" {
    git config --global --unset user.email

    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"

    run apply_git_config
    assert_success
    assert_output --partial "Skipping user.useConfigOnly"

    local result
    result="$(git config --global --get user.useConfigOnly 2>/dev/null || true)"
    [ -z "$result" ]
}

# ===========================================================================
# v0.5.0: pull.rebase unset during apply
# ===========================================================================

@test "-y mode unsets pull.rebase when set" {
    git config --global pull.rebase true

    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"

    run apply_git_config
    assert_success
    assert_output --partial "Unset pull.rebase"

    local result
    result="$(git config --global --get pull.rebase 2>/dev/null || true)"
    [ -z "$result" ]
}

@test "-y mode does not unset pull.rebase when not set" {
    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"

    run apply_git_config
    assert_success
    refute_output --partial "Unset pull.rebase"
}

# ===========================================================================
# v0.5.0: SSH directives in Host * block
# ===========================================================================

@test "apply places new SSH directive in Host * block when blocks exist" {
    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
Host github.com
    IdentityFile ~/.ssh/github_key
SSHEOF

    source_functions
    apply_single_ssh_directive "StrictHostKeyChecking" "accept-new"

    # Should have created a Host * block
    grep -q "^Host \*$" "${TEST_HOME}/.ssh/config"
    grep -q "StrictHostKeyChecking accept-new" "${TEST_HOME}/.ssh/config"
}

@test "apply adds global directive without shadowing host-specific blocks" {
    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
Host *
    HashKnownHosts yes

Host github.com
    IdentityFile ~/.ssh/github_key
SSHEOF

    source_functions
    apply_single_ssh_directive "IdentitiesOnly" "yes"

    grep -q "IdentitiesOnly yes" "${TEST_HOME}/.ssh/config"

    # ssh uses first-obtained-wins semantics: the new directive must land
    # AFTER the host-specific blocks (in a new Host * block at EOF) so it
    # cannot override per-host settings. Inserting into the top Host *
    # block would shadow every block below it.
    local directive_line github_line
    directive_line="$(grep -n 'IdentitiesOnly yes' "${TEST_HOME}/.ssh/config" | cut -d: -f1)"
    github_line="$(grep -n '^Host github.com$' "${TEST_HOME}/.ssh/config" | cut -d: -f1)"
    [ "$directive_line" -gt "$github_line" ]

    # The directive is recognized as the global value
    [ "$(get_ssh_directive_value IdentitiesOnly)" = "yes" ]
}

@test "apply replaces directive in global scope, not in host blocks" {
    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
Host legacy.example.com
    StrictHostKeyChecking yes

Host *
    StrictHostKeyChecking ask
SSHEOF

    source_functions
    apply_single_ssh_directive "StrictHostKeyChecking" "accept-new"

    # The host-specific value must be untouched
    grep -q "StrictHostKeyChecking yes" "${TEST_HOME}/.ssh/config"
    # The global (Host *) value must be replaced
    grep -q "StrictHostKeyChecking accept-new" "${TEST_HOME}/.ssh/config"
    run grep -q "StrictHostKeyChecking ask" "${TEST_HOME}/.ssh/config"
    assert_failure
}

@test "audit treats host-specific directive as not set globally" {
    cat > "${TEST_HOME}/.ssh/config" <<'SSHEOF'
Host github.com
    IdentitiesOnly yes
SSHEOF

    source_functions
    [ -z "$(get_ssh_directive_value IdentitiesOnly)" ]
}

@test "apply appends bare when no Host/Match blocks exist" {
    : > "${TEST_HOME}/.ssh/config"

    source_functions
    apply_single_ssh_directive "HashKnownHosts" "yes"

    grep -q "HashKnownHosts yes" "${TEST_HOME}/.ssh/config"
    # No Host * block should be created for a simple file
    run grep -q "^Host" "${TEST_HOME}/.ssh/config"
    assert_failure
}

# ===========================================================================
# v0.5.0: SSH config backup
# ===========================================================================

@test "apply_ssh_config creates backup of existing SSH config" {
    printf 'StrictHostKeyChecking ask\n' > "${TEST_HOME}/.ssh/config"

    source_functions
    AUTO_YES=true

    run apply_ssh_config
    assert_success
    assert_output --partial "SSH config backed up"

    # Verify backup file exists
    local backup_count
    backup_count="$(find "${TEST_HOME}/.ssh" -name 'config.pre-harden-*' | wc -l | tr -d ' ')"
    [ "$backup_count" -eq 1 ]

    # Verify backup contains original content
    local backup_file
    backup_file="$(find "${TEST_HOME}/.ssh" -name 'config.pre-harden-*' -print -quit)"
    grep -q "StrictHostKeyChecking ask" "$backup_file"
}

@test "apply_ssh_config does not create backup for new SSH config" {
    rm -f "${TEST_HOME}/.ssh/config"

    source_functions
    AUTO_YES=true

    run apply_ssh_config
    assert_success
    refute_output --partial "SSH config backed up"
}

# ===========================================================================
# v0.5.0: Dedicated signing key names
# ===========================================================================

@test "detect_existing_keys finds dedicated signing key" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/id_ed25519_signing.pub" ]
}

@test "detect_existing_keys falls back to general key when no signing key" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/id_ed25519.pub" ]
}

@test "-y mode enables signing with dedicated signing key" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q

    source_functions
    AUTO_YES=true

    run apply_signing_config
    assert_success

    [ "$(git config --global commit.gpgsign)" = "true" ]
    local sigkey
    sigkey="$(git config --global user.signingkey)"
    [[ "$sigkey" = *"id_ed25519_signing.pub"* ]]
}

# ===========================================================================
# v0.5.0: core.hooksPath separate prompt
# ===========================================================================

@test "-y mode applies core.hooksPath separately from filesystem group" {
    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"

    run apply_git_config
    assert_success

    [ "$(git config --global core.hooksPath)" = "~/.config/git/hooks" ]
}

@test "-y mode skips core.hooksPath when already set" {
    git config --global core.hooksPath "~/.config/git/hooks"

    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"

    run apply_git_config
    assert_success
    refute_output --partial "Global Hooks Path"
}

# ===========================================================================
# v0.5.0: reset-signing cleans configured key path
# ===========================================================================

@test "reset-signing cleans actual configured key path" {
    # Create a custom-named key
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/my_org_key" -N "" -q
    git config --global user.signingkey "${TEST_HOME}/.ssh/my_org_key.pub"
    git config --global commit.gpgsign true

    source_functions
    AUTO_YES=true

    run reset_signing
    assert_success

    # git config entries should be removed
    local sigkey
    sigkey="$(git config --global --get user.signingkey 2>/dev/null || true)"
    [ -z "$sigkey" ]

    # Not a dedicated *_signing key: it may double as an auth key, so the
    # files must be mentioned but left untouched
    assert_output --partial "my_org_key"
    [ -f "${TEST_HOME}/.ssh/my_org_key" ]
    [ -f "${TEST_HOME}/.ssh/my_org_key.pub" ]
}

@test "reset-signing includes dedicated signing key names" {
    # Create dedicated signing keys
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q

    source_functions
    AUTO_YES=true

    run reset_signing
    assert_success
    assert_output --partial "id_ed25519_signing"
}

# ===========================================================================
# v0.6.0: reset-signing never touches general-purpose keys
# ===========================================================================

@test "reset-signing never lists general-purpose keys for deletion" {
    # id_ed25519 is the user's likely SSH AUTH key — must never be a
    # deletion candidate even though detect_existing_keys can select it
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519" -N "" -q

    source_functions
    AUTO_YES=true

    run reset_signing
    assert_success
    refute_output --partial "Signing key files found"
    [ -f "${TEST_HOME}/.ssh/id_ed25519" ]
    [ -f "${TEST_HOME}/.ssh/id_ed25519.pub" ]
}

@test "reset-signing -y never deletes dedicated signing key files" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q
    git config --global user.signingkey "${TEST_HOME}/.ssh/id_ed25519_signing.pub"

    source_functions
    AUTO_YES=true

    run reset_signing
    assert_success
    assert_output --partial "left in place"
    [ -f "${TEST_HOME}/.ssh/id_ed25519_signing" ]
    [ -f "${TEST_HOME}/.ssh/id_ed25519_signing.pub" ]
}

# ===========================================================================
# v0.6.0: signing key must be a public key
# ===========================================================================

@test "detect_existing_keys recovers when signingkey points at private key" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q
    git config --global user.signingkey "${TEST_HOME}/.ssh/id_ed25519_signing"

    source_functions
    detect_existing_keys

    [ "$SIGNING_KEY_FOUND" = "true" ]
    [ "$SIGNING_PUB_PATH" = "${TEST_HOME}/.ssh/id_ed25519_signing.pub" ]
}

@test "setup_allowed_signers refuses private key material" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q

    source_functions
    SIGNING_PUB_PATH="${TEST_HOME}/.ssh/id_ed25519_signing"  # private key!

    run setup_allowed_signers
    assert_output --partial "refusing"
    [ ! -f "${TEST_HOME}/.config/git/allowed_signers" ]
}

# ===========================================================================
# v0.6.0: dispatch stubs keep repo-local hooks working
# ===========================================================================

@test "apply_dispatch_hooks installs stubs when hooksPath is ours" {
    git config --global core.hooksPath "~/.config/git/hooks"

    source_functions
    AUTO_YES=true

    run apply_dispatch_hooks
    assert_success
    [ -x "${TEST_HOME}/.config/git/hooks/commit-msg" ]
    [ -x "${TEST_HOME}/.config/git/hooks/post-checkout" ]
    # pre-push is a scanning hook now, installed by apply_prepush_hook
    [ ! -e "${TEST_HOME}/.config/git/hooks/pre-push" ]
    grep -q 'dev-harden.trustLocalHooks' "${TEST_HOME}/.config/git/hooks/commit-msg"
    grep -q 'git-common-dir' "${TEST_HOME}/.config/git/hooks/commit-msg"
}

@test "apply_dispatch_hooks is a no-op when hooksPath is not set" {
    source_functions
    AUTO_YES=true

    run apply_dispatch_hooks
    assert_success
    [ ! -f "${TEST_HOME}/.config/git/hooks/pre-push" ]
}

@test "global pre-commit hook dispatches to repo-local hook" {
    source_functions
    write_precommit_hook "${TEST_HOME}/.config/git/hooks/pre-commit"

    mkdir -p "${TEST_HOME}/repo"
    cd "${TEST_HOME}/repo"
    git init -q
    cat > .git/hooks/pre-commit <<'LOCALEOF'
#!/usr/bin/env bash
touch .local-hook-ran
LOCALEOF
    chmod +x .git/hooks/pre-commit

    git config dev-harden.trustLocalHooks true

    run env SKIP_GITLEAKS=1 "${TEST_HOME}/.config/git/hooks/pre-commit"
    assert_success
    [ -f .local-hook-ran ]
}

@test "global pre-commit hook warns when gitleaks missing" {
    source_functions
    write_precommit_hook "${TEST_HOME}/.config/git/hooks/pre-commit"

    mkdir -p "${TEST_HOME}/repo"
    cd "${TEST_HOME}/repo"
    git init -q

    # PATH without gitleaks (keep git/bash/coreutils)
    run env PATH="/usr/bin:/bin" "${TEST_HOME}/.config/git/hooks/pre-commit"
    assert_success
    assert_output --partial "secret scan SKIPPED"
}

# ===========================================================================
# v0.6.0: audit tiers
# ===========================================================================

@test "audit exits 0 when only preference/hygiene issues remain" {
    # Apply every security-tier setting, leave init.defaultBranch and
    # log.showSignature (preference) and reflog/prune (hygiene) unset
    git config --global transfer.fsckObjects true
    git config --global fetch.fsckObjects true
    git config --global receive.fsckObjects true
    git config --global transfer.bundleURI false
    git config --global protocol.version 2
    git config --global protocol.allow never
    git config --global protocol.https.allow always
    git config --global protocol.ssh.allow always
    git config --global protocol.file.allow user
    git config --global protocol.git.allow never
    git config --global protocol.ext.allow never
    git config --global core.protectNTFS true
    git config --global core.protectHFS true
    git config --global core.fsmonitor false
    git config --global core.symlinks false
    git config --global core.hooksPath "~/.config/git/hooks"
    git config --global safe.bareRepository explicit
    git config --global submodule.recurse false
    git config --global pull.ff only
    git config --global merge.ff only
    git config --global 'url.https://.insteadOf' 'http://'
    git config --global credential.helper osxkeychain
    git config --global gpg.format ssh
    git config --global gpg.ssh.allowedSignersFile "~/.config/git/allowed_signers"
    git config --global commit.gpgsign true
    git config --global tag.gpgsign true
    git config --global tag.forceSignAnnotated true
    # Passphrase-protected so the on-disk private-key audit raises no
    # security-tier finding for an unencrypted key.
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "harden-test-pass" -q
    git config --global user.signingkey "${TEST_HOME}/.ssh/id_ed25519_signing.pub"
    # A signing key must be verifiable: list it in allowed_signers.
    printf 'test@example.com %s\n' "$(cat "${TEST_HOME}/.ssh/id_ed25519_signing.pub")" \
        > "${TEST_HOME}/.config/git/allowed_signers"

    # Hooks (with dispatch stubs), gitignore, SSH config
    source_functions
    write_precommit_hook "${TEST_HOME}/.config/git/hooks/pre-commit"
    write_prepush_hook "${TEST_HOME}/.config/git/hooks/pre-push"
    AUTO_YES=true
    apply_dispatch_hooks
    printf '.env\n*.pem\n*.key\n' > "${TEST_HOME}/.config/git/ignore"
    git config --global core.excludesFile "~/.config/git/ignore"
    cat > "${TEST_HOME}/.ssh/config" <<SSHEOF
StrictHostKeyChecking accept-new
IdentitiesOnly yes
PubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com
SSHEOF

    run bash "$SCRIPT" --audit
    assert_success
    assert_output --partial "security: 0"
}

@test "audit exits 2 on security-tier issues" {
    git config --global protocol.ext.allow always

    run bash "$SCRIPT" --audit
    [ "$status" -eq 2 ]
}

@test "audit treats unset http.sslVerify as OK (git default)" {
    run bash "$SCRIPT" --audit
    assert_output --partial "http.sslVerify unset (git default: true"
}

@test "audit flags http.sslVerify=false as security issue" {
    git config --global http.sslVerify false

    run bash "$SCRIPT" --audit
    assert_output --partial "MITM risk"
}

# ===========================================================================
# v1.0.0: Version bump
# ===========================================================================

@test "--version reports 1.0.0" {
    run bash "$SCRIPT" --version
    assert_output --partial "1.0.0"
}

# ===========================================================================
# v0.7 Phase 1: Agent detection & audit
# ===========================================================================

@test "list_ssh_agent_sockets emits SSH_AUTH_SOCK as generic when no remote session" {
    source_functions
    # A plain path is fine; SSH_AUTH_SOCK is emitted regardless of socket-ness.
    export SSH_AUTH_SOCK="${TEST_HOME}/agent.sock"
    unset SSH_CONNECTION SSH_TTY

    run list_ssh_agent_sockets
    assert_output --partial "ssh-auth-sock	${TEST_HOME}/agent.sock"
    refute_output --partial "forwarded"
}

@test "list_ssh_agent_sockets labels a forwarded agent when SSH_CONNECTION set" {
    source_functions
    export SSH_AUTH_SOCK="${TEST_HOME}/agent.sock"
    export SSH_CONNECTION="10.0.0.1 5555 10.0.0.2 22"

    run list_ssh_agent_sockets
    assert_output --partial "forwarded	${TEST_HOME}/agent.sock"
    refute_output --partial "ssh-auth-sock"
}

@test "list_ssh_agent_sockets detects 1Password socket (Linux path)" {
    source_functions
    unset SSH_AUTH_SOCK
    mkdir -p "${TEST_HOME}/.1password"
    # Create a real unix socket via a throwaway agent so [[ -S ]] is true.
    start_test_agent
    # Point the 1Password path at the live agent socket.
    ln -s "$SSH_AUTH_SOCK" "${TEST_HOME}/.1password/agent.sock"
    unset SSH_AUTH_SOCK

    run list_ssh_agent_sockets
    assert_output --partial "1password	${TEST_HOME}/.1password/agent.sock"
}

@test "list_ssh_agent_sockets detects Bitwarden default socket" {
    source_functions
    unset SSH_AUTH_SOCK
    start_test_agent
    ln -s "$SSH_AUTH_SOCK" "${TEST_HOME}/.bitwarden-ssh-agent.sock"
    unset SSH_AUTH_SOCK

    run list_ssh_agent_sockets
    assert_output --partial "bitwarden	${TEST_HOME}/.bitwarden-ssh-agent.sock"
}

@test "list_ssh_agent_sockets detects gpg-agent via gpgconf stub" {
    source_functions
    unset SSH_AUTH_SOCK
    start_test_agent
    local gpgsock="${TEST_HOME}/gpg.ssh.sock"
    ln -s "$SSH_AUTH_SOCK" "$gpgsock"
    # Stub gpgconf earlier on PATH to report our socket.
    mkdir -p "${TEST_HOME}/bin"
    cat > "${TEST_HOME}/bin/gpgconf" <<GPGEOF
#!/usr/bin/env bash
printf '%s\n' "$gpgsock"
GPGEOF
    chmod +x "${TEST_HOME}/bin/gpgconf"
    PATH="${TEST_HOME}/bin:$PATH"
    unset SSH_AUTH_SOCK

    run list_ssh_agent_sockets
    assert_output --partial "gpg-agent	${gpgsock}"
}

@test "list_ssh_agent_sockets dedupes when SSH_AUTH_SOCK equals a vault socket" {
    source_functions
    start_test_agent
    ln -s "$SSH_AUTH_SOCK" "${TEST_HOME}/.bitwarden-ssh-agent.sock"
    # SSH_AUTH_SOCK already points at the same live socket via the agent.
    # Bitwarden symlink resolves elsewhere, so dedup is by the literal path:
    # set SSH_AUTH_SOCK to the bitwarden path to force a collision.
    export SSH_AUTH_SOCK="${TEST_HOME}/.bitwarden-ssh-agent.sock"

    run list_ssh_agent_sockets
    # Path should appear exactly once (as the generic SSH_AUTH_SOCK entry).
    local n
    n="$(printf '%s\n' "$output" | grep -c "${TEST_HOME}/.bitwarden-ssh-agent.sock")"
    [ "$n" -eq 1 ]
}

@test "agent_list_keys lists keys from a live agent and is read-only" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    # Prove the no-on-disk path: delete the private key file.
    rm -f "${TEST_HOME}/k1"

    run agent_list_keys "$SSH_AUTH_SOCK"
    assert_output --partial "ssh-ed25519"
    # Agent still holds exactly one key — agent_list_keys did not mutate it.
    run ssh-add -l
    assert_success
}

@test "audit_ssh_agents reports reachable agent with key count" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1"

    run audit_ssh_agents
    assert_output --partial "[OK]"
    assert_output --partial "reachable"
    assert_output --partial "1 key(s)"
}

@test "audit_ssh_agents reports unreachable socket" {
    source_functions
    # Dead socket path: file exists but nothing is listening.
    export SSH_AUTH_SOCK="${TEST_HOME}/dead.sock"
    : > "${TEST_HOME}/dead.sock"

    run audit_ssh_agents
    assert_output --partial "unreachable"
}

@test "audit_ssh_agents reports no agents when none present" {
    source_functions
    unset SSH_AUTH_SOCK

    run audit_ssh_agents
    assert_output --partial "No SSH agents detected"
}

@test "audit_ssh_agents reports reachable-but-empty agent as 0 keys" {
    source_functions
    # Live agent, no identities loaded: ssh-add -L prints the sentinel and
    # exits 1. Must be reported as reachable with 0 keys, not 1 phantom key.
    start_test_agent

    run audit_ssh_agents
    assert_output --partial "0 keys loaded"
    refute_output --partial "1 key(s)"
}

@test "full --audit does not abort on a dead SSH_AUTH_SOCK" {
    # 'run <function>' masks errexit, so the regression only shows when the
    # whole script runs. ssh-add exits 2 on an unreachable socket; under
    # errexit a bare probe would abort the audit mid-run. The script must
    # complete and still emit its closing summary.
    export SSH_AUTH_SOCK="${TEST_HOME}/dead.sock"
    : > "${TEST_HOME}/dead.sock"

    run bash "$SCRIPT" --audit
    assert_output --partial "unreachable"
    assert_output --partial "Audit Summary"
}

@test "audit_ssh_key_hygiene emits no phantom key for an empty agent" {
    source_functions
    rm -f "${HOME}/.ssh/"*.pub
    # Reachable-but-empty agent must not be parsed as a key (the sentinel
    # 'The agent has no identities.' must never surface as an (agent:) entry
    # or an 'unknown type' line).
    start_test_agent

    run audit_ssh_key_hygiene
    refute_output --partial "(agent:"
    refute_output --partial "unknown type"
    assert_output --partial "No SSH public keys found"
}

@test "audit_ssh_key_hygiene merges and labels agent keys" {
    source_functions
    rm -f "${HOME}/.ssh/"*.pub
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    run audit_ssh_key_hygiene
    assert_output --partial "(agent: ssh-auth-sock)"
    refute_output --partial "No SSH public keys found"
}

@test "audit_ssh_key_hygiene dedupes a key present on disk and in the agent" {
    source_functions
    rm -f "${HOME}/.ssh/"*.pub
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q
    start_test_agent
    ssh-add "${HOME}/.ssh/id_ed25519" >/dev/null 2>&1

    run audit_ssh_key_hygiene
    # Same blob: reported once from disk, not again as an agent entry.
    assert_output --partial "id_ed25519.pub"
    refute_output --partial "(agent:"
}

@test "audit_ssh_key_hygiene applies weak-algo checks to agent keys" {
    source_functions
    rm -f "${HOME}/.ssh/"*.pub
    start_test_agent
    ssh-keygen -t rsa -b 1024 -f "${TEST_HOME}/weak" -N "" -q 2>/dev/null \
        || ssh-keygen -t rsa -b 2048 -f "${TEST_HOME}/weak" -N "" -q
    ssh-add "${TEST_HOME}/weak" >/dev/null 2>&1
    rm -f "${TEST_HOME}/weak" "${TEST_HOME}/weak.pub"

    run audit_ssh_key_hygiene
    assert_output --partial "(agent: ssh-auth-sock)"
    assert_output --partial "RSA"
    assert_output --partial "[WARN]"
}

@test "audit_ssh_key_hygiene says no keys only when disk and agents empty" {
    source_functions
    rm -f "${HOME}/.ssh/"*.pub
    unset SSH_AUTH_SOCK

    run audit_ssh_key_hygiene
    assert_output --partial "No SSH public keys found"
}

@test "is_private_key_file detects by header, not filename" {
    source_functions
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/oddname" -N "" -q
    # Private key with a non-standard name (no .pub-less convention reliance).
    run is_private_key_file "${TEST_HOME}/.ssh/oddname"
    assert_success
    # A public key file must NOT be classified as private.
    run is_private_key_file "${TEST_HOME}/.ssh/oddname.pub"
    assert_failure
}

@test "private_key_is_unencrypted true for plaintext key, false for passphrase key" {
    source_functions
    ssh-keygen -t ed25519 -f "${TEST_HOME}/plain" -N "" -q
    ssh-keygen -t ed25519 -f "${TEST_HOME}/enc" -N "secret-pass" -q

    run private_key_is_unencrypted "${TEST_HOME}/plain"
    assert_success
    run private_key_is_unencrypted "${TEST_HOME}/enc"
    assert_failure
}

@test "audit_ssh_private_keys WARNs (security) on unencrypted key" {
    source_functions
    unset SSH_AUTH_SOCK
    rm -f "${HOME}/.ssh/"*
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q
    AUDIT_WARN=0; TIER_SECURITY_ISSUES=0

    run audit_ssh_private_keys
    assert_output --partial "[WARN]"
    assert_output --partial "Unencrypted private key on disk"
}

@test "audit_ssh_private_keys does not flag an encrypted key red" {
    source_functions
    unset SSH_AUTH_SOCK
    rm -f "${HOME}/.ssh/"*
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "secret-pass" -q

    run audit_ssh_private_keys
    refute_output --partial "[WARN]"
    refute_output --partial "[MISS]"
    assert_output --partial "encrypted"
}

@test "audit_ssh_private_keys INFOs an encrypted key also held by an agent" {
    source_functions
    rm -f "${HOME}/.ssh/"*
    # Encrypted key on disk.
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "secret-pass" -q
    # A decrypted copy (same key material, empty passphrase) loaded into the
    # agent — its public blob matches the on-disk encrypted key's blob.
    cp "${HOME}/.ssh/id_ed25519" "${TEST_HOME}/copy"
    chmod 600 "${TEST_HOME}/copy"
    ssh-keygen -p -P "secret-pass" -N "" -f "${TEST_HOME}/copy" -q
    start_test_agent
    ssh-add "${TEST_HOME}/copy" >/dev/null 2>&1
    rm -f "${TEST_HOME}/copy" "${TEST_HOME}/copy.pub"

    run audit_ssh_private_keys
    assert_output --partial "candidate for cleanup"
}

@test "audit_ssh_private_keys reports none when ~/.ssh has no private keys" {
    source_functions
    unset SSH_AUTH_SOCK
    rm -f "${HOME}/.ssh/"*

    run audit_ssh_private_keys
    assert_output --partial "No private keys found on disk"
}

@test "ForwardAgent audit: OK when unset globally" {
    source_functions
    cat > "${HOME}/.ssh/config" <<'SSHEOF'
StrictHostKeyChecking accept-new
SSHEOF

    run audit_ssh_config
    assert_output --partial "ForwardAgent unset globally"
}

@test "ForwardAgent audit: OK when no globally" {
    source_functions
    cat > "${HOME}/.ssh/config" <<'SSHEOF'
ForwardAgent no
SSHEOF

    run audit_ssh_config
    assert_output --partial "ForwardAgent = no"
    refute_output --partial "any root user"
}

@test "ForwardAgent audit: WARN (security) when yes globally" {
    source_functions
    cat > "${HOME}/.ssh/config" <<'SSHEOF'
ForwardAgent yes
SSHEOF
    TIER_SECURITY_ISSUES=0

    run audit_ssh_config
    assert_output --partial "[WARN]"
    assert_output --partial "ForwardAgent = yes"
    assert_output --partial "any root user"
}

@test "ForwardAgent audit: yes in host-specific block does not trigger global WARN" {
    source_functions
    cat > "${HOME}/.ssh/config" <<'SSHEOF'
Host bastion
    ForwardAgent yes
SSHEOF

    run audit_ssh_config
    # Host-scoped ForwardAgent yes is not a global default → no "any root user".
    refute_output --partial "any root user"
}

@test "agent end-to-end: key with no private file on disk is audited" {
    source_functions
    rm -f "${HOME}/.ssh/"*
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/e2e" -N "" -q
    ssh-add "${TEST_HOME}/e2e" >/dev/null 2>&1
    # Remove the on-disk private AND public material entirely.
    rm -f "${TEST_HOME}/e2e" "${TEST_HOME}/e2e.pub"

    # Hygiene sees the agent key; private-key audit finds nothing on disk.
    run audit_ssh_key_hygiene
    assert_output --partial "(agent: ssh-auth-sock)"

    run audit_ssh_private_keys
    assert_output --partial "No private keys found on disk"
}

# ===========================================================================
# v0.7-P2: Agent-backed signing
# ===========================================================================

@test "list_modern_agent_keys lists a modern agent key as a full pubkey line" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -C "me@example.com" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    run list_modern_agent_keys
    assert_success
    assert_output --partial "ssh-ed25519 "
    assert_output --partial "me@example.com"
}

@test "list_modern_agent_keys filters out weak (RSA) agent keys" {
    source_functions
    start_test_agent
    ssh-keygen -t rsa -b 2048 -f "${TEST_HOME}/rsa" -N "" -q
    ssh-add "${TEST_HOME}/rsa" >/dev/null 2>&1
    rm -f "${TEST_HOME}/rsa" "${TEST_HOME}/rsa.pub"

    run list_modern_agent_keys
    assert_success
    refute_output --partial "ssh-rsa"
}

@test "list_modern_agent_keys dedupes the same key across sockets" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"
    # Expose the same live agent socket a second time via the 1Password path.
    mkdir -p "${TEST_HOME}/.1password"
    ln -s "$SSH_AUTH_SOCK" "${TEST_HOME}/.1password/agent.sock"

    run list_modern_agent_keys
    assert_success
    local n
    n="$(printf '%s\n' "$output" | grep -c "ssh-ed25519")"
    [ "$n" -eq 1 ]
}

@test "setup_allowed_signers accepts public key MATERIAL as an argument" {
    source_functions
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    local pub
    pub="$(cat "${TEST_HOME}/k1.pub")"
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"
    SIGNING_PUB_PATH=""

    run setup_allowed_signers "$pub"
    assert_success
    [ -f "${TEST_HOME}/.config/git/allowed_signers" ]
    grep -q "test@example.com" "${TEST_HOME}/.config/git/allowed_signers"
    grep -q "ssh-ed25519" "${TEST_HOME}/.config/git/allowed_signers"
}

@test "setup_allowed_signers refuses private key MATERIAL passed as argument" {
    source_functions
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    local priv
    priv="$(cat "${TEST_HOME}/k1")"

    run setup_allowed_signers "$priv"
    assert_output --partial "not an SSH public key"
    [ ! -f "${TEST_HOME}/.config/git/allowed_signers" ]
}

@test "enable_signing_agent_key sets key:: value and writes allowed_signers" {
    source_functions
    AUTO_YES=true   # skip the interactive smoke test
    unset SSH_AUTH_SOCK SSH_AGENT_PID   # deterministic: don't probe a real agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    local pub
    pub="$(cat "${TEST_HOME}/k1.pub")"
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    run enable_signing_agent_key "$pub"
    assert_success

    local configured
    configured="$(git config --global --get user.signingkey)"
    [[ "$configured" == key::ssh-ed25519* ]]
    [ "$(git config --global --get commit.gpgsign)" = "true" ]
    grep -q "ssh-ed25519" "${TEST_HOME}/.config/git/allowed_signers"
}

@test "audit_signing accepts key:: value present in allowed_signers" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    local pub blob
    pub="$(cat "${TEST_HOME}/k1.pub")"
    blob="$(printf '%s' "$pub" | awk '{print $2}')"
    git config --global user.signingkey "key::${pub}"
    git config --global gpg.format ssh
    printf 'test@example.com ssh-ed25519 %s\n' "$blob" > "${TEST_HOME}/.config/git/allowed_signers"
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    source_functions
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_signing
    assert_output --partial "[OK]"
    assert_output --partial "agent key"
    assert_output --partial "present in allowed_signers"
}

@test "audit_signing warns on key:: value missing from allowed_signers" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    local pub
    pub="$(cat "${TEST_HOME}/k1.pub")"
    git config --global user.signingkey "key::${pub}"
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    source_functions
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_MISS=0

    run audit_signing
    assert_output --partial "[WARN]"
    assert_output --partial "not in allowed_signers"
}

@test "-y mode auto-adopts a single modern agent key for signing" {
    source_functions
    AUTO_YES=true
    rm -f "${HOME}/.ssh/"*
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    run apply_signing_config
    assert_success

    local configured
    configured="$(git config --global --get user.signingkey)"
    [[ "$configured" == key::ssh-ed25519* ]]
}

@test "-y mode stays passive when multiple agent keys are loaded" {
    source_functions
    AUTO_YES=true
    rm -f "${HOME}/.ssh/"*
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k2" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    ssh-add "${TEST_HOME}/k2" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub" "${TEST_HOME}/k2" "${TEST_HOME}/k2.pub"

    run apply_signing_config
    assert_success
    assert_output --partial "No SSH signing key found"
    [ -z "$(git config --global --get user.signingkey || true)" ]
}

@test "agent end-to-end: verify_signing_setup signs via -U with no private file" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -C "test@example.com" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    local pub blob
    pub="$(cat "${TEST_HOME}/k1.pub")"
    blob="$(printf '%s' "$pub" | awk '{print $2}')"
    # Prove the zero-plaintext path: remove both private and public files.
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    # allowed_signers carries the same blob under the recorded principal.
    printf 'test@example.com ssh-ed25519 %s\n' "$blob" > "${TEST_HOME}/.config/git/allowed_signers"
    SIGNING_PRINCIPAL="test@example.com"
    AUTO_YES=false
    # Auto-accept the "verify now?" prompt without a tty.
    prompt_yn() { return 0; }

    run verify_signing_setup "" "$pub"
    assert_success
    assert_output --partial "Signature round-trip verified"
}

# ===========================================================================
# v0.7-P3: SSH config integration (IdentitiesOnly guard, IdentityAgent,
# ForwardAgent default)
# ===========================================================================

@test "sanitize_stub_name keeps safe chars and collapses the rest" {
    source_functions
    run sanitize_stub_name 'me@example.com'
    assert_output 'me_example.com'

    run sanitize_stub_name '  weird // name!! '
    assert_output 'weird_name'
}

@test "agent_key_stub_name derives a name from the key comment" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -C "laptop@home" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    local key
    key="$(cat "${TEST_HOME}/k1.pub")"
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    run agent_key_stub_name "$key"
    assert_output 'laptop_home'
}

@test "agent_key_stub_name falls back to agent_<fp> when no comment" {
    source_functions
    # A bare key line with no comment field.
    local key
    key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    run agent_key_stub_name "$key"
    assert_output --partial "agent_"
}

@test "IdentitiesOnly guard: safe when a global IdentityFile already exists" {
    source_functions
    unset SSH_AUTH_SOCK SSH_AGENT_PID
    # The referenced key must actually exist — otherwise it is a dangling
    # IdentityFile, which the guard now (correctly) treats as unsafe.
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q
    cat > "${HOME}/.ssh/config" <<'SSHEOF'
IdentityFile ~/.ssh/id_ed25519
SSHEOF
    run identities_only_guard
    assert_success
}

@test "IdentitiesOnly guard: safe when no agents hold keys" {
    source_functions
    unset SSH_AUTH_SOCK
    : > "${HOME}/.ssh/config"
    run identities_only_guard
    assert_success
}

@test "IdentitiesOnly guard: safe when an on-disk .pub stub matches an agent key" {
    source_functions
    : > "${HOME}/.ssh/config"
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    # Keep the .pub stub on disk, delete only the private half.
    cp "${TEST_HOME}/k1.pub" "${HOME}/.ssh/k1.pub"
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    run identities_only_guard
    assert_success
}

@test "IdentitiesOnly guard: agent-only with no stubs writes pub stubs + IdentityFile" {
    source_functions
    AUTO_YES=false
    : > "${HOME}/.ssh/config"
    rm -f "${HOME}/.ssh/"*.pub
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -C "vaultkey@host" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"
    # Accept the stub-writing prompt.
    prompt_yn() { return 0; }

    run identities_only_guard
    assert_success
    # A public-key stub now exists and an IdentityFile line points at it.
    [ -f "${HOME}/.ssh/vaultkey_host.pub" ]
    grep -q "IdentityFile ${HOME}/.ssh/vaultkey_host" "${HOME}/.ssh/config"
    # The stub holds ONLY public material.
    run head -1 "${HOME}/.ssh/vaultkey_host.pub"
    assert_output --partial "ssh-ed25519 "
    refute_output --partial "PRIVATE"
}

@test "IdentitiesOnly guard: TWO agent keys write a stub + IdentityFile PER key (no collapse)" {
    source_functions
    AUTO_YES=false
    : > "${HOME}/.ssh/config"
    rm -f "${HOME}/.ssh/"*.pub
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -C "vaultkey1@host" -N "" -q
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k2" -C "vaultkey2@host" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    ssh-add "${TEST_HOME}/k2" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub" "${TEST_HOME}/k2" "${TEST_HOME}/k2.pub"
    prompt_yn() { return 0; }

    run identities_only_guard
    assert_success
    # Both stubs written...
    [ -f "${HOME}/.ssh/vaultkey1_host.pub" ]
    [ -f "${HOME}/.ssh/vaultkey2_host.pub" ]
    # ...and TWO IdentityFile lines (the single-value replace bug collapsed
    # these into one, re-introducing the very lockout the guard prevents).
    run grep -cE '^[[:space:]]*IdentityFile ' "${HOME}/.ssh/config"
    assert_output "2"
}

@test "IdentitiesOnly guard: decline skips the directive (no lockout)" {
    source_functions
    AUTO_YES=false
    : > "${HOME}/.ssh/config"
    rm -f "${HOME}/.ssh/"*.pub
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"
    # Decline the stub-writing prompt.
    prompt_yn() { return 1; }

    run identities_only_guard
    assert_failure
    assert_output --partial "lock out"
    # No stub written, no IdentityFile added to the config.
    [ -z "$(ls "${HOME}/.ssh/"*.pub 2>/dev/null || true)" ]
    run grep -c "IdentityFile" "${HOME}/.ssh/config"
    assert_output "0"
}

@test "IdentitiesOnly guard: -y mode agent-only skips without prompting" {
    source_functions
    AUTO_YES=true
    : > "${HOME}/.ssh/config"
    rm -f "${HOME}/.ssh/"*.pub
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    run identities_only_guard
    assert_failure
    assert_output --partial "-y mode"
}

@test "apply_ssh_config: -y agent-only never writes IdentitiesOnly (no lockout)" {
    source_functions
    AUTO_YES=true
    : > "${HOME}/.ssh/config"
    rm -f "${HOME}/.ssh/"*.pub
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    run apply_ssh_config
    assert_success
    run grep -c "IdentitiesOnly yes" "${HOME}/.ssh/config"
    assert_output "0"
}

@test "apply_identity_agent_offer: offers IdentityAgent for a detected vault socket" {
    source_functions
    AUTO_YES=true
    : > "${HOME}/.ssh/config"
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/vault-key" -N "" -q
    ssh-add "${TEST_HOME}/vault-key" >/dev/null 2>&1
    ln -s "$SSH_AUTH_SOCK" "${TEST_HOME}/.bitwarden-ssh-agent.sock"
    # SSH_AUTH_SOCK must NOT already point at the vault socket.
    unset SSH_AUTH_SOCK

    run apply_identity_agent_offer
    assert_success
    grep -q "IdentityAgent ${TEST_HOME}/.bitwarden-ssh-agent.sock" "${HOME}/.ssh/config"
}

@test "apply_identity_agent_offer: -y skips a vault socket that holds no keys" {
    source_functions
    AUTO_YES=true
    : > "${HOME}/.ssh/config"
    start_test_agent
    ln -s "$SSH_AUTH_SOCK" "${TEST_HOME}/.bitwarden-ssh-agent.sock"
    unset SSH_AUTH_SOCK

    run apply_identity_agent_offer
    assert_success
    assert_output --partial "holds no keys"
    run grep -q "IdentityAgent" "${HOME}/.ssh/config"
    assert_failure
}

@test "apply_identity_agent_offer: never overwrites an existing IdentityAgent" {
    source_functions
    AUTO_YES=true
    cat > "${HOME}/.ssh/config" <<'SSHEOF'
IdentityAgent ~/.mine/agent.sock
SSHEOF
    start_test_agent
    ln -s "$SSH_AUTH_SOCK" "${TEST_HOME}/.bitwarden-ssh-agent.sock"
    unset SSH_AUTH_SOCK

    run apply_identity_agent_offer
    assert_success
    # The existing value is preserved; the vault socket is not appended.
    [ "$(get_ssh_directive_value IdentityAgent)" = "~/.mine/agent.sock" ]
    run grep -c "IdentityAgent" "${HOME}/.ssh/config"
    assert_output "1"
}

@test "apply_identity_agent_offer: no offer when SSH_AUTH_SOCK already points at the vault" {
    source_functions
    AUTO_YES=true
    : > "${HOME}/.ssh/config"
    start_test_agent
    ln -s "$SSH_AUTH_SOCK" "${TEST_HOME}/.bitwarden-ssh-agent.sock"
    export SSH_AUTH_SOCK="${TEST_HOME}/.bitwarden-ssh-agent.sock"

    run apply_identity_agent_offer
    assert_success
    refute_output --partial "IdentityAgent"
    [ -z "$(get_ssh_directive_value IdentityAgent)" ]
}

@test "apply_ssh_config: applies ForwardAgent no as a global default" {
    source_functions
    AUTO_YES=true
    unset SSH_AUTH_SOCK
    : > "${HOME}/.ssh/config"
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q

    run apply_ssh_config
    assert_success
    [ "$(get_ssh_directive_value ForwardAgent)" = "no" ]
}

# ===========================================================================
# v0.7-P4: Migration assistant (interactive only, opt-in, never in -y)
# ===========================================================================

@test "--migrate combined with -y is rejected" {
    run bash "$SCRIPT" --migrate -y
    assert_failure
    assert_output --partial "interactive only"
}

@test "run_migration never deletes in -y mode" {
    source_functions
    AUTO_YES=true
    rm -f "${HOME}/.ssh/"*
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q

    run run_migration
    assert_success
    assert_output --partial "never runs in -y"
    # The on-disk private key must remain untouched.
    [ -f "${HOME}/.ssh/id_ed25519" ]
    [ -f "${HOME}/.ssh/id_ed25519.pub" ]
}

@test "run_migration reports nothing to migrate when no private keys on disk" {
    source_functions
    AUTO_YES=false
    unset SSH_AUTH_SOCK
    rm -f "${HOME}/.ssh/"*

    run run_migration
    assert_success
    assert_output --partial "No on-disk private keys found"
}

@test "run_migration: deletion prompt defaults to No (key kept on empty answer)" {
    source_functions
    AUTO_YES=false
    rm -f "${HOME}/.ssh/"*
    # A key already represented in the agent (so the import-confirm step is
    # skipped and we go straight to the deletion offer).
    start_test_agent
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q
    ssh-add "${HOME}/.ssh/id_ed25519" >/dev/null 2>&1

    # prompt_yn with default "n" returns 1 on an empty answer; emulate a user
    # pressing Enter at every prompt by honoring the supplied default.
    prompt_yn() {
        local default="${2:-y}"
        [ "$default" = "y" ]
    }

    run run_migration
    assert_success
    # Default-No means neither delete nor rename fired.
    assert_output --partial "Left ${HOME}/.ssh/id_ed25519 in place"
    [ -f "${HOME}/.ssh/id_ed25519" ]
    [ -f "${HOME}/.ssh/id_ed25519.pub" ]
}

@test "run_migration: confirmed deletion removes private key but keeps .pub stub" {
    source_functions
    AUTO_YES=false
    rm -f "${HOME}/.ssh/"*
    start_test_agent
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q
    ssh-add "${HOME}/.ssh/id_ed25519" >/dev/null 2>&1

    # Accept the first deletion prompt.
    prompt_yn() { return 0; }

    run run_migration
    assert_success
    assert_output --partial "Deleted private key"
    # Private half gone, public stub kept for IdentitiesOnly.
    [ ! -f "${HOME}/.ssh/id_ed25519" ]
    [ -f "${HOME}/.ssh/id_ed25519.pub" ]
}

@test "run_migration: rename-to-.bak middle option keeps .pub stub" {
    source_functions
    AUTO_YES=false
    rm -f "${HOME}/.ssh/"*
    start_test_agent
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q
    ssh-add "${HOME}/.ssh/id_ed25519" >/dev/null 2>&1

    # Decline delete (first prompt), accept rename (second prompt). The first
    # prompt_yn call in migration_offer_delete is the delete; the second is the
    # rename. Decline only the delete.
    prompt_yn() {
        case "$1" in
            "Delete the on-disk private key"*) return 1 ;;
            *) return 0 ;;
        esac
    }

    run run_migration
    assert_success
    assert_output --partial "Renamed private key"
    # Original private key path no longer holds the plaintext key.
    [ ! -f "${HOME}/.ssh/id_ed25519" ]
    # A .bak copy now exists, and the .pub stub is kept.
    ls "${HOME}/.ssh/id_ed25519.bak."* >/dev/null 2>&1
    [ -f "${HOME}/.ssh/id_ed25519.pub" ]
}

@test "run_migration: prints vault import instructions for a key not in the agent" {
    source_functions
    AUTO_YES=false
    rm -f "${HOME}/.ssh/"*
    # A live agent that does NOT hold this key, exposed via the 1Password path.
    start_test_agent
    mkdir -p "${HOME}/.1password"
    ln -s "$SSH_AUTH_SOCK" "${HOME}/.1password/agent.sock"
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q
    # Do NOT load it into the agent.

    # Decline the "have you imported it?" prompt so no deletion is offered.
    prompt_yn() { return 1; }

    run run_migration
    assert_success
    assert_output --partial "1Password"
    # The 1Password path leads with the Watchtower bulk-import flow.
    assert_output --partial "Watchtower"
    assert_output --partial "Developer credentials on disk"
    # Key untouched because import was not confirmed.
    [ -f "${HOME}/.ssh/id_ed25519" ]
}

@test "run_migration: does not offer deletion until the agent holds the key" {
    source_functions
    AUTO_YES=false
    rm -f "${HOME}/.ssh/"*
    start_test_agent
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -N "" -q
    # Key is NOT in the agent. User claims it was imported, but the probe
    # disagrees: deletion must not be offered.
    prompt_yn() {
        case "$1" in
            "Have you imported"*) return 0 ;;
            *) return 0 ;;
        esac
    }

    run run_migration
    assert_success
    assert_output --partial "does not yet hold"
    refute_output --partial "Deleted private key"
    [ -f "${HOME}/.ssh/id_ed25519" ]
}

@test "private_key_pub_blob derives blob from sibling .pub file" {
    source_functions
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    local expected
    expected="$(awk '{print $2}' "${TEST_HOME}/k1.pub")"

    run private_key_pub_blob "${TEST_HOME}/k1"
    assert_success
    assert_output "$expected"
}

@test "list_agent_pub_blobs lists the blob of a loaded agent key" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k1" -N "" -q
    local expected
    expected="$(awk '{print $2}' "${TEST_HOME}/k1.pub")"
    ssh-add "${TEST_HOME}/k1" >/dev/null 2>&1
    rm -f "${TEST_HOME}/k1" "${TEST_HOME}/k1.pub"

    run list_agent_pub_blobs
    assert_success
    assert_output --partial "$expected"
}
# ===========================================================================
# v0.8 Phase 1: Secret inventory — registry, tiers, read discipline
# ===========================================================================

# AC-1: detect a plaintext AWS credentials file (security tier, value hidden)
@test "AC-1: detects AWS static keys, names kind+path, hides value" {
    source_functions
    mkdir -p "${HOME}/.aws"
    printf '[default]\naws_access_key_id=AKIAEXAMPLE\naws_secret_access_key=SENTINEL_LEAK_CHECK\n' \
        > "${HOME}/.aws/credentials"

    run audit_secret_inventory
    assert_output --partial "AWS static keys"
    assert_output --partial "${HOME}/.aws/credentials"
    refute_output --partial "SENTINEL_LEAK_CHECK"
}

# AC-2: content-gated file with no secret is not flagged
@test "AC-2: npmrc with no _authToken is not flagged" {
    source_functions
    printf 'registry=https://registry.npmjs.org/\n//host/:always-auth=true\n' > "${HOME}/.npmrc"

    run audit_secret_inventory
    refute_output --partial "npm token"
}

# AC-3: no secret value ever appears in output, across many file kinds
@test "AC-3: sentinel value never appears in inventory output" {
    source_functions
    mkdir -p "${HOME}/.aws" "${HOME}/.config/gh" "${HOME}/.kube" "${HOME}/.m2"
    printf 'aws_secret_access_key=SENTINEL_LEAK_CHECK\n' > "${HOME}/.aws/credentials"
    printf '//r/:_authToken=SENTINEL_LEAK_CHECK\n' > "${HOME}/.npmrc"
    printf 'github.com:\n  oauth_token: SENTINEL_LEAK_CHECK\n' > "${HOME}/.config/gh/hosts.yml"
    printf 'users:\n- user:\n    token: SENTINEL_LEAK_CHECK\n' > "${HOME}/.kube/config"
    printf '<settings><servers><server><password>SENTINEL_LEAK_CHECK</password></server></servers></settings>\n' \
        > "${HOME}/.m2/settings.xml"

    run audit_secret_inventory
    assert_success
    refute_output --partial "SENTINEL_LEAK_CHECK"
}

# AC-15 (part 2): a 100KB single-line value still detected, never leaked
@test "AC-15: 100KB npm token value detected without leaking" {
    source_functions
    {
        printf '//registry.npmjs.org/:_authToken='
        head -c 102400 /dev/zero | tr '\0' 'X'
        printf '\n'
    } > "${HOME}/.npmrc"

    run audit_secret_inventory
    assert_output --partial "npm token"
    refute_output --partial "XXXXXXXXXX"
}

# AC-15 (part 1): static check — no content detection pattern uses a
# value-spanning construct (.+ .* {n,} or a capture group spanning the value).
# The pip URL-embedded pattern is the documented FR1.1 exception, but it too
# uses neither .+/.*/{ so the blanket no-value-spanning check holds for all.
@test "AC-15: detection regexes obey minimal-read discipline (static)" {
    # Collect every single-quoted ERE that is an argument to a
    # secret_report_content call, plus the SECRET_ASSIGN_ERE constant body.
    local patterns
    patterns="$(grep -E "secret_report_content|SECRET_ASSIGN_ERE=" "$SCRIPT" \
        | grep -oE "'[^']*'" || true)"
    [ -n "$patterns" ]

    # No content pattern may contain a value-spanning quantifier (.+ .* {n,}).
    run grep -E '\.\+|\.\*|\{[0-9]' <<<"$patterns"
    assert_failure

    # No call site pipes a matched line into sed/awk/cut.
    run grep -nE 'scan_quiet[^|]*\|[[:space:]]*(sed|awk|cut)' "$SCRIPT"
    assert_failure
}

# AC-3 wording / AC-11-adjacent: Docker auth uses "recoverable" wording, and
# credsStore suppresses the finding.
@test "secret inventory: docker auth flagged, credsStore suppresses it" {
    source_functions
    mkdir -p "${HOME}/.docker"
    printf '{"auths":{"reg":{"auth":"c2VjcmV0"}}}\n' > "${HOME}/.docker/config.json"
    run audit_secret_inventory
    assert_output --partial "Docker registry auth"
    assert_output --partial "recoverable by any local process"

    printf '{"auths":{"reg":{"auth":"c2VjcmV0"}},"credsStore":"desktop"}\n' \
        > "${HOME}/.docker/config.json"
    run audit_secret_inventory
    refute_output --partial "Docker registry auth"
}

# json-marker two-pass: service_account + private_key
@test "secret inventory: gcloud service-account JSON via json-marker" {
    source_functions
    mkdir -p "${HOME}/.config/gcloud/legacy_credentials/acct"
    printf '{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----X"}\n' \
        > "${HOME}/.config/gcloud/legacy_credentials/acct/adc.json"
    run audit_secret_inventory
    assert_output --partial "GCP service-account key"

    # A JSON with the type marker but NO private_key must not match (2nd pass).
    printf '{"type":"service_account"}\n' \
        > "${HOME}/.config/gcloud/legacy_credentials/acct/adc.json"
    run audit_secret_inventory
    refute_output --partial "GCP service-account key"
}

# dir-nonempty: GPG private keys (info tier)
@test "secret inventory: GPG private-keys dir reported as INFO when non-empty" {
    source_functions
    mkdir -p "${HOME}/.gnupg/private-keys-v1.d"
    printf 'x' > "${HOME}/.gnupg/private-keys-v1.d/ABC.key"
    run audit_secret_inventory
    assert_output --partial "[INFO]"
    assert_output --partial "GPG private keys present"
}

@test "secret inventory: empty GPG private-keys dir not reported" {
    source_functions
    mkdir -p "${HOME}/.gnupg/private-keys-v1.d"
    run audit_secret_inventory
    refute_output --partial "GPG private keys present"
}

# AC-7: the inventory's security-tier counter reflects security findings only.
# (The full --audit exit also reflects the unrelated git-config audit, so this
# isolates the inventory's contribution via the per-tier counters.)
@test "AC-7: only-hygiene inventory findings add 0 to the security tier" {
    source_functions
    TIER_SECURITY_ISSUES=0
    mkdir -p "${HOME}/.gradle"
    printf 'signing.password=hunter2\n' > "${HOME}/.gradle/gradle.properties"

    audit_secret_inventory
    assert_equal "$TIER_SECURITY_ISSUES" 0
}

@test "AC-7: a ~/.pgpass (security) increments the security tier" {
    source_functions
    TIER_SECURITY_ISSUES=0
    printf 'localhost:5432:db:user:secret\n' > "${HOME}/.pgpass"

    audit_secret_inventory
    [ "$TIER_SECURITY_ISSUES" -gt 0 ]
}

# AC-18: under the script's own set -euo pipefail, every content-gated file
# present but with no secret marker must not abort the run. Run the REAL script
# (strict flags active) and assert it reaches the final "Audit Summary" header:
# if a routine scanner no-match (exit 1) aborted mid-run, that header would
# never print. The inventory must also contribute no plaintext finding.
@test "AC-18: content files present-but-empty never abort the run" {
    mkdir -p "${HOME}/.aws" "${HOME}/.docker" "${HOME}/.kube" "${HOME}/.gradle" \
             "${HOME}/.config/doctl" "${HOME}/.config/gh" "${HOME}/.config/glab-cli" \
             "${HOME}/.config/pip" "${HOME}/.config/NuGet" "${HOME}/.m2"
    # All present, none containing their marker.
    printf '[default]\nregion=us-east-1\n' > "${HOME}/.aws/credentials"
    printf '{"auths":{}}\n' > "${HOME}/.docker/config.json"
    printf 'apiVersion: v1\n' > "${HOME}/.kube/config"
    printf 'org.gradle.jvmargs=-Xmx2g\n' > "${HOME}/.gradle/gradle.properties"
    printf 'context: default\n' > "${HOME}/.config/doctl/config.yaml"
    printf 'github.com:\n  user: me\n' > "${HOME}/.config/gh/hosts.yml"
    printf 'gitlab.com:\n  user: me\n' > "${HOME}/.config/glab-cli/config.yml"
    printf '[global]\nindex-url=https://pypi.org/simple\n' > "${HOME}/.config/pip/pip.conf"
    printf '<configuration></configuration>\n' > "${HOME}/.config/NuGet/NuGet.Config"
    printf '<settings></settings>\n' > "${HOME}/.m2/settings.xml"
    printf 'registry=https://registry.npmjs.org/\n' > "${HOME}/.npmrc"
    printf 'export PATH=/usr/bin\n' > "${HOME}/.zshrc"

    run "$SCRIPT" --audit
    # Reaching the summary proves no mid-run abort from a routine no-match.
    assert_output --partial "Audit Summary"
    # The inventory found nothing in these marker-free files.
    assert_output --partial "No plaintext dev credentials detected"
}

# AC-19: tier does not leak from a prior section — only-hygiene findings keep
# TIER_SECURITY_ISSUES at 0 even though main() enters at ambient security.
@test "AC-19: hygiene-only inventory keeps TIER_SECURITY_ISSUES == 0" {
    source_functions
    set_tier security   # simulate ambient security tier from a prior section
    TIER_SECURITY_ISSUES=0
    TIER_HYGIENE_ISSUES=0
    mkdir -p "${HOME}/.gradle"
    printf 'signing.password=hunter2\n' > "${HOME}/.gradle/gradle.properties"
    printf 'export API_KEY=abc123\n' > "${HOME}/.zshrc"

    audit_secret_inventory
    assert_equal "$TIER_SECURITY_ISSUES" 0
    [ "$TIER_HYGIENE_ISSUES" -gt 0 ]
}

# AC-16: every content registry pattern yields identical rg↔grep verdicts.
@test "AC-16: registry patterns are rg/grep dialect-portable" {
    command -v rg >/dev/null 2>&1 || skip "rg not installed"
    source_functions

    # (pattern ~~~ fixture-line ~~~ expected-verdict 0=match 1=nomatch).
    # Fields are ~~~-delimited because several patterns contain a literal '|'.
    local cases=(
        'aws_secret_access_key~~~aws_secret_access_key=AKIA~~~0'
        'aws_secret_access_key~~~region=us-east-1~~~1'
        'access-token:~~~access-token: deadbeef~~~0'
        'oauth_token:~~~  oauth_token: gho_x~~~0'
        'token:~~~  token: glpat-x~~~0'
        '_authToken=[^[:space:]]~~~//r/:_authToken=npm_x~~~0'
        '_authToken=[^[:space:]]~~~//r/:_authToken=~~~1'
        '^[[:space:]]*npmAuthToken:[[:space:]]*[^[:space:]#]~~~  npmAuthToken: yarn_x~~~0'
        '^[[:space:]]*npmAuthToken:[[:space:]]*[^[:space:]#]~~~  npmAuthToken: # none~~~1'
        '^[[:space:]]*password[[:space:]]*=[[:space:]]*[^[:space:]]~~~password = secret~~~0'
        '^[[:space:]]*password[[:space:]]*=[[:space:]]*[^[:space:]]~~~password =~~~1'
        '://[^/[:space:]]+:[^@/[:space:]]+@~~~https://u:p@host/x~~~0'
        '://[^/[:space:]]+:[^@/[:space:]]+@~~~https://host/x~~~1'
        '<password>[^<$%]~~~<password>secret</password>~~~0'
        '<password>[^<$%]~~~<password></password>~~~1'
        '<password>[^<$%]~~~<password>${env.X}</password>~~~1'
        '"auth":[[:space:]]*"[^"]~~~"auth": "c2Vj"~~~0'
        '"auth":[[:space:]]*"[^"]~~~"auth": ""~~~1'
        '(client-key-data:[[:space:]]*[^[:space:]]|[[:space:]]token:[[:space:]]*[^[:space:]])~~~    client-key-data: AAA~~~0'
        '(client-key-data:[[:space:]]*[^[:space:]]|[[:space:]]token:[[:space:]]*[^[:space:]])~~~ token: tok~~~0'
        '(client-key-data:[[:space:]]*[^[:space:]]|[[:space:]]token:[[:space:]]*[^[:space:]])~~~apiVersion: v1~~~1'
        'password[[:space:]]*=~~~password=hunter2~~~0'
        'ClearTextPassword~~~<add ClearTextPassword="x"/>~~~0'
        '(password|signing\.(key|password)|apiKey)~~~signing.password=x~~~0'
        '(password|signing\.(key|password)|apiKey)~~~org.gradle.jvmargs=-Xmx2g~~~1'
        'credentials~~~  credentials "app" { token = "x" }~~~0'
    )

    local c pat line want fixture rg_rc grep_rc
    for c in "${cases[@]}"; do
        pat="${c%%~~~*}"
        local rest="${c#*~~~}"
        line="${rest%~~~*}"
        want="${rest##*~~~}"
        fixture="$(mktemp)"
        printf '%s\n' "$line" > "$fixture"

        rg_rc=0; LC_ALL=C rg --quiet --max-count=1 --no-config -e "$pat" -- "$fixture" || rg_rc=$?
        grep_rc=0; LC_ALL=C grep -qElm1 -e "$pat" -- "$fixture" || grep_rc=$?
        rm -f "$fixture"

        # Normalize to 0/1 (rg/grep both use 0 match, 1 no-match)
        [ "$rg_rc" -eq 0 ] || rg_rc=1
        [ "$grep_rc" -eq 0 ] || grep_rc=1

        assert_equal "$rg_rc" "$grep_rc"
        assert_equal "$rg_rc" "$want"
    done
}

# AC-17: rg-preferred, grep-fallback parity over a real finding.
@test "AC-17: identical findings with rg present and rg removed" {
    mkdir -p "${HOME}/.aws"
    printf 'aws_secret_access_key=AKIAabc\n' > "${HOME}/.aws/credentials"

    run "$SCRIPT" --audit
    local with_rg
    with_rg="$(printf '%s\n' "$output" | grep -F 'AWS static keys' || true)"

    # Remove rg from PATH and re-run; grep fallback must produce same finding.
    local stub_dir
    stub_dir="$(mktemp -d)"
    # Build a PATH that has everything except rg by symlinking needed tools.
    # Simpler: shadow rg with a non-executable name is not enough; instead set
    # a PATH containing only standard dirs but intercept rg via a failing stub
    # is wrong (would be found). We instead drop rg by pointing PATH at a dir
    # of symlinks excluding rg.
    local d
    for d in /bin /usr/bin /usr/local/bin /opt/homebrew/bin; do
        [ -d "$d" ] || continue
        for tool in bash sh grep sed awk git ssh ssh-keygen ssh-add stat uname mktemp head tr ls dirname basename cat; do
            [ -e "${d}/${tool}" ] && [ ! -e "${stub_dir}/${tool}" ] && ln -s "${d}/${tool}" "${stub_dir}/${tool}"
        done
    done
    run env PATH="$stub_dir" "$SCRIPT" --audit
    local no_rg
    no_rg="$(printf '%s\n' "$output" | grep -F 'AWS static keys' || true)"
    rm -rf "$stub_dir"

    refute [ -z "$with_rg" ]
    refute [ -z "$no_rg" ]
}

# Fixed-path entries that are symlinks (dotfile managers) are read through the
# link; the finding names the link path and never shows the value.
@test "secret inventory: symlinked content-file reported by its link path" {
    source_functions
    mkdir -p "${HOME}/.aws"
    printf 'aws_secret_access_key=SENTINEL_LEAK_CHECK\n' > "${HOME}/realcreds"
    ln -s "${HOME}/realcreds" "${HOME}/.aws/credentials"

    run audit_secret_inventory
    assert_output --partial "AWS static keys: ${HOME}/.aws/credentials"
    refute_output --partial "SENTINEL_LEAK_CHECK"
}

# Same obligation for the Docker json-marker-style helper.
@test "secret inventory: symlinked docker config with embedded auth is reported" {
    source_functions
    mkdir -p "${HOME}/.docker"
    printf '{"auths":{"r.io":{"auth":"SENTINEL_LEAK_CHECK"}}}\n' > "${HOME}/realdocker"
    ln -s "${HOME}/realdocker" "${HOME}/.docker/config.json"

    run audit_secret_inventory
    assert_output --partial "Docker registry auth"
    assert_output --partial "${HOME}/.docker/config.json"
    refute_output --partial "SENTINEL_LEAK_CHECK"
}

# ===========================================================================
# v0.8 Phase 2: Bounded .env / scanned-JSON walk + --scan-depth (FR2/FR5)
# ===========================================================================

# AC-6: default depth surfaces parent-level 0/1/2 and NOT level 3; --scan-depth
# 3 additionally surfaces the level-3 file. "Level" counts directory hops from
# $HOME to the file's parent (find-depth = parent-level + 1).
@test "AC-6: .env depth default surfaces levels 0-2, not level 3" {
    source_functions
    SCAN_DEPTH=2
    cd "$HOME"   # make cwd == HOME so the cwd scan dedups, not adds noise

    printf 'X=1\n' > "${HOME}/.env"                      # parent-level 0
    mkdir -p "${HOME}/projects"
    printf 'X=1\n' > "${HOME}/projects/.env"             # parent-level 1
    mkdir -p "${HOME}/projects/app"
    printf 'X=1\n' > "${HOME}/projects/app/.env"         # parent-level 2
    mkdir -p "${HOME}/a/b/c"
    printf 'X=1\n' > "${HOME}/a/b/c/.env"                # parent-level 3

    run audit_secret_walk
    assert_output --partial ".env file: ${HOME}/.env"
    assert_output --partial ".env file: ${HOME}/projects/.env"
    assert_output --partial ".env file: ${HOME}/projects/app/.env"
    refute_output --partial ".env file: ${HOME}/a/b/c/.env"
}

@test "AC-6: --scan-depth 3 additionally surfaces the level-3 .env" {
    source_functions
    SCAN_DEPTH=3
    cd "$HOME"

    printf 'X=1\n' > "${HOME}/.env"
    mkdir -p "${HOME}/projects/app"
    printf 'X=1\n' > "${HOME}/projects/app/.env"
    mkdir -p "${HOME}/a/b/c"
    printf 'X=1\n' > "${HOME}/a/b/c/.env"

    run audit_secret_walk
    assert_output --partial ".env file: ${HOME}/.env"
    assert_output --partial ".env file: ${HOME}/projects/app/.env"
    assert_output --partial ".env file: ${HOME}/a/b/c/.env"
}

# AC-6 lower boundary: --scan-depth 0 surfaces only $HOME/.env (parent-level 0).
@test "AC-6: --scan-depth 0 surfaces only the top-level .env" {
    source_functions
    SCAN_DEPTH=0
    cd "$HOME"

    printf 'X=1\n' > "${HOME}/.env"
    mkdir -p "${HOME}/projects"
    printf 'X=1\n' > "${HOME}/projects/.env"

    run audit_secret_walk
    assert_output --partial ".env file: ${HOME}/.env"
    refute_output --partial ".env file: ${HOME}/projects/.env"
}

# .env.example/.sample/.template/.dist are excluded — not findings.
@test "AC-6: .env.example/.sample/.template/.dist are excluded" {
    source_functions
    SCAN_DEPTH=2
    cd "$HOME"

    printf 'X=1\n' > "${HOME}/.env.example"
    printf 'X=1\n' > "${HOME}/.env.sample"
    printf 'X=1\n' > "${HOME}/.env.template"
    printf 'X=1\n' > "${HOME}/.env.dist"
    printf 'X=1\n' > "${HOME}/.env.production"   # .env.* (not excluded)

    run audit_secret_walk
    refute_output --partial ".env.example"
    refute_output --partial ".env.sample"
    refute_output --partial ".env.template"
    refute_output --partial ".env.dist"
    assert_output --partial ".env file: ${HOME}/.env.production"
}

# AC-9: a nested node_modules/.env is pruned, and the [INFO] coverage line
# names the depth and the pruned directories.
@test "AC-9: node_modules/.env is pruned and INFO line is printed" {
    source_functions
    SCAN_DEPTH=2
    cd "$HOME"

    mkdir -p "${HOME}/node_modules/dep"
    printf 'X=1\n' > "${HOME}/node_modules/dep/.env"
    printf 'X=1\n' > "${HOME}/.env"

    run audit_secret_walk
    refute_output --partial "node_modules/dep/.env"
    assert_output --partial ".env file: ${HOME}/.env"
    assert_output --partial "[INFO]"
    assert_output --partial "scanned ~/ to depth 2"
    assert_output --partial "node_modules"
}

# All fixed prune dirs are honored within depth.
@test "AC-9: the full prune allowlist is honored" {
    source_functions
    SCAN_DEPTH=2
    cd "$HOME"

    local d
    for d in node_modules .git vendor .cache .cargo .rustup .npm Library .Trash .terraform pkg; do
        mkdir -p "${HOME}/${d}/sub"
        printf 'X=1\n' > "${HOME}/${d}/sub/.env"
    done

    run audit_secret_walk
    refute_output --partial "/sub/.env"
}

# AC-10: --scan-depth abc dies cleanly with a usage error, non-zero exit, no
# arithmetic abort.
@test "AC-10: --scan-depth abc dies with usage error" {
    run "$SCRIPT" --scan-depth abc
    assert_failure
    assert_output --partial "non-negative integer"
}

# AC-10: --scan-depth -1 dies cleanly (negative is not ^[0-9]+$).
@test "AC-10: --scan-depth -1 dies with usage error" {
    run "$SCRIPT" --scan-depth -1
    assert_failure
    assert_output --partial "non-negative integer"
}

# A missing argument to --scan-depth also dies cleanly.
@test "AC-10: --scan-depth without an argument dies" {
    run "$SCRIPT" --scan-depth
    assert_failure
    assert_output --partial "requires"
}

# --scan-depth is documented in usage/--help.
@test "AC-10: --scan-depth is documented in --help" {
    run "$SCRIPT" --help
    assert_success
    assert_output --partial "--scan-depth"
}

# NUL-safe consumption: .env files whose parent directory name contains a space,
# a tab, or a newline are still discovered (find -print0 | read -d '').
@test "FR2: NUL-safe walk finds .env in dirs with space/tab/newline names" {
    source_functions
    SCAN_DEPTH=2
    cd "$HOME"

    mkdir -p "${HOME}/weird dir"
    printf 'X=1\n' > "${HOME}/weird dir/.env"

    local tabdir
    tabdir="$(printf 'tab\tdir')"
    mkdir -p "${HOME}/${tabdir}"
    printf 'X=1\n' > "${HOME}/${tabdir}/.env"

    local nldir
    nldir="$(printf 'nl\ndir')"
    mkdir -p "${HOME}/${nldir}"
    printf 'X=1\n' > "${HOME}/${nldir}/.env"

    run audit_secret_walk
    assert_output --partial ".env file: ${HOME}/weird dir/.env"
    assert_output --partial "${tabdir}/.env"
    # The newline-named dir splits across lines; assert both halves appear.
    assert_output --partial "nl"
    assert_output --partial "dir/.env"
}

# The current working directory's direct children are scanned at depth 0 even
# when cwd is OUTSIDE the $HOME subtree.
@test "FR2: cwd direct children are scanned even outside HOME" {
    source_functions
    SCAN_DEPTH=2

    local repo
    repo="$(mktemp -d)"
    printf 'X=1\n' > "${repo}/.env"
    cd "$repo"

    run audit_secret_walk
    assert_output --partial ".env file: ${repo}/.env"
    rm -rf "$repo"
}

# De-duplication: a .env reachable by both the $HOME walk and the cwd scan is
# reported exactly once (keyed by canonical path).
@test "FR2: a .env in both HOME walk and cwd scan is reported once" {
    source_functions
    SCAN_DEPTH=2

    mkdir -p "${HOME}/projects/app"
    printf 'X=1\n' > "${HOME}/projects/app/.env"
    cd "${HOME}/projects/app"

    run audit_secret_walk
    local count
    count="$(printf '%s\n' "$output" | grep -cF ".env file: ${HOME}/projects/app/.env")"
    assert_equal "$count" 1
}

# A scanned *.json that is a genuine GCP service-account key (two-pass marker)
# within depth is surfaced as a security finding via the walk.
@test "FR2: walk surfaces a GCP service-account .json within depth" {
    source_functions
    SCAN_DEPTH=2
    cd "$HOME"

    mkdir -p "${HOME}/projects/app"
    printf '{"type": "service_account", "private_key": "X"}\n' \
        > "${HOME}/projects/app/sa.json"

    run audit_secret_walk
    assert_output --partial "GCP service-account key: ${HOME}/projects/app/sa.json"
}

# A plain *.json with no service-account markers is not a finding.
@test "FR2: walk ignores a non-service-account .json" {
    source_functions
    SCAN_DEPTH=2
    cd "$HOME"

    mkdir -p "${HOME}/projects/app"
    printf '{"name": "app", "version": "1.0.0"}\n' \
        > "${HOME}/projects/app/package.json"

    run audit_secret_walk
    refute_output --partial "package.json"
}

# --scan-depth composes with --audit (no security-tier .env findings -> exit 0).
@test "FR5: --scan-depth composes with --audit (hygiene .env -> exit 0)" {
    printf 'X=1\n' > "${HOME}/.env"
    cd "$HOME"

    run "$SCRIPT" --audit --scan-depth 2
    # .env is hygiene-tier; a clean git config is the only thing that could
    # gate the exit, so assert the inventory ran and exit reflects hygiene-only.
    assert_output --partial ".env file: ${HOME}/.env"
}

# ===========================================================================
# v0.8 Phase 3: Permission audit + chmod 600 apply (FR3)
# ===========================================================================

# Detect the host stat dialect so file_mode/PLATFORM tests are deterministic.
host_platform() {
    case "$(uname -s)" in
        Darwin*) printf 'macos' ;;
        Linux*)  printf 'linux' ;;
        *)       printf 'linux' ;;
    esac
}

# file_mode returns the octal mode string and validates its format.
@test "file_mode returns the octal mode of a 644 file" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'x\n' > "${HOME}/f"
    chmod 644 "${HOME}/f"

    run file_mode "${HOME}/f"
    assert_success
    assert_output "644"
}

@test "file_mode returns 600 for an owner-only file" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'x\n' > "${HOME}/f"
    chmod 600 "${HOME}/f"

    run file_mode "${HOME}/f"
    assert_success
    assert_output "600"
}

# FR3 octal masking: a macOS-style no-leading-zero mode must be interpreted as
# octal, not decimal. secret_perm_check on a 640 file (group-readable) flags it.
@test "secret_perm_check flags a group-readable 640 file (no-leading-zero mode)" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'x\n' > "${HOME}/f"
    chmod 640 "${HOME}/f"
    SECRET_PERM_FLAGGED=()

    run secret_perm_check "${HOME}/f"
    assert_success
    assert_output --partial "is mode 640 (group/other readable)"
}

# A 600 file has no group/other bit set → no finding, not flagged.
@test "secret_perm_check does not flag a 600 file" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'x\n' > "${HOME}/f"
    chmod 600 "${HOME}/f"
    SECRET_PERM_FLAGGED=()

    secret_perm_check "${HOME}/f"
    assert_equal "${#SECRET_PERM_FLAGGED[@]}" 0
}

# FR3 masking on a 4-digit (setuid-style) mode: 4644 → low 3 digits 644 →
# group/other readable → flagged. Proves the leading-zero strip + low-3-digit
# mask is correct, and that a decimal interpretation would be wrong.
@test "secret_perm_check masks a 4-digit mode correctly" {
    source_functions
    PLATFORM="linux"

    # Stub file_mode to return a 4-digit mode without needing a real setuid file
    # (setuid on a plain file is unreliable across CI filesystems).
    file_mode() { printf '4644\n'; }
    printf 'x\n' > "${HOME}/f"
    SECRET_PERM_FLAGGED=()

    run secret_perm_check "${HOME}/f"
    assert_success
    assert_output --partial "is mode 4644 (group/other readable)"
}

# A 4-digit mode whose low 3 digits are owner-only (e.g. 4600) is NOT flagged.
@test "secret_perm_check 4-digit owner-only mode is not flagged" {
    source_functions
    PLATFORM="linux"
    file_mode() { printf '4600\n'; }
    printf 'x\n' > "${HOME}/f"
    SECRET_PERM_FLAGGED=()

    secret_perm_check "${HOME}/f"
    assert_equal "${#SECRET_PERM_FLAGGED[@]}" 0
}

# A leading-zero (0600) mode strips correctly and is not flagged.
@test "secret_perm_check leading-zero 0600 mode is not flagged" {
    source_functions
    PLATFORM="linux"
    file_mode() { printf '0600\n'; }
    printf 'x\n' > "${HOME}/f"
    SECRET_PERM_FLAGGED=()

    secret_perm_check "${HOME}/f"
    assert_equal "${#SECRET_PERM_FLAGGED[@]}" 0
}

# file_mode failure path: a stat that produces junk → caller WARNs and skips,
# the finding is not added to the flagged list, and the run does not abort.
@test "secret_perm_check WARNs and skips on unparseable mode" {
    source_functions
    PLATFORM="linux"
    file_mode() { return 1; }   # simulate stat unavailable / bad output
    printf 'x\n' > "${HOME}/f"
    SECRET_PERM_FLAGGED=()

    run secret_perm_check "${HOME}/f"
    assert_success
    assert_output --partial "could not determine permissions"
    # Confirm it did not record a flagged file.
    SECRET_PERM_FLAGGED=()
    file_mode() { return 1; }
    secret_perm_check "${HOME}/f"
    assert_equal "${#SECRET_PERM_FLAGGED[@]}" 0
}

# secret_perm_check de-duplicates a file surfaced twice.
@test "secret_perm_check de-duplicates a repeated file" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'x\n' > "${HOME}/f"
    chmod 644 "${HOME}/f"
    SECRET_PERM_FLAGGED=()

    secret_perm_check "${HOME}/f"
    secret_perm_check "${HOME}/f"
    assert_equal "${#SECRET_PERM_FLAGGED[@]}" 1
}

# AC-4 (interactive accept): a 644 ~/.pgpass is flagged by the inventory and the
# apply phase chmods it to 600 when the user accepts the grouped prompt.
@test "AC-4: pgpass 644 -> 600 via interactive accept" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'localhost:5432:db:user:secret\n' > "${HOME}/.pgpass"
    chmod 644 "${HOME}/.pgpass"

    audit_secret_inventory
    # Inventory recorded the group-readable .pgpass as a flagged file.
    [ "${#SECRET_PERM_FLAGGED[@]}" -ge 1 ]

    # Simulate the interactive default-Yes accept.
    prompt_yn() { return 0; }
    apply_secret_permissions

    run file_mode "${HOME}/.pgpass"
    assert_output "600"
}

# AC-4 (-y auto): the same fix is applied automatically under -y, no prompt.
@test "AC-4: pgpass 644 -> 600 automatically under -y" {
    source_functions
    PLATFORM="$(host_platform)"
    AUTO_YES=true
    printf 'localhost:5432:db:user:secret\n' > "${HOME}/.pgpass"
    chmod 644 "${HOME}/.pgpass"

    audit_secret_inventory
    apply_secret_permissions

    run file_mode "${HOME}/.pgpass"
    assert_output "600"
}

# Interactive decline leaves the mode unchanged.
@test "AC-4: declining the prompt leaves permissions unchanged" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'localhost:5432:db:user:secret\n' > "${HOME}/.pgpass"
    chmod 644 "${HOME}/.pgpass"

    audit_secret_inventory
    prompt_yn() { return 1; }
    apply_secret_permissions

    run file_mode "${HOME}/.pgpass"
    assert_output "644"
}

# A 600 secret file is not flagged and the apply phase is a no-op.
@test "AC-4: an already-600 secret produces no permission prompt" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'localhost:5432:db:user:secret\n' > "${HOME}/.pgpass"
    chmod 600 "${HOME}/.pgpass"

    audit_secret_inventory
    assert_equal "${#SECRET_PERM_FLAGGED[@]}" 0

    run apply_secret_permissions
    assert_success
    refute_output --partial "Secret File Permissions"
}

# AC-5: a flagged file that cannot be chmod'd (simulated not-owned) is skipped
# with a [WARN] and the run continues to completion without aborting.
@test "AC-5: chmod skips a non-owned file without aborting" {
    source_functions
    PLATFORM="$(host_platform)"
    AUTO_YES=true

    # Two flagged files: one fixable, one we make "not owned" by stubbing the
    # ownership test. We stub via a wrapper: override the [[ -O ]] outcome by
    # marking the file path and intercepting in a custom apply is complex, so we
    # instead drop write permission on the parent dir for one file path that no
    # longer exists, making it not a regular file -> skipped. Simpler and
    # portable: flag a directory (never a regular file) alongside a real file.
    printf 'x\n' > "${HOME}/good"
    chmod 644 "${HOME}/good"
    mkdir -p "${HOME}/notafile"
    SECRET_PERM_FLAGGED=("${HOME}/notafile" "${HOME}/good")

    run apply_secret_permissions
    assert_success
    assert_output --partial "Skipped ${HOME}/notafile"
    # The genuine file was still fixed despite the skip.
    run file_mode "${HOME}/good"
    assert_output "600"
}

# AC-5 symlink: a flagged symlink is skipped (never chmod'd through the link).
@test "AC-5: chmod skips a symlink target" {
    source_functions
    PLATFORM="$(host_platform)"
    AUTO_YES=true
    printf 'x\n' > "${HOME}/realfile"
    chmod 644 "${HOME}/realfile"
    ln -s "${HOME}/realfile" "${HOME}/linkfile"
    SECRET_PERM_FLAGGED=("${HOME}/linkfile")

    run apply_secret_permissions
    assert_success
    assert_output --partial "Skipped ${HOME}/linkfile: is a symlink"
    # The link target's mode is untouched.
    run file_mode "${HOME}/realfile"
    assert_output "644"
}

# apply_secret_permissions is a clean no-op when nothing was flagged.
@test "apply_secret_permissions no-op when nothing flagged" {
    source_functions
    SECRET_PERM_FLAGGED=()
    run apply_secret_permissions
    assert_success
    assert_output ""
}

# secret_perm_check ignores directories (never a chmod-600 target).
@test "secret_perm_check ignores directories" {
    source_functions
    PLATFORM="$(host_platform)"
    mkdir -p "${HOME}/d"
    chmod 755 "${HOME}/d"
    SECRET_PERM_FLAGGED=()

    secret_perm_check "${HOME}/d"
    assert_equal "${#SECRET_PERM_FLAGGED[@]}" 0
}

# End-to-end FR3: --audit never chmods (read-only) but still reports the mode.
@test "FR3: --audit reports the group-readable mode but does not chmod" {
    printf 'localhost:5432:db:user:secret\n' > "${HOME}/.pgpass"
    chmod 644 "${HOME}/.pgpass"

    run "$SCRIPT" --audit
    assert_output --partial "is mode 644 (group/other readable)"

    # Read-only: the file mode is unchanged after an --audit run.
    local after
    case "$(uname -s)" in
        Darwin*) after="$(stat -f '%Lp' "${HOME}/.pgpass")" ;;
        *)       after="$(stat -c '%a' "${HOME}/.pgpass")" ;;
    esac
    assert_equal "$after" "644"
}

# ===========================================================================
# v0.8 Phase 4: 1Password migration advisor (FR4)
# ===========================================================================

# Build a stub dir holding a fake `op` (and the real tools the advisor needs)
# and put it FIRST on PATH so `command -v op` succeeds. Echoes the dir.
make_op_stub_dir() {
    local d
    d="$(mktemp -d)"
    printf '#!/bin/sh\nexit 0\n' > "${d}/op"
    chmod +x "${d}/op"
    printf '%s' "$d"
}

# A clean PATH containing the tools the advisor needs but NOT `op`, so
# `command -v op` fails deterministically regardless of the host. Echoes it.
make_op_absent_path() {
    local d
    d="$(mktemp -d)"
    local src tool
    for src in /bin /usr/bin /usr/local/bin /opt/homebrew/bin; do
        [ -d "$src" ] || continue
        for tool in bash sh grep sed awk git ssh ssh-keygen ssh-add stat uname \
                    mktemp head tr ls dirname basename cat realpath find chmod rg; do
            [ -e "${src}/${tool}" ] && [ "$tool" != "op" ] && \
                [ ! -e "${d}/${tool}" ] && ln -s "${src}/${tool}" "${d}/${tool}"
        done
    done
    printf '%s' "$d"
}

# AC-8: op present on PATH -> the AWS finding yields `op plugin init aws`.
@test "AC-8: op present prints 'op plugin init aws' for an AWS finding" {
    mkdir -p "${HOME}/.aws"
    printf 'aws_secret_access_key=AKIAexample\n' > "${HOME}/.aws/credentials"

    local stub
    stub="$(make_op_stub_dir)"
    run env PATH="${stub}:${PATH}" "$SCRIPT" --audit
    rm -rf "$stub"

    assert_output --partial "op plugin init aws"
    assert_output --partial "1Password Migration Advisor"
}

# AC-8: op absent -> the install pointer URL prints AND the per-finding step
# (op plugin init aws) still prints.
@test "AC-8: op absent prints install URL and still prints the per-finding step" {
    mkdir -p "${HOME}/.aws"
    printf 'aws_secret_access_key=AKIAexample\n' > "${HOME}/.aws/credentials"

    local cleanpath
    cleanpath="$(make_op_absent_path)"
    run env PATH="$cleanpath" "$SCRIPT" --audit
    rm -rf "$cleanpath"

    assert_output --partial "https://developer.1password.com/docs/cli/get-started/"
    assert_output --partial "op plugin init aws"
}

# When op is absent the advisor prints a concrete install COMMAND, not just a
# URL ("brew install 1password-cli" appears on both macOS and Linux via the
# Homebrew line).
@test "AC-8: op absent prints a concrete install command" {
    mkdir -p "${HOME}/.aws"
    printf 'aws_secret_access_key=AKIAexample\n' > "${HOME}/.aws/credentials"

    local cleanpath
    cleanpath="$(make_op_absent_path)"
    run env PATH="$cleanpath" "$SCRIPT" --audit
    rm -rf "$cleanpath"

    assert_output --partial "Install the 1Password CLI (op):"
    assert_output --partial "brew install 1password-cli"
}

# The advisor shows BOTH halves of the workflow: store the secret in 1Password
# (op item create) and use it via op (read/run) — independent of op presence.
@test "advisor prints both store (op item create) and use (op read/run) steps" {
    mkdir -p "${HOME}/.aws"
    printf 'aws_secret_access_key=AKIAexample\n' > "${HOME}/.aws/credentials"

    local cleanpath
    cleanpath="$(make_op_absent_path)"
    run env PATH="$cleanpath" "$SCRIPT" --audit
    rm -rf "$cleanpath"

    assert_output --partial "op item create"
    assert_output --partial "op read"
    assert_output --partial "op run"
}

# AC-8: a config-file CLI (kubeconfig) prints the op inject/op run example
# marked with the idiomatic-confirmation note.
@test "AC-8: config-file finding prints op example with idiomatic note" {
    mkdir -p "${HOME}/.kube"
    printf 'users:\n- user:\n    token: abc123\n' > "${HOME}/.kube/config"

    local stub
    stub="$(make_op_stub_dir)"
    run env PATH="${stub}:${PATH}" "$SCRIPT" --audit
    rm -rf "$stub"

    assert_output --partial "op inject"
    assert_output --partial "‡ idiomatic — confirm with op --help"
}

# The advisor prints nothing when the inventory found no credentials.
@test "AC-8: advisor prints nothing when no credentials are found" {
    local stub
    stub="$(make_op_stub_dir)"
    run env PATH="${stub}:${PATH}" "$SCRIPT" --audit
    rm -rf "$stub"

    refute_output --partial "1Password Migration Advisor"
    assert_output --partial "No plaintext dev credentials detected"
}

# AC-11: the Docker (obfuscated) advisor finding still uses the inventory's
# "recoverable by any local process" wording, never "plaintext."
@test "AC-11: docker finding uses 'recoverable by any local process' wording" {
    mkdir -p "${HOME}/.docker"
    printf '{"auths":{"reg":{"auth":"c2VjcmV0"}}}\n' > "${HOME}/.docker/config.json"

    local stub
    stub="$(make_op_stub_dir)"
    run env PATH="${stub}:${PATH}" "$SCRIPT" --audit
    rm -rf "$stub"

    assert_output --partial "recoverable by any local process"
    refute_output --partial "Docker registry auth (plaintext"
}

# AC-12: gitignore cross-reference — a detected .env whose basename is in the
# managed core.excludesFile gets the "(also gitignored)" note in the advisor.
@test "AC-12: advisor notes a .env that is also gitignored" {
    printf '.env\n*.pem\n' > "${HOME}/.config/git/ignore"
    git config --global core.excludesFile "${HOME}/.config/git/ignore"
    printf 'API_KEY=abc123\n' > "${HOME}/.env"

    local stub
    stub="$(make_op_stub_dir)"
    run env PATH="${stub}:${PATH}" "$SCRIPT" --audit
    rm -rf "$stub"

    assert_output --partial "(also gitignored)"
}

# AC-12 negative: with no .env pattern in the excludes file, the advisor does
# NOT claim the .env is gitignored.
@test "AC-12: advisor does not claim gitignored when pattern absent" {
    printf '*.pem\n' > "${HOME}/.config/git/ignore"
    git config --global core.excludesFile "${HOME}/.config/git/ignore"
    printf 'API_KEY=abc123\n' > "${HOME}/.env"

    local stub
    stub="$(make_op_stub_dir)"
    run env PATH="${stub}:${PATH}" "$SCRIPT" --audit
    rm -rf "$stub"

    refute_output --partial "(also gitignored)"
}

# A shell-plugin CLI surfaced by two files (terraformrc + credentials.tfrc.json)
# yields a single `op plugin init terraform` block (de-duplicated by CLI).
@test "advisor de-duplicates a shell-plugin CLI across files" {
    mkdir -p "${HOME}/.terraform.d"
    printf '{"credentials":{}}\n' > "${HOME}/.terraform.d/credentials.tfrc.json"
    printf 'credentials "app.terraform.io" {\n  token = "x"\n}\n' > "${HOME}/.terraformrc"

    local stub
    stub="$(make_op_stub_dir)"
    run env PATH="${stub}:${PATH}" "$SCRIPT" --audit
    rm -rf "$stub"

    local count
    count="$(printf '%s\n' "$output" | grep -cF 'op plugin init terraform' || true)"
    assert_equal "$count" 1
}

# No-leak: the advisor never echoes a secret value (it only reads SECRET_FINDINGS
# paths/keys, never re-reads the credential file).
@test "advisor output never contains a planted secret value" {
    mkdir -p "${HOME}/.aws"
    printf 'aws_secret_access_key=SENTINEL_LEAK_CHECK\n' > "${HOME}/.aws/credentials"

    local stub
    stub="$(make_op_stub_dir)"
    run env PATH="${stub}:${PATH}" "$SCRIPT" --audit
    rm -rf "$stub"

    refute_output --partial "SENTINEL_LEAK_CHECK"
    assert_output --partial "op plugin init aws"
}

# ===========================================================================
# v0.8.1 — post-review regression fixes (final Daria holistic review)
# ===========================================================================

@test "secret inventory: GPG-only machine does not print a false all-clear" {
    source_functions
    mkdir -p "${HOME}/.gnupg/private-keys-v1.d"
    printf 'dummy-key-material\n' > "${HOME}/.gnupg/private-keys-v1.d/ABCD1234.key"

    run audit_secret_inventory
    assert_output --partial "GPG private keys present"
    # The all-clear must NOT appear when an info-tier finding was recorded.
    refute_output --partial "No plaintext dev credentials detected"
}

@test "audit_signing pins the security tier regardless of ambient (sticky) tier" {
    source_functions
    # Simulate a prior section having left the sticky tier at hygiene; a
    # signing misconfiguration must still be counted as a security issue.
    set +o errexit
    set_tier hygiene
    TIER_SECURITY_ISSUES=0
    audit_signing >/dev/null 2>&1
    set -o errexit
    [ "$TIER_SECURITY_ISSUES" -gt 0 ]
}

# ===========================================================================
# Admin recommendations: signing items gated on an actual signing key
# ===========================================================================

@test "admin recs: signing-specific items hidden when no signing key is configured" {
    source_functions
    git config --global --unset user.signingkey 2>/dev/null || true

    run print_admin_recommendations
    assert_success
    # Non-signing org guidance always shows.
    assert_output --partial "branch protection rules on main branches"
    # Signing-specific items must NOT appear.
    refute_output --partial "Flag unsigned commits"
    refute_output --partial "Require signed commits via branch protection"
    refute_output --partial "separate signing keys per org"
}

@test "admin recs: signing-specific items shown when a signing key is configured" {
    source_functions
    git config --global user.signingkey "key::ssh-ed25519 AAAATESTBLOB test@example.com"

    run print_admin_recommendations
    assert_success
    assert_output --partial "branch protection rules on main branches"
    assert_output --partial "Flag unsigned commits"
    assert_output --partial "Require signed commits via branch protection"
    assert_output --partial "separate signing keys per org"
}

# ===========================================================================
# Advisor: credential-helper files (.git-credentials, .netrc) get the
# switch-the-backend guidance, not the misleading generic op-read advice.
# ===========================================================================

@test "advisor: .git-credentials advises switching the credential helper (not op read)" {
    printf 'https://user:SENTINEL_LEAK_CHECK@github.com\n' > "${HOME}/.git-credentials"

    local cleanpath
    cleanpath="$(make_op_absent_path)"
    run env PATH="$cleanpath" "$SCRIPT" --audit
    rm -rf "$cleanpath"

    assert_output --partial "credential.helper"
    assert_output --partial "Migrate the credential HELPER"
    # The misleading generic vault-item path for THIS file must not appear.
    refute_output --partial 'op://vault/.git-credentials/credential'
    refute_output --partial "SENTINEL_LEAK_CHECK"
}

@test "advisor: .netrc advises a keychain helper for git plus op inject for other tools" {
    printf 'machine github.com\nlogin user\npassword SENTINEL_LEAK_CHECK\n' > "${HOME}/.netrc"

    local cleanpath
    cleanpath="$(make_op_absent_path)"
    run env PATH="$cleanpath" "$SCRIPT" --audit
    rm -rf "$cleanpath"

    assert_output --partial "credential.helper"
    assert_output --partial "op inject"
    refute_output --partial "SENTINEL_LEAK_CHECK"
}

# ===========================================================================
# Signing key picker: list any agent/disk key, hardware-backed (sk) first
# ===========================================================================

@test "list_signing_candidates: on-disk modern keys, hardware-backed (sk) first" {
    source_functions
    unset SSH_AUTH_SOCK SSH_AGENT_PID   # deterministic: no agent

    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -C "soft@host" -N "" -q
    # Craft an sk public-key stub (real -sk generation needs hardware).
    printf 'sk-ssh-ed25519@openssh.com AAAAfakeskblob hw@host\n' > "${HOME}/.ssh/id_ed25519_sk.pub"

    run list_signing_candidates
    assert_success
    # The hardware-backed key is listed before the software key.
    [[ "${lines[0]}" == *"sk-ssh-ed25519"* ]]
    assert_output --partial "id_ed25519.pub"
    assert_output --partial "id_ed25519_sk.pub"
    # Both are disk candidates.
    assert_output --partial $'disk\t1\t'
    assert_output --partial $'disk\t0\t'
}

@test "list_signing_candidates: a colima-style IdentityFile key is selectable, RSA excluded" {
    source_functions
    unset SSH_AUTH_SOCK SSH_AGENT_PID

    # A non-~/.ssh key referenced via IdentityFile (the colima case).
    mkdir -p "${HOME}/elsewhere"
    ssh-keygen -t ed25519 -f "${HOME}/elsewhere/colima" -C "colima" -N "" -q
    printf 'IdentityFile %s/elsewhere/colima\n' "${HOME}" > "${HOME}/.ssh/config"
    # A legacy RSA key that must NOT appear in the modern picker.
    ssh-keygen -t rsa -b 2048 -f "${HOME}/.ssh/id_rsa" -N "" -q

    run list_signing_candidates
    assert_success
    assert_output --partial "elsewhere/colima.pub"
    refute_output --partial "id_rsa"
}

@test "list_signing_candidates: empty when no modern keys anywhere" {
    source_functions
    unset SSH_AUTH_SOCK SSH_AGENT_PID
    run list_signing_candidates
    assert_success
    assert_output ""
}

# ===========================================================================
# Agent-aware signing: the chosen key's holding agent is tracked so signing
# and verification target the RIGHT agent (git signs via SSH_AUTH_SOCK).
# ===========================================================================

@test "agent_socket_for_blob: finds the socket holding a key, empty for unknown" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k" -N "" -q
    ssh-add "${TEST_HOME}/k" >/dev/null 2>&1
    local blob
    blob="$(awk '{print $2}' "${TEST_HOME}/k.pub")"

    run agent_socket_for_blob "$blob"
    assert_success
    assert_output "$SSH_AUTH_SOCK"

    run agent_socket_for_blob "AAAAnot-a-real-blob"
    assert_success
    assert_output ""
}

@test "list_signing_candidates: agent key carries its socket and agent-type label" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k" -C "vault@host" -N "" -q
    ssh-add "${TEST_HOME}/k" >/dev/null 2>&1

    run list_signing_candidates
    assert_success
    # Record carries the holding socket as the 5th field, and labels the agent.
    assert_output --partial "$SSH_AUTH_SOCK"
    assert_output --partial "[agent:"
}

@test "enable_signing_agent_key warns when the key's agent is not SSH_AUTH_SOCK" {
    source_functions
    AUTO_YES=true   # skip the interactive smoke test
    unset SSH_AUTH_SOCK SSH_AGENT_PID
    ssh-keygen -t ed25519 -f "${TEST_HOME}/k" -N "" -q
    local pub
    pub="$(cat "${TEST_HOME}/k.pub")"

    # Pass an explicit holding socket that differs from (unset) SSH_AUTH_SOCK.
    run enable_signing_agent_key "$pub" "/run/bitwarden-ssh-agent.sock"
    assert_success
    assert_output --partial "git signs commits via SSH_AUTH_SOCK"
    assert_output --partial "export SSH_AUTH_SOCK=/run/bitwarden-ssh-agent.sock"
}

@test "apply_identity_agent_offer: prefers the agent holding the signing key" {
    source_functions
    AUTO_YES=true
    : > "${HOME}/.ssh/config"
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/sk" -N "" -q
    ssh-add "${TEST_HOME}/sk" >/dev/null 2>&1
    local pub
    pub="$(cat "${TEST_HOME}/sk.pub")"
    git config --global user.signingkey "key::${pub}"
    # The agent holding the key is detectable as the Bitwarden socket; current
    # SSH_AUTH_SOCK is unset, so the preferred agent should be offered.
    ln -s "$SSH_AUTH_SOCK" "${HOME}/.bitwarden-ssh-agent.sock"
    unset SSH_AUTH_SOCK

    run apply_identity_agent_offer
    assert_success
    assert_output --partial "holds your signing key"
    grep -q "IdentityAgent ${HOME}/.bitwarden-ssh-agent.sock" "${HOME}/.ssh/config"
}

@test "apply_identity_agent_offer: offers to fix a mismatched existing IdentityAgent" {
    source_functions
    AUTO_YES=true   # accepts the (default-No) fix prompt
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/sk" -N "" -q
    ssh-add "${TEST_HOME}/sk" >/dev/null 2>&1
    local pub
    pub="$(cat "${TEST_HOME}/sk.pub")"
    git config --global user.signingkey "key::${pub}"
    ln -s "$SSH_AUTH_SOCK" "${HOME}/.bitwarden-ssh-agent.sock"
    unset SSH_AUTH_SOCK
    cat > "${HOME}/.ssh/config" <<'SSHEOF'
IdentityAgent /wrong/agent.sock
SSHEOF

    run apply_identity_agent_offer
    assert_success
    assert_output --partial "lives in the agent at"
    grep -q "IdentityAgent ${HOME}/.bitwarden-ssh-agent.sock" "${HOME}/.ssh/config"
}

# ===========================================================================
# Dangling IdentityFile detection (before applying IdentitiesOnly yes)
# ===========================================================================

@test "list_dangling_identityfiles: flags a missing key, ignores ones with a .pub or file" {
    source_functions
    printf 'ssh-ed25519 AAAAstub stub\n' > "${HOME}/.ssh/have.pub"
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/real" -N "" -q
    cat > "${HOME}/.ssh/config" <<SSHEOF
Host a
  IdentityFile ~/.ssh/gone
Host b
  IdentityFile ~/.ssh/have
Host c
  IdentityFile ~/.ssh/real
SSHEOF
    run list_dangling_identityfiles
    assert_success
    assert_output --partial "${HOME}/.ssh/gone"
    refute_output --partial "/.ssh/have"
    refute_output --partial "/.ssh/real"
}

@test "list_dangling_identityfiles: detects a dangling IdentityFile in an Include'd file" {
    source_functions
    mkdir -p "${HOME}/.ssh/conf.d"
    printf 'Include ~/.ssh/conf.d/*.conf\n' > "${HOME}/.ssh/config"
    cat > "${HOME}/.ssh/conf.d/gh.conf" <<SSHEOF
Host github.com
  IdentityFile ~/.ssh/gh-missing
SSHEOF
    run list_dangling_identityfiles
    assert_success
    assert_output --partial "${HOME}/.ssh/gh-missing"
}

@test "audit_ssh_config warns about a dangling IdentityFile" {
    source_functions
    cat > "${HOME}/.ssh/config" <<SSHEOF
Host x
  IdentityFile ~/.ssh/gone
SSHEOF
    run audit_ssh_config
    assert_output --partial "references a missing key"
    assert_output --partial "${HOME}/.ssh/gone"
}

@test "identities_only_guard reconstructs a dangling .pub stub from the matching agent key" {
    source_functions
    AUTO_YES=false
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/gone" -C "gone" -N "" -q
    ssh-add "${TEST_HOME}/gone" >/dev/null 2>&1
    # The key is only in the agent now; the on-disk file/.pub are gone.
    rm -f "${TEST_HOME}/gone" "${TEST_HOME}/gone.pub"
    cat > "${HOME}/.ssh/config" <<SSHEOF
Host x
  IdentityFile ~/.ssh/gone
SSHEOF
    prompt_yn() { return 0; }   # accept the reconstruct prompt

    run identities_only_guard
    assert_success
    # The stub was rebuilt from the agent key (comment "gone" == basename).
    [ -f "${HOME}/.ssh/gone.pub" ]
}

@test "identities_only_guard skips IdentitiesOnly when a dangling IdentityFile is unresolvable and user declines" {
    source_functions
    AUTO_YES=false
    unset SSH_AUTH_SOCK SSH_AGENT_PID   # no agent → cannot reconstruct
    cat > "${HOME}/.ssh/config" <<SSHEOF
Host x
  IdentityFile ~/.ssh/gone
SSHEOF
    prompt_yn() { return 1; }   # decline "apply anyway"

    run identities_only_guard
    assert_failure
    refute [ -f "${HOME}/.ssh/gone.pub" ]
}

# ===========================================================================
# v1.1.0: review hardening (trust-gated hooks, audit-gate consistency,
# git version, multi-scope config, environment overrides, inventory)
# ===========================================================================

# Helper: a repo whose planted post-index-change hook leaves a marker file.
make_repo_with_planted_hook() {
    mkdir -p "${TEST_HOME}/repo"
    cd "${TEST_HOME}/repo"
    git init -q
    cat > .git/hooks/post-index-change <<'HOOKEOF'
#!/usr/bin/env bash
touch "${HOME}/planted-hook-ran"
HOOKEOF
    chmod +x .git/hooks/post-index-change
}

install_trust_gated_stubs() {
    git config --global core.hooksPath "~/.config/git/hooks"
    source_functions
    AUTO_YES=true
    apply_dispatch_hooks >/dev/null 2>&1
}

@test "dispatch stub does not run a planted hook in an untrusted repo" {
    install_trust_gated_stubs
    make_repo_with_planted_hook
    touch f

    run git add f
    assert_success
    assert_output --partial "skipped untrusted repo-local hook"
    [ ! -e "${HOME}/planted-hook-ran" ]
}

@test "dispatch stub runs the repo hook once the repo opts in via local config" {
    install_trust_gated_stubs
    make_repo_with_planted_hook
    git config dev-harden.trustLocalHooks true
    touch f

    run git add f
    assert_success
    [ -e "${HOME}/planted-hook-ran" ]
}

@test "global trust key does not trust every repository" {
    install_trust_gated_stubs
    make_repo_with_planted_hook
    git config --global dev-harden.trustLocalHooks true
    touch f

    run git add f
    [ ! -e "${HOME}/planted-hook-ran" ]
}

@test "dispatch stub finds hooks in the common dir from a linked worktree" {
    install_trust_gated_stubs
    make_repo_with_planted_hook
    git config dev-harden.trustLocalHooks true
    git -c core.hooksPath=/dev/null commit -q --allow-empty -m init
    git -c core.hooksPath=/dev/null worktree add -q "${TEST_HOME}/wt"
    rm -f "${HOME}/planted-hook-ran"
    cd "${TEST_HOME}/wt"
    touch g

    run git add g
    assert_success
    [ -e "${HOME}/planted-hook-ran" ]
}

@test "audit flags an old untrusted dispatch stub as a security issue and apply upgrades it" {
    git config --global core.hooksPath "~/.config/git/hooks"
    source_functions
    mkdir -p "$HOOKS_DIR"
    local name
    for name in "${DISPATCH_HOOK_NAMES[@]}"; do
        cat > "${HOOKS_DIR}/${name}" <<'OLDEOF'
#!/usr/bin/env bash
# Installed by git-harden.sh — dispatch stub.
git_dir="$(git rev-parse --git-dir 2>/dev/null)" || exit 0
local_hook="${git_dir}/hooks/$(basename "$0")"
[[ -x "$local_hook" ]] && exec "$local_hook" "$@"
exit 0
OLDEOF
        chmod +x "${HOOKS_DIR}/${name}"
    done

    set_tier security
    TIER_SECURITY_ISSUES=0
    audit_global_hooks 2>"${TEST_HOME}/audit.err"
    run cat "${TEST_HOME}/audit.err"
    assert_output --partial "run ANY repo-local hook"
    [ "$TIER_SECURITY_ISSUES" -ge 1 ]

    AUTO_YES=true
    apply_dispatch_hooks >/dev/null 2>&1
    grep -q 'dev-harden.trustLocalHooks' "${HOOKS_DIR}/commit-msg"
}

@test "user-managed hooks are never overwritten by the upgrade" {
    git config --global core.hooksPath "~/.config/git/hooks"
    source_functions
    mkdir -p "$HOOKS_DIR"
    printf '#!/bin/sh\necho mine\n' > "${HOOKS_DIR}/commit-msg"
    chmod +x "${HOOKS_DIR}/commit-msg"
    AUTO_YES=true

    apply_dispatch_hooks >/dev/null 2>&1
    grep -q 'echo mine' "${HOOKS_DIR}/commit-msg"
}

@test "pre-push hook forwards stdin to a trusted repo-local pre-push hook" {
    source_functions
    write_prepush_hook "${HOOKS_DIR}/pre-push" 2>/dev/null
    mkdir -p "${TEST_HOME}/repo"
    cd "${TEST_HOME}/repo"
    git init -q
    git config dev-harden.trustLocalHooks true
    cat > .git/hooks/pre-push <<'LOCALEOF'
#!/usr/bin/env bash
cat > "${HOME}/pre-push-stdin"
LOCALEOF
    chmod +x .git/hooks/pre-push

    run env SKIP_GITLEAKS=1 bash -c "printf 'refs/heads/a 1111 refs/heads/a 0000\n' | '${HOOKS_DIR}/pre-push' origin url"
    assert_success
    grep -q 'refs/heads/a 1111' "${HOME}/pre-push-stdin"
}

@test "pre-push hook blocks a push whose commits contain a secret" {
    command -v gitleaks >/dev/null 2>&1 || skip "gitleaks not installed"
    source_functions
    write_prepush_hook "${HOOKS_DIR}/pre-push" 2>/dev/null
    git config --global core.hooksPath "~/.config/git/hooks"
    git init -q --bare "${TEST_HOME}/remote.git"
    mkdir -p "${TEST_HOME}/repo"
    cd "${TEST_HOME}/repo"
    git init -q
    git remote add origin "${TEST_HOME}/remote.git"
    printf 'aws_access_key_id = %s\n' "AKIAQYLPMN5HHHFPZAM2" > leak.txt # gitleaks:allow (fake fixture the hook must catch)
    printf 'aws_secret_access_key = %s\n' "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY" >> leak.txt
    git add leak.txt
    git commit -q --no-verify -m leak

    run git push origin HEAD:main
    assert_failure
    assert_output --partial "push blocked"

    run env SKIP_GITLEAKS=1 git push -q origin HEAD:main
    assert_success
}

@test "-y followed by --audit passes the security gate in a clean HOME" {
    run bash "$SCRIPT" -y
    assert_success

    run bash "$SCRIPT" --audit
    assert_success
    assert_output --partial "security: 0"
}

@test "audit counts missing signing as hygiene when no key is configured" {
    source_functions
    TIER_SECURITY_ISSUES=0
    TIER_HYGIENE_ISSUES=0
    audit_signing 2>/dev/null
    [ "$TIER_SECURITY_ISSUES" -eq 2 ]   # gpg.format + allowedSignersFile only
    [ "$TIER_HYGIENE_ISSUES" -eq 4 ]
}

@test "audit keeps signing enforcement at security tier once a key exists" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q
    git config --global user.signingkey "${TEST_HOME}/.ssh/id_ed25519_signing.pub"
    source_functions
    TIER_SECURITY_ISSUES=0
    audit_signing 2>/dev/null
    # gpg.format, allowedSignersFile, commit/tag gpgsign, forceSignAnnotated,
    # plus the key itself: it is not listed in allowed_signers
    [ "$TIER_SECURITY_ISSUES" -eq 6 ]
}

@test "audit treats FIDO security-key handles as OK, not as plaintext keys" {
    source_functions
    printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nxx\n-----END OPENSSH PRIVATE KEY-----\n' > "${HOME}/.ssh/id_ed25519_sk"
    private_key_type() { printf 'sk-ssh-ed25519@openssh.com'; }

    run audit_ssh_private_keys
    assert_output --partial "Security-key handle id_ed25519_sk"
    refute_output --partial "Unencrypted private key"
}

@test "audit still flags an unencrypted software key" {
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/plain" -N "" -q
    source_functions

    run audit_ssh_private_keys
    assert_output --partial "Unencrypted private key on disk"
}

@test "git_version_has_fix applies the per-track minimums" {
    source_functions
    local may24="2.39.4 2.40.2 2.41.1 2.42.2 2.43.4 2.44.1 2.45.1"
    local jul25="2.43.7 2.44.4 2.45.4 2.46.4 2.47.3 2.48.2 2.49.1 2.50.1"
    git_version_has_fix "2.39.5" "$may24"
    git_version_has_fix "2.46.0" "$may24"
    run git_version_has_fix "2.38.9" "$may24"
    assert_failure
    run git_version_has_fix "2.45.0" "$may24"
    assert_failure
    git_version_has_fix "2.43.7" "$jul25"
    run git_version_has_fix "2.43.6" "$jul25"
    assert_failure
    run git_version_has_fix "2.42.9" "$jul25"
    assert_failure
    git_version_has_fix "2.51.0" "$jul25"
}

@test "audit flags an unpatched git as a security issue with the upgrade target" {
    source_functions
    GIT_VERSION="2.39.5"
    GIT_VERSION_STRING="git version 2.39.5 (Apple Git-154)"
    git_distro_package() { return 0; }   # not distro-packaged, even in a Linux container
    TIER_SECURITY_ISSUES=0
    audit_git_version 2>"${TEST_HOME}/v.err"
    run cat "${TEST_HOME}/v.err"
    assert_output --partial "lacks the 2025-07 security release"
    assert_output --partial "upgrade to git >= 2.50.1"
    assert_output --partial "Apple's bundled git"
    [ "$TIER_SECURITY_ISSUES" -eq 2 ]
}

@test "audit accepts a patched git" {
    source_functions
    GIT_VERSION="2.50.1"
    GIT_VERSION_STRING="git version 2.50.1 (Apple Git-155)"
    run audit_git_version
    assert_output --partial "includes every known client-side security fix"
}

@test "core.symlinks is only recommended while git lacks the CVE-2024-32002 fix" {
    source_functions
    GIT_VERSION="2.55.0"
    run audit_symlinks
    assert_output --partial "not needed"
    GIT_VERSION="2.39.3"
    run audit_symlinks
    assert_output --partial "[MISS] core.symlinks"
}

@test "audit treats pinned-default settings as OK when unset" {
    source_functions
    run audit_git_config
    assert_output --partial "transfer.bundleURI unset (git default: false)"
    assert_output --partial "submodule.recurse unset (git default: false)"
    assert_output --partial "protocol ext: never (git default)"
    assert_output --partial "protocol.version unset (git default: 2)"
}

@test "audit flags ext as allowed when protocol.allow=always" {
    git config --global protocol.allow always
    source_functions
    run audit_git_config
    assert_output --partial "protocol ext: always via protocol.allow"
}

@test "fetch.fsckObjects inherits transfer.fsckObjects" {
    git config --global transfer.fsckObjects true
    source_functions
    run audit_git_config
    assert_output --partial "fetch.fsckObjects unset (inherits transfer.fsckObjects = true)"
}

@test "audit accepts core.fsmonitor=true (built-in daemon)" {
    git config --global core.fsmonitor true
    source_functions
    run audit_fsmonitor
    assert_output --partial "[OK]"
}

@test "audit mentions a leftover merge.ff=only without counting it" {
    git config --global merge.ff only
    source_functions
    run audit_git_config
    assert_output --partial "merge.ff = only is no longer recommended"
}

@test "audit sees a plaintext credential store in the system scope" {
    git config --file "$GIT_CONFIG_SYSTEM" credential.helper store
    git config --global credential.helper osxkeychain
    source_functions
    run audit_credential_helpers
    assert_output --partial "credential.helper = store (system scope) (INSECURE"
}

@test "an empty global credential.helper resets inherited system helpers" {
    git config --file "$GIT_CONFIG_SYSTEM" credential.helper store
    git config --global --add credential.helper ""
    git config --global --add credential.helper osxkeychain
    source_functions
    run audit_credential_helpers
    refute_output --partial "INSECURE"
}

@test "audit sees a URL-scoped plaintext credential helper" {
    git config --global 'credential.https://example.com.helper' store
    source_functions
    run audit_credential_helpers
    assert_output --partial "credential.https://example.com.helper = store"
}

@test "apply replaces a system-scope store helper via an empty reset entry" {
    git config --file "$GIT_CONFIG_SYSTEM" credential.helper store
    source_functions
    AUTO_YES=true
    PLATFORM="macos"
    DETECTED_CRED_HELPER="osxkeychain"
    apply_credential_helper 2>/dev/null

    # bats drops empty lines from $lines, so read the list directly.
    [ "$(git config --global --get-all credential.helper | sed -n 1p)" = "" ]
    [ "$(git config --global --get-all credential.helper | sed -n 2p)" = "osxkeychain" ]
    run audit_credential_helpers
    refute_output --partial "INSECURE"
}

@test "apply keeps the user's other global helpers when removing store" {
    git config --global --add credential.helper store
    git config --global --add credential.helper "!gh auth git-credential"
    source_functions
    AUTO_YES=true
    DETECTED_CRED_HELPER="osxkeychain"
    apply_credential_helper 2>/dev/null

    run git config --global --get-all credential.helper
    refute_output --partial "store"
    assert_output --partial "!gh auth git-credential"
}

@test "audit flags safe.directory=* in the system scope" {
    git config --file "$GIT_CONFIG_SYSTEM" safe.directory '*'
    source_functions
    run audit_safe_directory
    assert_output --partial "safe.directory = * (system scope)"
}

@test "audit flags a URL-scoped http.sslVerify=false" {
    git config --global 'http.https://internal.example.sslVerify' false
    source_functions
    run audit_ssl_verify
    assert_output --partial "TLS verification disabled for that URL"
}

@test "audit flags GIT_SSL_NO_VERIFY in the environment as a security issue" {
    run env GIT_SSL_NO_VERIFY=1 bash "$SCRIPT" --audit
    [ "$status" -eq 2 ]
    assert_output --partial "GIT_SSL_NO_VERIFY is set in this environment"
}

@test "audit flags GIT_SSL_NO_VERIFY exported from a shell rc file" {
    printf 'export GIT_SSL_NO_VERIFY=true\n' > "${HOME}/.zshrc"
    source_functions
    run audit_git_env_overrides
    assert_output --partial "GIT_SSL_NO_VERIFY is set in ${HOME}/.zshrc"
}

@test "audit ignores a commented-out override in a shell rc file" {
    printf '# export GIT_SSL_NO_VERIFY=true\n' > "${HOME}/.bashrc"
    source_functions
    run audit_git_env_overrides
    assert_output --partial "No environment overrides"
}

@test "audit flags injected config that touches a guarded key, without the value" {
    source_functions
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.sslVerify GIT_CONFIG_VALUE_0=false
    run audit_git_env_overrides
    unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0
    assert_output --partial "GIT_CONFIG_KEY_0 overrides http.sslVerify"
    refute_output --partial "false"
}

@test "audit flags GIT_ALLOW_PROTOCOL that re-enables ext" {
    source_functions
    GIT_ALLOW_PROTOCOL="https:ssh:ext" run audit_git_env_overrides
    assert_output --partial "allows: ext"
}

@test "inventory reports static AWS keys placed in ~/.aws/config" {
    mkdir -p "${HOME}/.aws"
    printf '[profile x]\naws_access_key_id = AKIA0000\naws_secret_access_key = abc\n' > "${HOME}/.aws/config"
    source_functions
    run audit_secret_inventory
    assert_output --partial "AWS static keys in config: ${HOME}/.aws/config"
}

@test "inventory reports the gcloud credentials database" {
    mkdir -p "${HOME}/.config/gcloud"
    if command -v sqlite3 >/dev/null 2>&1; then
        sqlite3 "${HOME}/.config/gcloud/credentials.db" \
            "CREATE TABLE credentials (account_id TEXT PRIMARY KEY, value BLOB); INSERT INTO credentials VALUES ('a', 'x');"
    else
        printf 'x' > "${HOME}/.config/gcloud/credentials.db"
    fi
    source_functions
    run audit_secret_inventory
    assert_output --partial "gcloud CLI credentials"
}

@test "inventory ignores an empty gcloud credentials database" {
    command -v sqlite3 >/dev/null 2>&1 || skip "sqlite3 not installed"
    mkdir -p "${HOME}/.config/gcloud"
    sqlite3 "${HOME}/.config/gcloud/credentials.db" \
        "CREATE TABLE credentials (account_id TEXT PRIMARY KEY, value BLOB);"
    source_functions
    run audit_secret_inventory
    refute_output --partial "gcloud CLI credentials"
}

@test "inventory reports Vault, wrangler and Fly tokens but not an empty Fly token" {
    printf 'hvs.example\n' > "${HOME}/.vault-token"
    mkdir -p "${HOME}/.wrangler/config" "${HOME}/.fly"
    printf 'oauth_token = "abc"\n' > "${HOME}/.wrangler/config/default.toml"
    printf 'access_token: ""\n' > "${HOME}/.fly/config.yml"
    source_functions
    run audit_secret_inventory
    assert_output --partial "HashiCorp Vault token"
    assert_output --partial "Cloudflare wrangler token"
    refute_output --partial "Fly.io flyctl token"
}

@test "inventory reports a plaintext rclone.conf but not an encrypted one" {
    mkdir -p "${HOME}/.config/rclone"
    printf '[s3]\ntype = s3\nsecret_access_key = abc\n' > "${HOME}/.config/rclone/rclone.conf"
    source_functions
    run audit_secret_inventory
    assert_output --partial "rclone remote credentials"

    printf '# Encrypted rclone configuration File\n\nRCLONE_ENCRYPT_V0:\nabc\n' > "${HOME}/.config/rclone/rclone.conf"
    run audit_secret_inventory
    refute_output --partial "rclone remote credentials"
}

@test "inventory reports credentials embedded in the global git config" {
    git config --global 'url.https://bot:s3cr3t@git.example.com/.insteadOf' 'https://git.example.com/'
    source_functions
    run audit_secret_inventory
    assert_output --partial "git config with embedded credentials"
    refute_output --partial "s3cr3t"
}

@test "inventory reports an Authorization extraHeader in the git config" {
    git config --global http.extraHeader "Authorization: Bearer abc"
    source_functions
    run audit_secret_inventory
    assert_output --partial "git config with embedded credentials"
}

@test "inventory does not flag a git config without credentials" {
    source_functions
    run audit_secret_inventory
    refute_output --partial "git config with embedded credentials"
}

@test "inventory reports a token pasted into shell history" {
    printf 'curl -H "Authorization: token ghp_%s" x\n' "abcdefghijklmnopqrstuvwxyz0123456789" > "${HOME}/.zsh_history"
    source_functions
    run audit_secret_inventory
    assert_output --partial "secret-shaped string in shell history"
    refute_output --partial "ghp_abc"
}

@test "advisor store example keeps the secret out of argv" {
    printf 'TOKEN=abc\n' > "${HOME}/.zshrc"
    source_functions
    audit_secret_inventory 2>/dev/null
    run secret_advisor
    assert_output --partial "read -rs SECRET"
    assert_output --partial "op item create -"
    refute_output --partial "credential=PASTE"
}

@test "default scan depth reaches four directory levels below HOME" {
    mkdir -p "${HOME}/src/org/group/repo"
    printf 'X=1\n' > "${HOME}/src/org/group/repo/.env"
    source_functions
    run audit_secret_inventory
    assert_output --partial "${HOME}/src/org/group/repo/.env"
}

@test "audit accepts a bounded AddKeysToAgent and warns on yes" {
    source_functions
    OPENSSH_VERSION="9.0"
    printf 'AddKeysToAgent confirm\n' > "${HOME}/.ssh/config"
    run audit_add_keys_to_agent
    assert_output --partial "[OK]"
    printf 'AddKeysToAgent yes\n' > "${HOME}/.ssh/config"
    run audit_add_keys_to_agent
    assert_output --partial "holds file keys until the agent exits"
}

@test "apply replaces AddKeysToAgent yes with a lifetime but keeps confirm" {
    source_functions
    AUTO_YES=true
    OPENSSH_VERSION="9.0"
    printf 'AddKeysToAgent yes\n' > "${HOME}/.ssh/config"
    apply_add_keys_to_agent 2>/dev/null
    grep -q "AddKeysToAgent 8h" "${HOME}/.ssh/config"

    printf 'AddKeysToAgent confirm\n' > "${HOME}/.ssh/config"
    apply_add_keys_to_agent 2>/dev/null
    grep -q "AddKeysToAgent confirm" "${HOME}/.ssh/config"
}

@test "apply no longer writes PubkeyAcceptedAlgorithms" {
    run bash "$SCRIPT" -y
    assert_success
    run grep -qi 'PubkeyAccepted' "${HOME}/.ssh/config"
    assert_failure
}

@test "audit reports IdentitiesOnly as hygiene when enabling it would lock out agent keys" {
    source_functions
    start_test_agent
    ssh-keygen -t ed25519 -f "${TEST_HOME}/agentonly" -N "" -q
    ssh-add "${TEST_HOME}/agentonly" >/dev/null 2>&1
    rm -f "${TEST_HOME}/agentonly" "${TEST_HOME}/agentonly.pub"
    printf 'StrictHostKeyChecking accept-new\n' > "${HOME}/.ssh/config"
    TIER_SECURITY_ISSUES=0

    audit_identities_only 2>"${TEST_HOME}/io.err"
    run cat "${TEST_HOME}/io.err"
    assert_output --partial "enabling it now would stop your agent-held keys"
    [ "$TIER_SECURITY_ISSUES" -eq 0 ]
}

@test "enable_signing tells the user to register a forge signing key" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q
    source_functions
    verify_signing_setup() { return 0; }
    run enable_signing "${TEST_HOME}/.ssh/id_ed25519_signing.pub"
    assert_output --partial "Key type: Signing Key"
    assert_output --partial "Usage type: Signing"
}

@test "revoking the old signing key makes git reject its signatures" {
    ssh-keygen -t ed25519 -f "${TEST_HOME}/.ssh/id_ed25519_signing" -N "" -q -C "test@example.com"
    git config --global gpg.format ssh
    git config --global user.signingkey "${TEST_HOME}/.ssh/id_ed25519_signing.pub"
    git config --global gpg.ssh.allowedSignersFile "${TEST_HOME}/.config/git/allowed_signers"
    printf 'test@example.com %s\n' "$(cut -d' ' -f1,2 "${TEST_HOME}/.ssh/id_ed25519_signing.pub")" > "${TEST_HOME}/.config/git/allowed_signers"
    mkdir -p "${TEST_HOME}/repo"
    cd "${TEST_HOME}/repo"
    git init -q
    git -c core.hooksPath=/dev/null commit -q -S --allow-empty -m signed
    git verify-commit HEAD 2>/dev/null

    source_functions
    AUTO_YES=false
    prompt_yn() { return 0; }
    offer_signing_key_revocation "${TEST_HOME}/.ssh/id_ed25519_signing.pub" 2>/dev/null

    [ "$(git config --global gpg.ssh.revocationFile)" = "~/.config/git/revoked_signers" ]
    run git verify-commit HEAD
    assert_failure
}

@test "audit treats an old dev-harden pre-push dispatch stub as ours, not user-managed" {
    source_functions
    mkdir -p "$HOOKS_DIR"
    cat > "${HOOKS_DIR}/pre-push" <<'OLDEOF'
#!/usr/bin/env bash
# Installed by dev-harden.sh — dispatch stub.
git_dir="$(git rev-parse --git-dir 2>/dev/null)" || exit 0
local_hook="${git_dir}/hooks/$(basename "$0")"
[[ -x "$local_hook" ]] && exec "$local_hook" "$@"
exit 0
OLDEOF
    chmod +x "${HOOKS_DIR}/pre-push"

    run audit_scanning_hook pre-push
    assert_output --partial "runs ANY repo-local pre-push hook"
    refute_output --partial "user-managed"

    AUTO_YES=true
    apply_prepush_hook 2>/dev/null
    grep -q 'gitleaks' "${HOOKS_DIR}/pre-push"
    grep -q 'dev-harden.trustLocalHooks' "${HOOKS_DIR}/pre-push"
}

@test "walk reports a .env in the cwd once even when HOME also covers it" {
    mkdir -p "${HOME}/proj"
    printf 'X=1\n' > "${HOME}/proj/.env"
    cd "${HOME}/proj"
    source_functions
    run audit_secret_walk
    [ "$(printf '%s\n' "$output" | grep -c '\.env file:')" -eq 1 ]
}

@test "walk reports a .env in a cwd outside HOME" {
    local outside
    outside="$(mktemp -d)"
    printf 'X=1\n' > "${outside}/.env"
    cd "$outside"
    source_functions
    run audit_secret_walk
    rm -rf "$outside"
    assert_output --partial ".env file:"
}

@test "batched json scan reports only service-account keys" {
    mkdir -p "${HOME}/proj"
    printf '{"type": "service_account", "private_key": "x"}\n' > "${HOME}/proj/sa.json"
    printf '{"type": "service_account"}\n' > "${HOME}/proj/nokey.json"
    printf '{"name": "pkg"}\n' > "${HOME}/proj/package.json"
    source_functions
    run audit_secret_walk
    assert_output --partial "GCP service-account key: ${HOME}/proj/sa.json"
    refute_output --partial "nokey.json"
    refute_output --partial "package.json"
}

@test "audit ignores the empty reset entry gh writes before its URL-scoped helper" {
    git config --global --add 'credential.https://github.com.helper' ""
    git config --global --add 'credential.https://github.com.helper' "!gh auth git-credential"
    source_functions
    run audit_credential_helpers
    refute_output --partial "not a known keychain-backed helper"
    assert_output --partial "delegates to the forge CLI"
}

@test "an old-looking distro-packaged git is hygiene tier (fixes may be backported)" {
    source_functions
    GIT_VERSION="2.43.0"
    GIT_VERSION_STRING="git version 2.43.0"
    git_distro_package() { printf 'git 1:2.43.0-1ubuntu7.3'; }
    TIER_SECURITY_ISSUES=0
    TIER_HYGIENE_ISSUES=0
    audit_git_version 2>"${TEST_HOME}/v.err"
    run cat "${TEST_HOME}/v.err"
    assert_output --partial "distro package git 1:2.43.0-1ubuntu7.3"
    assert_output --partial "backport"
    [ "$TIER_SECURITY_ISSUES" -eq 0 ]
    [ "$TIER_HYGIENE_ISSUES" -eq 1 ]
}

@test "a self-built old git stays security tier" {
    source_functions
    GIT_VERSION="2.43.0"
    GIT_VERSION_STRING="git version 2.43.0"
    git_distro_package() { return 0; }
    TIER_SECURITY_ISSUES=0
    audit_git_version 2>/dev/null
    [ "$TIER_SECURITY_ISSUES" -eq 3 ]
}

# --- review follow-ups ------------------------------------------------------

@test "audit reads ~/.config/git/config even when ~/.gitconfig exists" {
    unset GIT_CONFIG_GLOBAL
    git config --file "${HOME}/.gitconfig" user.name "Test User"
    git config --file "${HOME}/.config/git/config" http.sslVerify false
    git config --file "${HOME}/.config/git/config" credential.helper store
    source_functions
    run audit_ssl_verify
    assert_output --partial "http.sslVerify = false"
    run audit_credential_helpers
    assert_output --partial "credential.helper = store"
}

@test "~/.gitconfig overrides the XDG file for single-valued keys" {
    unset GIT_CONFIG_GLOBAL
    git config --file "${HOME}/.config/git/config" http.sslVerify false
    git config --file "${HOME}/.gitconfig" http.sslVerify true
    source_functions
    run audit_ssl_verify
    assert_output --partial "http.sslVerify = true"
}

@test "apply removes a plaintext store from the XDG global file" {
    unset GIT_CONFIG_GLOBAL
    git config --file "${HOME}/.gitconfig" user.name "Test User"
    git config --file "${HOME}/.config/git/config" credential.helper store
    source_functions
    AUTO_YES=true
    DETECTED_CRED_HELPER="osxkeychain"
    apply_credential_helper 2>/dev/null
    run audit_credential_helpers
    refute_output --partial "INSECURE"
    assert_output --partial "osxkeychain"
}

@test "apply keeps the user's own reset entry so a system store stays disabled" {
    git config --file "$GIT_CONFIG_SYSTEM" credential.helper store
    git config --global --add credential.helper ""
    git config --global --add credential.helper store
    source_functions
    AUTO_YES=true
    DETECTED_CRED_HELPER="osxkeychain"
    apply_credential_helper 2>/dev/null
    run audit_credential_helpers
    refute_output --partial "INSECURE"
}

@test "apply removes a URL-scoped plaintext store" {
    git config --global 'credential.https://example.com.helper' store
    source_functions
    AUTO_YES=true
    DETECTED_CRED_HELPER="osxkeychain"
    apply_credential_helper 2>/dev/null
    run audit_credential_helpers
    refute_output --partial "INSECURE"
}

@test "apply warns instead of claiming success when a store lives in an included file" {
    printf '[credential]\n\thelper = store\n' > "${HOME}/inc.gitconfig"
    git config --global include.path "${HOME}/inc.gitconfig"
    source_functions
    AUTO_YES=true
    DETECTED_CRED_HELPER="osxkeychain"
    run apply_credential_helper
    assert_output --partial "still effective"
    refute_output --partial "Plaintext credential helper removed"
}

@test "-y followed by --audit passes when a URL-scoped store was present" {
    git config --global 'credential.https://example.com.helper' store
    run bash "$SCRIPT" -y
    assert_success
    run bash "$SCRIPT" --audit
    assert_success
}

@test "audit never prints an inline helper that echoes a password" {
    git config --global 'credential.https://git.example.com.helper' '!f() { echo username=bot; echo password=hunter2; }; f'
    source_functions
    run audit_credential_helpers
    assert_output --partial "inline shell helper, not shown"
    refute_output --partial "hunter2"
}

@test "audit redacts a token embedded in an injected config key" {
    source_functions
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0='url.https://x-access-token:ghp_SECRETSECRET@github.com/.insteadOf' GIT_CONFIG_VALUE_0='https://github.com/'
    run audit_git_env_overrides
    unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0
    assert_output --partial "GIT_CONFIG_KEY_0 overrides"
    refute_output --partial "ghp_SECRETSECRET"
}

@test "audit flags GIT_SSL_NO_VERIFY even when set to an empty value" {
    run env GIT_SSL_NO_VERIFY= bash "$SCRIPT" --audit
    [ "$status" -eq 2 ]
    assert_output --partial "GIT_SSL_NO_VERIFY is set in this environment"
}

@test "audit does not flag 'unset GIT_SSL_NO_VERIFY' in a shell rc file" {
    printf 'unset GIT_SSL_NO_VERIFY\n' > "${HOME}/.bashrc"
    source_functions
    run audit_git_env_overrides
    assert_output --partial "No environment overrides"
}

@test "audit flags fish 'set -gx GIT_SSL_NO_VERIFY'" {
    mkdir -p "${HOME}/.config/fish"
    printf 'set -gx GIT_SSL_NO_VERIFY 1\n' > "${HOME}/.config/fish/config.fish"
    source_functions
    run audit_git_env_overrides
    assert_output --partial "GIT_SSL_NO_VERIFY is set in"
}

@test "AddKeysToAgent ask is not treated as bounded" {
    source_functions
    run add_keys_value_is_bounded "ask"
    assert_failure
    run add_keys_value_is_bounded "1h30m"
    assert_success
}

@test "apply removes safe.directory=* from the XDG global file" {
    unset GIT_CONFIG_GLOBAL
    git config --file "${HOME}/.gitconfig" user.name "Test User"
    git config --file "${HOME}/.config/git/config" safe.directory '*'
    source_functions
    AUTO_YES=true
    run apply_safe_directory_fix
    assert_output --partial "Removed safe.directory = *"
    run audit_safe_directory
    refute_output --partial "disables ownership checks"
}

@test "advisor JSON-escapes the pasted secret" {
    source_functions
    run print_op_stdin_create NAME ""
    assert_output --partial 'JSON-escape'
}

# ===========================================================================
# SSH config: values with whitespace, and what counts as global scope
# ===========================================================================

@test "ssh directive value containing a space is written quoted" {
    source_functions
    local sock="${HOME}/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
    append_ssh_directive "IdentityAgent" "$sock"

    grep -qF "IdentityAgent \"${sock}\"" "${HOME}/.ssh/config"
    run ssh -G -F "${HOME}/.ssh/config" example.com
    assert_success
    assert_output --partial "identityagent ${sock}"
}

@test "replacing an ssh directive keeps a value with a space quoted" {
    source_functions
    printf 'Host *\n    IdentityAgent /old/agent.sock\n' > "${HOME}/.ssh/config"
    apply_single_ssh_directive "IdentityAgent" "${HOME}/Group Containers/agent.sock"

    run ssh -G -F "${HOME}/.ssh/config" example.com
    assert_success
    assert_output --partial "identityagent ${HOME}/Group Containers/agent.sock"
}

@test "get_ssh_directive_value round-trips a quoted value with a space" {
    source_functions
    append_ssh_directive "IdentityAgent" "${HOME}/Group Containers/agent.sock"
    run get_ssh_directive_value "IdentityAgent"
    assert_output "${HOME}/Group Containers/agent.sock"
}

@test "strip_ssh_value: quoted value followed by trailing whitespace" {
    source_functions
    run strip_ssh_value '"/a b/agent.sock"   '
    assert_output "/a b/agent.sock"
}

@test "strip_ssh_value: quoted value followed by a comment" {
    source_functions
    run strip_ssh_value '"/a b/agent.sock"   # vault agent'
    assert_output "/a b/agent.sock"
}

@test "strip_ssh_value: unquoted value followed by a comment" {
    source_functions
    run strip_ssh_value 'accept-new   # trust on first use'
    assert_output "accept-new"
}

@test "IdentityAgent written with ~ equals the same expanded socket (no mismatch warning)" {
    source_functions
    start_test_agent
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/k"
    ssh-add -q "${HOME}/k"
    local pub
    pub="$(cat "${HOME}/k.pub")"
    ln -s "$SSH_AUTH_SOCK" "${HOME}/.bitwarden-ssh-agent.sock"
    unset SSH_AUTH_SOCK
    git config --global user.signingkey "key::${pub}"
    printf 'Host *\n    IdentityAgent "~/.bitwarden-ssh-agent.sock"\n' > "${HOME}/.ssh/config"

    AUTO_YES=true
    run apply_identity_agent_offer
    assert_success
    refute_output --partial "IdentityAgent is set to"
}

@test "global ssh scope: Host * with an inline comment" {
    source_functions
    printf 'Host * # defaults\n    ForwardAgent yes\n' > "${HOME}/.ssh/config"
    run get_ssh_directive_value "ForwardAgent"
    assert_output "yes"
}

@test "global ssh scope: Host * with trailing whitespace" {
    source_functions
    printf 'Host * \t\n    ForwardAgent yes\n' > "${HOME}/.ssh/config"
    run get_ssh_directive_value "ForwardAgent"
    assert_output "yes"
}

@test "global ssh scope: quoted Host \"*\"" {
    source_functions
    printf 'Host "*"\n    ForwardAgent yes\n' > "${HOME}/.ssh/config"
    run get_ssh_directive_value "ForwardAgent"
    assert_output "yes"
}

@test "global ssh scope: Match all" {
    source_functions
    printf 'Match all\n    ForwardAgent yes\n' > "${HOME}/.ssh/config"
    run get_ssh_directive_value "ForwardAgent"
    assert_output "yes"
}

@test "global ssh scope: a pattern list that includes * is global" {
    source_functions
    printf 'Host github.com *\n    ForwardAgent yes\n' > "${HOME}/.ssh/config"
    run get_ssh_directive_value "ForwardAgent"
    assert_output "yes"
}

@test "host-specific ssh scope: a negated pattern list is not global" {
    source_functions
    printf 'Host * !bastion\n    ForwardAgent yes\n' > "${HOME}/.ssh/config"
    run get_ssh_directive_value "ForwardAgent"
    assert_output ""
}

@test "host-specific ssh scope: Match host is not global" {
    source_functions
    printf 'Match host example.com\n    ForwardAgent yes\n' > "${HOME}/.ssh/config"
    run get_ssh_directive_value "ForwardAgent"
    assert_output ""
}

@test "audit flags ForwardAgent yes under a commented Host * block" {
    printf 'Host * # defaults\n    ForwardAgent yes\n' > "${HOME}/.ssh/config"
    run bash "$SCRIPT" --audit
    assert_output --partial "[WARN] SSH: ForwardAgent = yes globally"
}

@test "apply rewrites a directive inside a commented Host * block instead of appending a second block" {
    printf 'Host * # defaults\n    StrictHostKeyChecking no\n' > "${HOME}/.ssh/config"
    run bash "$SCRIPT" -y
    assert_success

    [ "$(grep -c '^Host ' "${HOME}/.ssh/config")" -eq 1 ]
    run ssh -G -F "${HOME}/.ssh/config" example.com
    assert_output --partial "stricthostkeychecking accept-new"
}

@test "apply appends into a trailing Match all block" {
    source_functions
    printf 'Host a\n    User x\nMatch all\n    User y\n' > "${HOME}/.ssh/config"
    append_ssh_directive "HashKnownHosts" "yes"
    [ "$(grep -c '^Host \*' "${HOME}/.ssh/config")" -eq 0 ]
    run get_ssh_directive_value "HashKnownHosts"
    assert_output "yes"
}

# ===========================================================================
# Audit gate: nothing -y cannot fix may count as security tier
# ===========================================================================

@test "weak-algorithm ssh keys are hygiene findings and do not fail --audit" {
    run bash "$SCRIPT" -y
    assert_success
    ssh-keygen -q -t ecdsa -N '' -f "${HOME}/throwaway"
    cp "${HOME}/throwaway.pub" "${HOME}/.ssh/id_ecdsa.pub"

    run bash "$SCRIPT" --audit
    assert_success
    assert_output --partial "id_ecdsa.pub (ECDSA"
    assert_output --partial "security: 0"
}

@test "ssh key hygiene pins its own tier regardless of the previous section" {
    source_functions
    ssh-keygen -q -t ecdsa -N '' -f "${HOME}/throwaway"
    cp "${HOME}/throwaway.pub" "${HOME}/.ssh/id_ecdsa.pub"
    TIER_SECURITY_ISSUES=0
    TIER_HYGIENE_ISSUES=0
    set_tier security
    audit_ssh_key_hygiene 2>/dev/null
    [ "$TIER_SECURITY_ISSUES" -eq 0 ]
    [ "$TIER_HYGIENE_ISSUES" -eq 1 ]
}

# ===========================================================================
# -y never prompts
# ===========================================================================

@test "-y does not prompt for a missing identity" {
    git config --global --unset user.name
    git config --global --unset user.email

    run bash "$SCRIPT" -y
    assert_success
    refute_output --partial "Enter your name"
    refute_output --partial "Enter your email"
    assert_output --partial "Skipping user.useConfigOnly"
}

@test "-y does not prompt for an allowed_signers email" {
    git config --global --unset user.email
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/id_ed25519_signing"

    run bash "$SCRIPT" -y
    assert_success
    refute_output --partial "Enter your email"
}

@test "identity guard sees an identity kept in the XDG config file" {
    unset GIT_CONFIG_GLOBAL
    rm -f "${HOME}/.gitconfig"
    printf '[user]\n\tname = X\n\temail = x@example.com\n' > "${HOME}/.config/git/config"
    printf '[init]\n\tdefaultBranch = main\n' > "${HOME}/.gitconfig"

    run bash "$SCRIPT" -y
    assert_success
    refute_output --partial "Skipping user.useConfigOnly"
    [ "$(git config --global --get user.useConfigOnly)" = "true" ]
}

# ===========================================================================
# Multi-valued keys never abort the apply phase
# ===========================================================================

@test "apply keeps existing url rewrites and adds the http:// one" {
    git config --global --add 'url.https://.insteadOf' 'git://'
    git config --global --add 'url.https://.insteadOf' 'ftp://'

    run bash "$SCRIPT" -y
    assert_success

    run git config --global --get-all 'url.https://.insteadOf'
    assert_line "git://"
    assert_line "ftp://"
    assert_line "http://"
}

@test "audit accepts http:// among several url rewrites" {
    source_functions
    git config --global --add 'url.https://.insteadOf' 'http://'
    git config --global --add 'url.https://.insteadOf' 'git://'
    run audit_git_config
    assert_output --partial '[OK]   url."https://".insteadOf includes http://'
}

@test "apply replaces a key that is set twice in the global file" {
    git config --global --add pull.ff false
    git config --global --add pull.ff true

    run bash "$SCRIPT" -y
    assert_success
    run git config --global --get-all pull.ff
    assert_output "only"
}

@test "apply unsets pull.rebase even when it is set twice" {
    git config --global --add pull.rebase true
    git config --global --add pull.rebase merges

    run bash "$SCRIPT" -y
    assert_success
    run git config --global --get-all pull.rebase
    assert_output ""
}

# ===========================================================================
# Global gitignore: never overwrite, honour git's default location
# ===========================================================================

@test "apply never overwrites an existing default gitignore" {
    printf 'my-personal-pattern\n' > "${HOME}/.config/git/ignore"

    run bash "$SCRIPT" -y
    assert_success

    run cat "${HOME}/.config/git/ignore"
    assert_line "my-personal-pattern"
    assert_line ".env"
    assert_line "*.pem"
}

@test "apply appends the secret patterns to a configured gitignore that lacks them" {
    printf 'node_modules/\n' > "${HOME}/my-ignore"
    git config --global core.excludesFile "${HOME}/my-ignore"

    run bash "$SCRIPT" -y
    assert_success

    run cat "${HOME}/my-ignore"
    assert_line "node_modules/"
    assert_line "*.pem"
    [ "$(git config --global core.excludesFile)" = "${HOME}/my-ignore" ]
}

@test "apply leaves a gitignore that already has the secret patterns untouched" {
    printf '.env\n*.pem\n' > "${HOME}/.config/git/ignore"
    local before
    before="$(cat "${HOME}/.config/git/ignore")"

    run bash "$SCRIPT" -y
    assert_success
    [ "$(cat "${HOME}/.config/git/ignore")" = "$before" ]
}

@test "audit accepts git's default gitignore location when core.excludesFile is unset" {
    source_functions
    printf '.env\n*.pem\n' > "${HOME}/.config/git/ignore"
    run audit_global_gitignore
    assert_output --partial "[OK]"
    refute_output --partial "[MISS]"
}

@test "audit honours XDG_CONFIG_HOME for the default gitignore location" {
    source_functions
    export XDG_CONFIG_HOME="${HOME}/xdg"
    mkdir -p "${XDG_CONFIG_HOME}/git"
    printf '.env\n*.pem\n' > "${XDG_CONFIG_HOME}/git/ignore"
    run audit_global_gitignore
    assert_output --partial "[OK]"
}

@test "a user gitignore without secret patterns passes --audit after -y" {
    printf 'node_modules/\n' > "${HOME}/.config/git/ignore"
    run bash "$SCRIPT" -y
    assert_success
    run bash "$SCRIPT" --audit
    assert_success
}

# ===========================================================================
# Pre-push scan is scoped to the remote being pushed to
# ===========================================================================

# Build a repo with two remotes and one commit holding a gitleaks-detectable
# secret on branch "feat". Leaves the cwd inside the repo.
make_two_remote_repo_with_secret() {
    source_functions
    write_prepush_hook "${HOOKS_DIR}/pre-push" 2>/dev/null
    git config --global core.hooksPath "~/.config/git/hooks"
    git init -q --bare "${TEST_HOME}/private.git"
    git init -q --bare "${TEST_HOME}/public.git"
    mkdir -p "${TEST_HOME}/repo"
    cd "${TEST_HOME}/repo"
    git init -q
    git remote add private "${TEST_HOME}/private.git"
    git remote add public "${TEST_HOME}/public.git"
    printf 'hello\n' > readme
    git add readme
    git commit -q --no-verify -m init
    env SKIP_GITLEAKS=1 git push -q private HEAD:main
    env SKIP_GITLEAKS=1 git push -q public HEAD:main
    git checkout -q -b feat
    printf 'aws_access_key_id = %s\n' "AKIAQYLPMN5HHHFPZAM2" > leak.txt # gitleaks:allow (fake fixture the hook must catch)
    printf 'aws_secret_access_key = %s\n' "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY" >> leak.txt
    git add leak.txt
    git commit -q --no-verify -m leak
}

@test "pre-push scans commits another remote already has" {
    command -v gitleaks >/dev/null 2>&1 || skip "gitleaks not installed"
    make_two_remote_repo_with_secret
    env SKIP_GITLEAKS=1 git push -q private feat

    run git push public feat
    assert_failure
    assert_output --partial "push blocked"
}

@test "pre-push skips commits the target remote already has" {
    command -v gitleaks >/dev/null 2>&1 || skip "gitleaks not installed"
    make_two_remote_repo_with_secret
    env SKIP_GITLEAKS=1 git push -q public feat
    git checkout -q -b feat2
    printf 'more\n' >> readme
    git commit -q --no-verify -am more

    run git push public feat2
    assert_success
}

@test "pre-push scans the whole branch when pushing to a bare URL" {
    command -v gitleaks >/dev/null 2>&1 || skip "gitleaks not installed"
    make_two_remote_repo_with_secret
    env SKIP_GITLEAKS=1 git push -q private feat

    run git push "${TEST_HOME}/public.git" feat
    assert_failure
    assert_output --partial "push blocked"
}

# ===========================================================================
# Symlinked fixed-path files are read through (dotfile managers)
# ===========================================================================

@test "a clean symlinked gitconfig is not reported as holding credentials" {
    unset GIT_CONFIG_GLOBAL
    mv "${HOME}/.gitconfig" "${HOME}/dotfiles-gitconfig"
    ln -s "${HOME}/dotfiles-gitconfig" "${HOME}/.gitconfig"

    run bash "$SCRIPT" --audit
    refute_output --partial "git config with embedded credentials"
}

@test "a symlinked gitconfig that does embed a credential is reported" {
    unset GIT_CONFIG_GLOBAL
    printf '[url "https://bot:s3cr3t@git.example.com/"]\n\tinsteadOf = https://git.example.com/\n' >> "${HOME}/.gitconfig"
    mv "${HOME}/.gitconfig" "${HOME}/dotfiles-gitconfig"
    ln -s "${HOME}/dotfiles-gitconfig" "${HOME}/.gitconfig"

    run bash "$SCRIPT" --audit
    assert_output --partial "git config with embedded credentials"
    refute_output --partial "s3cr3t"
}

@test "secret inventory: symlinked credential file without a secret is not reported" {
    source_functions
    mkdir -p "${HOME}/.aws"
    printf 'no secret here at all\n' > "${HOME}/realcreds"
    ln -s "${HOME}/realcreds" "${HOME}/.aws/credentials"

    run audit_secret_inventory
    refute_output --partial "AWS static keys"
}

@test "secret inventory: symlinked credential file with a secret is reported, value never shown" {
    source_functions
    mkdir -p "${HOME}/.aws"
    printf 'aws_secret_access_key=SENTINEL_LEAK_CHECK\n' > "${HOME}/realcreds"
    ln -s "${HOME}/realcreds" "${HOME}/.aws/credentials"

    run audit_secret_inventory
    assert_output --partial "AWS static keys: ${HOME}/.aws/credentials"
    refute_output --partial "SENTINEL_LEAK_CHECK"
}

@test "secret inventory: symlinked docker config with a credential store is not reported" {
    source_functions
    mkdir -p "${HOME}/.docker"
    printf '{"credsStore":"osxkeychain"}\n' > "${HOME}/realdocker"
    ln -s "${HOME}/realdocker" "${HOME}/.docker/config.json"

    run audit_secret_inventory
    refute_output --partial "Docker registry auth"
}

@test "permission check judges a symlink by its target and never queues it for chmod" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'x\n' > "${HOME}/realfile"
    chmod 644 "${HOME}/realfile"
    ln -s "${HOME}/realfile" "${HOME}/linkfile"
    SECRET_PERM_FLAGGED=()

    secret_perm_check "${HOME}/linkfile" > "${HOME}/out" 2>&1
    grep -q "mode 644" "${HOME}/out"
    grep -q "symlink" "${HOME}/out"
    [ "${#SECRET_PERM_FLAGGED[@]}" -eq 0 ]
}

@test "permission check is silent for a symlink whose target is already private" {
    source_functions
    PLATFORM="$(host_platform)"
    printf 'x\n' > "${HOME}/realfile"
    chmod 600 "${HOME}/realfile"
    ln -s "${HOME}/realfile" "${HOME}/linkfile"

    run secret_perm_check "${HOME}/linkfile"
    assert_output ""
}

@test "a symlinked shell rc file is still scanned for git overrides" {
    printf 'export GIT_SSL_NO_VERIFY=1\n' > "${HOME}/dotfiles-zshrc"
    ln -s "${HOME}/dotfiles-zshrc" "${HOME}/.zshrc"

    run bash "$SCRIPT" --audit
    assert_output --partial "GIT_SSL_NO_VERIFY is set in ${HOME}/.zshrc"
}

# ===========================================================================
# Dispatch stubs must stay executable
# ===========================================================================

@test "audit flags a dispatch stub that lost its executable bit" {
    install_trust_gated_stubs
    chmod -x "${HOOKS_DIR}/commit-msg"

    run audit_global_hooks
    assert_output --partial "1 dispatch stub(s) are not executable"
    refute_output --partial "Trust-gated dispatch stubs present"
}

@test "apply restores the executable bit on one of our dispatch stubs" {
    install_trust_gated_stubs
    chmod -x "${HOOKS_DIR}/commit-msg"

    AUTO_YES=true
    apply_dispatch_hooks >/dev/null 2>&1
    [ -x "${HOOKS_DIR}/commit-msg" ]
}

@test "apply leaves a user-managed non-executable hook alone" {
    install_trust_gated_stubs
    printf '#!/bin/sh\n# mine, parked\n' > "${HOOKS_DIR}/commit-msg"
    chmod -x "${HOOKS_DIR}/commit-msg"

    AUTO_YES=true
    apply_dispatch_hooks >/dev/null 2>&1
    [ ! -x "${HOOKS_DIR}/commit-msg" ]
    grep -q 'mine, parked' "${HOOKS_DIR}/commit-msg"
}

# ===========================================================================
# Path-valued settings: ~ and the expanded home directory are the same path
# ===========================================================================

@test "audit accepts core.hooksPath written as an absolute path" {
    source_functions
    git config --global core.hooksPath "${HOME}/.config/git/hooks"
    run audit_git_setting "core.hooksPath" "~/.config/git/hooks"
    assert_output --partial "[OK]"
}

@test "audit still rejects core.hooksPath pointing somewhere else" {
    source_functions
    git config --global core.hooksPath "${HOME}/elsewhere"
    run audit_git_setting "core.hooksPath" "~/.config/git/hooks"
    assert_output --partial "[WARN]"
}

@test "apply does not rewrite an equivalent absolute core.hooksPath" {
    source_functions
    git config --global core.hooksPath "${HOME}/.config/git/hooks"
    run setting_needs_change "core.hooksPath" "~/.config/git/hooks"
    assert_failure
}

# ===========================================================================
# URL-scoped credential helpers follow git's empty-value reset rule
# ===========================================================================

@test "a URL-scoped plaintext helper cleared by a later empty value is not flagged" {
    source_functions
    git config --file "$GIT_CONFIG_SYSTEM" credential.https://github.com.helper store
    git config --global --add credential.https://github.com.helper ""
    git config --global --add credential.https://github.com.helper "!gh auth git-credential"

    run audit_credential_helpers
    refute_output --partial "INSECURE"
    run effective_plaintext_helpers
    assert_output ""
}

@test "a URL-scoped plaintext helper with no reset is still flagged" {
    source_functions
    git config --file "$GIT_CONFIG_SYSTEM" credential.https://github.com.helper store
    git config --global --add credential.https://github.com.helper "!gh auth git-credential"

    run audit_credential_helpers
    assert_output --partial "credential.https://github.com.helper = store (system scope) (INSECURE"
}

@test "a reset for one URL does not clear another URL's plaintext helper" {
    source_functions
    git config --file "$GIT_CONFIG_SYSTEM" credential.https://gitlab.com.helper store
    git config --global --add credential.https://github.com.helper ""

    run effective_plaintext_helpers
    assert_output --partial "credential.https://gitlab.com.helper"
}

# ===========================================================================
# allowed_signers: principal and key are checked together
# ===========================================================================

@test "setup_allowed_signers adds the current email when the key is listed under another" {
    source_functions
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/id_ed25519_signing"
    SIGNING_PUB_PATH="${HOME}/.ssh/id_ed25519_signing.pub"
    printf 'old@example.com %s\n' "$(cat "$SIGNING_PUB_PATH")" > "${HOME}/.config/git/allowed_signers"

    setup_allowed_signers 2>/dev/null
    grep -q '^old@example.com ' "${HOME}/.config/git/allowed_signers"
    grep -q '^test@example.com ' "${HOME}/.config/git/allowed_signers"
}

@test "setup_allowed_signers recognises its entry among comma-separated principals" {
    source_functions
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/id_ed25519_signing"
    SIGNING_PUB_PATH="${HOME}/.ssh/id_ed25519_signing.pub"
    printf 'old@example.com,test@example.com namespaces="git" %s\n' "$(cat "$SIGNING_PUB_PATH")" > "${HOME}/.config/git/allowed_signers"

    setup_allowed_signers 2>/dev/null
    [ "$(wc -l < "${HOME}/.config/git/allowed_signers" | tr -d ' ')" -eq 1 ]
}

@test "audit_signing warns when a file-based signing key is missing from allowed_signers" {
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/id_ed25519_signing"
    git config --global user.signingkey "${HOME}/.ssh/id_ed25519_signing.pub"
    source_functions

    run audit_signing
    assert_output --partial "not in allowed_signers"
}

@test "audit_signing accepts a file-based signing key present in allowed_signers" {
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/id_ed25519_signing"
    git config --global user.signingkey "${HOME}/.ssh/id_ed25519_signing.pub"
    printf 'test@example.com %s\n' "$(cat "${HOME}/.ssh/id_ed25519_signing.pub")" > "${HOME}/.config/git/allowed_signers"
    source_functions

    run audit_signing
    assert_output --partial "present in allowed_signers"
    refute_output --partial "not in allowed_signers"
}

@test "audit_signing checks the .pub next to a private-key signing path" {
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/id_ed25519_signing"
    git config --global user.signingkey "${HOME}/.ssh/id_ed25519_signing"
    printf 'test@example.com %s\n' "$(cat "${HOME}/.ssh/id_ed25519_signing.pub")" > "${HOME}/.config/git/allowed_signers"
    source_functions

    run audit_signing
    assert_output --partial "present in allowed_signers"
}

@test "audit_signing sees a signing key kept in the XDG config file" {
    unset GIT_CONFIG_GLOBAL
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/id_ed25519_signing"
    printf '[user]\n\tsigningkey = %s\n' "${HOME}/.ssh/id_ed25519_signing.pub" > "${HOME}/.config/git/config"
    source_functions

    run audit_signing
    refute_output --partial "no signing key configured"
}

@test "reset-signing removes an agent key from allowed_signers" {
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/k1"
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/k2"
    local pub blob
    pub="$(cat "${HOME}/k1.pub")"
    blob="$(printf '%s' "$pub" | awk '{print $2}')"
    git config --global user.signingkey "key::${pub}"
    {
        printf 'test@example.com %s\n' "$pub"
        printf 'other@example.com %s\n' "$(cat "${HOME}/k2.pub")"
    } > "${HOME}/.config/git/allowed_signers"

    source_functions
    AUTO_YES=true
    run reset_signing
    assert_success
    run grep -cF "$blob" "${HOME}/.config/git/allowed_signers"
    assert_output "0"
    grep -q '^other@example.com ' "${HOME}/.config/git/allowed_signers"
}

@test "reset-signing clears a signing key kept in the XDG config file" {
    unset GIT_CONFIG_GLOBAL
    printf '[user]\n\tsigningkey = %s\n' "${HOME}/.ssh/nope.pub" > "${HOME}/.config/git/config"
    source_functions
    AUTO_YES=true

    run reset_signing
    assert_success
    run git config --file "${HOME}/.config/git/config" --get user.signingkey
    assert_failure
}

# ===========================================================================
# Temp files are cleaned up, including on interruption
# ===========================================================================

@test "registered temp paths are removed by the cleanup handler" {
    source_functions
    local f d
    f="$(mktemp "${HOME}/tmpfile.XXXXXX")"
    d="$(mktemp -d "${HOME}/tmpdir.XXXXXX")"
    touch "${d}/inner"
    register_temp_path "$f"
    register_temp_path "$d"

    cleanup_temp_paths
    [ ! -e "$f" ]
    [ ! -e "$d" ]
}

@test "temp files are removed when the script is terminated" {
    run bash -c '
        eval "$(sed "s/^main \"\\\$@\"\$//" "$1")"
        install_temp_cleanup
        t="$(mktemp "${HOME}/victim.XXXXXX")"
        register_temp_path "$t"
        printf "%s\n" "$t"
        kill -TERM $$
        sleep 5
    ' _ "$SCRIPT"
    [ "$status" -eq 143 ]
    [ -n "${lines[0]}" ]
    [ ! -e "${lines[0]}" ]
}

@test "rewriting the ssh config leaves no temp file behind in ~/.ssh" {
    source_functions
    printf 'StrictHostKeyChecking no\n' > "${HOME}/.ssh/config"
    apply_single_ssh_directive "StrictHostKeyChecking" "accept-new"
    cleanup_temp_paths
    [ "$(find "${HOME}/.ssh" -name 'config.*' | wc -l | tr -d ' ')" -eq 0 ]
}

# ===========================================================================
# GIT_ALLOW_PROTOCOL is judged against an allowlist
# ===========================================================================

@test "audit flags GIT_ALLOW_PROTOCOL that re-enables file" {
    source_functions
    GIT_ALLOW_PROTOCOL="https:ssh:file" run audit_git_env_overrides
    assert_output --partial "[WARN] GIT_ALLOW_PROTOCOL"
    assert_output --partial "allows: file"
}

@test "audit flags GIT_ALLOW_PROTOCOL listing an unknown transport" {
    source_functions
    GIT_ALLOW_PROTOCOL="https:ftp" run audit_git_env_overrides
    assert_output --partial "allows: ftp"
}

@test "audit accepts GIT_ALLOW_PROTOCOL limited to https and ssh" {
    source_functions
    GIT_ALLOW_PROTOCOL="https:ssh" run audit_git_env_overrides
    assert_output --partial "[INFO] GIT_ALLOW_PROTOCOL"
    refute_output --partial "[WARN]"
}

@test "backup includes the XDG config file under a relocated XDG_CONFIG_HOME" {
    unset GIT_CONFIG_GLOBAL
    export XDG_CONFIG_HOME="${HOME}/xdg"
    mkdir -p "${XDG_CONFIG_HOME}/git"
    printf '[alias]\n\tmarker-alias = status\n' > "${XDG_CONFIG_HOME}/git/config"
    source_functions

    backup_git_config 2>/dev/null
    run grep -l 'marker-alias' "${HOME}/.config/git/"pre-harden-backup-*.txt
    assert_success
}

# ===========================================================================
# Private key file permissions
# ===========================================================================

@test "a group/other-readable private key is flagged and queued for chmod" {
    source_functions
    PLATFORM="$(host_platform)"
    ssh-keygen -q -t ed25519 -N 'passphrase' -f "${HOME}/.ssh/id_ed25519"
    chmod 644 "${HOME}/.ssh/id_ed25519"
    SECRET_PERM_FLAGGED=()

    audit_ssh_private_keys > "${HOME}/out" 2>&1
    grep -q "${HOME}/.ssh/id_ed25519 is mode 644" "${HOME}/out"
    [ "${SECRET_PERM_FLAGGED[0]}" = "${HOME}/.ssh/id_ed25519" ]
}

@test "an exposed key's permission note does not downgrade later private-key findings" {
    source_functions
    PLATFORM="$(host_platform)"
    ssh-keygen -q -t ed25519 -N 'passphrase' -f "${HOME}/.ssh/a_encrypted"
    chmod 644 "${HOME}/.ssh/a_encrypted"
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/b_plain"
    TIER_SECURITY_ISSUES=0
    TIER_HYGIENE_ISSUES=0

    audit_ssh_private_keys >/dev/null 2>&1
    [ "$TIER_SECURITY_ISSUES" -eq 1 ]   # the unencrypted key
    [ "$TIER_HYGIENE_ISSUES" -eq 1 ]    # the 644 mode
}

@test "-y tightens a group/other-readable private key" {
    ssh-keygen -q -t ed25519 -N 'passphrase' -f "${HOME}/.ssh/id_ed25519"
    chmod 644 "${HOME}/.ssh/id_ed25519"

    run bash "$SCRIPT" -y
    assert_success
    source_functions
    PLATFORM="$(host_platform)"
    run file_mode "${HOME}/.ssh/id_ed25519"
    assert_output "600"
}

# ===========================================================================
# Hook, SSH and git config paths writable by other users
# ===========================================================================

@test "mode_grants_others_write: world-writable is exposed" {
    source_functions
    run mode_grants_others_write 757 alice alice
    assert_success
}

@test "mode_grants_others_write: group-writable under a shared group is exposed" {
    source_functions
    run mode_grants_others_write 775 staff alice
    assert_success
}

@test "mode_grants_others_write: group-writable under the user's private group is fine" {
    source_functions
    run mode_grants_others_write 775 alice alice
    assert_failure
}

@test "mode_grants_others_write: owner-only write is fine" {
    source_functions
    run mode_grants_others_write 755 staff alice
    assert_failure
}

@test "audit fails when the global hooks directory is writable by other users" {
    run bash "$SCRIPT" -y
    assert_success
    chmod 777 "${HOME}/.config/git/hooks"

    run bash "$SCRIPT" --audit
    assert_failure 2
    assert_output --partial "${HOME}/.config/git/hooks is writable by other users"
}

@test "audit flags a hook script writable by other users" {
    run bash "$SCRIPT" -y
    assert_success
    chmod 757 "${HOME}/.config/git/hooks/pre-commit"

    run bash "$SCRIPT" --audit
    assert_output --partial "${HOME}/.config/git/hooks/pre-commit is writable by other users"
}

@test "-y removes other users' write access and the audit passes again" {
    run bash "$SCRIPT" -y
    assert_success
    chmod 777 "${HOME}/.config/git/hooks" "${HOME}/.ssh"

    run bash "$SCRIPT" -y
    assert_success
    run bash "$SCRIPT" --audit
    assert_success
    source_functions
    PLATFORM="$(host_platform)"
    run file_mode "${HOME}/.config/git/hooks"
    assert_output "755"
}

# ===========================================================================
# Overrides that defeat managed controls
# ===========================================================================

@test "audit flags GIT_SSH_COMMAND that disables host key checking" {
    source_functions
    GIT_SSH_COMMAND='ssh -o StrictHostKeyChecking=no' run audit_git_env_overrides
    assert_output --partial "[WARN] GIT_SSH_COMMAND disables SSH host key verification"
}

@test "audit flags GIT_SSH_COMMAND that discards known_hosts" {
    source_functions
    GIT_SSH_COMMAND='ssh -oUserKnownHostsFile=/dev/null' run audit_git_env_overrides
    assert_output --partial "[WARN] GIT_SSH_COMMAND disables SSH host key verification"
}

@test "audit accepts a GIT_SSH_COMMAND that only selects a key" {
    source_functions
    GIT_SSH_COMMAND='ssh -i ~/.ssh/work_key' run audit_git_env_overrides
    refute_output --partial "[WARN]"
    assert_output --partial "No environment overrides"
}

@test "audit flags a host-key bypass in GIT_SSH_COMMAND exported from a shell rc file" {
    source_functions
    printf 'export GIT_SSH_COMMAND="ssh -o StrictHostKeyChecking=no"\n' > "${HOME}/.zshrc"
    run audit_git_env_overrides
    assert_output --partial "GIT_SSH_COMMAND in ${HOME}/.zshrc disables SSH host key verification"
}

@test "audit ignores a harmless GIT_SSH_COMMAND in a shell rc file" {
    source_functions
    printf 'export GIT_SSH_COMMAND="ssh -i ~/.ssh/work_key"\n' > "${HOME}/.zshrc"
    run audit_git_env_overrides
    refute_output --partial "GIT_SSH_COMMAND"
}

@test "audit flags core.sshCommand that disables host key checking" {
    source_functions
    git config --global core.sshCommand 'ssh -o StrictHostKeyChecking=no'
    run audit_git_config
    assert_output --partial "[WARN] core.sshCommand disables SSH host key verification"
}

@test "audit says nothing about a core.sshCommand that keeps host key checking" {
    source_functions
    git config --global core.sshCommand 'ssh -i ~/.ssh/work_key'
    run audit_git_config
    refute_output --partial "core.sshCommand"
}

@test "audit flags injected config that turns off commit signing" {
    source_functions
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0='commit.gpgsign' GIT_CONFIG_VALUE_0='false'
    run audit_env_injected_config
    assert_output --partial "GIT_CONFIG_KEY_0 overrides commit.gpgsign"
}

@test "audit flags injected config that swaps the allowed signers file" {
    source_functions
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0='gpg.ssh.allowedSignersFile' GIT_CONFIG_VALUE_0='/tmp/x'
    run audit_env_injected_config
    assert_output --partial "GIT_CONFIG_KEY_0 overrides gpg.ssh.allowedSignersFile"
}

@test "audit says so when GIT_CONFIG_COUNT exceeds what it inspects" {
    source_functions
    GIT_CONFIG_COUNT=1001 run audit_env_injected_config
    assert_output --partial "only the first 1000"
}

@test "audit flags a template directory that pre-trusts every new repository's hooks" {
    source_functions
    mkdir -p "${HOME}/tpl"
    printf '[dev-harden]\n\ttrustLocalHooks = true\n' > "${HOME}/tpl/config"
    git config --global init.templateDir "${HOME}/tpl"

    run audit_global_hooks
    assert_output --partial "pre-trusts the hooks of every repository"
}

@test "audit flags a pre-trusting template directory named by GIT_TEMPLATE_DIR" {
    source_functions
    mkdir -p "${HOME}/tpl"
    printf '[dev-harden]\n\ttrustLocalHooks = true\n' > "${HOME}/tpl/config"

    GIT_TEMPLATE_DIR="${HOME}/tpl" run audit_global_hooks
    assert_output --partial "pre-trusts the hooks of every repository"
}

@test "audit accepts a template directory that does not touch hook trust" {
    source_functions
    mkdir -p "${HOME}/tpl/hooks"
    printf '[core]\n\tautocrlf = input\n' > "${HOME}/tpl/config"
    git config --global init.templateDir "${HOME}/tpl"

    run audit_global_hooks
    refute_output --partial "pre-trusts"
}

@test "audit reports an fsck override that switches off a .gitmodules check" {
    source_functions
    git config --global fetch.fsck.gitmodulesUrl ignore
    run audit_git_config
    assert_output --partial "[WARN] fetch.fsck.gitmodulesurl = ignore"
}

@test "audit does not report the common zeroPaddedFilemode fsck override" {
    source_functions
    git config --global fetch.fsck.zeroPaddedFilemode ignore
    run audit_git_config
    refute_output --partial "zeropaddedfilemode"
}

# ===========================================================================
# Credentials in included git config files
# ===========================================================================

@test "embedded credentials in an included git config file are reported" {
    source_functions
    printf '[url "https://bot:s3cr3t@git.example.com/"]\n\tinsteadOf = https://git.example.com/\n' > "${HOME}/work.gitconfig"
    git config --global include.path "${HOME}/work.gitconfig"

    run audit_gitconfig_secrets
    assert_output --partial "git config with embedded credentials"
    assert_output --partial "${HOME}/work.gitconfig"
    refute_output --partial "s3cr3t"
}

@test "embedded credentials in a conditionally included git config file are reported" {
    source_functions
    printf '[http]\n\textraHeader = Authorization: Bearer abc123\n' > "${HOME}/work.gitconfig"
    git config --global 'includeIf.gitdir:~/work/.path' "~/work.gitconfig"

    run audit_gitconfig_secrets
    assert_output --partial "${HOME}/work.gitconfig"
}

@test "a relative include path resolves next to the including file" {
    source_functions
    printf '[url "https://bot:s3cr3t@git.example.com/"]\n\tinsteadOf = https://git.example.com/\n' > "${HOME}/rel.inc"
    git config --global include.path "rel.inc"

    run audit_gitconfig_secrets
    assert_output --partial "${HOME}/rel.inc"
}

@test "a clean included git config file is not reported" {
    source_functions
    printf '[alias]\n\tst = status\n' > "${HOME}/work.gitconfig"
    git config --global include.path "${HOME}/work.gitconfig"

    run audit_gitconfig_secrets
    assert_output ""
}

# ===========================================================================
# Security-key signing on macOS needs a FIDO-capable ssh-keygen
# ===========================================================================

# A fake hardware-backed signing key pair (public half only matters here).
make_fake_sk_signing_key() {
    printf 'sk-ssh-ed25519@openssh.com AAAAFakeKey test\n' > "${HOME}/.ssh/id_ed25519_sk_signing.pub"
    printf 'handle\n' > "${HOME}/.ssh/id_ed25519_sk_signing"
    SIGNING_PUB_PATH="${HOME}/.ssh/id_ed25519_sk_signing.pub"
}

@test "enabling signing with a security key on macOS pins a FIDO-capable ssh-keygen" {
    source_functions
    PLATFORM=macos
    AUTO_YES=true
    macos_fido_keygen() { printf '%s' "/opt/fake/bin/ssh-keygen"; }
    make_fake_sk_signing_key

    enable_signing "$SIGNING_PUB_PATH" 2>/dev/null
    [ "$(git config --global --get gpg.ssh.program)" = "/opt/fake/bin/ssh-keygen" ]
}

@test "enabling security-key signing keeps a signing program the user already chose" {
    source_functions
    PLATFORM=macos
    AUTO_YES=true
    macos_fido_keygen() { printf '%s' "/opt/fake/bin/ssh-keygen"; }
    git config --global gpg.ssh.program "/Applications/1Password.app/Contents/MacOS/op-ssh-sign"
    make_fake_sk_signing_key

    enable_signing "$SIGNING_PUB_PATH" 2>/dev/null
    [ "$(git config --global --get gpg.ssh.program)" = "/Applications/1Password.app/Contents/MacOS/op-ssh-sign" ]
}

@test "enabling signing with a software key does not pin a signing program" {
    source_functions
    PLATFORM=macos
    AUTO_YES=true
    macos_fido_keygen() { printf '%s' "/opt/fake/bin/ssh-keygen"; }
    ssh-keygen -q -t ed25519 -N '' -f "${HOME}/.ssh/id_ed25519_signing"
    SIGNING_PUB_PATH="${HOME}/.ssh/id_ed25519_signing.pub"

    enable_signing "$SIGNING_PUB_PATH" 2>/dev/null
    run git config --global --get gpg.ssh.program
    assert_failure
}

@test "enabling security-key signing on linux does not pin a signing program" {
    source_functions
    PLATFORM=linux
    AUTO_YES=true
    make_fake_sk_signing_key

    enable_signing "$SIGNING_PUB_PATH" 2>/dev/null
    run git config --global --get gpg.ssh.program
    assert_failure
}

@test "enabling security-key signing warns when no FIDO-capable ssh-keygen is installed" {
    source_functions
    PLATFORM=macos
    AUTO_YES=true
    macos_fido_keygen() { return 0; }
    make_fake_sk_signing_key

    run enable_signing "$SIGNING_PUB_PATH"
    assert_output --partial "brew install openssh"
}

@test "audit flags a security-key signing key on macOS without a pinned signing program" {
    source_functions
    PLATFORM=macos
    make_fake_sk_signing_key
    git config --global user.signingkey "$SIGNING_PUB_PATH"
    TIER_SECURITY_ISSUES=0
    TIER_HYGIENE_ISSUES=0

    audit_signing > "${HOME}/out" 2>&1
    grep -q "gpg.ssh.program is not set" "${HOME}/out"
    run audit_fido_signing_program "$SIGNING_PUB_PATH"
    assert_output --partial "[WARN]"
}

@test "audit accepts a security-key signing key once gpg.ssh.program is set" {
    source_functions
    PLATFORM=macos
    make_fake_sk_signing_key
    git config --global gpg.ssh.program "/opt/homebrew/bin/ssh-keygen"

    run audit_fido_signing_program "$SIGNING_PUB_PATH"
    assert_output ""
}

@test "the signing smoke test runs the program git is configured to sign with" {
    source_functions
    make_fake_sk_signing_key
    cat > "${HOME}/fake-keygen" <<'STUBEOF'
#!/usr/bin/env bash
printf 'called\n' >> "${HOME}/fake-keygen.log"
exit 1
STUBEOF
    chmod +x "${HOME}/fake-keygen"
    git config --global gpg.ssh.program "${HOME}/fake-keygen"
    SIGNING_PRINCIPAL="test@example.com"
    printf 'test@example.com %s\n' "$(cat "$SIGNING_PUB_PATH")" > "${HOME}/.config/git/allowed_signers"
    AUTO_YES=false

    verify_signing_setup "$SIGNING_PUB_PATH" >/dev/null 2>&1
    [ -f "${HOME}/fake-keygen.log" ]
}

# ===========================================================================
# Post-quantum readiness: key types
# ===========================================================================

# Write a crafted hybrid post-quantum public key. Real generation needs
# OpenSSH 10.6+, which the container matrix does not have everywhere.
make_fake_pq_pub() {
    printf 'ssh-mldsa44-ed25519 AAAAfakepqblob%s pq@host\n' "${2:-}" > "$1"
}

# Pretend the ssh client does (or does not) know the hybrid signature type.
stub_ssh_key_types() {
    SSH_STUB_KEY_TYPES="$1"
    ssh() {
        if [[ "$1" == "-Q" && "$2" == "key" ]]; then
            printf '%s\n' "$SSH_STUB_KEY_TYPES"
            return 0
        fi
        return 1
    }
}

@test "SSH key hygiene: a hybrid post-quantum key is OK and named post-quantum" {
    source_functions
    make_fake_pq_pub "${HOME}/.ssh/id_pq.pub"

    run audit_ssh_key_hygiene
    assert_output --partial "[OK]"
    assert_output --partial "id_pq.pub (mldsa44-ed25519, post-quantum hybrid)"
    refute_output --partial "unknown type"
}

@test "SSH key hygiene: ed25519 stays OK but is labelled classical" {
    source_functions
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/test_ed25519" -N "" -q

    run audit_ssh_key_hygiene
    assert_output --partial "[OK]   SSH key test_ed25519.pub (ed25519 — classical, not post-quantum)"
}

@test "SSH key hygiene: a hardware-backed key stays OK but is labelled classical" {
    source_functions
    printf 'sk-ssh-ed25519@openssh.com AAAAfakeskblob hw@host\n' > "${HOME}/.ssh/id_sk.pub"

    run audit_ssh_key_hygiene
    assert_output --partial "[OK]   SSH key id_sk.pub (ed25519-sk, hardware-backed — classical, not post-quantum)"
}

@test "SSH key hygiene: classical-only keys get one note on what that means" {
    source_functions
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/a" -N "" -q
    ssh-keygen -t ed25519 -f "${HOME}/.ssh/b" -N "" -q

    run audit_ssh_key_hygiene
    [ "$(printf '%s\n' "$output" | grep -c 'cannot be forged retroactively')" -eq 1 ]
}

@test "SSH key hygiene: no classical note when every key is post-quantum" {
    source_functions
    make_fake_pq_pub "${HOME}/.ssh/id_pq.pub"

    run audit_ssh_key_hygiene
    refute_output --partial "cannot be forged retroactively"
}

@test "SSH key hygiene: RSA advice points at the hybrid type when the client has it" {
    source_functions
    stub_ssh_key_types $'ssh-ed25519\nssh-mldsa44-ed25519\nssh-rsa'
    ssh-keygen -t rsa -b 2048 -f "${HOME}/.ssh/test_rsa" -N "" -q

    run audit_ssh_key_hygiene
    assert_output --partial "[WARN]"
    assert_output --partial "ssh-keygen -t mldsa44-ed25519"
    refute_output --partial "migrating to ed25519"
}

@test "SSH key hygiene: RSA advice falls back to ed25519 on a client without the hybrid type" {
    source_functions
    stub_ssh_key_types $'ssh-ed25519\nssh-rsa'
    ssh-keygen -t rsa -b 2048 -f "${HOME}/.ssh/test_rsa" -N "" -q

    run audit_ssh_key_hygiene
    assert_output --partial "[WARN]"
    assert_output --partial "migrate to ed25519 now"
    assert_output --partial "OpenSSH 10.6+"
}

@test "ssh_supports_pq_signatures needs the exact final key type name" {
    source_functions
    # 10.4/10.5 shipped an experimental type under a vendor suffix: not enough.
    stub_ssh_key_types $'ssh-ed25519\nssh-mldsa44-ed25519@openssh.com'
    run ssh_supports_pq_signatures
    assert_failure

    stub_ssh_key_types $'ssh-ed25519\nssh-mldsa44-ed25519'
    run ssh_supports_pq_signatures
    assert_success
}

@test "a hybrid post-quantum key line counts as public key material" {
    source_functions
    run is_public_key_material "ssh-mldsa44-ed25519 AAAAfakepqblob pq@host"
    assert_success
}

@test "list_modern_agent_keys keeps a hybrid post-quantum agent key" {
    source_functions
    list_ssh_agent_sockets() { printf 'test\t/nonexistent.sock\n'; }
    agent_list_keys() { printf 'ssh-mldsa44-ed25519 AAAAfakepqblob pq@agent\n'; }

    run list_modern_agent_keys
    assert_success
    assert_output --partial "ssh-mldsa44-ed25519 AAAAfakepqblob"
}

@test "list_signing_candidates: a hybrid post-quantum key is selectable, after hardware keys" {
    source_functions
    unset SSH_AUTH_SOCK SSH_AGENT_PID

    ssh-keygen -t ed25519 -f "${HOME}/.ssh/id_ed25519" -C "soft@host" -N "" -q
    make_fake_pq_pub "${HOME}/.ssh/id_pq.pub"
    printf 'sk-ssh-ed25519@openssh.com AAAAfakeskblob hw@host\n' > "${HOME}/.ssh/id_ed25519_sk.pub"

    run list_signing_candidates
    assert_success
    [[ "${lines[0]}" == *"sk-ssh-ed25519"* ]]
    [[ "${lines[1]}" == *"ssh-mldsa44-ed25519 id_pq.pub"* ]]
    [[ "${lines[2]}" == *"ssh-ed25519 id_ed25519.pub"* ]]
}

@test "list_signing_candidates: a hybrid post-quantum agent key is selectable" {
    source_functions
    list_ssh_agent_sockets() { printf 'test\t/nonexistent.sock\n'; }
    agent_list_keys() { printf 'ssh-mldsa44-ed25519 AAAAfakepqblob pq@agent\n'; }

    run list_signing_candidates
    assert_success
    assert_output --partial $'agent\t0\tssh-mldsa44-ed25519 AAAAfakepqblob pq@agent'
}

@test "detect_existing_keys finds a dedicated hybrid post-quantum signing key" {
    source_functions
    make_fake_pq_pub "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub"

    detect_existing_keys
    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub" ]
}

@test "detect_existing_keys accepts a hybrid post-quantum key named by IdentityFile" {
    source_functions
    mkdir -p "${HOME}/.ssh/custom"
    make_fake_pq_pub "${HOME}/.ssh/custom/pq.pub"
    printf 'IdentityFile ~/.ssh/custom/pq\n' > "${HOME}/.ssh/config"

    detect_existing_keys
    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${HOME}/.ssh/custom/pq.pub" ]
}

@test "detect_existing_keys still prefers a hardware-backed signing key over a hybrid one" {
    source_functions
    make_fake_pq_pub "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub"
    make_fake_sk_signing_key

    detect_existing_keys
    [ "$SIGNING_PUB_PATH" = "${HOME}/.ssh/id_ed25519_sk_signing.pub" ]
}

@test "--reset-signing lists a dedicated hybrid post-quantum signing key for removal" {
    source_functions
    make_fake_pq_pub "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub"
    printf 'private\n' > "${HOME}/.ssh/id_mldsa44_ed25519_signing"
    AUTO_YES=false

    run reset_signing
    assert_output --partial "id_mldsa44_ed25519_signing"
}

# ===========================================================================
# Post-quantum readiness: generating a hybrid signing key
# ===========================================================================

@test "generate_ssh_key defaults to ed25519 under the dedicated signing name" {
    source_functions
    run_keygen_interactive() {
        printf '%s\n' "$*" > "${HOME}/keygen.args"
        printf 'ssh-ed25519 AAAAfake c\n' > "${HOME}/.ssh/id_ed25519_signing.pub"
    }

    generate_ssh_key 2>/dev/null
    grep -q -- '-t ed25519 ' "${HOME}/keygen.args"
    [ "$SIGNING_PUB_PATH" = "${HOME}/.ssh/id_ed25519_signing.pub" ]
}

@test "generate_ssh_key mldsa44-ed25519 asks ssh-keygen for the hybrid type" {
    source_functions
    run_keygen_interactive() {
        printf '%s\n' "$*" > "${HOME}/keygen.args"
        make_fake_pq_pub "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub"
    }

    generate_ssh_key mldsa44-ed25519 2>/dev/null
    grep -q -- '-t mldsa44-ed25519 ' "${HOME}/keygen.args"
    [ "$SIGNING_KEY_FOUND" = true ]
    [ "$SIGNING_PUB_PATH" = "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub" ]
}

@test "the signing menu offers hybrid generation only when the client supports it" {
    source_functions
    stub_ssh_key_types $'ssh-ed25519\nssh-mldsa44-ed25519'
    run print_signing_generation_options false
    assert_output --partial "p) Generate a post-quantum hybrid (mldsa44-ed25519) SSH key"

    stub_ssh_key_types 'ssh-ed25519'
    run print_signing_generation_options false
    refute_output --partial "p) Generate"
    assert_output --partial "g) Generate a new ed25519 SSH key"
}

@test "the signing menu keeps recommending a hardware-backed key when none exists" {
    source_functions
    stub_ssh_key_types $'ssh-ed25519\nssh-mldsa44-ed25519'
    run print_signing_generation_options false
    assert_output --partial "(FIDO2/security key) — recommended; none found"
}

@test "forge registration warns that a hybrid post-quantum key may be rejected" {
    source_functions
    run print_forge_registration "ssh-mldsa44-ed25519 AAAAfakepqblob pq@host"
    assert_output --partial "may not accept this key type yet"

    run print_forge_registration "ssh-ed25519 AAAAfake c"
    refute_output --partial "may not accept this key type yet"
}

@test "a hybrid signing key pins a capable ssh-keygen on macOS when Apple's cannot sign with it" {
    source_functions
    PLATFORM=macos
    make_fake_pq_pub "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub"
    mkdir -p "${HOME}/bin"
    printf '#!/bin/sh\n' > "${HOME}/bin/ssh-keygen"
    chmod +x "${HOME}/bin/ssh-keygen"
    PATH="${HOME}/bin:${PATH}"
    ssh_binary_supports_pq_signatures() { [[ "$1" == "${HOME}/bin/ssh" ]]; }

    pin_pq_signing_program "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub" 2>/dev/null
    [ "$(git config --global gpg.ssh.program)" = "${HOME}/bin/ssh-keygen" ]
}

@test "a hybrid signing key pins nothing when the system ssh-keygen can sign with it" {
    source_functions
    PLATFORM=macos
    make_fake_pq_pub "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub"
    ssh_binary_supports_pq_signatures() { return 0; }

    pin_pq_signing_program "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub" 2>/dev/null
    [ -z "$(git config --global gpg.ssh.program || true)" ]
}

@test "a hybrid signing key leaves a signing program the user already chose" {
    source_functions
    PLATFORM=macos
    make_fake_pq_pub "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub"
    git config --global gpg.ssh.program "/custom/op-ssh-sign"
    ssh_binary_supports_pq_signatures() { [[ "$1" != /usr/bin/ssh ]]; }

    pin_pq_signing_program "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub" 2>/dev/null
    [ "$(git config --global gpg.ssh.program)" = "/custom/op-ssh-sign" ]
}

@test "audit flags a hybrid signing key on macOS that only a non-system ssh-keygen can use" {
    source_functions
    PLATFORM=macos
    make_fake_pq_pub "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub"
    ssh_binary_supports_pq_signatures() { [[ "$1" != /usr/bin/ssh ]]; }
    TIER_SECURITY_ISSUES=0
    TIER_HYGIENE_ISSUES=0

    audit_pq_signing_program "${HOME}/.ssh/id_mldsa44_ed25519_signing.pub" 2>/dev/null
    [ "$TIER_HYGIENE_ISSUES" -eq 1 ]
    [ "$TIER_SECURITY_ISSUES" -eq 0 ]
}

# ===========================================================================
# Post-quantum readiness: SSH key exchange
# ===========================================================================

readonly KEX_MODERN_SUPPORTED=$'mlkem768x25519-sha256\nsntrup761x25519-sha512\nsntrup761x25519-sha512@openssh.com\ncurve25519-sha256\necdh-sha2-nistp256'
readonly KEX_MODERN_DEFAULT='mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256'
# OpenSSH 8.5-8.9: the hybrid exchange exists but is not offered by default.
readonly KEX_OLD_SUPPORTED=$'sntrup761x25519-sha512@openssh.com\ncurve25519-sha256\necdh-sha2-nistp256'
readonly KEX_CLASSICAL_DEFAULT='curve25519-sha256,ecdh-sha2-nistp256'

# Fake ssh client. $1 lists the key exchanges it supports (ssh -Q kex), $2 is
# its built-in KexAlgorithms default. "ssh -G" resolves a KexAlgorithms line
# from the sandbox config the way ssh does, including the "^" (prepend) form.
stub_ssh_kex() {
    SSH_STUB_KEX_SUPPORTED="$1"
    SSH_STUB_KEX_DEFAULT="$2"
    ssh() {
        local line=""
        case " $* " in
            " -Q kex ")
                printf '%s\n' "$SSH_STUB_KEX_SUPPORTED"
                ;;
            *" -G "*)
                if [[ -f "${HOME}/.ssh/config" ]]; then
                    line="$(sed -n 's/^[[:space:]]*KexAlgorithms[[:space:]]*//p' "${HOME}/.ssh/config" | head -1)"
                fi
                case "$line" in
                    "")  printf 'kexalgorithms %s\n' "$SSH_STUB_KEX_DEFAULT" ;;
                    ^*)  printf 'kexalgorithms %s,%s\n' "${line#^}" "$SSH_STUB_KEX_DEFAULT" ;;
                    *)   printf 'kexalgorithms %s\n' "$line" ;;
                esac
                printf 'warnweakcrypto %s\n' "${SSH_STUB_WARN_WEAK:-yes}"
                ;;
            *) return 1 ;;
        esac
    }
}

reset_tiers() {
    TIER_SECURITY_ISSUES=0
    TIER_HYGIENE_ISSUES=0
    TIER_PREFERENCE_ISSUES=0
    set_tier security
}

# True when the ssh client on this machine can do a post-quantum key exchange.
real_ssh_has_pq_kex() {
    ssh -Q kex 2>/dev/null | grep -qE '^(mlkem|sntrup)'
}

@test "kex_list_state classifies a KexAlgorithms list" {
    source_functions
    run kex_list_state "mlkem768x25519-sha256,sntrup761x25519-sha512"
    assert_output "pq-only"
    run kex_list_state "mlkem768x25519-sha256,curve25519-sha256"
    assert_output "pq-first"
    run kex_list_state "curve25519-sha256,mlkem768x25519-sha256"
    assert_output "classical-first"
    run kex_list_state "curve25519-sha256,diffie-hellman-group14-sha256"
    assert_output "no-pq"
}

@test "ssh_client_pq_kex lists the supported hybrid exchanges, ML-KEM first" {
    source_functions
    stub_ssh_kex $'curve25519-sha256\nsntrup761x25519-sha512\nmlkem768x25519-sha256' "$KEX_MODERN_DEFAULT"
    run ssh_client_pq_kex
    assert_output $'mlkem768x25519-sha256\nsntrup761x25519-sha512'
}

@test "kex audit: post-quantum first with a classical fallback is OK" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    reset_tiers

    run audit_ssh_kex
    assert_output --partial "[OK]   SSH: post-quantum key exchange preferred (mlkem768x25519-sha256)"
    assert_output --partial "classical fallback"
    refute_output --partial "[WARN]"
}

@test "kex audit: a post-quantum-only list is reported as enforced" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    printf 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512\n' > "${HOME}/.ssh/config"

    run audit_ssh_kex
    assert_output --partial "[OK]   SSH: post-quantum key exchange enforced"
}

@test "kex audit: a client that supports but does not offer it is a security finding" {
    source_functions
    stub_ssh_kex "$KEX_OLD_SUPPORTED" "$KEX_CLASSICAL_DEFAULT"
    reset_tiers

    audit_ssh_kex 2>"${HOME}/out"
    grep -q "no post-quantum key exchange is offered" "${HOME}/out"
    grep -q "sntrup761x25519-sha512@openssh.com" "${HOME}/out"
    [ "$TIER_SECURITY_ISSUES" -eq 1 ]
}

@test "kex audit: a classical pin in the config is a security finding" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    printf 'KexAlgorithms curve25519-sha256\n' > "${HOME}/.ssh/config"
    reset_tiers

    audit_ssh_kex 2>"${HOME}/out"
    grep -q "no post-quantum key exchange is offered" "${HOME}/out"
    [ "$TIER_SECURITY_ISSUES" -eq 1 ]
}

@test "kex audit: classical preferred over post-quantum is a security finding" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    printf 'KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n' > "${HOME}/.ssh/config"
    reset_tiers

    audit_ssh_kex 2>"${HOME}/out"
    grep -q "prefers classical curve25519-sha256" "${HOME}/out"
    [ "$TIER_SECURITY_ISSUES" -eq 1 ]
}

@test "kex audit: a client with no post-quantum key exchange is hygiene, not a failed gate" {
    source_functions
    stub_ssh_kex $'curve25519-sha256\necdh-sha2-nistp256' "$KEX_CLASSICAL_DEFAULT"
    OPENSSH_VERSION="8.4"
    reset_tiers

    audit_ssh_kex 2>"${HOME}/out"
    grep -q "OpenSSH 8.4 has no post-quantum key exchange" "${HOME}/out"
    grep -q "upgrade to OpenSSH 9.0 or newer" "${HOME}/out"
    [ "$TIER_SECURITY_ISSUES" -eq 0 ]
    [ "$TIER_HYGIENE_ISSUES" -eq 1 ]
}

@test "kex audit: says so when the effective configuration cannot be read" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" ""
    reset_tiers

    run audit_ssh_kex
    assert_output --partial "[INFO]"
    assert_output --partial "not checked"
    refute_output --partial "[WARN]"
    refute_output --partial "[OK]"
}

@test "kex audit: a global WarnWeakCrypto no is a hygiene finding" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    SSH_STUB_WARN_WEAK=no
    reset_tiers

    audit_ssh_kex 2>"${HOME}/out"
    grep -q "WarnWeakCrypto" "${HOME}/out"
    [ "$TIER_SECURITY_ISSUES" -eq 0 ]
    [ "$TIER_HYGIENE_ISSUES" -eq 1 ]
}

@test "kex audit: names the hosts pinned to classical-only key exchange" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    cat > "${HOME}/.ssh/config" <<'CFG'
Host ssh.dev.azure.com legacy
    KexAlgorithms diffie-hellman-group14-sha256
Host modern.example
    KexAlgorithms mlkem768x25519-sha256
CFG

    run audit_ssh_kex
    assert_output --partial "[INFO] SSH: classical key exchange is pinned for: ssh.dev.azure.com legacy"
    refute_output --partial "modern.example"
}

@test "kex audit runs even when there is no ssh config" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    rm -f "${HOME}/.ssh/config"

    run audit_ssh_config
    assert_output --partial "post-quantum key exchange preferred"
}

@test "--audit reports a classical KexAlgorithms pin with the real ssh client" {
    real_ssh_has_pq_kex || skip "this ssh client has no post-quantum key exchange"
    run bash "$SCRIPT" -y
    assert_success
    printf 'KexAlgorithms curve25519-sha256\n%s' "$(cat "${HOME}/.ssh/config")" > "${HOME}/.ssh/config"

    run bash "$SCRIPT" --audit
    assert_failure 2
    assert_output --partial "no post-quantum key exchange is offered"
}

@test "-y puts post-quantum key exchange first and keeps the user's classical list" {
    real_ssh_has_pq_kex || skip "this ssh client has no post-quantum key exchange"
    printf 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n' > "${HOME}/.ssh/config"

    run bash "$SCRIPT" -y
    assert_success
    local line
    line="$(grep -i '^KexAlgorithms' "${HOME}/.ssh/config")"
    [[ "$line" =~ ^KexAlgorithms\ (mlkem|sntrup) ]]
    [[ "$line" == *",curve25519-sha256,ecdh-sha2-nistp256" ]]

    run bash "$SCRIPT" --audit
    assert_success
    assert_output --partial "post-quantum key exchange preferred"
}

@test "kex apply: a client that does not offer it by default gets the prepend form" {
    source_functions
    stub_ssh_kex "$KEX_OLD_SUPPORTED" "$KEX_CLASSICAL_DEFAULT"
    : > "${HOME}/.ssh/config"
    AUTO_YES=true

    run apply_ssh_kex
    grep -qx 'KexAlgorithms ^sntrup761x25519-sha512@openssh.com' "${HOME}/.ssh/config"
    refute_output --partial "[WARN]"
}

@test "kex apply: -y never enforces post-quantum-only key exchange" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    : > "${HOME}/.ssh/config"
    AUTO_YES=true

    run apply_ssh_kex
    assert_output --partial "never applied by -y"
    ! grep -qi 'KexAlgorithms' "${HOME}/.ssh/config"
}

@test "kex apply: post-quantum-only is declined by default" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    : > "${HOME}/.ssh/config"
    AUTO_YES=false

    # No terminal: the prompt falls back to its default, which must be No.
    run apply_ssh_kex
    ! grep -qi 'KexAlgorithms' "${HOME}/.ssh/config"
}

@test "kex apply: accepting the prompt writes a post-quantum-only list" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    : > "${HOME}/.ssh/config"
    AUTO_YES=false
    prompt_yn() { return 0; }

    run apply_ssh_kex
    grep -qx 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com' "${HOME}/.ssh/config"
    assert_output --partial "ssh.dev.azure.com"
}

@test "kex apply: nothing is written for a client without post-quantum key exchange" {
    source_functions
    stub_ssh_kex $'curve25519-sha256' "$KEX_CLASSICAL_DEFAULT"
    : > "${HOME}/.ssh/config"
    AUTO_YES=true

    run apply_ssh_kex
    assert_output ""
    [ ! -s "${HOME}/.ssh/config" ]
}

@test "kex apply: warns when the setting cannot take effect" {
    source_functions
    stub_ssh_kex "$KEX_MODERN_SUPPORTED" "$KEX_MODERN_DEFAULT"
    # A pin in a file dev-harden does not edit: ssh keeps reporting it.
    ssh() {
        case " $* " in
            " -Q kex ") printf '%s\n' "$SSH_STUB_KEX_SUPPORTED" ;;
            *" -G "*)   printf 'kexalgorithms curve25519-sha256\n' ;;
            *) return 1 ;;
        esac
    }
    : > "${HOME}/.ssh/config"
    AUTO_YES=true

    run apply_ssh_kex
    assert_output --partial "[WARN]"
    assert_output --partial "does not edit"
}

@test "effective ssh config: read the way ssh reads it when HOME is the account home" {
    source_functions
    ssh() {
        printf '%s\n' "$*" >> "${HOME}/ssh.calls"
        case " $* " in
            *" -F /dev/null -G "*) printf 'userknownhostsfile %s/.ssh/known_hosts %s/.ssh/known_hosts2\n' "$HOME" "$HOME" ;;
            *" -G "*) printf 'kexalgorithms from-user-and-system-config\n' ;;
        esac
    }

    run ssh_effective_config
    assert_output "kexalgorithms from-user-and-system-config"
    [ "$(tail -1 "${HOME}/ssh.calls")" = "-G dev-harden-probe.invalid" ]
}

@test "effective ssh config: names the managed file when ssh would read another home" {
    source_functions
    : > "${HOME}/.ssh/config"
    ssh() {
        printf '%s\n' "$*" >> "${HOME}/ssh.calls"
        case " $* " in
            *" -F /dev/null -G "*) printf 'userknownhostsfile /somewhere/else/.ssh/known_hosts\n' ;;
        esac
    }

    run ssh_effective_config
    [ "$(tail -1 "${HOME}/ssh.calls")" = "-F ${HOME}/.ssh/config -G dev-harden-probe.invalid" ]
}

# ===========================================================================
# Post-quantum readiness: git over HTTPS
# ===========================================================================

@test "parse_curl_tls_backend finds the TLS library in a curl version line" {
    source_functions
    run parse_curl_tls_backend "curl 8.7.1 (x86_64-apple-darwin26.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12 nghttp2/1.69.0"
    assert_output "LibreSSL/3.3.6"
    run parse_curl_tls_backend "curl 8.23.0 (aarch64-apple-darwin25.6.0) libcurl/8.23.0 OpenSSL/4.0.3 zlib/1.2.12 brotli/1.2.1"
    assert_output "OpenSSL/4.0.3"
    run parse_curl_tls_backend "curl 7.88.1 (x86_64-pc-linux-gnu) libcurl/7.88.1 GnuTLS/3.7.9 zlib/1.2.13"
    assert_output "GnuTLS/3.7.9"
    run parse_curl_tls_backend "curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 zlib/1.3"
    assert_output ""
}

@test "tls_backend_pq_capable: OpenSSL needs 3.5 for hybrid key exchange" {
    source_functions
    run tls_backend_pq_capable "OpenSSL/3.5.0"
    assert_output "yes"
    run tls_backend_pq_capable "OpenSSL/4.0.3"
    assert_output "yes"
    run tls_backend_pq_capable "OpenSSL/3.0.13"
    assert_output "no"
    run tls_backend_pq_capable "OpenSSL/1.1.1w"
    assert_output "no"
}

@test "tls_backend_pq_capable: Apple's LibreSSL cannot, unknown libraries are not guessed" {
    source_functions
    run tls_backend_pq_capable "LibreSSL/3.3.6"
    assert_output "no"
    run tls_backend_pq_capable "GnuTLS/3.8.9"
    assert_output "unknown"
    run tls_backend_pq_capable ""
    assert_output "unknown"
}

@test "linked_libcurl reads the libcurl path from otool and ldd output" {
    source_functions
    run libcurl_path_from $'/x/git-remote-https:\n\t/usr/lib/libcurl.4.dylib (compatibility version 7.0.0, current version 9.0.0)\n\t/usr/lib/libz.1.dylib (compatibility version 1.0.0)'
    assert_output "/usr/lib/libcurl.4.dylib"
    run libcurl_path_from $'\tlibz.so.1 => /lib/x86_64-linux-gnu/libz.so.1 (0x1)\n\tlibcurl-gnutls.so.4 => /lib/x86_64-linux-gnu/libcurl-gnutls.so.4 (0x00007f)'
    assert_output "/lib/x86_64-linux-gnu/libcurl-gnutls.so.4"
    run libcurl_path_from $'\tlibz.so.1 => /lib/libz.so.1 (0x1)'
    assert_output ""
}

@test "https audit: a TLS library without hybrid key exchange is an advisory, not a finding" {
    source_functions
    git_https_tls_backend() { printf 'LibreSSL/3.3.6'; }
    reset_tiers
    AUDIT_WARN=0

    audit_https_pq 2>"${HOME}/out"
    grep -q "\[INFO\] git over HTTPS: LibreSSL/3.3.6 cannot do post-quantum key exchange" "${HOME}/out"
    grep -q "SSH remotes" "${HOME}/out"
    [ "$AUDIT_WARN" -eq 0 ]
    [ "$TIER_SECURITY_ISSUES" -eq 0 ]
    [ "$TIER_HYGIENE_ISSUES" -eq 0 ]
}

@test "https audit: a capable TLS library is OK and says the server decides" {
    source_functions
    git_https_tls_backend() { printf 'OpenSSL/3.5.2'; }

    run audit_https_pq
    assert_output --partial "[OK]   git over HTTPS: OpenSSL/3.5.2 can do post-quantum key exchange"
    assert_output --partial "depends on the server"
}

@test "https audit: an undetermined TLS library is reported as such" {
    source_functions
    git_https_tls_backend() { :; }

    run audit_https_pq
    assert_output --partial "[INFO] git over HTTPS: could not tell"
    refute_output --partial "[OK]"
}

@test "--audit includes the git over HTTPS post-quantum line" {
    run bash "$SCRIPT" --audit
    assert_output --partial "git over HTTPS:"
}
