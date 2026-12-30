#!/usr/bin/env bash
# =============================================================================
# install.sh — WASP Hive provisioning entry point (Proxmox VE host)
# =============================================================================
# Run this ON THE PROXMOX HOST as root, from an unpacked WASP-Hive release:
#
#   tar -xzf wasp-hive-<version>.tar.gz && cd wasp-hive-<version>
#   ./install.sh
#
# It builds a small Alpine VM from Alpine's own packages, writes its network,
# SSH and firewall configuration onto the disk image, stages hive/ and the
# signed manifest, then creates and starts the VM. On first boot the VM runs
# hive/install-hive.sh, which verifies hive/ against the signed manifest again
# before installing the service.
#
# WASP Hive is the fleet console WASP WordPress VMs report to
# (docs/HIVE.md). It was part of the WASP repository until WASP 10.51; the
# VM-building parts here (lib/) began as copies of WASP's and are kept in step
# by hand where a fix applies to both.
#
# There is no curl-one-liner: put the release on the host and run it from its
# directory, so that what runs is what was signed.
# =============================================================================
set -e

# ── Where this release is ────────────────────────────────────────────────────
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_WPVM_BOOTSTRAP_DIR=""   # read by lib/00-preflight.sh's cleanup() trap; nothing is fetched here
if [[ -d "${SELF_DIR}/lib" && -d "${SELF_DIR}/hive" && -d "${SELF_DIR}/boxes" ]]; then
  REPO_DIR="$SELF_DIR"
else
  echo "FATAL: run install.sh from the unpacked WASP-Hive release (lib/, hive/ and boxes/ beside it)." >&2
  exit 1
fi

# ── Release signature verification ────────────────────────────────────────────
# The public key is embedded here rather than fetched, because a key fetched
# alongside the thing it verifies proves nothing. Publish this fingerprint
# somewhere that is NOT this repository -- a project site, a release
# announcement -- so it can be checked against an independent source once.
# After that, a repository compromise cannot go unnoticed: the attacker would
# have to change this line too, and anyone who recorded the key sees it.
#
# Honest scope: for a first-time user who fetches install.sh and the release
# from the same place, this is not a root of trust. It is tamper-evidence
# with a short, checkable identifier -- which is meaningfully better than an
# unsigned curl|bash, and is not the same as a trusted supply chain.
# ── Build identity ───────────────────────────────────────────────────────────
# Written to /etc/wp-install/vars.sh at install and shown by the banner, the
# validator and the test report.
#
# This exists because of a real, expensive confusion: a VM installed from an
# earlier build served its login page at "/<slug>-login", a later build moved
# it to the bare "/<slug>", and several hours were spent diagnosing an
# imagined fault in mod_remoteip, nftables and nginx before anyone established
# which of the two was actually running. Logs and diagnostics that do not
# state their build cannot be reasoned about safely.
#
# Bump this whenever behaviour changes in a way an operator would notice.
# ONE version. WASP_RELEASE and WASP_VERSION are the same value and both exist
# only because the rest of the codebase references each of them.
#
# There used to be two: a semantic release plus a date build stamp, on the
# argument that a single number cannot say WHICH 10.2 a VM is running. That was
# a reasonable argument and it lost to reality — the date stamp was wrong for
# weeks, reading 2026.08.x through most of September, because nothing verified
# it and nobody reads a build stamp closely enough to notice. An identifier
# that is silently wrong is worse than one that carries less information.
#
# If a build stamp is wanted again later, generate it rather than typing it.
WASP_RELEASE="2.18"
WASP_VERSION="2.18"
# One line, this release only (10.45): validate-wordpress.sh prints it under
# its header, and it used to carry every release back to 10.12. CHANGELOG.md
# holds the history.
WASP_VERSION_NOTE="2.18: a map of your visitors, and two optional VMs beside the Hive: a visitor counter with session replay (Umami) and a recorded door to your sites (Warpgate)"

# Persist a durable record that this install skipped signature verification.
# validate-wordpress.sh and wasp-testreport.sh surface it, so an unverified
# lab build can never be quietly mistaken for a verified one later -- the
# state lives on disk, not just in the install log that scrolls away.
_mark_unverified() {
  mkdir -p /etc/wp-install 2>/dev/null || true
  {
    echo "UNVERIFIED_INSTALL=1"
    echo "UNVERIFIED_REASON=\"${1:-unspecified}\""
    echo "UNVERIFIED_AT=\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\""
  } > /etc/wp-install/UNVERIFIED 2>/dev/null || true
  chmod 644 /etc/wp-install/UNVERIFIED 2>/dev/null || true
}

WASP_PUBKEY="${WASP_PUBKEY:-RWSi+SUZQWeFKd9yTC3Q7xAEADUph345WdgwOOlxK+dV40GHEqMsFTPc}"    # set to the release key; empty = unsigned build

# Where the key fingerprint is published independently of this repository.
# The point of a second location is DIFFERENT CREDENTIALS, not merely a
# different URL: a Gist or a Pages site on the same GitHub account falls to
# exactly the compromise this is meant to make visible. A DNS record is held
# at the registrar, which is a separate account entirely.
WASP_KEY_DNS="${WASP_KEY_DNS:-minisign._wasp.ironveil.systems}"

# Cross-check the embedded key against that DNS record.
#
# HONEST SCOPE, because this is easy to overstate: plain DNS is spoofable by
# anyone on the network path, so this is CORROBORATION, not a second root of
# trust. It answers "does the key baked into this file match the one published
# under separate credentials?" -- which catches a repository compromise that
# swapped both the release and the embedded key, and catches nothing at all
# against an attacker who also controls your resolver. With DNSSEC on the zone
# it is meaningfully stronger. Treat a mismatch as serious and a match as
# reassuring rather than conclusive.
verify_key_dns() {
  [[ -n "$WASP_PUBKEY" ]] || return 0
  [[ "${WASP_SKIP_KEY_DNS:-0}" == "1" ]] && return 0
  command -v dig >/dev/null 2>&1 || command -v host >/dev/null 2>&1 || {
    echo "  (dig/host not present — skipping the DNS key cross-check)"; return 0; }

  local published=""
  if command -v dig >/dev/null 2>&1; then
    published=$(dig +short +timeout=5 +tries=2 TXT "$WASP_KEY_DNS" 2>/dev/null \
                | tr -d '"' | tr -d '\r' | grep -E '^RW' | head -1)
  else
    published=$(host -t TXT "$WASP_KEY_DNS" 2>/dev/null \
                | sed -n 's/.*"\(RW[^"]*\)".*/\1/p' | head -1)
  fi

  if [[ -z "$published" ]]; then
    # Not fatal: the record may not be published yet, DNS may be filtered, or
    # the host may have no outbound resolver. Saying so is more useful than
    # failing on an absence that has many innocent causes.
    echo "  No key record at ${WASP_KEY_DNS} — cross-check skipped."
    return 0
  fi
  if [[ "$published" == "$WASP_PUBKEY" ]]; then
    # Report whether the answer was DNSSEC-validated, rather than implying it
    # was. `dig +dnssec` sets the AD (Authenticated Data) flag only when the
    # resolver validated the chain; without it this lookup is spoofable on the
    # network path and the match is weaker corroboration than it looks.
    local _ad=""
    if command -v dig >/dev/null 2>&1; then
      _ad=$(dig +dnssec +timeout=5 TXT "$WASP_KEY_DNS" 2>/dev/null | grep -c "flags:.* ad[ ;]") || _ad=0
    fi
    if [[ "${_ad:-0}" -gt 0 ]]; then
      echo "  ✔ Embedded key matches ${WASP_KEY_DNS} (DNSSEC-validated)"
    else
      echo "  ✔ Embedded key matches ${WASP_KEY_DNS}"
      echo "    (not DNSSEC-validated — corroboration, not proof: a resolver on"
      echo "     the network path could return this answer. Enable DNSSEC on the"
      echo "     zone, and use a validating resolver, to strengthen it.)"
    fi
    return 0
  fi
  echo "" >&2
  echo "  ✗ KEY MISMATCH." >&2
  echo "      embedded in install.sh : ${WASP_PUBKEY}" >&2
  echo "      published in DNS       : ${published}" >&2
  echo "" >&2
  echo "  These should be identical. Either the release key was rotated and" >&2
  echo "  this copy of install.sh is stale, or this copy of install.sh did not" >&2
  echo "  come from the project. Do not proceed until you know which." >&2
  echo "  Check independently: https://ironveil.systems/wasp-signing-key/" >&2
  if [[ "${WASP_REQUIRE_SIGNATURE:-0}" == "1" ]]; then
    echo "  FATAL: WASP_REQUIRE_SIGNATURE=1." >&2; exit 1
  fi
  # Not fatal by default: a stale checkout after a legitimate key rotation
  # would otherwise brick every install, and the signature check below is the
  # control that actually decides whether these files are authentic.
  printf "  Continue anyway? [y/N] : " >&2
  read -r _kc
  [[ "${_kc}" =~ ^[Yy] ]] || { echo "  Aborted." >&2; exit 1; }
}

verify_release() {
  local dir="$1"
  local man="${dir}/MANIFEST.sha256"
  local sig="${man}.minisig"

  # Whether an unverifiable release is fatal is decided by the deployment
  # profile, not by an environment variable the operator has to remember.
  #
  # A third-party review put this plainly: making the strongest supply-chain
  # control opt-in via WASP_REQUIRE_SIGNATURE=1 means it is off exactly when
  # it matters, because nobody types it. Every other verification here already
  # follows the profile — Alpine's SHA-512, digest pinning, the CrowdSec
  # bouncer, sysctls, GeoIP — and signature checking is the one that was
  # inconsistent.
  #
  # production : unverifiable is FATAL.
  # standard   : warn and continue, which is right for a lab VM and stated as
  #              such rather than presented as verified.
  # WASP_REQUIRE_SIGNATURE=1 still forces fatal regardless, for anyone
  # scripting installs outside the profile mechanism.
  # DEPLOYMENT_PROFILE is deliberately NOT consulted here: it does not exist
  # yet at this point in the run. Only an explicit environment variable can
  # tighten this further than the default refusal below.
  _sig_required=0
  [[ "${WASP_REQUIRE_SIGNATURE:-0}" == "1" ]] && _sig_required=1

  # NOTE ON ORDERING: this runs during the self-bootstrap, before lib/01 asks
  # for the deployment profile — so keying the decision off DEPLOYMENT_PROFILE
  # would never fire. Verification has to happen before anything is sourced,
  # which is exactly why it cannot consult an answer collected later.
  #
  # So the default is REFUSE, and proceeding requires typing a word. A warning
  # that scrolls past is not a decision; a prompt that will not accept Enter
  # is. Non-interactive runs abort outright, because an unattended install
  # cannot meaningfully consent to running unverified code as root.
  _sig_fail() {
    echo "" >&2
    echo "════════════════════════════════════════════════════════════" >&2
    echo " RELEASE COULD NOT BE VERIFIED" >&2
    echo "════════════════════════════════════════════════════════════" >&2
    echo "  $1" >&2
    echo "" >&2
    echo "  This script is about to source and execute these files as root on" >&2
    echo "  your hypervisor. Unverified, there is nothing establishing they are" >&2
    echo "  what the project published." >&2
    echo "" >&2
    if [[ "$_sig_required" == "1" ]]; then
      echo "  WASP_REQUIRE_SIGNATURE=1 is set. Refusing." >&2
      exit 1
    fi
    # A certified production install must not proceed unverified by ANY path.
    # An MSP that ships client sites cannot have "signature check failed, but
    # someone set a bypass variable" as a reachable outcome -- the whole point
    # of signing is defeated if a flag skips it. So under
    # DEPLOYMENT_PROFILE=production, neither the noninteractive
    # WASP_ACCEPT_UNVERIFIED escape nor the interactive UNVERIFIED prompt is
    # available; the only fix is a correctly signed build.
    # There is no "standard" profile to fall back to any more -- one profile
    # means one set of guarantees. The only escape is an env var, deliberately:
    # nobody sets an environment variable by accident at the end of a long day,
    # whereas an interactive prompt gets answered wrong routinely.
    #
    # A VM built this way is stamped UNVERIFIED permanently. It will build, so
    # a development checkout is usable, and it can never be certified -- which
    # is the honest outcome for code whose provenance was never established.
    if [[ "${WASP_DEV_UNVERIFIED:-0}" == "1" ]]; then
      echo "  WASP_DEV_UNVERIFIED=1 — proceeding without signature verification." >&2
      echo "  This VM will be marked UNVERIFIED and cannot be certified." >&2
      echo "  Never use this for a client deployment." >&2
      mkdir -p /etc/wp-install 2>/dev/null || true
      printf 'WASP_DEV_UNVERIFIED=1\n' > /etc/wp-install/UNVERIFIED 2>/dev/null || true
    else
      echo "  An unverified install is not permitted." >&2
      echo "" >&2
      echo "  Signature verification must pass: WASP_PUBKEY set, and a valid" >&2
      echo "  MANIFEST.sha256 with its .minisig present. That is what a client" >&2
      echo "  deployment requires and there is no profile that waives it." >&2
      echo "" >&2
      echo "  For a DEVELOPMENT checkout with no signed release:" >&2
      echo "    WASP_DEV_UNVERIFIED=1 ./install.sh" >&2
      echo "  The resulting VM is permanently marked UNVERIFIED." >&2
      exit 1
    fi
    if [[ ! -t 0 ]]; then
      echo "  Not an interactive session, so this cannot be confirmed. Refusing." >&2
      echo "  To install unverified deliberately, run interactively, or set" >&2
      echo "  WASP_ACCEPT_UNVERIFIED=1 having understood the above." >&2
      [[ "${WASP_ACCEPT_UNVERIFIED:-0}" == "1" ]] || exit 1
      echo "  WASP_ACCEPT_UNVERIFIED=1 — continuing unverified." >&2
      _mark_unverified "noninteractive WASP_ACCEPT_UNVERIFIED=1"
      return 0
    fi
    printf "  Type UNVERIFIED to proceed anyway, anything else to stop: " >&2
    read -r _uv
    [[ "$_uv" == "UNVERIFIED" ]] || { echo "  Stopped." >&2; exit 1; }
    echo "  Proceeding UNVERIFIED at your explicit request." >&2
    _mark_unverified "interactive UNVERIFIED confirmation"
    return 0
  }

  if [[ -z "$WASP_PUBKEY" ]]; then
    _sig_fail "this build is unsigned — no release key is configured, so the fetched files cannot be verified."
    return 0
  fi
  if [[ ! -f "$man" || ! -f "$sig" ]]; then
    _sig_fail "no signed manifest in this release (expected MANIFEST.sha256 and MANIFEST.sha256.minisig)."
    return 0
  fi
  if ! command -v minisign >/dev/null 2>&1; then
    # Deliberately not silently downgraded to "hashes only": hashes from an
    # unverified manifest catch corruption, not tampering, and reporting that
    # as verification would be worse than reporting nothing.
    #
    # BUT this cause is different in kind from the other three, and the message
    # used to hide that. "Unsigned build", "no manifest" and "invalid
    # signature" are all problems WITH THE RELEASE. A missing minisign is a
    # missing tool on this host, fixable in one command, with a correctly
    # signed release sitting right there.
    #
    # Reported from a real run on a Proxmox host: the operator saw
    # "an unverified install is not permitted", a block promoting
    # WASP_DEV_UNVERIFIED=1, and the actual fix in parentheses on the first
    # line. The cheap correct answer was the least prominent thing on screen
    # and the expensive wrong one came with a command to copy — so the likely
    # outcome was a permanently UNVERIFIED VM when `apt install minisign`
    # would have verified it.
    echo ""
    echo "  minisign is not installed, so the release signature cannot be checked."
    echo ""
    echo "  This is a missing tool on THIS HOST, not a problem with the release."
    echo "  Do NOT reach for WASP_DEV_UNVERIFIED — that permanently marks the VM"
    echo "  unverified to work around a package you can install in one command:"
    echo ""
    echo "      apt install -y minisign"
    echo ""
    # Offered, never automatic. Installing packages on someone's hypervisor
    # without asking is exactly the kind of thing this project does not do, and
    # a non-interactive run cannot consent — it falls through to the refusal
    # below, which is the correct outcome for an unattended install.
    if [[ -t 0 ]] && command -v apt-get >/dev/null 2>&1; then
      printf "  Install it now and continue? [Y/n] : "
      read -r _mi
      if [[ ! "${_mi:-y}" =~ ^[Nn] ]]; then
        echo "  Installing minisign…"
        if apt-get install -y minisign >/dev/null 2>&1 \
           || { apt-get update >/dev/null 2>&1 && apt-get install -y minisign >/dev/null 2>&1; }; then
          if command -v minisign >/dev/null 2>&1; then
            echo "  ✔ minisign installed — continuing with verification."
            # Fall through to the real checks below rather than returning.
            # Returning here would skip verification entirely, which would
            # turn a fixed problem into an unverified install.
          else
            echo "  apt reported success but minisign is still not on PATH." >&2
          fi
        else
          echo "  Could not install it automatically." >&2
          echo "  Run 'apt install minisign' yourself, then re-run this script." >&2
        fi
      fi
    fi
    if ! command -v minisign >/dev/null 2>&1; then
      _sig_fail "minisign is still not installed, so the release SIGNATURE cannot be checked."
      return 0
    fi
  fi

  verify_key_dns
  echo "Verifying release signature…"
  local out
  if ! out=$(minisign -Vm "$man" -P "$WASP_PUBKEY" 2>&1); then
    echo "FATAL: the release manifest signature is NOT valid." >&2
    echo "  ${out}" >&2
    echo "  Either this release was not signed with the expected key, or the" >&2
    echo "  files were altered after signing. Not proceeding." >&2
    exit 1
  fi
  # The trusted comment is covered by the signature, so the version it names
  # cannot be forged without the secret key.
  echo "  ${out}" | grep -i "trusted comment" || true

  echo "Verifying file hashes against the signed manifest…"
  local bad=0
  ( cd "$dir" && sha256sum -c --quiet MANIFEST.sha256 ) || bad=1
  if [[ $bad -ne 0 ]]; then
    echo "FATAL: a file does not match the signed manifest." >&2
    echo "  The signature was valid, so the manifest itself is authentic —" >&2
    echo "  which means a shipped file was modified after signing." >&2
    exit 1
  fi
  echo "  All files match the signed manifest."
}
verify_release "$REPO_DIR"

# ── Preset checks ────────────────────────────────────────────────────────────
# Before anything is built: an SSH key preset that cannot work is caught now,
# not fifteen minutes in. (The WordPress presets WASP checks here do not apply.)
contract_preflight() {
  local fail=0
  # SSH key presets. The full classification lives in lib/00 and runs on every
  # key; this catches the two that are worth catching before a fifteen-minute
  # build, and it cannot call that helper because this function runs before
  # lib/00 is sourced.
  if [[ -n "${WASP_SSH_KEY_FILE:-}" ]]; then
    local kf="$WASP_SSH_KEY_FILE"
    [[ "$kf" == "~/"* ]] && kf="${HOME}/${kf#\~/}"
    if [[ ! -f "$kf" ]]; then
      # Silently loading nothing is the bad outcome: with no key the install
      # falls back to password auth, or under production stops to ask — either
      # way the preset did not do what the runbook says it does.
      echo "FATAL: WASP_SSH_KEY_FILE='${WASP_SSH_KEY_FILE}' does not exist." >&2
      echo "  No keys would be loaded, and the install would fall back to a" >&2
      echo "  password or stop to ask — so a scripted run would not be doing" >&2
      echo "  what its runbook says." >&2
      fail=1
    elif [[ ! -r "$kf" ]]; then
      echo "FATAL: WASP_SSH_KEY_FILE='${kf}' is not readable." >&2
      fail=1
    elif grep -q 'PRIVATE KEY' "$kf" 2>/dev/null; then
      # Refused early and loudly. A private key here would end up on the VM's
      # disk and in the install log, which is a new keypair rather than a typo.
      echo "FATAL: WASP_SSH_KEY_FILE='${kf}' contains a PRIVATE key." >&2
      echo "  Point this at the .pub file. A private key in authorized_keys" >&2
      echo "  gives no login AND puts the private half on the VM's disk and in" >&2
      echo "  the install log — treat that keypair as compromised." >&2
      fail=1
    fi
  fi
  if [[ -n "${WASP_SSH_KEYS:-}" ]] && [[ "$WASP_SSH_KEYS" == *"PRIVATE KEY"* ]]; then
    echo "FATAL: WASP_SSH_KEYS contains a PRIVATE key. Use the .pub contents." >&2
    fail=1
  fi

  [[ "$fail" == 0 ]] || exit 1
  if [[ -n "${WASP_SSH_KEY_FILE:-}${WASP_SSH_KEYS:-}" ]]; then
    echo "Presets (from the environment):"
    [[ -n "${WASP_SSH_KEY_FILE:-}" ]] && echo "  ssh keys from     ${WASP_SSH_KEY_FILE}"
    [[ -n "${WASP_SSH_KEYS:-}" ]]     && echo "  ssh keys inline   $(printf '%s' "$WASP_SSH_KEYS" | grep -c . ) line(s)"
    echo ""
  fi
}
contract_preflight

# hive, stats (visitors, with Umami) or gate (SSH, with Warpgate). Asked by lib/01 when empty.
case "${WASP_ROLE:-}" in ''|hive|stats|gate) WASP_ROLE="${WASP_ROLE:-}" ;; *) echo "FATAL: WASP_ROLE is hive, stats or gate." >&2; exit 1 ;; esac
LIB_DIR="${REPO_DIR}/lib"

# ── Run each phase in order, in THIS shell (so every variable set by one ────
#    phase -- VMID, ROOT_PASS, ALPINE_BRANCH, MNT, and so on -- stays in scope
#    for every later phase, exactly as it would in one unsplit script). ──────
. "${LIB_DIR}/00-preflight.sh"
. "${LIB_DIR}/01-interactive-setup.sh"
. "${LIB_DIR}/02-image-and-disk.sh"
. "${LIB_DIR}/03-dynamic-configs.sh"
. "${LIB_DIR}/04-nbd-mount-and-chroot.sh"
. "${LIB_DIR}/05-ssh-and-network-inject.sh"
. "${LIB_DIR}/06-vars-and-payload-inject.sh"
. "${LIB_DIR}/07-vm-create-and-start.sh"
