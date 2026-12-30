#!/usr/bin/env bash
# 06-vars-and-payload-inject.sh — part of install.sh (host-side, runs on the Proxmox VE host).
# Stages the release (hive/, install.sh, the signed manifest) onto the disk and writes the first-boot launcher that runs hive/install-hive.sh.
# Sourced by install.sh in order -- do not run this file directly; it
# depends on variables and functions (msg_*, TMPDIR, REPO_DIR, MNT, etc.)
# that install.sh and earlier lib files set up.

# Values from operator input go into the launcher single-quoted, escaping any
# embedded single quote as '\'' -- plain POSIX quoting, which BusyBox ash (the
# VM's /bin/sh) parses; bash's printf %q can emit $'...' forms it does not.
_vars_q() {
  local q=${1//\'/\'\\\'\'}
  printf "'%s'" "$q"
}

# ── Stage the hive/ release and a first-boot launcher ─────────────────────────
# What goes onto the VM: hive/, plus
# install.sh and the signed manifest, so install-hive.sh on the VM verifies
# the files again before installing them -- the same check it makes when run
# by hand. The launcher runs once and removes itself on success; on failure
# it stays, and the next boot tries again.
if [[ "${WASP_ROLE:-hive}" == "hive" ]]; then
  [[ -r "${REPO_DIR}/hive/install-hive.sh" ]] || msg_error "hive/ not found under ${REPO_DIR} — incomplete release."
  _REL="$MNT/root/wasp-hive-release"
  mkdir -p "$_REL"
  cp -a "${REPO_DIR}/hive" "$_REL/hive"
  rm -rf "$_REL/hive/__pycache__"
  cp -a "${REPO_DIR}/install.sh" "$_REL/install.sh"
  [[ -f "${REPO_DIR}/MANIFEST.sha256" ]] && cp -a "${REPO_DIR}/MANIFEST.sha256" "$_REL/"
  [[ -f "${REPO_DIR}/MANIFEST.sha256.minisig" ]] && cp -a "${REPO_DIR}/MANIFEST.sha256.minisig" "$_REL/"
  chmod -R go-w "$_REL"
  _HARGS="--name $(_vars_q "${HIVE_NAME:-$HN}")"
  [[ -n "$SSH_CIDR" ]] && _HARGS="${_HARGS} --ssh-cidr $(_vars_q "$SSH_CIDR")"
  [[ -n "${HIVE_DASHBOARD_CIDR:-}" ]] && _HARGS="${_HARGS} --dashboard-cidr $(_vars_q "$HIVE_DASHBOARD_CIDR")"
  [[ -n "${HIVE_INGEST_CIDR:-}" ]] && _HARGS="${_HARGS} --ingest-cidr $(_vars_q "$HIVE_INGEST_CIDR")"
  [[ -n "${WASP_PUBKEY:-}" ]] && _HARGS="${_HARGS} --pubkey $(_vars_q "$WASP_PUBKEY")"
  # Unverified only when the host install itself ran unverified, by the
  # operator's explicit choice: the same release, the same verdict.
  if [[ ! -f "${REPO_DIR}/MANIFEST.sha256.minisig" || "${WASP_DEV_UNVERIFIED:-0}" == "1" || "${WASP_ACCEPT_UNVERIFIED:-0}" == "1" ]]; then
    _HARGS="${_HARGS} --unverified"
    msg_warn "This release is not signed: the Hive will be installed UNVERIFIED."
  fi
  mkdir -p "$MNT/etc/local.d"
  cat > "$MNT/etc/local.d/01-wasp-hive.start" << HIVELAUNCH
#!/bin/sh
# WASP Hive first boot (written by install.sh). Removes itself once it succeeds.
[ -e /var/lib/wasp-hive/.installed ] && exit 0
mkdir -p /var/log
if sh /root/wasp-hive-release/hive/install-hive.sh ${_HARGS} >> /var/log/wasp-hive-install.log 2>&1; then
  mkdir -p /var/lib/wasp-hive && : > /var/lib/wasp-hive/.installed
  rm -f /etc/local.d/01-wasp-hive.start
fi
HIVELAUNCH
  chmod +x "$MNT/etc/local.d/01-wasp-hive.start"
  mkdir -p "$MNT/etc/runlevels/default"
  msg_ok "WASP Hive release staged; install-hive.sh runs on first boot"
  unset _REL _HARGS
  return 0
fi

# ── A box (2.18): the same, with lib/boxes/ ──────────────────────────────────────
[[ -r "${REPO_DIR}/lib/boxes/install-${WASP_ROLE}.sh" ]] || msg_error "lib/boxes/install-${WASP_ROLE}.sh not found under ${REPO_DIR} — incomplete release."
_REL="$MNT/root/wasp-box-release"
mkdir -p "$_REL/lib"
cp -a "${REPO_DIR}/lib/boxes" "$_REL/lib/"
cp -a "${REPO_DIR}/install.sh" "$_REL/"
for _f in MANIFEST.sha256 MANIFEST.sha256.minisig; do [[ -f "${REPO_DIR}/$_f" ]] && cp -a "${REPO_DIR}/$_f" "$_REL/"; done
rm -rf "$_REL/lib/boxes/__pycache__"
chmod -R go-w "$_REL"
_HARGS="--name $(_vars_q "$HIVE_NAME") --admin-cidr $(_vars_q "$HIVE_DASHBOARD_CIDR")"
[[ -n "$SSH_CIDR" ]] && _HARGS="${_HARGS} --ssh-cidr $(_vars_q "$SSH_CIDR")"
[[ -n "${BOX_WEBSITE_DOOR:-}" ]] && _HARGS="${_HARGS} --proxy-ip $(_vars_q "$BOX_WEBSITE_DOOR")"
[[ -n "${BOX_HIVE_IP:-}" ]] && _HARGS="${_HARGS} --hive-ip $(_vars_q "$BOX_HIVE_IP")"
[[ -n "${BOX_SITE_CIDR:-}" ]] && _HARGS="${_HARGS} --site-cidr $(_vars_q "$BOX_SITE_CIDR")"
[[ -n "${WASP_PUBKEY:-}" ]] && _HARGS="${_HARGS} --pubkey $(_vars_q "$WASP_PUBKEY")"
if [[ ! -f "${REPO_DIR}/MANIFEST.sha256.minisig" || "${WASP_DEV_UNVERIFIED:-0}" == "1" || "${WASP_ACCEPT_UNVERIFIED:-0}" == "1" ]]; then
  _HARGS="${_HARGS} --unverified"
  msg_warn "This release is not signed: the box will be installed UNVERIFIED."
fi
mkdir -p "$MNT/etc/local.d" "$MNT/etc/runlevels/default"
cat > "$MNT/etc/local.d/01-wasp-box.start" << BOXLAUNCH
#!/bin/sh
# First boot (written by install.sh). Removes itself once it succeeds.
if sh /root/wasp-box-release/lib/boxes/install-${WASP_ROLE}.sh ${_HARGS} >> /var/log/wasp-box-install.log 2>&1; then
  rm -f /etc/local.d/01-wasp-box.start
fi
BOXLAUNCH
chmod +x "$MNT/etc/local.d/01-wasp-box.start"
msg_ok "Release staged; lib/boxes/install-${WASP_ROLE}.sh runs on first boot"
unset _REL _HARGS _f
