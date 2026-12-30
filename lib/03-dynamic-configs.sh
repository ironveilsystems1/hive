#!/usr/bin/env bash
# 03-dynamic-configs.sh — part of install.sh (host-side, runs on the Proxmox VE host).
# Builds the Hive VM's nftables ruleset from the operator's answers, written onto the disk image so the VM is protected from its first packet.
# Sourced by install.sh in order -- do not run this file directly; it
# depends on variables and functions (msg_*, TMPDIR, REPO_DIR, MNT, etc.)
# that install.sh and earlier lib files set up.

# ── The Hive's ruleset ───────────────────────────────────────────────────────
# The same ruleset hive/install-hive.sh writes on first boot, so the VM is
# protected from its first packet, not from the end of its first boot.
# 443 is redirected to the unprivileged service on 8443. The service port is
# limited to the dashboard and WASP VM networks when both are known; the
# service also checks both itself (DASHBOARD_CIDRS / INGEST_CIDRS).
if [[ "${WASP_ROLE:-hive}" == "hive" ]]; then
  if [[ -n "$SSH_CIDR" ]]; then _HSSH="ip saddr { ${SSH_CIDR} } tcp dport 22 accept"
  else _HSSH="tcp dport 22 accept"; fi
  if [[ -n "${HIVE_DASHBOARD_CIDR:-}" && -n "${HIVE_INGEST_CIDR:-}" ]]; then
    _HWEB="ip saddr { ${HIVE_DASHBOARD_CIDR}, ${HIVE_INGEST_CIDR} } tcp dport 8443 accept"
  else
    _HWEB="tcp dport 8443 accept"
  fi
  NFT_CONF=$(cat <<HIVENFT
#!/usr/sbin/nft -f
# WASP Hive. Written by install.sh; rewritten identically by install-hive.sh.
# Replaces this table only (10.42): 'flush ruleset' also removed every table
# another component keeps in the kernel. In one nft -f this is one transaction.
table inet hive
delete table inet hive

table inet hive {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    tcp dport 443 redirect to :8443
  }
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iif lo accept
    meta l4proto { icmp, ipv6-icmp } accept
    ${_HSSH}
    ${_HWEB}
  }
  chain forward { type filter hook forward priority filter; policy drop; }
}
HIVENFT
)
  if [[ "$_HWEB" == ip* ]]; then
    msg_ok "WASP Hive firewall: SSH from ${SSH_CIDR:-any}; service from the dashboard and WASP VM networks only"
  else
    msg_ok "WASP Hive firewall: SSH from ${SSH_CIDR:-any}; service open (it checks addresses itself)"
  fi
  unset _HSSH _HWEB
  return 0
fi

# ── A box (2.18) ─────────────────────────────────────────────────────────────
# Until its installer has run nothing is open but SSH; lib/boxes/install-*.sh writes the rest.
if [[ -n "$SSH_CIDR" ]]; then _HSSH="ip saddr { ${SSH_CIDR} } tcp dport 22 accept"; else _HSSH="tcp dport 22 accept"; fi
NFT_CONF=$(cat <<BOXNFT
#!/usr/sbin/nft -f
# Written by install.sh for the first boot; lib/boxes/install-${WASP_ROLE}.sh writes the full rules.
table inet box
delete table inet box

table inet box {
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iif lo accept
    meta l4proto { icmp, ipv6-icmp } accept
    ${_HSSH}
  }
  chain forward { type filter hook forward priority filter; policy drop; }
}
BOXNFT
)
msg_ok "Firewall: SSH from ${SSH_CIDR:-any} until the box is installed"
unset _HSSH
