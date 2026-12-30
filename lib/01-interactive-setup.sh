#!/usr/bin/env bash
# 01-interactive-setup.sh — part of install.sh (host-side, runs on the Proxmox VE host).
# All interactive prompts for a WASP Hive VM: VM ID, root password, hostname, storage/bridge/VLAN, network mode, SSH keys and admin account, SSH CIDR, the dashboard and WASP VM networks, the certificate name, the Proxmox backup job, and the confirmation summary.
# Sourced by install.sh in order -- do not run this file directly; it
# depends on variables and functions (msg_*, TMPDIR, REPO_DIR, MNT, etc.)
# that install.sh and earlier lib files set up.

# ── Interactive setup ─────────────────────────────────────────────────────────
clear
# ── What is being built ──────────────────────────────────────────────────────
# A WASP Hive: the fleet console WASP VMs report to (docs/HIVE.md).
# Or one of the two boxes beside it (2.18, lib/boxes/): each its own VM, so that the
# Hive takes no traffic from the internet and holds no key to a site.
if [[ -z "${WASP_ROLE:-}" ]]; then
  echo "  What is this VM for?"
  echo "    1) The Hive: the console your WASP VMs report to"
  echo "    2) Visitor counter: Umami, for the Hive's Visitors page"
  echo "    3) Gateway: Warpgate, one recorded door to your sites' SSH"
  while [[ -z "${WASP_ROLE:-}" ]]; do
    read -rp "  Number [1] : " _r
    case "${_r:-1}" in 1) WASP_ROLE=hive ;; 2) WASP_ROLE=stats ;; 3) WASP_ROLE=gate ;; *) echo "  1, 2 or 3." ;; esac
  done
  unset _r
fi
case "$WASP_ROLE" in
  hive)  BOX_TITLE="WASP Hive (fleet console)"; BOX_HOST="wasp-hive" ;;
  stats) BOX_TITLE="Visitor counter (Umami)"; BOX_HOST="wasp-stats" ;;
  gate)  BOX_TITLE="Gateway (Warpgate)"; BOX_HOST="wasp-gate" ;;
esac
if [[ "$WASP_ROLE" == hive ]]; then
  # A console and a small database: these are the right size, not the
  # minimum. Change them in Proxmox later if the fleet grows past ~100 VMs.
  CORES=1; RAM=1024; DISK="8G"
  clear
  wasp_logo "Hive · fleet console for WASP VMs" "${WASP_VERSION:-unknown}"
  echo    "  Alpine (auto) + Python standard library + nftables. No containers."
  echo    "  ${CORES} CPU · ${RAM} MB · ${DISK}"
  echo ""
  echo -e "  ${YW}WASP VMs push a report to it every 15 minutes, and attacks every 2${CL}"
  echo -e "  ${YW}over TLS pinned to its key. It never connects to them and holds no${CL}"
  echo -e "  ${YW}credential that could. Dashboard sign-in: password + authenticator.${CL}"
  echo ""
else
  CORES=1; RAM=1024; DISK="20G"; [[ "$WASP_ROLE" == stats ]] && { CORES=2; RAM=2048; }
  clear
  wasp_logo "${BOX_TITLE}" "${WASP_VERSION:-unknown}"
  echo    "  Alpine (auto) + rootless containers, pinned by fingerprint + nftables."
  echo    "  ${CORES} CPU · ${RAM} MB · ${DISK}"
  echo ""
  if [[ "$WASP_ROLE" == stats ]]; then
    echo -e "  ${YW}Visitors' browsers send their page views here, through your website${CL}"
    echo -e "  ${YW}proxy. Two addresses are open to them and no more; the containers${CL}"
    echo -e "  ${YW}cannot open a connection to anything.${CL}"
  else
    echo -e "  ${YW}It will hold a key to every site you add to it: keep it off the${CL}"
    echo -e "  ${YW}internet and up to date. It can reach SSH on your sites and nothing${CL}"
    echo -e "  ${YW}else, and records every session.${CL}"
  fi
  echo ""
fi

# ── Security-reasoning blocks ────────────────────────────────────────────────
# Several prompts below carry a short "what this does and does not buy you"
# note. These exist because the failure mode of a security control is rarely
# that it breaks -- it is that someone believes it excludes a class of
# attacker it does not. The bound on a control belongs in front of the person
# choosing whether to rely on it, not only in a README they may never read.
#
# _sec_note prints the attribution so it is clear these are this project's
# considered judgements rather than generic vendor boilerplate.
_sec_note() { echo -e "  ${BL}— IronVeil Systems DevOps${CL}"; echo ""; }
_sec_head() { echo -e "  ${BLD}What this does and does not buy you:${CL}"; }


SUGGESTED=$(_next_vmid)
while true; do
  read -rp "  VM ID        [${SUGGESTED}] : " _vmid
  VMID="${_vmid:-$SUGGESTED}"
  [[ "$VMID" =~ ^[0-9]+$ ]] || { echo -e "  ${RD}ID must be a number.${CL}"; continue; }
  (( VMID >= 100 ))          || { echo -e "  ${RD}ID must be ≥ 100.${CL}"; continue; }
  if qm status "$VMID" &>/dev/null 2>&1 || \
     [[ -f "/etc/pve/qemu-server/${VMID}.conf" ]] || \
     [[ -f "/etc/pve/lxc/${VMID}.conf" ]]; then
    echo -e "  ${RD}VM ${VMID} already exists.${CL}"
    SUGGESTED=$(( VMID + 1 )); continue
  fi
  break
done

_sec_head
echo -e "  ${YW}  Root SSH is disabled unconditionally, so this password is only ever${CL}"
echo -e "  ${YW}  usable from the Proxmox console (qm terminal). That is deliberate: it${CL}"
echo -e "  ${YW}  guarantees a recovery path that does not depend on the network, on${CL}"
echo -e "  ${YW}  SSH, or on the admin account having been created successfully.${CL}"
echo -e "  ${YW}  It is not decorative. Anyone who can reach the Proxmox web UI can${CL}"
echo -e "  ${YW}  open that console, so this password is only as meaningful as your${CL}"
echo -e "  ${YW}  hypervisor login — treat it as a hypervisor-tier secret, not a${CL}"
echo -e "  ${YW}  throwaway you will never type again.${CL}"
_sec_note
ROOT_PASS=""
# Presettable (2.0): the first line of a file only root can read.
if [[ -n "${WASP_ROOT_PASS_FILE:-}" ]]; then
  if [[ -r "$WASP_ROOT_PASS_FILE" && "$(stat -c %a "$WASP_ROOT_PASS_FILE")" =~ ^[46]00$ ]]; then
    ROOT_PASS=$(head -1 "$WASP_ROOT_PASS_FILE"); [[ -n "$ROOT_PASS" ]] && msg_ok "Console password read from ${WASP_ROOT_PASS_FILE}"
  else msg_warn "WASP_ROOT_PASS_FILE is not used: it must be readable by root alone (chmod 600)"; fi
fi
while [[ -z "$ROOT_PASS" ]]; do
  read -rsp "  Root password for the VM : " p1; echo
  read -rsp "  Confirm                  : " p2; echo
  [[ "$p1" == "$p2" && -n "$p1" ]] && ROOT_PASS="$p1" \
    || echo -e "  ${RD}Passwords do not match.${CL}"
done

read -rp "  Hostname       [${BOX_HOST}] : " HN; HN="${HN:-$BOX_HOST}"

echo ""
# ── Storage: listed correctly, defaulted to what exists, and validated ───────
# All three were broken, and together they cost a full install run: the list
# printed nothing (wrong awk column), the default was hardcoded regardless of
# what the host had, and the answer was never checked — so `local-vm` was
# accepted and failed fifteen minutes later at disk import.
_STORAGES=$(_pve_storages)
if [ -n "$_STORAGES" ]; then
  msg_info "Available storages:"
  printf '%s\n' "$_STORAGES" | awk '{printf "    • %-20s (%s)\n", $1, $2}'
  # Prefer a real local-lvm if present, else the first active image store, so
  # the default is always something that exists on THIS host.
  _STOR_DEFAULT=$(printf '%s\n' "$_STORAGES" | awk '$1=="local-lvm"{print $1; exit}')
  [ -n "$_STOR_DEFAULT" ] || _STOR_DEFAULT=$(printf '%s\n' "$_STORAGES" | awk 'NR==1{print $1}')
else
  # No list means pvesm is absent or answered nothing. Keep going — preflight
  # has its own Proxmox checks — but do not pretend to validate.
  msg_warn "Could not list storages (pvesm unavailable or returned nothing)."
  msg_warn "  Your answer cannot be checked here, so a typo will surface at VM"
  msg_warn "  creation instead. Confirm with:  pvesm status --content images"
  _STOR_DEFAULT="local-lvm"
fi
while :; do
  read -rp "  Storage  [${_STOR_DEFAULT}] : " STORAGE; STORAGE="${STORAGE:-$_STOR_DEFAULT}"
  [ -z "$_STORAGES" ] && break
  _storage_exists "$STORAGE" && break
  msg_warn "No active image storage called '${STORAGE}' on this host."
  # Named explicitly, because the failure this replaces was a one-character
  # typo (local-vm for local-lvm) that reads as correct at a glance.
  _near=$(printf '%s\n' "$_STORAGES" | awk '{print $1}' \
          | awk -v w="$STORAGE" 'index($0,substr(w,1,4))||index(w,substr($0,1,4))' | head -3)
  [ -n "$_near" ] && msg_info "  Did you mean: $(printf '%s ' $_near)"
  msg_info "  Pick one of the names listed above."
done

# ── Bridge: same treatment ───────────────────────────────────────────────────
_BRIDGES=$(_pve_bridges | sort -u)
if [ -n "$_BRIDGES" ]; then
  msg_info "Available bridges:"
  while IFS= read -r _b; do
    [ -z "$_b" ] && continue
    if _bridge_is_vlan_aware "$_b"; then
      printf '    • %-12s %s\n' "$_b" "VLAN-aware"
    else
      printf '    • %-12s %s\n' "$_b" "not VLAN-aware"
    fi
  done <<< "$_BRIDGES"
  _BR_DEFAULT=$(printf '%s\n' "$_BRIDGES" | grep -qx vmbr0 && echo vmbr0 || printf '%s\n' "$_BRIDGES" | head -1)
else
  _BR_DEFAULT="vmbr0"
fi
while :; do
  read -rp "  Bridge       [${_BR_DEFAULT}] : " BRIDGE; BRIDGE="${BRIDGE:-$_BR_DEFAULT}"
  [ -z "$_BRIDGES" ] && break
  _bridge_exists "$BRIDGE" && break
  msg_warn "No bridge called '${BRIDGE}' on this host. Pick one listed above."
done

# ── VLAN tag: the two things that silently misplace a guest ──────────────────
while :; do
  read -rp "  VLAN tag  (blank=no) : " VLAN_RAW
  [ -z "$VLAN_RAW" ] && break
  case "$VLAN_RAW" in
    ''|*[!0-9]*) msg_warn "A VLAN tag is a number from 1 to 4094."; continue ;;
  esac
  if [ "$VLAN_RAW" -lt 1 ] || [ "$VLAN_RAW" -gt 4094 ]; then
    msg_warn "A VLAN tag is a number from 1 to 4094."; continue
  fi
  # Proxmox accepts a tag on a non-VLAN-aware bridge and delivers the frames
  # untagged. The guest then comes up on the wrong segment, reachable from the
  # wrong places, with nothing reporting an error anywhere.
  if [ -n "$_BRIDGES" ] && ! _bridge_is_vlan_aware "$BRIDGE"; then
    echo ""
    msg_warn "${BRIDGE} is NOT VLAN-aware, and you have given a tag."
    msg_warn "  Proxmox accepts this and delivers the frames UNTAGGED. The VM"
    msg_warn "  comes up on ${BRIDGE}'s native segment instead of VLAN ${VLAN_RAW},"
    msg_warn "  with no error anywhere — and every firewall rule you write"
    msg_warn "  about it will name a segment it is not on."
    msg_info "  Fix on the host:  'bridge-vlan-aware yes' on ${BRIDGE} in"
    msg_info "  /etc/network/interfaces. That is a live network change — wrap"
    msg_info "  it in a revert timer before applying it on a remote host."
    read -rp "  Continue anyway? [y/N] : " _vt
    case "${_vt:-n}" in y|Y) : ;; *) continue ;; esac
    unset _vt
  fi
  if _vlan_tag_in_use "$VLAN_RAW"; then
    msg_info "VLAN ${VLAN_RAW} is already used by another guest on this host."
    msg_info "  Expected if this is another tenant on a shared segment; wrong if"
    msg_info "  each site is supposed to have its own trust boundary."
  fi
  break
done
VLAN="${VLAN_RAW:+,tag=${VLAN_RAW}}"

echo ""
echo -e "  ${BLD}Network addressing${CL}"
# ── What is already on this host, before the questions that collide with it ──
# Shown HERE rather than as a separate summary at the top, because this is the
# point where it changes an answer. A VLAN tag another tenant already uses, or
# a subnet that collides with another site, are both silent faults: the tag
# puts two trust boundaries on one segment and both keep working; the colliding
# subnet makes the remote site invisible over an overlay, because the
# directly-connected route wins.
#
# Read from Proxmox's own guest configuration, which means a VM carrying its
# address internally is invisible — so this informs a choice rather than
# validating one. The standalone tool does the full map and proposes a
# non-colliding stack:  tools/wasp-topology.sh --plan
_T_TAGS=$(_vlan_tags_in_use | tr '\n' ' ')
_T_ADDRS=$(_guest_addrs_in_use | tr '\n' ' ')
if [ -n "${_T_TAGS// /}" ] || [ -n "${_T_ADDRS// /}" ]; then
  echo -e "  ${YW}Already in use by guests on this host:${CL}"
  [ -n "${_T_TAGS// /}" ]  && echo -e "  ${YW}    VLAN tags  ${_T_TAGS}${CL}"
  [ -n "${_T_ADDRS// /}" ] && echo -e "  ${YW}    addresses  ${_T_ADDRS}${CL}"
  echo -e "  ${YW}    (from guest configs — a VM addressed inside the guest is not${CL}"
  echo -e "  ${YW}     listed, so this is a hint, not a guarantee)${CL}"
  echo ""
fi
echo -e "  ${YW}Proxmox host interfaces (overlay and loopback addresses are not listed):${CL}"
_host_subnet_hints 6
echo ""
echo "  [1] DHCP — VM gets an address automatically (default)"
echo "  [2] Static IPv4 — you assign the address, gateway, and DNS now"
_sec_head
echo -e "  ${YW}  This is a security choice, not just a networking one. Several${CL}"
echo -e "  ${YW}  controls are keyed to addresses: every WASP VM is enrolled with the${CL}"
echo -e "  ${YW}  Hive's address, and the SSH and dashboard restrictions, and any${CL}"
echo -e "  ${YW}  firewall rule elsewhere, name this VM.${CL}"
echo -e "  ${YW}  With DHCP, a lease change moves this host out from under those rules${CL}"
echo -e "  ${YW}  silently — nothing errors, access simply starts being denied or,${CL}"
echo -e "  ${YW}  worse, a rule that named the old address now names something else.${CL}"
echo -e "  ${YW}  Static addressing is the safer default for anything you will write${CL}"
echo -e "  ${YW}  firewall rules about. DHCP is fine for a lab VM you will rebuild.${CL}"
_sec_note
read -rp "  Network mode [1] : " NET_MODE_SEL
NET_MODE="dhcp"
VM_STATIC_IP="" VM_PREFIX="" VM_GATEWAY="" VM_DNS=""

_valid_ipv4() {
  local ip="$1" o
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  IFS='.' read -r -a parts <<< "$ip"
  for o in "${parts[@]}"; do (( o >= 0 && o <= 255 )) || return 1; done
  return 0
}

if [[ "$NET_MODE_SEL" == "2" ]]; then
  while true; do
    read -rp "  VM static IPv4 address (e.g. 192.168.1.50) : " VM_STATIC_IP
    _valid_ipv4 "$VM_STATIC_IP" || { echo -e "  ${RD}Not a valid IPv4 address — try again.${CL}"; continue; }
    # An address another Proxmox guest already holds produces an ARP conflict,
    # which presents as intermittent packet loss on BOTH hosts rather than as a
    # clean failure — and it is the hardest symptom here to attribute.
    #
    # This reads Proxmox's guest configuration, so it sees statically-addressed
    # containers and nothing else: a VM carrying its address internally, or a
    # non-Proxmox device, is invisible. Said at the prompt rather than implied,
    # because a check that silently covers half the cases is worse than one
    # whose limit is known.
    if _addr_in_use "$VM_STATIC_IP"; then
      msg_warn "${VM_STATIC_IP} is already configured on another guest on this host."
      msg_warn "  Two hosts on one address is an ARP conflict: intermittent loss"
      msg_warn "  on both, not a clean failure, and the hardest symptom here to"
      msg_warn "  attribute to its cause."
      read -rp "  Use it anyway? [y/N] : " _ai
      case "${_ai:-n}" in y|Y) unset _ai; break ;; *) unset _ai; continue ;; esac
    fi
    break
  done
  while true; do
    read -rp "  Subnet prefix length, CIDR bits [24] : " VM_PREFIX
    VM_PREFIX="${VM_PREFIX:-24}"
    [[ "$VM_PREFIX" =~ ^[0-9]+$ ]] && (( VM_PREFIX >= 1 && VM_PREFIX <= 32 )) && break
    echo -e "  ${RD}Enter a number 1-32 (e.g. 24 for a /24).${CL}"
  done
  while true; do
    read -rp "  Gateway IPv4 address (required) : " VM_GATEWAY
    _valid_ipv4 "$VM_GATEWAY" && break || echo -e "  ${RD}Not a valid IPv4 address — try again.${CL}"
  done
  # ── Resolver choice ────────────────────────────────────────────────────────
  # The default used to be 1.1.1.1 + 8.8.8.8. Both are fast and reliable, and
  # both are the wrong default for this product: Cloudflare and Google are US
  # (Five Eyes) operators whose business is not DNS, and on a box built to
  # minimise what leaks, every domain this VM ever looks up is exactly the kind
  # of metadata worth not handing over by default.
  #
  # Quad9 is the default instead, and the reason is not only privacy. It
  # BLOCKS KNOWN-MALICIOUS DOMAINS using threat intelligence, which is a real
  # security layer: a compromised process phoning home to a known C2 domain
  # fails at resolution, before nftables. It does
  # not log client IPs, is GDPR-compliant, validates DNSSEC, and answers from
  # 200+ locations across 90 countries, so it performs acceptably wherever the
  # Proxmox host happens to be.
  #
  # Everything offered below serves PLAIN DNS on port 53, because that is what
  # /etc/resolv.conf needs. This rules out several otherwise-excellent
  # providers, and the exclusion is not a judgement on them:
  #
  #   * Mullvad          DoH/DoT ONLY. Its own documentation is explicit that
  #                      the IPs "can only be used with DNS resolvers that
  #                      support DoH or DoT, not with DNS over UDP/53 or
  #                      TCP/53". Offering it here would have produced a VM
  #                      with no working DNS at all.
  #   * Applied Privacy  DoH/DoT only.
  #   * Wikimedia DNS    DoH/DoT only.
  #
  # If this VM ever grows a local DoH/DoT stub resolver, they become viable and
  # should be revisited. Until then, do not add them back.
  echo ""
  echo -e "  ${BLD}DNS resolver for this VM${CL}"
  echo -e "  ${YW}Every domain this VM resolves is visible to whoever runs the${CL}"
  echo -e "  ${YW}resolver. A resolver that also blocks known-malicious domains${CL}"
  echo -e "  ${YW}stops a compromised plugin reaching its C2 before any other${CL}"
  echo -e "  ${YW}control in this stack gets involved.${CL}"
  echo ""
  echo -e "  ${BLD}Global${CL} — pick these unless you have a reason not to"
  echo "    1) Quad9              9.9.9.9  149.112.112.112   (recommended)"
  echo "         blocks malicious domains, no IP logging, DNSSEC, 90 countries"
  echo "         Swiss-based non-profit — outside Five/Nine/Fourteen Eyes"
  echo "    2) AdGuard DNS        94.140.14.14  94.140.15.15"
  echo "         also blocks ads and trackers; 15+ locations"
  echo "    3) Control D          76.76.2.0  76.76.10.0"
  echo "         free tier keeps no logs or timestamps; anycast"
  echo "    4) DNS.SB             185.222.222.222  45.11.45.11"
  echo "         no logging, no filtering, 30 locations, yearly transparency report"
  echo ""
  echo -e "  ${BLD}Europe${CL} — lower latency if the Proxmox host is in the EU"
  echo "    5) DNS4EU             86.54.11.100  86.54.11.200"
  echo "         EU-funded, GDPR, IPs anonymised; 1-2ms in Europe"
  echo "    6) FFMUC              5.1.66.255  185.150.99.255"
  echo "         non-profit, no logging, no tracking"
  echo "    7) UncensoredDNS      91.239.100.100  89.233.43.71"
  echo "         zero logging, warrant canary (Denmark)"
  echo ""
  echo -e "  ${BLD}Regional${CL}"
  echo "    8) CIRA Shield        149.112.121.10  149.112.122.10"
  echo "         malware/phishing blocking (Canada; slow elsewhere)"
  echo ""
  echo "    9) Enter your own"
  echo ""
  # ── The gateway, which was the right answer and was not on the menu ───────
  # From the client-a install: the operator typed 10.20.101.1 — their
  # VLAN gateway, and the documented correct answer for a guest on a segmented
  # network — at a prompt that takes a NUMBER. It fell through to the default
  # and the VM was built on Quad9.
  #
  # A guest on Quad9 resolves its own published name to the public IP, cannot
  # hairpin where NAT reflection is off, and fails in a way that never mentions
  # DNS. The same fault had just been cleared from three other guests on that
  # host.
  #
  # The root cause is not that the answer was typed wrongly. It is that the
  # correct answer for this deployment shape was not offered at all, so the
  # operator had to know to pick "9" and then retype what they had already
  # decided. Offered first now, when a gateway is actually known.
  if [[ -n "${VM_GATEWAY:-}" ]]; then
    echo -e "  ${BLD}This network${CL}"
    echo -e "    g) This segment's gateway   ${VM_GATEWAY}   ${GN}(recommended here)${CL}"
    echo -e "  ${YW}       A guest on a segmented network should normally resolve${CL}"
    echo -e "  ${YW}       through its own gateway. A public resolver returns the${CL}"
    echo -e "  ${YW}       PUBLIC address for this site's own hostname, which the${CL}"
    echo -e "  ${YW}       VM then cannot reach if the firewall does not hairpin —${CL}"
    echo -e "  ${YW}       and WP-Cron, Site Health and parts of the REST API break${CL}"
    echo -e "  ${YW}       with nothing anywhere mentioning DNS.${CL}"
    echo -e "  ${YW}       Pick a public resolver below only if this segment's${CL}"
    echo -e "  ${YW}       gateway does not run one.${CL}"
    echo ""
  fi
  echo -e "  ${YW}Not offered: 1.1.1.1 and 8.8.8.8. Both are US Five-Eyes${CL}"
  echo -e "  ${YW}operators; choose 9 if you specifically need them.${CL}"
  echo ""
  # An IP typed here is unambiguous intent, and the prompt's own wording
  # invites it. Accepting it is strictly better than discarding it.
  # Loops so an unrecognised answer re-asks instead of silently choosing.
  # The menu above is printed once; only the prompt repeats.
  while :; do
    _dns_default=1; [[ -n "${VM_GATEWAY:-}" ]] && _dns_default=g
    read -rp "  Resolver [${_dns_default}] : " _DNSC
    _DNSC="${_DNSC:-$_dns_default}"
    if _valid_ipv4 "$_DNSC" 2>/dev/null; then
      VM_DNS="$_DNSC"
      msg_ok "Resolver: ${VM_DNS}  (taken as an address, not a menu choice)"
      _DNSC=__handled__
    fi
    case "${_DNSC}" in
      __handled__) : ;;
      g|G) VM_DNS="$VM_GATEWAY" ;;
      1)  VM_DNS="9.9.9.9 149.112.112.112" ;;
      2)  VM_DNS="94.140.14.14 94.140.15.15" ;;
      3)  VM_DNS="76.76.2.0 76.76.10.0" ;;
      4)  VM_DNS="185.222.222.222 45.11.45.11" ;;
      5)  VM_DNS="86.54.11.100 86.54.11.200" ;;
      6)  VM_DNS="5.1.66.255 185.150.99.255" ;;
      7)  VM_DNS="91.239.100.100 89.233.43.71" ;;
      8)  VM_DNS="149.112.121.10 149.112.122.10" ;;
      9)
        while true; do
          read -rp "  DNS servers, space-separated : " VM_DNS
          VM_DNS="${VM_DNS:-9.9.9.9 149.112.112.112}"
          _dns_bad=0
          for _d in $VM_DNS; do
            _valid_ipv4 "$_d" || { _dns_bad=1; echo -e "  ${RD}'${_d}' is not a valid IPv4 address.${CL}"; }
          done
          [ "$_dns_bad" = "0" ] && break
        done
        case "$VM_DNS" in
          *1.1.1.1*|*8.8.8.8*|*8.8.4.4*|*1.0.0.1*)
            msg_warn "  Cloudflare/Google chosen deliberately — noted." ;;
        esac ;;
      *)  # Re-prompt rather than silently choosing. A fallback that prints one
          # warning line and continues is not a decision: during a twenty-minute
          # questionnaire that line scrolls away, and the VM is built on a
          # resolver nobody picked. That is how client-a ended up on Quad9
          # after its operator had typed their own gateway address.
          #
          # Nothing is lost by asking again — the question is cheap and the
          # answer shapes whether the site can resolve its own name.
          msg_warn "  '${_DNSC}' is not one of the choices above."
          msg_warn "  Enter a number${VM_GATEWAY:+, 'g' for ${VM_GATEWAY},} or an IP address."
          continue ;;
    esac
    break
  done
  unset _DNSC _dns_bad _d
  msg_ok "DNS: ${VM_DNS}"
  NET_MODE="static"

  # CIDR prefix -> dotted-decimal netmask (e.g. 24 -> 255.255.255.0)
  _cidr_to_netmask() {
    local cidr=$1 mask="" i bits
    for ((i=0; i<4; i++)); do
      if (( cidr >= 8 )); then bits=255; cidr=$((cidr-8));
      elif (( cidr > 0 )); then bits=$((256 - 2**(8-cidr))); cidr=0;
      else bits=0; fi
      mask+="${bits}"
      (( i < 3 )) && mask+="."
    done
    echo "$mask"
  }
  VM_NETMASK=$(_cidr_to_netmask "$VM_PREFIX")
  msg_ok "Static IP: ${VM_STATIC_IP}/${VM_PREFIX} (netmask ${VM_NETMASK}) via ${VM_GATEWAY}, DNS: ${VM_DNS}"
else
  NET_MODE="dhcp"
  msg_ok "Network: DHCP (default)"
fi

echo ""
echo -e "  ${BLD}SSH access${CL}"
echo -e "  ${YW}Root SSH login is always disabled on this VM. A dedicated admin account${CL}"
echo -e "  ${YW}is created instead, in the 'wheel' group, with doas configured for root${CL}"
echo -e "  ${YW}access after login (root still has a local console password for${CL}"
echo -e "  ${YW}'qm terminal' access — that's separate from SSH).${CL}"
echo ""
echo -e "  ${BLD}Don't have a key yet?${CL} Generate one on the machine you will connect FROM"
echo -e "  ${YW}(not on this Proxmox host). It takes about ten seconds.${CL}"
echo ""
echo -e "  ${BLD}Linux / macOS${CL} — terminal:"
echo "      ssh-keygen -t ed25519 -C \"\$(whoami)@\$(hostname)-wasp\" -f ~/.ssh/wasp_ed25519"
echo "      cat ~/.ssh/wasp_ed25519.pub          # copy this whole line"
echo ""
echo -e "  ${BLD}Windows 10/11${CL} — PowerShell (OpenSSH is built in):"
echo "      ssh-keygen -t ed25519 -C \"\$env:USERNAME@\$env:COMPUTERNAME-wasp\" -f \$env:USERPROFILE\\.ssh\\wasp_ed25519"
echo "      Get-Content \$env:USERPROFILE\\.ssh\\wasp_ed25519.pub | Set-Clipboard"
echo ""
echo -e "  ${YW}Naming it (-f …/wasp_ed25519) rather than overwriting the default${CL}"
echo -e "  ${YW}id_ed25519 keeps this VM's access separate from every other host${CL}"
echo -e "  ${YW}you reach — you can revoke it without breaking anything else. Give${CL}"
echo -e "  ${YW}it a passphrase when prompted; a stolen laptop should not be a${CL}"
echo -e "  ${YW}stolen server.${CL}"
echo ""
echo -e "  ${YW}Paste the .pub line (public, safe to share). NEVER paste the file${CL}"
echo -e "  ${YW}without .pub — that is the private half and must never leave the${CL}"
echo -e "  ${YW}machine that generated it.${CL}"
echo ""
echo -e "  ${YW}Then connect with:  ssh -i ~/.ssh/wasp_ed25519 <admin>@<this-vm-ip>${CL}"
echo ""
# ── Key collection ───────────────────────────────────────────────────────────
# More than one key, because one key per VM is the wrong shape for how these
# are actually administered: a workstation and a laptop, an operator and a
# colleague, a long-lived key and the replacement during a rotation. The
# alternatives to collecting them here are sharing one private key between
# machines, or editing authorized_keys over an SSH session that the edit can
# break — and the second is how a VM becomes console-only.
#
# Every key is validated before it is accepted. When ANY key is supplied,
# password authentication is switched off for the whole VM, so an unusable
# authorized_keys is not a degraded login, it is a VM with no network access,
# recoverable only from the Proxmox console. The classifier lives in lib/00 so
# lib/05 can assert the same thing where it writes the file.
SSH_KEYS=""
_ssh_key_count=0

_add_ssh_key() {               # _add_ssh_key <line> <source-label>
  local line="$1" src="$2" kind blob existing
  kind=$(_ssh_key_kind "$line")
  case "$kind" in
    empty|comment) return 0 ;;
    private)
      echo ""
      msg_warn "${RD}That is a PRIVATE key.${CL} Not added."
      msg_warn "  Three things go wrong at once if a private key reaches"
      msg_warn "  authorized_keys: sshd ignores the line so there is no login,"
      msg_warn "  password auth is already off so there is no fallback, and the"
      msg_warn "  private half is now on the VM's disk and in the install log."
      msg_warn ""
      msg_warn "  The first two are an outage. The third means that keypair is"
      msg_warn "  compromised — generate a new one rather than re-pasting:"
      msg_warn "      ssh-keygen -t ed25519 -f ~/.ssh/wasp_ed25519"
      msg_warn "  Then paste the ${BLD}.pub${CL} file's contents."
      echo ""
      return 1 ;;
    fingerprint)
      msg_warn "That is a fingerprint, not a key. Not added."
      msg_warn "  A fingerprint identifies a key; it cannot authenticate one."
      msg_warn "  You want the contents of the .pub file — one long line"
      msg_warn "  starting with a key type."
      return 1 ;;
    unknown)
      msg_warn "Not a usable public key. Not added. (from ${src})"
      msg_warn "  Expected one line: <type> <base64> [comment], where type is"
      msg_warn "  ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256/384/521 or an sk-*"
      msg_warn "  FIDO type. An options prefix such as restrict,from=\"...\" is"
      msg_warn "  fine and goes before the type."
      msg_warn "  The usual cause is a truncated paste — a wrapped terminal or"
      msg_warn "  a selection that missed the end. sshd would silently ignore"
      msg_warn "  this line, so it is refused here instead."
      return 1 ;;
  esac
  blob=$(_ssh_key_blob "$line")
  # De-duplicate on the blob, which is the key's identity: the same key with a
  # different comment is the same key, and two entries for it make a later
  # review of who has access harder than it needs to be.
  if [[ -n "$SSH_KEYS" ]] && printf '%s\n' "$SSH_KEYS" | grep -qF "$blob"; then
    existing=$(_ssh_key_label "$line")
    msg_info "Already added (same key, possibly a different comment): ${existing}"
    return 0
  fi
  SSH_KEYS="${SSH_KEYS:+${SSH_KEYS}$'\n'}${line}"
  _ssh_key_count=$((_ssh_key_count+1))
  msg_ok "[${_ssh_key_count}] $(_ssh_key_label "$line")"
  return 0
}

_load_ssh_key_file() {         # _load_ssh_key_file <path>
  local p="$1" n=0 before="$_ssh_key_count"
  # Expand a leading ~ by hand: this is a `read` value, so the shell never
  # performed tilde expansion on it and "~/.ssh/id_ed25519.pub" would be
  # looked for as a literal directory named "~".
  case "$p" in "~/"*) p="${HOME}/${p#\~/}" ;; esac
  if [[ ! -f "$p" ]]; then
    msg_warn "No such file: ${p}"
    return 1
  fi
  if [[ ! -r "$p" ]]; then
    msg_warn "Cannot read ${p} (permissions)."
    return 1
  fi
  # A whole authorized_keys file is a normal and useful thing to point at, so
  # read every line rather than only the first.
  while IFS= read -r _kl || [[ -n "$_kl" ]]; do
    _add_ssh_key "$_kl" "$p" && n=$((n+1))
  done < "$p"
  if [[ "$_ssh_key_count" -eq "$before" ]]; then
    msg_warn "  Nothing usable in ${p}."
    return 1
  fi
  return 0
}

# Preset path, for a fleet rollout. The same keys belong on every tenant behind
# one proxy, and retyping them ten times is both tedious and the way key nine
# ends up subtly different from key one.
if [[ -n "${WASP_SSH_KEY_FILE:-}" ]]; then
  _load_ssh_key_file "$WASP_SSH_KEY_FILE" \
    && msg_ok "Loaded ${_ssh_key_count} key(s) from WASP_SSH_KEY_FILE" \
    || msg_warn "WASP_SSH_KEY_FILE=${WASP_SSH_KEY_FILE} yielded no usable keys"
fi
if [[ -n "${WASP_SSH_KEYS:-}" ]]; then
  while IFS= read -r _kl; do
    [[ -n "$_kl" ]] && _add_ssh_key "$_kl" "WASP_SSH_KEYS"
  done <<< "$WASP_SSH_KEYS"
fi

if [[ "$_ssh_key_count" -eq 0 ]]; then
  echo "  Paste a public key, or a path to a .pub or authorized_keys file."
  echo "  Add as many as you need — one per line, blank line when done."
  echo "  A path loads every key in the file."
  while :; do
    if [[ "$_ssh_key_count" -eq 0 ]]; then
      read -rp "  Key or file path (blank = use a password instead) : " _kin
    else
      read -rp "  Another key or path (blank = done, 'del N' removes one) : " _kin
    fi
    [[ -z "$_kin" ]] && break
    # 'del N' rather than making a mistake permanent. Without it the only way
    # to drop a mistyped-comment key is to abandon the install and start the
    # whole questionnaire again.
    if [[ "$_kin" =~ ^del[[:space:]]+([0-9]+)$ ]]; then
      _dn="${BASH_REMATCH[1]}"
      if [[ "$_dn" -ge 1 && "$_dn" -le "$_ssh_key_count" ]]; then
        SSH_KEYS=$(printf '%s\n' "$SSH_KEYS" | sed "${_dn}d")
        _ssh_key_count=$((_ssh_key_count-1))
        msg_ok "Removed key ${_dn}. ${_ssh_key_count} remaining."
        [[ "$_ssh_key_count" -gt 0 ]] && printf '%s\n' "$SSH_KEYS" | nl -ba -w4 \
          | while IFS= read -r _l; do
              printf '      %s %s\n' "${_l%%$'\t'*}" "$(_ssh_key_label "${_l#*$'\t'}")"
            done
      else
        msg_warn "No key ${_dn}. There are ${_ssh_key_count}."
      fi
      unset _dn
      continue
    fi
    # A path and a key are told apart by shape, not by asking which it is:
    # a key always contains a space and a base64 blob, a path never does.
    if [[ "$_kin" != *" "* && ( "$_kin" == /* || "$_kin" == ~* || "$_kin" == ./* || -f "$_kin" ) ]]; then
      _load_ssh_key_file "$_kin"
    else
      _add_ssh_key "$_kin" "pasted"
    fi
  done
  unset _kin
fi

# Show what will actually be installed, before password auth is switched off on
# the strength of it. This is the last point at which a wrong key is cheap.
if [[ "$_ssh_key_count" -gt 0 ]]; then
  echo ""
  echo -e "  ${BLD}${_ssh_key_count} key(s) will be installed for the admin account:${CL}"
  _i=0
  while IFS= read -r _kl; do
    [[ -z "$_kl" ]] && continue
    _i=$((_i+1))
    printf '    %d. %s\n' "$_i" "$(_ssh_key_label "$_kl")"
  done <<< "$SSH_KEYS"
  unset _i _kl
  echo ""
  echo -e "  ${YW}Any one of these can log in, and each is equally privileged —${CL}"
  echo -e "  ${YW}there is no per-key restriction unless you added an options${CL}"
  echo -e "  ${YW}prefix. Password login is about to be disabled, so if none of${CL}"
  echo -e "  ${YW}these keys works you reach this VM only from the Proxmox${CL}"
  echo -e "  ${YW}console. Check the fingerprints against your own:${CL}"
  echo -e "  ${BL}      ssh-keygen -lf ~/.ssh/wasp_ed25519.pub${CL}"
  echo ""
  read -rp "  Proceed with these keys? [Y/n] : " _kok
  case "${_kok:-y}" in
    n|N) SSH_KEYS=""; _ssh_key_count=0
         msg_warn "Keys discarded — falling back to password login." ;;
  esac
  unset _kok
fi

# Sanitise: lowercase, alnum + underscore/hyphen, must start with a letter
# (POSIX username rules) — same sanitisation style as WP_ADMIN_SLUG below,
# plus an explicit leading-character check that a URL slug doesn't need.
_ADMIN_DEFAULT="${WASP_ROLE}admin"
read -rp "  Admin account username [${_ADMIN_DEFAULT}] : " ADMIN_USER_RAW
ADMIN_USER=$(echo "${ADMIN_USER_RAW:-$_ADMIN_DEFAULT}" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9_-' '-' | sed 's/^-//;s/-$//')
[[ "$ADMIN_USER" =~ ^[a-z][a-z0-9_-]{0,31}$ ]] || ADMIN_USER="hiveadmin"
# Reserved names: root (this whole feature's point), wpuser (already used
# for file/volume ownership — see wpuser creation later — colliding would
# make adduser fail and trip the ADMIN_USER_CREATED fallback further down).
[[ "$ADMIN_USER" == "root" || "$ADMIN_USER" == "wpuser" ]] && ADMIN_USER="wpadmin"

ADMIN_PASS=""
if [[ -n "$SSH_KEYS" ]]; then
  DISABLE_PW_AUTH=1
  # Password auth is off session-wide, so this account's password is never
  # typed over SSH — it exists purely so doas has something to authenticate
  # against once logged in. Generated the same way the DB passwords are
  # (openssl rand, unknown to the operator, written to a credentials file
  # on disk) rather than asked for, since nobody needs to remember it.
  ADMIN_PASS=$(openssl rand -base64 36 | tr -dc 'A-Za-z0-9' | head -c 24)
  msg_ok "${_ssh_key_count} SSH key(s) set — password login disabled. Admin account: ${ADMIN_USER}"
else
  DISABLE_PW_AUTH=0
  msg_warn "No SSH key — ${ADMIN_USER} will use password login (root SSH stays disabled either way)"
  while [[ -z "$ADMIN_PASS" ]]; do
    read -rsp "  Password for ${ADMIN_USER} : " ap1; echo
    read -rsp "  Confirm                  : " ap2; echo
    [[ "$ap1" == "$ap2" && -n "$ap1" ]] && ADMIN_PASS="$ap1" \
      || echo -e "  ${RD}Passwords do not match.${CL}"
  done
fi

echo ""
echo -e "  ${BLD}Firewall + access control${CL}"
echo ""

# BUG FIX (v7-15, audit #13): validate every CIDR/IP before it's accepted.
# These values are inserted verbatim into root-owned security config —
# nftables rules (`ip saddr ${SSH_CIDR} ...`) and Apache directives
# (`Require ip ${ADMIN_CIDR}`, `RemoteIPInternalProxy ${PROXY_IP}`). A
# malformed value doesn't just get ignored: it makes nftables fail to load
# (potentially leaving the firewall down) or Apache fail to start
# (potentially leaving the site down), and a stray token could weaken the
# very restriction it's meant to express. Validated here at input time so a
# typo is caught immediately, with a re-prompt, instead of surfacing as a
# baffling service failure 10 minutes into a background install.
#
# _valid_octet: 0-255. _valid_ipv4: four dotted octets. _valid_cidr:
# IPv4 or IPv4/prefix (prefix 0-32).
_v15_valid_ipv4() {
  case "$1" in
    *[!0-9.]*) return 1 ;;
  esac
  local IFS=. o count=0
  set -- $1
  [ $# -eq 4 ] || return 1
  for o in "$@"; do
    [ -n "$o" ] || return 1
    case "$o" in *[!0-9]*) return 1 ;; esac
    [ "$o" -le 255 ] 2>/dev/null || return 1
    # reject leading-zero forms like 01 / 001 (ambiguous, octal-looking)
    [ "$o" = "0" ] || [ "${o#0}" = "$o" ] || return 1
    count=$((count+1))
  done
  [ "$count" -eq 4 ]
}
_v15_valid_cidr() {
  case "$1" in
    */*)
      local addr="${1%/*}" pfx="${1#*/}"
      case "$pfx" in
        ''|*[!0-9]*) return 1 ;;
      esac
      [ "$pfx" -le 32 ] 2>/dev/null || return 1
      _v15_valid_ipv4 "$addr"
      ;;
    *)
      _v15_valid_ipv4 "$1"
      ;;
  esac
}
# Prompt for a CIDR-or-blank value, re-asking until valid.
_ask_cidr() {  # $1 prompt text ; echoes validated COMMA-separated list (may be empty)
  # Takes a LIST now, not a single value.
  #
  # From the client-a install: the operator typed
  # "10.20.1.254/24,10.0.0.4/24" — the remote-administration path and the
  # on-site desktops — and it was rejected as invalid. They retyped with only
  # the on-site range, which does not cover them, and would have found out by
  # being unable to SSH in from Arizona.
  #
  # Two ranges is the ordinary case for an MSP, nftables sets take a list
  # natively, and WEB_CIDR was already being BUILT as a comma list elsewhere in
  # this same file — so the single-value limit here was arbitrary and
  # inconsistent with its own consumer.
  #
  # Each element is still validated individually: one bad entry in a list is a
  # typo that would otherwise disappear into a set and silently widen or
  # narrow access.
  local _p="$1" _v _one _bad _out
  while :; do
    printf '%s' "$_p" >&2
    IFS= read -r _v
    [ -z "$_v" ] && { printf '' ; return 0; }
    _v=$(_csv "$_v")
    _bad=""; _out=""
    local _oldifs="$IFS"; IFS=','
    for _one in $_v; do
      IFS="$_oldifs"
      [ -z "$_one" ] && { IFS=','; continue; }
      if _v15_valid_cidr "$_one"; then _out="${_out:+$_out,}$_one"
      else _bad="${_bad:+$_bad, }$_one"; fi
      IFS=','
    done
    IFS="$_oldifs"
    if [ -n "$_bad" ]; then
      echo -e "  ${RD}Not a valid IPv4 address or CIDR: ${_bad}${CL}" >&2
      echo -e "  ${RD}Expected e.g. 192.168.1.0/24 or 192.168.1.5. Several are fine,${CL}" >&2
      echo -e "  ${RD}separated by commas. Try again or leave blank.${CL}" >&2
      continue
    fi
    printf '%s' "$_out"; return 0
  done
}
_ask_ip_list() {  # $1 prompt ; echoes SPACE-separated validated IPv4s (may be empty)
  # Apache's `Require ip` takes a space-separated list natively, so several
  # addresses cost nothing structurally -- the previous single-IP limit was
  # arbitrary, and an MSP realistically has an office IP, a home IP, and one
  # per travelling admin. Commas are accepted because that is how people
  # naturally type a list; they are normalised to spaces.
  local _p="$1" _v _one _bad _out
  while :; do
    printf '%s' "$_p" >&2
    IFS= read -r _v
    [ -z "$_v" ] && { printf ''; return 0; }
    _v=$(printf '%s' "$_v" | tr ',;' '  ')
    _bad=0; _out=""
    for _one in $_v; do
      case "$_one" in
        */*) echo -e "  ${RD}'${_one}' looks like a CIDR range. This field takes single addresses; use the CIDR question above for a range.${CL}" >&2; _bad=1; continue ;;
      esac
      if _v15_valid_ipv4 "$_one"; then
        _out="${_out:+$_out }$_one"
      else
        echo -e "  ${RD}'${_one}' is not a valid IPv4 address.${CL}" >&2; _bad=1
      fi
    done
    if [ "$_bad" = "0" ] && [ -n "$_out" ]; then printf '%s' "$_out"; return 0; fi
    echo -e "  ${YW}Try again, or leave blank for none.${CL}" >&2
  done
}

_ask_single_ip() {  # $1 prompt text ; echoes validated single IPv4 (may be empty)
  local _p="$1" _v
  while :; do
    printf '%s' "$_p" >&2
    IFS= read -r _v
    [ -z "$_v" ] && { printf '' ; return 0; }
    case "$_v" in
      */*|*[!0-9.]*) echo -e "  ${RD}Enter a single IPv4 address (no CIDR, no list). Try again or leave blank.${CL}" >&2; continue ;;
    esac
    if _v15_valid_ipv4 "$_v"; then printf '%s' "$_v"; return 0; fi
    echo -e "  ${RD}Not a valid IPv4 address. Try again or leave blank.${CL}" >&2
  done
}

echo -e "  ${BLD}Layer 1 — nftables (packet level, applies to ALL traffic on 80/443):${CL}"
_sec_head
echo -e "  ${YW}  Restricting SSH by source address is the single highest-value control${CL}"
echo -e "  ${YW}  here: it removes this host from the constant background of internet${CL}"
echo -e "  ${YW}  SSH brute-forcing entirely, rather than merely surviving it.${CL}"
echo -e "  ${YW}  It trusts the network. Anything inside the allowed range — a${CL}"
echo -e "  ${YW}  compromised workstation, a guest VLAN that can route here — is${CL}"
echo -e "  ${YW}  unaffected by it. Narrow the range to what you actually administer${CL}"
echo -e "  ${YW}  from, not to the whole LAN because that is easier.${CL}"
echo -e "  ${YW}  Leaving it blank is defensible only if something in front of this VM${CL}"
echo -e "  ${YW}  is already doing the same job.${CL}"
_sec_note
# ── What to answer with ──────────────────────────────────────────────────────
# The source address the VM will see. A wrong answer here costs the only
# remote way in. See _admin_source_hints notes in lib/00.
echo -e "  ${YW}The source address the VM will see, from this host's interfaces:${CL}"
_host_subnet_hints 5
_OVL=$(_overlay_addrs)
if [ -n "$_OVL" ]; then
  printf '%s\n' "$_OVL"
  echo ""
  if _overlay_masquerades; then
    _SRC=$(_route_src_to "${VM_STATIC_IP:-}")
    msg_warn "This host NATs overlay traffic (a masquerading NetBird/Tailscale route)."
    if [ -n "$_SRC" ]; then
      msg_warn "  A remote peer therefore reaches the VM as ${_SRC} — its own 100.x"
      msg_warn "  address is rewritten and never arrives. Allowing only the overlay"
      msg_warn "  range would lock you out. ${_SRC}/32 is the precise answer."
    else
      msg_warn "  A remote peer therefore reaches the VM as one of this host's own"
      msg_warn "  addresses above, not as its 100.x address. Allowing only the"
      msg_warn "  overlay range would lock you out."
    fi
  else
    msg_info "An overlay is present; no masquerading route rule was detected, so a"
    msg_info "  remote peer should arrive as its own 100.x address. Not detected is"
    msg_info "  weaker than off — list both that range and the address above if you"
    msg_info "  have not confirmed it."
  fi
  echo ""
fi
unset _OVL _SRC
SSH_CIDR=$(_ask_cidr "  Restrict SSH (22) to a CIDR?           (blank = any)  : ")

# ── WASP Hive: the rest of its questions, then done ─────────────────────────
# ── The Hive's own questions, then the summary ──────────────────────────────
{
  DEPLOYMENT_PROFILE="production"
  echo ""
  _need_cidr() { BOX_ANS=""; while [[ -z "$BOX_ANS" ]]; do BOX_ANS=$(_ask_cidr "$1"); [[ -n "$BOX_ANS" ]] || echo "  This one is needed."; done; }
  if [[ "$WASP_ROLE" == hive ]]; then
  echo -e "  ${BLD}Who may open the dashboard?${CL}"
  echo -e "  ${YW}Your admin network. The dashboard needs a password${CL}"
  echo -e "  ${YW}and an authenticator code, and it shows every client's weak spots:${CL}"
  echo -e "  ${YW}narrow this to where your staff work from. Blank = the SSH range above.${CL}"
  HIVE_DASHBOARD_CIDR=$(_ask_cidr "  Dashboard CIDR(s)                       (blank = SSH range) : ")
  HIVE_DASHBOARD_CIDR="${HIVE_DASHBOARD_CIDR:-$SSH_CIDR}"
  echo ""
  echo -e "  ${BLD}Which networks are the WASP VMs on?${CL}"
  echo -e "  ${YW}Only these may send reports (each still needs its own token).${CL}"
  echo -e "  ${YW}List every VLAN that holds a WASP VM. Blank = any address.${CL}"
  HIVE_INGEST_CIDR=$(_ask_cidr "  WASP VM network CIDR(s)                 (blank = any)       : ")
  echo ""
  read -rp "  Name for the Hive's certificate [${HN}] : " HIVE_NAME
  HIVE_NAME=$(printf '%s' "${HIVE_NAME:-$HN}" | tr -cd 'A-Za-z0-9.-')
  HIVE_NAME="${HIVE_NAME:-$HN}"
  else
    HIVE_NAME=""; BOX_HIVE_IP=""; BOX_WEBSITE_DOOR=""; BOX_SITE_CIDR=""
    while [[ ! "$HIVE_NAME" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]; do
      read -rp "  Its full name, e.g. ${WASP_ROLE}.example.com : " HIVE_NAME
    done
    if [[ "$WASP_ROLE" == stats ]]; then
      _need_cidr "  Address of your website proxy (NPMplus)               : "; BOX_WEBSITE_DOOR="$BOX_ANS"
      _need_cidr "  Who may open Umami's own pages? Your admin network    : "; HIVE_DASHBOARD_CIDR="$BOX_ANS"
      BOX_HIVE_IP=$(_ask_cidr "  Address of the Hive            (blank = none yet)     : ")
    else
      echo -e "  ${YW}Never the whole internet: your VPN's range, or your admin network.${CL}"
      _need_cidr "  Who may reach it?                                     : "; HIVE_DASHBOARD_CIDR="$BOX_ANS"
      _need_cidr "  Addresses of the sites it may reach, with commas      : "; BOX_SITE_CIDR="$BOX_ANS"
    fi
  fi
  # Key-only SSH, as for a production WASP VM: this machine sees the fleet.
  if [[ "$DISABLE_PW_AUTH" != "1" ]]; then
    msg_warn "This VM needs key-only SSH. Paste a public key, or a path to one (blank = done)."
    while [[ "$DISABLE_PW_AUTH" != "1" ]]; do
      read -rp "  Key or file path : " _HK
      [[ -z "$_HK" ]] && { [[ "$_ssh_key_count" -gt 0 ]] && break; msg_warn "  At least one key is required."; continue; }
      if [[ "$_HK" != *" "* && ( "$_HK" == /* || "$_HK" == ~* || "$_HK" == ./* || -f "$_HK" ) ]]; then
        _load_ssh_key_file "$_HK"
      else
        _add_ssh_key "$_HK" "pasted"
      fi
    done
    DISABLE_PW_AUTH=1
    ADMIN_PASS=$(openssl rand -base64 36 | tr -dc 'A-Za-z0-9' | head -c 24)
    unset _HK
  fi

  # ── Proxmox backup ──────────────────────────────────────────────────────────
  # The Hive's database is the fleet's history: every report, every alert. Which
  # of this host's backup jobs (Datacenter > Backup) copies it; lib/07 adds the
  # VM to that job once it exists. Presettable: WASP_PVE_BACKUP_JOB=<id>|none.
  PVE_BACKUP_JOB=""; PVE_BACKUP_COVERED=""
  echo ""
  echo -e "  ${BLD}Proxmox backup: which backup job should copy this VM?${CL}"
  _PVJ=$(wasp_pve_backup_jobs 2>/dev/null || true)
  if [[ -z "$_PVJ" ]]; then
    msg_warn "No backup jobs on this host (Datacenter > Backup), or they could not be read."
    msg_warn "  Add this VM to one later: what it holds is nowhere else."
  else
    _i=0; declare -a _PVIDS=()
    while IFS= read -r _l; do
      [[ -n "$_l" ]] || continue
      _i=$((_i + 1)); _PVIDS[$_i]=$(wasp_pve_job_field "$_l" 1)
      printf '    %d) %s\n' "$_i" "$(wasp_pve_job_describe "$_l")"
    done <<< "$_PVJ"
    _def=""; [[ "$_i" == 1 ]] && _def=1
    if [[ -n "${WASP_PVE_BACKUP_JOB:-}" ]]; then _c="$WASP_PVE_BACKUP_JOB"
    else read -rp "  Job number (n = no backup job${_def:+, Enter = 1}) : " _c; _c="${_c:-$_def}"; fi
    case "$_c" in
      ''|n|N|no|none)
        _cov=$(wasp_pve_covering "$_PVJ" "$VMID" | paste -sd, -)
        if [[ -n "$_cov" ]]; then
          msg_warn "Job ${_cov} copies every VM on this host, so it copies this VM too."
          msg_warn "  To keep it out: exclude VM ${VMID} in Datacenter > Backup."
        else
          msg_warn "No Proxmox backup job for this VM."
        fi
        PVE_BACKUP_COVERED="${_cov:+${_cov} (it copies every VM)}"; unset _cov ;;
      *)
        _jid=""
        if [[ "$_c" =~ ^[0-9]+$ ]] && (( _c >= 1 && _c <= _i )); then _jid="${_PVIDS[$_c]}"
        else _jid=$(printf '%s\n' "$_PVJ" | awk -F '\t' -v id="$_c" '$1 == id {print $1}'); fi
        if [[ -z "$_jid" ]]; then
          msg_warn "'${_c}' is not one of the jobs above: no backup job. Add the VM to one later in Datacenter > Backup."
        else
          PVE_BACKUP_JOB="$_jid"
          msg_ok "It goes into backup job ${_jid} once it is created"
        fi ;;
    esac
    unset _i _PVIDS _def _c _jid _l
  fi
  unset _PVJ
  echo ""
  echo -e "  ${BLD}─── Summary ──────────────────────────────────────${CL}"
  printf  "  %-18s %s\n"  "Building:"    "$BOX_TITLE"
  printf  "  %-18s %s\n"  "VM ID:"       "$VMID"
  printf  "  %-18s %s\n"  "Hostname:"    "$HN"
  printf  "  %-18s %s CPU · %s MB · %s\n" "Resources:"  "$CORES" "$RAM" "$DISK"
  printf  "  %-18s %s\n"  "SSH:"         "${ADMIN_USER} — key-only (root SSH disabled), from ${SSH_CIDR:-any}"
  printf  "  %-18s %s\n"  "Its pages from:" "${HIVE_DASHBOARD_CIDR:-any}"
  case "$WASP_ROLE" in
    hive)  printf  "  %-18s %s\n"  "Reports from:" "${HIVE_INGEST_CIDR:-any}" ;;
    stats) printf  "  %-18s %s\n"  "Website proxy:" "$BOX_WEBSITE_DOOR"; printf  "  %-18s %s\n"  "The Hive:" "${BOX_HIVE_IP:-none yet}" ;;
    gate)  printf  "  %-18s %s\n"  "Sites it reaches:" "$BOX_SITE_CIDR" ;;
  esac
  if [[ "$WASP_ROLE" == hive ]]; then printf  "  %-18s %s\n"  "Certificate:"  "${HIVE_NAME} (self-signed; VMs pin its key)"; else printf  "  %-18s %s\n"  "Name:" "$HIVE_NAME"; fi
  printf  "  %-18s %s\n"  "Network:"     "${NET_MODE}${VM_STATIC_IP:+ ($VM_STATIC_IP/$VM_PREFIX)}"
  printf  "  %-18s %s\n"  "Backup job:"  "${PVE_BACKUP_JOB:-${PVE_BACKUP_COVERED:-none}}"
  echo ""
  read -rp "  Proceed? [Y/n] : " yn
  [[ "${yn:-Y}" =~ ^[Yy] ]] || { echo "Aborted."; _DESTROY_VM=0; exit 0; }
  return 0
}
