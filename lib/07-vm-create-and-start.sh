#!/usr/bin/env bash
# 07-vm-create-and-start.sh — part of install.sh (host-side, runs on the Proxmox VE host).
# Enables OpenRC runlevels, disables cloud-init, unmounts the disk, creates and starts the Proxmox VM, waits for an IP, and prints the summary.
# Sourced by install.sh in order -- do not run this file directly; it
# depends on variables and functions (msg_*, TMPDIR, REPO_DIR, MNT, etc.)
# that install.sh and earlier lib files set up.


# ─ OpenRC runlevel symlinks ───────────────────────────────────────────────────
mkdir -p "$MNT/etc/runlevels/default"
for svc in local sshd networking; do
  [[ -f "$MNT/etc/init.d/$svc" ]] \
    && ln -sf "/etc/init.d/$svc" "$MNT/etc/runlevels/default/$svc" 2>/dev/null || true
done

# ─ Disable cloud-init ─────────────────────────────────────────────────────────
touch "$MNT/etc/cloud/cloud-init.disabled" 2>/dev/null || true
for s in cloud-init-local cloud-init cloud-config cloud-final; do
  rm -f "$MNT/etc/runlevels/"{default,boot,sysinit}"/$s" 2>/dev/null || true
done

# ─ Root filesystem modes (10.45) ──────────────────────────────────────────────
# Everything above ran under install.sh's umask 027. The files lib/05 writes
# for the guest's own use are set to the modes a distribution ships, and the
# result is checked: on the first 10.44 install /etc was 0750 and /etc/passwd
# 0640, so no user but root could resolve a name ("scp: unknown user 1000").
for _f in etc/hostname etc/hosts etc/resolv.conf etc/network/interfaces; do
  [[ -f "$MNT/$_f" ]] && chmod 644 "$MNT/$_f"
done
if ! _modes=$(wasp_alpine_root_modes_ok "$MNT"); then
  msg_error "The VM's root filesystem has modes ordinary users cannot read; the VM would not work as built:
${_modes}"
fi
msg_ok "Root filesystem modes: /etc and the account files readable, as Alpine ships them"

# ─ Unmount ────────────────────────────────────────────────────────────────────
# /proc and /dev were bind-mounted much earlier (right after the root
# password block) for the combined admin-account/doas/QEMU-agent chroot —
# see the comment there for why the mounts were left in place since then
# instead of being torn down and remounted a second time.
umount "$MNT/dev"  2>/dev/null || true
umount "$MNT/proc" 2>/dev/null || true
umount "$MNT" && _MNT=""
qemu-nbd --disconnect "$NBD" && _NBD=""
msg_ok "Injection complete"

# ── Create VM ─────────────────────────────────────────────────────────────────
msg_info "Creating VM ${VMID} (${HN})…"
# ── VM Notes ─────────────────────────────────────────────────────────────────
# Proxmox renders this field as Markdown, so it is the first thing anyone sees
# on the VM summary page — the right place for what an operator needs in the
# first five minutes and would otherwise go hunting for.
#
# The login URL especially: a VM once served "/<slug>-login" while the
# operator was visiting "/<slug>", and nothing on screen said which build was
# installed. That cost hours.
#
# QUOTED heredoc plus placeholder substitution, deliberately. This document is
# full of shell syntax — backticks for Markdown code spans, ${...} in example
# commands — and an unquoted heredoc would EXECUTE every backticked command on
# the Proxmox host while building the description. The first draft of this did
# exactly that; test/check-heredoc-backticks.py flagged 27 of them. Quoting the
# delimiter makes the whole block inert, and the values are substituted
# afterwards where nothing can be interpreted.
_wasp_hive_notes() {
  # Quoted heredoc, values substituted after: the backticks are Markdown for
  # the Proxmox notes panel and must never run. Plain ASCII and short rows: the
  # panel is narrow, and showed dashes as "???".
  cat <<'NOTES' | sed \
    -e "s|@@BUILD@@|${WASP_VERSION:-unknown}|g" \
    -e "s|@@ALPINE@@|${ALPINE_VER}|g" \
    -e "s|@@DATE@@|$(date '+%Y-%m-%d')|g" \
    -e "s|@@NAME@@|${HIVE_NAME:-$HN}|g" \
    -e "s|@@VMID@@|${VMID:-vmid}|g" \
    -e "s|@@ADMIN@@|${ADMIN_USER:-hiveadmin}|g" \
    -e "s|@@IP@@|${VM_IP:-vm-ip}|g"
## WASP Hive

IronVeil Systems - WASP
One console for every WASP site

**Build** @@BUILD@@
**Alpine** @@ALPINE@@
**Installed** @@DATE@@

| Open | |
|:--|:--|
| Dashboard | [@@NAME@@](https://@@NAME@@/) |
| By address | [@@IP@@](https://@@IP@@/) |
| Help | [Manual](https://github.com/ironveilsystems1/hive/blob/main/docs/HIVE.md) |
| Releases | [What changed](https://github.com/ironveilsystems1/hive/blob/main/CHANGELOG.md) |

| Access | |
|:--|:--|
| SSH | `ssh @@ADMIN@@@@@IP@@` |
| Console | `qm terminal @@VMID@@` |

It reads what the sites send. It cannot sign in to any of them.

#### Every day

Each with `doas`:

| To | Command |
|:--|:--|
| Add a person | `hive-admin user-add <name>` |
| Add a site | `hive-admin enroll <vm> --client "<client>"` |
| Check the certificate | `hive-admin pin` |
| Restart it | `rc-service wasp-hive restart` |

Adding a site prints one line: run it on that site's VM.

| Where | |
|:--|:--|
| Settings | `/etc/wasp-hive/hive.conf` |
| Data | `/var/lib/wasp-hive` |
| First-boot log | `/var/log/wasp-hive-install.log` |

#### Your own notes

NOTES
}

_wasp_box_notes() {
  cat <<NOTES
<p align="center"><b>IronVeil Systems - WASP</b><br>${BOX_TITLE}</p>

**Build** ${WASP_VERSION:-unknown} - **Alpine** ${ALPINE_VER} - **Installed** $(date '+%Y-%m-%d')

| | |
|:--|:--|
| Its pages | https://$(if [[ "$WASP_ROLE" == gate ]]; then printf '%s/ (by this name only)' "$HIVE_NAME"; else printf '%s/' "${VM_STATIC_IP:-its-address}"; fi) |
| Name | ${HIVE_NAME} |
| SSH | ${ADMIN_USER} at ${VM_STATIC_IP:-its-address} |
| Commands | doas ${WASP_ROLE}-admin |
| First-boot log | /var/log/wasp-box-install.log |
| Help | [Manual](https://github.com/ironveilsystems1/hive/blob/main/docs/BOXES.md) |
NOTES
}

_wasp_vm_notes() {
  if [[ "${WASP_ROLE:-hive}" == hive ]]; then _wasp_hive_notes; else _wasp_box_notes; fi
}

qm create "$VMID" \
  --name        "$HN" \
  --memory      "$RAM" \
  --cores       "$CORES" \
  --sockets     1 \
  --cpu         host \
  --net0        "virtio,bridge=${BRIDGE}${VLAN}" \
  --scsihw      virtio-scsi-single \
  --ostype      l26 \
  --onboot      1 \
  --startup     "order=3,up=30" \
  --tablet      0 \
  --vga         serial0 \
  --serial0     socket \
  --boot        order=scsi0 \
  --agent       "enabled=1,fstrim_cloned_disks=1" \
  --description "$(_wasp_vm_notes)"
msg_ok "VM skeleton created"

msg_info "Importing disk to ${STORAGE}…"
qm importdisk "$VMID" "$WORK_IMG" "$STORAGE" ${DISK_FMT} 1>/dev/null
rm -f "$WORK_IMG"
msg_ok "Disk imported"

qm set "$VMID" --scsi0 "$DISK_OPTS" --boot order=scsi0 --serial0 socket 1>/dev/null
msg_ok "Disk attached"

# ── Proxmox backup job (10.45) ────────────────────────────────────────────────
# The job chosen at the questions. The VM is in the job from its first night;
# the Hive's database is in every backup from its first night.
if [[ -n "${PVE_BACKUP_JOB:-}" ]]; then
  _pvr=0; _pvo=$(wasp_pve_backup_add "$PVE_BACKUP_JOB" "$VMID") || _pvr=$?
  case "$_pvr" in
    0) msg_ok "Backup: ${_pvo}" ;;
    2) msg_warn "Backup: ${_pvo}" ;;
    *) msg_warn "Backup: ${_pvo}. Add VM ${VMID} to a job by hand: Datacenter > Backup." ;;
  esac
  unset _pvo _pvr
fi

# ── Start VM ──────────────────────────────────────────────────────────────────
qm start "$VMID"
msg_ok "VM ${VMID} started"
_DESTROY_VM=0

# ── Wait for IP ───────────────────────────────────────────────────────────────
VM_MAC=$(qm config "$VMID" 2>/dev/null \
  | grep -m1 '^net0:' \
  | grep -oP '([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}' \
  | tr '[:upper:]' '[:lower:]') || VM_MAC=""

echo ""
if [[ "$NET_MODE" == "static" ]]; then
  echo -e "  ${YW}Static IP configured — confirming the VM boots (up to 30s)…${CL}"
else
  echo -e "  ${YW}Waiting up to 2 minutes for an IP address… (Ctrl-C to skip)${CL}"
fi
echo ""

VM_IP="${VM_STATIC_IP}" ELAPSED=0 AGENT=0
WAIT_CAP=120
[[ "$NET_MODE" == "static" ]] && WAIT_CAP=30
SPIN=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏'); SI=0

set +e
while (( ELAPSED < WAIT_CAP )); do
  if (( AGENT == 0 )) && qm agent "$VMID" ping &>/dev/null 2>&1; then
    AGENT=1; printf "\r  ${GN}✔${CL}  Guest agent online (%ds)\n" "$ELAPSED"
    if [[ "$NET_MODE" == "static" ]]; then
      printf "  ${GN}✔${CL}  Using configured static IP: ${BLD}%s${CL}\n" "$VM_IP"
      break
    fi
  fi
  if (( AGENT == 1 )) && [[ "$NET_MODE" != "static" ]]; then
    VM_IP=$(qm agent "$VMID" network-get-interfaces 2>/dev/null \
      | grep -oP '"ip-address":\s*"\K[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' \
      | grep -v '^127\.' | head -1) || VM_IP=""
    [[ -n "$VM_IP" ]] && { printf "\r  ${GN}✔${CL}  IP (agent): ${BLD}%s${CL}\n" "$VM_IP"; break; }
  fi
  if [[ -n "$VM_MAC" && "$NET_MODE" != "static" ]]; then
    VM_IP=$(ip -4 neigh show 2>/dev/null \
      | awk -v m="$VM_MAC" 'tolower($5)==m{print $1;exit}') || VM_IP=""
    [[ -n "$VM_IP" ]] && { printf "\r  ${GN}✔${CL}  IP (ARP):   ${BLD}%s${CL}\n" "$VM_IP"; break; }
  fi
  printf "\r  ${SPIN[$SI]}  Booting… %ds " "$ELAPSED"
  SI=$(( (SI+1) % ${#SPIN[@]} ))
  sleep 5; ELAPSED=$(( ELAPSED+5 ))
done
set -e

# ── Summary ───────────────────────────────────────────────────────────────────
if [[ "$WASP_ROLE" != hive ]]; then
  echo ""
  echo -e "  ${GN}${BLD}${BOX_TITLE}: VM ${VMID} created${CL}"
  echo "  Resources   ${CORES} CPU · ${RAM} MB · ${DISK}"
  echo "  Address     ${VM_IP:-see the Proxmox summary}"
  echo "  The first boot installs it (3 to 5 minutes, most of it the download):"
  echo "    ssh ${ADMIN_USER}@${VM_IP:-<vm-ip>}"
  echo "    doas tail -f /var/log/wasp-box-install.log      it ends with what to do next"
  echo ""
  echo "  Its first passwords, here in this shell (in the VM's own console nothing can be pasted):"
  if [[ "$WASP_ROLE" == gate ]]; then
    echo "    qm guest exec ${VMID} -- gate-admin login"
    echo "  Then open https://${HIVE_NAME}/ by that name. By its address it forgets the sign-in."
    echo "  Your DNS, or each computer's hosts file, has to know it:   ${VM_STATIC_IP:-<vm-ip>} ${HIVE_NAME}"
  else
    echo "    qm guest exec ${VMID} -- stats-admin login hive       for the Hive"
    echo "    qm guest exec ${VMID} -- stats-admin login admin      for https://${VM_STATIC_IP:-<vm-ip>}/"
    echo "  https://${HIVE_NAME}/ says \"404 Not Found\" to people. That is right: it only counts."
  fi
  echo ""
  wasp_support_links
  echo ""
  return 0
fi

echo ""
{
  printf "${GN}${BLD}"
  echo   "  ╔══════════════════════════════════════════════════════════════╗"
  echo   "  ║        WASP Hive VM Created                                  ║"
  echo   "  ╠══════════════════════════════════════════════════════════════╣"
  printf "  ║  VM ID    :  %-47s║\n"  "$VMID"
  printf "  ║  Hostname :  %-47s║\n"  "$HN"
  printf "  ║  Resources:  %-47s║\n"  "${CORES} CPU · ${RAM} MB · ${DISK}"
  printf "  ║  IP       :  %-47s║\n"  "${VM_IP:-see the Proxmox summary}"
  printf "  ║  SSH      :  %-47s║\n"  "${ADMIN_USER} — key-only, from ${SSH_CIDR:-any}"
  echo   "  ╠══════════════════════════════════════════════════════════════╣"
  echo   "  ║  First boot installs the Hive (~2 min):                      ║"
  printf "  ║    %-58s║\n" "ssh ${ADMIN_USER}@${VM_IP:-<vm-ip>}"
  printf "  ║    %-58s║\n" "tail -f /var/log/wasp-hive-install.log"
  echo   "  ║  Then:                                                       ║"
  printf "  ║    %-58s║\n" "doas hive-admin user-add <name>"
  printf "  ║    %-58s║\n" "doas hive-admin enroll <vm> --client \"<client>\""
  printf "  ║    %-58s║\n" "https://${VM_IP:-<vm-ip>}/   (compare: doas hive-admin pin)"
  echo   "  ╚══════════════════════════════════════════════════════════════╝"
  printf "${CL}"
  echo ""
  wasp_support_links
  echo ""
  return 0
}
