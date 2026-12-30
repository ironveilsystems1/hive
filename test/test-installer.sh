#!/usr/bin/env bash
# =============================================================================
# test-installer.sh — the WASP Hive installer, the host-side parts
# =============================================================================
#
# install.sh builds a WASP Hive VM. A real run
# needs a Proxmox host; this exercises what can be exercised without one:
#   - lib/03 writes the Hive's ruleset (not WordPress's), and nft accepts it
#   - lib/06 stages hive/, install.sh and the manifest, writes no WordPress
#     payload, and writes a first-boot launcher that parses and passes the
#     operator's answers through, quoted
#   - an unsigned release is installed --unverified, said out loud; a signed
#     one is not
#   - install-hive.sh refuses a malformed address list before it touches
#     anything
#   - the Proxmox notes for a Hive carry no executable backticks
# lib/01's prompts for the role are syntax-checked only (they need a Proxmox
# host to run).
# =============================================================================
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
_p() { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
_f() { FAIL=$((FAIL+1)); printf '  [FAIL] %s\n         %s\n' "$1" "${2:-}"; }
echo ""
echo "install.sh: the WASP Hive installer"

bash -n "$REPO/lib/01-interactive-setup.sh" && _p "lib/01 (the Hive's prompts) parses" || _f "lib/01 syntax" ""

# ── lib/03 ──
_nft=$(bash -c 'msg_ok(){ :; }; WASP_ROLE=hive SSH_CIDR="10.20.0.0/24, 10.30.0.5" HIVE_DASHBOARD_CIDR="10.20.0.0/24" HIVE_INGEST_CIDR="10.40.0.0/16";
                f(){ . "$1/lib/03-dynamic-configs.sh"; echo "after-return"; }; f "$1"; printf "%s\n" "$NFT_CONF"' _ "$REPO")
printf '%s\n' "$_nft" | grep -q 'table inet hive' && ! printf '%s\n' "$_nft" | grep -q 'wp-front' \
  && _p "lib/03 builds the Hive ruleset, and none of the WordPress one" || _f "lib/03 ruleset" "$(printf '%s' "$_nft" | head -5)"
printf '%s\n' "$_nft" | grep -q 'ip saddr { 10.20.0.0/24, 10.40.0.0/16 } tcp dport 8443 accept' \
  && _p "the service port is limited to the dashboard and WASP VM networks" || _f "service rule" "$(printf '%s' "$_nft" | grep 8443)"
printf '%s\n' "$_nft" | grep -q 'tcp dport 443 redirect to :8443' && _p "443 is redirected to the unprivileged service" || _f "redirect" ""
_nft_usable() {   # nft is installed AND may check a ruleset here (needs CAP_NET_ADMIN)
  command -v nft >/dev/null 2>&1 || return 1
  _pf=$(mktemp); printf 'table inet wasp_probe {\n}\n' > "$_pf"
  nft -c -f "$_pf" >/dev/null 2>&1; _pr=$?; rm -f "$_pf"; return "$_pr"
}
if command -v nft >/dev/null 2>&1 && ! _nft_usable; then
  _f "nft is installed but cannot check rulesets here (it needs CAP_NET_ADMIN): the ruleset was not checked" ""
elif command -v nft >/dev/null 2>&1; then
  printf '%s\n' "$_nft" | sed '/^after-return$/d' > "$T/hive.nft"
  nft -c -f "$T/hive.nft" 2>"$T/nft.err" && _p "nft accepts the ruleset" || _f "nft -c" "$(cat "$T/nft.err")"
fi

# ── lib/06 ──
_stage() {   # _stage <with-minisig 0|1>
  rm -rf "$T/mnt" "$T/repo"; mkdir -p "$T/mnt" "$T/repo"
  cp -a "$REPO/hive" "$REPO/install.sh" "$T/repo/"
  printf 'x  hive/hive_server.py\n' > "$T/repo/MANIFEST.sha256"
  [ "$1" = 1 ] && : > "$T/repo/MANIFEST.sha256.minisig"
  bash -c 'msg_ok(){ :; }; msg_warn(){ echo "WARN: $*"; }; msg_error(){ echo "ERR: $*"; exit 1; }
           MNT="$1" REPO_DIR="$2" WASP_ROLE=hive HN=wasp-hive HIVE_NAME="hive.mgmt.lan" SSH_CIDR="10.20.0.0/24"
           HIVE_DASHBOARD_CIDR="10.20.0.0/24" HIVE_INGEST_CIDR="10.40.0.0/16,10.41.0.0/16" WASP_PUBKEY="RWSexampleKey123+/="
           R="$3"; f(){ . "$R/lib/06-vars-and-payload-inject.sh"; echo "after-return"; }; f' _ "$T/mnt" "$T/repo" "$REPO" 2>&1
}
_o=$(_stage 1)
L="$T/mnt/etc/local.d/01-wasp-hive.start"
{ [ -r "$T/mnt/root/wasp-hive-release/hive/install-hive.sh" ] && [ -r "$T/mnt/root/wasp-hive-release/install.sh" ] \
  && [ -r "$T/mnt/root/wasp-hive-release/MANIFEST.sha256.minisig" ]; } \
  && _p "hive/, install.sh and the signed manifest are staged for verification on the VM" || _f "staging" "$_o"
[ ! -e "$T/mnt/etc/wp-install/vars.sh" ] && [ ! -d "$T/mnt/etc/wp-install/payload" ] \
  && _p "no WordPress payload or vars.sh is written for a Hive" || _f "WordPress payload staged" "$(ls "$T/mnt/etc/wp-install" 2>&1)"
printf '%s' "$_o" | grep -q '^after-return$' && _p "lib/06 returns cleanly after staging" || _f "lib/06 return" "$_o"
sh -n "$L" 2>/dev/null && _p "the first-boot launcher parses" || _f "launcher syntax" "$(cat "$L")"
# Run the launcher's install-hive.sh line with a stand-in that prints its arguments.
mkdir -p "$T/fake/hive"; printf '#!/bin/sh\nfor a in "$@"; do printf "[%%s]" "$a"; done\n' > "$T/fake/hive/install-hive.sh"
_args=$(sed -n 's|^if sh /root/wasp-hive-release/hive/install-hive.sh \(.*\) >> /var/log.*|\1|p' "$L")
_got=$(eval "sh $T/fake/hive/install-hive.sh $_args")
[ "$_got" = "[--name][hive.mgmt.lan][--ssh-cidr][10.20.0.0/24][--dashboard-cidr][10.20.0.0/24][--ingest-cidr][10.40.0.0/16,10.41.0.0/16][--pubkey][RWSexampleKey123+/=]" ] \
  && _p "the operator's answers reach install-hive.sh intact, and a signed release is not --unverified" || _f "launcher args" "$_got"
grep -q 'rm -f /etc/local.d/01-wasp-hive.start' "$L" && grep -q '/var/lib/wasp-hive/.installed' "$L" \
  && _p "the launcher removes itself only after a successful install" || _f "launcher self-removal" ""
_o=$(_stage 0)
grep -q -- '--unverified' "$L" && printf '%s' "$_o" | grep -q 'UNVERIFIED' \
  && _p "an unsigned release is installed --unverified, and the operator is told" || _f "unsigned" "$_o"

# ── install-hive.sh argument checks (before it touches anything) ──
for _bad in "--ingest-cidr 10.0.0.0/8;reboot" "--ssh-cidr 10.0.0.0/8,,10.1.0.0/16" "--dashboard-cidr fe80::/10" "--name a_b" "--pubkey RW\$(x)"; do
  _o=$(sh "$REPO/hive/install-hive.sh" $_bad 2>&1); _rc=$?
  [ "$_rc" = 2 ] && _p "install-hive.sh refuses: ${_bad}" || _f "accepted: ${_bad}" "rc=$_rc $_o"
done

# ── the signature and the files, with Alpine's own tools (2.3) ──
# 2.0 to 2.2 refused every signed release on Alpine: BusyBox's sha256sum has no
# --quiet. It was only ever run for real unsigned, which skips this part.
BBX="${BUSYBOX:-$(command -v busybox 2>/dev/null || true)}"
if [ -n "$BBX" ] && command -v minisign >/dev/null; then
  mkdir -p "$T/v/hive" "$T/vb"; for a in sh sha256sum grep sed head; do ln -sf "$BBX" "$T/vb/$a"; done; ln -sf "$(command -v minisign)" "$T/vb/minisign"
  minisign -G -W -f -p "$T/v.pub" -s "$T/v.key" >/dev/null 2>&1
  echo server > "$T/v/hive/hive_server.py"; ( cd "$T/v" && sha256sum hive/hive_server.py > MANIFEST.sha256 && minisign -Sm MANIFEST.sha256 -s "$T/v.key" >/dev/null 2>&1 )
  { echo 'say() { echo "$*"; }; UNVERIFIED=0'; sed -n '/^if \[ -r "\$REL\/MANIFEST.sha256" \]/,/^fi$/p' "$REPO/hive/install-hive.sh"; } > "$T/verify.sh"
  _vf() { env PATH="$T/vb" REL="$T/v" PUBKEY="$(sed -n 2p "$T/v.pub")" "$BBX" sh "$T/verify.sh" 2>&1; }
  _o=$(_vf) && printf '%s' "$_o" | grep -q 'verified' && _p "a signed release is accepted with BusyBox's tools" || _f "signed release on Alpine" "$_o"
  echo changed > "$T/v/hive/hive_server.py"; _o=$(_vf) && _f "a changed file was installed" "$_o" || _p "...and one with a changed file is refused"
else echo "  [SKIP] BusyBox or minisign is not here"; fi

# ── the files it installs are enough to start (2.15) ──
# 2.13 and 2.14 left lookup.py out: every test ran the server from hive/, where
# it is. This runs the installer's own copy lines, then loads the server from
# where they put it, and from nowhere else.
mkdir -p "$T/opt/static"
{ echo "HERE='$REPO/hive'; OPT='$T/opt'"; grep -E '^install -m 0644 "\$HERE' "$REPO/hive/install-hive.sh"; } > "$T/copy.sh"
if sh "$T/copy.sh" && _o=$(cd / && python3 -B -c "import sys; sys.path.insert(0, '$T/opt'); import hive_server, hive_admin; print(hive_server.__file__)" 2>&1) \
   && [ "$_o" = "$T/opt/hive_server.py" ]; then
  _p "what install-hive.sh copies is enough for the service to start"
else _f "the installed files do not start" "$_o"; fi
[ "$(cd "$REPO/hive/static" && ls | wc -l)" = "$(ls "$T/opt/static" | wc -l)" ] \
  && _p "every page file is copied" || _f "static files left out" ""

# ── lib/07 notes ──
_n=$(bash -c 'WASP_ROLE=hive HN=wasp-hive HIVE_NAME=hive.mgmt.lan ADMIN_USER=hiveadmin VM_IP=192.0.2.7 ALPINE_VER=3.22 WASP_VERSION=10.13
              eval "$(sed -n "/^_wasp_hive_notes() {/,/^}/p; /^_wasp_vm_notes() {/,/^}/p" "$1/lib/07-vm-create-and-start.sh")"; _wasp_vm_notes' _ "$REPO" 2>&1)
printf '%s' "$_n" | grep -q '`ssh hiveadmin@192.0.2.7`' && printf '%s' "$_n" | grep -q '^## WASP Hive$' && ! printf '%s' "$_n" | grep -q '@@' && ! printf '%s' "$_n" | LC_ALL=C grep -q '[^ -~]' \
  && _p "the Proxmox notes describe the Hive, with commands shown and not run" || _f "notes" "$_n"

# ── moved here from WASP's test-firewall-reload.sh (10.42 finding) ──
grep -qx 'flush ruleset' "$REPO/hive/install-hive.sh" \
  && _f "install-hive.sh still writes 'flush ruleset'" "" || _p "install-hive.sh writes no 'flush ruleset' (a reload keeps other tables)"
grep -qx 'flush ruleset' <<< "$_nft" && _f "lib/03 writes 'flush ruleset'" "" || _p "lib/03's ruleset has no 'flush ruleset'"

# ── install.sh runs only from an unpacked release ──
mkdir -p "$T/alone"; cp "$REPO/install.sh" "$T/alone/"
_o=$(bash "$T/alone/install.sh" 2>&1); _rc=$?
[ "$_rc" = 1 ] && printf '%s' "$_o" | grep -q 'run install.sh from the unpacked WASP-Hive release' \
  && _p "install.sh alone (no lib/, hive/ beside it) stops and says why; nothing is fetched" || _f "standalone" "rc=$_rc $_o"
grep -q "''|hive|stats|gate) WASP_ROLE" "$REPO/install.sh" && _p "install.sh builds a Hive or one of the two boxes, and nothing else" || _f "role" ""

# 2.6: an "every VM" backup job copies the Hive whatever was answered.
_tab=$(printf '\t'); _jobs="all-1${_tab}1${_tab}02:00${_tab}pbs${_tab}1${_tab}${_tab}200${_tab}${_tab}"
_o=$(. "$REPO/lib/proxmox-backup.sh"; msg_warn() { echo "$*"; }; _PVJ="$_jobs"; for VMID in 106 200; do
  eval "$(sed -n "/^ *''|n|N|no|none)\$/,/unset _cov ;;/p" "$REPO/lib/01-interactive-setup.sh" | sed '1s/.*//;$s/ ;;$//')"; echo "$VMID=${PVE_BACKUP_COVERED:-none}"; done)
printf '%s' "$_o" | grep -q '^106=all-1 (it copies every VM)$' && printf '%s' "$_o" | grep -q '^200=none$' \
  && _p "answering n beside an every-VM backup job: it says the Hive is copied, unless that job excludes it" || _f "every-VM job" "$_o"

echo ""
printf '  passed %d   failed %d\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
