# common.sh: what install-stats.sh and install-gate.sh share. Read, not run.
# BOX is the name (stats, gate). POSIX sh: BusyBox runs it.
HERE=$(cd "$(dirname "$0")" && pwd)
REL=$(cd "$HERE/../.." && pwd)
OPT=/opt/wasp-$BOX
ETC=/etc/wasp-$BOX
DATA=/var/lib/wasp-$BOX
RUN=/run/wasp-$BOX
BUSER=wasp$BOX
SSH_CIDR=""; ADMIN_CIDR=""; HIVE_IP=""; PROXY_IP=""; SITE_CIDR=""; NAME=""; PUBKEY_ARG=""; UNVERIFIED=0; RULES_ONLY=0

say() { printf '  %s\n' "$*"; }
die() { printf '  %s\n' "$*" >&2; exit 1; }
bad() { printf '%s\n' "$*" >&2; exit 2; }

# IPv4 addresses or CIDRs with commas between: they go into the firewall rules.
cidrs_ok() {
  printf '%s\n' "$1" | awk -F, '{ for (i = 1; i <= NF; i++) {
    n = split($i, p, "/"); if (n > 2 || (n == 2 && (p[2] !~ /^[0-9]+$/ || p[2] > 32))) exit 1
    if (split(p[1], o, ".") != 4) exit 1
    for (j = 1; j <= 4; j++) if (o[j] !~ /^[0-9][0-9]?[0-9]?$/ || o[j] > 255) exit 1 } }'
}
set_of() { printf '%s' "$1" | sed 's/,/, /g'; }

box_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --unverified) UNVERIFIED=1; shift; continue ;;
      --rules-only) RULES_ONLY=1; shift; continue ;;   # prints the firewall rules, for the tests
      --ssh-cidr|--admin-cidr|--hive-ip|--proxy-ip|--site-cidr|--name|--pubkey) [ $# -ge 2 ] || bad "$1 needs a value" ;;
      *) bad "Unknown option: $1" ;;
    esac
    _v=$(printf '%s' "$2" | tr -d ' ')
    case "$1" in
      --name) case "$_v" in ''|-*|*[!A-Za-z0-9.-]*) bad "--name: letters, digits, dots and dashes" ;; esac; NAME=$_v ;;
      --pubkey) case "$_v" in RW*) : ;; *) bad "--pubkey: a minisign public key starts with RW" ;; esac
                case "$_v" in *[!A-Za-z0-9+/=]*) bad "--pubkey: not a minisign public key" ;; esac; PUBKEY_ARG=$_v ;;
      *) { [ -n "$_v" ] && cidrs_ok "$_v"; } || bad "$1: not a list of addresses: $2"
         case "$1" in --ssh-cidr) SSH_CIDR=$_v ;; --admin-cidr) ADMIN_CIDR=$_v ;; --hive-ip) HIVE_IP=$_v ;;
                      --proxy-ip) PROXY_IP=$_v ;; --site-cidr) SITE_CIDR=$_v ;; esac ;;
    esac
    shift 2
  done
}

# Run again without answers, as for an update: the ones from last time are kept.
box_remember() {
  if [ -r "$ETC/answers" ]; then
    for _k in SSH_CIDR ADMIN_CIDR HIVE_IP PROXY_IP SITE_CIDR NAME; do
      eval "_have=\$$_k"
      [ -n "$_have" ] && continue
      _old=$(sed -n "s/^$_k=//p" "$ETC/answers" | head -1)
      case "$_old" in *[!A-Za-z0-9.,/-]*) die "$ETC/answers: $_k is not usable" ;; esac
      eval "$_k=\$_old"
    done
  fi
}
box_keep_answers() {
  ( umask 077; for _k in SSH_CIDR ADMIN_CIDR HIVE_IP PROXY_IP SITE_CIDR NAME; do eval "printf '%s=%s\n' $_k \"\$$_k\""; done > "$ETC/answers" )
}

box_verify() {
  _key=${PUBKEY_ARG:-$(sed -n 's/^WASP_PUBKEY="\${WASP_PUBKEY:-\([^}]*\)}".*/\1/p' "$REL/install.sh" 2>/dev/null | head -1)}
  if [ -r "$REL/MANIFEST.sha256" ] && [ -r "$REL/MANIFEST.sha256.minisig" ] && [ -n "$_key" ]; then
    minisign -Vqm "$REL/MANIFEST.sha256" -P "$_key" || die "RELEASE SIGNATURE INVALID. Not installing."
    ( cd "$REL" && grep '  lib/boxes/' MANIFEST.sha256 | sha256sum -c >/dev/null 2>&1 ) || die "lib/boxes/ does not match the signed manifest. Not installing."
    for _f in "$HERE"/*; do
      grep -q "  lib/boxes/${_f##*/}\$" "$REL/MANIFEST.sha256" || die "lib/boxes/${_f##*/} is not in the signed manifest. Not installing."
    done
    say "✔ Release signature and lib/boxes/ verified."
  elif [ "$UNVERIFIED" = 1 ]; then say "WARNING: installing an UNVERIFIED build (--unverified)."
  else die "No signed manifest beside this script. Use a signed release, or --unverified for a test."; fi
}

# A user without a shell or a password owns the containers. Root inside a container
# is that user outside, or one of its spare numbers.
box_podman() {
  apk add --no-cache podman crun passt skopeo fuse-overlayfs >/dev/null
  getent group "$BUSER" >/dev/null 2>&1 || addgroup -S "$BUSER"
  getent passwd "$BUSER" >/dev/null 2>&1 || adduser -S -D -h "$DATA" -s /sbin/nologin -G "$BUSER" "$BUSER"
  for _f in /etc/subuid /etc/subgid; do
    touch "$_f"; grep -q "^$BUSER:" "$_f" || echo "$BUSER:200000:65536" >> "$_f"
  done
  install -d -m 0700 -o "$BUSER" -g "$BUSER" "$DATA"
  for _m in tun fuse overlay; do
    modprobe "$_m" 2>/dev/null || true
    grep -qx "$_m" /etc/modules 2>/dev/null || echo "$_m" >> /etc/modules
  done
  install -d /etc/containers/containers.conf.d
  printf '[containers]\nlog_size_max = 20971520\n' > /etc/containers/containers.conf.d/20-log-limits.conf
  box_runtime
}
box_runtime() {
  install -d -m 0700 -o "$BUSER" -g "$BUSER" "$RUN"
  mount --make-shared / 2>/dev/null || true
}
BUID() { id -u "$BUSER"; }

# as_box WORD...: one command as that user.
as_box() { ( cd "$DATA" && exec su -s /bin/sh "$BUSER" -c 'export HOME="$1" XDG_RUNTIME_DIR="$2"; shift 2; exec "$@"' -- sh "$DATA" "$RUN" "$@" ); }

# box_image REF NAME: root fetches it, checked against its fingerprint; the
# containers' user has no way out to the internet and gets it as a file.
box_image() {
  if as_box podman image exists "localhost/$2"; then return 0; fi
  say "Fetching $2…"
  _t=$(mktemp -d /var/tmp/box-image.XXXXXX)
  if ! skopeo copy --quiet "docker://$1" "docker-archive:$_t/i.tar:localhost/$2" >/dev/null; then
    rm -rf "${_t:?}"; die "$2 could not be fetched, or it is not the image this release names."
  fi
  chmod 0755 "$_t"; chmod 0644 "$_t/i.tar"
  as_box podman load -q -i "$_t/i.tar" >/dev/null || { rm -rf "${_t:?}"; die "$2 could not be loaded."; }
  rm -rf "${_t:?}"
}

secret_new() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
box_secret() { as_box podman secret inspect "$1" >/dev/null 2>&1 || printf '%s' "$2" | as_box podman secret create "$1" - >/dev/null; }

box_cert() {
  [ -s "$ETC/box.key" ] && return 0
  _ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  ( umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -keyout "$ETC/box.key" -out "$ETC/box.crt" \
      -subj "/CN=$NAME" -addext "subjectAltName=DNS:$NAME${_ip:+,IP:$_ip}" >/dev/null 2>&1 )
  chmod 0644 "$ETC/box.crt"
}

# box_rules IN OUT NAT: the whole firewall of the VM.
box_rules() {
  cat <<EOF
#!/usr/sbin/nft -f
# WASP $BOX. Written by install-$BOX.sh. Replaces this table only.
table inet box
delete table inet box

table inet box {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
$3
  }
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iif lo accept
    meta l4proto { icmp, ipv6-icmp } accept
    ${SSH_CIDR:+ip saddr { $(set_of "$SSH_CIDR") \} }tcp dport 22 accept
$1
  }
  chain output {
    type filter hook output priority filter; policy accept;
    ct state established,related accept
$2
  }
  chain forward { type filter hook forward priority filter; policy drop; }
}
EOF
}
box_firewall() {
  install -m 0600 /dev/null /etc/nftables.nft.new
  cat > /etc/nftables.nft.new
  nft -c -f /etc/nftables.nft.new || die "The firewall rules were not accepted. Nothing was changed."
  mv /etc/nftables.nft.new /etc/nftables.nft
  rc-update add nftables default >/dev/null 2>&1 || true
  rc-service nftables restart >/dev/null
}
