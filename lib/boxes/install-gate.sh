#!/bin/sh
# install-gate.sh: a VM with Warpgate, the one door to your sites' SSH. Run by
# install.sh on the first boot, or by hand:
#
#   doas sh lib/boxes/install-gate.sh --name gate.example.com --admin-cidr 100.64.0.0/10 \
#        --site-cidr 10.0.1.10,10.0.2.10 [--ssh-cidr L] [--unverified]
#
#   --admin-cidr  who may reach Warpgate: 443 for its pages, 2222 for SSH
#   --site-cidr   the sites it may reach, on port 22 and no other
#
# It holds a key to every site you add. Keep it off the internet, and up to date.
# Running it again keeps everything and installs this release's version.
set -eu
BOX=gate
. "$(dirname "$0")/common.sh"
. "$HERE/images.env"
box_args "$@"
box_remember
[ -n "$ADMIN_CIDR" ] && [ -n "$SITE_CIDR" ] && [ -n "$NAME" ] || bad "It needs --name, --admin-cidr and --site-cidr."
for _x in $(printf '%s' "$ADMIN_CIDR,$SITE_CIDR" | tr ',' ' '); do
  case "$_x" in */[0-7]) bad "$_x is too wide for this machine" ;; esac
done

rules() {   # the user id of the container
  box_rules "    ip saddr { $(set_of "$ADMIN_CIDR") } tcp dport { 8888, 2222 } accept" \
"    # Out: SSH to the sites, and nothing else.
    meta skuid $1 ip daddr { $(set_of "$SITE_CIDR") } tcp dport 22 accept
    meta skuid $1 reject" "    tcp dport 443 redirect to :8888"
}
[ "$RULES_ONLY" = 1 ] && { rules 999; exit 0; }
[ "$(id -u)" = 0 ] || die "Run as root (doas sh $0)."
[ -r /etc/alpine-release ] || die "This is installed on Alpine Linux."

say "Installing packages…"
apk add --no-cache openssl nftables minisign logrotate >/dev/null
box_verify
box_podman
install -d -m 0755 "$OPT"; install -d -m 0700 "$ETC"
box_keep_answers
box_image "$WARPGATE_IMAGE" "warpgate:$WARPGATE_VERSION"
rules "$(BUID)" | box_firewall

install -m 0755 "$HERE/box.initd" /etc/init.d/wasp-gate
install -m 0755 "$HERE/gate-run.sh" "$OPT/run.sh"
install -m 0644 "$HERE/images.env" "$OPT/"
install -m 0755 "$HERE/gate-admin.sh" /usr/local/bin/gate-admin
if [ ! -s "$ETC/admin-password" ]; then ( umask 077; secret_new > "$ETC/admin-password" ); fi
box_secret gate_admin "$(cat "$ETC/admin-password")"
if [ ! -e "$ETC/set-up" ]; then
  "$OPT/run.sh" setup "$NAME" || die "Warpgate did not take its settings. Run this again."
  touch "$ETC/set-up"
fi
rc-update add wasp-gate default >/dev/null
rc-service wasp-gate restart >/dev/null || die "Warpgate did not start. See: doas $OPT/run.sh logs"
say "✔ Warpgate $WARPGATE_VERSION is running."
cat <<EOF

  Next:
    1. https://$NAME/ as admin, by this name: by its address Warpgate forgets the sign-in at once.
       The name has to lead to this VM, by your DNS or your hosts file. The first password: doas gate-admin login
       Change it, add an authenticator app under your name, and only then make it required:
       Config, Authentication, MFA enforcement, Require. Before you add a site.
    2. The key a site has to accept:  doas gate-admin key
    3. The Hive, Settings, Visitors and Connect: https://$NAME, SSH port 2222.

EOF
