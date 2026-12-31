#!/bin/sh
# install-stats.sh: a VM that counts visitors, with Umami. Run by install.sh on
# the first boot, or by hand:
#
#   doas sh lib/boxes/install-stats.sh --name stats.example.com --proxy-ip 10.0.0.5 \
#        --admin-cidr 10.0.9.0/24 --hive-ip 10.0.8.10 [--ssh-cidr L] [--unverified]
#
#   --name        the public name; your website proxy sends it to port 8443 here
#   --proxy-ip    that proxy. Nobody else reaches the public side
#   --admin-cidr  who may open Umami's own pages, on 443
#   --hive-ip     the Hive, which reads the numbers, on 443
#
# Running it again keeps everything and installs this release's version.
set -eu
BOX=stats
. "$(dirname "$0")/common.sh"
. "$HERE/images.env"
box_args "$@"
box_remember
NAME=${NAME:-}
[ -n "$PROXY_IP" ] && [ -n "$ADMIN_CIDR" ] && [ -n "$NAME" ] || bad "It needs --name, --proxy-ip and --admin-cidr."

rules() {   # the user id of the containers
  box_rules "    ip saddr { $(set_of "$PROXY_IP") } tcp dport 8443 accept
    ip saddr { $(set_of "$ADMIN_CIDR${HIVE_IP:+,$HIVE_IP}") } tcp dport 443 accept" \
"    # The containers answer. They open no connection of their own, to anywhere.
    meta skuid $1 reject" ""
}
[ "$RULES_ONLY" = 1 ] && { rules 999; exit 0; }
[ "$(id -u)" = 0 ] || die "Run as root (doas sh $0)."
[ -r /etc/alpine-release ] || die "This is installed on Alpine Linux."

say "Installing packages…"
apk add --no-cache python3 openssl nftables minisign nginx logrotate >/dev/null
box_verify
box_podman
install -d -m 0755 "$OPT" "$OPT/www"; install -d -m 0700 "$ETC"
box_keep_answers
box_image "$UMAMI_IMAGE" "umami:$UMAMI_VERSION"
box_image "$POSTGRES_IMAGE" "postgres:$POSTGRES_VERSION"

# The scripts visitors run: taken from the image before Umami has ever started, and
# served from here. Umami cannot change them.
_c=$(as_box podman create "localhost/umami:$UMAMI_VERSION")
for _f in script.js:/api/send recorder.js:/api/record; do
  as_box podman cp "$_c:/app/public/${_f%%:*}" "$DATA/box-script.js"
  grep -q "${_f#*:}" "$DATA/box-script.js" || die "${_f%%:*} is not what it was. Nothing was started."
  # A recorded page is JSON with thousands of fields. A web firewall in the website proxy (CrowdSec AppSec,
  # ModSecurity) refuses JSON with more than 1,000, and the recording comes without its picture. Named
  # text/plain it is still searched for attacks, but not taken apart. Umami reads it either way.
  if [ "${_f%%:*}" = recorder.js ]; then
    sed -i 's|headers:{"Content-Type":"application/json","x-umami-cache"|headers:{"Content-Type":"text/plain","x-umami-cache"|' "$DATA/box-script.js"
    grep -qF 'headers:{"Content-Type":"text/plain","x-umami-cache"' "$DATA/box-script.js" || die "recorder.js is not what it was. Nothing was started."
  fi
  install -m 0644 -o root -g root "$DATA/box-script.js" "$OPT/www/${_f%%:*}"; rm -f "$DATA/box-script.js"
done
as_box podman rm "$_c" >/dev/null

# Passwords: made here, never shown by this script.
_db=$(secret_new)
box_secret stats_db "$_db"
box_secret stats_url "postgresql://umami:$_db@127.0.0.1:5432/umami"
box_secret stats_app "$(secret_new)"
box_secret stats_2fa "$(secret_new)"
unset _db

box_cert
rules "$(BUID)" | box_firewall

install -m 0755 "$HERE/box.initd" /etc/init.d/wasp-stats
install -m 0755 "$HERE/stats-run.sh" "$OPT/run.sh"
install -m 0644 "$HERE/images.env" "$HERE/stats_admin.py" "$OPT/"
printf '#!/bin/sh\nexec /usr/bin/python3 -I /opt/wasp-stats/stats_admin.py "$@"\n' > /usr/local/bin/stats-admin
chmod 0755 /usr/local/bin/stats-admin
sed -e "s|@@PROXY@@|$(printf '%s' "$PROXY_IP" | sed 's/[^,]*/set_real_ip_from &;/g; s/,/ /g')|" "$HERE/stats-nginx.conf" > /etc/nginx/nginx.conf
install -m 0644 "$HERE/stats-stranger.conf" /etc/nginx/box-stranger.conf
nginx -t >/dev/null 2>&1 || die "nginx does not accept its settings: nginx -t"

rc-update add wasp-stats default >/dev/null
rc-update add nginx default >/dev/null
# Umami's first start makes its tables and a known password: nginx stays closed until that is replaced.
[ -e "$ETC/stats.json" ] || rc-service nginx stop >/dev/null 2>&1 || true
rc-service wasp-stats restart >/dev/null || die "The containers did not start. See: doas $OPT/run.sh logs"
/usr/local/bin/stats-admin setup || die "Umami did not take its settings. Nothing is open to the outside. Run this again."
rc-service nginx restart >/dev/null
printf '%s\n' "* * * * * /usr/local/bin/stats-admin state" "*/10 * * * * /usr/local/bin/stats-admin tidy" > /tmp/.cron.$$
crontab -l 2>/dev/null | grep -v '/usr/local/bin/stats-admin' >> /tmp/.cron.$$ || true
crontab /tmp/.cron.$$; rm -f /tmp/.cron.$$
rc-update add crond default >/dev/null 2>&1 || true
rc-service crond start >/dev/null 2>&1 || true
/usr/local/bin/stats-admin state
say "✔ Counting. Umami $UMAMI_VERSION is running."
cat <<EOF

  Next:
    1. In your website proxy: $NAME -> https, this VM's address, port 8443.
    2. The Hive, Settings, Visitors and Connect. Its address, user, password and pin:
         doas stats-admin login hive
    3. Each site:
         doas stats-admin add example.org
       and run the line it prints on that site's VM.
    Umami's own pages: https:// and this VM's inside address.   doas stats-admin login admin
    https://$NAME/ says "404 Not Found" to people. That is right: it only counts.

EOF
