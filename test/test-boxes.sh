#!/usr/bin/env bash
# test-boxes.sh: the visitor counter and the gateway (lib/boxes/), without a Proxmox
# host, a registry or an Alpine VM. What only a real VM shows is in docs/BOXES.md.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"; B="$REPO/lib/boxes"
T=$(mktemp -d /tmp/wasp-boxes.XXXXXX) || exit 1
_end() { for p in $(cat "$T"/*.pid 2>/dev/null); do kill "$p" 2>/dev/null; done; rm -rf "/tmp/wasp-boxes.${T##*.}"; }
trap _end EXIT
export no_proxy=127.0.0.1 NO_PROXY=127.0.0.1
PASS=0; FAIL=0
_p() { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
_f() { FAIL=$((FAIL+1)); printf '  [FAIL] %s\n         %s\n' "$1" "${2:-}"; }
_is() { if [ "$2" = "$3" ]; then _p "$1"; else _f "$1" "wanted $3, got $2"; fi; }
_in() { case "$2" in *"$3"*) _p "$1" ;; *) _f "$1" "missing: $3" ;; esac; }
echo ""; echo "lib/boxes/: the visitor counter and the gateway"

# ── Arguments, and what they become in the firewall ──
S="--name s.example.com --proxy-ip 10.1.1.1 --admin-cidr 10.2.0.0/24 --hive-ip 10.3.0.1 --ssh-cidr 10.2.0.0/24,10.9.9.9"
G="--name g.example.com --admin-cidr 100.64.0.0/10 --site-cidr 10.4.0.1,10.4.0.2"
s=$(sh "$B/install-stats.sh" --rules-only $S); g=$(sh "$B/install-gate.sh" --rules-only $G)
_in "stats: the public side takes the website proxy only" "$s" 'ip saddr { 10.1.1.1 } tcp dport 8443 accept'
_in "stats: Umami's pages take the admin network and the Hive" "$s" 'ip saddr { 10.2.0.0/24, 10.3.0.1 } tcp dport 443 accept'
_in "stats: the containers may open no connection" "$s" 'meta skuid 999 reject'
_is "stats: and there is no exception" "$(printf '%s\n' "$s" | grep -c 'skuid')" 1
_in "gate: only the named networks reach it" "$g" 'ip saddr { 100.64.0.0/10 } tcp dport { 8888, 2222 } accept'
_in "gate: it reaches port 22 of the sites" "$g" 'meta skuid 999 ip daddr { 10.4.0.1, 10.4.0.2 } tcp dport 22 accept'
_is "gate: then nothing else" "$(printf '%s\n' "$g" | grep skuid | tail -1 | tr -s ' ')" " meta skuid 999 reject"
if printf 'table inet p {\n}\n' > "$T/p" && nft -c -f "$T/p" 2>/dev/null; then
  for x in "$s" "$g"; do printf '%s\n' "$x" > "$T/r.nft"; nft -c -f "$T/r.nft" 2>"$T/e" && _p "nft accepts the rules" || _f "nft" "$(cat "$T/e")"; done
else echo "  [SKIP] nft cannot check rules here"; fi
while IFS='|' read -r w a; do
  sh "$B/install-$w.sh" --rules-only $a >/dev/null 2>&1; _is "$w refuses: $a" "$?" 2
done <<'X'
stats|--name s.example.com --admin-cidr 10.0.0.0/24
stats|--name s.example.com --proxy-ip 10.0.0.1;reboot --admin-cidr 10.0.0.0/24
stats|--name s$(id) --proxy-ip 10.0.0.1 --admin-cidr 10.0.0.0/24
stats|--name s.example.com --proxy-ip 10.0.0.1 --admin-cidr 10.0.0.0/33
stats|--name s.example.com --proxy-ip 10.0.0.300 --admin-cidr 10.0.0.0/24
stats|--proxy-ip
gate|--name g.example.com --admin-cidr 0.0.0.0/0 --site-cidr 10.0.0.1
gate|--name g.example.com --admin-cidr 10.0.0.0/24 --site-cidr 0.0.0.0/0
gate|--name g.example.com --admin-cidr 10.0.0.0/24
X

# ── The images, and how they run ──
_is "every image is named by its fingerprint" "$(grep '_IMAGE=' "$B/images.env" | grep -vcE '@sha256:[0-9a-f]{64}$')" 0
for r in stats gate; do
  for w in cap-drop=all security-opt=no-new-privileges read-only pull=never; do grep -q -- "--$w" "$B/$r-run.sh" || _f "$r containers: --$w" ""; done
done
! grep -qE -- '--privileged|--network host|--net=host|podman\.sock' "$B"/* && _p "locked down, no host network, no control over containers" || _f "a container has more than it needs" ""

# ── A signed release holds them (2.19) ──
if command -v minisign >/dev/null 2>&1; then
  S="$T/signed"; mkdir -p "$S"; cp -r "$REPO/lib" "$REPO/hive" "$REPO/install.sh" "$S/"; find "$S" -name __pycache__ -prune -exec rm -r {} +
  minisign -G -W -p "$T/k.pub" -s "$T/k.key" >/dev/null 2>&1; K=$(tail -1 "$T/k.pub")
  # The set the signing tool and CI take: install.sh, lib/ and hive/. Nothing else.
  (cd "$S" && { echo install.sh; find lib hive -type f | LC_ALL=C sort; } | xargs sha256sum > MANIFEST.sha256 && minisign -Sm MANIFEST.sha256 -s "$T/k.key" >/dev/null 2>&1 </dev/null)
  # As lib/06 stages it on the disk: without hive/ and without the rest of lib/.
  G="$T/staged"; mkdir -p "$G/lib"; cp -r "$S/lib/boxes" "$G/lib/"; cp "$S/install.sh" "$S"/MANIFEST.sha256* "$G/"
  v() { sh -c 'die() { echo "DIE $*"; exit 1; }; say() { echo "$*"; }; HERE=$1/lib/boxes; REL=$1; PUBKEY_ARG=$2; UNVERIFIED=0
      eval "$(sed -n "/^box_verify() {/,/^}/p" "$1/lib/boxes/common.sh")"; box_verify' _ "$G" "$1" 2>&1; }
  case "$(v "$K")" in *"verified."*) _p "a release signed over lib/ and hive/ installs the boxes" ;; *) _f "signed boxes" "$(v "$K")" ;; esac
  echo "#" >> "$G/lib/boxes/images.env"
  case "$(v "$K")" in DIE*match*) _p "a changed file is refused" ;; *) _f "changed file" "$(v "$K")" ;; esac
fi

# ── The recorder, relabelled (2.21): the installer's own two lines, on a stand-in ──
printf '%s' 'x,method:"POST",body:n,headers:{"Content-Type":"application/json","x-umami-cache":s},y' > "$T/rec.js"
_l=$(grep -F "sed -i 's|headers:" "$B/install-stats.sh"); DATA="$T/recd"; mkdir -p "$DATA"; cp "$T/rec.js" "$DATA/box-script.js"; eval "$_l"
_is "a recorded page is sent as text/plain, past a firewall's limit of JSON fields" "$(grep -cF '"Content-Type":"text/plain","x-umami-cache"' "$DATA/box-script.js")" 1

# ── What people are told (2.20) ──
_is "the installer names Warpgate by its name, not by the VM" "$(grep -c 'https://THIS-VM' "$B/install-gate.sh")" 0
for w in 'qm guest exec' 'etc/hosts' 'website proxy' 'by its IP address'; do grep -q -- "$w" "$REPO/docs/BOXES.md" || _f "the manual: $w" ""; done
for w in 'etc/hosts' 'never by its IP address' 'Unbound DNS' 'gate-admin login'; do grep -q -- "$w" "$REPO/hive/static/visitors.js" || _f "the Hive says: $w" ""; done
_p "the Hive and the manual say what to do when Warpgate does not open"

# ── What install.sh leaves on the disk ──
for r in stats gate; do
  M="$T/mnt-$r"; mkdir -p "$M"
  o=$(bash -c 'set -e; msg_ok(){ :; }; msg_warn(){ echo "WARN $*"; }; msg_error(){ echo "ERR $*"; exit 1; }; MNT=$1 REPO_DIR=$2 WASP_ROLE=$3 HIVE_NAME=x.example.com
      SSH_CIDR="10.2.0.0/24, 10.9.9.9" HIVE_DASHBOARD_CIDR=10.2.0.0/24 WASP_PUBKEY=RWx+/=
      if [ $3 = stats ]; then BOX_WEBSITE_DOOR=10.1.1.1; BOX_HIVE_IP=10.3.0.1; else BOX_SITE_CIDR=10.4.0.1; fi
      . "$2/lib/03-dynamic-configs.sh"; printf "%s\n" "$NFT_CONF" > "$1/n"; . "$2/lib/06-vars-and-payload-inject.sh"; echo done' _ "$M" "$REPO" "$r" 2>&1)
  L="$M/etc/local.d/01-wasp-box.start"
  { printf '%s' "$o" | grep -q '^done$' && sh -n "$L" && [ -r "$M/root/wasp-box-release/lib/boxes/common.sh" ]; } && _p "$r: staged for the first boot" || _f "$r: staging" "$o"
  _is "$r: before its installer nothing but SSH is open" "$(grep -c dport "$M/n")" 1
  a=$(sed -n "s|^if sh /root/wasp-box-release/lib/boxes/install-$r.sh \(.*\) >> /var/log.*|\1|p" "$L")
  eval "sh '$B/install-$r.sh' --rules-only $a" > "$T/r" 2>&1 && _p "$r: the answers arrive whole" || _f "$r: answers" "$(cat "$T/r")"
done

# ── The two doors, with nginx itself and a stand-in for Umami ──
if command -v nginx >/dev/null && command -v openssl >/dev/null && command -v curl >/dev/null; then
  mkdir -p "$T/etc" "$T/opt/www"; echo 'NAME=s.example.com' > "$T/etc/answers"; echo 'x="/api/send"' > "$T/opt/www/script.js"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout "$T/etc/box.key" -out "$T/etc/box.crt" -subj /CN=x >/dev/null 2>&1
  python3 "$REPO/test/fake_umami.py" 23000 "$T/seen" & echo $! > "$T/f.pid"
  sed 's|127.0.0.1:3000|127.0.0.1:23000|' "$B/stats-stranger.conf" > "$T/stranger.conf"; echo 'y="/api/record"' > "$T/opt/www/recorder.js"
  sed -e "s|/etc/nginx/box-stranger.conf|$T/stranger.conf|" -e 's|@@PROXY@@|set_real_ip_from 127.0.0.1;|; /^user nginx/d' -e "s|/etc/wasp-stats|$T/etc|; s|/opt/wasp-stats|$T/opt|; s|/var/log/nginx/error.log|$T/err.log|" \
      -e 's|listen 443|listen 23443|; s|listen 8443|listen 28444|; s|127.0.0.1:3000|127.0.0.1:23000|' "$B/stats-nginx.conf" > "$T/n.conf"
  chmod -R a+rX "$T"
  nginx -c "$T/n.conf" -g "pid $T/n.pid;" 2>"$T/e" && _p "nginx accepts the settings" || _f "nginx" "$(cat "$T/e")"
  sleep 1
  P=https://127.0.0.1:28444
  c() { curl -sk --path-as-is -o /dev/null -w '%{http_code}' "$@"; }
  _is "visitors get the script" "$(c $P/script.js)" 200
  for u in / /login /api/websites /api/auth/login /api/send/x /api/send/../websites /api/send%2f../websites //api/websites /box-state.json /api/heartbeat; do _is "visitors do not get $u" "$(c "$P$u")" 404; done
  _is "a report comes through" "$(c -X POST -H 'X-Forwarded-For: 192.0.2.6, 203.0.113.7' -H 'CF-Connecting-IP: 192.0.2.5' -H 'X-Box-Client: 192.0.2.4' -H 'Cookie: a=b' -H 'Authorization: Bearer x' -d '{}' $P/api/send)" 200
  _is "...with the real address, and no header a stranger made up" "$(sed -n '$p' "$T/seen")" "203.0.113.7 none"
  _is "reading the reporting address is refused" "$(c $P/api/send)" 403
  _is "a large report is refused" "$(head -c 40000 /dev/zero | c -X POST --data-binary @- $P/api/send)" 413
  W=00000000-0000-4000-8000-000000000001
  _is "replay: the recorder is served, its settings are asked, a recording comes through" "$(c $P/recorder.js) $(c $P/api/websites/$W/recorder) $(c -X POST -H 'Cookie: a=b' -d '{}' $P/api/record)" "200 200 200"
  _is "replay: nothing else of a website is open" "$(c $P/api/websites/$W) $(c $P/api/websites/$W/replays) $(c -X POST -d '{}' $P/api/websites/$W/recorder) $(c "$P/api/websites/$W/recorder/x") $(c $P/api/websites/$W/recorder/../replays)" "404 404 403 404 404"
  touch "$T/opt/www/.full"; _is "replay: a full disk takes no more recordings, and still counts" "$(c -X POST -d '{}' $P/api/record) $(c $P/script.js)" "503 200"; rm -f "$T/opt/www/.full"
  n=$(for i in $(seq 1 90); do c -X POST -d '{}' $P/api/send; echo; done | grep -c 429); [ "$n" -gt 10 ] && _p "a flood from one address is cut off" || _f "flood" "$n of 90 refused"
  # ── stats-admin, against the same stand-in ──
  sa() { WASP_STATS_ETC="$T/etc" WASP_STATS_OPT="$T/opt" WASP_STATS_PORT=23000 python3 -I "$B/stats_admin.py" "$@" 2>&1; }
  if [ "$(id -u)" = 0 ]; then
    o=$(sa setup) && _p "stats-admin sets Umami up" || _f "setup" "$o"
    _is "the known first password is gone" "$(curl -s -o /dev/null -w '%{http_code}' -d '{"username":"admin","password":"umami"}' http://127.0.0.1:23000/api/auth/login)" 401
    _is "its file is root's alone" "$(stat -c %a "$T/etc/stats.json")" 600
    o=$(sa setup) && _p "a second time changes nothing" || _f "setup again" "$o"
    o=$(sa add https://www.Example.org/); _in "a site gets its line" "$o" 'wasp-site.sh analytics umami https://s.example.com/script.js w-1'
    o=$(sa add example.org); _in "asked twice it is the same site" "$o" 'w-1'
    sa replay example.org strict >/dev/null; sa replay example.com on >/dev/null; r1=$?; sa replay example.org maybe >/dev/null; r2=$?
    _is "replay is switched for a known site, and only with a known word" "$r1 $r2 $(curl -s http://127.0.0.1:23000/replay)" '1 1 {"on": true, "mask": "strict"}'
    sa add 'a b;c' >/dev/null; _is "a domain that is none is refused" "$?" 1
    o=$(sa add example.net)$(sa list); n=0
    for w in $(python3 -c "import json;d=json.load(open('$T/etc/stats.json'));print(d['box'],d['hive'],d['admin'])"); do case "$o" in *"$w"*) n=1 ;; esac; done
    _is "no password is printed unless asked" "$n" 0
    curl -s -X POST http://127.0.0.1:23000/reset >/dev/null; sa setup >/dev/null; _is "a database that is new again is noticed" "$?" 1
  fi
else echo "  [SKIP] nginx, openssl or curl is not here"; fi

echo ""; printf '  passed %d   failed %d\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
