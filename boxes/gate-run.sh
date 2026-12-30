#!/bin/sh
# run.sh setup NAME|start|stop|logs|state|key: Warpgate, one container without root.
set -eu
O=/opt/wasp-gate D=/var/lib/wasp-gate R=/run/wasp-gate U=waspgate
. "$O/images.env"
as_box() { ( cd "$D" && exec su -s /bin/sh "$U" -c 'export HOME="$1" XDG_RUNTIME_DIR="$2"; shift 2; exec "$@"' -- sh "$D" "$R" "$@" ); }
LOCK="--cgroups=disabled --cap-drop=all --security-opt=no-new-privileges --read-only --tmpfs /tmp --pull=never --log-driver=k8s-file"
IMG="localhost/warpgate:$WARPGATE_VERSION"
# One Warpgate, not a cluster: it has no neighbours to give its address to.
LOCK="$LOCK -e WARPGATE_PEER_ADDRESS=127.0.0.1:8888"
runtime() { install -d -m 0700 -o "$U" -g "$U" "$R"; mount --make-shared / 2>/dev/null || true; }

case "${1:-}" in
  setup)
    runtime
    # Only before the first start: install-gate.sh does not call this again once it has
    # succeeded. What an interrupted attempt left is half a setup, without a certificate.
    [ ! -e /etc/wasp-gate/set-up ] || { echo "It is set up already." >&2; exit 1; }
    as_box podman volume rm -f gate-data >/dev/null 2>&1 || true
    # shellcheck disable=SC2086
    as_box podman run --rm $LOCK --network none -v gate-data:/data --secret gate_admin,type=env,target=WARPGATE_ADMIN_PASSWORD "$IMG" \
      unattended-setup --data-path /data --http-port 8888 --ssh-port 2222 --record-sessions --external-host "$2" --listen-address 0.0.0.0 >/dev/null ;;
  start)
    runtime
    as_box podman rm -f -i -t 20 warpgate >/dev/null
    # shellcheck disable=SC2086
    as_box podman run -d --name warpgate $LOCK --network pasta -p 8888:8888 -p 2222:2222 -v gate-data:/data "$IMG" >/dev/null
    i=0
    until as_box podman exec warpgate /usr/local/bin/warpgate healthcheck >/dev/null 2>&1; do
      i=$((i + 1)); [ "$i" -lt 60 ] || { echo "Warpgate does not answer." >&2; exit 1; }; sleep 1
    done ;;
  stop) as_box podman stop -i -t 20 warpgate >/dev/null || true ;;
  logs) as_box podman logs --tail 80 warpgate 2>&1 || true ;;
  state) as_box podman ps -a --filter name=warpgate --format '{{.Status}}' ;;
  key) as_box podman exec warpgate /usr/local/bin/warpgate client-keys ;;
  *) echo "start, stop, logs, state or key" >&2; exit 2 ;;
esac
