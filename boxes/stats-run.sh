#!/bin/sh
# run.sh start|stop|logs|state|sql "...": Umami and its database, two containers without root.
set -eu
BOX=stats
O=/opt/wasp-stats D=/var/lib/wasp-stats R=/run/wasp-stats U=waspstats
. "$O/images.env"
as_box() { ( cd "$D" && exec su -s /bin/sh "$U" -c 'export HOME="$1" XDG_RUNTIME_DIR="$2"; shift 2; exec "$@"' -- sh "$D" "$R" "$@" ); }
# No powers, no new ones, nothing writable but what it needs.
LOCK="--cgroups=disabled --cap-drop=all --security-opt=no-new-privileges --read-only --pull=never --log-driver=k8s-file"

case "${1:-}" in
  start)
    install -d -m 0700 -o "$U" -g "$U" "$R"
    mount --make-shared / 2>/dev/null || true
    # Made anew each time: a new version is only a new start.
    # One after the other: the database goes only when nothing uses its network.
    as_box podman rm -f -i -t 20 umami >/dev/null
    as_box podman rm -f -i -t 20 --depend umami-db >/dev/null
    # shellcheck disable=SC2086
    as_box podman run -d --name umami-db $LOCK --network pasta -p 127.0.0.1:3000:3000 --user 70:70 \
      --shm-size 128m --tmpfs /tmp --tmpfs /run/postgresql -v umami-db:/var/lib/postgresql \
      --secret stats_db,uid=70,mode=0400 -e POSTGRES_USER=umami -e POSTGRES_DB=umami -e POSTGRES_PASSWORD_FILE=/run/secrets/stats_db \
      "localhost/postgres:$POSTGRES_VERSION" -c listen_addresses=127.0.0.1 >/dev/null
    i=0
    until as_box podman exec umami-db pg_isready -q -h 127.0.0.1 -U umami -d umami; do
      i=$((i + 1)); [ "$i" -lt 90 ] || { echo "The database does not answer." >&2; exit 1; }; sleep 1
    done
    # shellcheck disable=SC2086
    as_box podman run -d --name umami $LOCK --network container:umami-db --init --tmpfs /tmp --tmpfs /app/.next/cache \
      --secret stats_url,type=env,target=DATABASE_URL --secret stats_app,type=env,target=APP_SECRET \
      --secret stats_2fa,type=env,target=TWO_FACTOR_ENCRYPTION_KEY \
      -e DISABLE_TELEMETRY=1 -e DISABLE_UPDATES=1 -e SKIP_LOCATION_HEADERS=1 -e CLIENT_IP_HEADER=x-box-client \
      -e "FAVICON_URL=https://{{domain}}/favicon.ico" \
      -e NODE_OPTIONS=--max-old-space-size=640 "localhost/umami:$UMAMI_VERSION" >/dev/null
    i=0
    until wget -qO- -T 3 http://127.0.0.1:3000/api/heartbeat >/dev/null 2>&1; do
      i=$((i + 1)); [ "$i" -lt 120 ] || { echo "Umami does not answer." >&2; exit 1; }; sleep 1
    done ;;
  stop) for c in umami umami-db; do as_box podman stop -i -t 20 "$c" >/dev/null || true; done ;;
  logs) for c in umami-db umami; do echo "== $c"; as_box podman logs --tail 60 "$c" 2>&1 || true; done ;;
  state) as_box podman ps -a --format json ;;
  sql) as_box podman exec umami-db psql -v ON_ERROR_STOP=1 -qAt -h /run/postgresql -U umami -d umami -c "$2" ;;
  *) echo "start, stop, logs or state" >&2; exit 2 ;;
esac
