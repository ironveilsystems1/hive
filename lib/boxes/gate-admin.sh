#!/bin/sh
# gate-admin login|key|state|logs
[ "$(id -u)" = 0 ] || { echo "  Run it with doas." >&2; exit 1; }
case "${1:-}" in
  login) echo "  User      admin"; echo "  Password  $(cat /etc/wasp-gate/admin-password)"
         echo "  The first one only: change it, then this file is of no use to anybody." ;;
  key) ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
       echo "  One line for ~/.ssh/authorized_keys of the site's admin user. It works from this VM only:"; echo
       /opt/wasp-gate/run.sh key | grep '^ssh-ed25519 ' | head -1 | sed "s|^|restrict,pty,from=\"$ip\" |" ;;
  state) . /opt/wasp-gate/images.env; echo "  Warpgate $WARPGATE_VERSION: $(/opt/wasp-gate/run.sh state)" ;;
  logs) /opt/wasp-gate/run.sh logs ;;
  *) sed -n 2p "$0" | tr -d '#'; exit 2 ;;
esac
