#!/bin/bash
set -Eeuo pipefail
umask 077
BASE=/opt/genius-auto-vpn-r8
IF=g-auto-v7
TABLE=genius_auto_vpn_r8
MARK=/run/genius-auto-vpn-r8/owned
case "${1:-}" in
 start)
  test ! -e "$MARK"
  if ip link show "$IF" >/dev/null 2>&1; then echo INTERFACE_CONFLICT; exit 1; fi
  if nft list table inet "$TABLE" >/dev/null 2>&1; then echo NFT_CONFLICT; exit 1; fi
  if ss -H -lun 'sport = :51826' | grep -q .; then echo PORT_CONFLICT; exit 1; fi
  ip -j -4 route show table all | python3 "$BASE/preflight.py"
  own_table=0; own_link=0
  cleanup() { set +e; if ((own_link)); then ip link del "$IF"; fi; if ((own_table)); then nft delete table inet "$TABLE"; fi; rm -f "$MARK"; }
  trap cleanup ERR
  nft -f "$BASE/guard.nft"
  own_table=1
  ip link add "$IF" type wireguard
  own_link=1
  wg set "$IF" listen-port 51826 private-key "$BASE/server.key"
  ip address add 10.253.246.1/32 dev "$IF"
  ip link set dev "$IF" mtu 1420 up
  [[ $(wg show "$IF" listen-port) == 51826 ]]
  [[ -z $(wg show "$IF" peers) ]]
  python3 "$BASE/boot_restore.py"
  touch "$MARK"
  trap - ERR
  ;;
 stop)
  test -f "$MARK" || exit 0
  if ip link show "$IF" >/dev/null 2>&1; then ip link del "$IF"; fi
  if nft list table inet "$TABLE" >/dev/null 2>&1; then nft delete table inet "$TABLE"; fi
  rm -f "$MARK"
  ;;
 *) exit 2;;
esac
