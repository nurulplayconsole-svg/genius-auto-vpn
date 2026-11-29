#!/bin/bash
# R81 independent recovery CANDIDATE; NOT live-qualified.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 ]] || { echo ROOT_REQUIRED; exit 1; }
[[ $# == 1 && ( $1 == --plan || $1 == --apply || $1 == --coexist-plan || $1 == --coexist-apply || $1 == --coexist-auto ) ]] || { echo 'Usage: bootstrap.sh --plan|--apply|--coexist-plan|--coexist-apply|--coexist-auto'; exit 1; }
grep -qx 'ID=ubuntu' /etc/os-release && grep -qx 'VERSION_ID="24.04"' /etc/os-release || { echo UBUNTU_24_04_REQUIRED; exit 1; }
[[ -d /run/systemd/system ]] || { echo SYSTEMD_REQUIRED; exit 1; }
if [[ $1 == --coexist-* ]]; then
  for t in git python3 ip ss; do command -v "$t" >/dev/null || { echo COEXIST_DEPENDENCIES_REQUIRED; exit 1; }; done
else
[[ -t 0 && -t 2 ]] || { echo INTERACTIVE_TERMINAL_REQUIRED; exit 1; }
for p in /opt/genius-auto-vpn-r8 /opt/genius-auto-vpn-r5-admin /opt/genius-l2tp-r70 /opt/genius-r81-recovery /etc/genius-r81 /var/lib/genius-auto-vpn-r18 /var/lib/genius-l2tp-r70; do
  [[ ! -e "$p" && ! -L "$p" ]] || { echo EXISTING_DEPLOYMENT_REFUSED; exit 1; }
done
[[ $(cat /proc/sys/net/ipv4/ip_forward) == 0 ]] || { echo EXISTING_FORWARDING_REFUSED; exit 1; }
if [[ $1 == --apply ]]; then
  echo 'Candidate: first install on a disposable/test VPS only. Existing routers and source must be fenced before production cutover.'
  read -r -p 'Type TEST VPS to acknowledge unqualified target installation: ' answer
  [[ $answer == 'TEST VPS' ]] || exit 1
fi
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
apt-get update
apt-get install -y --no-install-recommends git gh python3-cryptography ca-certificates curl openssh-client
fi
W=$(mktemp -d /run/genius-r81-bootstrap.XXXXXXXX)
trap 'rm -rf -- "$W"' EXIT
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=https
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_CONFIG_COUNT GIT_SSH_COMMAND GIT_ASKPASS SSH_ASKPASS
git -C "$W" init -q
git -C "$W" -c core.hooksPath=/dev/null fetch --depth=1 https://github.com/nurulplayconsole-svg/genius-auto-vpn.git 13a94fb59da94dcb50835a4b44c0cb62a5bfad1d
[[ $(git -C "$W" rev-parse FETCH_HEAD) == 13a94fb59da94dcb50835a4b44c0cb62a5bfad1d ]] || { echo RELEASE_PIN_MISMATCH; exit 1; }
git -C "$W" -c core.hooksPath=/dev/null checkout -q --detach FETCH_HEAD
cd "$W"
execmode=$1
if [[ $execmode == --coexist-* ]]; then
  /usr/bin/python3 -B coexist81.py "$execmode"
else
  /usr/bin/python3 -B target_install.py "$execmode"
fi
