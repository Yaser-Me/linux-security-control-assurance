#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root on the disposable Ubuntu lab." >&2; exit 2; }
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || { echo "Expected Ubuntu 24.04." >&2; exit 2; }
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=90 update -qq
apt-get -o DPkg::Lock::Timeout=90 install -y -qq --no-install-recommends \
    apache2 auditd ufw libpam-pwquality libpam-google-authenticator oathtool unattended-upgrades
systemctl enable --now apache2 auditd
apache2ctl configtest
