#!/usr/bin/env bash
set -euo pipefail
[[ $EUID == 0 && $# == 1 ]] || { echo "Usage: sudo bash lab/apply.sh OPERATOR_PUBLIC_KEY_FILE" >&2; exit 2; }
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && -f /etc/nist-assurance/disposable ]] || {
    echo "This configuration is only for the marked disposable Ubuntu 24.04 lab." >&2
    exit 2
}
key_file=$1
ssh-keygen -lf "$key_file" >/dev/null
getent passwd lab-admin >/dev/null
umask 022

put_file() {
    local dest=$1 temporary
    temporary=$(mktemp --tmpdir="$(dirname "$dest")" .nist-config.XXXXXXXX)
    cat > "$temporary"
    chmod 0644 "$temporary"
    mv -fT "$temporary" "$dest"
}

# AC-2: restricted team resource. The operator has no sudo membership.
getent group nist-team >/dev/null || groupadd nist-team
id lab-operator >/dev/null 2>&1 || useradd -m -s /bin/bash lab-operator
usermod -aG nist-team lab-operator
passwd -l lab-operator >/dev/null
chage -m 1 -M 90 -W 14 lab-operator
install -d -m 2750 -o root -g nist-team /srv/nist-team
printf '%s\n' 'Synthetic lab team resource.' | put_file /srv/nist-team/brief.txt
chown root:nist-team /srv/nist-team/brief.txt
chmod 0640 /srv/nist-team/brief.txt
install -d -m 0755 /etc/security/pwquality.conf.d
put_file /etc/security/pwquality.conf.d/60-nist-lab.conf <<'POLICY'
minlen = 15
minclass = 3
enforce_for_root
POLICY

# IA-2: SSH password auth is off. An isolated recovery account uses a separate key.
install -d -m 0700 -o lab-operator -g lab-operator /home/lab-operator/.ssh
install -m 0600 -o lab-operator -g lab-operator "$key_file" /home/lab-operator/.ssh/authorized_keys
if [[ ! -s /home/lab-operator/.google_authenticator ]]; then
    runuser -u lab-operator -- google-authenticator -q -f -t -d -w 3 -r 3 -R 30 -e 0 >/dev/null
fi
backup=/etc/nist-assurance/pam-sshd.original
[[ -e $backup ]] || install -m 0600 /etc/pam.d/sshd "$backup"
grep -Eq '^@include[[:blank:]]+common-auth$' "$backup"
sed -E 's/^@include[[:blank:]]+common-auth$/auth required pam_google_authenticator.so/' "$backup" | put_file /etc/pam.d/sshd
put_file /etc/ssh/sshd_config.d/00-nist-lab.conf <<'SSH'
PermitRootLogin no
PubkeyAuthentication yes
DisableForwarding yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
AllowUsers lab-admin lab-operator
UsePAM yes
SSH
put_file /etc/nist-assurance/sshd-match.conf <<'SSH'
Match User lab-operator
    KbdInteractiveAuthentication yes
    AuthenticationMethods publickey,keyboard-interactive:pam
SSH
match_include='Include /etc/nist-assurance/sshd-match.conf'
grep -Fxq "$match_include" /etc/ssh/sshd_config || printf '\n%s\n' "$match_include" >> /etc/ssh/sshd_config
sshd -t
systemctl reload ssh

# AU-12: a narrow kernel audit rule plus systemd journal authentication records.
put_file /etc/audit/rules.d/60-nist-lab.rules <<'AUDIT'
-w /srv/nist-team/brief.txt -p wa -k nist_team_change
AUDIT
augenrules --load
install -d -m 0755 /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=persistent\n' | put_file /etc/systemd/journald.conf.d/60-nist-lab.conf
systemctl restart systemd-journald

# CM-6: existing indexless directory with a known child, readable by Apache.
install -d -m 0750 -o root -g www-data /srv/nist-web /srv/nist-web/files
printf '%s\n' 'NIST lab web service' | put_file /srv/nist-web/index.html
printf '%s\n' 'NIST synthetic artifact' | put_file /srv/nist-web/files/sample.txt
chown root:www-data /srv/nist-web/index.html /srv/nist-web/files/sample.txt
chmod 0640 /srv/nist-web/index.html /srv/nist-web/files/sample.txt
put_file /etc/apache2/sites-available/nist-lab.conf <<'APACHE'
<VirtualHost *:80>
    DocumentRoot /srv/nist-web
    <Directory /srv/nist-web>
        Options -Indexes
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
APACHE
printf 'ServerName localhost\nServerTokens Prod\nServerSignature Off\n' | put_file /etc/apache2/conf-available/zz-nist-lab.conf
a2dissite 000-default >/dev/null
a2ensite nist-lab >/dev/null
a2enconf zz-nist-lab >/dev/null
apache2ctl configtest
systemctl reload apache2
for unit in bluetooth.service ModemManager.service cups.service cups.socket cups.path; do
    if [[ $(systemctl show -p LoadState --value "$unit") == loaded ]]; then
        systemctl disable --now "$unit"
        systemctl mask "$unit"
    fi
done

# Protect SSH before activating UFW. Apache is the only other inbound service.
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw allow 80/tcp
ufw --force enable

# SI-2: restrict automated updates to the Ubuntu security pocket for this lab.
put_file /etc/apt/apt.conf.d/20auto-upgrades <<'APT'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT
put_file /etc/apt/apt.conf.d/60-nist-lab-security <<'APT'
#clear Unattended-Upgrade::Allowed-Origins;
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Allowed-Origins { "${distro_id}:${distro_codename}-security"; };
Unattended-Upgrade::Automatic-Reboot "false";
APT
systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
