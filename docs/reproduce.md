# Reproduce the lab

Use one disposable Ubuntu 24.04 LTS guest with root access and a host client running Python 3.12 or compatible. The verified environment was Canonical's AMD64 cloud appliance build `20261213` on VirtualBox 7.2.14, with two virtual CPUs and 1 GiB memory. Keep all host-side keys and VM files outside this repository. [Canonical release and checksums](https://cloud-images.ubuntu.com/releases/noble/release-20261213/) · [VirtualBox import documentation](https://download.virtualbox.org/virtualbox/7.2.0/UserManual.pdf)

## Task 1. Boot the VM and record the starting result

1. Download the official `ubuntu-24.04-server-cloudimg-amd64.ova` and verify it against the same release's `SHA256SUMS`. On Windows, use `Get-FileHash -Algorithm SHA256`. Compare the published checksum with [the observed image checksum](../evidence/session.json).
2. Import into VirtualBox. Before first boot, set adapter 1 to NAT and leave other adapters disabled. The appliance can otherwise import a bridged adapter. Add TCP forwards from `127.0.0.1:22220` to guest `22` and `127.0.0.1:28080` to guest `80`. For the temporary boundary test, also forward `127.0.0.1:28081` to guest `8081`.
3. Use a cloud-init NoCloud ISO labeled `CIDATA`. Create `meta-data` with an instance ID and a `user-data` file as below. Use a new admin public key. Obtain the server host key from the VM console or another trusted guest channel and pin it in a dedicated `known_hosts` file before running the automated client probes. [NoCloud seed format](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html)

```yaml
#cloud-config
disable_root: true
ssh_pwauth: false
users:
  - name: lab-admin
    shell: /bin/bash
    lock_passwd: true
    groups: [adm, sudo]
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    ssh_authorized_keys:
      - REPLACE_WITH_YOUR_LAB_ADMIN_PUBLIC_KEY
```

Bring the repository's `lab/` files and a **separate** operator SSH public key into the VM. With the temporary forwards in place, leave the administrative SSH session open while applying changes. In the guest, run these commands from the copied repository or its project root.

```bash
cloud-init status --wait
sudo bash lab/prepare.sh
sudo install -d -m 0755 /etc/nist-assurance
sudo touch /etc/nist-assurance/disposable
sudo install -d -m 0755 /var/www/html/files
printf '%s\n' 'NIST synthetic artifact' | sudo tee /var/www/html/files/sample.txt >/dev/null
sudo systemd-run --unit=nist-boundary-test --property=User=nobody \
  /usr/bin/python3 -m http.server 8081 --bind 0.0.0.0 --directory /var/www/html
```

Save a VM snapshot before applying the baseline. In the host terminal, check that the existing Apache fixture lists and that the boundary fixture answers. Both conditions were observed before hardening.

```bash
curl -i http://127.0.0.1:28080/files/
curl -i http://127.0.0.1:28081/files/sample.txt
```

The first request returned HTTP 200 with a directory listing. The second returned the synthetic file, showing the listener was reachable from the host. Windows PowerShell users can use `curl.exe`. Then apply the configuration in the guest with the operator public key file.

```bash
sudo bash lab/apply.sh ./operator.pub
curl --fail http://127.0.0.1:8081/files/sample.txt
sudo touch /srv/nist-team/brief.txt
```

The guest fixture request is the positive control for the host-side blocked-port test. Complete the host and guest observations before stopping the fixture.

## Task 2. Check the controls from the host and guest

Install the optional Paramiko dependency on the host. The HTTP-only probe and unit tests use the standard library. The Windows PowerShell example pipes a short-lived code directly to the host tester. Obtain a fresh code if repeating the tests. The PAM module rejects reuse.

```powershell
python -m pip install 'paramiko>=3.5,<5'
$lab = 'C:\private\nist-lab'
$known = 'UserKnownHostsFile="' + (Join-Path $lab 'known_hosts') + '"'
$ssh = @('-p', '22220', '-i', (Join-Path $lab 'lab-client'), '-o', 'IdentitiesOnly=yes',
         '-o', 'BatchMode=yes', '-o', $known, '-o', 'StrictHostKeyChecking=yes',
         'lab-admin@127.0.0.1')
$otp = & ssh.exe @ssh "sudo sh -c 'head -n1 /home/lab-operator/.google_authenticator | oathtool --totp --base32 -'"
if ($LASTEXITCODE -ne 0 -or $otp -notmatch '^\d{6}$') { throw 'Lab TOTP unavailable.' }
$otp | python lab/client.py --phase final --check web --check boundary --check ssh --operator-key (Join-Path $lab 'lab-operator') --known-hosts (Join-Path $lab 'known_hosts')
Remove-Variable otp
```

After the positive and negative SSH probes, run the guest assessor within ten minutes of the controlled file and login events.

```bash
sudo python3 lab/assess.py --phase final
```

The report has separate states for `PASS`, `FAIL`, `ERROR`, `NOT_TESTED` and `NOT_APPLICABLE`. Exit codes are 0 for a completed run without failures, 1 for a detected policy failure, 2 for an execution error and 3 for incomplete observations. A timeout at the host boundary is interpreted along with the guest fixture's successful response and the earlier reachable host baseline.

## Task 3. Introduce a failure, fix it, and retest

Use synthetic fixtures only. In the disposable guest, make the team directory traversable and the team file world-readable. Separately, enable indexes in the Apache fixture vhost and reload the daemon.

```bash
sudo chmod 2755 /srv/nist-team
sudo chmod 0644 /srv/nist-team/brief.txt
sudo sed -i 's/Options -Indexes/Options +Indexes/' /etc/apache2/sites-available/nist-lab.conf
sudo apache2ctl configtest && sudo systemctl reload apache2
sudo python3 lab/assess.py --phase drift --check AC-2-access
```

Run `python lab/client.py --phase drift --check web` on the host. The check should fail because the listing is visible. Reapply `lab/apply.sh` and repeat the checks. In the verified run, the nonmember lost access and Apache returned HTTP 403 for the directory. The named file still returned HTTP 200. Check patch policy and run an update in the lab if needed.

```bash
sudo unattended-upgrade --verbose --dry-run
sudo unattended-upgrade --verbose
test ! -e /run/reboot-required
```

If a reboot is requested, reboot the guest, verify reconnection, restart the temporary boundary fixture and repeat the host and guest checks. Review actual package configuration lines and updater exit status before claiming any upgrades. During the original reproduction, both the dry run and the actual run emitted completion strings.

For cleanup, stop `nist-boundary-test.service` and remove its host port forward. To roll back the baseline itself, restore the pre-change VM snapshot from VirtualBox. The administrative SSH key and the guest console remain available for recovery.

[Original lab result](../evidence/session.json) · [Assessment detail](assessment.md)
