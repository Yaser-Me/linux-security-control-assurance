# Linux security hardening and assessment

**Yaser Al-Mulaiky**

My university report documented the Linux settings and the commands used to apply them. I revisited the same six controls to see whether the settings worked when tested from a user account or another machine. I wanted the checks to catch real failures and show what changed after the fix.

I set the scope and used Codex to rebuild the Ubuntu guest, write the scripts, and run the lab. Codex also helped troubleshoot the checks and draft the documentation. The results below come from the recorded guest and host runs.

*Original coursework was jointly authored with Sultan Al-Badr in 2024.*

## Lab setup

The server was Ubuntu 24.04.5 LTS in VirtualBox. The Windows client reached it through loopback-only NAT forwards. The lab had a separate recovery account and a snapshot before hardening. `lab/apply.sh` set the baseline, `lab/assess.py` examined the guest, and `lab/client.py` tested it from the host. [Lab setup and commands](reproduce.md)

## 1. Account management (AC-2)

The team directory used mode `2750` and the team file used `0640`, both with group `nist-team`. The assessor tried reading the same file as the operator and as a nonmember. This checks access directly for both users.

```bash
sudo python3 lab/assess.py --phase final --check AC-2-access
```

With the directory changed to `2755` and the file to `0644`, the nonmember could read. Reapplying the baseline restored the original modes. These are selected fields from the failed check and the final retest.

```text
Drift   {"mode":"0644","member_reads":true,"nonmember_reads":true}
Retest  {"mode":"0640","member_reads":true,"nonmember_reads":false}
```

## 2. SSH authentication (IA-2)

The operator needed both a key and a PAM verification code. The recovery account used a separate key. The guest check used `sshd -T -C` to inspect the settings OpenSSH would apply to each account.

```text
Match User lab-operator
    KbdInteractiveAuthentication yes
    AuthenticationMethods publickey,keyboard-interactive:pam
```

From the host, SSH did not offer password authentication. The key alone reached the second prompt, and a wrong code was rejected. A valid key and code opened a session and returned the operator identity. The test code was generated inside the guest. Enrollment on an independent device was outside the lab test.

## 3. Audit generation (AU-12)

The audit rule watched file writes and attribute changes. The lab ran `sudo touch /srv/nist-team/brief.txt` to generate an event.

```text
-w /srv/nist-team/brief.txt -p wa -k nist_team_change
```

The assessor matched the file path and a successful system call by audit event ID. The SSH journal separately recorded accepted and rejected operator logins.

## 4. Firewall rules (SC-7)

The UFW policy denied incoming traffic by default and allowed SSH and HTTP. The assessor checked the rules with `ufw status verbose`. A temporary TCP 8081 listener returned the test file before enforcement. With UFW active, the same request from Windows timed out while the listener still returned the file inside Ubuntu. This live probe covered IPv4. The UFW rule check covered IPv4 and IPv6.

## 5. Security updates (SI-2)

The assessor used `apt-config dump` to check the origin and confirmed that both update timers were enabled. The lab then ran `sudo unattended-upgrade --verbose` on demand. Selected lines from the actual updater output follow.

```text
Allowed origins are: o=Ubuntu,a=noble-security
Setting up rsync (3.2.8-0ubuntu0.24.04.2) ...
All upgrades installed
```

The updater finished with exit code 0 and installed all 48 packages it selected. The reboot-required flag cleared after restart. The evidence covers the run on demand. Scheduled execution and individual CVE closure were outside the test.

## 6. Apache configuration (CM-6)

The original report used an HTTP 404 to check directory listing. For this test the lab used an existing directory and a file inside it. The lab enabled `Options +Indexes` to expose the listing, then restored `Options -Indexes`. The host checks recorded the following results.

```text
                            /files/           /files/sample.txt
With Indexes enabled        200, listing      200
After correction            403               200
```

The file still worked after the fix. Apache could read the content and did not have write access to it. The response header showed `Apache` without a version number.

## Final check

After reboot, all 16 checks passed, nine on the guest and seven from Windows. The checks record expected and observed values separately. In an early version, the sudo check relied on a successful command exit and reported a false finding. The corrected check reads sudo's authorization decision. The report separates a policy failure from a tool error or missing evidence. [Recorded check results](../evidence/session.json)

The six control IDs are from [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). The assessment uses [SP 800-53A Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) as a reference for pairing inspection with a behavior test. The results apply to the tested lab.
