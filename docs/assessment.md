# Assessment

The six IDs come from the original 2024 assignment and the NIST control catalog. Control intent is mapped using SP 800-53 Rev. 5 and assessment methods using SP 800-53A Rev. 5. NIST publishes supplemental Release 5.2.0 for both. The assignment's Linux task wording has no independently verified external source. [NIST SP 800-53](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [NIST SP 800-53A](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final)

## Scope and baseline

One Ubuntu service guest, one Windows host client, two named lab accounts and a synthetic team resource. The lab owner approves and applies changes, reruns the checks after each relevant change or update, and uses the pre-change VM snapshot for rollback. The baseline authorizes SSH and HTTP inbound in UFW. Host NAT forwards bind to loopback. The operator uses MFA, while the dedicated recovery account uses its separate key and administrative sudo inside this isolated lab.

## Task 1. Manage accounts and file access (AC-2)

Use a team group to control access to `/srv/nist-team/brief.txt`. Mode `2750` on the parent gives the team access to the directory and keeps new entries in the directory's group. Mode `0640` on the file lets the owner write and the team read.

Run `sudo python3 lab/assess.py --phase final --check AC-2-access`. The check tries to read the same file as a team member and a nonmember. The recorded values show what changed when the baseline was reapplied.

| Check | Deliberate change | After correction |
| --- | --- | --- |
| File mode | `0644` | `0640` |
| Member could read | Yes | Yes |
| Nonmember could read | Yes | No |

The operator password was locked and the account had no sudo access. The lab also checked password aging, PAM quality and yescrypt settings. Interactive password enrollment and expiry enforcement were outside the test.

## Task 2. Require two SSH factors (IA-2)

Set `AuthenticationMethods publickey,keyboard-interactive:pam` for the operator. Run `sshd -T -C` with the operator connection details to see the effective policy. The client checks whether each combination can open a session.

| Attempt | Result |
| --- | --- |
| Password only | SSH did not offer password authentication |
| Valid key only | The server accepted the key and asked for the second factor |
| Valid key and incorrect code | Session rejected |
| Valid key and correct code | Session opened and `id -un` returned the operator identity |

The test harness used a short-lived code generated inside the guest. Independent-device enrollment was outside the test.

## Task 3. Check audit and login records (AU-12)

Use `auditctl -l` to check the rule that watches write and attribute changes on the team file. Run `sudo touch /srv/nist-team/brief.txt` to generate an event. The assessor checks that the file path and a successful system call share the same audit event ID.

The file event was recorded. The final SSH journal check also found two accepted and three rejected operator authentication records in its ten-minute window.

## Task 4. Restrict incoming traffic (SC-7)

Use `ufw status verbose` to check the default incoming policy and the allowlist. The guest allows inbound SSH and HTTP. The host reached the temporary listener on TCP 8081 before UFW enforcement. With UFW active, the host request timed out and the same listener still responded inside the guest.

The rules were checked for IPv4 and IPv6. The live traffic test used IPv4. The loopback forwards share a NAT source, so source bans were outside this test to keep recovery access available.

## Task 5. Apply security updates (SI-2)

Check `apt-config dump` for the allowed origin and inspect the daily update timers. Run `sudo unattended-upgrade --verbose` inside the guest to apply security updates.

The updater exited with code 0 and configured all 48 packages it selected from `noble-security`. After reboot, the reboot-required flag cleared and the control checks passed. Scheduled timer execution and individual CVE closure remain unverified. [Ubuntu security update documentation](https://documentation.ubuntu.com/security/security-updates/)

## Task 6. Harden Apache and stop unused services (CM-6)

Set `Options -Indexes` on the Apache site. Request the directory and one named file inside it. The file confirms that the directory and its content are available for the test.

| Request | With listing enabled during the test | After correction |
| --- | --- | --- |
| `/files/` | HTTP 200 with a directory listing | HTTP 403 |
| `/files/sample.txt` | HTTP 200 | HTTP 200 |

The response header showed `Apache` without a version string. The runtime account could read the content and was denied write access. The final check also verified protected configuration and found ModemManager, CUPS and Bluetooth inactive. ModemManager had been active before hardening.

## Evidence and bounds

The evidence shows the starting configuration, the deliberate changes, and the results after correction and reboot. Each check records the expected result, the observed result and its status. Nine guest checks and seven host checks passed in the final run. The policy tests before the final run exposed one false sudo finding caused by checking the command exit code alone. The revised check uses sudo's authorization decision. The audit reader was also corrected to read the audit log explicitly. [Session evidence](../evidence/session.json)

The local baseline supports selected **CM-2** objectives. Applying and checking configuration with scripts illustrates **CM-6(1)**. Testing, correcting and retesting a change illustrates **CM-3(2)**. The project scope is one lab guest. [NIST control wording](https://pages.nist.gov/oscal-tools/demos/csx/baseline-reviewer/)

QatarEnergy's infrastructure security and ICT governance role descriptions also call for checking controls, managing changes and tracking audit findings. [Infrastructure security systems engineer](https://careers.qatarenergy.qa/sap/bc/bsp/sap/hrrcf_wd_dovru/application.do?PARAM=cmNmdHlwZT1waW5zdCZwaW5zdD03MkEzNTZERDlCMDIxRUVEODhEOTE4OUI4NzA3MDY2RA%3D%3D#page=1) · [ICT governance, risk and compliance](https://careers.qatarenergy.qa/sap/bc/bsp/sap/hrrcf_wd_dovru/application.do?PARAM=cmNmdHlwZT1waW5zdCZwaW5zdD03MkEzNTZERDlCMDIxRUREOTg4MjlDNUJFNjgwMDU5OA%3D%3D#page=1)
