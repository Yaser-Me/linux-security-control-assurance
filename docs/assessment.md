# Assessment

The six IDs come from the original 2024 assignment and the NIST control catalog. Control intent is mapped using SP 800-53 Rev. 5 and assessment methods using SP 800-53A Rev. 5. NIST publishes supplemental Release 5.2.0 for both. The assignment's Linux task wording has no independently verified external source. [NIST SP 800-53](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [NIST SP 800-53A](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final)

## Scope and baseline

One Ubuntu service guest, one Windows host client, two named lab accounts and a synthetic team resource. The lab owner approves and applies changes, reruns the checks after each relevant change or update, and uses the pre-change VM snapshot for rollback. The baseline authorizes SSH and HTTP inbound in UFW. Host NAT forwards bind to loopback. The operator uses MFA, while the dedicated recovery account uses its separate key and administrative sudo inside this isolated lab.

| Control | Retained from the original | Reproduction and assessment |
| --- | --- | --- |
| **AC-2** Account Management | Accounts, groups, resource permissions and locally configured password policy | Apply owner/group permissions, lock the operator password and verify the allowed member and denied nonmember. Check sudo authorization, aging attributes, PAM quality and yescrypt defaults. The operator is password-locked, so interactive password enrollment and expiry enforcement were outside the test. |
| **IA-2** Identification and Authentication | SSH keys, password authentication disabled, TOTP through PAM | Examine the effective policy for each account using `sshd -T -C`. Open a session as the operator with both factors, then check key-only, password-only and bad-code outcomes. The lab harness obtained the short-lived code from the guest for the test. An independently managed second device would be required for production enrollment assurance. |
| **AU-12** Audit Generation | Audit rules and authentication records | Load a narrow write/attribute audit watch. Generate a controlled file event and correlate PATH and successful SYSCALL records by their audit event ID. Observe accepted and rejected operator authentications in the SSH journal. Scope includes local event generation and persistence configuration. |
| **SC-7** Boundary Protection | UFW deny-by-default and approved service ports | Check the IPv4 and IPv6 UFW allowlist. A temporary guest listener responded through host NAT before enforcement. Afterwards the host probe timed out while the service responded locally inside the guest. Live traffic tests used IPv4. Per-source bans were excluded because the forwards share a NAT source and a ban can block recovery access. |
| **SI-2** Flaw Remediation | Manual updates and periodic review | Check daily timer enablement and the effective unattended security origin. Run Ubuntu's unattended updater and verify package configuration and reboot recovery. The run was invoked on demand. A timed firing and CVE-by-CVE closure were outside this run. |
| **CM-6** Configuration Settings | Unnecessary service review, Apache directory listing and server banner | Test the existing indexless directory and a real child. Restrict the header to the Apache product name. Keep content and configuration root-owned, deny runtime writes, and make unnecessary daemons inactive. Product-only headers reduce one disclosure path. |

The local baseline supports selected **CM-2** baseline configuration objectives. Automated configuration and verification are the relevant part of **CM-6(1)**. Documented drift, remediation and retest illustrate the testing, validation and documentation aspect of **CM-3(2)**. Administrative approvals, organization-wide coverage, logs retained off the guest, CVE tracking and production identity governance sit outside this boundary. [NIST control wording](https://pages.nist.gov/oscal-tools/demos/csx/baseline-reviewer/)

## Findings and retest

| Finding | Observed before correction | Correction | Observed after reboot |
| --- | --- | --- | --- |
| Team file readable by a nonmember | Deliberate drift set the directory to `2755` and the file to `0644`. The nonmember could read. | Restore `2750` on the team directory and `0640` on the file, owned by `root:nist-team`. | Approved member could read. Nonmember could not. |
| Existing web directory listed | Deliberate Apache `+Indexes` change exposed a listing with HTTP 200. The named child returned 200. | Reapply `Options -Indexes`. | Same directory returned 403. Named child and home page each returned 200. |
| Unnecessary daemon running | ModemManager was active in the appliance despite the server having no modem requirement. | Disable and mask installed unused units. | ModemManager, CUPS and Bluetooth were inactive. |

## Evidence and bounds

The evidence file contains the package-default observations, deliberate drift reports, the executed patch run and the complete final read-only assessment. It preserves observed values and timestamps while omitting raw system logs, authentication material and academic sources. Nine guest checks and seven host checks passed in the final run. The policy tests before the final run exposed one false sudo finding caused by checking the command exit code alone. The revised check uses sudo's authorization decision. The audit reader was also corrected to read the audit log explicitly. [Session evidence](../evidence/session.json)

The updater configured all 48 packages selected from `noble-security` and returned exit 0. Examples were `dpkg`, `rsync` and `liberror-perl`. After a controlled reboot, the reboot-required flag cleared, and SSH, HTTP, UFW and audit tests passed. This validates package handling at the time of the lab run. [Ubuntu security update documentation](https://documentation.ubuntu.com/security/security-updates/)

The emphasis on effective settings, change validation and closing verified findings also matches the work described in QatarEnergy's infrastructure security and ICT governance role descriptions. [Infrastructure security systems engineer](https://careers.qatarenergy.qa/sap/bc/bsp/sap/hrrcf_wd_dovru/application.do?PARAM=cmNmdHlwZT1waW5zdCZwaW5zdD03MkEzNTZERDlCMDIxRUVEODhEOTE4OUI4NzA3MDY2RA%3D%3D#page=1) · [ICT governance, risk and compliance](https://careers.qatarenergy.qa/sap/bc/bsp/sap/hrrcf_wd_dovru/application.do?PARAM=cmNmdHlwZT1waW5zdCZwaW5zdD03MkEzNTZERDlCMDIxRUREOTg4MjlDNUJFNjgwMDU5OA%3D%3D#page=1)
