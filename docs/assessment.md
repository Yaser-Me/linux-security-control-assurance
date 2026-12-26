# Linux Security Hardening & Control Assurance

**Portfolio project report · Yaser Al-Mulaiky**

## Results at a glance

| Verified outcome | What was measured |
| :--- | :--- |
| **16 of 16 checks passed after reboot** | 9 guest checks and 7 host checks on Ubuntu 24.04.5 LTS. |
| **48 of 48 selected packages upgraded** | One on-demand unattended-upgrade run using Ubuntu's `noble-security` origin. |
| **Two policy violations corrected and retested** | A readable team file and an Apache directory listing. The approved access still worked in both cases. |

[Project source](../README.md) · [Reproduction guide](reproduce.md) · [Measured evidence](../evidence/session.json)

## Objective and scope

Apply six selected NIST SP 800-53 control topics to a Linux server and show how to tell whether the settings work. The lab uses one Ubuntu guest in VirtualBox and a Windows host client. NAT forwards bind to host loopback. UFW allows inbound SSH and HTTP, and the temporary listener used for the firewall test was removed after verification. The operator uses SSH MFA and has no sudo access. A separate administrative recovery account and a VM snapshot provide recovery options.

## From coursework to verified lab

Yaser Al-Mulaiky and Sultan Al-Badr jointly authored the 2024 coursework. Their report organized the work around accounts, SSH, audit logging, the firewall, updates, and web hardening. It showed the commands and explained what each screenshot was meant to verify. This project keeps that task-by-task approach.

The AI-assisted continuation rebuilt the lab and turned those tasks into repeatable configuration and automated checks. It kept the group-based resource, SSH keys with PAM, auditd, UFW, package updates, and Apache. It also tightened three important pieces of evidence.

| Original approach | What the follow-up verified |
| :--- | :--- |
| Set file and directory permissions | Test reads as both a team member and a nonmember. Keep Apache content and configuration root-owned and deny runtime writes. |
| Use an HTTP 404 to check directory listing | Request an existing directory and a known file inside it. Verify HTTP 403 for the directory and HTTP 200 for the file. |
| Record a manual update and Lynis observations | Check the effective security update origin and timers. Use the updater's actual package results and a post-reboot retest as evidence. |

## Control mapping

Each row covers a specific lab requirement. The control IDs come from NIST SP 800-53 Rev. 5. SP 800-53A Rev. 5 guides the choice to examine the effective settings and test the behavior. Both NIST publications identify Release 5.2.0 as a supplemental release. [Control catalog](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Assessment procedures](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final)

| Control and task | What was set or checked | What the lab observed |
| :--- | :--- | :--- |
| **AC-2 · Manage account and file access** | Set parent mode `2750` and file mode `0640` under `root:nist-team`. Examine the operator's password lock, sudo decision, and PAM settings. | The team member could read. The nonmember was denied. The operator had no sudo access. |
| **IA-2 · Require two SSH factors** | Use `sshd -T -C` to check the effective per-account policy. Try password-only, key-only, key plus a bad code, and key plus a valid code. | Password was unavailable, a key alone prompted for the second factor, and a bad code was rejected. A valid key and code opened an operator session. |
| **AU-12 · Generate audit records** | Load an auditd watch and use `touch` on the team file. Match the recorded file path to its successful system call using the audit event ID. | The kernel logged the controlled file event. The SSH journal also contained accepted and rejected operator authentications. |
| **SC-7 · Restrict incoming traffic** | Use `ufw status verbose` to check inbound rules. Probe a real listener from the Windows host before and after enforcement. | The host reached TCP 8081 before UFW enforcement. Afterward its request timed out while the listener still responded inside the guest. |
| **SI-2 · Apply security updates** | Check APT origin settings and update timers. Run `unattended-upgrade --verbose` and verify the result and restart. | The updater configured 48 of 48 selected packages and exited with code 0. The reboot-required flag cleared after restart. |
| **CM-6 · Harden Apache and services** | Set `Options -Indexes`, limit the header, protect web files, and check unused daemons. | The directory returned 403 and its named file returned 200. The response showed product-only `Apache`. The runtime could read content but could not write it. ModemManager, CUPS, and Bluetooth were inactive. |

The documented lab baseline illustrates selected **CM-2** objectives. Scripted configuration and verification provide a small example of **CM-6(1)**. The controlled change, validation, and retest show the testing aspect of **CM-3(2)**. [NIST control wording](https://pages.nist.gov/oscal-tools/demos/csx/baseline-reviewer/)

## Findings and retest

### 1. Team file readable by a nonmember

Deliberately changed the directory to `2755` and the file to `0644`. The assessor showed that the nonmember could read. Reapplied the baseline, restoring directory mode `2750` and file mode `0640`. The retest denied the nonmember and preserved team read access.

### 2. Apache listed an existing directory

Deliberately set `Options +Indexes`. The host received HTTP 200 with a listing for `/files/`. Reapplied `Options -Indexes` and repeated the same requests. The directory returned 403, while `/files/sample.txt` still returned 200.

The reports record both deliberate failures and the final outcomes. ModemManager was also found active in the starting appliance and was disabled and masked. [Before and after results](../evidence/session.json)

## Automated assessment

```mermaid
flowchart LR
    A["Record the starting state"] --> B["Apply or change the baseline"]
    B --> C["Run guest and host checks"]
    C --> D["Record expected and actual behavior"]
    D --> E["Correct the finding and retest"]
```

`lab/apply.sh` applies the baseline. `lab/assess.py` checks the guest's effective settings and audit records. `lab/client.py` tests what the host can actually reach and which SSH combinations open a session. The checks output JSON with the expected value, observed value, status, and timestamp. This keeps a policy failure (`FAIL`) distinct from a tool failure (`ERROR`) or missing evidence (`NOT_TESTED`).

One early check relied on the exit code from a sudo listing and reported a false finding. It was corrected to check sudo's authorization decision. The audit check was also corrected to read the right log input. These changes made the final evidence more reliable. [Guest assessor](../lab/assess.py) · [Host probes](../lab/client.py)

## Evidence and bounds

The evidence comes from a full Ubuntu system and a separate host client. It contains the starting observations, deliberate failures, the executed patch run, and the post-reboot results. It uses synthetic data and sanitized outputs. [Session evidence](../evidence/session.json)

The boundary probe exercised IPv4 traffic, while the rule inspection covered both IPv4 and IPv6. The MFA test used a short-lived code generated inside the guest. Independent-device enrollment, scheduled timer execution, and individual CVE closure remain unverified. The assessment covers selected technical controls in one isolated guest at a recorded point in time. [Ubuntu security update documentation](https://documentation.ubuntu.com/security/security-updates/)

## What this demonstrates

- **Cybersecurity and infrastructure security.** Harden Linux services, verify access from a client, preserve recovery access, and check that services still work after patching and restart.
- **GRC and IT audit.** Map a control to a reviewable requirement. Record expected versus actual behavior and keep failures separate from missing evidence.
- **Remediation.** Show how a specific change restores the expected behavior, and verify that permitted use still works.
