# Linux Security Hardening & Control Assurance

This project applies and assesses six selected NIST SP 800-53 control topics on a disposable Ubuntu server. It continues the 2024 Linux security coursework jointly authored by Yaser Al-Mulaiky and Sultan Al-Badr. The implementation and verification shown here are from an AI-assisted reproduction.

[Reproduce the lab](docs/reproduce.md) · [Read the control assessment](docs/assessment.md) · [Inspect the observed evidence](evidence/session.json)

## Results

- **Access control.** A deliberate permissions change let a nonmember read a synthetic team file. The assessor failed the check. Reapplying the baseline restored the denial and preserved member access.
- **Web hardening.** Enabling Apache indexes returned HTTP 200 with a directory listing. After correction, the same directory returned 403 and its known child remained available with HTTP 200.
- **SSH and audit.** Key plus a valid PAM verification code opened an operator session. Password-only, key-only and a valid key with an incorrect code were rejected. The SSH journal showed accepted and rejected events, and the kernel audit log recorded a separate change to the team file.
- **Firewall and updates.** The host reached an unapproved test listener before UFW enforcement. After hardening, the host request timed out while the listener still served inside the guest. An unattended upgrade run selected and configured 48 packages from Ubuntu's security pocket.

All **16 scoped checks** passed after a reboot on Ubuntu 24.04.5 LTS in VirtualBox. This is a point-in-time technical assessment of a single lab system. [Run evidence and test bounds](docs/assessment.md#evidence-and-bounds)

## Lab boundary

```mermaid
flowchart LR
    Host["Windows host client"] -->|Loopback SSH and HTTP forwards| NAT["VirtualBox NAT"]
    NAT --> FW["Guest UFW inbound policy"]
    FW --> SSH["OpenSSH and PAM"]
    FW --> Web["Apache static service"]
    SSH --> Logs["SSH journal and kernel audit"]
    Guest["Ubuntu guest"] -->|"Security updates"| APT["Ubuntu package archive"]
```

The host forwarded SSH and HTTP only on loopback. A third loopback forward to a real temporary listener was used for the firewall test and removed afterwards. The operator account uses MFA and has no sudo privileges. A separate lab-only recovery key keeps administration available from the host.

| Control | What the lab verifies |
| --- | --- |
| AC-2 | Group-based file access, a locked operator password, no operator sudo and selected PAM defaults |
| IA-2 | Effective SSH policy and separate positive and negative authentication tests |
| AU-12 | Loaded kernel rule, a correlated file event and accepted/rejected SSH events |
| SC-7 | UFW inbound allowlist and a live negative service probe across the boundary |
| SI-2 | Effective update policy, enabled timers and execution of real security upgrades |
| CM-6 | Web directory behavior, header disclosure, file and config permissions, and unnecessary daemons |

## Run the checks

```bash
python3 -m unittest discover -s tests -q
bash -n lab/prepare.sh
bash -n lab/apply.sh
```

The workflow runs local tests and syntax checks. System behavior is verified separately on the guest and from the host. [Full procedure](docs/reproduce.md)
