# Linux Security Hardening & Control Assurance

I started this project as joint Linux security coursework in 2024. The AI-assisted continuation turns the same six NIST control topics into a reproducible Ubuntu lab with automated checks and evidence an assessor can review.

[Project report](docs/assessment.md) · [Reproduce the lab](docs/reproduce.md) · [Inspect the results](evidence/session.json)

| Post-reboot checks | Security updates | Remediation |
| :--- | :--- | :--- |
| **16 of 16 passed** | **48 of 48 selected packages upgraded** | **2 deliberate policy violations fixed and retested** |
| 9 guest configuration and audit checks, 7 host behavior checks | One on-demand run against Ubuntu's `noble-security` pocket | Team file permissions and Apache directory listing |

## From finding to retest

| Finding | Before the fix | After the fix |
| :--- | :--- | :--- |
| **AC-2 · Team file permissions** | A nonmember could read the file after a deliberate permissions change. | The nonmember was denied. The team member kept read access. |
| **CM-6 · Apache directory listing** | An existing directory returned HTTP 200 with a listing. | The same directory returned HTTP 403. A named file inside still returned HTTP 200. |

These checks show how the lab finds policy violations, applies a correction, and tests whether the intended access still works. [Commands, results, and limitations](docs/assessment.md#findings-and-retest)

## Lab boundary and evidence

```mermaid
flowchart LR
    Client["Windows host client"] -->|Loopback port forwards| NAT["VirtualBox NAT"]
    NAT --> FW
    subgraph Guest["Ubuntu 24.04.5 LTS guest"]
        FW["UFW inbound policy"] --> SSH["OpenSSH + PAM"]
        FW --> Web["Apache"]
        GuestChecks["Guest assessor"]
    end
    Client -.->|SSH and HTTP results| Evidence["Sanitized JSON evidence"]
    GuestChecks -.->|Policy and audit results| Evidence
```

The guest runs the hardened services, and the Windows host tests them through loopback-only forwards. During the firewall test, a temporary guest listener served requests locally while UFW blocked host requests to that port. The listener and its port forward were removed after testing.

## Review or reproduce

| What to inspect | Where to start |
| :--- | :--- |
| Objective, six NIST control mappings, and what the project demonstrates | [Project report](docs/assessment.md#control-mapping) |
| How checks distinguish failed policy, execution errors, and missing evidence | [Assessment method](docs/assessment.md#automated-assessment) |
| Ubuntu setup, baseline, controlled failures, and retest steps | [Reproduction guide](docs/reproduce.md) |
| Exact observations, expected results, and timestamps | [Session evidence](evidence/session.json) |
| Implementation and check logic | [Hardening script](lab/apply.sh) · [Guest assessor](lab/assess.py) · [Host probes](lab/client.py) |

The 2024 coursework was jointly authored by Yaser Al-Mulaiky and Sultan Al-Badr. It established the six-control scope and documented the original Linux configurations. The AI-assisted continuation added repeatable setup, automated assessment, and the verified results shown here. The assessment covers one isolated lab at a recorded point in time.
