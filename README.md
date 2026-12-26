# Linux security hardening and assessment

I returned to my university Linux security project to see which controls I could verify on a rebuilt server. I kept the original six NIST control topics and used an AI coding agent to rebuild the Ubuntu lab, automate the checks, and record what happened.

The final run passed **16 checks after reboot**. Ubuntu also upgraded **48 security packages** in one on-demand run. Two deliberately changed settings gave the assessor a failure to find before the fix.

## One finding from the lab

After loosening the permissions on a team file, the assessor showed that a nonmember could read it. Reapplying the baseline denied the nonmember and kept the file readable by the team. The Apache test used the same approach. The directory stopped listing its contents, while a known file inside still returned HTTP 200.

The lab ran on one Ubuntu guest in VirtualBox. A Windows host tested SSH and HTTP through loopback-only forwards. The report walks through the commands, configuration, and recorded results for all six controls.

- [Technical report](docs/assessment.md)
- [Reproduce the lab and the two failures](docs/reproduce.md)
- [Recorded results](evidence/session.json)
- [Hardening script](lab/apply.sh), [guest checks](lab/assess.py), and [host checks](lab/client.py)
