#!/usr/bin/env python3
"""Read-only assessment. Run with sudo on the marked Ubuntu guest."""

import argparse
import os
import re
import stat
import subprocess
from pathlib import Path

from report import emit, result, unresolved


RESOURCE = "/srv/nist-team/brief.txt"
WEB_ARTIFACT = "/srv/nist-web/files/sample.txt"
ENV = {**os.environ, "LC_ALL": "C"}


def command(*args, allowed=(0,)):
    proc = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=ENV, timeout=25)
    if proc.returncode not in allowed:
        raise ValueError(f"{args[0]} returned {proc.returncode}")
    return proc.stdout, proc.returncode


def values(text, separator=" "):
    return dict(line.split(separator, 1) for line in text.splitlines() if separator in line)


def can_read(user, path):
    return command("runuser", "-u", user, "--", "test", "-r", path, allowed=(0, 1))[1] == 0


def account_access():
    resource = Path(RESOURCE)
    if not resource.exists():
        return False, {"fixture_exists": False}
    info = resource.stat()
    observed = {
        "fixture_exists": True,
        "owner_uid": info.st_uid,
        "team_group": command("getent", "group", str(info.st_gid))[0].split(":", 1)[0],
        "mode": f"{stat.S_IMODE(info.st_mode):04o}",
        "member_reads": can_read("lab-operator", RESOURCE),
        "nonmember_reads": can_read("nobody", RESOURCE),
    }
    return observed == {
        "fixture_exists": True, "owner_uid": 0, "team_group": "nist-team",
        "mode": "0640", "member_reads": True, "nonmember_reads": False,
    }, observed


def account_policy():
    shadow = command("getent", "shadow", "lab-operator")[0].strip().split(":")
    pam = Path("/etc/pam.d/common-password").read_text()
    policies = [
        *sorted(Path("/etc/security/pwquality.conf.d").glob("*.conf")),
        Path("/etc/security/pwquality.conf"),
    ]
    settings = {}
    for source in policies:
        for line in source.read_text().splitlines():
            entry = line.split("#", 1)[0].strip()
            if entry:
                key, _, value = entry.partition("=")
                settings[key.strip()] = value.strip()
    observed = {
        "password_locked": shadow[1].startswith(("!", "*")),
        "min_days": shadow[3],
        "max_days": shadow[4],
        "warn_days": shadow[5],
        "no_sudo": "is not allowed to run sudo" in command("sudo", "-n", "-l", "-U", "lab-operator", allowed=(0, 1))[0],
        "pam_pwquality": bool(re.search(r"^password\s+.*\bpam_pwquality\.so\b", pam, re.M)),
        "pam_yescrypt": bool(re.search(r"^password\s+.*\bpam_unix\.so\b.*\byescrypt\b", pam, re.M)),
        "min_length": settings.get("minlen"),
        "min_classes": settings.get("minclass"),
        "enforce_for_root": "enforce_for_root" in settings,
    }
    return observed == {
        "password_locked": True, "min_days": "1", "max_days": "90", "warn_days": "14",
        "no_sudo": True, "pam_pwquality": True, "pam_yescrypt": True, "min_length": "15",
        "min_classes": "3", "enforce_for_root": True,
    }, observed


def ssh_policy():
    command("sshd", "-t")
    keys = ("authenticationmethods", "passwordauthentication", "kbdinteractiveauthentication",
            "pubkeyauthentication", "permitrootlogin", "usepam", "disableforwarding")
    observed = {}
    for account in ("lab-admin", "lab-operator"):
        context = f"user={account},host=lab-client,addr=10.0.2.2"
        config = values(command("sshd", "-T", "-C", context)[0])
        observed[account] = {key: config.get(key) for key in keys}
    pam_lines = Path("/etc/pam.d/sshd").read_text().splitlines()
    observed["totp_only_pam_auth"] = [
        line.split() for line in pam_lines if re.match(r"^\s*auth\s", line)
    ] == [["auth", "required", "pam_google_authenticator.so"]] and not any(
        re.match(r"^\s*@include\s+common-auth\b", line) for line in pam_lines
    )
    expected = {
        "passwordauthentication": "no", "pubkeyauthentication": "yes",
        "permitrootlogin": "no", "usepam": "yes", "disableforwarding": "yes",
    }
    return observed == {
        "lab-admin": {**expected, "authenticationmethods": "publickey", "kbdinteractiveauthentication": "no"},
        "lab-operator": {**expected, "authenticationmethods": "publickey,keyboard-interactive:pam",
                         "kbdinteractiveauthentication": "yes"},
        "totp_only_pam_auth": True,
    }, observed


def audit_rules():
    audit_state = values(command("auditctl", "-s")[0])
    rules = command("auditctl", "-l")[0]
    observed = {
        "service_active": command("systemctl", "is-active", "auditd", allowed=(0, 3))[1] == 0,
        "kernel_enabled": audit_state.get("enabled") in ("1", "2"),
        "resource_rule_loaded": f"-w {RESOURCE} -p wa -k nist_team_change" in rules,
        "lost_since_boot": audit_state.get("lost"),
    }
    return all(observed[key] for key in ("service_active", "kernel_enabled", "resource_rule_loaded")) and (
        observed["lost_since_boot"] == "0"
    ), observed


def audit_event():
    raw = command("ausearch", "--input-logs", "-k", "nist_team_change", "-ts", "recent",
                  "--raw", allowed=(0, 1))[0]
    matching_paths = set()
    successful_calls = set()
    for line in raw.splitlines():
        serial = re.search(r"msg=audit\(([^)]+)\)", line)
        if not serial:
            continue
        if line.startswith("type=PATH ") and f'name="{RESOURCE}"' in line:
            matching_paths.add(serial[1])
        if line.startswith("type=SYSCALL ") and " success=yes " in line:
            successful_calls.add(serial[1])
    found = bool(matching_paths & successful_calls)
    return (True if found else None), {"recent_successful_record_for_fixture": found}


def auth_events():
    journal = command("journalctl", "-u", "ssh.service", "--since=-10min", "--no-pager", "-o", "cat")[0]
    accepted = len(re.findall(r"(?m)^Accepted keyboard-interactive/pam for lab-operator from ", journal))
    rejected = len(re.findall(r"(?m)^(?:Failed keyboard-interactive/pam|error: PAM: Authentication failure) for lab-operator from ", journal))
    return (True if accepted and rejected else None), {"accepted": accepted, "rejected": rejected, "window_minutes": 10}


def ufw_policy(text):
    v4 = sorted(line.split()[0] for line in text.splitlines() if re.search(r"\bALLOW\s+IN\b", line)
                and "(v6)" not in line)
    v6 = sorted(line.split()[0] for line in text.splitlines() if re.search(r"\bALLOW\s+IN\b", line)
                and "(v6)" in line)
    observed = {
        "active": "Status: active" in text,
        "deny_incoming": bool(re.search(r"(?m)^Default: deny \(incoming\)", text)),
        "allow_outgoing": "allow (outgoing)" in text,
        "allow_ipv4": v4,
        "allow_ipv6": v6,
    }
    valid_ports = ["22/tcp", "80/tcp"]
    return (
        observed["active"] and observed["deny_incoming"] and observed["allow_outgoing"]
        and v4 == valid_ports and v6 == valid_ports
    ), observed


def firewall():
    return ufw_policy(command("ufw", "status", "verbose")[0])


def patch_policy():
    apt = command("apt-config", "dump")[0]
    origins = re.findall(r'^Unattended-Upgrade::Allowed-Origins:: "([^"]+)";', apt, re.M)
    timers = {}
    for timer in ("apt-daily.timer", "apt-daily-upgrade.timer"):
        timers[timer] = {
            "active": command("systemctl", "is-active", timer, allowed=(0, 3))[1] == 0,
            "enabled": command("systemctl", "is-enabled", timer, allowed=(0, 1))[0].strip() == "enabled",
        }
    observed = {
        "allowed_origins": origins,
        "extra_origin_patterns": bool(re.search(r'^Unattended-Upgrade::Origins-Pattern:: ".+";', apt, re.M)),
        "daily_lists": 'APT::Periodic::Update-Package-Lists "1";' in apt,
        "daily_security_upgrades": 'APT::Periodic::Unattended-Upgrade "1";' in apt,
        "automatic_reboot_disabled": 'Unattended-Upgrade::Automatic-Reboot "false";' in apt,
        "timers": timers,
    }
    return (
        origins == ["${distro_id}:${distro_codename}-security"]
        and not observed["extra_origin_patterns"]
        and all(observed[key] for key in ("daily_lists", "daily_security_upgrades", "automatic_reboot_disabled"))
        and all(all(states.values()) for states in timers.values())
    ), observed


def service_bits():
    if not Path(WEB_ARTIFACT).exists():
        return False, {"fixture_exists": False}
    info = os.stat(WEB_ARTIFACT)
    parent = os.stat(Path(WEB_ARTIFACT).parent)
    config_paths = [
        "/etc/apache2/sites-available/nist-lab.conf",
        "/etc/apache2/conf-available/zz-nist-lab.conf",
    ]
    config_protected = all(
        os.stat(path).st_uid == 0 and stat.S_IMODE(os.stat(path).st_mode) == 0o644
        and command("runuser", "-u", "www-data", "--", "test", "-w", path, allowed=(0, 1))[1] == 1
        for path in config_paths
    )
    unwanted = {}
    for service in ("bluetooth.service", "cups.service", "ModemManager.service"):
        output, _ = command("systemctl", "show", "-p", "ActiveState", service, allowed=(0, 1, 4))
        unwanted[service] = values(output, "=").get("ActiveState")
    observed = {
        "owner_uid": info.st_uid,
        "mode": f"{stat.S_IMODE(info.st_mode):04o}",
        "parent_owner_uid": parent.st_uid,
        "parent_mode": f"{stat.S_IMODE(parent.st_mode):04o}",
        "service_reads": can_read("www-data", WEB_ARTIFACT),
        "service_writes_file": command("runuser", "-u", "www-data", "--", "test", "-w", WEB_ARTIFACT,
                                       allowed=(0, 1))[1] == 0,
        "service_writes_parent": command("runuser", "-u", "www-data", "--", "test", "-w",
                                         str(Path(WEB_ARTIFACT).parent), allowed=(0, 1))[1] == 0,
        "root_owned_runtime_readonly_config": config_protected,
        "unwanted_services": unwanted,
    }
    return observed == {
        "owner_uid": 0, "mode": "0640", "parent_owner_uid": 0, "parent_mode": "0750",
        "service_reads": True, "service_writes_file": False, "service_writes_parent": False,
        "root_owned_runtime_readonly_config": True,
        "unwanted_services": dict.fromkeys(unwanted, "inactive"),
    }, observed


CHECKS = {
    "AC-2-access": ("Team member reads; nonmember denied; root:nist-team 0640 file", account_access),
    "AC-2-policy": ("Locked operator, no sudo, expiry attributes and local PAM defaults", account_policy),
    "IA-2-policy": ("Effective SSH auth methods and PAM factor match each authorized account", ssh_policy),
    "AU-12-policy": ("Active kernel audit and scoped watch without reported lost records", audit_rules),
    "AU-12-event": ("Recent successful kernel event for the controlled team fixture", audit_event),
    "AU-12-auth": ("Recent accepted and rejected operator PAM authentications in the SSH journal", auth_events),
    "SC-7-policy": ("UFW default deny with only SSH and HTTP allowed inbound", firewall),
    "SI-2-policy": ("Daily update timers and Ubuntu security-only unattended origin", patch_policy),
    "CM-6-permissions": ("Apache reads root-owned content, cannot write content or config, and unused daemons are inactive", service_bits),
}


def evaluate(check_id):
    expected, test = CHECKS[check_id]
    try:
        passed, observed = test()
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        return unresolved(check_id, expected, type(exc).__name__, "ERROR")
    if passed is None:
        return unresolved(check_id, expected, observed)
    return result(check_id, expected, observed, passed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", required=True, choices=("baseline", "drift", "retest", "final"))
    parser.add_argument("--check", action="append", choices=CHECKS)
    options = parser.parse_args()
    if os.geteuid() != 0 or not Path("/etc/nist-assurance/disposable").is_file():
        parser.error("run as root on the marked disposable lab")
    raise SystemExit(emit(options.phase, [evaluate(key) for key in (options.check or CHECKS)]))


if __name__ == "__main__":
    main()
