#!/usr/bin/env python3
"""Validate HTTP, network boundary and SSH behavior from the VirtualBox host."""

import argparse
import re
import socket
import sys
from contextlib import contextmanager
from http.client import RemoteDisconnected
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, build_opener

from report import emit, result, unresolved


HOST = "127.0.0.1"
HTTP = build_opener(ProxyHandler({}))


def request(port, path, timeout=3):
    try:
        with HTTP.open(f"http://{HOST}:{port}{path}", timeout=timeout) as response:
            return response.status, response.headers.get("Server"), response.read(16000)
    except HTTPError as exc:
        with exc:
            return exc.code, exc.headers.get("Server"), exc.read(16000)


def web(port):
    index, banner, index_body = request(port, "/files/")
    child, _, child_body = request(port, "/files/sample.txt")
    home, _, _ = request(port, "/")
    expected = "Existing indexless directory returns 403, same directory child and service root return 200"
    observation = {
        "index_status": index,
        "index_marker": b"Index of /files" in index_body,
        "child_status": child,
        "fixture_marker": b"synthetic artifact" in child_body.lower(),
        "home_status": home,
    }
    return [
        result("CM-6-web", expected, observation, (
            index == 403 and not observation["index_marker"] and child == home == 200 and observation["fixture_marker"]
        )),
        result("CM-6-header", "Server header is Apache without version detail",
               {"server_header": banner}, banner == "Apache"),
    ]


def boundary(port):
    expected = "Lab listener behind unauthorized guest TCP/8081 cannot return an HTTP response through NAT"
    try:
        status, _, _ = request(port, "/files/sample.txt")
    except (RemoteDisconnected, TimeoutError, ConnectionResetError) as exc:
        return result("SC-7-blocked", expected, {"failure": type(exc).__name__}, True)
    except URLError as exc:
        if isinstance(exc.reason, (TimeoutError, ConnectionResetError)):
            return result("SC-7-blocked", expected, {"failure": type(exc.reason).__name__}, True)
        raise
    return result("SC-7-blocked", expected, {"http_status": status}, False)


@contextmanager
def verified_transport(paramiko, options):
    known_hosts = paramiko.HostKeys(options.known_hosts)
    keys = known_hosts.lookup(f"[{HOST}]:{options.ssh_port}")
    if keys is None:
        raise ValueError("no pinned SSH host key")
    with socket.create_connection((HOST, options.ssh_port), timeout=6) as sock:
        with paramiko.Transport(sock) as transport:
            transport.start_client(timeout=6)
            remote = transport.get_remote_server_key()
            if keys.get(remote.get_name()) != remote:
                raise ValueError("SSH host key did not match the pinned key")
            yield transport


def ssh(options, otp):
    import paramiko

    key = paramiko.Ed25519Key.from_private_key_file(options.operator_key)
    account = "lab-operator"
    with verified_transport(paramiko, options) as transport:
        try:
            transport.auth_password(account, "invalid-test-credential", fallback=False)
            password = {"accepted": transport.is_authenticated(), "method_unavailable": False}
        except paramiko.BadAuthenticationType as exc:
            password = {"accepted": False, "method_unavailable": "password" not in exc.allowed_types}
    with verified_transport(paramiko, options) as transport:
        remaining = transport.auth_publickey(account, key)
        partial = {"authenticated": transport.is_authenticated(), "remaining_methods": remaining}
    def test_code(code):
        saw_verification = False

        def answer(title, instructions, prompts):
            nonlocal saw_verification
            if not prompts:
                return []
            if len(prompts) == 1 and not prompts[0][1] and "verification" in prompts[0][0].lower():
                saw_verification = True
                return [code]
            return [""] * len(prompts)

        with verified_transport(paramiko, options) as transport:
            transport.auth_publickey(account, key)
            try:
                transport.auth_interactive(account, answer)
            except paramiko.AuthenticationException:
                return {"challenge_observed": saw_verification, "authenticated": False}
            authenticated = transport.is_authenticated()
            observed = {"challenge_observed": saw_verification, "authenticated": authenticated}
            if authenticated:
                with transport.open_session(timeout=6) as channel:
                    channel.settimeout(6)
                    channel.exec_command("id -un")
                    observed["operator_identity_confirmed"] = channel.makefile("rb").read(128).decode().strip() == account
                    observed["command_exit"] = channel.recv_exit_status()
            return observed

    invalid = "000000" if otp != "000000" else "000001"
    bad = test_code(invalid)
    good = test_code(otp)

    return [
        result("IA-2-password-only", "The server does not offer password authentication",
               password, password == {"accepted": False, "method_unavailable": True}),
        result("IA-2-key-only", "The accepted key starts partial authentication without opening a session",
               partial, partial == {"authenticated": False, "remaining_methods": ["keyboard-interactive"]}),
        result("IA-2-bad-otp", "A valid key with an invalid verification code is rejected",
               bad, bad == {"challenge_observed": True, "authenticated": False}),
        result("IA-2-valid-otp", "A valid key and correct code return the operator identity over SSH",
               good, good == {"challenge_observed": True, "authenticated": True,
                              "operator_identity_confirmed": True, "command_exit": 0}),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", required=True, choices=("baseline", "drift", "retest", "final"))
    parser.add_argument("--check", action="append", required=True, choices=("web", "boundary", "ssh"))
    parser.add_argument("--web-port", type=int, default=28080)
    parser.add_argument("--boundary-port", type=int, default=28081)
    parser.add_argument("--ssh-port", type=int, default=22220)
    parser.add_argument("--operator-key")
    parser.add_argument("--known-hosts")
    options = parser.parse_args()
    observations = []
    if "web" in options.check:
        try:
            observations.extend(web(options.web_port))
        except (OSError, URLError) as exc:
            observations.append(unresolved("CM-6-web", "HTTP probe completes", type(exc).__name__, "ERROR"))
    if "boundary" in options.check:
        try:
            observations.append(boundary(options.boundary_port))
        except (OSError, URLError) as exc:
            observations.append(unresolved("SC-7-blocked", "Host NAT probe can reach boundary",
                                            type(exc).__name__, "ERROR"))
    if "ssh" in options.check:
        if not (options.operator_key and options.known_hosts):
            parser.error("--operator-key and --known-hosts are required for SSH")
        otp = sys.stdin.readline().strip()
        if not re.fullmatch(r"\d{6}", otp):
            parser.error("supply the current lab verification code on stdin")
        try:
            import paramiko
        except ImportError:
            observations.append(unresolved("IA-2-client", "Paramiko installed for SSH probes", "Missing dependency",
                                            "ERROR"))
        else:
            try:
                observations.extend(ssh(options, otp))
            except paramiko.AuthenticationException:
                observations.append(result("IA-2-valid-otp", "A valid key and current code open a session",
                                           {"authenticated": False}, False))
            except (OSError, paramiko.SSHException, ValueError) as exc:
                observations.append(unresolved("IA-2-client", "SSH probe completed over a pinned host key",
                                                type(exc).__name__, "ERROR"))
    raise SystemExit(emit(options.phase, observations))


if __name__ == "__main__":
    main()
