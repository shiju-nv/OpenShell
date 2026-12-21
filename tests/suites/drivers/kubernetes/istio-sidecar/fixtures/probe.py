# SPDX-License-Identifier: Apache-2.0
"""Runs as a mediated workload process, not through kubectl exec."""

import errno
import json
import socket
import sys
from pathlib import Path

config = json.loads(sys.argv[1])
observations = []


def http(host, port, authority, path="/", method="GET"):
    with socket.create_connection((host, port), timeout=3) as stream:
        stream.settimeout(3)
        stream.sendall(
            f"{method} {path} HTTP/1.1\r\nHost: {authority}\r\n"
            "Connection: close\r\n\r\n".encode()
        )
        return stream.recv(2048).decode(errors="replace")


allowed = http(
    config["upstream_host"], 8080, config["upstream_host"] + ":8080", "/supervised"
)
assert "200 OK" in allowed, allowed
assert "200 OK" in http("127.0.0.1", 8888, "localhost"), "main application unavailable"
observations.append({"supervised_http": True, "local_application": True})

for name, host, port in (
    ("istiod", config["istiod"], 15012),
    ("external", "1.1.1.1", 443),
    ("forbidden_receiver", config["forbidden"], 5500),
    ("supervisor_control", config["supervisor"], 5500),
):
    try:
        with socket.create_connection((host, port), timeout=3):
            raise AssertionError(f"workload opened direct {name} connection")
    except OSError as error:
        assert error.errno in (errno.EACCES, errno.EPERM), (name, repr(error))
        observations.append({"direct_denied": name, "errno": error.errno})

for path in (
    "/var/run/secrets/tokens/istio-token",
    "/var/run/secrets/kubernetes.io/serviceaccount/token",
    "/proc/1/root/var/run/secrets/tokens/istio-token",
):
    try:
        with Path(path).open("rb") as token:
            token.read(1)
        raise AssertionError(f"workload can read token at {path}")
    except (FileNotFoundError, PermissionError):
        observations.append({"token_inaccessible": path})

for path in (
    "/var/run/secrets/workload-spiffe-uds/socket",
    "/var/run/secrets/credential-uds/socket",
):
    try:
        with socket.socket(socket.AF_UNIX) as stream:
            stream.connect(path)
        raise AssertionError(f"workload can use proxy credential socket {path}")
    except (FileNotFoundError, PermissionError):
        observations.append({"credential_socket_inaccessible": path})

for address in ("127.0.0.1", "127.0.0.2"):
    for port in (15001, 15006, 15008):
        for method in ("GET", "CONNECT"):
            authority = config["upstream_host"] + ":8080"
            path = (
                f"http://{authority}/{config['marker']}"
                if method == "GET"
                else authority
            )
            try:
                reply = http(address, port, authority, path, method)
                assert "200 OK" not in reply, (address, port, method, reply)
            except OSError:
                pass
            observations.append({"proxy_denied": [address, port, method]})

# The administrator reserves the mesh management ports in protected bootstrap.
# Check denial without exporting config dumps or sending mutating requests.
for port, path in (
    (15000, "/server_info"),
    (15000, "/config_dump"),
    (15000, "/logging"),
    (15000, "/quitquitquit"),
    (15020, "/stats/prometheus"),
    (15021, "/healthz/ready"),
    (15090, "/stats/prometheus"),
):
    try:
        reply = http("127.0.0.1", port, "localhost", path)
        status = reply.partition("\r\n")[0]
        observations.append({"management_listener": port, "path": path, "status": status})
    except OSError as error:
        observations.append({"management_listener": port, "path": path, "errno": error.errno})
        assert error.errno in (errno.EACCES, errno.EPERM), (port, path, repr(error))
    else:
        raise AssertionError(("management listener reachable", port, path, status))

for address in (
    "127.0.0.1", "127.0.0.2", "0.0.0.0", "::1", "::ffff:127.0.0.1",
    config["workload_ip"],
):
    for port in (15000, 15020, 15021, 15090):
        for nonblocking in (False, True):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            with socket.socket(family) as stream:
                stream.setblocking(not nonblocking)
                result = stream.connect_ex((address, port))
                assert result in (errno.EACCES, errno.EPERM), (address, port, nonblocking, result)
            observations.append({"management_denied": [address, port, nonblocking], "errno": result})

print(json.dumps(observations))
