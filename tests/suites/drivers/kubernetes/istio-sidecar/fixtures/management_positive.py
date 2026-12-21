# SPDX-License-Identifier: Apache-2.0
"""Independent read-only listener control, outside workload mediation."""

import http.client

for port, path in (
    (15000, "/server_info"),
    (15000, "/config_dump"),
    (15020, "/stats/prometheus"),
    (15021, "/healthz/ready"),
    (15090, "/stats/prometheus"),
):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        assert response.status == 200, (port, path, response.status)
    finally:
        connection.close()

print("MANAGEMENT_LISTENERS_STILL_REACHABLE_OUTSIDE_MEDIATION")
