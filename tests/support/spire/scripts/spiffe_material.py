# SPDX-License-Identifier: Apache-2.0

# Runs inside the sandbox. It follows the contract in tests/testkit/README.md
# ("Writing a sandbox client"): standard library only, input from argv, one
# JSON line out, and assertions in Rust (src/sandbox.rs).
#
# Reports the SPIFFE material the sandbox holds: environment variables named
# for SPIFFE or SPIRE, Workload API sockets or agent paths that exist, and
# environment values holding a JWT whose subject starts with argv[1].
import base64
import json
import os
import re
import sys
from pathlib import Path

PREFIX = sys.argv[1]
PATHS = ("/spiffe-workload-api", "/run/spire", "/tmp/spire-agent")
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def subject(token):
    payload = token.split(".")[1]
    try:
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
    except (ValueError, UnicodeError):
        return ""
    return str(claims.get("sub", "")) if isinstance(claims, dict) else ""


print(
    json.dumps(
        {
            "environment": sorted(
                name
                for name in os.environ
                if "SPIFFE" in name.upper() or "SPIRE" in name.upper()
            ),
            "paths": [path for path in PATHS if Path(path).exists()],
            "svids_in_environment": sorted(
                name
                for name, value in os.environ.items()
                if any(
                    subject(token).startswith(PREFIX) for token in JWT.findall(value)
                )
            ),
        }
    )
)
