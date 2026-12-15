# SPDX-License-Identifier: Apache-2.0

"""Exit 0 once a TCP connection to TARGET_IP:TARGET_PORT succeeds.

Retries for up to a minute, so a NetworkPolicy that is still being applied
can take effect first.
"""

import os
import socket
import sys
import time

TARGET = (os.environ["TARGET_IP"], int(os.environ["TARGET_PORT"]))
deadline = time.monotonic() + 60
while True:
    try:
        socket.create_connection(TARGET, timeout=4).close()
        print("reached")
        sys.exit(0)
    except OSError as error:
        if time.monotonic() > deadline:
            print(f"not reached: {error}")
            sys.exit(1)
        time.sleep(1)
