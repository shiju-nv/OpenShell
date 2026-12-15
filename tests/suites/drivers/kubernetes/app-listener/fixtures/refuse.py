# SPDX-License-Identifier: Apache-2.0

"""Exit 1 if any of three TCP connections to TARGET_IP:TARGET_PORT succeeds."""

import os
import socket
import sys

TARGET = (os.environ["TARGET_IP"], int(os.environ["TARGET_PORT"]))
for _ in range(3):
    try:
        socket.create_connection(TARGET, timeout=4).close()
    except OSError as error:
        print(f"refused: {error}")
        continue
    print("reached the listener")
    sys.exit(1)
