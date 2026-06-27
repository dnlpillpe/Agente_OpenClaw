---
name: security-ports
description: Analyze open ports and listening services on the local system. Use when the user asks about open ports, network services, listening sockets, exposed services, or basic network security.
---

When activated:

1. Execute:

```bash
ss -tulnp

```
2. Analyze the output.
3. Identify: Open TCP ports, Open UDP ports, Services listening on each port
4. Generate a concise security summary
5. Highlight unusual ports or services it found
6. Present findings in a readable report
