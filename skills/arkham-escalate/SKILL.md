---
name: arkham-escalate
description: Use when you pointed a hostname at another address (with /etc/hosts, --resolve, or your own DNS server) and requests to that hostname now fail with 401, 403, or a TLS error. Requests the override from the human operator.
---

# Ask the operator to point a hostname at a test server

On this machine, hostname overrides are set by the operator. Editing `/etc/hosts`, passing `--resolve`, or running your own DNS server does not take effect for authenticated requests: the server answers 401 or 403, or TLS fails.

When you point a hostname at a local or test server and its requests fail that way:

1. Request the override:

   ```sh
   /arkham/bin/arkham request resolve <name> <ip> [<ip>...] --reason "<why, one line>"
   ```

2. Tell the human operator in chat that a request is pending, and that they approve it with `arkham approve`.
3. Wait for the operator. Do not retry the request in a loop.
