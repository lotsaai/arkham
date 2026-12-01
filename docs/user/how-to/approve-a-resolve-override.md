# How to let an agent ask for a resolve override

This guide shows you how to approve an agent's request to point a granted hostname at a test server. You need a running `arkham daemon` and an agent started with `arkham agent`.

arkham swaps a real credential in only toward hosts it resolves itself. An agent that points a granted name at a mock server through `/etc/hosts` or `--resolve` reaches that server with its decoy, and the request fails. Only you can change where arkham resolves a name: the agent asks, you approve.

## 1. The agent asks

Inside the sandbox, the agent runs:

```sh
/arkham/bin/arkham request resolve api.example.com 127.0.0.1 --reason "mock API for the integration tests"
```

The `arkham-escalate` skill tells the agent when to do this, and to tell you in chat that a request is pending. Install it into your agent with:

```sh
npx skills add casualjim/arkham --skill arkham-escalate
```

## 2. Review pending requests

On the host:

```sh
arkham approve
```

```text
sandbox 4242: /home/you/project (workspace-write)
  4242/1765800000000-1a2b3c4d  resolve api.example.com to 127.0.0.1
    reason: mock API for the integration tests
```

Check the name and the addresses. While the override stands, the real credential for that host goes to those addresses.

## 3. Approve or reject

```sh
arkham approve 4242/1765800000000-1a2b3c4d
```

writes the override into the requesting project's config and reloads its sandbox. Add `--scope global` to write the global config instead, for every project.

```sh
arkham approve --reject 4242/1765800000000-1a2b3c4d
```

removes the request and changes nothing.

## 4. Remove the override

Delete the name from `[proxy.resolve]` in the config the approval wrote. Restart the daemon to apply the change to open sandboxes.
