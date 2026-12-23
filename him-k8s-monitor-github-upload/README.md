# him-k8s-monitor-mcp

Zero-dependency Python MCP stdio server for read-only HIM K8s cluster monitoring via the him-web REST API.

This repository is the public source distribution for the **HIM K8s 集群监控** WorkBuddy connector. At runtime the server is downloaded by `uvx` and executed **locally on the user's machine** so it can reach intranet HIM clusters; no credentials or cluster traffic ever pass through GitHub.

## Run from GitHub (no PyPI needed)

```bash
uvx --from git+https://github.com/<owner>/him-k8s-monitor-mcp.git@v1.0.0 him-k8s-monitor-mcp
```

Use `@main` for the latest commit, `@v1.0.0` for a pinned release tag, or `@<commit>` for an exact revision. The repository root contains `pyproject.toml` defining the `him-k8s-monitor-mcp` console entry point.

## Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `HIM_SERVER` | yes | Cluster HTTPS base URL, e.g. `https://172.26.0.46` |
| `HIM_LOGIN_ACCOUNT` | yes | him-web account |
| `HIM_LOGIN_PASSWORD` | yes | him-web password |
| `HIM_INSECURE` | no | `true` (default) for self-signed intranet TLS |
| `HIM_CA_FILE` | no | Optional CA bundle for strict TLS verification |

Credentials are read only from the environment; no tool accepts a password argument.

## Tools

23 read-only MCP tools: `him_login`, `him_logout`, `him_catalog`, `him_summary`, `him_call_api`, plus 18 endpoint tools (`him_hosts`, `him_pods`, `him_alerts`, etc.).

## Local smoke test

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n' | \
  HIM_SERVER=https://127.0.0.1:18443 python3 src/him_k8s_monitor_mcp/server.py
```
