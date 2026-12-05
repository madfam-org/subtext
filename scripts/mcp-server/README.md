# Subtext signal taxonomy MCP

`get_signal_taxonomy_counts` takes no arguments. It returns how many signal
types Subtext defines in total (`total_signal_types`) and, in source order, the
name of each signal group with its count (`groups[].group`,
`groups[].signal_types`). It returns no signal names, descriptions, thresholds
or any session data.

The taxonomy is the `SignalType` enum in
[`src/subtext/core/models.py`](../../src/subtext/core/models.py), which is
public in this repository. The API route that lists signal types requires a
signed-in user, so this local stdio server reads the enum from this checkout
instead of over HTTP. It makes no network requests. It tokenizes that one fixed
file without importing or executing it, refuses a file over 128 KiB, and
refuses any enum body other than a docstring, `# <Group> signals` header
comments and `NAME = "value"` members. Calls with any argument, and calls to
any other tool name, are refused.

Use Python 3.11 or later and [uv](https://docs.astral.sh/uv/). Run from the
repository root.

```bash
uv run --locked --project scripts/mcp-server python scripts/mcp-server/server.py
```

Use absolute paths when configuring an MCP client that starts processes from
another directory.

```json
{
  "mcpServers": {
    "subtext-signal-taxonomy": {
      "command": "uv",
      "args": [
        "run",
        "--locked",
        "--project",
        "/path/to/subtext/scripts/mcp-server",
        "python",
        "/path/to/subtext/scripts/mcp-server/server.py"
      ]
    }
  }
}
```

Run the offline tests from the repository root.

```bash
uv run --locked --project scripts/mcp-server python -m pytest -q scripts/mcp-server
```
