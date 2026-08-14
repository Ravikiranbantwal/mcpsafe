# MCPSafe

Security and stress-testing CLI for live, running MCP (Model Context Protocol) servers.

## What this is

MCPSafe is a Python CLI that connects to a running MCP server (over stdio or HTTP) and runs it through a battery of automated checks — prompt-injection payloads, input fuzzing, load/concurrency tests, latency benchmarking, auth-bypass probes, and a long tail of more specific checks (SSRF via resource URIs, path traversal, SQL/command injection, deserialization, SSTI, session-token handling, and more). It's built to test *runtime behavior*, not just statically read a server's tool descriptions.

This is a solo-developed project (PyPI package, MIT-licensed) currently marked `Alpha` in its own package metadata. It's a real, working tool — the CLI runs, the test modules execute against actual MCP servers, and it produces JSON/HTML/SARIF reports (the `mcpsafe-reports/` folder in this repo contains real output from scans against servers like Stripe's, Cloudflare's, and Anthropic's reference implementations). But it's a one-person effort with a thin unit-test suite (a few dozen tests covering the core models and runner, not the individual attack modules) and no CI pipeline in the repo itself. Treat findings as a starting point for investigation, not a certified audit.

## Tech stack

- **Python** 3.11+
- **[click](https://click.palletsprojects.com/)** — CLI framework
- **[rich](https://rich.readthedocs.io/)** — terminal output (progress bars, tables, panels)
- **[mcp](https://pypi.org/project/mcp/)** — official Model Context Protocol SDK (stdio/HTTP session handling)
- **[httpx](https://www.python-httpx.org/)** — async HTTP client for HTTP/SSE transport
- **[anyio](https://anyio.readthedocs.io/)** — async concurrency primitives
- **[jinja2](https://jinja.palletsprojects.com/)** — renders the self-contained HTML report
- Build backend: **hatchling**
- Dev/test: **pytest**, **pytest-asyncio**, **black**, **ruff**

## Setup

Install from PyPI:

```bash
pip install mcpsafe
```

Or run from source:

```bash
git clone https://github.com/Ravikiranbantwal/mcpsafe
cd mcpsafe
pip install -e ".[dev]"
```

Run a scan (this is what the tool is for — point it at any MCP server):

```bash
# stdio server
mcpsafe scan "uvx mcp-server-git"

# HTTP server
mcpsafe scan "https://your-mcp-server.example.com/mcp" --transport http

# other useful commands
mcpsafe list-modules          # show test modules and counts
mcpsafe init                  # generate a commented mcpsafe.toml
mcpsafe compare a.json b.json # diff two scan reports
mcpsafe version
```

Run the project's own unit tests:

```bash
pytest tests/ -v
```

## Credentials for scanning authenticated servers

MCPSafe itself doesn't need any API keys or a `.env` file to run — there's no such file in this repo. If the *target* MCP server you're scanning requires authentication, pass credentials at scan time instead of storing them in the repo:

- `--header "Authorization=Bearer your_token_here"` for HTTP/SSE servers
- `--env YOUR_TOKEN=your_value` for stdio servers that read credentials from the environment

Never commit real tokens; `mcpsafe init` also warns you if a generated `mcpsafe.toml` config file contains credential-looking keys.