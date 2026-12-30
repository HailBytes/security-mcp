# HailBytes Security MCP

[![HailBytes Security MCP on Glama](https://glama.ai/mcp/servers/HailBytes/security-mcp/badge)](https://glama.ai/mcp/servers/HailBytes/security-mcp)

A remote [Model Context Protocol](https://modelcontextprotocol.io) server that gives AI agents 21 security tools backed by the nine [HailBytes security APIs](https://rapidapi.com/organization/hailbytes1): CVSS scoring, CVE lookup with CISA KEV and EPSS, website security headers and CSP grading, SBOM vulnerability scanning and diffing, pentest scope checking, password strength and generation, phishing-simulation template linting, SPF/DKIM/DMARC email security, CAIQ-Lite questionnaire validation and MCP config security scanning.

It runs on Cloudflare Workers. There is nothing to install: point your MCP client at the URL and send your own RapidAPI key.

```
https://hailbytes-security-mcp.hailbytes.workers.dev/mcp
```

- Transport: Streamable HTTP (`POST /mcp`, JSON responses, stateless). Protocol versions `2025-06-18`, `2025-03-26` and `2024-11-05`.
- Auth: optional for the seven free tools (see [Without a key](#tools-that-work-without-a-key)). Other tools need your RapidAPI key, as `X-RapidAPI-Key: <key>` or `Authorization: Bearer <key>`.
- `tools/list` works without a key, so you can browse the tools first.

## Get a free RapidAPI key

1. Open the listing of each HailBytes API you want to use, for example [rapidapi.com/hailbytes1-hailbytes-default/api/cvss-calculator1](https://rapidapi.com/hailbytes1-hailbytes-default/api/cvss-calculator1), and subscribe to its free **Basic** plan. Each tool uses one API (see the table below), and each API needs its own subscription. Your key is the same for all of them.
2. Copy your key from the `X-RapidAPI-Key` field in any API's playground.

Tool calls count as normal usage of your RapidAPI plans. If a tool says you are not subscribed, subscribe to the API named in the message. The listing page of each API is `https://rapidapi.com/hailbytes1-hailbytes-default/api/<slug>`; the slug is in the table below.

## Set up your client

Replace `YOUR_KEY` with your RapidAPI key.

### Claude Code

```sh
claude mcp add --transport http hailbytes-security https://hailbytes-security-mcp.hailbytes.workers.dev/mcp --header "X-RapidAPI-Key: YOUR_KEY"
```

### Claude Desktop

Claude Desktop connects to remote servers through [`mcp-remote`](https://www.npmjs.com/package/mcp-remote). Edit `claude_desktop_config.json` (Settings > Developer > Edit Config):

```json
{
  "mcpServers": {
    "hailbytes-security": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://hailbytes-security-mcp.hailbytes.workers.dev/mcp",
        "--header",
        "X-RapidAPI-Key:${RAPIDAPI_KEY}"
      ],
      "env": { "RAPIDAPI_KEY": "YOUR_KEY" }
    }
  }
}
```

(`X-RapidAPI-Key:${RAPIDAPI_KEY}` has no space after the colon on purpose: it avoids an argument-quoting bug in some clients on Windows.)

### Cursor

`~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

```json
{
  "mcpServers": {
    "hailbytes-security": {
      "url": "https://hailbytes-security-mcp.hailbytes.workers.dev/mcp",
      "headers": { "X-RapidAPI-Key": "YOUR_KEY" }
    }
  }
}
```

### VS Code (GitHub Copilot agent mode)

`.vscode/mcp.json`. The `inputs` entry prompts for the key once and stores it securely:

```json
{
  "inputs": [
    { "type": "promptString", "id": "rapidapi-key", "description": "RapidAPI key", "password": true }
  ],
  "servers": {
    "hailbytes-security": {
      "type": "http",
      "url": "https://hailbytes-security-mcp.hailbytes.workers.dev/mcp",
      "headers": { "X-RapidAPI-Key": "${input:rapidapi-key}" }
    }
  }
}
```

### Other clients

Any client that supports Streamable HTTP and custom headers works: use the URL above and the `X-RapidAPI-Key` header. Clients that only support stdio can use `npx mcp-remote <url> --header "X-RapidAPI-Key:<key>"`.

### Local stdio server

The same server also runs locally over stdio, with no hosted hop: keyed tool calls go straight from your machine to the HailBytes APIs on RapidAPI, and the free tools go to HailBytes' free endpoint.

```sh
git clone https://github.com/HailBytes/security-mcp && cd security-mcp
npm ci && npm run build:stdio
RAPIDAPI_KEY=<your key> node dist/stdio.js
```

`RAPIDAPI_KEY` is optional: without it the seven free tools still work. `HAILBYTES_PUBLIC_API_BASE` overrides the free endpoint's base URL, for example to point at a local copy of it.

In a client config, use `"command": "node"`, `"args": ["/path/to/security-mcp/dist/stdio.js"]` and, for keyed tools, `"env": { "RAPIDAPI_KEY": "<your key>" }`.

## Tools

All tools are read-only. Tools marked "internet" reach third-party sources (cve.org, CISA KEV, FIRST EPSS, OSV.dev, DNS, the website you scan, Have I Been Pwned). The "Slug" column is the API's listing page: `https://rapidapi.com/hailbytes1-hailbytes-default/api/<slug>`.

| Tool | What it does | API | Slug | Internet | Without a key |
|---|---|---|---|---|---|
| `cvss_score` | Score a CVSS v4.0/v3.1/v3.0/v2.0 vector, or build one from metric values | CVSS Calculator | `cvss-calculator1` | | vector form only |
| `cvss_batch` | Score up to 100 vectors at once | CVSS Calculator | `cvss-calculator1` | | no |
| `cve_lookup` | One CVE: cve.org record, CWE, CVSS, SSVC, CISA KEV, EPSS and patch priority | CVSS Calculator | `cvss-calculator1` | yes | yes |
| `cve_prioritize` | Rank up to 100 CVEs by KEV, EPSS and CVSS | CVSS Calculator | `cvss-calculator1` | yes | no |
| `security_headers_scan` | Fetch a public URL and grade its security headers A+ to F, with fix snippets | Security Headers Analyzer | `security-headers-analyzer1` | yes | yes |
| `security_headers_analyze` | Grade headers you already have, without fetching | Security Headers Analyzer | `security-headers-analyzer1` | | no |
| `csp_evaluate` | Evaluate a Content-Security-Policy for bypasses and mistakes | Security Headers Analyzer | `security-headers-analyzer1` | | yes |
| `sbom_scan` | Find known vulnerabilities in a CycloneDX/SPDX SBOM, with upgrade versions; SARIF/OpenVEX/Markdown | SBOM Diff | `sbom-diff` | yes | no |
| `sbom_diff` | Diff two SBOMs with an optional release-gate policy | SBOM Diff | `sbom-diff` | yes (with `enrich`) | no |
| `sbom_quality` | Score an SBOM against the NTIA minimum elements | SBOM Diff | `sbom-diff` | | no |
| `scope_check` | Check hosts, IPs and URLs against an authorised scope | Attack Surface Scope Parser | `attack-surface-scope-parser` | | no |
| `scope_resolve` | Resolve hostnames and check names and IPs against a scope; dangling CNAMEs | Attack Surface Scope Parser | `attack-surface-scope-parser` | yes | no |
| `password_analyze` | Strength, crack times, policy check and optional breach check of a candidate password | Password Strength Analyzer | `password-strength-analyzer3` | yes (with `checkBreach`) | no |
| `password_generate` | Generate random passwords, passphrases or PINs that meet a policy | Password Strength Analyzer | `password-strength-analyzer3` | yes (with `checkBreach`) | yes |
| `phishing_lint` | Lint a GoPhish phishing-simulation template | Phishing Template Linter | `phishing-template-linter` | | no |
| `phishing_preview` | Render a GoPhish template for a sample recipient | Phishing Template Linter | `phishing-template-linter` | | no |
| `email_security_check` | SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI and DNSSEC for a domain, with a grade | DMARC SPF DKIM Checker | `dmarc-spf-dkim-checker1` | yes | yes |
| `email_security_batch` | The same for up to 10 domains | DMARC SPF DKIM Checker | `dmarc-spf-dkim-checker1` | yes | no |
| `caiq_validate` | Validate a CSA CAIQ-Lite questionnaire response | CAIQ-Lite Questionnaire Validator | `caiq-lite-questionnaire-validator` | | no |
| `caiq_diff` | Compare two CAIQ-Lite responses: improvements and regressions | CAIQ-Lite Questionnaire Validator | `caiq-lite-questionnaire-validator` | | no |
| `mcp_config_scan` | Scan an MCP server config, tools/list response or client config for security issues | MCP Server Security Scanner | `mcp-server-security-scanner` | | yes |

### Tools that work without a key

Seven tools answer without a RapidAPI key, through HailBytes' free public endpoint: `cvss_score` (vector form), `cve_lookup`, `security_headers_scan`, `csp_evaluate`, `password_generate`, `email_security_check` and `mcp_config_scan`. They are rate limited per IP, and their answers include a `freeTier` note.

**Keyless calls send their arguments to HailBytes' API.** That is the free endpoint's only purpose: it runs the same code as the keyed API. Do not send credentials or private data to a free tool. Anything else, including inputs the free endpoint does not accept (for example `cvss_score` with `metrics`), asks for a key and names the API listing to subscribe to.

Results are the API's JSON response, pretty-printed as text (truncated at about 100 KB with a note) and, untruncated, as `structuredContent`. Results from the free endpoint carry a `freeTier` object. Every tool declares an `outputSchema` (MCP 2025-06-18) describing the key response fields.

### Try it

Once connected, ask your agent things like:

- "Is CVE-2024-3400 being exploited, and how urgently should we patch it?"
- "Grade the security headers of https://example.com and give me the nginx config to fix them."
- "Can someone spoof email from example.com?"
- "Scan this SBOM for vulnerabilities and tell me what to upgrade."
- "Are these hosts in our pentest scope?"
- "Check my claude_desktop_config.json for security problems."

## Privacy

- This server stores nothing and logs nothing. It forwards each keyed tool call to RapidAPI, which passes it to the HailBytes API, and returns the answer. Workers request logging is turned off so your key, which travels in a header, is not recorded.
- Keyless calls of the seven free tools are sent to HailBytes' free endpoint with their arguments, and your network address is passed along so the rate limit is per user. The endpoint logs one line per call with the client and route names, never the arguments.
- Your key is only sent to RapidAPI, and is never included in tool results or error messages.
- `password_analyze` sends the password to the Password Strength Analyzer API, which never stores, logs or echoes the password; the optional breach check uses Have I Been Pwned's k-anonymity range API, so only the first 5 hex characters of the password's SHA-1 hash leave the API. Even so, use it to check candidate or generated passwords and policies, not people's live credentials.
- RapidAPI's own terms and privacy policy apply to your account and usage there.

## Raw protocol example

```sh
curl -s https://hailbytes-security-mcp.hailbytes.workers.dev/mcp \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Key: YOUR_KEY" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cvss_score","arguments":{"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}'
```

`GET /` and `GET /health` return a JSON description of the server with setup instructions. `GET /mcp` returns 405: the server is stateless and does not open an SSE stream.

## Development

```sh
npm install
npm run typecheck   # tsc --noEmit
npm test            # vitest run (fake fetch, no network)
npm run dev         # wrangler dev, http://localhost:8787/mcp
npm run deploy      # wrangler deploy
npm run build:stdio # esbuild -> dist/stdio.js (stdio transport)
```

The server is hand-rolled JSON-RPC 2.0 with no MCP SDK, to keep the Worker small. Tools are defined in [`src/tools.ts`](src/tools.ts), each mapped to one API host, method and path; [`src/index.ts`](src/index.ts) handles the protocol and forwarding. [`server.json`](server.json) is the entry for the official MCP Registry.

## License

[MIT](LICENSE) © HailBytes

## Try it on Glama

The server is listed on [Glama](https://glama.ai/mcp/servers/HailBytes/security-mcp), where you can browse its tools and quality score and test it in the browser with the [MCP Inspector](https://glama.ai/mcp/inspector) before adding it to your client.
