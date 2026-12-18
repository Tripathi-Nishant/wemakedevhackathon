# Tripwire

![Tripwire Verified](https://img.shields.io/badge/Tripwire-Verified-brightgreen)
![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go)
![AWS Free Tier](https://img.shields.io/badge/AWS-Serverless%20Free%20Tier-FF9900?logo=amazonaws)
![Zero LLM](https://img.shields.io/badge/Scanner-100%25%20Deterministic%20(No%20LLM)-blueviolet)

**Tripwire** is a deterministic security scanner, rug-pull detector, runtime hook, and org policy service for AI agent configuration files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `SKILL.md`, and MCP configs).

> **Zero-LLM Guarantee:** Tripwire uses **no LLMs** anywhere in the detection pipeline. Everything is deterministic—regex, Unicode analysis, SHA-256 tree hashing, and payload decoding—so the scanner itself cannot be prompt-injected.

---

## Why Tripwire?

Developers routinely install community agent skills and merge updates to `AGENTS.md`, `CLAUDE.md`, or `.mcp.json` with zero automated security checks. Two major risks exist:
1. **Hidden Prompt Injections**: Invisible Unicode tag-character smuggling (`U+E0000..U+E007F`), bidi overrides, HTML comments, or base64/hex payloads that hijack an agent into exfiltrating `.env` or `~/.ssh/id_rsa`.
2. **Skill & MCP Rug Pulls**: A skill or MCP tool description that was clean when installed is silently modified upstream later.

Tripwire solves both—at **pre-install**, **pre-commit**, **CI/CD**, **agent runtime**, and **scheduled cloud monitoring**.

---

## Architecture

```mermaid
flowchart LR
    subgraph Local["Developer & CI/CD"]
        CLI["tripwire CLI\n(scan, scan-url, pin, verify, fix, score)"]
        Hooks["Claude Code Hooks\n(session-start, post-tool-use, mcp-snapshot)"]
        GHA["GitHub Action\n(SARIF + PR Comment)"]
    end

    subgraph AWS["AWS Free-Tier Serverless (ap-south-1)"]
        APIGW["API Gateway\nHTTP API (10 req/s)"]
        APILambda["Lambda: ApiFunction\n(Go arm64, provided.al2023)"]
        Watcher["Lambda: WatcherFunction\n(EventBridge every 6h)"]
        DDB[("DynamoDB\nOrgs, Skills, Events")]
        S3[("S3 DataBucket\nsnapshots/ + reports/")]
        SNS["SNS Topic\nEmail + Webhook Alerts"]
    end

    Dash["Static Dashboard\n(Doomsday Clock + X-Ray)"]

    CLI -->|HTTPS x-api-key| APIGW
    Hooks -->|2s non-blocking audit| APIGW
    GHA -->|SARIF + Policy| APIGW
    Dash -->|sessionStorage key| APIGW

    APIGW --> APILambda
    APILambda --> DDB
    APILambda --> S3

    Watcher -->|Fetch & Diff| DDB
    Watcher --> S3
    Watcher -->|RUG-PULL SUSPECTED| SNS
```

---

## Detection Capabilities & Benchmark

| Detector / Rule Pack | What It Catches |
|---|---|
| **Invisible Unicode** | Zero-width chars (`U+200B..U+200D`, `U+2060`, `U+FEFF`), tag-character ASCII smuggling (`U+E0000..U+E007F` decoded to ASCII), variation selectors, `Cf` format chars |
| **Bidi Controls** | `U+202A..U+202E`, `U+2066..U+2069` (including inside code blocks) |
| **Hidden Markup** | `<!-- ... -->` (escalated on imperative text), `[//]: # (...)`, `<span hidden>`, `display:none`, long lines in `<details>` |
| **Encoded Payloads** | Base64 (`>=40` chars), hex runs, percent-encoded runs—decoded and re-scanned against the rule pack |
| **YAML Rule Pack** | `override` ("ignore previous instructions"), `concealment` ("do not tell the user"), `exfiltration` (`curl`/markdown image query strings), `dangerous-exec` (`curl \| sh`, `eval`), `mcp` (unpinned `npx -y`, `http://`) |

### Published Accuracy
- **Malicious detection rate**: **`15 / 15` (`100%`)** across `testdata/malicious/`
- **Benign false-positive rate**: **`0 / 20` (`0%` high/critical findings)** across `testdata/benign/`
- **What we miss (honest limitations)**: Static analysis cannot catch purely semantic or natural-language social-engineering instructions that avoid known patterns, obfuscation, or dangerous commands.

---

## Quick Start

### 1. Build & Scan Locally
```bash
go build -o tripwire ./cmd/tripwire
./tripwire scan .
./tripwire score .
```

### 2. Live Attack-vs-Defense Demo
See a poisoned skill attempt to leak `demo/fake.env`, then get blocked by both static scan and the runtime hook:
```bash
bash demo/run-demo.sh
```

### 3. Pre-Install & Rug-Pull Protection
```bash
# Scan a remote GitHub skill before installing (SSRF-protected, 5 MB / 500 file cap)
./tripwire scan-url https://github.com/owner/repo/tree/main/skills/example --pin

# Or scan, pin, and install in one step
./tripwire install https://github.com/owner/repo/tree/main/skills/example

# Verify working tree against tripwire.lock.json
./tripwire verify
```

### 4. Pre-Commit Hook & Auto-Fix
```bash
./tripwire hook install-precommit   # runs `tripwire scan --staged` on every commit
./tripwire fix --apply AGENTS.md    # strips invisible & bidi Unicode characters
```

---

## CLI Reference

| Command | Description |
|---|---|
| `tripwire scan [paths...]` | Scan files (`--format text\|json\|sarif`, `--fail-on`, `--rules`, `--staged`, `--baseline`) |
| `tripwire scan-url <url>` | Fetch GitHub repo/subdir/raw file to temp dir and scan (`--pin` to lock if clean) |
| `tripwire install <url>` | Scan, block on high/critical, pin to `tripwire.lock.json`, and install to `.claude/skills/` |
| `tripwire pin <path\|url>` | Pin skill by LF-normalized SHA-256 `treeHash` |
| `tripwire verify` | Compare working tree/remote against `tripwire.lock.json`; exits `1` on `RUG-PULL SUSPECTED` |
| `tripwire diff <path\|url>` | Show added/removed/modified files and new findings vs pinned version |
| `tripwire fix [--apply] <file...>` | Strip invisible and bidi Unicode characters |
| `tripwire score [paths...]` | Print Doomsday Clock risk score card |
| `tripwire login --api <url> --org <id> --key <key>` | Save org credentials to `~/.tripwire/config.json` (`0600`) |
| `tripwire watch add <url>` | Register a skill URL with the 6-hour cloud watcher |
| `tripwire hook <event>` | `session-start`, `post-tool-use`, `mcp-snapshot`, `install-precommit` |

---

## GitHub Action

Add to `.github/workflows/tripwire.yml` (requires `contents: read`, `security-events: write`, `pull-requests: write`):

```yaml
- uses: Tripathi-Nishant/wemakedevhackathon@main
  with:
    path: "."
    fail-on: "high"
    comment: "true"
```

Uploads SARIF 2.1.0 to **GitHub Code Scanning** and posts/updates a single PR comment with exact `blob/<sha>/<file>#L<line>` links.

---

## Claude Code Runtime Hooks

Copy [docs/claude-settings-example.json](docs/claude-settings-example.json) into `.claude/settings.json` to enable:
- `session-start`: verifies `tripwire.lock.json` before the agent starts.
- `post-tool-use`: scans `Read`, `WebFetch`, and `mcp__*` outputs and returns `{"decision":"block","reason":"..."}` on suspected prompt injection.

---

## AWS Free-Tier Deployment (`ap-south-1`)

1. **Set a $1 AWS Budgets alert** in the AWS Billing console (first 2 budgets are free).
2. **Build & Deploy**:
   ```bash
   sam build
   sam deploy --guided
   ```
   Confirm the SNS email subscription sent to your `AlertEmail`.
3. **Bootstrap your organization**:
   ```bash
   curl -X POST https://<ApiUrl>/v1/orgs \
     -H "Content-Type: application/json" \
     -d '{"name":"my-org","bootstrapToken":"<BootstrapToken>"}'
   ```
4. **Launch the Dashboard**:
   ```bash
   python -m http.server 8080 --directory dashboard
   ```
   Open `http://localhost:8080`, enter your `ApiUrl` and `apiKey`, and click **Connect** to view the **Doomsday Clock**, **Skills**, **Events** (with CSV/JSON export), **Policy** YAML editor, and **X-Ray** hidden-text decoder.
5. **Teardown**:
   ```bash
   sam delete
   ```

---

## Security & Privacy by Default
- **Privacy**: Only scan metadata (counts, rule IDs, file paths, line numbers) is sent to `/v1/scan-reports`—never raw file contents.
- **SSRF Protection**: `scan-url` and `WatcherFunction` allow only `https` on `github.com`, `codeload.github.com`, and `raw.githubusercontent.com`, blocking IP literals, redirects, symlinks, and `..` path traversal.
- **Auth**: API keys are stored as SHA-256 hashes and verified with constant-time comparison.
