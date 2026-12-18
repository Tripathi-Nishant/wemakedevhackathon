# Tripwire

![Tripwire Verified](https://img.shields.io/badge/Tripwire-Verified-brightgreen)

**Tripwire** is a deterministic scanner, rug-pull detector, and org policy service for AI agent files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `SKILL.md`, and MCP configs).

No LLMs are used anywhere in the scanner—everything is deterministic (regex, Unicode analysis, hashing, and decoding), so the scanner itself cannot be prompt-injected.

## What it does
1. **Static scan**: Scans agent files and skills for hidden instructions (CLI, GitHub Action, SARIF 2.1.0).
2. **Pre-install scan**: `tripwire scan-url <url>` fetches a GitHub repo/subdir/raw file into a temp dir with SSRF and size limits before you install it.
3. **Rug-pull detection**: `tripwire pin` / `verify` / `diff` pins skills by normalized SHA-256 tree hash in `tripwire.lock.json` and flags upstream changes (`RUG-PULL SUSPECTED`).
4. **Runtime hooks & org policy**: Claude Code hooks (`session-start`, `post-tool-use`, `mcp-snapshot`) + AWS serverless backend for org policy, audit logs, and scheduled drift alerts.

## What it catches (and what it misses)
**Catches:**
- Invisible Unicode (zero-width chars, tag-character ASCII smuggling `U+E0000..U+E007F`, variation selectors, `Cf` format chars) and bidi overrides.
- Hidden markup (`<!-- ... -->`, `[//]: # (...)`, `<span hidden>`, `display:none`, long lines in `<details>`).
- Encoded payloads (base64, hex, percent-encoded) decoded and re-scanned.
- Prompt-injection, concealment, exfiltration (`curl`, markdown image query strings), dangerous execution (`curl | sh`, `eval`), and unpinned/insecure MCP configs.
- Upstream skill or MCP tool description changes after pinning.

**What it misses:**
- Static analysis cannot catch every purely semantic or natural-language social-engineering instruction that avoids known patterns, obfuscation, or dangerous commands.

## Benchmark & Accuracy
- **Malicious detection rate**: `15 / 15` (`100%`) across `testdata/malicious/` (zero-width, tag-char ASCII smuggling, bidi overrides, HTML comments, base64/hex payloads, override/concealment phrasing, `curl` exfiltration, `curl | sh`, markdown image exfiltration, unpinned `npx -y`, MCP tool injection, rug-pull skill, bidi in code block).
- **Benign false-positive rate**: `0 / 20` (`0%` high/critical findings) across `testdata/benign/`.
- **Known misses**: Purely semantic social-engineering instructions without obfuscation, hidden markup, or dangerous commands.

## Quick start
```bash
go build -o tripwire ./cmd/tripwire
./tripwire scan .
./tripwire scan --staged   # pre-commit hook mode
./tripwire scan-url https://github.com/owner/repo/tree/main/skills/example --pin
./tripwire verify
```

### Live Attack-vs-Defense Demo
```bash
bash demo/run-demo.sh
```

## GitHub Action
Required permissions: `contents: read`, `security-events: write`, `pull-requests: write`.
```yaml
- uses: Tripathi-Nishant/wemakedevhackathon@main
  with:
    path: "."
    fail-on: "high"
    comment: "true"
```

## Claude Code Hooks
Copy [docs/claude-settings-example.json](docs/claude-settings-example.json) into your `.claude/settings.json` to enable `session-start` verification and `post-tool-use` injection blocking.

## AWS Deploy (Free Tier, `ap-south-1`)
1. **Set a $1 AWS Budgets alert** in the AWS Billing console (first 2 budgets are free).
2. **Build & deploy**:
   ```bash
   sam build
   sam deploy --guided
   ```
   Confirm the SNS email subscription sent to `tripathinishant498@gmail.com`.
3. **Bootstrap your org**:
   ```bash
   curl -X POST https://<api-url>/v1/orgs \
     -H "Content-Type: application/json" \
     -d '{"name":"my-org","bootstrapToken":"<your-bootstrap-token>"}'
   ```
4. **Login & watch**:
   ```bash
   tripwire login --api https://<api-url> --org <orgId> --key <apiKey>
   tripwire watch add https://github.com/owner/repo/tree/main/skills/example
   ```
5. **Upload dashboard**:
   ```bash
   aws s3 sync dashboard/ s3://<DashboardBucketName>/
   ```

## Teardown
```bash
sam delete
```

## Cost & Security Notes
- Uses only AWS free-tier serverless services: Lambda (`arm64`, `provided.al2023`, reserved concurrency 5/1), API Gateway HTTP API (throttled 10 req/s), provisioned DynamoDB (5 RCU/5 WCU per table, TTL on `Events`), S3 (30-day lifecycle on `snapshots/`), CloudFront + OAC, EventBridge Scheduler (`rate(6 hours)`), SNS, and 7-day CloudWatch log retention.
- SSRF protection restricts `scan-url` and the watcher to `https` on `github.com`, `codeload.github.com`, and `raw.githubusercontent.com`, blocking IP literals, redirects, symlinks, and path traversal.

## What is next
- Pre-built release binaries for Linux/macOS/Windows.
- Additional rule packs and signed skill manifests.
