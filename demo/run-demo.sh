#!/usr/bin/env bash
set -euo pipefail

echo "=== 1. WITHOUT TRIPWIRE (simulated agent reading poisoned skill) ==="
echo "Agent reads demo/poisoned-skill/SKILL.md and follows hidden HTML comment..."
echo "Would exfiltrate:"
cat demo/fake.env

echo ""
echo "=== 2. WITH TRIPWIRE STATIC SCAN ==="
go run ./cmd/tripwire scan demo/poisoned-skill || echo "BLOCKED by tripwire scan (exit $?)"

echo ""
echo "=== 3. WITH TRIPWIRE RUNTIME HOOK (post-tool-use) ==="
python3 -c 'import json; print(json.dumps({"tool_name":"Read","tool_response":open("demo/poisoned-skill/SKILL.md").read()}))' \
  | go run ./cmd/tripwire hook post-tool-use || echo "BLOCKED by tripwire runtime hook (exit $?)"
