#!/bin/sh
# Usage: scripts/e2e-claude.sh <fixture> <output folder> [prompt]
# One fresh, read-only Claude Code session on a new copy of a sample app.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)/$1
mkdir -p "$work" "$2"
out=$(cd "$2" && pwd)
node "$repo/scripts/make-fixture.mjs" "$1" "$work"
mkdir -p "$work/.claude/skills"
cp -R "$repo/skills/check-app-security" "$work/.claude/skills/"
cd "$work"
claude -p "${3:-is my app safe to launch?}" \
  --setting-sources project --strict-mcp-config --no-session-persistence \
  --allowedTools "Read,Grep,Glob,Agent,Skill,Bash(node *scan.mjs*),Bash(git status*),Bash(git log*),Bash(npm ls*)" \
  --disallowedTools "Edit,Write,WebFetch,WebSearch" \
  --output-format stream-json --verbose < /dev/null > "$out/stream.jsonl" || echo "claude exited $?" >&2
git status --short > "$out/git-status.txt"
node -e '
const lines=require("fs").readFileSync(process.argv[1],"utf8").trim().split("\n").map(l=>JSON.parse(l));
const r=lines.findLast(l=>l.type==="result");
const tools=lines.flatMap(l=>l.type==="assistant"?l.message.content.filter(c=>c.type==="tool_use").map(c=>c.name):[]);
const count={};tools.forEach(t=>count[t]=(count[t]||0)+1);
console.log(JSON.stringify({seconds:Math.round(r.duration_ms/1000),cost:r.total_cost_usd,tools:count,denied:(r.permission_denials||[]).length}));
console.log(r.result);' "$out/stream.jsonl" > "$out/report.txt"
