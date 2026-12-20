"""Runs the scanner, HoleCheck or plain Claude on the benchmark apps.

python3 bench/run.py scanner <run name>
python3 bench/run.py plain|product <run name> --apps a,b --total-usd 12
"""
import argparse, json, os, shutil, subprocess, tempfile, threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from common import REPO, RUNS, SCANNER, app_dir, apps

SCHEMA = {
    "type": "object", "required": ["findings"], "additionalProperties": False,
    "properties": {"findings": {"type": "array", "items": {
        "type": "object", "additionalProperties": False,
        "required": ["file", "line", "cwe", "severity", "problem"],
        "properties": {
            "file": {"type": "string", "description": "path from the project root"},
            "line": {"type": "integer"},
            "cwe": {"type": "string", "pattern": "^CWE-[0-9]+$", "description": "the most specific one that applies"},
            "severity": {"enum": ["critical", "high", "medium", "low"]},
            "problem": {"type": "string"},
        }}}}}

# Both sides get this text. Only the product side also has the skill.
TASK = """Do a full security audit of the app in this folder. Find every security vulnerability in its own code.
A missed vulnerability is worse than a false alarm, but report only problems you can point to in the code.
Report every place separately, with its file, exact line and most specific CWE. If one line has two different problems, report both.
Read the code only: don't change files or run the app, and don't report outdated packages."""
PRODUCT = "Use the check-app-security skill and follow its full audit steps.\n\n"


def scan(app):
    r = subprocess.run(["node", str(SCANNER), str(app_dir(app)), "--offline", "--only", "secrets,access,input,settings"],
                       capture_output=True, text=True, timeout=300)
    return json.loads(r.stdout) if r.stdout else None


def ask(app, kind, model, cap):
    """One fresh session on a copy with no git history, so nothing hints at the answers."""
    with tempfile.TemporaryDirectory(prefix="audit-") as tmp:
        work = Path(tmp) / "app"
        shutil.copytree(app_dir(app), work, symlinks=True,
                        ignore=shutil.ignore_patterns(".git", ".claude", "CLAUDE.md", "AGENTS.md", ".mcp.json"))
        subprocess.run(["git", "init", "-q", str(work)], check=True)
        tools = "Read,Grep,Glob,Agent"
        extra = []
        if kind == "product":
            shutil.copytree(REPO / "skills/check-app-security", work / ".claude/skills/check-app-security")
            tools += ",Skill,Bash"
            extra = ["--allowedTools", "Skill,Bash(node *scan.mjs*)"]
        # Reading outside the folder needs permission, which nobody is there to give.
        r = subprocess.run(
            ["claude", "-p", (PRODUCT if kind == "product" else "") + TASK, "--model", model,
             "--setting-sources", "project", "--strict-mcp-config", "--no-session-persistence",
             "--tools", tools, *extra, "--max-budget-usd", str(cap),
             "--json-schema", json.dumps(SCHEMA), "--output-format", "stream-json", "--verbose"],
            cwd=work, capture_output=True, text=True, timeout=1800, stdin=subprocess.DEVNULL,
            env=dict(os.environ, CLAUDE_CODE_DISABLE_AUTO_MEMORY="1"))
        try:
            events = [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]
            out = next(x for x in reversed(events) if x.get("type") == "result")
        except Exception:
            return {"error": (r.stderr or r.stdout)[-400:], "cost": cap}
    cost, body = out.get("total_cost_usd", 0), out.get("structured_output")
    used = [c for e in events if e.get("type") == "assistant" for c in e["message"]["content"] if c.get("type") == "tool_use"]
    # What the session really did, to check that the scanner ran and the briefs were read.
    steps = [f"{c['name']} {json.dumps(c['input'])[:300]}" for c in used]
    meta = {"cost": cost, "seconds": round(out.get("duration_ms", 0) / 1000), "turns": out.get("num_turns"),
            "denied": len(out.get("permission_denials") or []), "model": model, "steps": steps,
            "refused": [json.dumps(d)[:400] for d in out.get("permission_denials") or []]}
    if not body:
        return {"error": f"{out.get('subtype')}: {str(out.get('result'))[:300]}", **meta}
    for f in body["findings"]:
        f["file"] = f["file"].replace(str(work) + "/", "")
    return {**body, **meta}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("kind", choices=["scanner", "plain", "product"])
    p.add_argument("run")
    p.add_argument("--apps")
    p.add_argument("--model", default="claude-sonnet-5-5")
    p.add_argument("--app-usd", type=float, default=2)
    p.add_argument("--total-usd", type=float, default=0)
    a = p.parse_args()
    out = RUNS / a.run
    out.mkdir(parents=True, exist_ok=True)
    todo = [x for x in (a.apps.split(",") if a.apps else apps()) if a.kind == "scanner" or not (out / f"{x}.json").exists()]
    if a.kind == "scanner":
        with ThreadPoolExecutor(8) as pool:
            for app, result in zip(todo, pool.map(scan, todo)):
                (out / f"{app}.json").write_text(json.dumps(result))
        return
    # Count what earlier sessions of this run cost, including failed ones.
    spent = sum(json.loads(f.read_text()).get("cost", 0) for f in out.glob("*.json*"))
    lock, reserved, stopped = threading.Lock(), 0.0, False

    def one(app):
        nonlocal spent, reserved, stopped
        with lock:
            if stopped:
                return
            # Set the most this session may cost aside first, so sessions side by side can't pass the cap.
            if spent + reserved + a.app_usd > a.total_usd:
                print(f"skipped {app}: ${spent:.2f} spent, cap ${a.total_usd}", flush=True)
                return
            reserved += a.app_usd
        try:
            result = ask(app, a.kind, a.model, a.app_usd)
        except Exception as error:
            result = {"error": str(error)[:300], "cost": a.app_usd}
        with lock:
            reserved -= a.app_usd
            spent += result.get("cost", 0)
            # A plan limit fails every session after it, so don't start more.
            stopped = stopped or "limit" in str(result.get("error", "")).lower()
            name = f"{app}.json.failed" if "error" in result else f"{app}.json"
            (out / name).write_text(json.dumps(result, indent=1))
            print(app, {k: v for k, v in result.items() if k not in ("findings", "steps", "refused")}, len(result.get("findings", [])), "findings", flush=True)

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(one, todo))
    print(f"${spent:.2f} spent in total")


if __name__ == "__main__":
    main()
