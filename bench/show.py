"""Shows misses or noise on practice apps next to the code, to learn the general mistake behind them.

python3 bench/show.py <run> miss|noise <CWE or rule> [js|python] [how many] [seed]
"""
import random, sys
from common import app_dir, apps, sealed
from score import match, run_findings

run, what, key, language = sys.argv[1:5]
count = int(sys.argv[5]) if len(sys.argv) > 5 else 12
B, A = map(int, (sys.argv[7] if len(sys.argv) > 7 else '2,5').split(','))
found = []
for app, lang in apps().items():
    if lang != language or sealed(app) or (rows := run_findings(run, app)) is None:
        continue
    for m in match(app, rows):
        if what == "miss" and m.classification == "FN" and m.ground_truth_entry["primary_cwe"] == key:
            e = m.ground_truth_entry
            found.append((app, e["file"], e["location"].get("start_line") or 1, e["evidence"]["description"][:230]))
        if what == "noise" and m.classification == "FP" and (m.scanner_finding.rule_id or m.scanner_finding.cwe) == key:
            found.append((app, m.scanner_finding.file, m.scanner_finding.line or 1, ""))
random.Random(int(sys.argv[6]) if len(sys.argv) > 6 else 1).shuffle(found)
print(len(found), "in total")
for app, file, line, text in found[:count]:
    print(f"\n## {app} {file}:{line} {text}")
    path = app_dir(app) / file
    if path.is_file():
        rows = path.read_text(errors="ignore").split("\n")
        for i in range(max(0, line - 1 - B), min(len(rows), line + A)):
            print(f"{i + 1:5} {rows[i][:170]}")
