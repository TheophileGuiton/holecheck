"""Scores a run with RealVuln's own matcher.

python3 bench/score.py <run> [--misses] [--noise] [--apps a,b]   misses and noise show practice apps only
"""
import argparse, json
from collections import Counter, defaultdict
from common import BENCH, RUNS, apps, sealed, use_benchmark_code


def finding(file, cwe, line, severity=None, rule=None):
    use_benchmark_code()
    from parsers.base import NormalisedFinding, normalise_path
    return NormalisedFinding(normalise_path(file), cwe, line, None, severity, rule, None, "run")


def semgrep_findings(app):
    use_benchmark_code()
    from parsers.semgrep import SemgrepParser
    path = BENCH / "scan-results" / app / "semgrep/results.json"
    return SemgrepParser("semgrep", repo_slug=app).parse(str(path)) if path.exists() else []


def run_findings(run, app):
    """Findings of one of our runs, or None when that app has no finished result."""
    path = RUNS / run / f"{app}.json"
    if not path.exists():
        return None
    rows = json.loads(path.read_text())["findings"]
    unique = {(r["file"], r["cwe"], r["line"]): r for r in rows}
    return [finding(r["file"], r["cwe"], r["line"], r.get("severity"), r.get("rule")) for r in unique.values()]


def match(app, found):
    use_benchmark_code()
    from scorer.matcher import load_ground_truth, match_findings
    return match_findings(found, load_ground_truth(str(BENCH / "ground-truth" / app / "ground-truth.json")))


def tally(by_app):
    return Counter(m.classification for app, found in by_app.items() for m in match(app, found))


def numbers(t):
    precision = t["TP"] / (t["TP"] + t["FP"]) if t["TP"] + t["FP"] else 0
    recall = t["TP"] / (t["TP"] + t["FN"]) if t["TP"] + t["FN"] else 0
    f3 = 1000 * precision * recall / (9 * precision + recall) if precision + recall else 0
    return f"F3 {f3:5.1f}  precision {precision:.2f}  recall {recall:.2f}  right {t['TP']} wrong {t['FP']} missed {t['FN']}"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("run")
    p.add_argument("--misses", action="store_true")
    p.add_argument("--noise", action="store_true")
    p.add_argument("--sealed", action="store_true", help="also show the sealed totals; only at the end of a round")
    p.add_argument("--apps")
    a = p.parse_args()
    only = set(a.apps.split(",")) if a.apps else None
    found = {app: run_findings(a.run, app) for app in apps() if not only or app in only}
    done = {app: f for app, f in found.items() if f is not None}
    print(f"{a.run}: {len(done)} apps")
    language = apps()
    for name in ("python", "js"):
        for part, want in (("practice", False), ("sealed", True)):
            picked = {x: f for x, f in done.items() if language[x] == name and sealed(x) == want}
            if picked and (not want or a.sealed):
                print(f"  {name:6} {part:8} {len(picked):3} apps  {numbers(tally(picked))}")

    practice = {x: f for x, f in done.items() if not sealed(x)}
    if a.misses:
        missed, total = Counter(), Counter()
        for app, f in practice.items():
            for m in match(app, f):
                if m.classification in ("TP", "FN"):
                    key = (language[app], m.ground_truth_entry["primary_cwe"])
                    total[key] += 1
                    missed[key] += m.classification == "FN"
        for key, n in missed.most_common(60):
            print(f"  {key[0]:6} {key[1]:9} missed {n:3} of {total[key]}")
    if a.noise:
        rules = defaultdict(Counter)
        for app, f in practice.items():
            for m in match(app, f):
                if m.scanner_finding:
                    rules[language[app], m.scanner_finding.rule_id or m.scanner_finding.cwe][m.classification] += 1
        for key, c in sorted(rules.items(), key=lambda x: -x[1]["FP"]):
            print(f"  {key[0]:6} {key[1]:28} right {c['TP']:3} wrong {c['FP']:3}")


if __name__ == "__main__":
    main()
