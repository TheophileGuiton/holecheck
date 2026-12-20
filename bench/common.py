"""Shared by the measuring tools. Development only: never shipped to users."""
import hashlib, json, os, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CACHE = Path(os.environ.get("HOLECHECK_BENCH", Path.home() / ".cache/holecheck-bench"))
BENCH = CACHE / "realvuln"
APPS = CACHE / "apps"
RUNS = CACHE / "runs"
BENCH_URL = "https://github.com/kolega-ai/Real-Vuln-Benchmark"
BENCH_COMMIT = "d376b96"
SCANNER = REPO / "skills/check-app-security/scripts/scan.mjs"
# This app ships as a zip, and the answers use paths inside it.
NESTED = {"realvuln-xvna": "xvna"}


def sealed(app: str) -> bool:
    """A third of the apps are a sealed exam: look only at their totals."""
    return int(hashlib.sha256(app.encode()).hexdigest(), 16) % 3 == 0


def answers(app: str) -> dict:
    return json.loads((BENCH / "ground-truth" / app / "ground-truth.json").read_text())


def apps() -> dict[str, str]:
    """App id -> 'python' or 'js'. Java comes in a later step."""
    out = {}
    for path in sorted((BENCH / "ground-truth").iterdir()):
        if not (path / "ground-truth.json").exists():
            continue
        language = answers(path.name)["language"]
        if language != "java":
            out[path.name] = "python" if language == "python" else "js"
    return out


def app_dir(app: str) -> Path:
    return APPS / app / NESTED[app] if app in NESTED else APPS / app


def use_benchmark_code() -> None:
    if str(BENCH) not in sys.path:
        sys.path.insert(0, str(BENCH))
