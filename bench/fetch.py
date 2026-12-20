"""Downloads the benchmark and its apps at fixed versions. Apps are read, never run."""
import os, re, subprocess, zipfile
from concurrent.futures import ThreadPoolExecutor
from common import APPS, BENCH, BENCH_COMMIT, BENCH_URL, NESTED, answers, apps

# No hooks, no symlinks and no credentials: these repositories are untrusted.
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false"]
ENV = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")


def git(folder, *args):
    subprocess.run([*GIT, "-C", str(folder), *args], env=ENV, check=True, capture_output=True, timeout=600)


def fetch_app(app: str) -> str | None:
    info, folder = answers(app), APPS / app
    if (folder / ".git/fetched").exists():
        return None
    url, commit = info["repo_url"], info["commit_sha"]
    if not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", url) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        return f"{app}: unexpected address"
    folder.mkdir(parents=True, exist_ok=True)
    try:
        git(folder, "init", "-q")
        git(folder, "fetch", "-q", "--depth", "1", url, commit)
        git(folder, "checkout", "-q", "FETCH_HEAD")
        if app in NESTED:
            zipfile.ZipFile(folder / f"{NESTED[app]}.zip").extractall(folder)
        (folder / ".git/fetched").touch()
    except Exception as error:
        return f"{app}: {error}"


if __name__ == "__main__":
    if not BENCH.exists():
        BENCH.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([*GIT, "clone", "-q", BENCH_URL, str(BENCH)], env=ENV, check=True)
        git(BENCH, "checkout", "-q", BENCH_COMMIT)
    with ThreadPoolExecutor(8) as pool:
        failed = [e for e in pool.map(fetch_app, apps()) if e]
    print(f"{len(apps()) - len(failed)} apps ready", *failed, sep="\n")
