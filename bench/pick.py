"""Picks practice apps for AI rounds: the first small enough ones in hash order, so nobody chooses favourites."""
import hashlib, sys
from common import app_dir, apps, sealed

CODE = {".py", ".js", ".ts", ".tsx", ".jsx", ".html", ".vue"}
SKIP = {"node_modules", ".git", "dist", "vendor"}


def lines(app):
    files = (p for p in app_dir(app).rglob("*") if p.suffix in CODE and not SKIP & set(p.relative_to(app_dir(app)).parts))
    return sum(p.read_text(errors="ignore").count("\n") for p in files if p.is_file() and p.stat().st_size < 200_000)


def pick(per_language, most_lines=15_000):
    language, out = apps(), []
    for name in ("python", "js"):
        order = sorted((a for a in language if language[a] == name and not sealed(a)),
                       key=lambda a: hashlib.sha256(a.encode()).hexdigest())
        small = (a for a in order if lines(a) <= most_lines)
        out += [next(small) for _ in range(per_language)]
    return out


if __name__ == "__main__":
    print(",".join(pick(int(sys.argv[1]))))
