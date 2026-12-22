"""False-alarm check against popular, legitimate repositories.

Repos are fetched with `git clone --no-checkout` and read from git's object
store, so nothing from them is written as files or executed.

    python tests/real_repos.py            # offline, default list
    python tests/real_repos.py --online   # include dependency lookups
"""

import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from repocheck.fetch import load_git  # noqa: E402
from repocheck.scan import scan  # noqa: E402

REPOS = """
https://github.com/expressjs/express
https://github.com/psf/requests
https://github.com/pallets/flask
https://github.com/t3-oss/create-t3-app
https://github.com/shadcn-ui/taxonomy
https://github.com/fastapi/full-stack-fastapi-template
https://github.com/microsoft/vscode-extension-samples
https://github.com/sindresorhus/got
https://github.com/axios/axios
https://github.com/vercel/commerce
https://github.com/electron/electron-quick-start
https://github.com/lodash/lodash
https://github.com/vitejs/vite
https://github.com/tiangolo/typer
https://github.com/nestjs/nest
https://github.com/socketio/socket.io
https://github.com/puppeteer/puppeteer
https://github.com/django/django
https://github.com/withastro/astro
https://github.com/langchain-ai/langchain
""".split()


def one(url, online):
    t = time.time()
    try:
        repo = load_git(url)
        rep = scan(repo, online=online, target=url)
        return url, rep, time.time() - t, None
    except Exception as e:
        return url, None, time.time() - t, str(e)[:200]


def main():
    online = "--online" in sys.argv
    urls = [a for a in sys.argv[1:] if a.startswith("http")] or REPOS
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda u: one(u, online), urls))
    counts = {"safe": 0, "review": 0, "block": 0, "error": 0}
    for url, rep, secs, err in results:
        name = url.split("github.com/")[-1]
        if err:
            counts["error"] += 1
            print(f"ERROR  {name}: {err}")
            continue
        counts[rep.verdict] += 1
        print(f"{rep.verdict.upper():7} {name}  ({rep.stats['files']} files, {secs:.0f}s)")
        for f in rep.findings:
            print(f"    {f.severity:6} {f.rule:20} {f.path}:{f.line}  {f.title[:110]}")
    print("\n" + "  ".join(f"{k}={v}" for k, v in counts.items()))


if __name__ == "__main__":
    main()
