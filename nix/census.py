"""Every check, app, package and dev shell the flake declares is exercised by a
workflow step: checks are built, apps are run, packages are built, and the dev
shell is entered. Steps are read from the parsed workflow files, with shell
comments removed and folded lines joined, so a mention in a comment or a
folded argument list counts exactly as the command that runs."""
import json
import re
import sys
from pathlib import Path

import yaml

declared = json.loads(sys.argv[2])
workflows = Path(sys.argv[1])

runs = []
for path in sorted(workflows.glob("*.yml")):
    for job in (yaml.safe_load(path.read_text()).get("jobs") or {}).values():
        for step in job.get("steps") or []:
            if "run" in step:
                lines = [re.sub(r"(^|\s)#.*$", "", line) for line in step["run"].splitlines()]
                runs.append(" ".join(" ".join(lines).split()))

def invoked(verb, target):
    pattern = re.compile(rf"\bnix {verb}\b.*\.#{re.escape(target)}(\s|$)")
    return any(pattern.search(run) for run in runs)

missing = []
for name in declared["checks"]:
    ok = invoked("build", f"checks.x86_64-linux.{name}")
    print(("built by a workflow: check " if ok else "never built: check ") + name)
    ok or missing.append(f"check {name}")
for name in declared["apps"]:
    ok = invoked("run", name)
    print(("run by a workflow: app " if ok else "never run: app ") + name)
    ok or missing.append(f"app {name}")
for name in declared["packages"]:
    ok = invoked("build", name)
    print(("built by a workflow: package " if ok else "never built: package ") + name)
    ok or missing.append(f"package {name}")
for name in declared["devShells"]:
    target = r"(?!.*\.#)" if name == "default" else rf".*\.#{re.escape(name)}(\s|$)"
    ok = any(re.search(rf"\bnix develop\b{target}", run) for run in runs)
    print(("entered by a workflow: dev shell " if ok else "never entered: dev shell ") + name)
    ok or missing.append(f"dev shell {name}")

if missing:
    print("declared but not exercised: " + ", ".join(missing), file=sys.stderr)
    sys.exit(1)
