"""Print the release notes the publish step of the prerelease workflow passes to `gh release
create`, as the shell would receive them: the argument after `--notes`. A mention of the notes in
a comment, in another step or in another argument is not the notes."""
import shlex
import sys

import yaml

workflow = yaml.safe_load(open(sys.argv[1]).read())
notes = []
for job in (workflow.get("jobs") or {}).values():
    for step in job.get("steps") or []:
        words = shlex.split(step.get("run", ""))
        for index, word in enumerate(words[:-1]):
            if word == "--notes" and "release" in words and "create" in words:
                notes.append(words[index + 1])
if len(notes) != 1:
    sys.exit(f"{len(notes)} sets of release notes found where one is expected")
print(notes[0])
