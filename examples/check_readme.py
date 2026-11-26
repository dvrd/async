"""Checks that every odin code block of README.md is a verbatim excerpt of an
example (a block may drop the leading tabs its lines share). Run from the
repository root by task examples."""

import glob
import re
import sys

readme = open("README.md").read()
blocks = re.findall(r"```odin\n(.*?)\n```", readme, re.S)
sources = [open(p).read().split("\n") for p in sorted(glob.glob("examples/*/main.odin"))]


def excerpt(block, source):
    want = block.split("\n")
    shared = min((len(l) - len(l.lstrip("\t")) for l in want if l.strip()), default=0)
    for start in range(len(source) - len(want) + 1):
        window = source[start : start + len(want)]
        if all(
            w == s[shared:] if s.startswith("\t" * shared) else w == s
            for w, s in zip(want, window)
        ):
            return True
    return False


failed = 0
for block in blocks:
    if not any(excerpt(block, s) for s in sources):
        failed += 1
        print("README.md: this odin block is not an excerpt of any example:")
        print(block.split("\n")[0], "...")
if failed:
    sys.exit(1)
print(f"README.md: {len(blocks)} odin blocks match the examples")
