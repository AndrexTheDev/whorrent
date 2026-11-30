#!/usr/bin/env python3
"""Turn the diff of rustfmt into GitHub check annotations.

The runner log cannot be downloaded from the sandbox, therefore the
places where the formatter would change the sources are emitted as check
annotations (one compact annotation per place) so that they can be read
through the GitHub API.

The output of `cargo fmt --check` names the file and the line of every
place:

    Diff in /path/to/main.rs at line 42:

The annotation carries the file and the line as well, so that the
reader of the run knows where the change belongs.
"""
import os
import re
import sys

log_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/fmt.log"
title = sys.argv[2] if len(sys.argv) > 2 else "rustfmt"

if not os.path.exists(log_path):
    if len(sys.argv) <= 2:
        print(f"::error title={title}::there is no log at {log_path}")
    raise SystemExit(0)

with open(log_path, "r", errors="replace") as handle:
    lines = handle.read().splitlines()

marker = re.compile(r"^Diff in (.+?) at line (\d+):")

current = None
current_line = 0
count = 0
for line in lines:
    found = marker.match(line.strip())
    if found:
        current = found.group(1)
        current_line = int(found.group(2))
        count += 1
        continue
    if current is None:
        continue
    # The lines of the diff itself: the ones that the formatter would
    # remove and the ones that it would write.
    if line.startswith("-") or line.startswith("+"):
        safe = line.strip().replace("%", "%25").replace("\r", "%0D")
        print(
            f"::error title={title},file={current},line={current_line}::"
            f"{safe}"
        )

if count == 0:
    # The formatter did not report a place that it would change.  It may
    # have failed for another reason, so the beginning of its log is
    # published: a reader that sees nothing else has to know why.
    print(f"::notice title={title}::the formatter reported no place to change")
    for line in lines[:8]:
        stripped = line.strip()
        if stripped:
            safe = stripped.replace("%", "%25").replace("\r", "%0D")
            print(f"::error title={title}::{safe}")
