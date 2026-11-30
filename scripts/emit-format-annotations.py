#!/usr/bin/env python3
"""Turn the diff of rustfmt into GitHub check annotations.

The runner log cannot be downloaded from the sandbox, therefore the
places where the formatter would change the sources are emitted as check
annotations so that they can be read through the GitHub API.

The output of `cargo fmt --check` names the file and the line of every
place:

    Diff in /path/to/main.rs:42:

The annotation carries the file and the line as well, so that the reader
of the run knows where the change belongs.

The runner keeps ten annotations of one step, therefore the report is
split into parts.  The first part names the files and the number of the
places of each of them, the parts that follow carry the places
themselves.
"""
import os
import re
import sys

log_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/fmt.log"
title = sys.argv[2] if len(sys.argv) > 2 else "rustfmt"

# The parts of the report: the runner keeps ten annotations of a step.
part = 1
parts = 1
for index, argument in enumerate(sys.argv):
    if argument == "--part" and index + 1 < len(sys.argv):
        part = int(sys.argv[index + 1])
    if argument == "--parts" and index + 1 < len(sys.argv):
        parts = int(sys.argv[index + 1])
if part < 1 or parts < 1 or part > parts:
    raise SystemExit("the part of the report is not a part of it")

if not os.path.exists(log_path):
    if part == 1:
        print(f"::error title={title}::there is no log at {log_path}")
    raise SystemExit(0)

with open(log_path, "r", errors="replace") as handle:
    lines = handle.read().splitlines()

# The header of a place: the file and the line, in the two shapes that
# the formatter prints them in.
marker = re.compile(r"^Diff in (.+?)(?::(\d+)| at line (\d+)):")

places = []
current = None
for line in lines:
    found = marker.match(line.strip())
    if found:
        current = {
            "file": found.group(1),
            "line": int(found.group(2) or found.group(3)),
            "diff": [],
        }
        places.append(current)
        continue
    if current is None:
        continue
    # The lines of the place itself: the ones that the formatter would
    # remove and the ones that it would write.
    if line.startswith("-") or line.startswith("+"):
        current["diff"].append(line.strip())

if not places:
    print(f"::notice title={title}::the formatter reported no place to change")
    for line in lines[:8]:
        stripped = line.strip()
        if stripped:
            safe = stripped.replace("%", "%25").replace("\r", "%0D")
            print(f"::error title={title}::{safe}")
    raise SystemExit(0)


def summary():
    """The one line that says what the formatter found."""
    files = []
    for place in places:
        name = place["file"]
        if name not in [entry[0] for entry in files]:
            files.append((name, 0))
        files = [
            (entry[0], entry[1] + 1) if entry[0] == name else entry
            for entry in files
        ]
    return (
        "the formatter would change "
        + ", ".join(f"{name} ({count})" for name, count in files)
    )


def emit(text, file=None, line=None):
    """Publish one annotation of the report."""
    safe = text.replace("%", "%25").replace("\r", "%0D").replace(",", "%2C")
    where = ""
    if file is not None:
        safe_file = file.replace("%", "%25").replace(",", "%2C")
        where = f",file={safe_file},line={line}"
    print(f"::error title={title}{where}::{safe}")


if part == 1:
    # The files and the number of the places of each of them.
    emit(summary())
    raise SystemExit(0)

# The places themselves, ten of them in a part.
per_part = 10
start = (part - 1) * per_part
for place in places[start:start + per_part]:
    body = " | ".join(place["diff"]) if place["diff"] else "the formatter would change it"
    emit(body, place["file"], place["line"])
