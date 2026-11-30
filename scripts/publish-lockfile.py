#!/usr/bin/env python3
"""Publish the lockfile of the build as annotations of the run.

The versions of the dependencies of a build are part of the build: the
reader of a run has to know which versions produced the artefacts, and
the file of the lock is the file that pins them.

The file is published as annotations of the run, because an annotation
can be read from the API of GitHub without downloading anything.  The
message of an annotation is one line and it is short, therefore the file
is published in parts of at most `PART` characters.  The parts carry
their number, so that the file can be put back together in the order of
the numbers.

The usage is:

    publish-lockfile.py <path of the lockfile>
"""

from __future__ import annotations

import sys
from pathlib import Path

# The escapes of the workflow commands.  A percent sign starts an escape,
# so it has to be escaped first.
ESCAPES = (("%", "%25"), ("\r", "%0D"), ("\n", "%0A"))

# The message of an annotation is short: GitHub keeps the first 4096
# characters of it and drops the rest.  The parts are therefore smaller
# than that, with room for the title of the annotation.
PART = 3000

TITLE = "the lockfile of the build"


def escape(text: str) -> str:
    """Write the text as the message of a workflow command."""
    for character, escape in ESCAPES:
        text = text.replace(character, escape)
    return text


def parts(text: str):
    """The parts of the text, in the order they have to be put back."""
    return [text[start : start + PART] for start in range(0, len(text), PART)] or [""]


def publish(path: Path) -> int:
    """Publish the file of the lock as annotations of the run."""
    if not path.is_file():
        print(f"::error title=the lockfile is missing::{path} was not found")
        return 1
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        print(f"::error title=the lockfile could not be read::{error}")
        return 1
    chunks = parts(text)
    for number, chunk in enumerate(chunks, start=1):
        title = TITLE if len(chunks) == 1 else f"{TITLE} ({number} of {len(chunks)})"
        print(f"::notice title={title}::{escape(chunk)}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: publish-lockfile.py <path of the lockfile>", file=sys.stderr)
        return 2
    return publish(Path(argv[1]))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
