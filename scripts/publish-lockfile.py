#!/usr/bin/env python3
"""Publish the lockfile of the build as an annotation of the run.

The versions of the dependencies of a build are part of the build: the
reader of a run has to know which versions produced the artefacts, and
the file of the lock is the file that pins them.

The file is published as an annotation of the run, because an annotation
can be read from the API of GitHub without downloading anything.  The
message of an annotation is one line: the line breaks of the file are
written as the escape sequences of the workflow commands.

The usage is:

    publish-lockfile.py <path of the lockfile>
"""

from __future__ import annotations

import sys
from pathlib import Path

# The escapes of the workflow commands.  A percent sign starts an escape,
# so it has to be escaped first.
ESCAPES = (("%", "%25"), ("\r", "%0D"), ("\n", "%0A"))


def escape(text: str) -> str:
    """Write the text as the message of a workflow command."""
    for character, escape in ESCAPES:
        text = text.replace(character, escape)
    return text


def publish(path: Path) -> int:
    """Publish the file of the lock as an annotation of the run."""
    if not path.is_file():
        print(f"::error title=the lockfile is missing::{path} was not found")
        return 1
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        print(f"::error title=the lockfile could not be read::{error}")
        return 1
    print(f"::notice title=the lockfile of the build::{escape(text)}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: publish-lockfile.py <path of the lockfile>", file=sys.stderr)
        return 2
    return publish(Path(argv[1]))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
