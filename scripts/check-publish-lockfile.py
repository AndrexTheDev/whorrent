#!/usr/bin/env python3
"""Check that the publisher of the lockfile writes the file of the lock.

The lockfile of the build is published as an annotation of the run, so
that the versions that produced the artefacts can be read from the API of
GitHub without downloading anything.  A publisher that loses a line or a
percent sign publishes a lockfile that is not the one of the build, so
the publisher is proved here.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

PUBLISHER = Path(__file__).resolve().parent / "publish-lockfile.py"

# A file of a lock that holds the characters that the escape sequences of
# the workflow commands use.
SAMPLE = '[[package]]\nname = "blackbox-core"\nversion = "0.1.0"\n# 100% done\n'


def unescape(text):
    """The text that the reader of an annotation reads."""
    return (
        text.replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%25", "%")
    )


def publish(content, name="Cargo.lock"):
    """The annotation that the publisher writes for the given content."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / name
        if content is not None:
            path.write_text(content, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(PUBLISHER), str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
    return result


def main():
    failures = []

    result = publish(SAMPLE)
    if result.returncode != 0:
        failures.append(f"the publisher failed: {result.stderr.strip()}")
        print("the publisher of the lockfile does not work")
        raise SystemExit(1)

    prefix = "::notice title=the lockfile of the build::"
    if not result.stdout.startswith(prefix):
        failures.append("the publisher does not write a notice")
    else:
        published = unescape(result.stdout[len(prefix) :].rstrip("\n"))
        if published != SAMPLE:
            failures.append("the published lockfile is not the file of the lock")

    # A lockfile that is not there has to be an error, not a notice with
    # nothing in it: a run that publishes no lockfile looks like a run
    # whose lockfile is empty.
    result = publish(None, name="Cargo.lock")
    if result.returncode == 0:
        failures.append("a missing lockfile is not an error")
    if "::error" not in result.stdout:
        failures.append("a missing lockfile is not named as an error")

    for failure in failures:
        print(f"the publisher of the lockfile does not work: {failure}")
    if failures:
        raise SystemExit(1)
    print("the publisher writes the file of the lock")


if __name__ == "__main__":
    main()
