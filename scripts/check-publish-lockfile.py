#!/usr/bin/env python3
"""Check that the publisher of the lockfile writes the file of the lock.

The lockfile of the build is published as annotations of the run, so that
the versions that produced the artefacts can be read from the API of
GitHub without downloading anything.  A publisher that loses a line, a
percent sign or a part publishes a lockfile that is not the one of the
build, so the publisher is proved here.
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
    """The annotations that the publisher writes for the given content."""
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


def published(result):
    """The file of the lock that the annotations of the publisher hold."""
    lines = result.stdout.splitlines()
    notices = [line for line in lines if line.startswith("::notice title=")]
    # The parts carry their number: they are put back in the order of the
    # numbers, not in the order they were printed.
    numbered = []
    for line in notices:
        title, message = line[len("::notice title=") :].split("::", 1)
        numbered.append((title, unescape(message)))
    numbered.sort(key=lambda entry: entry[0])
    return "".join(message for _, message in numbered)


def main():
    failures = []

    result = publish(SAMPLE)
    if result.returncode != 0:
        failures.append(f"the publisher failed: {result.stderr.strip()}")
        print("the publisher of the lockfile does not work")
        raise SystemExit(1)

    if "the lockfile of the build" not in result.stdout:
        failures.append("the publisher does not write a notice")
    if published(result) != SAMPLE:
        failures.append("the published lockfile is not the file of the lock")

    # A file that is longer than the message of an annotation is
    # published in parts: a publisher that cuts the file would publish a
    # lockfile that is not the one of the build.
    long_file = "".join(f"[[package]]\nname = \"crate-{index}\"\n" for index in range(400))
    result = publish(long_file)
    parts = [line for line in result.stdout.splitlines() if line.startswith("::notice")]
    if len(parts) < 2:
        failures.append("a long lockfile is published in one part")
    if published(result) != long_file:
        failures.append("the parts of a long lockfile do not hold the file")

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
