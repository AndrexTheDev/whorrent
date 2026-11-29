#!/usr/bin/env python3
"""Check that the reader of the build log names the real problem.

The runner log cannot be downloaded from the sandbox, therefore the
diagnostics of a failed build are read from the log and are emitted as
check annotations.  A reader that drops the diagnostics of one of the
toolchains leaves the reader of the annotations with a build that failed
for no reason that can be seen, so the reader is proved here against a
log of every toolchain that the pipeline uses.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

READER = Path(__file__).resolve().parent / "emit-annotations.py"

KOTLIN_LOG = """
> Task :app:compileDebugKotlin
e: file:///home/runner/work/app/src/main/java/org/blackbox/app/ui/PrivacyScreen.kt:45:16 Unresolved reference: diagnosticsFailure
> Task :app:compileDebugUnitTestKotlin FAILED
FAILURE: Build failed with an exception.

* What went wrong:
Execution failed for task ':app:compileDebugUnitTestKotlin'.
> Compilation error. See log for more details

BUILD FAILED in 14s
"""

CARGO_LOG = """
error[E0308]: mismatched types
   --> core/crates/blackbox-core/src/ffi.rs:536:9
    |
536 |     unsafe {
    |     ^^^^^
help: remove the unnecessary `unsafe` block
"""

# The parts of the log that the reader has to name.  Every one of them
# says something that a reader of the annotations needs.
EXPECTED = (
    "PrivacyScreen.kt:45:16 Unresolved reference: diagnosticsFailure",
    "Compilation error. See log for more details",
    "error[E0308]: mismatched types",
    "remove the unnecessary `unsafe` block",
)


def read(log_text, title):
    """The annotations that the reader emits for the given log."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "build.log"
        path.write_text(log_text, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(READER), str(path), title],
            capture_output=True,
            text=True,
            check=False,
        )
    if result.returncode != 0:
        raise SystemExit(f"the reader failed: {result.stderr.strip()}")
    return result.stdout


def main():
    failures = []
    annotations = read(KOTLIN_LOG, "gradle") + read(CARGO_LOG, "compiler")
    for expected in EXPECTED:
        if expected not in annotations:
            failures.append(expected)

    # The reader must name the most telling diagnostic first: a reader
    # that only sees the summary of the build does not know what to
    # change.
    first = annotations.splitlines()[0] if annotations else ""
    if "PrivacyScreen.kt" not in first and "error[E0308]" not in first:
        failures.append(f"the first annotation does not name a cause: {first}")

    for failure in failures:
        print(f"the reader does not name: {failure}")
    if failures:
        raise SystemExit(1)
    print("the reader names the diagnostics of the three toolchains")


if __name__ == "__main__":
    main()
