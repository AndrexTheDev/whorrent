#!/usr/bin/env python3
"""Check that the header of the C ABI and the crate that exports it agree.

A consumer that does not use the Rust API reads the header of the
library.  A function that the crate exports and the header does not
mention cannot be called by such a consumer, and a function that the
header mentions and the crate does not export cannot be called at all:
in both cases the header lies about the library.

The two sides are read and compared here, so that a function that is
added to one side and not to the other is caught by the pipeline.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = ROOT / "core/crates/blackbox-core/include/blackbox.h"
CRATE = ROOT / "core/crates/blackbox-core/src/ffi.rs"

# The functions that the crate exports with the C calling convention.
EXPORTED = re.compile(
    r"#\[no_mangle\]\s*pub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+([a-zA-Z0-9_]+)"
)
# The functions that the header declares.  A declaration is a name that
# is followed by its parameters and by a semicolon, and it may be spread
# over several lines.
DECLARED = re.compile(r"\b(bb_[a-zA-Z0-9_]+)\s*\([^;]*\)\s*;", re.DOTALL)


def exported_names():
    """The names that the crate exports."""
    source = CRATE.read_text(encoding="utf-8")
    return set(EXPORTED.findall(source))


def declared_names():
    """The names that the header declares."""
    header = HEADER.read_text(encoding="utf-8")
    # The comments of the header mention the names as well: they are
    # removed before the declarations are read.
    without_comments = re.sub(r"/\*.*?\*/", "", header, flags=re.DOTALL)
    without_comments = re.sub(r"//[^\n]*", "", without_comments)
    return set(DECLARED.findall(without_comments))


def main():
    exported = exported_names()
    declared = declared_names()

    failures = []
    for name in sorted(exported - declared):
        failures.append(f"the crate exports {name} and the header does not declare it")
    for name in sorted(declared - exported):
        failures.append(f"the header declares {name} and the crate does not export it")

    if failures:
        for failure in failures:
            print(failure)
        return 1

    print(f"the header and the crate agree on {len(exported)} functions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
