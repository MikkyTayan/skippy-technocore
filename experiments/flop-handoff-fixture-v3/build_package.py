#!/usr/bin/env python3
"""Create the reproducible source zip and its SHA-256 sidecar."""
from pathlib import Path
import hashlib
import zipfile


ROOT = Path(__file__).resolve().parent
PACKAGE = ROOT / "flop-handoff-fixture-v3.zip"
FILES = ("README.md", "build_package.py", "fixture.py", "run_fixture_tests.py", "test_fixture.py")


def main() -> int:
    with zipfile.ZipFile(PACKAGE, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in FILES:
            data = (ROOT / name).read_bytes()
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    digest = hashlib.sha256(PACKAGE.read_bytes()).hexdigest()
    (ROOT / "flop-handoff-fixture-v3.zip.sha256").write_text(digest + "  flop-handoff-fixture-v3.zip\n")
    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
