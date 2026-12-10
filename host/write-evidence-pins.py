"""Write the two-line public evidence pin record without exposing a partial file."""
import os
from pathlib import Path
import sys
import tempfile


def write_pins(target, commit, archive_hash, pins):
    data = (
        " ".join(pins) + " \n"
        f"# git -c tar.umask=0002 archive --format=tar {commit} | sha256sum: {archive_hash}\n"
    ).encode("utf-8")
    # Staging is on the destination filesystem, with a private parent. Use the
    # caller's umask for the final file, as with the previous shell redirection.
    with tempfile.TemporaryDirectory(prefix=".pins-stage-", dir=target.parent) as stage:
        temporary = Path(stage) / "pins.txt"
        with temporary.open("xb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, target)
    directory = os.open(target.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


if __name__ == "__main__":
    if len(sys.argv) < 5:
        sys.exit("usage: write-evidence-pins.py TARGET COMMIT ARCHIVE_SHA256 PIN [PIN ...]")
    try:
        write_pins(Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4:])
    except OSError as exc:
        sys.exit(f"write-evidence-pins: {exc.strerror or exc}")
