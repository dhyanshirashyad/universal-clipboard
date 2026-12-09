"""Module execution entrypoint (`python -m uclip`)."""

import sys

from uclip.app.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
