"""Stage a fake compromise of a throwaway web root and watch argus triage it.

    python examples/attack_demo.py     # same as: argus demo --fast

Everything happens in a temp directory with a temp key. Nothing outside it is touched, and the
"malicious" files are inert text that only *look* like attacker tooling. The story itself lives
in argus/demo.py, so `argus demo` works from an installed package too.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from argus import cli  # noqa: E402

if __name__ == "__main__":
    sys.exit(cli.main(["demo", "--fast", *sys.argv[1:]]))
