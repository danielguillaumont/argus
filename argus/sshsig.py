"""SSH signatures over the baseline, via ``ssh-keygen -Y`` (OpenSSH 8.0+).

The HMAC seal proves the baseline was written by someone holding ``ARGUS_KEY``. On the watched
box that's usually root, and root is exactly who you're worried about. An SSH signature is
asymmetric: the private key can stay on your laptop or in a hardware token, and the watched
host only holds the *public* half in an allowed-signers file. Root on the host can verify the
signature but can't forge one.

argus doesn't implement any of this crypto itself. It drives the ssh-keygen binary that is
already on almost every Unix box and on Windows 10+. See docs/adr/0001-ssh-signatures.md.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .seal import ArgusError, SealBroken

NAMESPACE = "argus-baseline"
# Evidence packs sign under their own namespace, so one can never be replayed as a baseline signature.
EVIDENCE_NAMESPACE = "argus-evidence"
_TIMEOUT = 120


def sig_path(baseline: Path) -> Path:
    return Path(str(baseline) + ".sig")


def _ssh_keygen() -> str:
    exe = os.environ.get("ARGUS_SSH_KEYGEN") or shutil.which("ssh-keygen")
    if not exe:
        raise ArgusError("ssh-keygen not found (install OpenSSH 8.0+ or set ARGUS_SSH_KEYGEN)")
    return exe


def _run(args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess:
    # Output is captured; a passphrase prompt still reaches the terminal (ssh-keygen reads the tty).
    try:
        return subprocess.run(  # noqa: S603 - fixed argv, no shell
            [_ssh_keygen(), *args], input=stdin, capture_output=True, timeout=_TIMEOUT, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ArgusError(f"ssh-keygen failed to run: {exc}") from None


def _why(proc: subprocess.CompletedProcess) -> str:
    lines = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
    return f": {lines[-1]}" if lines else ""


def sign(baseline: Path, key: Path, namespace: str = NAMESPACE) -> Path:
    """Write ``<baseline>.sig``. ssh-keygen may prompt for the key's passphrase or touch."""
    baseline, out = Path(baseline), sig_path(baseline)
    if not Path(key).exists():
        raise ArgusError(f"signing key {key} not found")
    out.unlink(missing_ok=True)  # ssh-keygen refuses to overwrite
    proc = _run(["-Y", "sign", "-f", str(key), "-n", namespace, str(baseline)])
    if proc.returncode or not out.exists():
        raise ArgusError(f"ssh-keygen could not sign {baseline}{_why(proc)}")
    return out


def verify(baseline: Path, allowed_signers: Path, identity: str | None = None, namespace: str = NAMESPACE) -> str:
    """Check ``<baseline>.sig`` against an allowed-signers file. Returns the signer's principal.

    Raises :class:`SealBroken` (exit 2) when the signature is missing, wrong or from a stranger.
    """
    baseline, sig = Path(baseline), sig_path(baseline)
    allowed_signers = Path(allowed_signers)
    if not allowed_signers.is_file():
        raise ArgusError(f"allowed-signers file {allowed_signers} not found")
    if not sig.is_file():
        raise SealBroken(f"baseline is not SSH-signed ({sig.name} missing), but --allowed-signers requires it")
    if identity is None:
        found = _run(["-Y", "find-principals", "-s", str(sig), "-f", str(allowed_signers)])
        principals = found.stdout.decode("utf-8", "replace").split()
        if found.returncode or not principals:
            raise SealBroken(f"{baseline.name} signature is not from any key in the allowed-signers file")
        identity = principals[0]
    data = baseline.read_bytes()
    proc = _run(
        ["-Y", "verify", "-f", str(allowed_signers), "-I", identity, "-n", namespace, "-s", str(sig)],
        stdin=data,
    )
    if proc.returncode:
        raise SealBroken(
            f"{baseline.name} SSH signature does not verify for {identity}: the file or its .sig was altered"
        )
    return identity


def available() -> bool:
    """True if this ssh-keygen speaks ``-Y`` (OpenSSH 8.0+)."""
    try:
        proc = _run(["-Y", "sign"])
    except ArgusError:
        return False
    err = (proc.stderr or b"").decode("utf-8", "replace").lower()
    return "unknown option" not in err and "illegal option" not in err and "invalid option" not in err
