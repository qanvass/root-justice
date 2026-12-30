"""Signed + timestamped evidence (Spec #9).

Detached integrity signing with stdlib HMAC or optional Ed25519.
Given any file on disk -- an evidence ledger
(``EvidenceStore`` JSONL), a generated report, a REA bundle -- this module
produces a small, self-describing ``*.sig.json`` sidecar that binds together:

  * a SHA-256 digest of the exact file bytes,
  * a caller-supplied timestamp (so the signing moment is recorded, not
    silently taken from a drifting local clock), and
  * an HMAC-SHA256 tag computed over a canonical header + the file digest,
    keyed by a secret stored outside the evidence tree.

Verification recomputes the digest and the HMAC and compares both in constant
time. Any change to the file bytes, the embedded timestamp, or the key makes
``verify_file`` return ``False``.

SCOPE / THREAT MODEL
--------------------
HMAC-SHA256 is a *symmetric* MAC: it proves that whoever created the signature
held the same secret key the verifier holds. That is the right, dependency-free
MVP for the common case where the defender signs their own evidence and later
checks it has not been altered at rest. It is NOT non-repudiation: anyone with
the key can both sign and verify, so an HMAC signature cannot prove to a *third
party* (a court, the FBI) that a specific party -- and no one else -- produced
it.

The optional Ed25519 path signs the canonical header with cryptography.
Verification requires a separately trusted public key.

TODO:
  * RFC-3161 trusted timestamping: send the file digest to a TSA and store the
    returned signed timestamp token alongside the signature, so the "when" is
    attested by an independent authority rather than asserted by the signer.
    The ``tsa_stub`` hook below marks exactly where that token would attach.

Public API
----------
    generate_key(key_path)            -> bytes   # os.urandom key, 0600 where supported
    sign_file(path, key_path, ...)    -> dict    # writes path + '.sig.json'
    verify_file(path, sig_path, key)  -> bool
    load_key(key_path)                -> bytes

Network / TSA I/O goes through the module-level ``_http_post_tsa`` seam so tests
can monkeypatch it; by default no signing or verifying call touches the network.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional


SIG_SUFFIX = ".sig.json"
SIG_VERSION = 1
SIG_ALGORITHM = "HMAC-SHA256"
DEFAULT_KEY_BYTES = 32
_CHUNK = 65536


# --------------------------------------------------------------------------- #
# Key management
# --------------------------------------------------------------------------- #
def generate_key(key_path: str, *, nbytes: int = DEFAULT_KEY_BYTES) -> bytes:
    """Create a fresh random secret key with ``os.urandom`` and write it to disk.

    The raw key bytes are written (not hex/base64) so the file is exactly
    ``nbytes`` long. On POSIX the file mode is tightened to 0600; on Windows,
    where ``chmod`` is a no-op for this purpose, the write still succeeds and
    the caller is responsible for ACLs. Returns the key bytes.
    """
    if nbytes < 16:
        raise ValueError("refusing to generate a key shorter than 16 bytes")
    key = os.urandom(nbytes)
    path = Path(key_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Create restrictively where the platform honors it. O_BINARY is required on
    # Windows: without it os.open defaults to TEXT mode and os.write translates
    # 0x0A key bytes to \r\n, corrupting the binary key (no-op flag on POSIX).
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    try:
        os.chmod(str(path), 0o600)
    except (OSError, NotImplementedError):
        pass
    return key


def load_key(key_path: str) -> bytes:
    """Read the raw secret key bytes from ``key_path``."""
    key = Path(key_path).read_bytes()
    if not key:
        raise ValueError(f"key file is empty: {key_path}")
    return key


# --------------------------------------------------------------------------- #
# Hashing / canonicalization
# --------------------------------------------------------------------------- #
def _file_sha256(path: Path) -> str:
    """Streaming SHA-256 of the file's bytes (handles large evidence files)."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical(obj: Dict[str, Any]) -> bytes:
    """Deterministic JSON encoding for the signed header."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _signed_header(
    *,
    filename: str,
    file_sha256: str,
    timestamp: str,
    algorithm: str,
    version: int,
    tsa: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """The exact fields covered by the HMAC. Order-independent via canonical JSON."""
    header: Dict[str, Any] = {
        "version": version,
        "algorithm": algorithm,
        "filename": filename,
        "file_sha256": file_sha256,
        "timestamp": timestamp,
    }
    if tsa is not None:
        header["tsa"] = tsa
    return header


def _compute_hmac(key: bytes, header: Dict[str, Any]) -> str:
    return hmac.new(key, _canonical(header), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------- #
# Optional RFC-3161 TSA hook (network seam; no-op by default)
# --------------------------------------------------------------------------- #
def _http_post_tsa(url: str, digest_hex: str) -> Dict[str, Any]:  # pragma: no cover
    """Network seam for a future RFC-3161 Time-Stamp Authority request.

    The stdlib MVP never calls a TSA, so the real implementation is deliberately
    absent. Tests (and a later asymmetric upgrade) monkeypatch THIS function to
    return a timestamp token without any real network I/O. Leaving it as a
    module-level function keeps all network access behind one mockable seam.
    """
    raise NotImplementedError(
        "RFC-3161 timestamping is not part of the stdlib MVP; monkeypatch "
        "signing._http_post_tsa to supply a TSA token."
    )


def request_tsa_token(
    digest_hex: str,
    *,
    tsa_url: Optional[str] = None,
    tsa_stub: Optional[Callable[[str, str], Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch an (optional) trusted-timestamp token for ``digest_hex``.

    By default returns ``None`` (no TSA used). If ``tsa_stub`` is given it is
    called as ``tsa_stub(tsa_url, digest_hex)`` -- this is the clean injection
    point for tests and for a future real TSA client. If only ``tsa_url`` is
    given, the module-level ``_http_post_tsa`` seam is used (which raises until
    implemented). The returned token, when present, is folded into the signed
    header so it is covered by the HMAC.
    """
    if tsa_stub is not None:
        return tsa_stub(tsa_url or "", digest_hex)
    if tsa_url is not None:
        return _http_post_tsa(tsa_url, digest_hex)
    return None


# --------------------------------------------------------------------------- #
# Sign / verify
# --------------------------------------------------------------------------- #
def sign_file(
    path: str,
    key_path: str,
    *,
    timestamp: Optional[str] = None,
    sig_path: Optional[str] = None,
    tsa_url: Optional[str] = None,
    tsa_stub: Optional[Callable[[str, str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Create a detached HMAC-SHA256 signature for ``path``.

    Parameters
    ----------
    path:
        File whose bytes are signed.
    key_path:
        File holding the raw secret key (see ``generate_key``).
    timestamp:
        Caller-supplied signing time. Passed in as an argument so the caller
        controls the recorded moment (and tests are deterministic). If omitted,
        the current UTC time is used. Stored verbatim and HMAC-covered.
    sig_path:
        Where to write the sidecar. Defaults to ``path + '.sig.json'``.
    tsa_url / tsa_stub:
        Optional trusted-timestamp hook (see ``request_tsa_token``). Off by
        default; no network I/O unless supplied.

    Returns the signature dict that was written to ``sig_path``.
    """
    src = Path(path)
    if not src.is_file():
        raise FileNotFoundError(f"cannot sign, not a file: {path}")

    key = load_key(key_path)
    if timestamp is None:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    file_sha256 = _file_sha256(src)
    tsa_token = request_tsa_token(file_sha256, tsa_url=tsa_url, tsa_stub=tsa_stub)

    header = _signed_header(
        filename=src.name,
        file_sha256=file_sha256,
        timestamp=timestamp,
        algorithm=SIG_ALGORITHM,
        version=SIG_VERSION,
        tsa=tsa_token,
    )
    signature = _compute_hmac(key, header)

    sidecar: Dict[str, Any] = dict(header)
    sidecar["signature"] = signature

    out_path = Path(sig_path) if sig_path else Path(str(src) + SIG_SUFFIX)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sidecar, indent=2, ensure_ascii=False), encoding="utf-8")
    return sidecar


def verify_file(path: str, sig_path: str, key_path: str) -> bool:
    """Verify ``path`` against its ``sig_path`` sidecar using ``key_path``.

    Returns ``True`` only if (a) the sidecar parses, (b) the file's current
    SHA-256 matches the signed digest, and (c) the HMAC recomputed over the
    signed header equals the stored signature, under the given key. Any
    tampering of the file, the timestamp/header, or a wrong key yields
    ``False``. Never raises on a bad/missing signature -- it returns ``False``.
    """
    src = Path(path)
    sig = Path(sig_path)
    if not src.is_file() or not sig.is_file():
        return False

    try:
        sidecar = json.loads(sig.read_text(encoding="utf-8"))
        stored_sig = sidecar["signature"]
        signed_digest = sidecar["file_sha256"]
        header = _signed_header(
            filename=sidecar["filename"],
            file_sha256=signed_digest,
            timestamp=sidecar["timestamp"],
            algorithm=sidecar.get("algorithm", SIG_ALGORITHM),
            version=sidecar.get("version", SIG_VERSION),
            tsa=sidecar.get("tsa"),
        )
    except (json.JSONDecodeError, KeyError, TypeError, OSError):
        return False

    try:
        key = load_key(key_path)
    except (OSError, ValueError):
        return False

    # Bind the signature to the actual bytes on disk right now.
    actual_digest = _file_sha256(src)
    if not hmac.compare_digest(actual_digest, str(signed_digest)):
        return False

    expected_sig = _compute_hmac(key, header)
    return hmac.compare_digest(expected_sig, str(stored_sig))


def _ed_backend():
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError:
        raise ValueError("Ed25519 requires the optional root-justice[ed25519] extra") from None
    return serialization, ed25519, InvalidSignature, UnsupportedAlgorithm


def sign_ed25519(path: str, private_key: str, *, sig_path=None, timestamp=None) -> Dict[str, Any]:
    """Seal a canonical header with an operator-provided Ed25519 PEM private key."""
    serialization, ed, _, unsupported = _ed_backend()
    src, pem = Path(path), Path(private_key)
    out = Path(sig_path or path + SIG_SUFFIX)
    if src.samefile(pem) or (out.exists() and (out.samefile(src) or out.samefile(pem))):
        raise ValueError("Evidence, key and signature must be separate files")
    try:
        key = serialization.load_pem_private_key(pem.read_bytes(), password=None)
    except (TypeError, ValueError, unsupported):
        raise ValueError("Expected an unencrypted Ed25519 private PEM") from None
    if not isinstance(key, ed.Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key")
    header = _signed_header(filename=src.name, file_sha256=_file_sha256(src),
                            timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
                            algorithm="Ed25519", version=1, tsa=None)
    sidecar = dict(header, signature=key.sign(_canonical(header)).hex())
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sidecar, indent=2), encoding="utf-8")
    return sidecar


def verify_ed25519(path: str, public_key: str, *, sig_path=None) -> bool:
    """The verifier supplies a trusted public PEM independently of the sidecar."""
    serialization, ed, invalid, unsupported = _ed_backend()
    try:
        key = serialization.load_pem_public_key(Path(public_key).read_bytes())
        if not isinstance(key, ed.Ed25519PublicKey):
            return False
        header = json.loads(Path(sig_path or path + SIG_SUFFIX).read_text(encoding="utf-8"))
        if not isinstance(header, dict):
            return False
        signature = bytes.fromhex(header.pop("signature"))
        if not isinstance(header.get("timestamp"), str):
            return False
        expected = _signed_header(filename=Path(path).name, file_sha256=_file_sha256(Path(path)),
                                  timestamp=header["timestamp"], algorithm="Ed25519", version=1, tsa=None)
        if _canonical(expected) != _canonical(header):
            return False
        key.verify(signature, _canonical(header))
        return True
    except (OSError, ValueError, TypeError, KeyError, invalid, unsupported):
        return False


__all__ = [
    "sign_ed25519",
    "verify_ed25519",
    "generate_key",
    "load_key",
    "sign_file",
    "verify_file",
    "request_tsa_token",
    "SIG_SUFFIX",
    "SIG_ALGORITHM",
    "SIG_VERSION",
]
