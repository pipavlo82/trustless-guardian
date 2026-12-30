"""Small lab backend. Pure signatures, empty context, fixed DER SPKI profiles."""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

PROFILES = {
    "ML-DSA-65": (bytes.fromhex("308207b2300b0609608648016503040312038207a100"), 1952, 3309),
    "SLH-DSA-SHA2-128s": (bytes.fromhex("3030300b0609608648016503040314032100"), 32, 7856),
}


def openssl(*args):
    return subprocess.run(["openssl", *args], capture_output=True, timeout=30, check=True).stdout


def verify(algorithm, public, message, signature):
    if algorithm not in PROFILES or type(public) is not bytes or type(signature) is not bytes:
        return False
    prefix, size, length = PROFILES[algorithm]
    if len(public) != len(prefix) + size or not public.startswith(prefix) or len(signature) != length:
        return False
    with TemporaryDirectory() as tmp:
        key, data, sig = (Path(tmp) / name for name in ("public", "data", "signature"))
        key.write_bytes(public)
        data.write_bytes(message)
        sig.write_bytes(signature)
        try:
            openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", key,
                    "-keyform", "DER", "-in", data, "-sigfile", sig)
        except subprocess.CalledProcessError as exc:
            if exc.returncode == 1 and b"Signature Verification Failure" in exc.stdout:
                return False
            raise
    return True


class TestSigner:
    """Use only in disposable lab directories. No private key exported in evidence."""
    def __init__(self, folder, algorithm):
        if algorithm not in PROFILES:
            raise ValueError("PROFILE")
        folder.mkdir(mode=0o700)
        self.path = folder / "key.pem"
        self.algorithm = algorithm
        openssl("genpkey", "-algorithm", algorithm, "-out", self.path)
        self.public = openssl("pkey", "-in", self.path, "-pubout", "-outform", "DER")

    def sign(self, message):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "message"
            path.write_bytes(message)
            return openssl("pkeyutl", "-sign", "-rawin", "-inkey", self.path, "-in", path)
