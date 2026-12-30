"""Signs the configurations of this folder for the tests of edge-gate (SCR-033, decisions 2 and 3).

Disposable seed (32 bytes of 0x07, as in scr/033-signed-configuration.py), test only. Each file is signed twice, for the
id of a test install and for another one (SCR-074, rule 5). Writes the file `signatures` beside it.
"""
import struct
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

FOLDER = Path(__file__).parent
IDS = {"test": bytes(15) + b"\x01", "other": bytes(range(16))}
key = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
lines = []
for path in sorted(FOLDER.glob("*.toml")):
    for kind, install_id in IDS.items():
        toml = path.read_bytes().replace(b"INSTALL", install_id.hex().encode())
        signed = b"inkfoldmail/v1/sig/config" + struct.pack(">Q", len(toml)) + toml
        lines.append(f"{path.stem} {kind} {key.sign(signed).hex()}\n")
(FOLDER / "signatures").write_text("".join(lines))
