"""Known answer for SCR-033, items 2 to 6. Disposable seed (32 bytes of 0x07), test only."""
import hashlib, struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
LABEL = b"inkfoldmail/v1/sig/config"
toml = b'version = 7\ninstall_id = "000102030405060708090a0b0c0d0e0f"\n'
key = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
signed = LABEL + struct.pack(">Q", len(toml)) + toml
sig = key.sign(signed)
key.public_key().verify(sig, signed)
file = sig + toml
mark = struct.pack(">Q", 7) + hashlib.sha256(file).digest()
print("public key ", pub.hex())
print("toml bytes ", len(toml), toml.hex())
print("signed     ", len(signed), signed.hex())
print("signature  ", sig.hex())
print("file bytes ", len(file), "sha256", hashlib.sha256(file).hexdigest())
print("mark       ", len(mark), mark.hex())
for name, m in [("no label", struct.pack(">Q", len(toml)) + toml), ("little-endian", LABEL + struct.pack("<Q", len(toml)) + toml), ("toml alone", toml)]:
    print("must fail: signature over", name, key.sign(m).hex()[:16], "...")
