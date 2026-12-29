#!/usr/bin/env python3
"""The worked examples of SCR-088 and SCR-089. DISPOSABLE KEYS. Not reviewed by a cryptographer.
Needs `cryptography`. BLAKE3 is written out below. It was compared once with the C code of the crate `blake3` 1.8.9."""
import hashlib, hmac, struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as S

# --- BLAKE3, 32 bytes of output, portable and slow
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
START, END, PARENT, ROOT, KEYED, CONTEXT, MATERIAL = 1, 2, 4, 8, 16, 32, 64
M32 = 0xFFFFFFFF

def compress(cv, block, counter, length, flags):
    m = list(struct.unpack("<16I", block.ljust(64, b"\0")))
    v = list(cv) + IV[:4] + [counter & M32, counter >> 32, length, flags]
    rot = lambda x, n: ((x >> n) | (x << (32 - n))) & M32
    def g(a, b, c, d, x, y):
        v[a] = (v[a] + v[b] + x) & M32; v[d] = rot(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & M32; v[b] = rot(v[b] ^ v[c], 12)
        v[a] = (v[a] + v[b] + y) & M32; v[d] = rot(v[d] ^ v[a], 8)
        v[c] = (v[c] + v[d]) & M32; v[b] = rot(v[b] ^ v[c], 7)
    for _ in range(7):
        g(0, 4, 8, 12, m[0], m[1]); g(1, 5, 9, 13, m[2], m[3])
        g(2, 6, 10, 14, m[4], m[5]); g(3, 7, 11, 15, m[6], m[7])
        g(0, 5, 10, 15, m[8], m[9]); g(1, 6, 11, 12, m[10], m[11])
        g(2, 7, 8, 13, m[12], m[13]); g(3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in PERM]
    return [v[i] ^ v[i + 8] for i in range(8)]

def tree(key, data, flags):
    def node(part, first, root):
        if len(part) <= 1024:
            cv, blocks = key, [part[i:i + 64] for i in range(0, len(part), 64)] or [b""]
            for i, block in enumerate(blocks):
                f = flags | (START if i == 0 else 0)
                if i == len(blocks) - 1:
                    f |= END | (ROOT if root else 0)
                cv = compress(cv, block, first, len(block), f)
            return cv
        left = 1024
        while left * 2 < len(part):
            left *= 2
        both = node(part[:left], first, False) + node(part[left:], first + left // 1024, False)
        return compress(key, struct.pack("<16I", *both), 0, 64, flags | PARENT | (ROOT if root else 0))
    return struct.pack("<8I", *node(data, 0, True))

words = lambda b: list(struct.unpack("<8I", b))
blake3 = lambda data: tree(IV, data, 0)
blake3_keyed = lambda key, data: tree(words(key), data, KEYED)
blake3_derive = lambda context, data: tree(words(tree(IV, context, CONTEXT)), data, MATERIAL)

# --- helpers
u32 = lambda n: n.to_bytes(4, "big")
u64 = lambda n: n.to_bytes(8, "big")
LP = lambda b: u64(len(b)) + b
key = lambda byte: Ed25519PrivateKey.from_private_bytes(bytes([byte]) * 32)
public = lambda k: k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
INSTALL = bytes(range(16))
ALICE, BOB = bytes(range(0xA0, 0xB0)), bytes(range(0xB0, 0xC0))

# --- SCR-088
DIR_LABEL, HMAC_LABEL = b"inkfoldmail/v1/sig/directory", b"inkfoldmail/v1/dir-hmac"
MAX_DOMAINS, MAX_DOMAIN, MAX_ROWS, ROW = 20, 253, 8192, 48

def normal(local, domain):
    """The mailbox as the address parser gives it -> its normal form, or None."""
    atext = set(b"!#$%&'*+-/=?^_`{|}~.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
    if not local or not set(local) <= atext:
        return None
    local = local.split(b"+", 1)[0]
    out = local.lower() + b"@" + domain.lower()
    return out if local and len(out) <= 254 else None

row_key = lambda dir_key, address: hmac.new(dir_key, HMAC_LABEL + LP(address), hashlib.sha256).digest()

def directory(version, expires, domains, rows, dir_key, install, signer):
    part = DIR_LABEL + LP(u64(version)) + LP(u64(expires)) + LP(b"".join(LP(d) for d in sorted(domains))) \
        + LP(b"".join(h + a for h, a in sorted(rows))) + LP(dir_key) + LP(install)
    return part + signer.sign(part)

def frame(kind, signed):
    n, count = len(signed), b""
    while n >= 0x80:
        count += bytes([n & 0x7F | 0x80]); n >>= 7
    body = bytes([kind]) + count + bytes([n]) + signed
    return u32(len(body)) + body

def scr088():
    signer, dir_key, issued = key(0x0B), b"\x0d" * 32, 1_798_502_400
    people = [(b"alice", b"example.com", ALICE), (b"bob", b"example.com", BOB), (b"shop", b"example.org", ALICE)]
    rows = [(row_key(dir_key, normal(l, d)), a) for l, d, a in people]
    whole = directory(issued, issued + 1_382_400, [b"example.org", b"example.com"], rows, dir_key, INSTALL, signer)
    signer.public_key().verify(whole[-64:], whole[:-64])
    print("SCR-088\npublic key   ", public(signer).hex())
    for l, d, _ in people:
        a = normal(l, d); print(f"row key {a.decode():20}", row_key(dir_key, a).hex())
    print("HMAC input of alice@example.com:", (HMAC_LABEL + LP(b"alice@example.com")).hex())
    print("version", u64(issued).hex(), "expires_at", u64(issued + 1_382_400).hex())
    print("domains field:", b"".join(LP(d) for d in sorted([b"example.org", b"example.com"])).hex())
    print("rows in order:"); [print("  ", h.hex(), a.hex()) for h, a in sorted(rows)]
    print("signed part", len(whole) - 64, "bytes; container", len(whole), "bytes")
    print("SHA-256 of the signed part", hashlib.sha256(whole[:-64]).hexdigest())
    print("signature", whole[-64:].hex())
    f = frame(0x84, whole); print("frame: len", int.from_bytes(f[:4], "big"), "head", f[:7].hex())
    assert normal(b"Alice+news", b"Example.COM") == b"alice@example.com"
    assert normal(b"+x", b"example.com") is None and normal(b"a b", b"example.com") is None
    fixed = len(DIR_LABEL) + 6 * 8 + 8 + 8 + 32 + 16 + 64
    domains = lambda n, size: n * (8 + size)
    largest = fixed + domains(MAX_DOMAINS, MAX_DOMAIN) + MAX_ROWS * ROW
    built = directory(1, 2, [b"%02d" % i + b"a" * 251 for i in range(20)],
                      [(hashlib.sha256(u32(i)).digest(), ALICE) for i in range(MAX_ROWS)], dir_key, INSTALL, signer)
    smallest = len(directory(1, 2, [b"a"], [(b"\0" * 32, ALICE)], dir_key, INSTALL, signer))
    assert len(built) == largest
    print("fixed", fixed, "largest container", largest, "largest len", 1 + 3 + largest, "smallest container", smallest)
    print("5,250 addresses, 5 domains of 11:", fixed + domains(5, 11) + 5250 * ROW)
    print("one row as LP fields (32,16):", 8 + 8 + 32 + 8 + 16, "largest with those:", fixed + domains(20, 253) + 8192 * 72)

# --- SCR-089
CONTEXT_LABEL, SEAL_LABEL = b"inkfoldmail/v1/edge-seal", b"inkfoldmail/v1/sig/edge-seal"

def scr089():
    signer, epoch = key(0x05), 0x01020304
    routing = bytes.fromhex("01") + ALICE + bytes.fromhex("0000078a2002") + bytes(range(16))
    pkesk, seipd, envelope = bytes.fromhex("0102030405"), bytes.fromhex("2122232425"), bytes.fromhex("313233")
    head = LP(pkesk) + LP(seipd) + LP(envelope) + LP(routing)
    source = head + u32(epoch)
    digest = blake3_derive(CONTEXT_LABEL, source)
    signed = SEAL_LABEL + LP(INSTALL) + LP(u32(epoch)) + LP(digest)
    seal = signer.sign(signed); signer.public_key().verify(seal, signed)
    print("\nSCR-089\nrouting", len(routing), routing.hex())
    print("hash input", len(source), source.hex())
    print("digest", digest.hex())
    print("signed", len(signed), signed.hex())
    print("public key", public(signer).hex()); print("edge_sig", seal.hex())
    print("not this: keyed with derive_key(label, empty)", blake3_keyed(blake3_derive(CONTEXT_LABEL, b""), source).hex())
    print("not this: epoch little-endian", blake3_derive(CONTEXT_LABEL, head + epoch.to_bytes(4, "little")).hex())
    print("not this: plain BLAKE3", blake3(source).hex())
    print("not this: parts in file order", blake3_derive(CONTEXT_LABEL, LP(pkesk) + LP(envelope) + LP(seipd) + LP(routing) + u32(epoch)).hex())

if __name__ == "__main__":
    scr088(); scr089()
