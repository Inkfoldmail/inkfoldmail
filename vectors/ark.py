#!/usr/bin/env python3
"""Known answers for the wraps of SCR-007 part 1 (Changes 1 to 4, 7, 8 and 10): writes `ark.json` to stdout.

    python3 -I ark.py [vectors directory] > ark.json

Not reviewed by a cryptographer. Every key is disposable and public. Standard library only: no code of this project and
no cryptography library. It is slow and leaks timing, so it is for vectors and nothing else.

Before it writes anything it checks its own primitives against texts pinned in the vectors directory (see `check`), and
that the seed is on the list in `public-seeds.txt`.
"""
import hashlib
import hmac
import json
import re
import struct
import sys
from pathlib import Path

VECTORS = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
SEED = "inkfoldmail public test seed 1"


# --- primitives ---

def hkdf_extract(salt, ikm):
    return hmac.digest(salt or bytes(32), ikm, "sha256")


def hkdf_expand(prk, info, length):
    out = block = b""
    while len(out) < length:
        block = hmac.digest(prk, block + info + bytes([len(out) // 32 + 1]), "sha256")
        out += block
    return out[:length]


def rounds(state):
    """The 20 ChaCha rounds, without the final addition."""
    x = list(state)

    def quarter(a, b, c, d):
        for p, q, r, n in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            x[p] = (x[p] + x[q]) & 0xFFFFFFFF
            v = x[r] ^ x[p]
            x[r] = (v << n | v >> (32 - n)) & 0xFFFFFFFF

    for _ in range(10):
        for i in range(4):
            quarter(i, 4 + i, 8 + i, 12 + i)
        for i in range(4):
            quarter(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return x


def initial(key, last16):
    return struct.unpack("<16I", b"expand 32-byte k" + key + last16)


def chacha20(key, counter, nonce, data):
    out = b""
    for i in range(0, len(data), 64):
        state = initial(key, struct.pack("<I", counter + i // 64) + nonce)
        stream = struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(rounds(state), state)))
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], stream))
    return out


def poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    total = 0
    for i in range(0, len(message), 16):
        total = (total + int.from_bytes(message[i:i + 16] + b"\1", "little")) * r % (2**130 - 5)
    return ((total + int.from_bytes(key[16:], "little")) % 2**128).to_bytes(16, "little")


def chacha20_poly1305(key, nonce, aad, plaintext):
    def pad(b):
        return b + bytes(-len(b) % 16)

    ct = chacha20(key, 1, nonce, plaintext)
    lengths = struct.pack("<QQ", len(aad), len(ct))
    return ct + poly1305(chacha20(key, 0, nonce, bytes(32)), pad(aad) + pad(ct) + lengths)


def hchacha20(key, nonce16):
    x = rounds(initial(key, nonce16))
    return struct.pack("<8I", *x[:4], *x[12:])


def seal(key, nonce, aad, plaintext):
    """XChaCha20-Poly1305: the ciphertext, then the 16-byte tag."""
    assert len(key) == 32 and len(nonce) == 24
    return chacha20_poly1305(hchacha20(key, nonce[:16]), bytes(4) + nonce[16:], aad, plaintext)


P = 2**255 - 19
D = -121665 * pow(121666, -1, P) % P


def ed25519_public(seed):
    def add(p, q):
        (x1, y1), (x2, y2) = p, q
        t = D * x1 * x2 * y1 * y2 % P
        return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)

    y = 4 * pow(5, -1, P) % P
    xx = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if x * x % P != xx:
        x = x * pow(2, (P - 1) // 4, P) % P
    base, point = (x if x % 2 == 0 else P - x, y), (0, 1)
    scalar = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    scalar = scalar & ~(7 | 1 << 255) | 1 << 254
    while scalar:
        if scalar & 1:
            point = add(point, base)
        base, scalar = add(base, base), scalar >> 1
    return (point[1] | (point[0] & 1) << 255).to_bytes(32, "little")


# --- the primitives against published texts ---

def values(text, name):
    """Each named value of a text and its hexadecimal digits, which may go on over several lines."""
    return re.findall(rf"^   {name}((?:\s+[0-9a-f]{{2,}}(?=\s)|[0-9a-f]{{2,}}(?=\s))*)", text, re.M)


def check():
    """Raises if a primitive disagrees. Says on stderr what was compared with what."""
    text = (VECTORS / "third-party/hpke/rfc9180-A2-1.txt").read_text()
    one = {k: bytes.fromhex(v) for k, v in re.findall(r"^(\w+): ([0-9a-f]*)$", text.split("A.2.1.1.")[0], re.M)
           if len(v) % 2 == 0}
    suite = b"HPKE" + struct.pack(">HHH", 32, 1, 3)
    secret = hkdf_extract(one["shared_secret"], b"HPKE-v1" + suite + b"secret")
    assert secret == one["secret"]
    for label, name, length in ((b"key", "key", 32), (b"base_nonce", "base_nonce", 12), (b"exp", "exporter_secret", 32)):
        info = struct.pack(">H", length) + b"HPKE-v1" + suite + label + one["key_schedule_context"]
        assert hkdf_expand(secret, info, length) == one[name], name
    sealed = re.findall(r"^pt: (\w+)\naad: (\w+)\nnonce: (\w+)\nct: (\w+)$", text, re.M)
    assert len(sealed) == 6
    for case in sealed:
        pt, aad, nonce, ct = map(bytes.fromhex, case)
        assert chacha20_poly1305(one["key"], nonce, aad, pt) == ct
    print("ok: HKDF-SHA256, 1 extract and 3 expands of RFC 9180 A.2.1 (pinned)", file=sys.stderr)
    print("ok: ChaCha20-Poly1305 (12-byte nonce), 6 seals of RFC 9180 A.2.1.1 (pinned)", file=sys.stderr)

    text = (VECTORS / "third-party/dpop/rfc8032.txt").read_text()
    text = text[text.index("7.1.  Test Vectors for Ed25519\n\n"):text.index("7.2.  Test Vectors for Ed25519ctx\n\n")]
    keys = re.findall(r"SECRET KEY:\n((?: +[0-9a-f]+\n)+)\s*PUBLIC KEY:\n((?: +[0-9a-f]+\n)+)", text)
    assert len(keys) >= 3
    for case in keys:
        seed, public = (bytes.fromhex("".join(part.split())) for part in case)
        assert ed25519_public(seed) == public
    print(f"ok: Ed25519 public key, {len(keys)} keys of RFC 8032 section 7.1 (pinned)", file=sys.stderr)

    text = (VECTORS / "third-party/hkdf/rfc5869.txt").read_text()
    text = text[text.index("A.1.  Test Case 1\n"):text.index("A.4.  Test Case 4\n")]
    cases = [{k: bytes.fromhex(v) for k, v in values(case, r"(IKM|salt|info|PRK|OKM) +=(?: 0x)?")}
             | {"L": int(re.search(r"L +=\s+(\d+)", case)[1])}
             for case in text.split("Hash = SHA-256\n")[1:]]
    assert len(cases) == 3
    for case in cases:
        prk = hkdf_extract(case["salt"], case["IKM"])
        assert prk == case["PRK"] and len(case["OKM"]) == case["L"]
        assert hkdf_expand(prk, case["info"], case["L"]) == case["OKM"]
    print("ok: HKDF-SHA256, test cases 1 to 3 of RFC 5869, appendix A (pinned)", file=sys.stderr)

    text = (VECTORS / "third-party/xchacha20poly1305/draft-irtf-cfrg-xchacha-03.txt").read_text()
    key, nonce = (bytes.fromhex(re.sub(r"[:\s]", "", part)) for part in re.search(
        r"Key = ([0-9a-f:\s]+)\..*?Nonce = \(([0-9a-f:]+)\)", text[text.index("2.2.1.  Test Vector for the HChaCha20 Block Function\n"):],
        re.S).groups())
    subkey = re.search(r"256-bit key:\s+((?:[0-9a-f]{8}\s+){8})Resultant HChaCha20 subkey", text)[1]
    assert hchacha20(key, nonce) == bytes.fromhex(subkey)
    print("ok: HChaCha20, the subkey of draft-irtf-cfrg-xchacha-03, section 2.2.1 (pinned)", file=sys.stderr)

    text = text[text.index("A.3.1.  AEAD_XCHACHA20_POLY1305\n\n   Plaintext:"):text.index("A.3.2.  XChaCha20\n\nA.3.2.1.")]
    case = {k: bytes.fromhex(v) for k, v in values(text, r"(Plaintext|AAD|Key|IV|Ciphertext|Tag):")}
    assert (len(case["Key"]), len(case["IV"]), len(case["Tag"])) == (32, 24, 16)
    assert seal(case["Key"], case["IV"], case["AAD"], case["Plaintext"]) == case["Ciphertext"] + case["Tag"]
    print("ok: XChaCha20-Poly1305, the seal of the same draft, appendix A.3.1 (pinned)", file=sys.stderr)

    assert SEED in (VECTORS / "public-seeds.txt").read_text().splitlines()


# --- SCR-007 ---

def lp(x):
    return struct.pack(">Q", len(x)) + x


def u32(n):
    return struct.pack(">I", n)


def fixture(name, length=32):
    """The first bytes of SHA-256(SEED/name/0), SHA-256(SEED/name/1) and so on, joined."""
    blocks = (hashlib.sha256(f"{SEED}/{name}/{i}".encode()).digest() for i in range(-(-length // 32)))
    return b"".join(blocks)[:length]


ACCOUNT, OTHER_ACCOUNT = fixture("account_uuid", 16), fixture("other account_uuid", 16)
ENTROPY, ARK = fixture("recovery entropy"), fixture("ark")
L = "inkfoldmail/v1/"


def derive(ikm, account, label):
    return hkdf_expand(hkdf_extract(account, ikm), label.encode(), 32)


def wrap(ark_version=1, label=L + "recovery/wrap", aad_label=L + "ark-wrap", plaintext=None):
    if plaintext is None:
        plaintext = lp(ARK) + lp(fixture("roster_fingerprint")) + lp(fixture("identity_pub"))
    nonce, key = fixture("nonce recovery", 24), derive(ENTROPY, ACCOUNT, label)
    aad = aad_label.encode() + b"".join(map(lp, (b"\1", ACCOUNT, b"recovery", b"", u32(ark_version))))
    ct = seal(key, nonce, aad, plaintext)
    return {"label": label, "factor_kind": "recovery", "factor_id": b"", "ark_version": ark_version, "wrap_key": key, "nonce": nonce, "aad": aad,
            "plaintext": plaintext, "ct": ct, "stored": stored_wrap(ark_version=u32(ark_version), nonce=nonce, ct=ct)}


def stored_wrap(nonce, ct, layout=b"\1", factor_kind=b"recovery", factor_id=b"", ark_version=u32(1)):
    return layout + b"".join(map(lp, (factor_kind, factor_id, ark_version, nonce, ct)))


def wrap_key(name, key_type, key_version, plaintext, label=None):
    label = label or f"{L}ark-key/{key_type}"
    nonce, key = fixture(f"nonce {name}", 24), derive(ARK, ACCOUNT, label)
    aad = (L + "ark-key").encode() + b"".join(
        map(lp, (b"\1", ACCOUNT, key_type.encode(), u32(key_version), u32(1))))
    ct = seal(key, nonce, aad, plaintext)
    return {"key_type": key_type, "label": label, "key_version": key_version, "ark_version": 1, "wrap_key": key,
            "nonce": nonce, "aad": aad, "plaintext": plaintext, "ct": ct,
            "stored": stored_key(key_type, nonce, ct, key_version=u32(key_version))}


def stored_key(key_type, nonce, ct, layout=b"\1", key_version=u32(1), ark_version=u32(1)):
    return layout + b"".join(map(lp, (key_type.encode(), key_version, ark_version, nonce, ct)))


def flip(data, at):
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]


def encodings():
    """One case for each line of the table of Change 2 but the boolean: no accepted text says which byte is true."""
    item, uuid = fixture("byte string", 3), ACCOUNT
    label = (L + "ark-wrap").encode()
    cases = [
        ("a label and no field", [], b""),
        ("byte string, empty", [{"bytes": b""}], lp(b"")),
        ("byte string of 1 byte", [{"bytes": b"\xff"}], lp(b"\xff")),
        ("byte string of 256 bytes", [{"bytes": bytes(range(256))}], lp(bytes(range(256)))),
        ("id", [{"id": uuid}], lp(uuid)),
        ("u32", [{"u32": 0x01020304}], lp(bytes([1, 2, 3, 4]))),
        ("u64", [{"u64": 0x0102030405}], lp(bytes([0, 0, 0, 1, 2, 3, 4, 5]))),
        ("text, not normalised", [{"text": "e\u0301"}], lp(b"e\xcc\x81")),
        ("a file", [{"bytes": b"a = 1\n"}], lp(b"a = 1\n")),
        ("absent field", [{"optional": None}], lp(b"\0")),
        ("present field", [{"optional": {"u32": 7}}], lp(b"\1" + u32(7))),
        ("present and empty field", [{"optional": {"bytes": b""}}], lp(b"\1")),
        ("empty list", [{"list": []}], lp(b"")),
        ("list of 2", [{"list": [{"bytes": item}, {"bytes": b""}]}], lp(lp(item) + lp(b""))),
        ("nested structure", [{"structure": [{"u32": 1}, {"text": "a"}]}], lp(lp(u32(1)) + lp(b"a"))),
        ("two fields", [{"bytes": b"ab"}, {"bytes": b"c"}], lp(b"ab") + lp(b"c")),
        ("the same bytes, moved to the neighbour", [{"bytes": b"a"}, {"bytes": b"bc"}], lp(b"a") + lp(b"bc")),
    ]
    return [{"name": n, "label": label.decode(), "fields": f, "bytes": label + b} for n, f, b in cases]


def derivations():
    out = []
    for account in (ACCOUNT, OTHER_ACCOUNT):
        for use in ("wrap", "sig", "reset"):
            label = f"{L}recovery/{use}"
            case = {"ikm": ENTROPY, "salt": account, "info": label, "prk": hkdf_extract(account, ENTROPY),
                    "okm": derive(ENTROPY, account, label)}
            if use != "wrap":
                case["ed25519_public_key"] = ed25519_public(case["okm"])
            out.append(case)
    return out


def refused_wraps(good):
    nonce, ct, stored = good["nonce"], good["ct"], good["stored"]
    inner = good["plaintext"]
    caller = {"entropy": ENTROPY, "account_uuid": ACCOUNT, "factor_kind": "recovery", "factor_id": b"",
              "lowest_ark_version": 1}
    at_nonce = len(stored) - len(ct) - 8 - 24
    wrong_label = wrap(label=L + "ark-wrap/recovery")["stored"]
    cases = [
        ("empty input", b"", "Refused", {}),
        ("the layout byte alone", b"\1", "Refused", {}),
        ("cut by one byte", stored[:-1], "Refused", {}),
        ("one byte more", stored + b"\0", "Refused", {}),
        ("bytes left over within the largest length", stored_wrap(nonce, ct[:-9]) + bytes(9), "Refused", {}),
        ("the last field is missing", stored[:-len(ct) - 8], "Refused", {}),
        ("first byte 0", b"\0" + stored[1:], "Refused", {}),
        ("first byte 2", b"\2" + stored[1:], "Refused", {}),
        ("a length of 2^64 - 1", b"\1" + b"\xff" * 8 + stored[9:], "Refused", {}),
        ("a little-endian length", b"\1" + struct.pack("<Q", 8) + stored[9:], "Refused", {}),
        ("factor_kind: a changed byte", flip(stored, 9), "Refused", {}),
        ("factor_kind: device", stored_wrap(nonce, ct, factor_kind=b"device"), "Refused", {}),
        ("factor_id: 1 byte", stored_wrap(nonce, ct[:-1], factor_id=b"\0"), "Refused", {}),
        ("factor_id: 16 bytes", stored_wrap(nonce, ct, factor_id=fixture("device_id", 16)), "Refused", {}),
        ("ark_version: 0", stored_wrap(nonce, ct, ark_version=u32(0)), "Refused", {}),
        ("ark_version: 8 bytes wide", stored_wrap(nonce, ct, ark_version=bytes(7) + b"\1"), "Refused", {}),
        ("ark_version: below the caller's lowest", stored, "Refused", {"lowest_ark_version": 2}),
        ("ark_version: changed to 2", stored_wrap(nonce, ct, ark_version=u32(2)), "Open", {}),
        ("nonce: 12 bytes", stored_wrap(nonce[:12], ct), "Refused", {}),
        ("nonce: 23 bytes", stored_wrap(nonce[:23], ct), "Refused", {}),
        ("nonce: a changed first byte", flip(stored, at_nonce), "Open", {}),
        ("nonce: a changed last byte", flip(stored, at_nonce + 23), "Open", {}),
        ("ct: one byte short", stored_wrap(nonce, ct[:-1]), "Refused", {}),
        ("ct: a changed first byte", flip(stored, len(stored) - len(ct)), "Open", {}),
        ("ct: a changed last byte of the tag", flip(stored, len(stored) - 1), "Open", {}),
        ("another account_uuid", stored, "Open", {"account_uuid": OTHER_ACCOUNT}),
        ("another entropy", stored, "Open", {"entropy": fixture("other recovery entropy")}),
        ("made under the withdrawn label ark-wrap/recovery", wrong_label, "Open", {}),
        ("made with ark-key at the start of the associated data", wrap(aad_label=L + "ark-key")["stored"], "Open", {}),
        ("opens, but the inner lengths are 31, 33 and 32",
         wrap(plaintext=lp(inner[8:39]) + lp(b"\0" + inner[48:80]) + inner[80:])["stored"], "Open", {}),
        ("opens, but holds 1 field of 112 bytes", wrap(plaintext=lp(bytes(112)))["stored"], "Open", {}),
        ("ark_version: 3 bytes wide", stored_wrap(nonce, ct, ark_version=u32(1)[1:]), "Refused", {}),
        ("factor_id: the caller expects 16 bytes", stored, "Refused", {"factor_id": fixture("device_id", 16)}),
        ("a stored key in place of a wrap", KEYS["aik"]["stored"], "Refused", {}),
    ]
    return [{"name": n, "caller": caller | c, "stored": s, "error": e} for n, s, e, c in cases]


def refused_keys(good_wrap):
    aik, mek, pgp = KEYS["aik"], KEYS["mek x25519"], KEYS["openpgp"]
    nonce, ct, stored = aik["nonce"], aik["ct"], aik["stored"]
    caller = {"ark": ARK, "ark_version": 1, "account_uuid": ACCOUNT, "key_type": "aik", "lowest_key_version": 1}
    at_nonce = len(stored) - len(ct) - 8 - 24
    version = u32(aik["key_version"])
    private = mek["plaintext"][2:]

    def suite(number):
        return wrap_key("mek x25519", "mek", 2, struct.pack(">H", number) + private)["stored"]

    cases = [
        ("cut by one byte", stored[:-1], "Refused", {}),
        ("one byte more", stored + b"\0", "Refused", {}),
        ("first byte 2", b"\2" + stored[1:], "Refused", {}),
        ("key_type: a changed byte", flip(stored, 9), "Refused", {}),
        ("key_type: a genuine aik, thread-hmac expected", stored, "Refused", {"key_type": "thread-hmac"}),
        ("key_type: an aik renamed thread-hmac, which has the same length",
         stored_key("thread-hmac", nonce, ct, key_version=version), "Open", {"key_type": "thread-hmac"}),
        ("key_version: 0", stored_key("aik", nonce, ct, key_version=u32(0)), "Refused", {}),
        ("key_version: below the caller's lowest", stored, "Refused", {"lowest_key_version": aik["key_version"] + 1}),
        ("key_version: raised by one", stored_key("aik", nonce, ct, key_version=u32(aik["key_version"] + 1)), "Open", {}),
        ("ark_version: 0", stored_key("aik", nonce, ct, key_version=version, ark_version=u32(0)), "Refused", {}),
        ("ark_version: the caller's ARK has another", stored, "Refused", {"ark_version": 2}),
        ("ark_version: changed to 2, the caller's too",
         stored_key("aik", nonce, ct, key_version=version, ark_version=u32(2)), "Open", {"ark_version": 2}),
        ("nonce: 23 bytes", stored_key("aik", nonce[:23], ct, key_version=version), "Refused", {}),
        ("nonce: a changed byte", flip(stored, at_nonce), "Open", {}),
        ("ct: one byte short", stored_key("aik", nonce, ct[:-1], key_version=version), "Refused", {}),
        ("ct: one byte long", stored_key("aik", nonce, ct + b"\0", key_version=version), "Refused", {}),
        ("ct: a changed first byte", flip(stored, len(stored) - len(ct)), "Open", {}),
        ("ct: a changed last byte of the tag", flip(stored, len(stored) - 1), "Open", {}),
        ("another account_uuid", stored, "Open", {"account_uuid": OTHER_ACCOUNT}),
        ("another ARK", stored, "Open", {"ark": fixture("other ark")}),
        ("made under the label of thread-hmac",
         wrap_key("aik", "aik", aik["key_version"], aik["plaintext"], L + "ark-key/thread-hmac")["stored"], "Open", {}),
        ("mek: suite 0", suite(0), "Open", {"key_type": "mek"}),
        ("mek: suite 3", suite(3), "Open", {"key_type": "mek"}),
        ("mek: suite 1 in little-endian", suite(0x0100), "Open", {"key_type": "mek"}),
        ("openpgp: a ct shorter than a tag", stored_key("openpgp", pgp["nonce"], pgp["ct"][:15]), "Refused",
         {"key_type": "openpgp"}),
        ("openpgp: one byte more", pgp["stored"] + b"\0", "Refused", {"key_type": "openpgp"}),
        ("key_version: 3 bytes wide", stored_key("aik", nonce, ct, key_version=version[1:]), "Refused", {}),
        ("ark_version: 3 bytes wide", stored_key("aik", nonce, ct, key_version=version, ark_version=u32(1)[1:]),
         "Refused", {}),
        ("ark_version: higher than the caller's ARK has",
         stored_key("aik", nonce, ct, key_version=version, ark_version=u32(2)), "Refused", {}),
        ("mek: ct one byte short", stored_key("mek", mek["nonce"], mek["ct"][:-1], key_version=u32(2)), "Refused",
         {"key_type": "mek"}),
        ("thread-hmac: ct one byte short", stored_key("thread-hmac", KEYS["thread-hmac"]["nonce"],
         KEYS["thread-hmac"]["ct"][:-1], key_version=u32(5)), "Refused", {"key_type": "thread-hmac"}),
        ("openpgp: a ct of 16 bytes, an empty plaintext", wrap_key("openpgp", "openpgp", 4, b"")["stored"], "Refused",
         {"key_type": "openpgp"}),
        ("a wrap of the ARK in place of a key", good_wrap["stored"], "Refused", {}),
    ]
    return [{"name": n, "caller": caller | c, "stored": s, "error": e} for n, s, e, c in cases]


KEYS = {}


def main():
    check()
    good = wrap()
    for name, key_type, key_version, plaintext in (
        ("openpgp", "openpgp", 4, fixture("openpgp bytes", 100)),
        ("mek x25519", "mek", 2, b"\0\1" + fixture("mek x25519")),
        ("mek x-wing", "mek", 3, b"\0\2" + fixture("mek x-wing")),
        ("thread-hmac", "thread-hmac", 5, fixture("thread-hmac")),
        ("aik", "aik", 6, fixture("aik")),
    ):
        KEYS[name] = wrap_key(name, key_type, key_version, plaintext)
    # The byte counts that SCR-007 states, in Changes 3, 4 and 10: associated data, ct, stored.
    for case, sizes in (good, (92, 136, 213)), (KEYS["mek x25519"], (90, 50, 126)), (KEYS["mek x-wing"], (90, 50, 126)), \
            (KEYS["thread-hmac"], (98, 48, 132)), (KEYS["aik"], (90, 48, 124)):
        assert (len(case["aad"]), len(case["ct"]), len(case["stored"])) == sizes
    assert len(KEYS["openpgp"]["aad"]) == 94

    data = {
        "about": [
            "Known answers for SCR-007 part 1. Not reviewed by a cryptographer.",
            "Every key here is disposable and public. No install may use one.",
            "Made by ark.py, which uses no code of this project and no cryptography library.",
            "Bytes are hexadecimal. A label, a text, a factor_kind and a key_type are written as they are.",
            "Boolean fields are missing: no accepted text says which byte is true.",
            "The openpgp plaintext is 100 opaque bytes and not an OpenPGP key.",
            "The device wrap is missing: it is not accepted (SCR-007, Part 1b).",
        ],
        "seed": SEED,
        "seed_function": "fixture(name, n) = the first n bytes of SHA-256(seed/name/0) || SHA-256(seed/name/1) || ..., "
                         "each input as ASCII with '/' between the parts and the counter in decimal",
        "fixtures": {name: fixture(name, n) for name, n in (
            ("account_uuid", 16), ("other account_uuid", 16), ("recovery entropy", 32), ("other recovery entropy", 32),
            ("ark", 32), ("other ark", 32), ("roster_fingerprint", 32), ("identity_pub", 32), ("device_id", 16),
            ("byte string", 3), ("nonce recovery", 24), ("openpgp bytes", 100), ("nonce openpgp", 24),
            ("mek x25519", 32), ("nonce mek x25519", 24), ("mek x-wing", 32), ("nonce mek x-wing", 24),
            ("thread-hmac", 32), ("nonce thread-hmac", 24), ("aik", 32), ("nonce aik", 24))},
        "encodings": encodings(),
        "derivations": derivations(),
        "recovery_wrap": {"entropy": ENTROPY, "account_uuid": ACCOUNT, "ark": ARK,
                          "roster_fingerprint": fixture("roster_fingerprint"),
                          "identity_pub": fixture("identity_pub")} | good,
        "keys": [{"name": name, "ark": ARK, "account_uuid": ACCOUNT} | case for name, case in KEYS.items()],
        "recovery_wrap_errors": refused_wraps(good),
        "key_errors": refused_keys(good),
    }
    json.dump(data, sys.stdout, indent=1, default=bytes.hex)
    print()


main()
