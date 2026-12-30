"""Worked example of SCR-076. The seed is public and disposable: no install may use it."""
import base64, hashlib, struct, json, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
b64=lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
LP=lambda b: struct.pack(">Q",len(b))+b
def bits(d):
    n=int.from_bytes(d,"big"); return 256-n.bit_length()
seed=hashlib.sha256(b"inkfoldmail public test seed relay 1").digest()
key=Ed25519PrivateKey.from_private_bytes(seed); pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
T=1798545600
install=bytes(range(16)); handle=bytes(range(32)); base=b"https://relay.example.org"
print("seed",seed.hex()); print("install_pub",pub.hex(),b64(pub))
body=json.dumps({"handle":b64(handle),"ct":"A"*3072,"prio":"high","ttl":86400},separators=(",",":")).encode()
assert base64.urlsafe_b64decode("A"*3072)==bytes(2304)
print("push body bytes",len(body),"sha256",hashlib.sha256(body).hexdigest())
signed=b"inkfoldmail/v1/sig/relay-push"+LP(install)+LP(base)+LP(struct.pack(">Q",T))+LP(body)
sig=key.sign(signed); print("signed bytes",len(signed),"sha256",hashlib.sha256(signed).hexdigest())
print("signature",b64(sig)); print("install",b64(install))
def work(subject,hour,zero):
    head=b"inkfoldmail/v1/relay-work"+LP(base)+LP(subject)+LP(struct.pack(">Q",hour)); c=0
    while True:
        d=hashlib.sha256(head+LP(struct.pack(">Q",c))).digest()
        if bits(d)>=zero: return c,d
        c+=1
t=time.time(); c,d=work(b"install"+LP(pub),T//3600,16); print("work install 16 bits hour",T//3600,"counter",c,d.hex())
c2,d2=work(b"handle"+LP(b"apns")+LP(b"org.example.mail")+LP(b"00"*32),T//3600,16); print("work handle",c2,d2.hex())
