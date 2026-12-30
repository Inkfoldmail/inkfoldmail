# Worked examples of SCR-069, 070 and 071. Not our code. Disposable test values only.
import hashlib, hmac, base64
lp=lambda b: len(b).to_bytes(8,'big')+b
u64=lambda n:n.to_bytes(8,'big')
H=lambda b: hashlib.sha256(b).digest()
B=lambda x:base64.urlsafe_b64encode(x).decode().rstrip('=')
def hkdf(ikm,salt,info):
    prk=hmac.new(salt,ikm,hashlib.sha256).digest()
    return hmac.new(prk,info+b'\x01',hashlib.sha256).digest()
# RFC 5869, case 1, first 32 bytes, checks hkdf itself
assert hkdf(b'\x0b'*22,bytes(range(13)),bytes(range(0xf0,0xfa))).hex()=='3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K
    pub=lambda s:K.from_private_bytes(s).public_key().public_bytes_raw()
    sig=lambda s,m:K.from_private_bytes(s).sign(m)
except ImportError: pub=sig=None
P=b'inkfoldmail/v1/'
acc=bytes(range(16)); inst=bytes(range(0x10,0x20)); d1=bytes(range(0x20,0x30)); d2=bytes(range(0x30,0x40)); d0=bytes(range(0x01,0x11))
k1=b'\xa1'*32; k2=b'\xa2'*32; aik=b'\xb1'*32; rec=b'\xb2'*32; now=1798502400
dev=lambda i,k,t,kind=1: lp(i)+lp(k)+lp(u64(t))+lp(bytes([kind]))
lab=P+b'sig/device-list'
def dl(v,devs,rev): return lab+lp(u64(v))+lp(b''.join(lp(dev(*d)) for d in devs))+lp(b''.join(lp(r) for r in rev))+lp(inst)
a=dl(1,[(d1,k1,now)],[]); b=dl(2,[(d1,k1,now),(d2,k2,now+60)],[d0])
print('label',len(lab))
for n,x in (('list v1',a),('list v2',b)): print(n,len(x),'container',len(x)+64,'sha256',H(x).hex())
print('v1 hex',a.hex())
print('item',len(dev(d1,k1,now)),'largest container',len(lab)+16+8+16*(8+len(dev(d1,k1,now)))+8+256*24+24+64)
s=bytes(range(0x40,0x50)); s2=bytes(range(0x50,0x60))
inv=hkdf(s,acc,P+b'invite/sig'); lnk=hkdf(s2,acc,P+b'link/sig')
print('invite seed',inv.hex()); print('link seed',lnk.hex())
bind=P+b'sig/enrolment-binding'+lp(inst)+lp(acc)+lp(aik)+lp(rec)+lp(u64(now)); print('binding',len(bind),H(bind).hex())
r=b'\xc1'*32; c=H(P+b'link/commit'+lp(r)); print('commit',c.hex())
hpk=b'\xd1'*1216
hand=P+b'sig/link-handover'+lp(inst)+lp(acc)+lp(d2)+lp(k2)+lp(hpk); print('handover',len(hand),len(hand)+64,H(hand).hex())
print('code %06d'%(int.from_bytes(H(P+b'link/code'+lp(H(hand))+lp(r))[:8],'big')%1000000))
pt=lp(b'\0'*32)+lp(b'\0'*4)+lp(b'\0'*32)+lp(b'\0'*32); print('plaintext',len(pt),'ct',len(pt)+16,'sealed',1120+len(pt)+16,'aad',len(lp(inst)+lp(acc)+lp(H(hand))))
if pub: print('invite pub',pub(inv).hex(),'\nlink pub',pub(lnk).hex(),'\nbinding sig',sig(inv,bind).hex())
L='inkfoldmail://enrol?v=1&h=vault.example.org&port=443&mode=tailnet&spki='+B(H(b'x'))+'&iid='+B(k1)+'&inst='+B(inst)+'&acc='+B(acc)+'&ck='+B(k2)+'&s='+B(s); print('invite link',len(L))
M='inkfoldmail://link?v=1&h=vault.example.org&port=443&mode=tailnet&spki='+B(H(b'x'))+'&inst='+B(inst)+'&acc='+B(acc)+'&aik='+B(aik)+'&c='+B(c)+'&s='+B(s2); print('device link',len(M))
print('Enrol',1+16+16+32+192+32,'Recover',1+16+16+32+192+32,'AddDevice',1+16+16+32,'RegisterStart',1+16+32+1,'FindRecovery',33,'Recovery',1+16+16+32)
# The approval, the associated data of the hand-over, and the descriptor. `sealed` is 1,268 times e1: X-Wing is not run here.
sealed=b'\xe1'*1268; ak=b'\xb3'*32; ik=b'\xc2'*32
ap=P+b'sig/link-approval'+lp(inst)+lp(acc)+lp(H(hand))+lp(H(b))+lp(H(sealed)); print('approval',len(ap),H(ap).hex())
aad=lp(inst)+lp(acc)+lp(H(hand)); print('aad',len(aad),aad.hex())
desc=P+b'sig/install-descriptor'+lp(inst)+lp(b'Example home')+lp(b'https://vault.example.org')+lp(b'tailnet')+lp(k2)+lp(u64(now))
print('descriptor',len(desc),len(desc)+64,H(desc).hex()); print('descriptor hex',desc.hex())
if pub: print('approval key',pub(ak).hex(),'\napproval sig',sig(ak,ap).hex(),'\ndescriptor key',pub(ik).hex(),'\ndescriptor sig',sig(ik,desc).hex())
