"""Original Dual-VFL §III-D/E, §IV-C, Alg 1–4; concrete channel/encoding adaptation."""
import hashlib,hmac,math,secrets,struct
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import json

P=2**256-189
SCALE=2**16
KMIN=3
WIDTH=32
def check(ok,msg):
    if not ok:raise ValueError(msg)
def canon(obj):
    return json.dumps(obj,ensure_ascii=True,separators=(',',':'),sort_keys=True,allow_nan=False).encode()
def model_bytes(v):
    check(all(math.isfinite(x) for x in v),'nonfinite model')
    return struct.pack('>Q',len(v))+struct.pack('>'+'d'*len(v),*v)
def model_hash(v):
    return hashlib.sha256(b'VRAC-MODEL-f64\0'+model_bytes(v)).hexdigest()
def state_tag(key,sid,t,v):
    return hmac.new(key,canon([sid,t])+model_bytes(v),hashlib.sha256).hexdigest()
def quant(v):
    check(all(math.isfinite(x) for x in v),'nonfinite update')
    z=[math.floor(x*SCALE+.5) for x in v]
    # conservative sufficient no-wrap condition for the fixed five-client task
    check(all(abs(x)<=((P-1)//2)//5 for x in z),'fixed-point overflow')
    return z
def signed(x):
    return x-P if x>(P-1)//2 else x
def basis(src,dst):
    check(len(src)==3 and len(set(src))==3,'bad interpolation points')
    return [[math.prod((x-b)%P for j,b in enumerate(src) if j!=i)*pow(math.prod((a-b)%P for j,b in enumerate(src) if j!=i)%P,-1,P)%P for i,a in enumerate(src)] for x in dst]
def interp(matrix,vs):
    return [[sum(a*b for a,b in zip(row,coords))%P for coords in zip(*vs)] for row in matrix]
def points():
    z=[]
    while len(z)<6:
        a=secrets.randbelow(P)
        if a not in z:z.append(a)
    return z[:3],z[3:]
def rnd(d):
    return [secrets.randbelow(P) for _ in range(d)]
def embed(z,matrix):
    d=len(z)
    r,r0,c1=rnd(d),rnd(d),rnd(d)
    r1=[(a-b)%P for a,b in zip(r,r0)]
    c2=[(a+b-c)%P for a,b,c in zip(z,r,c1)]
    f=interp(matrix,[c1,c2,r])
    return [f[0],f[1],r0],[f[2],r1]
def recover(matrix,v0,v1):
    f=interp(matrix,[v0[0],v0[1],v1[0]])
    r=[(a+b)%P for a,b in zip(v0[2],v1[1])]
    check(f[2]==r,'aggregate_check')
    return [(a+b-c)%P for a,b,c in zip(f[0],f[1],r)]
def vector_encode(vs):
    check(all(type(x)is int and 0<=x<P for v in vs for x in v),'invalid field value')
    return b''.join(x.to_bytes(WIDTH,'big') for v in vs for x in v)
def vector_decode(raw,k,d):
    check(len(raw)==k*d*WIDTH,'invalid vector length')
    vals=[int.from_bytes(raw[i:i+WIDTH],'big') for i in range(0,len(raw),WIDTH)]
    check(all(x<P for x in vals),'invalid field encoding')
    return [vals[i*d:(i+1)*d] for i in range(k)]
def keygen():
    sk=X25519PrivateKey.generate()
    return sk,sk.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
def derive(sk,pub,sid,a,b):
    shared=sk.exchange(X25519PublicKey.from_public_bytes(pub))
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=canon(['Dual-VFL-HKDF',sid,*sorted([a,b])])).derive(shared)
def seal(key,meta,raw):
    nonce=secrets.token_bytes(12)
    return {'meta':meta,'blob':nonce+AESGCM(key).encrypt(nonce,raw,canon(meta))}
def open_box(key,packet):
    check(set(packet)=={'meta','blob'} and len(packet['blob'])>=28,'invalid AEAD packet')
    return AESGCM(key).decrypt(packet['blob'][:12],packet['blob'][12:],canon(packet['meta']))
