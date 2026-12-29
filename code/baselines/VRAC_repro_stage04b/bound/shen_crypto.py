"""Shen §V-VII: actual 2048-bit Paillier and coordinate-wise BLS/Pedersen.
Native and reference implementations use identical group, message and DST.
"""
import math, secrets, hashlib, importlib.metadata as md
from cryptography.hazmat.primitives.asymmetric import rsa
import gmpy2
import ref_crypto as ref
from shen_context import message
F=ref.F; SCALE=2**32; CW=512; PW=48; BW=32
def check(x,msg):
    if not x:raise ValueError(msg)
class Group:
    def __init__(self,kind):
        self.kind=kind
        if kind=='native':
            import pyblst as bl
            check(md.version('pyblst')=='0.3.15','native version mismatch')
            self.lib=bl
            self.G=self.decode(bytes.fromhex(ref.enc(ref.G)))
            self.Q=self.decode2(bytes.fromhex(ref.enc(ref.Q)))
        elif kind=='reference':
            self.G=ref.G;self.Q=ref.Q
        else:raise ValueError('invalid backend')
        self.zero=self.mul(self.G,0)
        self.P=self.hashpoint('Shen-P');self.H=self.hashpoint('Shen-Q')
    def encode(self,p):
        return p.compress() if self.kind=='native' else bytes.fromhex(ref.enc(p))
    def decode(self,raw):
        check(len(raw)==48,'invalid G1 length')
        if self.kind=='native':p=self.lib.BlstP1Element.uncompress(raw)
        else:
            from py_ecc.bls.point_compression import decompress_G1
            p=decompress_G1(int.from_bytes(raw,'big'))
        # Explicit check; native uncompress checks subgroup; raw scalar multiplication
        # by curve order is not used as native scalar_mul may reduce scalar.
        if self.kind=='reference':check(ref.subgroup_check(p),'invalid G1 subgroup')
        check(self.encode(p)==raw,'invalid G1 encoding');return p
    def decode2(self,raw):
        check(len(raw)==96,'invalid G2 length')
        if self.kind=='native':
            # Public keys are registered only once. Independently check subgroup
            # using reference code rather than relying on wrapper behavior.
            from py_ecc.bls.point_compression import decompress_G2
            check(ref.subgroup_check(decompress_G2(tuple(int.from_bytes(raw[i:i+48],'big') for i in (0,48)))),'invalid G2 subgroup')
            p=self.lib.BlstP2Element.uncompress(raw)
        else:
            from py_ecc.bls.point_compression import decompress_G2
            p=decompress_G2(tuple(int.from_bytes(raw[i:i+48],'big') for i in (0,48)))
            check(ref.subgroup_check(p),'invalid G2 subgroup')
        check(self.encode(p)==raw,'invalid G2 encoding');return p
    def add(self,p,q):return p+q if self.kind=='native' else ref.add(p,q)
    def mul(self,p,k):return p.scalar_mul(int(k)%F) if self.kind=='native' else ref.mul(p,k)
    def eq(self,p,q):return self.encode(p)==self.encode(q) if self.kind=='native' else ref.eq(p,q)
    def sum(self,points):
        a=self.zero
        for p in points:a=self.add(a,p)
        return a
    def hashpoint(self,msg):
        return self.lib.BlstP1Element.hash_to_group(ref.canon(msg),ref.DST) if self.kind=='native' else ref.hashpoint(msg)
    def sign(self,sk,h):return self.mul(self.hashpoint(h.hex()),sk)
    def verify(self,sig,pubs,hs):
        # One actual aggregate BLS verification per coordinate, per recipient.
        if self.kind=='native':
            ml=self.lib.miller_loop
            rhs=ml(self.hashpoint(hs[0].hex()),pubs[0])
            for p,h in zip(pubs[1:],hs[1:],strict=True):rhs=rhs*ml(self.hashpoint(h.hex()),p)
            return self.lib.final_verify(ml(sig,self.Q),rhs)
        return ref.pairing_equal([(sig,self.Q)],[(self.hashpoint(h.hex()),p) for p,h in zip(pubs,hs,strict=True)])
    def table(self,p):
        # Fixed-base 4-bit windows; same multiples as repeated point additions.
        out=[]
        for _ in range((F.bit_length()+3)//4):
            row=[self.zero]
            for k in range(1,16):row.append(self.add(row[-1],p))
            out.append(row);p=self.add(row[-1],p)
        return out
    def fixed(self,table,x):
        x%=F;z=self.zero
        for row in table:
            if x&15:z=self.add(z,row[x&15])
            x>>=4
            if x==0:break
        return z
    def backend_gate(self):
        # Gate checks native/reference byte agreement and real pairings, plus negative signature.
        r=Group('reference') if self.kind=='native' else self
        if self.kind=='native':
            # (0,2) lies on BLS12-381 G1 curve but not the prime-order subgroup.
            # Refuse native timing runs unless uncompress rejects it.
            low=(ref.b.FQ(0),ref.b.FQ(2),ref.b.FQ.one())
            check(not ref.subgroup_check(low),'invalid subgroup test point')
            try:self.decode(bytes.fromhex(ref.enc(low)))
            except Exception:pass
            else:raise ValueError('native G1 subgroup check failed')
        for p,q in [(self.P,r.P),(self.H,r.H),(self.G,r.G),(self.Q,r.Q)]:
            check(self.encode(p)==r.encode(q),'backend group mismatch')
        sk=[17,23,31]; hs=[self.encode(self.mul(self.H,k)) for k in [-7,0,9]]
        pubs=[self.mul(self.Q,k) for k in sk]; sig=self.sum(self.sign(k,h) for k,h in zip(sk,hs))
        r_sig=r.sum(r.sign(k,h) for k,h in zip(sk,hs))
        check(self.encode(sig)==r.encode(r_sig),'backend signature mismatch')
        check(self.verify(sig,pubs,hs) and not self.verify(self.add(sig,self.G),pubs,hs),'backend BLS gate failed')
        check(self.eq(self.fixed(self.table(self.P),F-3),self.mul(self.P,-3)),'fixed base gate failed')

def keygen():
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048).private_numbers()
    n=key.p*key.q;lam=math.lcm(key.p-1,key.q-1)
    check(n.bit_length()==2048,'modulus width')
    return n,lam,pow(lam,-1,n)
def zero_sum(n,q):
    v=[secrets.randbelow(q) for _ in range(n-1)];return v+[(-sum(v))%q]
def pre(n):
    while True:
        r=secrets.randbelow(n-1)+1
        if math.gcd(r,n)==1:return int(gmpy2.powmod_sec(r,n,n*n))
def enc(n,m,R):return ((1+(m%n)*n)*R)%(n*n)
def dec(n,lam,mu,c):
    check(0<c<n*n and math.gcd(c,n)==1,'invalid ciphertext')
    y=int(gmpy2.powmod_sec(c,lam,n*n));check((y-1)%n==0,'invalid decryption')
    v=((y-1)//n*mu)%n;return v-n if v>n//2 else v
def pack(xs,w):return b''.join(int(x).to_bytes(w,'big') for x in xs)
def chunks(raw,w,d):
    check(isinstance(raw,bytes) and len(raw)==w*d,'invalid vector encoding')
    return [raw[j:j+w] for j in range(0,len(raw),w)]
def ints(raw,w,d):return [int.from_bytes(x,'big') for x in chunks(raw,w,d)]
def merge(group,packets,n,d,expected):
    check(bool(packets),'empty aggregation')
    rows={}
    for p in packets:
        for i,h in p['rows'].items():
            check(i not in rows,'duplicate client')
            chunks(h,PW,d);rows[i]=h
    check(set(rows)==set(expected),'roster mismatch')
    ciphertexts=[ints(p['c'],CW,d) for p in packets]
    commitments=[chunks(p['h'],PW,d) for p in packets]
    signatures=[chunks(p['sig'],PW,d) for p in packets]
    c=[];h=[];sig=[]
    for k in range(d):
        cs=[v[k] for v in ciphertexts]
        check(all(0<x<n*n and math.gcd(x,n)==1 for x in cs),'invalid ciphertext')
        c.append(math.prod(cs)%(n*n))
        h.append(group.encode(group.sum(group.decode(v[k]) for v in commitments)))
        sig.append(group.encode(group.sum(group.decode(v[k]) for v in signatures)))
    return dict(c=pack(c,CW),h=b''.join(h),sig=b''.join(sig),rows=rows)
def verify_packet(g,p,pubs,n,lam,mu,d,table,context):
    sid,r,model_hash=context
    ids=sorted(pubs);check(set(p['rows'])==set(ids),'roster mismatch')
    rows=[chunks(p['rows'][i],PW,d) for i in ids]
    hs=chunks(p['h'],PW,d);sigs=chunks(p['sig'],PW,d);cs=ints(p['c'],CW,d)
    out=[];times={'signature_s':0.,'decrypt_s':0.,'commitment_s':0.}
    import time
    for k in range(d):
        t=time.perf_counter()
        h=[v[k] for v in rows]
        msgs=[message(hj,sid,r,model_hash,i,k) for i,hj in zip(ids,h,strict=True)]
        check(g.verify(g.decode(sigs[k]),[pubs[i] for i in ids],msgs),'BLS aggregate invalid')
        times['signature_s']+=time.perf_counter()-t;t=time.perf_counter()
        m=dec(n,lam,mu,cs[k]);times['decrypt_s']+=time.perf_counter()-t;t=time.perf_counter()
        target=g.decode(hs[k])
        check(g.eq(g.sum(g.decode(x) for x in h),target),'commitment sum invalid')
        check(g.eq(g.fixed(table,m),target),'decrypted sum mismatch')
        times['commitment_s']+=time.perf_counter()-t;out.append(m)
    return out,times
