"""Real BLS12-381 group operations; reference backend, not a timing baseline."""
import hashlib, json, secrets
from py_ecc import optimized_bls12_381 as b
from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.bls.point_compression import compress_G1, compress_G2
from py_ecc.bls.g2_primitives import subgroup_check
F=b.curve_order
G=b.G1; Q=b.G2
DST=b'VRAC_STAGE03_BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_'
def require(cond,msg):
    if not cond: raise ValueError(msg)
def rand(): return secrets.randbelow(F-1)+1
def add(a,c): return b.add(a,c)
def sub(a,c): return b.add(a,b.neg(c))
def mul(a,x): return b.multiply(a,int(x)%F)
def eq(a,c): return b.eq(a,c)
def total(points,zero=b.Z1):
    for p in points: zero=add(zero,p)
    return zero
def enc(p):
    if isinstance(p[0], b.FQ2):
        return b''.join(int(x).to_bytes(48,'big') for x in compress_G2(p)).hex()
    return int(compress_G1(p)).to_bytes(48,'big').hex()
def canon(obj): return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def digest(*x): return hashlib.sha256(canon(x)).hexdigest()
def scalar(*x): return int(digest(*x),16)%F
def hashpoint(msg): return hash_to_G1(canon(msg),DST,hashlib.sha256)
def sign(sk,msg): return mul(hashpoint(msg),sk)
def pairing_equal(left,right):
    # products of pairs (G1,G2); one final exponentiation
    acc=b.FQ12.one()
    for p,q in left: acc*=b.pairing(q,p,final_exponentiate=False)
    for p,q in right: acc*=b.pairing(q,b.neg(p),final_exponentiate=False)
    return b.final_exponentiate(acc)==b.FQ12.one()
def aggverify(sig,pubs,msgs):
    if len(pubs)!=len(msgs) or not pubs or len({enc(p) for p in pubs})!=len(pubs): return False
    if any(b.is_inf(p) or not subgroup_check(p) for p in pubs): return False
    return pairing_equal([(sig,Q)],[(hashpoint(m),p) for p,m in zip(pubs,msgs)])
def verify(sig,pub,msg): return aggverify(sig,[pub],[msg])
def evalpoly(poly,x):
    v=0
    for a in reversed(poly): v=(v*x+a)%F
    return v
def lagrange(xs,x=0):
    require(len(set(xs))==len(xs),'duplicate interpolation index')
    out=[]
    for i in xs:
        num=den=1
        for j in xs:
            if j!=i: num=num*(x-j)%F; den=den*(i-j)%F
        out.append(num*pow(den,-1,F)%F)
    return out
def recover(shares,t):
    require(len(shares)>=t,'below reconstruction threshold')
    xs=list(shares)[:t]
    return sum(shares[x]*c for x,c in zip(xs,lagrange(xs)))%F
def group_recover(shares,t):
    require(len(shares)>=t,'below reconstruction threshold')
    xs=list(shares)[:t]
    return total(mul(shares[x],c) for x,c in zip(xs,lagrange(xs)))
def msm(points,scalars): return total(mul(p,x) for p,x in zip(points,scalars,strict=True))
def vadd(*vectors): return [sum(v)%F for v in zip(*vectors,strict=True)]
def vsub(a,c): return [(x-y)%F for x,y in zip(a,c,strict=True)]
def shakevec(label,seed,beta,d):
    # 64 bytes per coordinate, modular reduction with negligible bias.
    raw=hashlib.shake_256(canon([label,seed,beta])).digest(64*d)
    return [int.from_bytes(raw[i:i+64],'big')%F for i in range(0,len(raw),64)]
def polyadd(a,c):
    out=[0]*max(len(a),len(c))
    for x in (a,c):
        for i,v in enumerate(x): out[i]=(out[i]+v)%F
    return out
def polymul(a,c):
    out=[0]*(len(a)+len(c)-1)
    for i,x in enumerate(a):
        for j,y in enumerate(c): out[i+j]=(out[i+j]+x*y)%F
    return out
def interpolate(xs,ys):
    out=[0]
    for i,(x,y) in enumerate(zip(xs,ys,strict=True)):
        p=[1];den=1
        for j,z in enumerate(xs):
            if i!=j: p=polymul(p,[-z,1]);den=den*(x-z)%F
        out=polyadd(out,[v*y*pow(den,-1,F)%F for v in p])
    return out
def quotient(poly,x,y):
    # (f(X)-y)/(X-x), ascending order
    require(evalpoly(poly,x)==y,'invalid polynomial evaluation')
    out=[0]*(len(poly)-1); carry=0
    for i in range(len(poly)-1,0,-1):
        carry=(poly[i]+x*carry)%F;out[i-1]=carry
    return out
class KZG:
    def __init__(self,n):
        tau=rand(); self.srs=[mul(G,pow(tau,i,F)) for i in range(n)]
        self.tauQ=mul(Q,tau)
    def commit(self,p):
        require(len(p)<=len(self.srs),'SRS capacity')
        return msm(self.srs[:len(p)],p)
    def open(self,p,x): return self.commit(quotient(p,x,evalpoly(p,x)))
    def verify(self,c,x,y,proof):
        return pairing_equal([(sub(c,mul(G,y)),Q)],[(proof,sub(self.tauQ,mul(Q,x)))])
