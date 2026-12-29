"""Fiore-Gennaro-Pastro §4.2 group-valued polynomial evaluation, linear G1 projection.

Cui Appendix A Definition 2 Eq.(5) leaves gradient embedding and provisioning unspecified.
Here a vector is mapped injectively to a polynomial with Y degree <=1, row-major.
Only G1 powers are needed by Cui Eq.4's asymmetric pairing adaptation.
No secret evaluation key is passed to clients or the CS. Not an author implementation.
"""
import secrets, hashlib
from shen_crypto import F
from wire import check
PROFILE='Fiore2014-sec4.2-G1-linear-projection-v1'
def width(d):
    check(type(d) is int and d>0,'HF dimension')
    return (d+1)//2

def _build(g,d,alpha,beta):
    w=width(d);p=1;weights=[]
    for i in range(w):
        weights.append(p);p=p*beta%F
    weights=(weights+[alpha*x%F for x in weights])[:d]
    out=b''.join(g.encode(g.mul(g.G,x)) for x in weights)
    return dict(profile=PROFILE,dimension=d,width=w,bases=out)

def keygen(g,d):
    # Nonzero, nontrivial sampling avoids obvious degenerate public keys.
    a=secrets.randbelow(F-2)+2;b=secrets.randbelow(F-2)+2
    return _build(g,d,a,b)

def fingerprint(k):
    return hashlib.sha256(k['profile'].encode()+b'\0'+k['dimension'].to_bytes(8,'big')+k['width'].to_bytes(8,'big')+k['bases']).hexdigest()

def load(g,k,d):
    check(set(k)=={'profile','dimension','width','bases'} and k['profile']==PROFILE and k['dimension']==d and k['width']==width(d),'HF key shape')
    b=k['bases'];check(isinstance(b,bytes) and len(b)==48*d,'HF key length')
    pts=[g.decode(b[i:i+48]) for i in range(0,len(b),48)]
    check(g.eq(pts[0],g.G) and all(not g.eq(p,g.zero) for p in pts),'HF invalid base')
    check(len(set(b[i:i+48] for i in range(0,len(b),48)))==d,'HF repeated base')
    return pts

def evaluate(g,bases,v):
    check(len(bases)==len(v),'HF dimension')
    return g.sum(g.mul(p,x) for p,x in zip(bases,v,strict=True))

def oracle(v,a,b):
    """Test-only polynomial evaluation with known fixture keys."""
    w=width(len(v))
    def horner(row):
        h=0
        for x in reversed(row):h=(h*b+x)%F
        return h
    return (horner(v[:w])+a*horner(v[w:]))%F
