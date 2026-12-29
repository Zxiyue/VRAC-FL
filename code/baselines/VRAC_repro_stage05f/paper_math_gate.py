"""Real group gate for Eq.4 and full-provider interpolation (not FL)."""
import argparse,json
from cui_net import G,pol,F,reconstruct,gradient_digest,raw,alias
def main():
    p=argparse.ArgumentParser();p.add_argument('--backend',choices=['native','reference'],default='native');a=p.parse_args()
    g=G(a.backend);g.backend_gate()
    t=11;xs=list(range(1,32));coeff=[91]+[19+k for k in range(10)];shares={str(i):g.encode(g.mul(g.G,pol(coeff,i))) for i in xs}
    target=g.mul(g.G,coeff[0])
    assert g.eq(g.recover(shares,t,all_providers=True),target)
    assert g.eq(g.recover(shares,t),target)
    for ids in (xs[:11],xs[-11:],xs[::2][:11],xs[10:]):
        assert g.eq(g.recover({str(i):shares[str(i)] for i in ids},t,all_providers=True),target)
    try:g.recover({str(i):shares[str(i)] for i in xs[:10]},t)
    except ValueError:pass
    else:raise AssertionError('below threshold accepted')
    sk=23;pk=g.encode(g.mul(g.G,sk));cid=g.seal(pk,'synthetic-user',37,b'cid');msg=[cid,2,42,51,72];eid=g.seal(pk,msg,51,b'eid')
    assert g.open(sk,eid,b'eid')==msg and g.open(sk,g.open(sk,eid,b'eid')[0],b'cid')=='synthetic-user'
    try:g.open(sk,bytes([eid[0]])+eid[1:-1]+bytes([eid[-1]^1]),b'eid')
    except Exception:pass
    else:raise AssertionError('tampered pseudonym accepted')
    assert int.from_bytes(gradient_digest(b'gradient'),'big')<F
    print(json.dumps(dict(status='PASS_REAL_GROUP_PRIMITIVES',backend=a.backend,ver_all_providers=31,threshold=t,subset_recovery=True,below_threshold_rejected=True,two_level_decryption=True,tamper_rejected=True,gradient_hash_in_field=True)))
if __name__=='__main__':main()
