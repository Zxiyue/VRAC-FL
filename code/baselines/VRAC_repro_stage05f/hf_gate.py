import argparse, json, time
from shen_crypto import Group,F
import hf48
from wire import check
def main():
    p=argparse.ArgumentParser();p.add_argument('--backend',choices=['native','reference'],default='reference');a=p.parse_args()
    g=Group(a.backend);results=[]
    for d in (1,2,3,16,17):
        t=time.perf_counter();key=hf48._build(g,d,17,23);b=hf48.load(g,key,d)
        x=[(-1)**i*(i+2)%F for i in range(d)];y=[(F-7*i)%F for i in range(d)]
        ev=lambda v:hf48.evaluate(g,b,v)
        for v in (x,y,[0]*d):
            check(g.eq(ev(v),g.mul(g.G,hf48.oracle(v,17,23))),'polynomial evaluation')
        check(g.eq(ev([(i+j)%F for i,j in zip(x,y)]),g.add(ev(x),ev(y))),'additivity')
        check(g.eq(ev([i*31%F for i in x]),g.mul(ev(x),31)),'scalar homomorphism')
        z=x.copy();z[-1]=(z[-1]+1)%F;check(not g.eq(ev(x),ev(z)),'coordinate tamper')
        try: hf48.load(g,dict(key,bases=key['bases'][:-1]),d)
        except ValueError:pass
        else:raise ValueError('bad key accepted')
        results.append(dict(d=d,seconds=time.perf_counter()-t))
    print(json.dumps(dict(status='PASS',scope='polynomial and additive group fixture, not security proof',backend=a.backend,results=results)))
if __name__=='__main__':main()
