import multiprocessing as mp,secrets
from stage07 import Worker,weighted_mean,vecbytes,unvec,mh
from wire import COUNT_SIZE,start,HTTP,snapshot,route_snapshot
def main():
    v=[0.,0.,0.];ctx=mp.get_context('spawn');count=ctx.Array('Q',COUNT_SIZE);token=secrets.token_hex(32)
    workers=[];urls={}
    try:
        for i in range(1,6):
            r,w=ctx.Pipe(False);q=ctx.Process(target=start,args=(Worker,dict(id=i,d=3,fixture=True,part=[i]),'CLIENT',count,token,30,w));q.start();w.close();workers.append(q);assert r.poll(15);urls[str(i)]=r.recv()['url'];r.close()
        http=HTTP('CS',count,token,30)
        for r in range(1,3):
            b=snapshot(count);startv=v[:];got=http.many(urls,'CLIENT','/train',{k:dict(r=r,model=vecbytes(v)) for k in urls})
            v=weighted_mean([got[k] for k in sorted(got)],3)
            assert v==[z+4*(i+1)/256 for i,z in enumerate(startv)]
            by=sum(x-y for x,y in zip(snapshot(count),b));assert by>0
            print('round',r,'model_hash',mh(v),'body_bytes',by)
        assert sum(snapshot(count))==sum(route_snapshot(count))
        print('PASS: real 5-process HTTP arithmetic fixture, NOT EVM/IPFS/FL')
    finally:
        for q in workers:
            if q.is_alive():q.terminate()
        for q in workers:q.join(5)
if __name__=='__main__':main()
