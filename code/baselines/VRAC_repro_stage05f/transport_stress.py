"""Transport-only stress gate. Real HTTP; no FL or cryptographic protocol."""
import argparse,concurrent.futures as cf,hashlib,json,multiprocessing as mp,os,secrets,time
from pathlib import Path
import wire

class Echo:
    def __init__(self,cfg,http):
        self.http=http;self.id=cfg['id']
    def post(self,path,x):
        if path=='/echo':
            return dict(sender=self.id,sha256=hashlib.sha256(x['payload']).hexdigest(),seq=x['seq'])
        if path=='/fan':
            payload=bytes([self.id%256])*x['size'];expected=hashlib.sha256(payload).hexdigest()
            for j,u in enumerate(x['urls']):
                r=self.http.call(u,'CO','/echo',dict(payload=payload,seq=x['seq']))
                wire.check(r==dict(sender=j,sha256=expected,seq=x['seq']),'echo mismatch')
            return len(x['urls'])
        raise ValueError('invalid route')

def main():
    p=argparse.ArgumentParser();p.add_argument('--cycles',type=int,default=5);p.add_argument('--coordinators',type=int,default=31);p.add_argument('--out',required=True);a=p.parse_args()
    wire.check(a.cycles>=2 and 4<=a.coordinators<=31,'test bounds')
    ctx=mp.get_context('spawn');count=ctx.Array('Q',len(wire.EDGES));token=secrets.token_hex(32);http=wire.HTTP('CS',count,token,60)
    ps=[];urls=[];rows=[];started=time.perf_counter();status='FAIL'
    out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    os.environ['CUI_TRANSPORT_EVENTS']=str(out.with_suffix('.events.jsonl').resolve())
    def parallel(n,fn):
        with cf.ThreadPoolExecutor(max_workers=n) as pool:
            return list(pool.map(fn,range(n)))
    try:
        for i in range(a.coordinators):
            rd,wr=ctx.Pipe(False);pr=ctx.Process(target=wire.start,args=(Echo,dict(id=i), 'CO',count,token,60,wr));pr.start();wr.close();ps.append(pr)
            wire.check(rd.poll(60),'actor timeout');v=rd.recv();rd.close();urls.append(v['url'])
        for s in range(a.cycles):
            t=time.perf_counter()
            old=sum(count)
            r=parallel(a.coordinators,lambda i:http.call(urls[i],'CO','/fan',dict(urls=urls,seq=s,size=4096)))
            wire.check(r==[a.coordinators]*a.coordinators,'fanout mismatch')
            # 31 synchronized clients concentrate on a single listener.
            payload=b'x'*(6794*32);digest=hashlib.sha256(payload).hexdigest()
            r=parallel(a.coordinators,lambda i:http.call(urls[0],'CO','/echo',dict(payload=payload,seq=i)))
            wire.check(all(v==dict(sender=0,sha256=digest,seq=i) for i,v in enumerate(r)),'burst mismatch')
            row=dict(cycle=s+1,fanout_rpcs=a.coordinators**2,control_rpcs=a.coordinators,full_vector_burst_rpcs=a.coordinators,body_bytes=sum(count)-old,elapsed_s=time.perf_counter()-t)
            rows.append(row);print(row,flush=True)
        status='PASS'
    finally:
        for p in ps:
            if p.is_alive():p.terminate()
        for p in ps:p.join(5)
        for p in ps:
            if p.is_alive():p.kill();p.join()
        result=dict(status=status,scope='synthetic transport only',backlog=wire.LISTEN_BACKLOG,coordinators=a.coordinators,cycles=rows,total_rpcs=sum(v['fanout_rpcs']+v['control_rpcs']+v['full_vector_burst_rpcs'] for v in rows),elapsed_s=time.perf_counter()-started)
        out.write_text(json.dumps(result,indent=2)+'\n')
        print(result,flush=True)
if __name__=='__main__':main()
