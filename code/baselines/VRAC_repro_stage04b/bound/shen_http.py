"""Independent-process Shen loopback HTTP research experiment.
Only authenticated crypto fixture passes are called PASS; no simulated pairings.
"""
import argparse,contextlib,csv,datetime,hashlib,json,math,multiprocessing as mp,os,secrets,sys,tempfile,time,uuid,zipfile,threading,platform
from pathlib import Path
import numpy as np
import shen_crypto as c
from shen_context import session, message
import wire
from vrac.records import model_hash
from evidence import check
IDS=[str(i) for i in range(1,6)]; MEMBERS={'1':IDS[:3],'2':IDS[3:]}
HERE=Path(__file__).resolve().parent
def dump(p,x):Path(p).write_text(json.dumps(x,ensure_ascii=False,indent=2,allow_nan=False)+'\n')
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def now():return time.perf_counter()
def fixture(i,r,d):return [((-1)**(int(i)+k))*(int(i)+k+r)/100 for k in range(d)]
def model_ints(x):
    check(all(math.isfinite(v) and abs(v)<=100 for v in x),'model outside signed bound')
    return [round(v*c.SCALE) for v in x]
class TTP:
    def __init__(self,cfg,http):
        self.cfg=cfg;self.http=http;t=now();self.n,self.lam,self.mu=c.keygen();self.keygen_s=now()-t;self.next={i:1 for i in IDS};self.root=Path(cfg['root'])
        t=now()
        # Independent masks per coordinate and round: a scalar shared across
        # coordinates would leak differences when the shared secret key is known.
        for r in range(1,cfg['rounds']+1):
            buf={i:bytearray() for i in IDS}
            for k in range(cfg['d']):
                s=c.zero_sum(5,self.n);v=c.zero_sum(5,c.F)
                for j,i in enumerate(IDS):buf[i].extend(s[j].to_bytes(256,'big')+v[j].to_bytes(32,'big'))
            for i in IDS:(self.root/f'ttp_{i}_{r}').write_bytes(buf[i])
        self.mask_setup_s=now()-t
    def post(self,path,x):
        if path=='/public':return dict(n=str(self.n),setup_masks_s=self.mask_setup_s,keygen_s=self.keygen_s)
        check(path=='/provision','invalid route');i=x['i'];r=x['r']
        check(i in IDS and secrets.compare_digest(x['credential'],self.cfg['credentials'][i]),'invalid route')
        check(r==self.next[i] and r<=self.cfg['rounds'],'round mismatch')
        path=self.root/f'ttp_{i}_{r}';b=path.read_bytes();path.unlink();self.next[i]+=1
        out=dict(masks=b)
        if r==1:out.update(lam=str(self.lam),mu=str(self.mu))
        return out
class Client:
    def __init__(self,cfg,http):
        self.cfg=cfg;self.http=http;self.i=cfg['i'];self.d=cfg['d'];self.n=cfg['n'];self.g=c.Group(cfg['backend'])
        self.sk=secrets.randbelow(c.F-1)+1;self.r=0;self.model=None;self.ready=None;self.dataset=None;self.pending=None
        self.pub=self.g.encode(self.g.mul(self.g.Q,self.sk))
        t=now();self.p_table=self.g.table(self.g.P);self.q_table=self.g.table(self.g.H);self.table_s=now()-t
        self.root=Path(cfg['root']);self.root.mkdir()
    def post(self,path,x):
        if path=='/pub':return self.pub
        if path=='/bootstrap':
            check(not hasattr(self,'lam'),'client not ready');t=now()
            self.pubs={i:self.g.decode2(v) for i,v in x['pubs'].items()}
            check(set(self.pubs)==set(IDS) and len(set(x['pubs'].values()))==5 and x['pubs'][self.i]==self.pub,'roster mismatch')
            self.session=session(self.n,x['pubs'])
            # Each recipient downloads only its own provisioned masks over HTTP.
            for r in range(1,self.cfg['rounds']+1):
                m=self.http.call(x['ttp'],'TTP','/provision',dict(i=self.i,r=r,credential=self.cfg['credential']))
                if r==1:self.lam=int(m['lam']);self.mu=int(m['mu'])
                check(len(m['masks'])==288*self.d,'invalid masks')
                (self.root/f'masks_{r}').write_bytes(m['masks'])
            return dict(table_s=self.table_s,bootstrap_s=now()-t)
        if path=='/prepare':
            r=x['r'];check(r==self.r+1 and self.ready is None and self.pending is None,'round mismatch')
            t=now();self.R=[c.pre(self.n) for _ in range(self.d)]
            self.ready=r;return dict(precompute_s=now()-t)
        if path=='/snapshot':return self.model
        if path=='/train':
            r=x['r'];check(r==self.r+1==self.ready and self.pending is None,'round mismatch')
            check(('model' in x)==(r==1),'model context mismatch')
            current=x['model'] if r==1 else self.model
            check(current is not None and model_hash(current)==x['hash'],'model context mismatch')
            self.model=current
            self.pending_context=(self.session,r,x['hash'])
            self.r=r;t=now()
            if self.cfg['fixture']:raw=fixture(self.i,r,self.d)
            else:
                import torch
                from torch.utils.data import Subset
                from vrac import fl
                from vrac.legacy_execution import round_client_seed
                torch.set_num_threads(1)
                if self.dataset is None:self.dataset=fl.dataset('mnist',self.cfg['data'],False)[0]
                mod=fl.make_tinycnn();fl.restore(mod,self.model)
                mod=fl.local_train(mod,Subset(self.dataset,self.cfg['part']),epochs=1,batch_size=32,lr=.15,seed=round_client_seed(2026,r,int(self.i),'reference_v5'),device=self.cfg['device'])
                raw=fl.vector(mod)[:self.d]
            train_s=now()-t;t=now()
            q=model_ints(raw);file=self.root/f'masks_{r}';b=file.read_bytes();file.unlink()
            Rs=self.R;self.R=None;self.ready=None
            cs=[];hs=[];ss=[]
            for k,m in enumerate(q):
                off=k*288;s=int.from_bytes(b[off:off+256],'big');v=int.from_bytes(b[off+256:off+288],'big')
                cs.append(c.enc(self.n,m+s,Rs[k]))
                h=self.g.encode(self.g.add(self.g.fixed(self.q_table,m),self.g.fixed(self.p_table,v)))
                hs.append(h);ss.append(self.g.encode(self.g.sign(self.sk,message(h,self.session,r,self.pending_context[2],self.i,k))))
            del b,Rs,q
            packet=dict(c=c.pack(cs,c.CW),h=b''.join(hs),sig=b''.join(ss))
            crypto_s=now()-t;t=now()
            self.http.call(x['edge'],'EDGE','/upload',dict(r=r,i=self.i,packet=packet))
            self.pending=r
            return dict(train_s=train_s,crypto_s=crypto_s,upload_s=now()-t)
        if path=='/verify':
            check(x['r']==self.pending==self.r,'round mismatch');t=now()
            out,times=c.verify_packet(self.g,x['packet'],self.pubs,self.n,self.lam,self.mu,self.d,self.q_table,self.pending_context)
            check(all(abs(v)<=5*100*c.SCALE for v in out),'invalid model bound')
            model=[v/(5*c.SCALE) for v in out];self.model=model;self.pending=None;self.pending_context=None
            return dict(hash=model_hash(model),verify_s=now()-t,**times,verified_coordinates=self.d)
        raise ValueError('invalid route')
class Edge:
    def __init__(self,cfg,http):
        self.cfg=cfg;self.g=c.Group(cfg['backend']);self.r=0;self.packets={};self.lock=threading.Lock()
    def post(self,path,x):
        if path=='/upload':
            with self.lock:
                check(x['r']==self.r+1,'round mismatch');i=x['i'];p=x['packet']
                check(i in self.cfg['members'] and set(p)=={'c','h','sig'},'roster mismatch')
                check(i not in self.packets,'duplicate client')
                # Individual commitment is uploaded exactly once; retain it locally.
                self.packets[i]={**p,'rows':{i:p['h']}}
            return True
        if path=='/aggregate':
            t=now()
            with self.lock:
                check(x['r']==self.r+1,'round mismatch')
                check(set(self.packets)==set(self.cfg['members']),'missing upload')
                p=c.merge(self.g,[self.packets[i] for i in self.cfg['members']],self.cfg['n'],self.cfg['d'],self.cfg['members'])
                self.r+=1;self.packets={}
            return dict(packet=p,aggregate_s=now()-t)
        raise ValueError('invalid route')
class Server:
    def __init__(self,cfg,http):
        self.cfg=cfg;self.http=http;self.g=c.Group(cfg['backend']);self.r=0;self.model=cfg['initial'];self.hash=model_hash(self.model)
    def post(self,path,x):
        clients=x['clients'];edges=x['edges'];check(set(clients)==set(IDS) and set(edges)==set(MEMBERS),'roster mismatch')
        r=x['r']
        if path=='/prepare':
            check(r==self.r+1,'round mismatch')
            return self.http.many(clients,'CLIENT','/prepare',{i:dict(r=r) for i in IDS},measure=False)
        check(path=='/round' and r==self.r+1,'round mismatch')
        self.r=r;phases={};t=now()
        ctx=dict(r=r,hash=self.hash)
        if r==1:ctx['model']=self.model
        selected=[i for i in IDS if not(x.get('tamper')=='missing' and i=='5')]
        msgs={i:dict(**ctx,edge=edges[next(e for e,mem in MEMBERS.items() if i in mem)]) for i in selected}
        rec=self.http.many({i:clients[i] for i in selected},'CLIENT','/train',msgs)
        phases['parallel_train_upload_s']=now()-t;t=now()
        edge=self.http.many(edges,'EDGE','/aggregate',{e:dict(r=r) for e in edges})
        phases['parallel_edge_aggregate_s']=now()-t;t=now()
        pkt=c.merge(self.g,[edge[e]['packet'] for e in sorted(edges)],self.cfg['n'],self.cfg['d'],IDS)
        phases['cs_aggregate_s']=now()-t
        if x.get('tamper')=='cipher':
            cs=c.ints(pkt['c'],c.CW,self.cfg['d']);n=self.cfg['n'];cs[0]=cs[0]*(1+n)%(n*n);pkt['c']=c.pack(cs,c.CW)
        if x.get('tamper')=='signature':
            s=c.chunks(pkt['sig'],c.PW,self.cfg['d']);s[0]=self.g.encode(self.g.add(self.g.decode(s[0]),self.g.G));pkt['sig']=b''.join(s)
        t=now()
        res=self.http.many(clients,'CLIENT','/verify',{i:dict(r=r,packet=pkt) for i in IDS})
        phases['parallel_verify_s']=now()-t
        hashes={z['hash'] for z in res.values()};check(len(hashes)==1,'model context mismatch')
        self.hash=next(iter(hashes));self.model=None
        return dict(hash=self.hash,phases=phases,client_stage_times={i:{**rec[i],**res[i]} for i in IDS},
                    edge_stage_times={e:edge[e]['aggregate_s'] for e in edges},uploads=len(rec),verified_clients=len(res),
                    verified_coordinates=sum(z['verified_coordinates'] for z in res.values()))
class Runner:
    def __init__(self,args,init,parts,d):
        self.args=args;self.init=init;self.parts=parts;self.d=d;self.ctx=mp.get_context('spawn')
        self.count=self.ctx.Array('Q',len(wire.EDGES));self.token=secrets.token_hex(32);self.procs=[];self.actors={}
        self.control=wire.HTTP('CS',self.count,self.token,args.timeout)
    def spawn(self,name,factory,cfg,role):
        a,b=self.ctx.Pipe(False);p=self.ctx.Process(target=wire.start,args=(factory,cfg,role,self.count,self.token,self.args.timeout,b))
        p.start();b.close();self.procs.append(p)
        try:
            check(a.poll(self.args.timeout),'actor startup timeout');v=a.recv();check('url'in v,'actor startup failure')
        finally:a.close()
        self.actors[name]=v;return p,v['url']
    def counts(self):return dict(zip(wire.EDGES,map(int,self.count[:])))
    def reset(self):
        with self.count.get_lock():self.count[:]=[0]*len(wire.EDGES)
    def __enter__(self):
        t=now();self.tmp=tempfile.TemporaryDirectory(prefix='shen-http-');root=Path(self.tmp.name)
        try:
            cred={i:secrets.token_hex(32) for i in IDS}
            tp,tu=self.spawn('TTP',TTP,dict(root=str(root),rounds=self.args.rounds,d=self.d,credentials=cred),'TTP')
            public=self.control.call(tu,'TTP','/public',{},False);n=int(public.pop('n'));self.n=n
            common=dict(n=n,d=self.d,backend=self.args.backend,rounds=self.args.rounds)
            self.edges={e:self.spawn('EDGE'+e,Edge,dict(**common,members=mem),'EDGE')[1] for e,mem in MEMBERS.items()}
            self.clients={i:self.spawn('CLIENT'+i,Client,dict(**common,i=i,credential=cred[i],root=str(root/f'client{i}'),
                part=self.parts[i],fixture=self.args.fixture,data=self.args.data,device=self.args.device),'CLIENT')[1] for i in IDS}
            pubs={i:self.control.call(u,'CLIENT','/pub',{},False) for i,u in self.clients.items()}
            b=self.control.many(self.clients,'CLIENT','/bootstrap',{i:dict(pubs=pubs,ttp=tu) for i in IDS},False)
            check(not list(root.glob('ttp_*')),'undistributed mask material')
            tp.terminate();tp.join(10);check(not tp.is_alive(),'TTP failed to go offline');del cred
            self.cs=self.spawn('CS',Server,dict(**common,initial=self.init),'CS')[1]
            self.setup=dict(**public,setup_s=now()-t,setup_http_bytes=sum(self.counts().values()),setup_bytes_by_direction=self.counts(),
                            client_setup=b,ttp_offline=True,actor_pids={k:v['pid'] for k,v in self.actors.items()},modulus_bits=n.bit_length())
            return self
        except BaseException:self.close();raise
    def round(self,r,tamper=None):
        self.reset();t=now();payload=dict(r=r,clients=self.clients,edges=self.edges)
        prep=self.control.call(self.cs,'CS','/prepare',payload,False);offline=now()-t
        check(sum(self.counts().values())==0,'offline traffic unexpected')
        t=now();a=self.control.call(self.cs,'CS','/round',dict(**payload,tamper=tamper),False);online=now()-t;by=self.counts()
        self.model=self.control.call(self.clients['1'],'CLIENT','/snapshot',{},False);check(model_hash(self.model)==a['hash'],'model context mismatch')
        return dict(**a,precompute_wall_s=offline,client_precompute=prep,online_wall_s=online,wall_clock_s=online+offline,
                    http_bytes=sum(by.values()),http_MiB=sum(by.values())/2**20,bytes_by_direction=by)
    def close(self):
        for p in self.procs:
            if p.is_alive():p.terminate()
        for p in self.procs:
            p.join(5)
            if p.is_alive():p.kill();p.join()
        if hasattr(self,'tmp'):self.tmp.cleanup()
    def __exit__(self,*_):self.close()
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--backend',choices=['reference','native'],default='native')
    p.add_argument('--kind',choices=['iid','noniid'],default='iid');p.add_argument('--rounds',type=int,default=1)
    p.add_argument('--fixture',action='store_true');p.add_argument('--fixture-d',type=int,default=2)
    p.add_argument('--tamper',choices=['cipher','signature','missing'])
    p.add_argument('--diagnostic-coordinates',type=int,default=0,help='real MNIST training, verify prefix only, no evaluation; local integration diagnostic')
    p.add_argument('--allow-slow-reference',action='store_true');p.add_argument('--device',default='cuda:0');p.add_argument('--data',default='/root/VRAC/data')
    p.add_argument('--home',default='/root/VRAC');p.add_argument('--timeout',type=int,default=14400)
    a=p.parse_args();check(a.rounds>0 and a.timeout>0 and (not a.tamper or a.fixture and a.rounds==1),'bad run')
    check(not a.diagnostic_coordinates or (not a.fixture and a.rounds==1 and 1<=a.diagnostic_coordinates<6794),'bad diagnostic')
    check(a.fixture or a.diagnostic_coordinates or a.backend=='native' or a.allow_slow_reference,'reference full-dimensional run is very slow; use native backend')
    os.umask(0o077);tag='shen04b_bound_'+a.kind+'_'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ_')+uuid.uuid4().hex[:8]
    out=Path(a.home)/'outputs/repro_stage04b'/tag;out.mkdir(parents=True);status='FAIL';started=now()
    try:
        scope='network_fixture' if a.fixture else 'mnist_prefix_diagnostic' if a.diagnostic_coordinates else 'common_full_model'
        dump(out/'config.json',dict(**vars(a),scope=scope,protocol_variant='context-bound-engineering-extension',accuracy_bits=32,aggregation='equal-weight full local model; equal partition sizes',clients=5,edges=MEMBERS,
            training=dict(seed=2026,seed_rule='reference_v5',lr=.15,epochs=1,batch_size=32,model='TinyCNN'),traffic='loopback HTTP bodies; TTP setup separate; control/bootstrap registration excluded; no TLS/L2 overhead'))
        from importlib.metadata import version
        dump(out/'environment.json',dict(python=sys.version,platform=platform.platform(),gmpy2=version('gmpy2'),py_ecc=version('py-ecc'),pyblst=version('pyblst') if a.backend=='native' else None))
        print('Backend self-check',a.backend,flush=True);c.Group(a.backend).backend_gate()
        if a.fixture:
            check(1<=a.fixture_d<=6794,'bad fixture dimension');d=a.fixture_d;init=[0.]*d;parts={i:[int(i)] for i in IDS}
        else:
            from assets33 import load
            from vrac import fl
            init=load('initial');parts=load(a.kind);train,test=fl.dataset('mnist',a.data,False);mod=fl.make_tinycnn()
            check(len(init)==6794 and set(parts)==set(IDS) and {len(v) for v in parts.values()}=={12000},'unequal weights')
            check(sorted(j for v in parts.values() for j in v)==list(range(len(train))),'partition mismatch')
            d=a.diagnostic_coordinates or len(init)
            dump(out/'dataset.json',dict(train_sha256=hashlib.sha256(train.data.numpy().tobytes()).hexdigest(),test_sha256=hashlib.sha256(test.data.numpy().tobytes()).hexdigest()))
        import assets33
        base=Path(assets33.__file__).resolve().parent
        files=list(HERE.glob('*.py'))+[base/'SHA256SUMS',base/'assets33.py',base/'src/vrac/fl.py']
        dump(out/'source.json',{str(f):sha(f) for f in files})
        dump(out/'model_0.json',init);dump(out/'partition.json',parts)
        print('Provisioning TTP masks, clients, edges and CS',flush=True)
        with Runner(a,init,parts,d) as run:
            dump(out/'setup.json',run.setup);print('Setup complete',run.setup['setup_s'],'s, TTP offline',flush=True)
            for r in range(1,a.rounds+1):
                print('Round',r,'precomputation + online',flush=True)
                if a.tamper:
                    expected={'cipher':'decrypted sum mismatch','signature':'BLS aggregate invalid','missing':'missing upload'}[a.tamper]
                    try:run.round(r,a.tamper)
                    except ValueError as e:
                        check(str(e)==expected,'unexpected rejection: '+str(e));dump(out/'tamper.json',dict(status='PASS',reason=str(e),bytes_by_direction=run.counts()));break
                    raise AssertionError('tampered aggregate accepted')
                v=run.round(r);check(v['verified_clients']==5 and v['uploads']==5 and v['verified_coordinates']==5*d,'incomplete round')
                if a.fixture:
                    qq=[model_ints(fixture(i,r,d)) for i in IDS]
                    expected=[sum(q[k] for q in qq)/(5*c.SCALE) for k in range(d)]
                    check(run.model==expected,'fixture oracle mismatch')
                accuracy=loss=None
                if scope=='common_full_model':
                    fl.restore(mod,run.model);metrics=fl.evaluate(mod,test,device=a.device);mod.cpu()
                    accuracy=metrics['test_accuracy'];loss=metrics['test_loss']
                dump(out/f'detail_{r}.json',v);dump(out/f'model_{r}.json',run.model);by=v['bytes_by_direction']
                row=dict(round=r,scheme='Shen-ContextBound',kind=a.kind,scope=scope,coordinates=d,backend=a.backend,wall_clock_s=v['wall_clock_s'],
                         online_wall_s=v['online_wall_s'],precompute_wall_s=v['precompute_wall_s'],http_bytes=v['http_bytes'],http_MiB=v['http_MiB'],
                         cs_tx_bytes=sum(x for k,x in by.items() if k.startswith('CS->')),cs_rx_bytes=sum(x for k,x in by.items() if k.endswith('->CS')),
                         edge_tx_bytes=sum(x for k,x in by.items() if k.startswith('EDGE->')),edge_rx_bytes=sum(x for k,x in by.items() if k.endswith('->EDGE')),
                         client_tx_bytes=sum(x for k,x in by.items() if k.startswith('CLIENT->')),client_rx_bytes=sum(x for k,x in by.items() if k.endswith('->CLIENT')),
                         accuracy_pct=accuracy,loss=loss,model_sha256=v['hash'])
                with (out/'rounds.csv').open('a',newline='') as f:
                    w=csv.DictWriter(f,fieldnames=list(row));r==1 and w.writeheader();w.writerow(row)
                print(row,flush=True)
        status='PASS'
    finally:
        dump(out/'status.json',dict(status=status,elapsed_s=now()-started))
        target=Path(a.home)/'exports/experiment_packages';target.mkdir(parents=True,exist_ok=True)
        with zipfile.ZipFile(target/(tag+'.zip'),'x',zipfile.ZIP_DEFLATED) as z:
            for f in sorted(out.rglob('*')):
                if f.is_file():z.write(f,f.relative_to(out))
            for f in HERE.glob('*.py'):z.write(f,'source/'+f.name)
        print(status,target/(tag+'.zip'),flush=True)
if __name__=='__main__':main()
