"""Dual-VFL independent HTTP role implementation. Controller never handles protocol field vectors.
Training uses frozen common v37 assets; independent oracle is outside wall time.
"""
import argparse, csv, datetime, hashlib, json, math, multiprocessing as mp, os, platform
import secrets, struct, threading, time, uuid, zipfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from dual_crypto import *
import wire
now=time.perf_counter
ROOT=Path(__file__).resolve().parent
CLIENTS=[f'C{i}' for i in range(1,6)]
SERVERS=['S0','S1']
ROSTER=CLIENTS+SERVERS

def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def save(path,value):path.write_text(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False)+'\n')
def reference_model_hash(v):
    # identical to frozen vrac.records.model_hash
    return hashlib.sha256(b'VRAC-MODEL-f64\0'+model_bytes(v)).hexdigest()
def timecall(fn,*args):
    t=now();z=fn(*args);return z,now()-t
def parallel(items,fn):
    if not items:return {}
    with ThreadPoolExecutor(max_workers=len(items)) as pool:
        jobs={i:pool.submit(fn,i) for i in items}
        return {i:f.result() for i,f in jobs.items()}
def fixture_model(model,c,t):
    i=int(c[1:])
    return [v-(((i*17+(j+1)*13+t*7)%37)-18+.5*(j%2))/SCALE for j,v in enumerate(model)]
def fit(model,part,device,r,c,data,dataset=None):
    from vrac import fl
    import torch
    torch.set_num_threads(1)
    from torch.utils.data import Subset
    from vrac.legacy_execution import round_client_seed
    if dataset is None:dataset=fl.dataset('mnist',data,False)[0]
    m=fl.make_tinycnn();fl.restore(m,model)
    m=fl.local_train(m,Subset(dataset,part),epochs=1,batch_size=32,lr=.15,
                     seed=round_client_seed(2026,r+1,int(c[1:]),'reference_v5'),device=device)
    return fl.vector(m)
def trusted_setup(pipes,initial):
    # TA bootstrap: each actor independently makes its own X25519 key pair.
    # Only TA sees trusted-channel enrollment data; coordinator never receives A,B,Kst.
    pubs={name:pipes[name].recv() for name in ROSTER}
    sid=secrets.token_hex(16);a,b=points();k=secrets.token_bytes(32)
    tag=state_tag(k,sid,0,initial)
    for name,pipe in pipes.items():
        peers=SERVERS if name in CLIENTS else CLIENTS+[s for s in SERVERS if s!=name]
        profile={'sid':sid,'peers':{peer:pubs[peer] for peer in peers},'d':len(initial)}
        if name in CLIENTS:profile.update(a=a,b=b,key=k,model=initial,h=tag)
        pipe.send(profile);pipe.close()

class Role:
    def __init__(self,cfg,http):
        self.cfg=cfg;self.http=http;self.name=cfg['name'];self.lock=threading.RLock()
        sk,pub=keygen();cfg['boot'].send(pub);profile=cfg['boot'].recv();cfg['boot'].close()
        self.sid=profile['sid'];self.d=profile['d'];self.urls={}
        self.keys={i:derive(sk,pk,self.sid,self.name,i) for i,pk in profile['peers'].items()}
        self.setup(profile)
    def context(self,m):
        return (m['sid'],m['t'],m['h'])
    def rpc(self,i,path,data,measure=True):
        return self.http.call(self.urls[i],'CLIENT' if i in CLIENTS else i,path,data,measure)
    def post(self,path,x):
        if path=='/routes':
            check(not self.urls,'invalid_route');self.urls=x;return True
        return self.work(path,x)

class Client(Role):
    def setup(self,p):
        self.model=p['model'];self.h=p['h'];self.kst=p['key'];self.t=0
        self.forward=basis(p['a'],p['b']);self.reverse=basis(p['b'],p['a'])
        self.a=p['a'];self.b=p['b'];self.sent=False;self.received={};self.dataset=None
        self.zdigest=None;self.closed=False
    def meta(self,j,typ):
        return {'kind':typ,'sid':self.sid,'t':self.t,'h':self.h,'i':self.name,'j':j}
    def work(self,path,x):
        if path=='/status':
            return {'t':self.t,'hash':reference_model_hash(self.model),'sent':self.sent,'closed':self.closed,'pid':os.getpid()}
        if path=='/snapshot':return self.model
        if path=='/train':
            check(not self.closed and not self.sent and x['t']==self.t,'stale_round')
            start=now()
            # The normal path does not send the global model to either server.
            candidate=x.get('candidate')
            if x.get('fault')=='model_mismatch':
                check(self.cfg['fixture'],'invalid_route')
                candidate=self.rpc('S0','/candidate',{'meta':self.meta('S0','candidate')},False)
            if candidate is not None:
                # Optional model supplied over authenticated server channel in fault tests.
                try:
                    j=candidate['meta']['j']
                    raw=open_box(self.keys[j],candidate)
                    check(candidate['meta']==self.meta(j,'candidate'),'state_mismatch')
                    check(len(raw)==8*self.d,'invalid_candidate')
                    model=list(struct.unpack('>'+'d'*self.d,raw))
                    check(hmac.compare_digest(state_tag(self.kst,self.sid,self.t,model),self.h),'model_mismatch')
                except Exception:
                    self.closed=True
                    return {'accepted':False,'reason':'model_mismatch','trained':False}
            else:model=self.model
            # Local state integrity checked even if there is no candidate.
            check(hmac.compare_digest(state_tag(self.kst,self.sid,self.t,model),self.h),'state_mismatch')
            check_s=now()-start
            start=now()
            if self.cfg['fixture']:local=fixture_model(model,self.name,self.t)
            else:
                from vrac import fl
                if self.dataset is None:self.dataset=fl.dataset('mnist',self.cfg['data'],False)[0]
                local=fit(model,self.cfg['part'],self.cfg['device'],self.t,self.name,self.cfg['data'],self.dataset)
            train_s=now()-start;start=now()
            z=quant([a-b for a,b in zip(model,local)])
            v=embed([x%P for x in z],self.forward)
            packets={j:seal(self.keys[j],self.meta(j,'upload'),vector_encode(v[k])) for k,j in enumerate(SERVERS)}
            self.sent=True;self.received={}
            mask_s=now()-start;start=now()
            targets=x['targets']
            for j in targets:
                p=packets[j]
                if x.get('fault')=='bad_aead' and j=='S0':
                    p=dict(p,blob=p['blob'][:-1]+bytes([p['blob'][-1]^1]))
                ans=self.rpc(j,'/upload',p)
                check(ans.get('accepted') or x.get('fault')=='bad_aead','report rejected')
                if x.get('fault')=='duplicate_upload' and j=='S0':
                    vdup=self.rpc(j,'/upload',p)
                    check(vdup.get('reason')=='duplicate_upload','duplicate accepted')
            return {'accepted':True,'trained':True,'check_s':check_s,'train_s':train_s,'mask_encrypt_s':mask_s,'upload_wall_s':now()-start}
        if path=='/result':
            with self.lock:
                try:
                    j=x['meta']['j'];check(j in SERVERS,'wrong_server')
                    raw=open_box(self.keys[j],x)
                    check(not self.closed and self.sent and j not in self.received,'stale_round')
                    m=x['meta'];expect=self.meta(j,'result')
                    check(set(m)==set(expect)|{'active'} and all(m[k]==v for k,v in expect.items()),'metadata_mismatch')
                    a=m['active'];check(a==sorted(set(a)) and set(a)<=set(CLIENTS) and self.name in a and len(a)>=KMIN,'client_not_active')
                    vectors=vector_decode(raw,3 if j=='S0' else 2,self.d)
                    self.received[j]=(a,vectors)
                    return {'accepted':True}
                except Exception:
                    return {'accepted':False,'reason':'result_metadata_or_channel'}
        if path=='/commit':
            start=now()
            try:
                check(self.sent and not self.closed and set(self.received)==set(SERVERS),'metadata_mismatch')
                a,v0=self.received['S0'];b,v1=self.received['S1'];check(a==b,'metadata_mismatch')
                z=recover(self.reverse,v0,v1)
                new=[m-signed(x)/SCALE/len(a) for m,x in zip(self.model,z)]
                newtag=state_tag(self.kst,self.sid,self.t+1,new)
                # Commit all fields together, no next round if verification failed.
                self.model,self.h,self.t=new,newtag,self.t+1;self.sent=False;self.received={}
                return {'accepted':True,'verify_update_s':now()-start,'hash':reference_model_hash(new),'t':self.t,
                        'encoded_sum_sha256':hashlib.sha256(vector_encode([z])).hexdigest()}
            except Exception as e:
                self.closed=True
                return {'accepted':False,'reason':str(e) if str(e) in ('aggregate_check','metadata_mismatch') else 'verification_error',
                        'hash':reference_model_hash(self.model),'t':self.t}
        raise ValueError('invalid_route')

class Server(Role):
    def setup(self,p):
        check(set(p)=={'sid','peers','d'},'server provision received secrets')
        self.t=-1;self.h=None;self.inbox={};self.active=None;self.frozen=False
        self.peer=SERVERS[1-SERVERS.index(self.name)];self.k=3 if self.name=='S0' else 2
        self.past={};self.upload_verify_decode_s=0.0
    def exchange_meta(self,src,dst):
        return {'kind':'set_exchange','sid':self.sid,'t':self.t,'h':self.h,'from':src,'to':dst}
    def verify_exchange(self,meta,src,dst,peer_set):
        # An empty uploader set has no state tag to infer. A tag can only
        # be absent for an empty set, and otherwise both tags must agree.
        expect=self.exchange_meta(src,dst)
        check(set(meta)==set(expect) and all(meta[k]==v for k,v in expect.items() if k!='h'),'metadata_mismatch')
        h=meta['h']
        check((h is None and not peer_set) or (isinstance(h,str) and len(h)==64),'metadata_mismatch')
        if self.h is None:
            check(not self.inbox,'metadata_mismatch');self.h=h
        else:check(h is None or self.h==h,'metadata_mismatch')
    def work(self,path,x):
        if path=='/begin':
            check(x['t']==self.t+1,'stale_round')
            self.t=x['t'];self.h=None;self.inbox={};self.active=None;self.frozen=False;self.upload_verify_decode_s=0.0
            return True
        if path=='/status':
            return {'pid':os.getpid(),'t':self.t,'uploads':sorted(self.inbox),
                    'server_has_client_only_secrets':any(hasattr(self,z) for z in ('model','kst','a','b','forward','reverse'))}
        if path=='/upload':
            with self.lock:
                try:
                    beg=now();m=x['meta'];i=m['i'];check(i in CLIENTS,'bad_channel')
                    raw=open_box(self.keys[i],x)
                    check(set(m)=={'kind','sid','t','h','i','j'} and m['kind']=='upload' and m['sid']==self.sid and m['t']==self.t and m['j']==self.name and not self.frozen,'stale_round')
                    check(isinstance(m['h'],str) and len(m['h'])==64,'bad_channel')
                    check(self.h in (None,m['h']),'state_mismatch')
                    check(i not in self.inbox,'duplicate_upload')
                    # Authenticate and retain decrypted report locally only. Alg3 need not decrypt twice.
                    vectors=vector_decode(raw,self.k,self.d)
                    self.h=m['h'];self.inbox[i]=vectors;self.upload_verify_decode_s+=now()-beg
                    return {'accepted':True}
                except Exception as e:
                    return {'accepted':False,'reason':str(e) if str(e) in ('duplicate_upload','stale_round','state_mismatch') else 'invalid_report'}
        if path=='/freeze':
            self.frozen=True
            return True
        if path=='/exchange':
            check(self.name=='S1' and self.frozen,'invalid_route')
            raw=open_box(self.keys['S0'],x)
            sets=json.loads(raw)
            check(sets==sorted(set(sets)) and set(sets)<=set(CLIENTS),'metadata_mismatch')
            self.verify_exchange(x['meta'],'S0','S1',sets)
            self.active=sorted(set(sets)&set(self.inbox))
            return seal(self.keys['S0'],self.exchange_meta('S1','S0'),canon(sorted(self.inbox)))
        if path=='/agree':
            check(self.name=='S0' and self.frozen,'invalid_route');start=now()
            packet=seal(self.keys['S1'],self.exchange_meta('S0','S1'),canon(sorted(self.inbox)))
            answer=self.rpc('S1','/exchange',packet)
            other=json.loads(open_box(self.keys['S1'],answer))
            check(other==sorted(set(other)) and set(other)<=set(CLIENTS),'metadata_mismatch')
            self.verify_exchange(answer['meta'],'S1','S0',other)
            self.active=sorted(set(other)&set(self.inbox))
            return {'active':self.active,'agreement_s':now()-start}
        if path=='/aggregate':
            check(self.active is not None,'invalid_route')
            if len(self.active)<KMIN:return {'accepted':False,'reason':'below_threshold'}
            start=now();vals=[[sum(self.inbox[i][k][j] for i in self.active)%P for j in range(self.d)] for k in range(self.k)]
            if x.get('fault')==self.name+'_tamper':vals[0][0]=(vals[0][0]+1)%P
            agg=now()-start;raw=vector_encode(vals);start=now()
            def send(i):
                meta={'kind':'result','sid':self.sid,'t':self.t,'h':self.h,'i':i,'j':self.name,'active':self.active}
                if x.get('fault')=='set_mismatch' and self.name=='S0':
                    other=next(c for c in self.active if c!=i);meta['active']=[c for c in self.active if c!=other]
                q=seal(self.keys[i],meta,raw)
                if x.get('fault')=='replay' and self.name=='S0':q=self.past[i]
                elif self.name=='S0':self.past[i]=q
                return self.rpc(i,'/result',q)
            replies=parallel(self.active,send)
            return {'accepted':True,'active':self.active,'aggregate_compute_s':agg,'result_wall_s':now()-start,
                    'upload_verify_decode_actor_s':self.upload_verify_decode_s,'accepted_result_deliveries':sum(v['accepted'] for v in replies.values())}
        if path=='/candidate':
            # Test-only authentic malicious server model; does not represent normal path.
            check(self.cfg['fixture'],'invalid_route')
            meta=x['meta'];return seal(self.keys[meta['i']],meta,struct.pack('>'+'d'*self.d,*([999.0]*self.d)))
        raise ValueError('invalid_route')

class Runner:
    def __init__(self,args,model,parts):
        self.a=args;self.model=list(model);self.parts=parts;self.ctx=mp.get_context('spawn')
        self.current=CLIENTS[:];self.procs=[];self.urls={};self.pids={}
        self.count=self.ctx.Array('Q',len(wire.EDGES)+len(wire.ROUTES))
        self.token=secrets.token_hex(32)
        self.control=wire.HTTP('CLIENT',self.count,self.token,args.timeout)
    def __enter__(self):
        start=now()
        boots={r:self.ctx.Pipe(duplex=True) for r in ROSTER}
        ta=self.ctx.Process(target=trusted_setup,args=({r:x[0] for r,x in boots.items()},self.model),name='Dual-TA')
        ta.start();self.procs.append(ta);ready={}
        try:
            for role in ROSTER:
                p0,p1=self.ctx.Pipe(duplex=False)
                config={'name':role,'boot':boots[role][1],'fixture':self.a.fixture}
                if role in CLIENTS:config.update(part=self.parts[role],device=self.a.device,data=self.a.data)
                proc=self.ctx.Process(target=wire.start,args=(Client if role in CLIENTS else Server,config,
                    'CLIENT' if role in CLIENTS else role,self.count,self.token,self.a.timeout,p1),name='Dual-'+role)
                proc.start();p1.close();ready[role]=p0;self.procs.append(proc)
            for p,q in boots.values():p.close();q.close()
            for role,pipe in ready.items():
                check(pipe.poll(90),'startup timeout '+role);info=pipe.recv();pipe.close()
                self.urls[role]=info['url'];self.pids[role]=info['pid']
            ta.join(30);check(ta.exitcode==0,'TA did not exit')
            for i in ROSTER:self.call(i,'/routes',self.urls)
            statuses={i:self.call(i,'/status',{}) for i in SERVERS}
            check(not any(v['server_has_client_only_secrets'] for v in statuses.values()),'server secret boundary')
            self.setup_meta={'setup_s':now()-start,'ta_pid':ta.pid,'ta_exited':True,'pids':self.pids,
                             'server_setup_checks':statuses,'setup_transport':'trusted local process pipes; not included in HTTP body',
                             'field_p':str(P),'scale':SCALE,'kmin':KMIN,'dimension':len(self.model)}
            return self
        except BaseException:
            self.__exit__(None,None,None);raise
    def __exit__(self,*_):
        for p in reversed(self.procs):
            if p.is_alive():p.terminate()
        for p in self.procs:p.join(5)
        for p in self.procs:
            if p.is_alive():p.kill();p.join()
    def call(self,i,path,obj):
        return self.control.call(self.urls[i],'CLIENT' if i in CLIENTS else i,path,obj,False)
    def cursor(self):
        with self.count.get_lock():return list(self.count)
    def run_round(self,t):
        a=self.a;fault=a.case if t==(1 if a.case=='replay' else 0) else 'honest'
        previous=self.model[:];before=self.cursor();phase={};clients=self.current[:]
        prior={i:self.call(i,'/status',{}) for i in clients}
        check(all(s['t']==t and s['hash']==reference_model_hash(previous) for s in prior.values()),'starting model/state mismatch')
        start=now();mark=start
        parallel(SERVERS,lambda j:self.call(j,'/begin',{'t':t}))
        phase['begin_s']=now()-mark;mark=now()
        targets={i:SERVERS[:] for i in clients}
        if fault=='dropout':
            targets['C4']=['S0'];targets['C5']=['S1']
        if fault=='below_threshold':
            targets['C3']=['S0'];targets['C4']=['S1'];targets['C5']=[]
        if fault=='empty_server':targets={i:['S0'] for i in clients}
        def train(i):
            f=fault if (i=='C1' and fault in ('bad_aead','duplicate_upload','model_mismatch')) else 'honest'
            return self.call(i,'/train',{'t':t,'targets':targets[i],'fault':f})
        ct=parallel(clients,train)
        phase['training_mask_upload_wall_s']=now()-mark;mark=now()
        if any(not v['accepted'] for v in ct.values()):
            check(fault=='model_mismatch' and ct['C1']=={'accepted':False,'reason':'model_mismatch','trained':False},'unexpected model mismatch')
            # model mismatch is an abort, not silently removed from active set.
            result={'accepted':False,'reason':'model_mismatch','active':[],'client_train':ct}
        else:
            parallel(SERVERS,lambda j:self.call(j,'/freeze',{}))
            agreement=self.call('S0','/agree',{})
            active=agreement['active']
            phase['active_set_wall_s']=now()-mark;mark=now()
            if len(active)<KMIN:
                result={'accepted':False,'reason':'below_threshold','active':active,'client_train':ct,'agreement':agreement}
            else:
                replies=parallel(SERVERS,lambda j:self.call(j,'/aggregate',{'fault':fault}))
                check(all(v['accepted'] and v['active']==active for v in replies.values()),'server active-set divergence')
                phase['aggregation_delivery_wall_s']=now()-mark;mark=now()
                verify=parallel(active,lambda i:self.call(i,'/commit',{}))
                phase['client_verification_wall_s']=now()-mark
                accepted=[i for i,v in verify.items() if v['accepted']]
                result={'accepted':len(accepted)==len(active),'active':active,'committed':accepted,'client_train':ct,
                        'client_verify':verify,'servers':replies,'agreement':agreement}
                if len(accepted)!=len(active):result['reason']='verification_rejected'
        wall=now()-start
        after=self.cursor();delta=[b-a for a,b in zip(before,after)]
        edges=dict(zip(wire.EDGES,delta[:len(wire.EDGES)]));routes=dict(zip(wire.ROUTES,delta[len(wire.EDGES):]))
        check(sum(edges.values())==sum(routes.values()),'traffic ledger mismatch')
        result.update(round=t+1,protocol_t=t,case=fault,wall_clock_s=wall,phase_wall=phase,
                      http_bytes=sum(edges.values()),bytes_by_direction=edges,bytes_by_route=routes)
        # Offline harness only: read model from one client and hashes from all.
        status={i:self.call(i,'/status',{}) for i in clients}
        result['client_states']=status
        if result['accepted']:
            active=result['active'];self.current=active
            h={status[i]['hash'] for i in active}
            check(len(h)==1 and all(status[i]['t']==t+1 for i in active),'clients diverged')
            self.model=self.call(active[0],'/snapshot',{})
            check(reference_model_hash(self.model)==next(iter(h)),'model export mismatch')
            check(all(status[i]['t']==t and status[i]['hash']==prior[i]['hash'] for i in clients if i not in active),'inactive state changed')
            result['oracle_exact']=None
            if a.fixture or a.oracle:
                begin=now();terms=[]
                for i in active:
                    local=fixture_model(previous,i,t) if a.fixture else fit(previous,self.parts[i],a.device,t,i,a.data)
                    terms.append(quant([b-c for b,c in zip(previous,local)]))
                z=[sum(v)%P for v in zip(*terms)]
                dh=hashlib.sha256(vector_encode([z])).hexdigest()
                expected=[v-signed(x)/SCALE/len(active) for v,x in zip(previous,z)]
                result['oracle_exact']=all(result['client_verify'][i]['encoded_sum_sha256']==dh for i in active) and expected==self.model
                result['oracle_max_abs_error']=max(abs(x-y) for x,y in zip(expected,self.model))
                result['oracle_s']=now()-begin
                check(result['oracle_exact'],'independent oracle mismatch')
        else:
            check(all(status[i]['t']==t and status[i]['hash']==prior[i]['hash'] for i in clients),'invalid round changed model')
            result['unchanged_model']=True
        return result

def filehashes(root):
    return {str(p.relative_to(root)):digest(p) for p in sorted(root.iterdir()) if p.is_file() and p.suffix in ('.py','.sh','.md','.json')}
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--home',default='/root/VRAC');p.add_argument('--data',default='/root/VRAC/data')
    p.add_argument('--device',default='cuda:0');p.add_argument('--kind',choices=['iid','noniid'],default='iid')
    p.add_argument('--rounds',type=int,default=2);p.add_argument('--fixture',action='store_true');p.add_argument('--fixture-d',type=int,default=31)
    p.add_argument('--case',choices=['honest','dropout','below_threshold','empty_server','S0_tamper','S1_tamper','set_mismatch','replay','model_mismatch','bad_aead','duplicate_upload'],default='honest')
    p.add_argument('--oracle',action='store_true');p.add_argument('--timeout',type=int,default=3600)
    a=p.parse_args()
    check(a.rounds>=1 and a.rounds<=50 and a.fixture_d>=1,'invalid run')
    check(a.fixture or a.case=='honest','faults use fixture')
    check(a.case!='replay' or a.rounds>=2,'replay needs two rounds')
    check(a.fixture or a.rounds<=3 or a.rounds==50,'only 1–3 pilot or 50 main')
    admitted=None
    if not a.fixture and a.rounds==50:
        from acceptance import require_admission
        admitted=next(r for r in require_admission(Path(a.home),ROOT) if r['config']['kind']==a.kind)
        check(admitted['config']['device']==a.device and admitted['config']['data']==a.data,'main task differs from pilot')
        check(not a.oracle,'main oracle outside timed runs; pilot validates it')
    os.umask(0o077)
    tag='dual08_'+a.kind+'_'+a.case+'_'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ_')+uuid.uuid4().hex[:8]
    home=Path(a.home);out=home/'outputs/repro_stage08dual'/tag;out.mkdir(parents=True)
    start=now();status='FAIL';rows=[];checks=[]
    try:
        save(out/'config.json',dict(**vars(a),scope='fixture' if a.fixture else 'common_full_model',scheme='Dual-VFL',
            source='10.1109/JIOT.2026.3730001, Algorithms 1–4',clients=5,servers=2,p=str(P),scale=SCALE,kmin=KMIN,
            task='fixture' if a.fixture else 'MNIST TinyCNN d=6794, v37 frozen partition/initial; SGD 1 epoch lr .15 batch32 seed2026',
            channel='X25519+HKDF-SHA256+AES-256-GCM; 32-byte big-endian field element; loopback; TA trusted bootstrap'))
        src=filehashes(ROOT);save(out/'source.json',src)
        save(out/'environment.json',dict(python=platform.python_version(),system=platform.platform(),cpu_count=os.cpu_count(),
             affinity=len(os.sched_getaffinity(0)),device=a.device))
        if a.fixture:
            model=[0.]*a.fixture_d;parts={i:[] for i in CLIENTS}
        else:
            from assets33 import load
            from vrac import fl
            model=load('initial');parts={f'C{i}':ids for i,ids in load(a.kind).items()}
            check(len(model)==6794 and set(parts)==set(CLIENTS) and {len(v) for v in parts.values()}=={12000}
                  and sorted(j for v in parts.values() for j in v)==list(range(60000)),'frozen task mismatch')
            import torch
            torch.set_num_threads(1)
            train,test=fl.dataset('mnist',a.data,False);eval_model=fl.make_tinycnn()
            env=json.loads((out/'environment.json').read_text())
            env.update(torch=torch.__version__,cuda=torch.version.cuda,gpu=torch.cuda.get_device_name(a.device) if a.device.startswith('cuda') else None,
                       frozen_source_manifest_sha256=digest(Path(os.environ['VRAC_BASE'])/'SHA256SUMS'))
            save(out/'environment.json',env)
            save(out/'dataset.json',{'train_sha256':hashlib.sha256(train.data.numpy().tobytes()).hexdigest(),
                 'train_labels_sha256':hashlib.sha256(train.targets.numpy().tobytes()).hexdigest(),
                 'test_sha256':hashlib.sha256(test.data.numpy().tobytes()).hexdigest(),
                 'test_labels_sha256':hashlib.sha256(test.targets.numpy().tobytes()).hexdigest()})
        save(out/'model_0.json',model);save(out/'partition.json',parts)
        if admitted:
            check(env==admitted['environment'] and json.loads((out/'dataset.json').read_text())==admitted['dataset']
                  and reference_model_hash(model)==admitted['initial_hash'] and digest(out/'partition.json')==admitted['partition_sha'],'main environment/task differs from pilot')
        with Runner(a,model,parts) as run:
            save(out/'setup.json',run.setup_meta)
            for t in range(a.rounds):
                rec=run.run_round(t)
                save(out/f'detail_{t+1}.json',rec);checks.append({'round':t+1,'accepted':rec['accepted'],'reason':rec.get('reason'),'active':rec['active']})
                if not rec['accepted']:
                    check(a.fixture and a.case in ('below_threshold','empty_server','S0_tamper','S1_tamper','set_mismatch','replay','model_mismatch'),'unexpected abort')
                    check(rec['reason']==('below_threshold' if a.case in ('below_threshold','empty_server') else 'model_mismatch' if a.case=='model_mismatch' else 'verification_rejected') and rec['unchanged_model'],'wrong rejection')
                    if a.case in ('S0_tamper','S1_tamper'):
                        check(all(v['reason']=='aggregate_check' for v in rec['client_verify'].values()),'wrong tamper reason')
                    break
                check(a.case not in ('below_threshold','empty_server','S0_tamper','S1_tamper','set_mismatch','model_mismatch') and not (a.case=='replay' and t==1),'expected rejection')
                if a.case=='dropout':check(rec['active']==['C1','C2','C3'],'wrong intersection')
                if a.case=='bad_aead':check(rec['active']==['C2','C3','C4','C5'],'wrong invalid report filtering')
                acc=loss=None
                if not a.fixture:
                    fl.restore(eval_model,run.model);m=fl.evaluate(eval_model,test,device=a.device)
                    acc=m['test_accuracy'];loss=m['test_loss'];eval_model.cpu()
                save(out/f'model_{t+1}.json',run.model)
                row=dict(round=t+1,wall_clock_s=rec['wall_clock_s'],http_bytes=rec['http_bytes'],http_MiB=rec['http_bytes']/2**20,
                         accuracy_pct=acc,loss=loss,clients=len(rec['active']),model_sha256=reference_model_hash(run.model),
                         oracle_exact=rec['oracle_exact'],oracle_s=rec.get('oracle_s'),oracle_max_abs_error=rec.get('oracle_max_abs_error'))
                rows.append(row)
                with (out/'rounds.csv').open('w') as f:
                    w=csv.DictWriter(f,fieldnames=list(row));w.writeheader();w.writerows(rows)
                print(row,flush=True)
        check(filehashes(ROOT)==src,'source changed')
        if a.case in ('below_threshold','empty_server','S0_tamper','S1_tamper','set_mismatch','replay','model_mismatch'):
            check(checks[-1]['accepted'] is False,'missing negative gate')
        else:check(len(rows)==a.rounds,'incomplete run')
        status='PASS'
    finally:
        save(out/'status.json',dict(status=status,elapsed_s=now()-start,completed_rounds=len(rows),checks=checks))
        entries=sorted(p for p in out.iterdir() if p.is_file())
        (out/'SHA256SUMS').write_text(''.join(f'{digest(p)}  {p.name}\n' for p in entries))
        dest=home/'exports/experiment_packages';dest.mkdir(parents=True,exist_ok=True);archive=dest/(tag+'.zip')
        with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
            for x in entries+[out/'SHA256SUMS']:z.write(x,x.name)
            for x in ROOT.iterdir():
                if x.is_file() and x.suffix in ('.py','.sh','.md','.json'):z.write(x,'source/'+x.name)
        archive.with_suffix('.zip.sha256').write_text(digest(archive)+'  '+archive.name+'\n')
        print(status,archive,flush=True)
if __name__=='__main__':main()
