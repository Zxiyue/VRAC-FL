"""Stage07A: unmodified author middleware + real local EVM/Kubo; common FL workload adapter."""
import argparse,csv,datetime,gzip,hashlib,io,json,math,multiprocessing as mp,os,secrets,shutil,socket,statistics,struct,subprocess,tempfile,threading,time,uuid,zipfile
from pathlib import Path
from wire import HTTP,COUNT_SIZE,EDGES,snapshot,start,check
ROOT=Path(__file__).resolve().parent
now=time.perf_counter
def save(p,v):p.write_text(json.dumps(v,indent=2,allow_nan=False))
def mh(v):return hashlib.sha256(b'VRAC-MODEL-f64\0'+struct.pack('>Q',len(v))+struct.pack('>'+str(len(v))+'d',*v)).hexdigest()
def vecbytes(v):return struct.pack('>'+str(len(v))+'d',*v)
def unvec(b,d):check(len(b)==8*d,'vector width');v=list(struct.unpack('>'+str(d)+'d',b));check(all(math.isfinite(x) for x in v),'finite');return v
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def wait_service(proc,probe,seconds=90):
    t=now()
    while now()-t<seconds:
        check(proc.poll() is None,'service exited; inspect its log')
        try:
            if probe():return
        except Exception:pass
        time.sleep(.25)
    raise RuntimeError('service readiness timeout')
def stop(p):
    if p is not None and p.poll() is None:
        p.terminate()
        try:p.wait(8)
        except subprocess.TimeoutExpired:p.kill();p.wait()
class NetLedger:
    """Completed actual HTTP request and response body bytes (not headers/TCP)."""
    def __init__(self,rpc,ipfs):
        import requests
        self.rpc=rpc;self.ipfs=ipfs;self.lock=threading.Lock();self.rows=[];self.orig=requests.sessions.Session.send
        obj=self
        def send(session,request,**kw):
            t=now();response=obj.orig(session,request,**kw)
            if request.url.startswith(obj.rpc) or request.url.startswith(obj.ipfs):
                body=request.body or b''
                if isinstance(body,str):body=body.encode()
                check(isinstance(body,(bytes,bytearray)),'unexpected streaming body')
                method='ipfs:'+request.path_url.split('?')[0].split('/')[-1]
                if request.url.startswith(obj.rpc):
                    q=json.loads(body);method='rpc:'+q.get('method','batch') if isinstance(q,dict) else 'rpc:batch'
                row=dict(method=method,req=len(body),res=len(response.content),seconds=now()-t,status=response.status_code)
                with obj.lock:obj.rows.append(row)
            return response
        requests.sessions.Session.send=send
    def mark(self):
        with self.lock:return len(self.rows)
    def since(self,n):
        with self.lock:return list(self.rows[n:])
    def restore(self):
        import requests
        requests.sessions.Session.send=self.orig
def traffic(rows,prefix):return sum(x['req']+x['res'] for x in rows if x['method'].startswith(prefix))
class Worker:
    def __init__(self,c,http):self.c=c
    def post(self,path,x):
        check(path=='/train','worker route')
        c=self.c;v=unvec(x['model'],c['d']);r=x['r'];t=now()
        if c['fixture']:
            out=[z+(c['id']+1)*(k+1)/256 for k,z in enumerate(v)];loss=float(c['id'])/10;classes=2
        else:
            import torch
            from torch.utils.data import Subset
            from vrac import fl
            from vrac.legacy_execution import round_client_seed
            torch.set_num_threads(1)
            if not hasattr(self,'data'):self.data=fl.dataset('mnist',c['data'],False)[0]
            m=fl.make_tinycnn();fl.restore(m,v)
            m,loss=fl.local_train(m,Subset(self.data,c['part']),epochs=1,batch_size=32,lr=.15,seed=round_client_seed(2026,r,c['id'],'reference_v5'),device=c['device'],capture_batch_loss=True)
            out=fl.vector(m);classes=len(set(int(self.data.targets[i]) for i in c['part']))
        return dict(vector=vecbytes(out),client_id=c['id'],train_loss=loss,num_examples=len(c['part']),training_time=now()-t,active_classes=classes)
def weighted_mean(results,d):
    check(results and all(x['num_examples']>0 for x in results),'empty/invalid aggregation')
    n=sum(x['num_examples'] for x in results)
    vs=[unvec(x['vector'],d) for x in results]
    return [math.fsum(x['num_examples']*v[k] for x,v in zip(results,vs))/n for k in range(d)]
def evaluate(v,test,device,fixture):
    import torch
    if fixture:return {'accuracy':0.,'f1_macro':0.,'auc_macro':0.,'loss':0.},{'w':torch.tensor(v,dtype=torch.float64)}
    import numpy as np
    from vrac import fl
    from torch.utils.data import DataLoader
    m=fl.make_tinycnn();fl.restore(m,v);m.to(device);m.eval()
    ys=[];ps=[];loss=0.
    with torch.no_grad():
        for x,y in DataLoader(test,batch_size=256,shuffle=False,num_workers=0):
            z=m(x.to(device=device,dtype=torch.float64));loss+=float(torch.nn.functional.cross_entropy(z,y.to(device),reduction='sum'))
            ps.append(torch.softmax(z,dim=1).cpu().numpy());ys.append(y.numpy())
    y=np.concatenate(ys);p=np.concatenate(ps);pred=p.argmax(1);f=[];auc=[]
    for k in range(p.shape[1]):
        q=y==k;pr=pred==k;den=int(q.sum()+pr.sum());f.append(2*int((q&pr).sum())/den if den else 0.)
        # Average ranks including ties, Mann-Whitney AUC.
        _,inv,cnt=np.unique(p[:,k],return_inverse=True,return_counts=True)
        ranks=(np.cumsum(cnt)-(cnt-1)/2)[inv];n=int(q.sum());neg=len(y)-n
        auc.append((float(ranks[q].sum())-n*(n+1)/2)/(n*neg) if n and neg else 0.)
    return dict(accuracy=float((pred==y).mean()),f1_macro=float(np.mean(f)),auc_macro=float(np.mean(auc)),loss=loss/len(y)),m.cpu().state_dict()
def verify_live(bc,session,out,ipfs,expected_rounds,variant,receipt_rows):
    """Independent public reads + actual Kubo fetch/CID recomputation. No privileged state writes."""
    import requests
    from web3 import Web3
    t=now();w=bc.w3;c=bc.contract
    check(c.functions.verifyChain().call(),'verifyChain false')
    expected=[(0,'GLOBAL')]+[(r,k) for r in range(1,expected_rounds+1) for k in ('LOCAL','VOTE','GLOBAL')]
    check(c.functions.getBlockCount().call()==len(expected)+1 and len(receipt_rows)==len(expected),'record count')
    gen=c.functions.blocks(0).call();check(gen[0]==0 and gen[1]==0 and gen[2]=='GENESIS' and bytes(gen[3])==bytes(Web3.keccak(text='FL Blockchain Genesis')) and bytes(gen[4])==bytes(32),'genesis')
    prev=bytes(gen[3]);report=[];cache={}
    def fetch(cid):
        if cid not in cache:
            resp=requests.post(ipfs+'/api/v0/cat',params={'arg':cid},timeout=60);resp.raise_for_status();blob=resp.content
            resp=requests.post(ipfs+'/api/v0/add',params={'only-hash':'true','pin':'false'},files={'file':('artifact.gz',blob)},timeout=60);resp.raise_for_status()
            check(resp.json()['Hash']==cid,'CID recomputation')
            p=out/'ipfs';p.mkdir(exist_ok=True);(p/cid).write_bytes(blob);cache[cid]=gzip.decompress(blob)
        return cache[cid]
    for i,((r,k),row) in enumerate(zip(expected,receipt_rows),1):
        b=c.functions.blocks(i).call();rec=w.eth.get_transaction_receipt(row['tx_hash']);tx=w.eth.get_transaction(row['tx_hash'])
        check(rec.status==1 and tx['to'].lower()==c.address.lower() and tx['from'].lower()==bc.account.address.lower(),'receipt')
        fn,args=c.decode_function_input(tx['input']);payload=bytes(args['data']);check(fn.fn_name=='addBlock' and int(args['flRound'])==r and args['blockType']==k,'transaction calldata fields')
        check(b[0]==i and b[1]==r and b[2]==k and bytes(b[3])==bytes(Web3.keccak(payload)) and bytes(b[4])==prev and b[6].lower()==tx['from'].lower(),'record/hash link')
        ev=c.events.BlockAdded().process_receipt(rec);check(len(ev)==1 and ev[0]['args']['blockNumber']==i and ev[0]['args']['flRound']==r and ev[0]['args']['blockType']==k and bytes(ev[0]['args']['contentHash'])==bytes(b[3]),'event')
        prev=bytes(b[3]);p=json.loads(payload);cids=session[str(r)]
        equivalents={'LOCAL':[('ipfs_cid','local_cid')],'VOTE':[('ipfs_cid','vote_cid')],'GLOBAL':[('ipfs_model_cid','model_cid'),('ipfs_metrics_cid','metrics_cid')]}[k]
        for key,ck in equivalents:
            cid=cids[ck];check((p.get(key)==cid) if variant=='baseline' else key not in p,'author variant CID binding')
            raw=fetch(cid)
            if ck!='model_cid':
                d=json.loads(raw);target=dict(p)
                target.pop('ipfs_cid',None);target.pop('ipfs_metrics_cid',None)
                check(d==target,'IPFS JSON vs committed metadata')
            else:
                import torch
                st=torch.load(io.BytesIO(raw),weights_only=True,map_location='cpu')
                vector=[float(x) for x in torch.cat([v.reshape(-1).double() for v in st.values()])]
                check(mh(vector)==json.loads((out/f'model_{r}.json').read_text())['sha256'],'IPFS checkpoint vs archive model')
        report.append(dict(index=i,round=r,kind=k,tx_hash=row['tx_hash'],payload_sha256=hashlib.sha256(payload).hexdigest(),contentHash=Web3.to_hex(b[3]),previousHash=Web3.to_hex(b[4]),direct_cid_binding=variant=='baseline',gasUsed=int(rec.gasUsed),calldata_bytes=len(bytes(tx['input'])),transaction_input=Web3.to_hex(tx['input']),receipt_status=int(rec.status),block_number=int(rec.blockNumber),block_hash=Web3.to_hex(rec.blockHash),effective_gas_price=int(rec.effectiveGasPrice),submitter=b[6],timestamp=int(b[5]),payload=p))
    cid=next(iter(cache));blob=(out/'ipfs'/cid).read_bytes();tampered=bytes([blob[0]^1])+blob[1:]
    resp=requests.post(ipfs+'/api/v0/add',params={'only-hash':'true','pin':'false'},files={'file':('tampered.gz',tampered)},timeout=60);resp.raise_for_status();check(resp.json()['Hash']!=cid,'tamper CID unchanged')
    return dict(scope='EVM record order, receipts, calldata hashes and actual Kubo CID/artefacts; no aggregation proof; OPT session-map only',records=report,unique_cids=len(cache),audit_s=now()-t,chain_valid=True,tamper_cid_detected=True)
def main():
    p=argparse.ArgumentParser();p.add_argument('--home',required=True);p.add_argument('--base',required=True);p.add_argument('--data',default='/root/VRAC/data');p.add_argument('--kind',choices=['iid','noniid'],default='iid');p.add_argument('--variant',choices=['baseline','optimized'],required=True);p.add_argument('--rounds',type=int,default=2);p.add_argument('--fixture',action='store_true');p.add_argument('--verification-policy',choices=['paper','author-app'],default='paper');p.add_argument('--device',default='cuda:0');a=p.parse_args()
    check(1<=a.rounds<=50,'round count')
    home=Path(a.home).resolve();base=Path(a.base).resolve();tag='flbl207a_'+a.variant+'_'+a.kind+'_'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ_')+uuid.uuid4().hex[:8]
    out=home/'outputs/repro_stage07a'/tag;out.mkdir(parents=True);procs=[];np=kp=None;ledger=None;tmp=None;completed=0;status='FAIL'
    save(out/'config.json',dict(**vars(a),scope='author middleware on localhost Hardhat EVM + offline Kubo; no Base settlement; synthetic fixture or common MNIST adapter',security='baseline direct CIDs; optimized session-map only; no encrypted FL or proof of aggregate'))
    try:
        import requests
        from web3 import Web3
        from eth_account import Account
        import torch
        torch.set_num_threads(1)
        t=now();tmp=tempfile.TemporaryDirectory(prefix='flbl2_');env=os.environ.copy();env['IPFS_PATH']=tmp.name
        subprocess.run(['ipfs','init','--profile=server'],env=env,check=True,stdout=subprocess.DEVNULL)
        rpc='http://127.0.0.1:'+str(port());ipfs='http://127.0.0.1:'+str(port());gateway=port()
        subprocess.run(['ipfs','config','Addresses.API','/ip4/127.0.0.1/tcp/'+ipfs.rsplit(':',1)[1]],env=env,check=True)
        subprocess.run(['ipfs','config','Addresses.Gateway','/ip4/127.0.0.1/tcp/'+str(gateway)],env=env,check=True)
        with (out/'hardhat.log').open('w') as f:np=subprocess.Popen([os.environ.get('VRAC_NODE') or shutil.which('node') or '/usr/bin/node',str(ROOT/'local_node.cjs'),str(base),rpc.rsplit(':',1)[1]],cwd=base/'blockchain',stdout=f,stderr=subprocess.STDOUT)
        with (out/'kubo.log').open('w') as f:kp=subprocess.Popen(['ipfs','daemon','--offline'],env=env,stdout=f,stderr=subprocess.STDOUT)
        wait_service(np,lambda:requests.post(rpc,json=dict(jsonrpc='2.0',id=1,method='eth_chainId',params=[]),timeout=2).json().get('result')=='0x7a69')
        wait_service(kp,lambda:requests.post(ipfs+'/api/v0/version',timeout=2).ok)
        # Local, publicly known Hardhat development wallet only; never read live credentials.
        w=Web3(Web3.HTTPProvider(rpc));check(w.eth.chain_id==31337,'local chain only')
        Account.enable_unaudited_hdwallet_features();acct=Account.from_mnemonic('test test test test test test test test test test test junk')
        check(w.eth.accounts[0].lower()==acct.address.lower(),'Hardhat developer account')
        artifact=json.loads((ROOT/'FLBL2.compiled.json').read_text());check(artifact['compiler'].startswith('0.8.20+') and artifact['oz']=='5.0.2' and artifact['source_sha256']==hashlib.sha256((ROOT/'author/contracts/FLBL2.sol').read_bytes()).hexdigest(),'compiler provenance')
        ledger=NetLedger(rpc,ipfs);mark=ledger.mark();B=w.eth.contract(abi=artifact['abi'],bytecode=artifact['bytecode'])
        tx=B.constructor().transact({'from':acct.address});receipt=w.eth.wait_for_transaction_receipt(tx);check(receipt.status==1,'deploy failed')
        check(w.eth.get_code(receipt.contractAddress),'missing deployed code');save(out/'deployment.json',dict(chain_id=31337,contract=receipt.contractAddress,gasUsed=int(receipt.gasUsed),tx_hash=Web3.to_hex(tx),compiler=artifact['compiler'],oz=artifact['oz'],kubo=subprocess.check_output(['ipfs','version'],text=True).strip(),deployment_rpc=ledger.since(mark)))
        os.environ.update(BASE_SEPOLIA_RPC_URL=rpc,PRIVATE_KEY=acct.key.hex(),CONTRACT_ADDRESS=receipt.contractAddress,IPFS_BACKEND='local',LOCAL_IPFS_API=ipfs,BLOCKCHAIN_OPTIMIZED='1' if a.variant=='optimized' else '0')
        os.chdir(ROOT/'author')
        from fl_blockchain_evm.infra.blockchain import EVMBlockchain
        sent=[];checks=[]
        class Instrumented(EVMBlockchain):
            def _send_transaction(self,fn,*args,**kw):
                h=super()._send_transaction(fn,*args,**kw);sent.append(dict(tx_hash=Web3.to_hex(h),round=int(fn.args[0]),kind=fn.args[1]));return h
            def verify_chain(self):
                t=now();m=ledger.mark();v=super().verify_chain();checks.append(dict(seconds=now()-t,bytes=traffic(ledger.since(m),'rpc:'),valid=bool(v)));check(v,'author verifyChain false');return v
        bc=Instrumented(str(out));check(bc.ipfs_enabled,'IPFS required (no silent degradation)')
        if a.fixture:model=[0.,0.,0.];parts={str(i):[i] for i in range(1,6)};test=None
        else:
            from assets33 import load
            from vrac import fl
            model=load('initial');parts=load(a.kind);tr,test=fl.dataset('mnist',a.data,False)
            check(len(model)==6794 and {len(x) for x in parts.values()}=={12000},'common assets')
            save(out/'dataset.json',dict(train=hashlib.sha256(tr.data.numpy().tobytes()).hexdigest(),test=hashlib.sha256(test.data.numpy().tobytes()).hexdigest()))
        d=len(model);ctx=mp.get_context('spawn');count=ctx.Array('Q',COUNT_SIZE);token=secrets.token_hex(32);http=HTTP('CS',count,token,1800);urls={}
        for k,part in parts.items():
            reader,writer=ctx.Pipe(False);proc=ctx.Process(target=start,args=(Worker,dict(id=int(k),part=part,d=d,fixture=a.fixture,data=a.data,device=a.device),'CLIENT',count,token,1800,writer));proc.start();procs.append(proc);writer.close();check(reader.poll(180),'worker startup');z=reader.recv();reader.close();check('url'in z,'worker startup');urls[k]=z['url']
        save(out/'initial.json',model);save(out/'partition.json',parts)
        save(out/'model_0.json',dict(sha256=mh(model),vector=model))
        metrics,state=evaluate(model,test,a.device,a.fixture)
        mark0=ledger.mark();t0=now();bc.add_global_model_block(0,state,num_clients=0,**metrics)
        if a.verification_policy=='author-app':bc.verify_chain()
        save(out/'initialization.json',dict(setup_s=now()-t,round0_s=now()-t0,events=ledger.since(mark0)))
        session={};rows=[]
        for r in range(1,a.rounds+1):
            t=now();cm=snapshot(count);mark=ledger.mark();q=len(checks);ts=now()
            got=http.many(urls,'CLIENT','/train',{k:dict(r=r,model=vecbytes(model)) for k in urls});train_s=now()-ts
            clients=[got[k] for k in sorted(got,key=int)];ts=now();model=weighted_mean(clients,d);agg_s=now()-ts
            ls=[x['train_loss'] for x in clients];avg=statistics.mean(ls);sd=statistics.pstdev(ls)
            summaries=[{k:v for k,v in c.items() if k!='vector'} for c in clients]
            ts=now();votes=bc.add_round_summary_block(r,summaries,avg,sd,avg+sd);localvote_s=now()-ts
            ts=now();metrics,state=evaluate(model,test,a.device,a.fixture);eval_s=now()-ts
            ts=now();bc.add_global_model_block(r,state,num_clients=len(clients),**metrics)
            if a.verification_policy=='author-app':bc.verify_chain()
            global_s=now()-ts
            fwall=now()-t;end=snapshot(count);traffic_rows=ledger.since(mark);n=sum(x-y for x,y in zip(end,cm));cs=[z for z in checks[q:]]
            # Always require expected four CIDs; original author tolerates failures, gate refuses missing evidence.
            cid=bc.get_round_cids(r);check(cid and set(cid)=={'local_cid','vote_cid','model_cid','metrics_cid'},'missing IPFS CID')
            save(out/f'model_{r}.json',dict(sha256=mh(model),vector=model))
            row=dict(round=r,clients=len(clients),train_wall_s=train_s,aggregate_s=agg_s,evaluation_s=eval_s,local_vote_s=localvote_s,global_s=global_s,wall_clock_s=fwall,fl_http_bytes=n,rpc_http_bytes=traffic(traffic_rows,'rpc:'),ipfs_http_bytes=traffic(traffic_rows,'ipfs:'),author_chain_verify_s=sum(x['seconds'] for x in cs),author_chain_verify_bytes=sum(x['bytes'] for x in cs),accuracy_pct=None if a.fixture else 100*metrics['accuracy'],loss=None if a.fixture else metrics['loss'],model_sha256=mh(model),accepted=sum(x['vote']=='ACCEPTED' for x in votes))
            row['http_bytes']=row['fl_http_bytes']+row['rpc_http_bytes']+row['ipfs_http_bytes'];row['http_MiB']=row['http_bytes']/2**20
            save(out/f'detail_{r}.json',dict(row=row,clients=summaries,votes=votes,edges={k:x-y for k,x,y in zip(EDGES,end,cm)},http=traffic_rows,cids=cid,verify=cs))
            rows.append(row);completed=r
            with (out/'rounds.csv').open('w') as f:writer=csv.DictWriter(f,fieldnames=list(row));writer.writeheader();writer.writerows(rows)
            print(row,flush=True)
        mark=ledger.mark();t=now();check(bc.verify_chain(),'session verify');save(out/'session_verify.json',dict(seconds=now()-t,http=ledger.since(mark)))
        session={str(r):bc.get_round_cids(r) for r in range(a.rounds+1)}
        check(session['0'] and set(session['0'])=={'model_cid','metrics_cid'},'round0 CIDs')
        save(out/'session_cids.json',session);save(out/'transactions.json',sent);save(out/'author_pin_stats.json',bc.get_ipfs_storage().get_session_stats())
        mark=ledger.mark();audit=verify_live(bc,session,out,ipfs,a.rounds,a.variant,sent);audit['http']=ledger.since(mark);save(out/'independent_audit.json',audit)
        # Negative demo: an unauthorized sender is rejected; a logically invalid owner append is permitted.
        try:bc.contract.functions.addBlock(1,'GLOBAL',b'bad').call({'from':w.eth.accounts[1]})
        except Exception as e:
            # Reject only the contract's custom error; network failures are not a pass.
            selector=Web3.keccak(text='NotAuthorized(address)').hex()[:8].lower()
            check(selector in str(e).lower() or 'notauthorized' in str(e).lower(),'unexpected rejection');unauthorized_rejected=True
        else:unauthorized_rejected=False
        check(unauthorized_rejected,'unauthorized accepted')
        # eth_call simulates owner validation only, not a persistent append (original contract intentionally accepts repeats).
        bc.contract.functions.addBlock(1,'GLOBAL',b'forged owner metadata').call({'from':acct.address})
        boundary=dict(unauthorized_rejected=True,owner_repeat_eth_call_accepted=True,scope='owner can append repeated round/false metadata; eth_call tests admission')
        if a.fixture:
            h=bc.contract.functions.addBlock(1,'GLOBAL',b'forged owner metadata').transact({'from':acct.address});rr=w.eth.wait_for_transaction_receipt(h)
            check(rr.status==1 and bc.contract.functions.getBlockCount().call()==len(sent)+2 and bc.contract.functions.verifyChain().call(),'owner-repeat demonstration')
            boundary.update(owner_repeat_persisted=True,repeat_tx_hash=Web3.to_hex(h),verifyChain_after_repeat=True,scope='separate fixture-only persisted owner append after clean independent audit; not a normal record')
        save(out/'boundaries.json',boundary)
        status='PASS'
    finally:
        for p0 in procs:
            if p0.is_alive():p0.terminate()
        for p0 in procs:p0.join(10)
        if ledger:ledger.restore()
        stop(kp);stop(np)
        if tmp:tmp.cleanup()
        save(out/'status.json',dict(status=status,completed=completed))
        export=home/'exports/experiment_packages';export.mkdir(parents=True,exist_ok=True);dest=export/(tag+'.zip')
        with zipfile.ZipFile(dest,'w',zipfile.ZIP_DEFLATED) as z:
            for f in sorted(out.rglob('*')):
                if f.is_file():z.write(f,str(f.relative_to(out)))
            for f in [ROOT/'stage07.py',ROOT/'wire.py',ROOT/'compile.cjs',ROOT/'FLBL2.compiled.json',ROOT/'AUTHOR_SHA256SUMS',ROOT/'package-lock.json',ROOT/'author/contracts/FLBL2.sol',ROOT/'author/contracts/FLBL2_abi.json',ROOT/'author/fl_blockchain_evm/infra/blockchain.py',ROOT/'author/fl_blockchain_evm/infra/ipfs_storage.py']:
                if f.exists():z.write(f,'source/'+str(f.relative_to(ROOT)))
        print(status,dest,flush=True)
if __name__=='__main__':main()
