"""Check Stage07A output accounting, compare model and variant semantics. Not a chain-trust proof."""
import argparse,csv,io,json,statistics,zipfile,hashlib,struct
from pathlib import Path
def check(x,m):
    if not x:raise ValueError(m)
def mh(v):return hashlib.sha256(b'VRAC-MODEL-f64\0'+struct.pack('>Q',len(v))+struct.pack('>'+str(len(v))+'d',*v)).hexdigest()
def read(p):
    with zipfile.ZipFile(p) as z:
        check(z.testzip() is None,'CRC');get=lambda n:json.loads(z.read(n));c=get('config.json');r=list(csv.DictReader(io.StringIO(z.read('rounds.csv').decode())))
        check(get('status.json')=={'status':'PASS','completed':c['rounds']} and len(r)==c['rounds'],'incomplete experiment')
        audit=get('independent_audit.json');check(audit['chain_valid'] and len(audit['records'])==3*c['rounds']+1,'audit record count')
        check(all(v['direct_cid_binding']==(c['variant']=='baseline') for v in audit['records']),'variant binding')
        check(len(get('transactions.json'))==3*c['rounds']+1,'transaction count')
        cids=get('session_cids.json');check(len(cids)==c['rounds']+1 and len(cids['0'])==2 and all(len(cids[str(i)])==4 for i in range(1,c['rounds']+1)),'pin count')
        check(all('ipfs/'+v in z.namelist() for d in cids.values() for v in d.values()),'missing pinned bytes')
        rows=[]
        for i,rr in enumerate(r,1):
            d=get(f'detail_{i}.json');row=d['row'];check(row['round']==i and all(rr[k]==('' if v is None else str(v)) for k,v in row.items()),'CSV/JSON')
            model=get(f'model_{i}.json');check(model['sha256']==mh(model['vector'])==row['model_sha256'],'model hash')
            check(sum(d['edges'].values())==row['fl_http_bytes'],'FL ledger')
            for pre,key in [('rpc:','rpc_http_bytes'),('ipfs:','ipfs_http_bytes')]:check(sum(x['req']+x['res'] for x in d['http'] if x['method'].startswith(pre))==row[key],'transport ledger')
            check(sum(row[k] for k in ('fl_http_bytes','rpc_http_bytes','ipfs_http_bytes'))==row['http_bytes'],'total ledger')
            expected=(c['variant']=='baseline')+(c['verification_policy']=='author-app')
            check(len(d['verify'])==expected and all(x['valid'] for x in d['verify']),'verify schedule')
            rows.append(row)
        keys=['wall_clock_s','train_wall_s','aggregate_s','evaluation_s','local_vote_s','global_s','http_bytes','fl_http_bytes','rpc_http_bytes','ipfs_http_bytes','author_chain_verify_s','author_chain_verify_bytes']
        return dict(config=c,archive=Path(p).name,mean={k:statistics.mean(x[k] for x in rows) for k in keys},rows=rows,gas=sum(x['gasUsed'] for x in audit['records']),audit_s=audit['audit_s'],audit_http_bytes=sum(x['req']+x['res'] for x in audit['http']),final_accuracy=rows[-1]['accuracy_pct'],scope='local EVM/Kubo; original middleware; not Base or HAR full reproduction')
def main():
    p=argparse.ArgumentParser();p.add_argument('archives',nargs='+');p.add_argument('--pair',action='store_true');p.add_argument('--out',default='stage07_summary.json');a=p.parse_args()
    data=[read(x) for x in a.archives]
    if a.pair:
        check(len(data)==2,'pair count');x,y=data
        check({x['config']['variant'],y['config']['variant']}=={'baseline','optimized'},'pair variant')
        check(all(x['config'][k]==y['config'][k] for k in ('kind','fixture','rounds','device','verification_policy')),'pair configuration')
        check([r['model_sha256'] for r in x['rows']]==[r['model_sha256'] for r in y['rows']],'pair model mismatch')
        print('pair model hash parity PASS')
    Path(a.out).write_text(json.dumps(data,indent=2));print('accounting PASS',a.out)
if __name__=='__main__':main()
