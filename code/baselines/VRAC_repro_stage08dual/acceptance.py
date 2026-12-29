"""Evidence admission for exact source, fixtures and full-model oracle pilots."""
import argparse,csv,hashlib,io,json,os,statistics,zipfile
from pathlib import Path
from dual_crypto import check,model_hash
from dual_net import filehashes,digest,ROOT
CASES={'honest':(2,True),'dropout':(2,True),'bad_aead':(1,True),'duplicate_upload':(1,True),
       'below_threshold':(1,False),'empty_server':(1,False),'S0_tamper':(1,False),
       'S1_tamper':(1,False),'set_mismatch':(1,False),'replay':(2,False),'model_mismatch':(1,False)}
def inspect(path,root):
    with zipfile.ZipFile(path) as z:
        names=z.namelist();check(len(names)==len(set(names)) and z.testzip() is None,'invalid zip')
        manifest={}
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,n=line.split('  ',1);check('/' not in n and n not in manifest,'bad manifest')
            manifest[n]=h
        check(set(names)==set(manifest)|{'SHA256SUMS'}|{'source/'+n for n in filehashes(root)},'archive coverage')
        for n,h in manifest.items():check(hashlib.sha256(z.read(n)).hexdigest()==h,'archive member changed: '+n)
        read=lambda n:json.loads(z.read(n))
        src=filehashes(root);check(read('source.json')==src,'source provenance mismatch')
        for n,h in src.items():check(hashlib.sha256(z.read('source/'+n)).hexdigest()==h,'source member changed')
        status=read('status.json');check(status['status']=='PASS','run failed')
        cfg=read('config.json');setup=read('setup.json')
        check(cfg['clients']==5 and cfg['servers']==2 and cfg['kmin']==3 and setup['ta_exited'],'setup/config')
        check(len(set(setup['pids'].values()))==7 and all(not d['server_has_client_only_secrets'] for d in setup['server_setup_checks'].values()),'role boundary')
        rows=list(csv.DictReader(io.StringIO(z.read('rounds.csv').decode()))) if 'rounds.csv' in names else []
        check(len(rows)==status['completed_rounds'],'row count mismatch')
        for i,c in enumerate(status['checks'],1):
            d=read(f'detail_{i}.json')
            check(d['round']==i and d['accepted']==c['accepted'] and d['active']==c['active'],'round evidence mismatch')
            check(d['http_bytes']==sum(d['bytes_by_direction'].values())==sum(d['bytes_by_route'].values()),'byte ledger mismatch')
            if c['accepted']:
                r=rows[i-1];h=model_hash(read(f'model_{i}.json'))
                check(h==r['model_sha256'] and int(r['http_bytes'])==d['http_bytes'],'row mismatch')
                check(all(d['client_states'][j]['hash']==h and d['client_states'][j]['t']==i for j in d['active']),'state mismatch')
                check(d['oracle_exact'] is True and d['oracle_max_abs_error']==0,'oracle parity')
            else:
                check(d['unchanged_model'] and i==len(status['checks']),'abort evidence')
        result=dict(path=str(path.resolve()),sha256=digest(path),config=cfg,checks=status['checks'],rows=rows,setup_s=setup['setup_s'],environment=read('environment.json'))
        if not cfg['fixture']:
            result.update(dataset=read('dataset.json'),initial_hash=model_hash(read('model_0.json')),partition_sha=manifest['partition.json'])
        return result
def validate(items,mode):
    if mode=='gates':
        small=[r for r in items if r['config']['fixture_d']==31]
        check(len(small)==len(CASES) and {r['config']['case'] for r in small}==set(CASES),'missing/duplicate gate')
        for r in small:
            cfg=r['config'];n,accepted=CASES[cfg['case']]
            check(cfg['fixture'] and cfg['rounds']==n and r['checks'][-1]['accepted']==accepted,'gate outcome')
        full=[r for r in items if r['config']['fixture_d']==6794]
        check(len(full)==1 and full[0]['config']['fixture'] and full[0]['config']['case']=='honest' and full[0]['config']['rounds']==1,'missing full-dimension fixture')
    else:
        check(len(items)==2 and {r['config']['kind'] for r in items}=={'iid','noniid'},'missing pilot')
        for r in items:
            c=r['config'];check(not c['fixture'] and c['oracle'] and c['case']=='honest' and c['rounds']==3 and len(r['rows'])==3 and all(a['accepted'] and len(a['active'])==5 for a in r['checks']),'pilot not admitted')
            check(all(len(x['model_sha256'])==64 and 0<=float(x['accuracy_pct'])<=100 for x in r['rows']),'invalid pilot')
        check(items[0]['dataset']==items[1]['dataset'] and items[0]['initial_hash']==items[1]['initial_hash'] and items[0]['environment']==items[1]['environment'],'pilot environment/task mismatch')
def receipt_path(home,mode):return home/'outputs/repro_stage08dual'/f'{mode}_admission.json'
def read_receipt(home,root,mode):
    rec=json.loads(receipt_path(home,mode).read_text())
    check(rec['source']==filehashes(root),'receipt source stale')
    current=[]
    for r in rec['archives']:
        path=Path(r['path']);check(digest(path)==r['sha256'],'changed admitted archive')
        current.append(inspect(path,root))
    validate(current,mode)
    if mode=='pilots' and os.environ.get('VRAC_BASE'):
        h=digest(Path(os.environ['VRAC_BASE'])/'SHA256SUMS')
        check(all(r['environment']['frozen_source_manifest_sha256']==h for r in current),'changed v37 source manifest')
    return current
def require_admission(home,root):
    read_receipt(home,root,'gates');return read_receipt(home,root,'pilots')
def main():
    p=argparse.ArgumentParser();p.add_argument('mode',choices=['gates','pilots']);p.add_argument('--home',default='/root/VRAC');p.add_argument('archives',nargs='*')
    a=p.parse_intermixed_args();home=Path(a.home)
    if a.mode=='pilots':read_receipt(home,ROOT,'gates')
    if a.archives:
        items=[inspect(Path(p),ROOT) for p in a.archives];validate(items,a.mode)
        rec={'source':filehashes(ROOT),'archives':[{'path':r['path'],'sha256':r['sha256']} for r in items]}
        path=receipt_path(home,a.mode);path.parent.mkdir(parents=True,exist_ok=True)
        tmp=path.with_suffix('.tmp');tmp.write_text(json.dumps(rec,indent=2)+'\n');os.replace(tmp,path)
    else:items=read_receipt(home,ROOT,a.mode)
    print('ADMITTED',a.mode,len(items))
    if a.mode=='pilots':
        total=0
        for r in items:
            v=[float(x['wall_clock_s']) for x in r['rows']]
            estimate=r['setup_s']+v[0]+49*statistics.mean(v[1:]);total+=estimate
            print(r['config']['kind'], 'first_round_s=',round(v[0],3),'steady_mean_s=',round(statistics.mean(v[1:]),3),'estimated_50_online_wall_minutes=',round(estimate/60,2))
        print('estimated_two_runs_minutes=',round(total/60,2),'(excludes test evaluation/archive; add margin; no repeated independent oracle in main)')
if __name__=='__main__':main()
