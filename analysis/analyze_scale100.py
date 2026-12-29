"""Reproduce numerical analyses from archived SUITE + individual evidence ZIPs.
Usage: python analyze_scale100.py /path/to/upload /path/to/output
Reads ZIP data, never executes code from uploaded archives.
"""
import csv, hashlib, json, math, statistics as st, sys, zipfile, re, struct
from pathlib import Path
from io import StringIO
import numpy as np
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec

src=Path(sys.argv[1]); out=Path(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
def digest(x):return hashlib.sha256(x).hexdigest()
def load(z,k): return json.loads(z.read(k))
def rows(z,k):return list(csv.DictReader(StringIO(z.read(k).decode())))
def manifest(z):
    assert len(set(z.namelist()))==len(z.namelist())
    for l in z.read('SHA256SUMS').decode().splitlines():
        h,n=l.split('  ',1); assert digest(z.read(n))==h,(z.filename,n)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def hexsha(x,domain):return digest(domain.encode()+b'\x00'+canonical(x))
def model_hash(m):
    return digest(b'VRAC-MODEL-f64\x00'+struct.pack('>Q',len(m))+struct.pack('>'+str(len(m))+'d',*m))
def avg(xs):return st.mean(xs)
def write_csv(name,rs):
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rs[0]));w.writeheader();w.writerows(rs)
def fit(x,y,degree=1):
    c=np.polyfit(x,y,degree);pred=np.polyval(c,x)
    return {'coefficients':c.tolist(),'r2':float(1-np.sum((y-pred)**2)/np.sum((y-y.mean())**2)), 'rmse':float(np.sqrt(np.mean((y-pred)**2)))}
summary=[];round_data=[];verification=[];initials=set();source_manifests=set()
for phase in ('pilot','main'):
    suite=next(src.glob(f'v39scale100_{phase}_*SUITE.zip'))
    with zipfile.ZipFile(suite) as z:
        manifest(z); plan=load(z,'plan.json'); assert load(z,'suite_status.json')['status']=='PASS'
        srows=rows(z,'summary.csv'); sr=rows(z,'rounds.csv'); ss=rows(z,'stages.csv')
        assert [int(v['clients']) for v in srows]==plan['scales']; rounds=plan['rounds']
        assert len(sr)==len(ss)==rounds*len(srows)
        for row in srows:
            n=int(row['clients']); t=math.ceil(.6*n); archive=src/row['archive']
            assert digest(archive.read_bytes())==row['archive_sha256']
            assert row['status']=='PASS' and int(row['threshold'])==t and int(row['rounds_completed'])==rounds
            with zipfile.ZipFile(archive) as a:
                manifest(a)
                hashes_map=load(a,'source.json')
                for k,h in hashes_map.items():assert digest(a.read('source/'+k))==h,(archive,k)
                source_manifests.add(digest(a.read('source/SHA256SUMS')))
                assert digest(a.read('source/SHA256SUMS'))==plan['fingerprint']['source']
                cfg=load(a,'config.json')['config'];setup=load(a,'setup.json');audit=load(a,'audit.json'); records=load(a,'records.json');receipts=load(a,'receipts.json')
                env=load(a,'environment.json');assert env['cpus']==12 and env['gpu']=='NVIDIA A40'
                assert (cfg['clients'],cfg['rounds'],cfg['threshold'],cfg['dataset'],cfg['model'],cfg['kind'],cfg['bits'],cfg['packing'])==(n,rounds,t,'mnist','tiny','iid',2048,51)
                assert cfg['packing_enabled'] and all(v=='on' for v in cfg['optimization_flags'].values())
                assert setup['vrac_packing']['dimension']==6794 and setup['vrac_packing']['ciphertexts_per_vector']==134
                partition=load(a,'partition.json'); allids=[int(i) for p in partition.values() for i in p]
                assert len(partition)==n and sorted(allids)==list(range(60000))
                role=setup['roles'];assert len(set([role['cs'],role['kgc']]+list(role['clients'].values())))==n+2
                rrows=rows(a,'rounds.csv'); assert len(rrows)==rounds and len(records)==len(receipts)==rounds+1
                assert load(a,'status.json')['status']=='PASS' and audit['accepted'] and audit['finalized_rounds']==rounds and audit['fault_records']==0
                pub=serialization.load_pem_public_key(setup['kgc_pub'].encode()); prev=None; mh=None
                for i,r in enumerate(records):
                    b=r['body'];pub.verify(bytes.fromhex(r['signature']),canonical(b),ec.ECDSA(hashes.SHA256()))
                    h=model_hash(load(a,f'model_{i}.json'))
                    if i==0:
                        assert b['type']=='InitTx' and h==b['modelHash0']==setup['initial']
                        initials.add(h);prev=b['auditRoot0'];mh=h
                        assert prev==hexsha([b['sysParaHash'],b['Uroot'],h],'VRAC-GENESIS-v1')
                    else:
                        assert (b['type'],b['r'],b['prevAuditRoot'],b['modelHashR'],b['modelHashNext'])==('FinalTx',i,prev,mh,h)
                        assert b['auditRoot']==hexsha([prev,i,b['alpha'],b['rootUp'],mh,h],'VRAC-AUDIT-CHAIN-v1')
                        prev=b['auditRoot'];mh=h
                        assert rrows[i-1]['model_sha256']==h
                    rc=receipts[i];assert rc['chain_id']==31337 and int(rc['gas_used'])>0 and rc['action']==('init' if i==0 else 'final')
                    if i:assert rc['block_number']>receipts[i-1]['block_number'] and rc['address']==receipts[0]['address']
                assert len(set(x['tx_hash'] for x in receipts))==rounds+1
                head=load(a,'async_audit.json')['final_head'];assert head['audit']['accepted'] and head['chain_audit']['accepted'] and head['chain_audit']['events_matched']==rounds+1
                detail=[]
                for i,rr in enumerate(rrows,1):
                    srow=[x for x in sr if int(x['scale'])==n and int(x['round'])==i][0]
                    assert all(rr[k]==srow[k] for k in rr)
                    assert (int(rr['uploads']),int(rr['shares']),int(rr['cache_hits']),int(rr['events']))==(n,n,0 if i==1 else n,i+1)
                    d=load(a,f'detail_{i}.json'); rec=d['recovery_profile']; ca=d['chain_audit']; ia=d['independent_audit']
                    assert d['pdec_schedule']=='parallel' and len(d['pdec_requests'])==n and all(v['status']=='OK' for v in d['pdec_requests'].values())
                    assert rec['selected']==list(range(1,t+1)) and rec['coefficients']==t and rec['blocks']==134 and rec['lagrange_cache_hit']==(i>1)
                    assert ca['accepted'] and ca['events_matched']==ca['receipts_matched']==i+1 and ca['last_final_round']==i and ia['audit']['accepted']
                    assert sum(d['bytes_by_direction'].values())==int(rr['http_bytes'])
                    assert int(rr['http_bytes'])==sum(int(rr[k+'_tx_bytes']) for k in ('cs','clients','authority'))
                    ssrow=[x for x in ss if int(x['scale'])==n and int(x['round'])==i][0]
                    assert all(float(ssrow[k])==float(v) for k,v in d['stages'].items())
                    rd=dict(phase=phase,clients=n,threshold=t,round=i,online_s=float(rr['online_wall_s']),comm_MiB=float(rr['http_MiB']),audit_s=float(rr['audit_wall_s']),accuracy_pct=float(rr['accuracy_pct']),
                            **{k:float(v) for k,v in d['stages'].items()}, **{k:float(rec[k]) for k in ('combine_blocks_s','share_collection_wall_s','verify_and_filter_s','lagrange_and_inverse_s','commitment_check_s','unpack_s')},
                            mean_client_partial_decrypt_s=avg([v['partial_decrypt_s'] for v in d['pdec_requests'].values()]),
                            max_client_partial_decrypt_s=max(v['partial_decrypt_s'] for v in d['pdec_requests'].values()),
                            mean_pdec_request_s=avg([v['wall_s'] for v in d['pdec_requests'].values()]),
                            **{k+'_MiB':v/2**20 for k,v in d['bytes_by_direction'].items()})
                    detail.append(rd);round_data.append(rd)
                steady=detail[1:]; delta=math.factorial(n); # first t indices: abs(lambda_i)=N! * binomial(t,i)
                bit_lengths=[(2*delta*math.comb(t,i)).bit_length() for i in range(1,t+1)]
                row_out=dict(phase=phase,clients=n,threshold=t,rounds=rounds,first_online_s=detail[0]['online_s'],first_comm_MiB=detail[0]['comm_MiB'],
                             case_wall_s=float(row['case_wall_s']),gpu_peak_MiB=int(row['peak_gpu_used_MiB']),host_min_available_MiB=int(row['min_host_available_MiB']),
                             delta_bits=delta.bit_length(),mean_combine_exponent_bits=avg(bit_lengths),sum_combine_exponent_bits=sum(bit_lengths),
                             final_accuracy_pct=float(row['final_accuracy_pct']))
                for k in detail[0]:
                    if k not in ('phase','clients','threshold','round'):
                        row_out['mean_'+k]=avg([d[k] for d in detail]);row_out['steady_'+k]=avg([d[k] for d in steady]);row_out['steady_sd_'+k]=st.stdev([d[k] for d in steady])
                for akey,bkey in [('steady_online_s','steady_mean_online_wall_s'),('steady_comm_MiB','steady_mean_http_MiB'),('steady_audit_s','steady_mean_audit_wall_s'),('mean_online_s','all_mean_online_wall_s'),('mean_comm_MiB','all_mean_http_MiB')]:
                    assert math.isclose(row_out[akey],float(row[bkey]),rel_tol=1e-10)
                summary.append(row_out)
                verification.append(dict(phase=phase,clients=n,rounds=rounds,archive=archive.name,sha256=row['archive_sha256'],source_manifest='PASS',signatures_and_model_hashes='PASS',receipt_metadata_and_recorded_chain_audit='PASS',participation_and_cache='PASS',full_partition='PASS'))
assert len(initials)==len(source_manifests)==1
write_csv('verification.csv',verification);write_csv('rounds_verified.csv',round_data);write_csv('scale_summary.csv',summary)
main=[r for r in summary if r['phase']=='main'];x=np.array([r['clients'] for r in main])
metrics={}
for k in ['mean_online_s','steady_online_s','first_online_s','mean_comm_MiB','steady_comm_MiB','first_comm_MiB','steady_audit_s','mean_audit_s','steady_share_collection_wall_s','steady_combine_blocks_s','steady_recovery_rpc_wall_s','steady_parallel_client_training_upload_s','gpu_peak_MiB']:
    y=np.array([r[k] for r in main]);metrics[k]={'linear':fit(x,y),'quadratic':fit(x,y,2),'ratio_100_to_5':float(y[-1]/y[0]),'per_client_100':float(y[-1]/100)}
y=np.array([r['steady_online_s']-r['steady_recovery_rpc_wall_s'] for r in main]);metrics['steady_other_stages_s']={'linear':fit(x,y)}
eb=np.array([r['sum_combine_exponent_bits'] for r in main]);c=np.array([r['steady_combine_blocks_s'] for r in main]);metrics['combine_vs_exponent_work']={'linear':fit(eb,c)}
metrics['total_formal_wall_hours']=sum(r['case_wall_s'] for r in main)/3600
metrics['total_pilot_wall_hours']=sum(r['case_wall_s'] for r in summary if r['phase']=='pilot')/3600
(out/'fit_metrics.json').write_text(json.dumps(metrics,indent=2))
print('VERIFIED',len(verification),'archives;',len(round_data),'rounds; main',len(main),'groups')
print('KEY RESULTS')
for r in main:
 print(r['clients'],*[round(r[k],4) for k in ['steady_online_s','steady_comm_MiB','steady_audit_s','steady_recovery_rpc_wall_s','steady_share_collection_wall_s','steady_combine_blocks_s','steady_mean_client_partial_decrypt_s','steady_max_client_partial_decrypt_s','mean_combine_exponent_bits','gpu_peak_MiB']])
print(json.dumps(metrics,indent=2))
