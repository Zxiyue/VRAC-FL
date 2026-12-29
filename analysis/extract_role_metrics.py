"""Extract round-wise endpoint bytes from exact frozen archives. No estimation.
Usage: python extract_role_metrics.py /path/to/archive_directory
"""
from pathlib import Path
import sys, json, hashlib, zipfile, io
import numpy as np
import pandas as pd
P=Path(__file__).resolve().parents[1]; D=P/'data'; O=P/'regenerated'/'role_reextract'; O.mkdir(parents=True,exist_ok=True)
root=Path(sys.argv[1])
frozen=json.loads((P/'provenance'/'baseline_frozen_archives.json').read_text())
b=pd.read_csv(D/'baseline_rounds.csv'); ps=pd.read_csv(D/'packing_summary.csv'); pr=pd.read_csv(D/'packing_rounds.csv')
allrows=[]; checks=[]
def read_archive(rec):
    container=next(root.rglob(rec['container']))
    raw=container.read_bytes()
    if rec['container']!=rec['archive']:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            raw=z.read(next(n for n in z.namelist() if Path(n).name==rec['archive']))
    sha=hashlib.sha256(raw).hexdigest()
    assert sha==rec['sha256'],(rec['archive'],sha,rec['sha256'])
    z=zipfile.ZipFile(io.BytesIO(raw)); assert z.testzip() is None
    checks.append({'scheme':rec['scheme'],'kind':rec['kind'],'archive':rec['archive'],'sha256':sha,'zip_crc':'PASS','rounds_checked':50})
    return z
def group(edges, roles):
    return sum(int(v)*((x.split('->')[0] in roles)+(x.split('->')[1] in roles)) for x,v in edges.items())
def mean_stages(d,ks):return np.mean([sum(a[k] for k in ks) for a in d.values()])
for rec in frozen:
    s,k=rec['scheme'],rec['kind']
    if s=='FLBL2-Optimized': continue
    z=read_archive(rec); q=b[(b.scheme==s)&(b.kind==k)].set_index('round')
    for r in range(1,51):
        d=json.loads(z.read(f'detail_{r}.json')); edges=d.get('bytes_by_direction', d.get('edges'))
        actual=int(q.loc[r,'body_native_bytes']); layer=sum(edges.values()); rpc=ipfs=0
        roles={'CS'}; aux={'TA'}; ct=st=at=np.nan
        if s=='FLBL2-Baseline':
            rpc=int(d['row']['rpc_http_bytes']);ipfs=int(d['row']['ipfs_http_bytes'])
            assert layer==d['row']['fl_http_bytes']
            assert sum(x['req']+x['res'] for x in d['http'] if x['method'].startswith('rpc:'))==rpc
            assert sum(x['req']+x['res'] for x in d['http'] if x['method'].startswith('ipfs:'))==ipfs
            aux={'MO','BOARD','VERIFIER'}
            ct=np.mean([x['training_time'] for x in d['clients']]);st=d['row']['aggregate_s']
        elif s=='Cui-05F':
            aux={'CO','RA'}
            ct=mean_stages(d['client_train'],['train_s','crypto_s'])+mean_stages(d['client_verify'],['verify_s'])
            st=d['cs_aggregate_compute_s']
        elif s=='Dual-VFL':
            roles={'S0','S1'};aux=set()
            ct=mean_stages(d['client_train'],['train_s','mask_encrypt_s','check_s'])+mean_stages(d['client_verify'],['verify_update_s'])
            st=sum(x['aggregate_compute_s']+x['upload_verify_decode_actor_s'] for x in d['servers'].values())
        elif s=='Shen':
            aux={'EDGE','TTP'}
            ct=mean_stages(d['client_stage_times'],['train_s','crypto_s','verify_s'])+mean_stages(d['client_precompute'],['precompute_s'])
            st=d['phases']['cs_aggregate_s'];at=sum(d['edge_stage_times'].values())
        else:
            keys=['train_s'] if s=='FedAvg' else ['train_s','crypto_s','verify_s']+(['partial_s'] if s=='PriVeriFL-B-TD' else [])
            ct=mean_stages(d['client_stage_times'],keys);st=d['phases']['aggregate_s']
        assert layer+rpc+ipfs==actual,(s,k,r,layer,rpc,ipfs,actual)
        cb=group(edges,{'CLIENT'});sb=group(edges,roles);ab=group(edges,aux)
        assert cb+sb+ab==2*layer
        allrows.append(dict(scheme=s,kind=k,round=r,archive=rec['archive'],system_body_bytes=actual,application_edge_bytes=layer,unattributed_rpc_bytes=rpc,unattributed_ipfs_bytes=ipfs,client_mean_txrx_bytes=cb/5,server_txrx_bytes=sb,aux_txrx_bytes=ab if s!='FLBL2-Baseline' else np.nan,client_recorded_s=ct,server_recorded_s=st,aux_recorded_s=at))
for _,v in ps.iterrows():
    s='VRAC-FL (Pack-51)' if v.slots==51 else 'VRAC-FL (Pack-1)'; k=v.split
    rec=dict(scheme=s,kind=k,archive=v.archive,container=v.archive,sha256=v.archive_sha256)
    z=read_archive(rec); q=pr[pr.case==v.case].set_index('round')
    for r in range(1,51):
        d=json.loads(z.read(f'detail_{r}.json')); e=d['bytes_by_direction']
        layer=sum(e.values());assert layer==q.loc[r,'http_bytes']
        cb,sb,ab=group(e,{'CLIENT'}),group(e,{'CS'}),group(e,{'KGC'})
        assert cb+sb+ab==2*layer
        assert cb==q.loc[r,'clients_tx_bytes']+q.loc[r,'clients_rx_bytes']
        assert sb==q.loc[r,'cs_tx_bytes']+q.loc[r,'cs_rx_bytes']
        assert ab==q.loc[r,'authority_tx_bytes']+q.loc[r,'authority_rx_bytes']
        ct=mean_stages(d['client_stage_times'],['train_s','client_crypto_s'])+mean_stages(d['pdec_requests'],['client_pdec_compute_s'])
        st=sum(d['recovery_profile'][key] for key in ['combine_blocks_s','commitment_check_s','lagrange_and_inverse_s','model_update_s','selection_s','unpack_s','verify_and_filter_s'])
        # KGC controller-observed phase wall times, not isolated compute; label explicitly.
        at=sum(float(q.loc[r,key]) for key in ['kgc_round_init_s','kgc_compensation_authorization_s','kgc_final_check_s'])
        allrows.append(dict(scheme=s,kind=k,round=r,archive=v.archive,system_body_bytes=layer,application_edge_bytes=layer,unattributed_rpc_bytes=0,unattributed_ipfs_bytes=0,client_mean_txrx_bytes=cb/5,server_txrx_bytes=sb,aux_txrx_bytes=ab,client_recorded_s=ct,server_recorded_s=st,aux_recorded_s=at))
out=pd.DataFrame(allrows); assert len(out)==900
out.to_csv(O/'role_rounds.csv',index=False);pd.DataFrame(checks).to_csv(O/'role_archive_checks.csv',index=False)
print('Verified archives:',len(checks),'rounds:',len(out))
print(out.groupby(['scheme','kind'])[['system_body_bytes','client_mean_txrx_bytes','server_txrx_bytes','aux_txrx_bytes','client_recorded_s','server_recorded_s','aux_recorded_s']].mean().round(3).to_string())
