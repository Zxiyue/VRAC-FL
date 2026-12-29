"""Read-only offline check of FedAvg supplemental archives against frozen v8 CSVs.
Usage: python verify_mnist_fedavg.py INPUT_DIR FROZEN_DATA_DIR OUTPUT_DIR
No archived code is executed. Reference VRAC archives are checked via authenticated-by-hash excerpts and frozen recorded data, not rerun.
"""
from pathlib import Path
import zipfile,json,hashlib,struct,math,sys,io
import pandas as pd
import numpy as np
inp,data,out=map(Path,sys.argv[1:4]);out.mkdir(parents=True,exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
def manifest(b):
    d={}
    for line in b.decode().splitlines():
        h,n=line.split('  ',1);n=n.removeprefix('./');assert n not in d
        d[n]=h
    return d
def j(z,n):return json.loads(z.read(n))
def csv(z,n):return pd.read_csv(io.BytesIO(z.read(n)))
def mh(v):
    assert all(math.isfinite(float(x)) for x in v)
    return sha(b'VRAC-MODEL-f64\x00'+struct.pack('>Q',len(v))+struct.pack('>'+str(len(v))+'d',*v))
def full_manifest(z):
    m=manifest(z.read('SHA256SUMS'))
    assert len(z.namelist())==len(set(z.namelist()))
    assert set(m)==set(z.namelist())-{'SHA256SUMS'}
    assert all(sha(z.read(k))==h for k,h in m.items())
    return len(m)
def overlay(z):
    m=manifest(z.read('overlay_source/SHA256SUMS')); present=[n for n in m if 'overlay_source/'+n in z.namelist()]
    assert all(sha(z.read('overlay_source/'+n))==m[n] for n in present)
    return len(present)
def close(a,b):return math.isclose(float(a),float(b),rel_tol=1e-12,abs_tol=1e-10)
vs=pd.read_csv(data/'v39_summary.csv');vr=pd.read_csv(data/'v39_rounds.csv')
suite_path=next(inp.glob('*SUITE*.zip')); provenance={'suite_archive':suite_path.name,'suite_sha256':sha(suite_path.read_bytes()),'formal_cases':[]}
with zipfile.ZipFile(suite_path) as s:
    provenance['suite_manifest_entries']=full_manifest(s)
    provenance['suite_overlay_source_present_verified']=overlay(s)
    summary=j(s,'summary.json'); results=j(s,'results.json'); assert summary['cases']==results and summary['pass_count']==4 and summary['formal_pass_count']==2 and summary['fail_count']==0
    formal=csv(s,'formal_summary.csv'); cases=[r for r in results if r['phase']=='formal'];assert len(cases)==2
    assert set(formal.model)=={'medium','large'}
    for r in results:
        assert j(s,r['id']+'_status.json')['status']==r['status']=='PASS'
    provenance['pilot_reported_pass']=2;provenance['pilot_reported_rounds']=4;provenance['pilot_original_archives_provided']=False
    suite_overlay={k:sha(s.read(k)) for k in s.namelist() if k.startswith('overlay_source/')}
allrows=[];summ=[]
for case in cases:
    model=case['model'];path=next(inp.glob('*'+case['id']+'*.zip'))
    digest=sha(path.read_bytes());assert digest==case['archive_sha256']
    with zipfile.ZipFile(path) as z:
      n_manifest=full_manifest(z);n_overlay=overlay(z)
      assert all(sha(z.read(k))==h for k,h in suite_overlay.items())
      cfg=j(z,'config.json');env=j(z,'environment.json');setup=j(z,'setup.json');status=j(z,'status.json');result=j(z,'result.json')
      refcfg=j(z,'vrac_reference/config.json')['config'];refenv=j(z,'vrac_reference/environment.json');refsetup=j(z,'vrac_reference/setup.json');receipt=j(z,'vrac_reference/receipt.json');audit=j(z,'vrac_reference/audit.json')
      assert status['status']=='PASS' and result==case['metrics'] and status['id']==case['id']
      target=vs[(vs.dataset=='mnist')&(vs.model==model)&(vs.split=='iid')&(vs.samples==60000)].iloc[0]
      ref=vr[vr.case==target.case].sort_values('round')
      assert len(ref)==50
      assert cfg['initial_reference']==receipt['archive']==target.archive and cfg['initial_reference_sha256']==receipt['archive_sha256']==target.archive_sha256
      assert cfg['scheme']=='FedAvg' and cfg['phase']=='formal' and cfg['samples']==60000 and cfg['test_samples']==10000 and cfg['seed_rule']=='reference_v5'
      for k,x in {'clients':5,'rounds':50,'seed':2026,'epochs':1,'batch':32,'lr':.15,'kind':'iid','dataset':'mnist','model':model}.items():
          assert cfg[k]==refcfg[k]==x,(k,cfg[k],refcfg[k])
      dim=int(target.dimension);assert cfg['dimension']==setup['dimension']==refsetup['vrac_packing']['dimension']==dim
      assert env['raw_sha256']==refenv['raw_sha256'] and env['torch']==refenv['torch'] and env['torchvision']==refenv['torchvision'] and env['gpu']==refenv['gpu']=='NVIDIA GeForce RTX 3090'
      assert len(env['cpu_affinity'])==refenv['cpus']==12
      assert sha(z.read('base_SHA256SUMS.txt'))==env['base_manifest_sha256']==j(z,'source_pin.json')['base_manifest_sha256']
      refmanifest=manifest(z.read('vrac_reference/SHA256SUMS'))
      assert len(refmanifest)==receipt['manifest_entries'] and sha(z.read('vrac_reference/SHA256SUMS'))==receipt['source_manifest_sha256']
      for n in ['model_0.json','partition.json','config.json','environment.json','setup.json','audit.json','rounds.csv']:
          readname=n if n in ('model_0.json','partition.json') else 'vrac_reference/'+n
          assert sha(z.read(readname))==refmanifest[n],n
      assert sha(z.read('partition.json'))==setup['partition_sha256']==refsetup['partition_sha256']==target.partition_sha256
      part=j(z,'partition.json'); assert sorted(part)==['1','2','3','4','5'] and all(len(x)==12000 for x in part.values()) and sorted(v for x in part.values() for v in x)==list(range(60000))
      initial=j(z,'model_0.json');assert len(initial)==dim and mh(initial)==setup['initial']==refsetup['initial']==target.initial_model_hash
      assert audit['accepted'] and audit['finalized_rounds']==50 and audit['fault_records']==0
      rr=csv(z,'vrac_reference/rounds.csv')
      fr=csv(z,'rounds.csv')
      assert list(rr['round'])==list(fr['round'])==list(range(1,51))
      for k in ('model_sha256','accuracy_pct','loss','wall_clock_s','http_bytes'):
          if k=='model_sha256':assert rr[k].tolist()==ref[k].tolist()
          else: assert np.allclose(rr[k],ref[k],rtol=1e-12,atol=1e-12),k
      for _,r in fr.iterrows():
          i=int(r['round']);m=j(z,f'model_{i}.json');dt=j(z,f'detail_{i}.json')
          assert len(m)==dim and mh(m)==r.model_sha256==dt['hash']
          assert r.uploads==dt['uploads']==5 and dt['verified_clients']==0
          assert len(dt['client_stage_times'])==5 and r.wall_clock_s>0 and close(r.wall_clock_s,dt['wall_clock_s'])
          assert int(r.http_bytes)==dt['http_bytes']==sum(dt['bytes_by_direction'].values())==r.cs_tx_bytes+r.clients_tx_bytes+r.authority_tx_bytes==r.cs_rx_bytes+r.clients_rx_bytes+r.authority_rx_bytes
          assert close(r.http_MiB,float(r.http_bytes)/2**20)
          assert 0<=r.accuracy_pct<=100 and math.isfinite(r.loss)
          assert close(r.vrac_accuracy_pct,rr.iloc[i-1].accuracy_pct) and close(r.vrac_loss,rr.iloc[i-1].loss) and close(r.accuracy_gap_pp,r.accuracy_pct-r.vrac_accuracy_pct)
      checks={'final_accuracy_pct':fr.accuracy_pct.iloc[-1],'vrac_final_accuracy_pct':rr.accuracy_pct.iloc[-1],
              'final_gap_pp':fr.accuracy_gap_pp.iloc[-1],'final_loss':fr.loss.iloc[-1],
              'mean_round_wall_s':fr.wall_clock_s.mean(),'mean_http_MiB':fr.http_MiB.mean(),'total_http_bytes':fr.http_bytes.sum(),
              'last15_accuracy_pct':fr.accuracy_pct.tail(15).mean(),'last15_accuracy_sd':fr.accuracy_pct.tail(15).std(ddof=1),'vrac_last15_accuracy_pct':rr.accuracy_pct.tail(15).mean()}
      for k,v in checks.items():assert close(v,result[k]) and close(v,formal.loc[formal.model==model,k].iloc[0]),k
      allrows.append(fr.assign(archive=path.name,archive_sha256=digest))
      summ.append(dict(model=model,dimension=dim,rounds=50,**checks,vrac_final_loss=rr.loss.iloc[-1],vrac_mean_wall_s=ref.wall_clock_s.mean(),vrac_mean_http_MiB=ref.http_MiB.mean(),sd_round_wall_s=fr.wall_clock_s.std(ddof=1),sd_http_MiB=fr.http_MiB.std(ddof=1),mean_gap_pp=fr.accuracy_gap_pp.mean(),mean_abs_gap_pp=fr.accuracy_gap_pp.abs().mean(),max_abs_gap_pp=fr.accuracy_gap_pp.abs().max(),archive=path.name,archive_sha256=digest,status='PASS'))
      provenance['formal_cases'].append(dict(model=model,archive=path.name,archive_sha256=digest,manifest_entries=n_manifest,overlay_source_present_verified=n_overlay,model_hashes_verified=51,rounds_verified=50,reference_archive=receipt['archive'],reference_archive_sha256=receipt['archive_sha256'],reference_excerpt_manifest_verified=True,reference_original_archive_reopened=False,initial_hash=setup['initial'],partition_sha256=setup['partition_sha256'],matched_reference_rounds=50,raw_data_sha256_match=True,gpu=env['gpu'],torch=env['torch'],status='PASS'))
pd.concat(allrows,ignore_index=True).to_csv(out/'mnist_fedavg_supplement_rounds.csv',index=False)
pd.DataFrame(summ).to_csv(out/'mnist_fedavg_supplement_summary.csv',index=False)
(out/'mnist_fedavg_supplement_verification.json').write_text(json.dumps(provenance,indent=2,ensure_ascii=False))
print(pd.DataFrame(summ).to_string(index=False))
print('PASS: 100 formal rounds; 102 model hashes; reference excerpts matched v8; pilot status only')
