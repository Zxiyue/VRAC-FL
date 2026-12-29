"""Verify the v39 follow-up archive set and reproduce result tables and figures.
Usage: python validate_and_plot.py --archives ../upload --out ./reproduced
Dependencies: pandas numpy matplotlib cryptography.
"""
import argparse, csv, io, json, math, struct, hashlib, zipfile
from collections import Counter
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec

def sha(b):return hashlib.sha256(b).hexdigest()
def mhash(v):
    assert all(math.isfinite(x) for x in v)
    return sha(b'VRAC-MODEL-f64\0'+struct.pack('>Q',len(v))+struct.pack('>'+str(len(v))+'d',*v))
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def dh(d,x):return sha(d.encode()+b'\0'+canon(x))
def j(z,n):return json.loads(z.read(n))
def df(z,n):return pd.read_csv(io.BytesIO(z.read(n)))
def manifest(z):
    items=dict((x.split(None,1)[1].strip(),x.split(None,1)[0]) for x in z.read('SHA256SUMS').decode().splitlines() if x.strip())
    assert set(items)==set(z.namelist())-{'SHA256SUMS'}
    assert all(sha(z.read(n))==h for n,h in items.items())
    return len(items)
def check_records(records,pem,models):
    pub=serialization.load_pem_public_key(pem.encode())
    root=None;last=0;faults=0;model=None
    for i,rec in enumerate(records):
        b=rec['body'];pub.verify(bytes.fromhex(rec['signature']),canon(b),ec.ECDSA(hashes.SHA256()))
        if i==0:
            assert b['type']=='InitTx' and b['modelHash0']==mhash(models[0])
            root=b['auditRoot0']; model=b['modelHash0']
            assert root==dh('VRAC-GENESIS-v1',[b['sysParaHash'],b['Uroot'],model])
        elif b['type']=='FinalTx':
            last+=1;assert b['r']==last and b['prevAuditRoot']==root and b['modelHashR']==model
            model=mhash(models[last]);assert model==b['modelHashNext']
            root=dh('VRAC-AUDIT-CHAIN-v1',[root,last,b['alpha'],b['rootUp'],b['modelHashR'],model])
            assert root==b['auditRoot']
        elif b['type']=='FaultTx':
            faults+=1;assert b['r']==last+1 and b['prevAuditRoot']==root
        else:raise AssertionError(b)
    assert set(models)==set(range(last+1))
    return last,faults
def model_files(z,n):return {i:j(z,f'model_{i}.json') for i in range(n+1)}
def run(root,out):
    out.mkdir(parents=True,exist_ok=True)
    def find(name):
        a=list(root.rglob(name));assert a,name
        assert len({sha(p.read_bytes()) for p in a})==1
        return a[0]
    suite=find('v39followup_20261223T105050Z_ba2cdf86_SUITE.zip')
    with zipfile.ZipFile(suite) as z:
        manifest(z);summ=j(z,'summary.json');assert summ['pass_count']==16 and summ['fail_count']==summ['not_run']==0
        entries=summ['cases']; overlay={n:sha(z.read(n)) for n in z.namelist() if n.startswith('overlay_source/')}
        assert len({x['id'] for x in entries})==16
        assert j(z,'results.json')==entries
        statuses={x['id']:j(z,x['id']+'_status.json') for x in entries}
    dr=[];ds=[];ad=[];asum=[];fs=[];fr=[];bd=[];hash_tracks={};checks=[];stage_rows=[]
    for entry in entries:
        case=entry['id'];p=find(Path(entry['archive']).name);assert sha(p.read_bytes())==entry['archive_sha256']
        with zipfile.ZipFile(p) as z:
            count=manifest(z);status=j(z,'status.json');cfg=j(z,'config.json');result=j(z,'result.json')
            assert status==statuses[case] and status['status']==result['status']=='PASS'
            assert all(sha(z.read(n))==h for n,h in overlay.items())
            pin=j(z,'source_pin.json');assert sha(z.read('base_SHA256SUMS.txt'))==pin['base_manifest_sha256']
            checks.append(dict(case=case,archive=p.name,sha256=entry['archive_sha256'],manifest_members=count,status='PASS',elapsed_s=status['elapsed_s']))
            if case.startswith('D'):
                n=result['successful_rounds'];r=df(z,'rounds.csv');assert len(r)==n and list(r['round'])==list(range(1,n+1)) and (r.status=='SUCCESS').all()
                models=model_files(z,n);rec=j(z,'records.json');setup=j(z,'setup.json');assert mhash(models[0])==setup['initial']
                last,faults=check_records(rec,setup['kgc_pub'],models);assert last==n and faults==int(result['actual_fault_record'])
                assert len(j(z,'receipts.json'))==len(rec)
                audit=j(z,'audit_results.json')['final_head'];assert audit['audit']['accepted'] and audit['chain_audit']['accepted'] and audit['chain_audit']['events_matched']==len(rec)
                assert audit['audit']['finalized_rounds']==n and audit['audit']['fault_records']==faults
                assert sha(z.read('partition.json'))==setup['partition_sha256']
                assert sorted(x for v in j(z,'partition.json').values() for x in v)==list(range(60000))
                assert len(models[0])==6794 and setup['blocks']==134
                history=[mhash(models[i]) for i in range(n+1)];assert history[1:]==r.model_sha256.tolist()
                hash_tracks[case[:3]]=history
                for i,row in r.iterrows():
                    rid=i+1;q=j(z,f'round_{rid}.json');re=q['result'];u=q['upload_ids'];s=q['share_ids'];assert len(u)==row.uploads and len(s)==row.shares
                    assert re['status']=='SUCCESS' and re['accepted_uploads']==len(u) and re['accepted_shares']==len(s)
                    assert re['recovery_profile']['selected']==s[:3] and re['recovery_profile']['blocks']==134
                    assert re['pdec_schedule']=='parallel' and len(re['pdec_requests'])==len(s)
                    assert sum(re['bytes_by_direction'].values())==row.http_bytes
                    assert mhash([float(w)+float(v)/(cfg['crypto']['scale']*len(u)) for w,v in zip(models[i],re['aggregate'])])==history[rid]
                    if bool(row.checked):assert str(row.exact)=='True' and row.max_abs_integer_error==row.unequal_coordinates==0
                    assert bool(row.checked)==(rid in {1,n})
                    stage_rows.append(dict(case=case,round=rid,**re['stages']))
                r.insert(0,'case',case);dr.append(r)
                ds.append(dict(case=case,kind=cfg['kind'],uploads=cfg['uploads'],shares=cfg['shares'],successful_rounds=n,oracle_checked=int(r.checked.sum()),max_checked_integer_error=r.max_abs_integer_error.max(),final_accuracy_pct=r.accuracy_pct.iloc[-1],mean_online_s=r.online_wall_s.mean(),sd_online_s=r.online_wall_s.std(),mean_http_MiB=r.http_MiB.mean(),sd_http_MiB=r.http_MiB.std(),mean_audit_s=r.audit_wall_s.mean(),fault_records=faults))
                if cfg['boundary']:
                    b=j(z,'boundary.json');assert b['model_before']==b['model_after']==history[-1] and b['result']['status']=='ABORTED' and b['result']['reason']=='THRESHOLD_UNREACHED'
                    assert b['result']['pdec_requests'] and all(x['status']=='OK' for x in b['result']['pdec_requests'].values())
                    assert rec[-1]['body']['reason']=='THRESHOLD_UNREACHED' and j(z,'receipts.json')[-1]['action']=='fault'
                    bd.append(dict(case=case,uploads=len(b['upload_ids']),shares=len(b['share_ids']),outcome='THRESHOLD_UNREACHED',model_unchanged=True,fault_records=faults,attempt_s=b['attempt_wall_s']))
                if cfg['disconnect']:
                    b=j(z,'physical_disconnect.json');assert b['model_unchanged'] and b['outcome']=='EXCEPTION' and b['last_round']==n and faults==0
                    bd.append(dict(case=case,uploads=None,shares=None,outcome='CONNECTION_REFUSED',model_unchanged=True,fault_records=faults,attempt_s=None))
            elif case.startswith('A'):
                rec=j(z,'records.json');models={int(k):v for k,v in j(z,'models.json').items()};pub=j(z,'kgc_public.json')['kgc_pub']
                n,faults=check_records(rec,pub,models)
                ref=find(cfg['archive']);assert sha(ref.read_bytes())==cfg['archive_sha256']
                with zipfile.ZipFile(ref) as sz:
                    assert rec==j(sz,'records.json') and pub==j(sz,'setup.json')['kgc_pub'] and models==model_files(sz,n)
                    assert j(z,'original_receipts.json')==j(sz,'receipts.json')
                a=df(z,'audit_cases.csv');assert len(a)==result['tests']==result['passed'] and a.pass_test.all() and (a.expected==a.observed).all() and result['infra_errors']==0
                counts=a.observed.value_counts();ad.append(a.assign(case=case))
                asum.append(dict(case=case,tests=len(a),accept=int(counts.get('ACCEPT',0)),reject_signed=int(counts.get('REJECT_SIGNED',0)),reject_chain=int(counts.get('REJECT_CHAIN',0)),correct=int(a.pass_test.sum()),clean_records=len(rec),faults=faults))
            else:
                n=50;r=df(z,'rounds.csv');assert len(r)==n and list(r['round'])==list(range(1,n+1)) and (r.uploads==5).all()
                models=model_files(z,n);setup=j(z,'setup.json');assert sha(z.read('partition.json'))==setup['partition_sha256']
                ref=find(cfg['source_archive']);assert sha(ref.read_bytes())==cfg['source_archive_sha256']
                with zipfile.ZipFile(ref) as sz:
                    v=df(sz,'rounds.csv');vm=model_files(sz,n);vs=j(sz,'setup.json')
                    assert check_records(j(sz,'records.json'),vs['kgc_pub'],vm)==(50,0)
                    assert j(z,'partition.json')==j(sz,'partition.json') and models[0]==vm[0] and mhash(models[0])==setup['initial']
                    # Historical server_check fingerprints MNIST/raw even when actual training is CIFAR-10.
                    # Do not assert CIFAR file hash parity; retain the explicit caveat in the report.
                    e1,e2=j(z,'environment.json'),j(sz,'environment.json')
                    assert all(e1[k]==e2[k] for k in ('torch','torchvision','gpu','device'))
                    assert j(sz,'config.json')['config']['dataset']=='cifar10'
                    assert len(models[0])==8786 and len(j(z,'partition.json'))==5
                    checks[-1]['reference_cifar_raw_fingerprint_match']=e1['raw_sha256']==e2['raw_sha256']
                for i,row in r.iterrows():
                    k=i+1;assert mhash(models[k])==row.model_sha256 and mhash(vm[k])==v.iloc[i].model_sha256
                    assert np.isclose(np.max(np.abs(np.array(models[k])-np.array(vm[k]))),row.model_max_abs_difference)
                    assert np.isclose(row.vrac_accuracy_pct,v.iloc[i].accuracy_pct) and np.isclose(row.vrac_loss,v.iloc[i].loss)
                    assert np.isclose(row.accuracy_gap_pp,row.accuracy_pct-v.iloc[i].accuracy_pct)
                    assert row.cs_tx_bytes+row.clients_tx_bytes+row.authority_tx_bytes==row.http_bytes
                for scheme,data in [('FedAvg',r),('VRAC-FL',v)]:
                    fs.append(dict(case=case,kind=cfg['kind'],scheme=scheme,rounds=n,final_accuracy_pct=data.accuracy_pct.iloc[-1],last15_accuracy_pct=data.accuracy_pct.iloc[-15:].mean(),best_accuracy_pct=data.accuracy_pct.max(),mean_online_s=data.wall_clock_s.mean(),sd_online_s=data.wall_clock_s.std(),mean_http_MiB=data.http_MiB.mean(),sd_http_MiB=data.http_MiB.std()))
                    fr.append(data[['round','accuracy_pct','loss','wall_clock_s','http_MiB','model_sha256']].assign(kind=cfg['kind'],scheme=scheme))
    assert hash_tracks['D01']==hash_tracks['D04'] and hash_tracks['D05']==hash_tracks['D08']
    D=pd.DataFrame(ds);F=pd.DataFrame(fs);R=pd.concat(fr);A=pd.DataFrame(asum)
    for name,table in [('archive_verification',pd.DataFrame(checks)),('dropout_summary',D),('dropout_rounds',pd.concat(dr)),('dropout_stages',pd.DataFrame(stage_rows)),('dropout_boundaries',pd.DataFrame(bd)),('audit_summary',A),('audit_cases',pd.concat(ad)),('fedavg_comparison',F),('fedavg_rounds',R)]:
        table.to_csv(out/(name+'.csv'),index=False)
    plt.rcParams.update({'font.size':10,'axes.spines.top':False,'axes.spines.right':False,'axes.grid':True,'grid.alpha':.2,'pdf.fonttype':42,'savefig.dpi':300})
    c=['#2369a5','#de8737']; x=np.arange(4); w=.34;names=['U5/S5','U4/S4','U3/S3','U5/S3']
    with PdfPages(out/'VRAC_v39_followup_figures.pdf') as pdf:
        fig,axs=plt.subplots(2,2,figsize=(10.5,7.5),layout='constrained')
        for ax,key,sd,title,yl in [(axs[0,0],'mean_online_s','sd_online_s','(a) Online time','Time (s/round)'),(axs[0,1],'mean_http_MiB','sd_http_MiB','(b) Communication','HTTP payload (MiB/round)'),(axs[1,0],'final_accuracy_pct',None,'(c) Round-10 accuracy','Test accuracy (%)')]:
            for i,k in enumerate(['iid','noniid']):
                data=D[(D.kind==k)&(D.successful_rounds==10)];bars=ax.bar(x+(i-.5)*w,data[key],w,yerr=data[sd] if sd else None,capsize=3,color=c[i],label=['IID','Non-IID'][i],zorder=3)
                if sd is None:ax.bar_label(bars,fmt='%.2f',fontsize=8,padding=3)
            ax.set_xticks(x,names);ax.set(title=title,ylabel=yl);ax.set_ylim(0,100 if sd is None else ax.get_ylim()[1]*1.15);
            if sd is None:
                ax.set_ylim(0,118);ax.legend(frameon=False,loc='upper center',ncol=2)
            else:ax.legend(frameon=False,loc='upper left')
        ax=axs[1,1];bottom=np.zeros(3)
        for key,color,label in [('accept','#429b74','Valid input accepted'),('reject_signed','#386ca6','Signed evidence rejected'),('reject_chain','#d68e40','Chain evidence rejected')]:
            ys=A[key].to_numpy();bars=ax.bar(np.arange(3),ys,bottom=bottom,color=color,label=label,zorder=3);ax.bar_label(bars,label_type='center',color='white');bottom+=ys
        ax.set_xticks(np.arange(3),['IID','Non-IID','Fault']);ax.set(title='(d) Audit verdicts',ylabel='Test cases',ylim=(0,26));ax.legend(frameon=False,fontsize=8,loc='upper left')
        pdf.savefig(fig,bbox_inches='tight');fig.savefig(out/'followup_dropout_audit.png',bbox_inches='tight');plt.close(fig)
        fig,axs=plt.subplots(2,2,figsize=(10.5,7.5),layout='constrained')
        for i,k in enumerate(['iid','noniid']):
            ax=axs[0,i]
            for qi,scheme in enumerate(['FedAvg','VRAC-FL']):
                v=R[(R.kind==k)&(R.scheme==scheme)];ax.plot(v['round'],v.accuracy_pct,label=scheme,color=c[qi],lw=1.5)
            ax.set(xlabel='Communication round',ylabel='Test accuracy (%)',title=f'({chr(97+i)}) '+['IID','Non-IID'][i],xlim=(1,50));ax.legend(frameon=False,loc='lower right')
        for i,(key,title,yl) in enumerate([('mean_online_s','(c) Online time','Time (s/round)'),('mean_http_MiB','(d) Communication','HTTP payload (MiB/round)')]):
            ax=axs[1,i]
            for q,scheme in enumerate(['FedAvg','VRAC-FL']):
                sub=F[F.scheme==scheme];bars=ax.bar(np.arange(2)+(q-.5)*w,sub[key],w,yerr=sub[key.replace('mean','sd')],capsize=3,color=c[q],label=scheme,zorder=3);ax.bar_label(bars,fmt='%.2f',padding=5,fontsize=9)
            ax.set_xticks(np.arange(2),['IID','Non-IID']);ax.set(title=title,ylabel=yl,ylim=(0,ax.get_ylim()[1]*1.2));ax.legend(frameon=False,loc='upper left')
        pdf.savefig(fig,bbox_inches='tight');fig.savefig(out/'followup_cifar_fedavg.png',bbox_inches='tight');plt.close(fig)
    print('Verified',len(entries),'cases;',sum(A.tests),'audit verdicts; D01/D04 and D05/D08 all 11 model hashes match.')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--archives',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();run(a.archives,a.out)
