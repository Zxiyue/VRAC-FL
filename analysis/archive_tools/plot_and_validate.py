#!/usr/bin/env python3
"""Reproduce v39 results from original train archives. No values inferred from charts.
Usage: python plot_and_validate.py --archives /path/to/archives --out ./results
The archive directory is searched recursively for v39[_ext]_train ZIPs.
Dependencies: numpy pandas matplotlib cryptography.
"""
import argparse, csv, hashlib, io, json, math, struct, zipfile
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.ticker import ScalarFormatter
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec

MiB=2**20
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(obj): return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def domain_hash(domain,obj): return sha(domain.encode()+b'\x00'+canon(obj))
def mhash(model):
    assert all(math.isfinite(x) for x in model)
    return sha(b'VRAC-MODEL-f64\x00'+struct.pack('>Q',len(model))+struct.pack('>'+str(len(model))+'d',*model))
def load_archive(p):
    with zipfile.ZipFile(p) as z:
        j=lambda name:json.loads(z.read(name)); names=set(z.namelist())
        c=j('config.json')['config']; st=j('status.json'); setup=j('setup.json'); a=j('audit.json'); async_a=j('async_audit.json'); rec=j('records.json'); receipts=j('receipts.json'); part=j('partition.json')
        df=pd.read_csv(io.BytesIO(z.read('rounds.csv')))
        k=setup['vrac_packing']; n=c['rounds']; d=k['dimension']; assert list(df['round'])==list(range(1,n+1))
        assert st['status']=='PASS' and st['exception'] is None and a['accepted'] and not a['errors'] and a['finalized_rounds']==n and a['fault_records']==0
        chain=async_a['final_head']['chain_audit']; assert chain['accepted'] and chain['events_matched']==n+1 and chain['last_final_round']==n
        manifest={line.split(None,1)[1].strip():line.split(None,1)[0] for line in z.read('SHA256SUMS').decode().splitlines() if line.strip()}
        for name,h in manifest.items(): assert sha(z.read(name))==h,(p,name)
        src=j('source.json')
        assert all('source/'+name in names and sha(z.read('source/'+name))==h for name,h in src.items())
        assert len(rec)==len(receipts)==n+1
        assert len(part)==c['clients']; inds=[x for v in part.values() for x in v]; assert len(set(inds))==len(inds)
        expected_samples=c.get('samples',0) or (60000 if c['dataset']=='mnist' else 50000)
        assert len(inds)==expected_samples and min(inds)>=0 and max(inds)<(60000 if c['dataset']=='mnist' else 50000)
        pub=serialization.load_pem_public_key(setup['kgc_pub'].encode())
        for r in rec: pub.verify(bytes.fromhex(r['signature']),canon(r['body']),ec.ECDSA(hashes.SHA256()))
        prev=rec[0]['body']; model_hashes=[]
        for i in range(n+1):
            mod=j(f'model_{i}.json'); assert len(mod)==d; mh=mhash(mod); model_hashes.append(mh)
            body=rec[i]['body']
            if i==0:
                assert body['type']=='InitTx' and mh==body['modelHash0']==setup['initial']
                assert body['auditRoot0']==domain_hash('VRAC-GENESIS-v1',[body['sysParaHash'],body['Uroot'],mh])
            else:
                assert body['type']=='FinalTx' and body['r']==i and body['modelHashNext']==mh==df.iloc[i-1]['model_sha256'] and body['modelHashR']==model_hashes[-2]
                root=prev['auditRoot0'] if i==1 else prev['auditRoot']
                assert body['prevAuditRoot']==root
                assert body['auditRoot']==domain_hash('VRAC-AUDIT-CHAIN-v1',[root,i,body['alpha'],body['rootUp'],body['modelHashR'],mh])
            prev=body
        for i in range(n):
            rr=df.iloc[i]; detail=j(f'detail_{i+1}.json'); rrn=i+1; rp=detail['recovery_profile']; assert rr.uploads==rr.shares==c['clients'] and rr.events==rrn+1
            assert rr.cache_hits==(0 if i==0 else c['clients'])
            assert rp['selected']==list(range(1,c['threshold']+1)) and rp['blocks']==k['ciphertexts_per_vector']
            assert len(detail['pdec_requests'])==c['clients'] and all(v['status']=='OK' for v in detail['pdec_requests'].values())
            assert sum(detail['bytes_by_direction'].values())==rr.http_bytes
            assert rr.cs_tx_bytes+rr.clients_tx_bytes+rr.authority_tx_bytes==rr.http_bytes
            assert rr.cs_rx_bytes+rr.clients_rx_bytes+rr.authority_rx_bytes==rr.http_bytes
            assert np.isclose(rr.http_MiB,rr.http_bytes/MiB)
            assert detail['audit']['accepted'] and detail['chain_audit']['accepted'] and detail['audit']['finalized_rounds']==rrn
            assert detail['chain_audit']['last_final_round']==rrn
            assert detail['pdec_schedule']=='parallel'
            for key,val in detail['stages'].items(): df.loc[i,key]=val
            for key,val in rp.items():
                if isinstance(val,(int,float,bool)): df.loc[i,'recovery_'+key]=val
            for key,val in detail['bytes_by_direction'].items(): df.loc[i,'bytes_'+key]=val
            df.loc[i,'audit_completion_delay_s']=async_a['rounds'][i]['completion_delay_s']
            df.loc[i,'audit_queue_s']=async_a['rounds'][i]['queue_s']
            df.loc[i,'gas_used']=int(receipts[rrn]['gas_used'])
            for role in ('cs','clients','authority'):
                df.loc[i,role+'_traffic_MiB']=(rr[role+'_tx_bytes']+rr[role+'_rx_bytes'])/MiB
        assert len(set(model_hashes))==len(model_hashes)
        dataset=c['dataset']; model=c.get('model','tiny'); kind=c['kind']; samples=c.get('samples',0); version='v39_ext' if p.name.startswith('v39ext_') else 'v39'
        ident=f'{dataset}_{model}_{kind}_{expected_samples}_pack{int(k["fields_per_cipher"])}'
        df.insert(0,'case',ident); df.insert(1,'version',version); df.insert(2,'archive',p.name)
        summary=dict(case=ident,version=version,archive=p.name,archive_sha256=sha(p.read_bytes()),dataset=dataset,model=model,split=kind,samples=expected_samples,clients=c['clients'],threshold=c['threshold'],seed=c['seed'],dimension=d,packed=k['enabled'],slots=k['fields_per_cipher'],blocks=k['ciphertexts_per_vector'],rounds=n,stage='formal' if n==50 else 'pilot',initial_model_hash=model_hashes[0],partition_sha256=setup['partition_sha256'],source_manifest_sha256=sha(z.read('source.json')),archive_manifest_entries=len(manifest),source_files_verified=len(src),signed_records_verified=len(rec),model_hashes_verified=len(model_hashes),all_rounds_accepted=True,final_accuracy_pct=df.accuracy_pct.iloc[-1],best_accuracy_pct=df.accuracy_pct.max(),best_accuracy_round=int(df.loc[df.accuracy_pct.idxmax(),'round']),last15_accuracy_pct=df.accuracy_pct.tail(15).mean() if n>=15 else np.nan,last15_accuracy_sd=df.accuracy_pct.tail(15).std(ddof=1) if n>=15 else np.nan,final_loss=df.loss.iloc[-1],first_round_s=df.wall_clock_s.iloc[0],first_round_MiB=df.http_MiB.iloc[0],mean_wall_s=df.wall_clock_s.mean(),sd_wall_s=df.wall_clock_s.std(ddof=1),steady_wall_s=df.wall_clock_s.iloc[1:].mean(),mean_http_MiB=df.http_MiB.mean(),sd_http_MiB=df.http_MiB.std(ddof=1),steady_http_MiB=df.http_MiB.iloc[1:].mean(),total_http_MiB=df.http_MiB.sum(),elapsed_s=st['elapsed_s'],setup_s=setup['setup_s'],training_elapsed_s=async_a['training_elapsed_s'],drain_s=async_a['audit_drain_s'],mean_audit_s=df.audit_wall_s.mean(),audit_first_s=df.audit_wall_s.iloc[0],audit_last_s=df.audit_wall_s.iloc[-1],max_audit_delay_s=df.audit_completion_delay_s.max(),mean_gas=df.gas_used.mean(),initial_gas=receipts[0]['gas_used'],deployment_gas=receipts[0]['deployment_gas_used'])
        for col in df.columns:
            if col.endswith('_traffic_MiB') or col.endswith('_s') and col.startswith(('kgc_','parallel_','upload_set_','recovery_','model_finalization_','controller_')): summary['mean_'+col]=df[col].mean()
        return summary,df,model_hashes,part

def build_plots(S,D,out):
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':11,'axes.spines.top':False,'axes.spines.right':False,'axes.grid':True,'grid.alpha':.18,'grid.linewidth':.6,'figure.dpi':150,'savefig.dpi':320,'axes.labelsize':11,'axes.titlesize':12,'legend.fontsize':9,'pdf.fonttype':42,'ps.fonttype':42})
    colors=['#2468A2','#E28B37','#318D79']; marks=['o','s','^']
    def get(ds,mod='tiny',split='iid',samples=None):
        if samples is None: samples=60000 if ds=='mnist' else 50000
        f=S[(S.dataset==ds)&(S.model==mod)&(S.split==split)&(S.samples==samples)]
        assert len(f)==1; return f.iloc[0]
    def series(s): return D[D.case==s.case].sort_values('round')
    figs=[]
    def finish(fig,name):
        fig.savefig(out/(name+'.png'),bbox_inches='tight',facecolor='white')
        figs.append((fig,name))
    def lines(ax,ss,labels,col,ylabel):
        for i,(s,label) in enumerate(zip(ss,labels)):
            r=series(s); ax.plot(r['round'],r[col],label=label,color=colors[i],lw=1.7,marker=marks[i],markersize=3,markevery=5)
        ax.set(xlabel='Communication round',ylabel=ylabel,xlim=(1,50)); ax.legend(frameon=False)
    # 1: distribution, full data
    ds=get('cifar10'); non=get('cifar10',split='noniid')
    f,axs=plt.subplots(1,2,figsize=(10,3.6),layout='constrained')
    lines(axs[0],[ds,non],['IID','Non-IID'],'accuracy_pct','Test accuracy (%)')
    lines(axs[1],[ds,non],['IID','Non-IID'],'loss','Test loss')
    axs[0].set_title('(a) Accuracy'); axs[1].set_title('(b) Loss')
    finish(f,'fig01_cifar10_distribution')
    # 2: volume
    sizes=[10000,25000,50000]; s=[get('cifar10',samples=x) for x in sizes]
    f,axs=plt.subplots(2,2,figsize=(10,7),layout='constrained')
    labels=['10K','25K','50K (full)']
    lines(axs[0,0],s,labels,'accuracy_pct','Test accuracy (%)'); axs[0,0].set_title('(a) Accuracy')
    lines(axs[0,1],s,labels,'loss','Test loss'); axs[0,1].set_title('(b) Loss')
    for ax,col,label,title in [(axs[1,0],'mean_wall_s','Online time (s/round)','(c) Online time'),(axs[1,1],'mean_http_MiB','HTTP body (MiB/round)','(d) Communication')]:
        vals=[x[col] for x in s]; bars=ax.bar(labels,vals,color=colors,width=.57); ax.bar_label(bars,fmt='%.2f' if col=='mean_wall_s' else '%.3f',padding=4,fontsize=10); ax.set(ylabel=label,ylim=(0,max(vals)*1.18)); ax.set_title(title)
    finish(f,'fig02_cifar10_data_volume')
    # 3 model performance
    f,axs=plt.subplots(2,2,figsize=(10,7),layout='constrained')
    for i,ds in enumerate(['mnist','cifar10']):
        ss=[get(ds,m) for m in ('tiny','medium','large')]
        labels=['TinyCNN','MediumCNN','LargeCNN']
        lines(axs[i,0],ss,labels,'accuracy_pct','Test accuracy (%)')
        lines(axs[i,1],ss,labels,'loss','Test loss')
        axs[i,0].set_title(f'({chr(97+2*i)}) {ds.upper()} accuracy'); axs[i,1].set_title(f'({chr(98+2*i)}) {ds.upper()} loss')
    finish(f,'fig03_model_performance')
    # 4 dimensions
    f,axs=plt.subplots(1,2,figsize=(10,3.8),layout='constrained')
    for ax,metric,err,label,title in [(axs[0],'mean_wall_s','sd_wall_s','Online time (s/round)','(a) Online time'),(axs[1],'mean_http_MiB','sd_http_MiB','HTTP body (MiB/round)','(b) Communication')]:
        for i,(ds,name) in enumerate([('mnist','MNIST'),('cifar10','CIFAR-10')]):
            ss=[get(ds,m) for m in ('tiny','medium','large')]
            ax.errorbar([r.dimension for r in ss],[r[metric] for r in ss],yerr=[r[err] for r in ss],color=colors[i],marker=marks[i],capsize=3,lw=1.7,ms=5,label=name)
        ax.set(xscale='log',yscale='log',xlabel='Number of trainable parameters',ylabel=label); ax.legend(frameon=False); ax.set_title(title)
        ax.set_xticks([1e4,1e5]); ax.set_xticklabels(['$10^4$','$10^5$'])
    finish(f,'fig04_model_dimension_scalability')
    # 5 stage time, traffic by entity (not additive across tx+rx)
    ss=[get(ds,m) for ds in ['mnist','cifar10'] for m in ['tiny','medium','large']]
    labels=['MNIST\nTiny','MNIST\nMedium','MNIST\nLarge','CIFAR-10\nTiny','CIFAR-10\nMedium','CIFAR-10\nLarge']; x=np.arange(len(ss))
    f,axs=plt.subplots(1,2,figsize=(12,4.5),layout='constrained')
    cols=['mean_parallel_client_training_upload_s','mean_recovery_rpc_wall_s']
    v=np.array([[s[a] for s in ss] for a in cols]); rest=np.array([s.mean_wall_s for s in ss])-v.sum(axis=0)
    assert (rest>=0).all()
    bottom=np.zeros(len(ss))
    for vals,name,color in zip([v[0],v[1],rest],['Parallel train & upload','Recovery RPC','Other online stages'],[colors[0],colors[1],'#8C9DA7']):
        axs[0].bar(x,vals,bottom=bottom,label=name,color=color,width=.68); bottom+=vals
    axs[0].set_xticks(x,labels,fontsize=9); axs[0].set_ylabel('Online time (s/round)'); axs[0].set_title('(a) Online stage breakdown'); axs[0].legend(frameon=False,loc='upper left')
    for i,(role,name) in enumerate([('cs','CS'),('clients','All clients'),('authority','KGC')]):
        axs[1].bar(x+(i-1)*.23,[s['mean_'+role+'_traffic_MiB'] for s in ss],width=.22,color=colors[i],label=name)
    axs[1].set_xticks(x,labels,fontsize=9); axs[1].set_ylabel('Send + receive (MiB/round)'); axs[1].set_title('(b) Communication by role'); axs[1].legend(frameon=False,loc='upper left')
    finish(f,'fig05_stage_and_role_cost')
    # 6 actual independent audit service time + completion delay (representative cases)
    f,axs=plt.subplots(1,2,figsize=(10,3.6),layout='constrained')
    ss=[get('mnist'),get('cifar10'),get('cifar10','large')]
    labels=['MNIST Tiny','CIFAR-10 Tiny','CIFAR-10 Large']
    lines(axs[0],ss,labels,'audit_wall_s','Audit service time (s)')
    lines(axs[1],ss,labels,'audit_completion_delay_s','Audit completion delay (s)')
    axs[0].set_title('(a) Signed-prefix audit'); axs[1].set_title('(b) Queue + service')
    finish(f,'fig06_async_audit')
    with PdfPages(out/'VRAC_v39_result_figures.pdf') as pdf:
        for fig,_ in figs: pdf.savefig(fig,bbox_inches='tight',facecolor='white'); plt.close(fig)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--archives',type=Path,required=True); p.add_argument('--out',type=Path,required=True); args=p.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    paths=sorted(set(args.archives.rglob('v39ext_train_*.zip'))|set(args.archives.rglob('v39_train_*.zip')))
    results=[]; seen=set()
    for path in paths:
        h=sha(path.read_bytes())
        if h in seen: continue
        seen.add(h)
        results.append(load_archive(path)); print('VERIFIED',path.name,flush=True)
    summary=pd.DataFrame([s for s,_,_,_ in results]); formal=summary[summary.stage=='formal'].copy(); pilots=summary[summary.stage=='pilot'].copy()
    assert len(formal)==10 and len(formal.case.unique())==10
    data=pd.concat([df for s,df,_,_ in results if s['stage']=='formal'],ignore_index=True)
    parity=[]
    for s,d,hs,part in results:
        if s['stage']=='pilot':
            matches=[(S,H,P) for S,_,H,P in results if S['stage']=='formal' and s['case']==S['case']]
            if matches:
                S,H,P=matches[0]; parity.append(dict(pilot=s['archive'],formal=S['archive'],rounds=s['rounds'],model_hash_prefix_match=hs==H[:len(hs)],partition_match=part==P))
    pd.DataFrame(parity).to_csv(args.out/'pilot_parity.csv',index=False)
    # Same model across sample volumes starts identically; subsets are nested by client.
    F={s['case']:(s,hs,part) for s,_,hs,part in results if s['stage']=='formal'}
    v=[F[f'cifar10_tiny_iid_{n}_pack51'] for n in (10000,25000,50000)]
    assert len({h[0] for _,h,_ in v})==1
    assert all(set(v[0][2][i])<=set(v[1][2][i])<=set(v[2][2][i]) for i in v[0][2])
    formal.to_csv(args.out/'formal_summary.csv',index=False); pilots.to_csv(args.out/'pilot_summary.csv',index=False); data.to_csv(args.out/'formal_rounds.csv',index=False)
    build_plots(formal,data,args.out)
    print('Formal runs',len(formal),'rounds',len(data),'pilot runs',len(pilots), 'pilot rounds',pilots.rounds.sum())
if __name__=='__main__': main()
