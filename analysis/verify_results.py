"""Numerical consistency checks on exported measurements; no training or network."""
from pathlib import Path
import json, hashlib, math
import numpy as np
import pandas as pd
P=Path(__file__).resolve().parents[1]
D=P/'data'
def read(name):return pd.read_csv(D/name)
def close(a,b):np.testing.assert_allclose(a,b,rtol=1e-10,atol=1e-10,equal_nan=True)
def rounds(q,groups,n):
    assert q.groupby(groups).size().eq(n).all()
    assert all(sorted(x['round'])==list(range(1,n+1)) for _,x in q.groupby(groups))
b=read('baseline_rounds.csv'); bs=read('baseline_summary.csv')
assert len(b)==800 and len(bs)==16;rounds(b,['scheme','kind'],50)
for (s,k),g in b.groupby(['scheme','kind']):
    row=bs[(bs.scheme==s)&(bs.kind==k)].iloc[0]
    close(g.wall_recorded_s.mean(),row.mean_wall_recorded_s);close(g.body_native_bytes.mean()/2**20,row.mean_body_MiB)
    close(g.sort_values('round').iloc[-1].accuracy_pct,row.final_accuracy_pct)
v=read('v39_rounds.csv'); vs=read('v39_summary.csv'); p=read('packing_rounds.csv'); ps=read('packing_summary.csv'); pair=read('packing_paired.csv')
assert len(v)==500 and len(p)==200;rounds(v,['case'],50);rounds(p,['case'],50)
for q,summary in [(v,vs),(p,ps)]:
    for case,g in q.groupby('case'):
        row=summary[summary.case==case].iloc[0]
        close(g.wall_clock_s.mean(),row.mean_wall_s);close(g.http_MiB.mean(),row.mean_http_MiB)
        close(g.sort_values('round').iloc[-1].accuracy_pct,row.final_accuracy_pct)
        assert (g.http_bytes==(g.cs_tx_bytes+g.clients_tx_bytes+g.authority_tx_bytes)).all()
        assert (g.http_bytes==(g.cs_rx_bytes+g.clients_rx_bytes+g.authority_rx_bytes)).all()
for k in ['iid','noniid']:
    packed=p[p.case==f'mnist_tiny_{k}_60000_pack51'].sort_values('round')
    ref=v[v.case==f'mnist_tiny_{k}_60000_pack51'].sort_values('round')
    plain=p[p.case==f'mnist_tiny_{k}_60000_pack1'].sort_values('round')
    assert packed.model_sha256.tolist()==plain.model_sha256.tolist()==ref.model_sha256.tolist()
    close(packed.accuracy_pct,plain.accuracy_pct);close(packed.loss,plain.loss)
    row=pair[pair.split==k].iloc[0]
    close(100*(1-packed.wall_clock_s.mean()/plain.wall_clock_s.mean()),row.time_reduction_pct)
    close(100*(1-packed.http_MiB.mean()/plain.http_MiB.mean()),row.traffic_reduction_pct)
r=read('role_rounds.csv'); ov=read('figure5_6_plot_values.csv')
assert len(r)==900 and len(ov)==18;rounds(r,['scheme','kind'],50)
for (s,k),g in r.groupby(['scheme','kind']):
    row=ov[(ov.scheme==s)&(ov.kind==k)].iloc[0]
    for col,out,scale in [('system_body_bytes','system',2**20),('client_mean_txrx_bytes','client',2**20),('server_txrx_bytes','server',2**20),('aux_txrx_bytes','aux',2**20),('client_recorded_s','client_time',1),('server_recorded_s','server_time',1),('aux_recorded_s','aux_time',1)]:
        close(g[col].mean()/scale,row[out+'_mean']);close(g[col].std(ddof=1)/scale,row[out+'_sd'])
    if s.startswith('VRAC-FL'):
        capacity=51 if '51' in s else 1
        vals=p[p.case==f"mnist_tiny_{k}_60000_pack{capacity}"].online_wall_s
    else: vals=b[(b.scheme==s)&(b.kind==k)].wall_recorded_s
    close(vals.mean(),row.mean_time_s);close(vals.std(ddof=1),row.sd_time_s)
# Main and diagnostic scale cases are separate; verify all 110 formal observations.
scale=read('scale100_rounds_verified.csv'); f7=read('figure7_scale100_values.csv')
q=scale[scale.phase=='main'];assert len(q)==110 and len(scale[scale.phase=='pilot'])==12
assert sorted(q.clients.unique())==[5,10,20,30,40,50,60,70,80,90,100]
rounds(q,['clients'],10)
assert (q.threshold==(3*q.clients+4)//5).all()
for n,g in q.groupby('clients'):
    row=f7[f7.clients==n].iloc[0]
    for col,mu,sd in [('online_s','mean_online_s','sd_online_s'),('comm_MiB','mean_http_MiB','sd_http_MiB')]:
        close(g[col].mean(),row[mu]);close(g[col].std(ddof=1),row[sd])
    close(g[g['round']>1].online_s.mean(),row.steady_online_s)
    close(g[g['round']>1].comm_MiB.mean(),row.steady_http_MiB)
coef=np.polyfit(f7.clients,f7.mean_http_MiB,1)
r2=1-np.sum((f7.mean_http_MiB-np.polyval(coef,f7.clients))**2)/np.sum((f7.mean_http_MiB-f7.mean_http_MiB.mean())**2)
assert r2>0.9999
# Fig.8 final plotting values and matched FedAvg experiments.
for plot,src in [('Fig8_model.csv','figure8_model_values.csv'),('Fig8_data.csv','figure8_data_values.csv')]:
    a=read(plot); c=read(src)
    common=[x for x in a if x in c]
    pd.testing.assert_frame_equal(a[common].sort_values(['dataset','model','samples']).reset_index(drop=True),c[common].sort_values(['dataset','model','samples']).reset_index(drop=True),check_dtype=False)
recent=read('recent_rounds.csv'); recs=read('recent_summary.csv'); assert len(recent)==600
for case,g in recent.groupby('case'):
    row=recs[recs.case==case].iloc[0]
    assert len(g)==row.rounds
    close(g.sort_values('round').iloc[-1].accuracy_pct,row.final_accuracy_pct)
fed=read('mnist_fedavg_supplement_rounds.csv'); feds=read('mnist_fedavg_supplement_summary.csv');assert len(fed)==100
for model,g in fed.groupby('model'):
    close(g.sort_values('round').iloc[-1].accuracy_pct,feds[feds.model==model].iloc[0].final_accuracy_pct)
f50=read('fedavg50_rounds.csv');assert len(f50)==200 and len(f50[f50.scheme=='FedAvg'])==100
# Fig.9 use measured original evidence rather than v39 n=5.
d9=read('figure9_original_dropout_values.csv'); origin=pd.read_csv(P/'evidence_metrics/v21_dropout_threshold10/original_measured_comparison_zh.csv')
assert origin['有效份额数'].tolist()==d9.available_share_clients.tolist()
assert origin['实际'].map({'SUCCESS':'Success','ABORTED':'Abort'}).tolist()==d9.recovery.tolist()
assert len(read('dropout_rounds.csv'))==83 and len(read('dropout_boundaries.csv'))==3
a=read('audit_cases.csv');assert len(a)==56 and a.pass_test.all() and (a.expected==a.observed).all()
# Fig.10: online per-round audit and gas; replay independently from 3 repeats of each schedule.
for k,g in v[v.case.str.startswith('mnist_tiny')].groupby('kind'):
    row=read('Fig10_online_gas.csv').query('split==@k').iloc[0]
    close(g.audit_wall_s.mean(),row.mean_audit_s);close(g.audit_completion_delay_s.max(),row.max_audit_delay_s);close(g.gas_used.mean(),row.mean_gas)
for env,fn in [('offline','v38_audit_offline.csv'),('local_chain','v38_audit_chain.csv')]:
    base=P/'evidence_metrics/v38_audit_replay'/env
    rr=pd.read_csv(base/'schedule_repeats.csv'); sess=pd.read_csv(base/'sessions.csv'); summary=read(fn)
    assert len(rr)==60 and len(sess)==828 and len(summary)==20
    for keys,g in rr.groupby(['kind','mode','interval']):
        k,m,i=keys; s=summary[(summary.kind==k)&(summary['mode']==m)&(summary.interval==i)].iloc[0]
        assert len(g)==3
        close(g.cumulative_s.mean(),s.cumulative_mean_s);close(g.cumulative_s.std(ddof=1),s.cumulative_sd_s)
        for rep,gg in sess[(sess.kind==k)&(sess['mode']==m)&(sess.interval==i)].groupby('repeat'):
            close(gg.total_s.sum(),g[g.repeat==rep].iloc[0].cumulative_s)
print('PASS: Fig.4–10 data consistency, formal run counts, packing parity, scale means, dropout/audit cases, and audit replay repeats.')
print(f'Formal main comparison: 900 rounds; A40 scale: {len(q)} rounds; communication R²={r2:.12f}')
print(f'Frozen comparator records: {len(b)}; subsequent normal/scale runs excluding duplicate packed and reference rows: {len(v)+len(p[p.case.str.endswith("pack1")])+len(recent)+len(f50[f50.scheme=="FedAvg"])+len(fed)+len(q)}')
