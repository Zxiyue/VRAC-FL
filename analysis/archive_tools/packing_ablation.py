"""Validate original matched archives and reproduce ablation panels/tables.
Usage: python packing_ablation.py --archives /path-containing-original-zips --out /path-to-output
"""
from pathlib import Path
import argparse,zipfile,json,hashlib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from plot_and_validate import load_archive

FILES={
 'iid':{51:'v39_train_20261222T184500Z_16910614.zip',1:'v39ext_train_nopack_20261223T014058Z_d1c44a2e.zip'},
 'noniid':{51:'v39_train_20261222T185524Z_ca8e5dda.zip',1:'v39ext_train_nopack_20261223T060837Z_1179509d.zip'}}
PILOTS=['v39ext_train_nopack_20261222T193121Z_ff348590.zip','v39ext_train_nopack_20261222T195959Z_ae5b2511.zip']
def run(root,out):
 out.mkdir(parents=True,exist_ok=True)
 def find(name):
  matches=list(root.rglob(name));assert matches,name
  assert len({hashlib.sha256(p.read_bytes()).hexdigest() for p in matches})==1
  return matches[0]
 pairs={};summary=[];rounds=[];comp=[];parity=[]
 for split,f in FILES.items():
  for slots,name in f.items():
   p=find(name);s,d,h,part=load_archive(p);assert s['rounds']==50 and s['slots']==slots and s['split']==split
   pairs[split,slots]=(s,d,h,part,p);summary.append(s);rounds.append(d)
  A,B=pairs[split,51],pairs[split,1];a,ad,ah,ap,pa=A;b,bd,bh,bp,pb=B
  with zipfile.ZipFile(pa) as za,zipfile.ZipFile(pb) as zb:
   j=lambda z,n:json.loads(z.read(n))
   ea,eb=j(za,'environment.json'),j(zb,'environment.json')
   ca,cb=j(za,'config.json')['config'],j(zb,'config.json')['config']
   assert all(ea[k]==eb[k] for k in ('raw_sha256','gpu','cpus','torch','torchvision','gmpy2','device','cuda_build'))
   assert all(ca[k]==cb[k] for k in ('clients','threshold','dataset','seed','epochs','lr','batch','bits','optimization_flags'))
   x,y=j(za,'source.json'),j(zb,'source.json')
   changed=sorted(k for k in x.keys()|y.keys() if x.get(k)!=y.get(k))
  assert ah==bh and ap==bp and ad.accuracy_pct.equals(bd.accuracy_pct) and ad.loss.equals(bd.loss)
  comp.append(dict(split=split,pack51_time_s=a['mean_wall_s'],pack1_time_s=b['mean_wall_s'],time_speedup=b['mean_wall_s']/a['mean_wall_s'],time_reduction_pct=100*(1-a['mean_wall_s']/b['mean_wall_s']),pack51_http_MiB=a['mean_http_MiB'],pack1_http_MiB=b['mean_http_MiB'],traffic_ratio=b['mean_http_MiB']/a['mean_http_MiB'],traffic_reduction_pct=100*(1-a['mean_http_MiB']/b['mean_http_MiB']),pack51_blocks=a['blocks'],pack1_blocks=b['blocks'],block_reduction_pct=100*(1-a['blocks']/b['blocks']),final_accuracy_pct=a['final_accuracy_pct'],last15_accuracy_pct=a['last15_accuracy_pct'],final_loss=a['final_loss'],matched_model_hashes=len(ah),matched_signed_final_rounds=len(ah)-1,matched_partitions=True,source_files_with_different_hash_or_presence=';'.join(changed)))
 for name in PILOTS:
  s,d,h,part=load_archive(find(name));f,fd,fh,fp,_=pairs[s['split'],1]
  assert h==fh[:len(h)] and part==fp
  parity.append(dict(archive=name,split=s['split'],rounds=s['rounds'],matching_model_hashes=len(h),partition_match=True))
 suite=find('ext50_20261222T194511Z_97547.zip')
 with zipfile.ZipFile(suite) as z:
  entries=json.loads(z.read('results.json'))
  for r in entries:
   p=find(Path(r['archive']).name)
   assert hashlib.sha256(p.read_bytes()).hexdigest()==r['sha256'] and r['status']=='PASS'
  (out/'suite_crosscheck.json').write_text(json.dumps(dict(suite=suite.name,archive_sha256=hashlib.sha256(suite.read_bytes()).hexdigest(),entries=len(entries),main_cases=sum(r['phase']=='main' for r in entries),all_pass=True,aliases=json.loads(z.read('aliases.json'))),indent=2)+'\n')
 S=pd.DataFrame(summary);D=pd.concat(rounds,ignore_index=True);C=pd.DataFrame(comp)
 S.to_csv(out/'formal_summary.csv',index=False);D.to_csv(out/'formal_rounds.csv',index=False);C.to_csv(out/'paired_comparison.csv',index=False);pd.DataFrame(parity).to_csv(out/'pilot_parity.csv',index=False)
 plt.rcParams.update({'font.size':11,'font.family':'DejaVu Sans','axes.spines.top':False,'axes.spines.right':False,'axes.grid':True,'grid.alpha':.18,'savefig.dpi':320,'pdf.fonttype':42})
 fig,axes=plt.subplots(2,2,figsize=(10.5,7.5),layout='constrained')
 colors=['#2468A2','#E28B37'];labels=['IID','Non-IID'];x=np.arange(2);w=.32
 for ax,key,sd,title,ylabel in [(axes[0,0],'mean_wall_s','sd_wall_s','(a) Online time','Time (s/round)'),(axes[0,1],'mean_http_MiB','sd_http_MiB','(b) HTTP body communication','Communication (MiB/round)')]:
  for i,p in enumerate((51,1)):
   vals=[pairs[s,p][0][key] for s in FILES];err=[pairs[s,p][0][sd] for s in FILES]
   bars=ax.bar(x+(i-.5)*w,vals,width=w,yerr=err,capsize=3,color=colors[i],label=f'Pack-{p}',zorder=3)
   ax.bar_label(bars,fmt='%.2f',padding=5,fontsize=10)
  ax.set_xticks(x,labels);ax.set(ylabel=ylabel,title=title,ylim=(0,max(S[key])*1.24));ax.legend(frameon=False,loc='upper left')
 for ax,split,title in [(axes[1,0],'iid','(c) IID model accuracy'),(axes[1,1],'noniid','(d) Non-IID model accuracy')]:
  d=pairs[split,51][1];nd=pairs[split,1][1]
  ax.plot(d['round'],d.accuracy_pct,color=colors[0],lw=1.8,label='Pack-51')
  ax.plot(nd['round'],nd.accuracy_pct,color=colors[1],ls='none',marker='o',fillstyle='none',ms=4,markevery=3,label='Pack-1')
  ax.set(xlabel='Communication round',ylabel='Test accuracy (%)',title=title,xlim=(1,50));ax.legend(frameon=False,loc='lower right')
 fig.savefig(out/'VRAC_v39_packing_ablation.pdf',bbox_inches='tight',facecolor='white');fig.savefig(out/'VRAC_v39_packing_ablation.png',bbox_inches='tight',facecolor='white');plt.close(fig)
 print(C.to_string(index=False))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--archives',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();run(a.archives,a.out)
