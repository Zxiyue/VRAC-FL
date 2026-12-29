"""Rebuild the paper-width plots from the frozen measured CSVs (no experiments)."""
from pathlib import Path
import argparse, tempfile, textwrap
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.ticker import MaxNLocator, FuncFormatter, NullFormatter, FixedLocator
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from matplotlib.backends.backend_pdf import PdfPages

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/'data'
p=argparse.ArgumentParser(); p.add_argument('--out',type=Path,default=ROOT/'regenerated'); args=p.parse_args(); F=args.out; F.mkdir(parents=True,exist_ok=True)
def read(n):return pd.read_csv(D/n)
b=read('baseline_rounds.csv');vs=read('v39_summary.csv');v=read('v39_rounds.csv')
pr=read('packing_rounds.csv');recent=read('recent_rounds.csv');recs=read('recent_summary.csv');fed50=read('fedavg50_rounds.csv')
v38o=read('v38_audit_offline.csv');v38c=read('v38_audit_chain.csv')
schemes=['FedAvg','PriVeriFL-A','PriVeriFL-B-TD','Shen','Cui-05F','Dual-VFL','FLBL2-Baseline','VRAC-FL (Pack-1)','VRAC-FL (Pack-51)']
short=['FedAvg','PriVeriFL-A','PriVeriFL-B','PPFL-AA','DVFL-VC','Dual-VFL','FLBL2','VRAC-FL-NP','VRAC-FL']
# Primary method: vivid orange; secondary methods remain distinct and more restrained.
PRIMARY='#D55E00'
colors=['#666666','#366BA0','#6F9BC3','#81833D','#9063A4','#A45F87','#52928C','#7A7D82',PRIMARY]
markers=['o','s','^','v','D','P','X','o','o']
styles=['--','-','--','-.',':','-.',':','--','-']
dist=['iid','noniid']
# All schemes use identical color/style for each data distribution.
# Only the VRAC-FL tick/legend name is a text accent.
DIST_EDGE=['#28659B','#98721E']
DIST_FILLS=['#73ADDA','#F3C650']
HATCH=['','//']
FONT='Times New Roman' if any(f.name=='Times New Roman' for f in font_manager.fontManager.ttflist) else 'Liberation Serif'
plt.rcParams.update({'font.family':FONT,'font.size':9,'axes.labelsize':9,'axes.labelweight':'bold','axes.titlesize':9.2,'axes.titleweight':'bold','xtick.labelsize':8,'ytick.labelsize':8,'legend.fontsize':8,'legend.frameon':False,'axes.linewidth':.75,'axes.spines.top':False,'axes.spines.right':False,'figure.dpi':140,'pdf.fonttype':42,'svg.fonttype':'none','hatch.linewidth':.48,'axes.axisbelow':True,'mathtext.fontset':'stix','xtick.major.size':3,'ytick.major.size':3})
W=183/25.4  # full-width manuscript slot, not a claim about mandatory venue dimensions
plots=[]
captions={}
def bold_ticks(ax):
 for lab in list(ax.get_xticklabels())+list(ax.get_yticklabels()):lab.set_fontweight('bold')
def grid(ax,axis='y'):
 ax.grid(True,axis=axis,lw=.45,color='#D6DCE1',alpha=.9)
def pane(ax,label,pad=5):
 ax.set_title(label,loc='left',pad=pad)
def legend_bold(fig,*a,**kw):
 return fig.legend(*a,prop={'family':FONT,'size':8.2,'weight':'bold'},**kw)
def save_plot(fig,name,title,desc):
 for ax in fig.axes+sum([list(ax.child_axes) for ax in fig.axes],[]):
  bold_ticks(ax)
 fig.canvas.draw()
 for ext in ['pdf','svg','png']:
  fig.savefig(F/f'{name}.{ext}',dpi=360 if ext=='png' else 140,facecolor='white')
 plots.append((F/f'{name}.pdf',title,desc));captions[name]=desc
 plt.close(fig)
def verify_count(df,keys,expected):
 assert (df.groupby(keys).size()==expected).all(),str(df.groupby(keys).size())
b=b[b.scheme.isin(schemes[:7])].copy();verify_count(b,['scheme','kind'],50);verify_count(pr,['case'],50)
# Fig 4: MNIST only, as in the user's supplied 2×2 reference
fig=plt.figure(figsize=(W,4.85))
gs=fig.add_gridspec(2,2,left=.105,right=.975,bottom=.12,top=.865,wspace=.28,hspace=.49)
for col,k in enumerate(dist):
 series=[]
 for j,s in enumerate(schemes[:7]):
  q=b[(b.scheme==s)&(b.kind==k)].sort_values('round');assert q['round'].tolist()==list(range(1,51))
  series.append((q,j))
 q=v[v.case==f'mnist_tiny_{k}_60000_pack51'].sort_values('round');assert q['round'].tolist()==list(range(1,51));series.append((q,8))
 for row,(metric,yl) in enumerate([('accuracy_pct','Test accuracy (%)'),('loss','Test loss')]):
  ax=fig.add_subplot(gs[row,col])
  for q,j in series:
   ax.plot(q['round'],q[metric],color=colors[j],lw=.95,marker=markers[j],ms=2.2,markevery=5,ls=styles[j],zorder=5 if j==8 else 3,alpha=.97)
  ax.set_xlim(1,50);ax.set_xticks([1,10,20,30,40,50]);ax.set_ylabel(yl);grid(ax)
  if row==1:ax.set_xlabel('Round')
  panel=f"({chr(97+row*2+col)}) "+('IID' if k=='iid' else 'Non-IID')+(' accuracy' if row==0 else ' loss')
  ax.text(.5,-.24 if row==0 else -.31,panel,transform=ax.transAxes,ha='center',va='top',fontsize=9.1,fontweight='bold')
  # Retain independent y limits per inset. Plot every one of the last 15 measurements.
  ins=ax.inset_axes([.53,.25,.44,.42]); vals=[]
  for q,j in series:
   qq=q[q['round']>=36];vals.extend(qq[metric].tolist())
   ins.plot(qq['round'],qq[metric],color=colors[j],lw=.81,ls=styles[j],marker=markers[j],ms=1.8,zorder=5 if j==8 else 3)
  lo,hi=min(vals),max(vals);pad=max((hi-lo)*.12,1e-5)
  ins.set(xlim=(36,50),ylim=(lo-pad,hi+pad),xticks=[36,40,45,50])
  ins.yaxis.set_major_locator(MaxNLocator(3));ins.yaxis.set_major_formatter(FuncFormatter(lambda x,pos,is_loss=(row==1):f'{x:.3f}' if is_loss else f'{x:.2f}'))
  ins.tick_params(labelsize=6.3,pad=1,length=2,width=.55);ins.set_title('Rounds 36–50',fontsize=6.7,pad=2)
  for sp in ins.spines.values():sp.set_visible(True);sp.set_linewidth(.55)
  ax.indicate_inset_zoom(ins,edgecolor='#9A9A9A',alpha=.48,lw=.55)
h=[Line2D([0],[0],color=colors[j],lw=.95,marker=markers[j],ls=styles[j],ms=3.2,label=short[j]) for j in list(range(7))+[8]]
lg=legend_bold(fig,handles=h,loc='upper center',bbox_to_anchor=(.52,.992),ncol=4,columnspacing=1.15,handlelength=2)
for txt in lg.get_texts():
 if txt.get_text()=='VRAC-FL':txt.set_color(PRIMARY)
save_plot(fig,'fig04_model_performance','Fig. 4. Model performance comparison','MNIST IID and Non-IID: accuracy and loss in rounds 1–50, with rounds 36–50 enlarged. VRAC-FL-NP has matching model hashes and its duplicate curves are omitted. PriVeriFL-B uses threshold decryption (TD). PPFL-AA and DVFL-VC are title-derived short labels.')
# Fig 7: all 110 formal A40 rounds; each size is one independent session.
scale=read('scale100_rounds_verified.csv')
scale=scale[scale.phase=='main'].sort_values(['clients','round'])
ns=[5,10,20,30,40,50,60,70,80,90,100]
assert scale.clients.unique().tolist()==ns and len(scale)==110
assert all(g['round'].tolist()==list(range(1,11)) for _,g in scale.groupby('clients'))
assert (scale.threshold==(3*scale.clients+4)//5).all()
g=scale.groupby('clients')
steady=scale[scale['round']>1].groupby('clients')
q=pd.DataFrame({'threshold':g.threshold.first(),'rounds':g.size(),
 'mean_online_s':g.online_s.mean(),'sd_online_s':g.online_s.std(ddof=1),
 'mean_http_MiB':g.comm_MiB.mean(),'sd_http_MiB':g.comm_MiB.std(ddof=1),
 'steady_online_s':steady.online_s.mean(),'steady_sd_online_s':steady.online_s.std(ddof=1),
 'steady_http_MiB':steady.comm_MiB.mean(),'steady_sd_http_MiB':steady.comm_MiB.std(ddof=1),
 'mean_audit_s':g.audit_s.mean()}).reset_index()
q['status']='PASS'
fig=plt.figure(figsize=(W,2.65));gs=fig.add_gridspec(1,2,left=.10,right=.975,top=.81,bottom=.225,wspace=.40)
legend_bold(fig,handles=[Line2D([0],[0],color=PRIMARY,marker='o',markerfacecolor='white',markersize=4,lw=1.5,label='VRAC-FL (mean ± SD)')],loc='upper center',bbox_to_anchor=(.5,.98))
for i,(mean,sd,yl,title,limit) in enumerate([
 ('mean_online_s','sd_online_s','Online time (s/round)','(a) Online round time',225),
 ('mean_http_MiB','sd_http_MiB','Traffic (MiB/round)','(b) System communication',44)]):
 ax=fig.add_subplot(gs[0,i]); y=q[mean];e=q[sd]
 ax.errorbar(q.clients,y,yerr=e,fmt='o-',ms=3.6,lw=1.45,color=PRIMARY,ecolor='#A75633',elinewidth=.8,capsize=2.2,capthick=.75,markerfacecolor='white',markeredgewidth=1.05,zorder=3)
 ax.set_xlim(0,106);ax.set_ylim(0,limit);ax.set_xticks([5,20,40,60,80,100]);ax.set_xlabel('Number of clients');ax.set_ylabel(yl)
 ax.yaxis.set_major_locator(MaxNLocator(5,integer=True));grid(ax);pane(ax,title)
 ax.annotate(f'{y.iloc[0]:.3f}',(5,y.iloc[0]),xytext=(3,12),textcoords='offset points',ha='left',va='bottom',fontsize=7.8,color='#333333')
 ax.annotate(f'{y.iloc[-1]:.3f}',(100,y.iloc[-1]),xytext=(-4,13),textcoords='offset points',ha='right',va='bottom',fontsize=7.8,color='#333333')
save_plot(fig,'fig07_client_scalability','Fig. 7. Client-population scalability','VRAC-FL on a single NVIDIA A40, MNIST IID, TinyCNN (6,794 parameters), fixed 60,000 training samples, packing enabled, and t = ceil(0.6n). Eleven client counts, each evaluated over ten rounds in one session (110 formal rounds). Markers and error bars show the mean and sample SD across all ten rounds, including round 1. Online time includes training and the required online protocol but excludes asynchronous audit; traffic counts protocol HTTP bodies once per transfer. No pilot or historical hardware results are included.')
# Fig 9: discrete composition + threshold. Each bar accounts for all 10 registered clients.
fig=plt.figure(figsize=(90/25.4,2.48));ax=fig.add_axes([.16,.24,.81,.60])
drop=read('figure9_original_dropout_values.csv'); x=drop.dropout_rate_pct.to_numpy(); y=drop.available_share_clients.to_numpy(); xx=np.arange(len(x)); offline=10-y
avail='#8CCDBD';failed='#E8AAA0';unavail='#E4E7EA'
ax.bar(xx,y,width=.70,color=[avail]*5+[failed],edgecolor=['#176A61']*5+['#9B493E'],linewidth=.8,zorder=3)
ax.bar(xx,offline,bottom=y,width=.70,color=unavail,edgecolor='#9BA4AC',linewidth=.65,zorder=3)
ax.axhline(6,color='#343A40',ls=(0,(3,2)),lw=1.25,zorder=5)
for i,(a,o) in enumerate(zip(y,offline)):
 ax.text(i,a-.62,str(a),ha='center',va='center',fontsize=8.2,fontweight='bold',color='#6F332C' if i==5 else '#15594E')
 if o>0:ax.text(i,a+o/2,str(o),ha='center',va='center',fontsize=7.2,color='#555C62')
ax.text(2,10.42,'Recovery succeeds',ha='center',va='bottom',fontsize=7.7,fontweight='bold',color='#176A61')
ax.text(5,10.42,'Abort',ha='center',va='bottom',fontsize=7.7,fontweight='bold',color='#9B493E')
ax.set(xlim=(-.55,5.55),ylim=(0,11.35),xticks=xx,yticks=[0,2,4,6,8,10],xlabel='Client dropout rate',ylabel='Number of clients')
ax.set_xticklabels([str(i)+'%' for i in x]);ax.tick_params(labelsize=7.7);grid(ax)
legend_bold(fig,handles=[Patch(facecolor=avail,edgecolor='#176A61',label='Available'),Patch(facecolor=unavail,edgecolor='#9BA4AC',label='Unavailable'),Line2D([0],[0],color='#343A40',ls='--',label='$t=6$')],loc='upper center',bbox_to_anchor=(.53,.99),ncol=3,columnspacing=.8,handlelength=1.4,handletextpad=.35)
save_plot(fig,'fig09_dropout','Fig. 9. Dropout recovery capability','Original-paper threshold experiment (10 registered clients, t=6). Stacked bars show available-share and unavailable clients at each measured dropout rate, summing to 10. Recovery succeeds at 0-40% when at least six shares remain; at 50% five shares remain and the round aborts. Red marks the failed threshold condition. Historical v21 evidence, not a new v39 10-client experiment.')
