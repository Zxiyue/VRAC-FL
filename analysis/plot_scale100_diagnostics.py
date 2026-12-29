"""Build publication-ready scale figures from verified analysis CSV, not interpolation."""
import sys,csv,json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent
r=[x for x in csv.DictReader((p/'scale_summary.csv').open()) if x['phase']=='main']
x=np.array([int(v['clients']) for v in r])
y=lambda k:np.array([float(v[k]) for v in r])
m=json.loads((p/'fit_metrics.json').read_text())
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10.5,'axes.labelsize':11,'axes.titlesize':12,
    'axes.spines.top':False,'axes.spines.right':False,'axes.linewidth':0.85,'legend.fontsize':9,
    'pdf.fonttype':42,'ps.fonttype':42,'figure.dpi':150,'savefig.dpi':350})
blue='#1565A7'; teal='#008A80'; orange='#D87925'; gray='#73828D'; purple='#7255A7'
def axis(ax, ylabel, title):
    ax.set(xlabel='Number of clients',ylabel=ylabel,xticks=x)
    ax.set_title(title,loc='left',fontweight='bold',pad=10)
    ax.grid(axis='y',color='#DDE2E7',linewidth=.7);ax.set_axisbelow(True)
    ax.set_xlim(2,104);ax.set_ylim(bottom=0)
def save(fig,name):
    for ext in ('png','pdf'):fig.savefig(p/(name+'.'+ext),bbox_inches='tight')
    plt.close(fig)
f,a=plt.subplots(2,2,figsize=(12.6,8.0),layout='constrained')
ax=a[0,0]
axis(ax,'Online time per round (s)','(a) Computation time')
ax.plot(x,y('mean_online_s'),'o-',color=blue,label='All 10 rounds',lw=2,ms=5)
ax.errorbar(x,y('steady_online_s'),yerr=y('steady_sd_online_s'),color=teal,marker='s',ls='-',ms=4,lw=1.6,capsize=2,label='Rounds 2–10 (mean ± SD)')
fit=m['steady_online_s']['linear']
ax.plot(x,np.polyval(fit['coefficients'],x),'--',color=gray,lw=1.3,label=f"Steady linear fit ($R^2$={fit['r2']:.4f})")
ax.legend(loc='upper left',frameon=False);ax.set_ylim(0,204)
ax=a[0,1]
axis(ax,'HTTP payload per round (MiB)','(b) Communication overhead')
ax.plot(x,y('first_comm_MiB'),'o-',color=orange,ms=4,lw=1.7,label='Round 1')
ax.plot(x,y('mean_comm_MiB'),'s-',color=blue,ms=4,lw=1.7,label='All 10 rounds')
ax.errorbar(x,y('steady_comm_MiB'),yerr=y('steady_sd_comm_MiB'),color=teal,marker='^',ls='-',ms=4,lw=1.7,capsize=2,label='Rounds 2–10 (mean ± SD)')
ax.text(.04,.64,'Steady linear fit: $R^2 > 0.9999999$',transform=ax.transAxes,color=teal,fontsize=10)
ax.legend(loc='upper left',frameon=False);ax.set_ylim(0,46)
ax=a[1,0]
axis(ax,'Online time per round (s)','(c) Steady-state computation breakdown')
collect=y('steady_share_collection_wall_s');combine=y('steady_combine_blocks_s');other=y('steady_online_s')-collect-combine
ax.stackplot(x,other,collect,combine,colors=['#A9B6C1','#3D92BC','#DE873E'],alpha=.93,labels=['All other online stages','Partial-share collection','CS block combination'])
ax.plot(x,y('steady_online_s'),'.-',color='#263942',linewidth=.8,ms=4)
ax.legend(loc='upper left',frameon=False);ax.set_ylim(0,195)
ax=a[1,1]
axis(ax,'Independent audit time (s)','(d) Public audit overhead')
ax.errorbar(x,y('steady_audit_s'),yerr=y('steady_sd_audit_s'),color=purple,marker='o',lw=1.8,ms=4,capsize=3,label='Rounds 2–10 (mean ± SD)')
ax.plot(x,y('mean_audit_s'),'s--',color=gray,lw=1.2,ms=4,label='All 10 rounds')
ax.set_ylim(0,1.35);ax.legend(loc='lower right',frameon=False)
save(f,'fig_scale100_overview')
f,a=plt.subplots(1,2,figsize=(12.6,4.1),layout='constrained')
ax=a[0];axis(ax,'Steady time per round (s)','(a) Recovery components')
ax.plot(x,collect,'o-',color=blue,lw=2,ms=5,label='Parallel partial-share collection')
ax.plot(x,combine,'s-',color=orange,lw=2,ms=5,label='CS block combination')
ax.plot(x,y('steady_verify_and_filter_s'),'^-',color=teal,lw=1.5,ms=4,label='Share verification/filtering')
ax.legend(frameon=False,loc='upper left');ax.set_ylim(0,75) 
ax=a[1];work=y('sum_combine_exponent_bits');q=m['combine_vs_exponent_work']['linear']
ax.scatter(work,combine,color=orange,s=28,label='Measured mean (rounds 2–10)',zorder=3)
ax.plot(work,np.polyval(q['coefficients'],work),'--',color=gray,label=f"Linear fit ($R^2$={q['r2']:.4f})")
for i in [0,3,6,10]:
    ax.annotate(f'N={x[i]}',(work[i],combine[i]),xytext=(4,5),textcoords='offset points',fontsize=9)
ax.set(xlabel='Sum of combination exponent bit lengths\n(per ciphertext block)',ylabel='CS block combination time (s)',ylim=(0,77),xlim=(0,38000))
ax.set_title('(b) Exponent work and combination time',loc='left',fontweight='bold',pad=10);ax.grid(axis='y',color='#DDE2E7',linewidth=.7);ax.set_axisbelow(True);ax.legend(loc='upper left',frameon=False)
save(f,'fig_scale100_recovery')
