"""Rebuild VRAC-FL Figures 8 and 10 from exported experiment statistics."""
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
from matplotlib import pyplot as plt, font_manager
from matplotlib.patches import Patch
import numpy as np
import pandas as pd
base=Path(__file__).resolve().parents[1]
data=base/'data'
out=base/'regenerated'
out.mkdir(exist_ok=True)
family=next((f for f in ('Liberation Serif','Times New Roman') if f in {v.name for v in font_manager.fontManager.ttflist}),'DejaVu Serif')
ink='#19222A'; grey='#4A545D'; grid='#D5DDE3'
plt.rcParams.update({'font.family':family,'font.size':9,'text.color':ink,'axes.edgecolor':ink,'axes.linewidth':.65,'xtick.labelsize':8.2,'ytick.labelsize':8.4,'xtick.major.size':2.4,'ytick.major.size':2.4,'xtick.major.width':.6,'ytick.major.width':.6,'xtick.color':ink,'ytick.color':ink,'axes.spines.top':False,'axes.spines.right':False,'axes.axisbelow':True,'axes.labelsize':9,'axes.labelweight':'bold','pdf.fonttype':42,'svg.fonttype':'none','hatch.linewidth':.45,'svg.hashsalt':'VRAC-FL'})
W=7.35
def save(f,name):
    for ext in ('pdf','png','svg'):
        f.savefig(out/(name+'.'+ext),dpi=600,facecolor='white')
    plt.close(f)
def txt(f,x,y,s,align='center',size=9,bold=True,color=ink):
    return f.text(x,y,s,ha=align,va='center',fontsize=size,weight='bold' if bold else 'normal',color=color)
def fig8():
    m=pd.read_csv(data/'Fig8_model.csv')
    d=pd.read_csv(data/'Fig8_data.csv').sort_values('samples')
    m=pd.concat([m[m.dataset==k].sort_values('dimension') for k in ['mnist','cifar10']])
    assert m.dimension.tolist()==[6794,26698,105866,8786,34522,136874] and list(d.samples)==[10000,25000,50000]
    assert list(m.model)==['tiny','medium','large']*2
    style={'mnist':('#397AA0','#B5D5E6'),'cifar10':('#18806E','#A8D6C9')}
    f=plt.figure(figsize=(W,3.65))
    for primary,df,y,h in [(True,m,.498,.331),(False,d,.075,.1655)]:
        head=y+h+.044
        title='(a) Model size (IID, full training sets)' if primary else '(b) Training-set size (CIFAR-10, IID)'
        txt(f,.012,head+.082,title,'left',10.6)
        if primary:
            txt(f,.011,head,'Dataset','left')
            txt(f,.153,head,'Parameters')
        else:
            txt(f,.014,head,'Training samples','left')
        txt(f,.890,head+.060,'Final accuracy (%)')
        txt(f,.845 if primary else .890,head,'VRAC-FL',size=8.5,color='#C95200')
        if primary: txt(f,.949,head,'FedAvg',size=8.5,color=grey)
        n=len(df)
        if primary:
            f.add_artist(plt.Line2D([.01,.989],[y+h/2]*2,transform=f.transFigure,color='#BCC9CE',lw=.55))
        for i,r in enumerate(df.itertuples()):
            cy=y+h*(1-(i+.5)/n)
            col=style[r.dataset][0]
            if primary:
                if i in (1,4):txt(f,.011,cy,'MNIST' if i==1 else 'CIFAR-10','left',8.65,color=col)
                txt(f,.183,cy,f'{r.dimension:,}','right',8.85,False)
            else:txt(f,.014,cy,f'{r.samples:,}','left',9.1,color=col)
            txt(f,.845 if primary else .89,cy,f'{r.final_accuracy_pct:.2f}',size=9.1,bold=False)
            if primary:txt(f,.949,cy,f'{r.fedavg_iid_final_accuracy_pct:.2f}',size=9.1,bold=False,color=grey)
        for x,metric,sd,title,limit,ticks in [
            (.224,'mean_wall_s','sd_wall_s','Time (s/round)',201 if primary else 19,[0,50,100,150] if primary else [0,5,10,15]),
            (.517,'mean_http_MiB','sd_http_MiB','Traffic (MiB/round)',56 if primary else 3.65,[0,10,20,30,40] if primary else [0,1,2,3])]:
            w=.264
            ax=f.add_axes([x,y,w,h]);ax.patch.set_alpha(0)
            txt(f,x+w/2,head,title)
            ax.set_ylim(n-.5,-.5);ax.set_yticks([]);ax.set_xticks(ticks);ax.set_xlim(0,limit)
            ax.spines['left'].set_visible(False)
            ax.grid(axis='x',color=grid,lw=.45);ax.tick_params(pad=1.8)
            for i,r in enumerate(df.itertuples()):
                line,fill=style[r.dataset]
                v,e=getattr(r,metric),getattr(r,sd)
                ax.barh(i,v,height=.59,facecolor=fill,edgecolor=line,lw=.63,xerr=e,error_kw={'elinewidth':.63,'ecolor':line,'capsize':1.55,'capthick':.7})
                ax.annotate(f'{v:.3f}',(v+e,i),xytext=(2.0,0),textcoords='offset points',ha='left',va='center',fontsize=8.25,bbox=dict(boxstyle="square,pad=0.04",facecolor="white",edgecolor="none"))
    save(f,'Fig8_model_data_scalability')
COL=['#28659B','#88611B']; FILL=['#73ADDA','#F3C650']
def colors(k):
    return dict(facecolor=FILL[k],edgecolor=COL[k],hatch=['','///'][k],linewidth=.58)
def fig10():
    o=pd.read_csv(data/'Fig10_online_gas.csv').set_index('split').loc[['iid','noniid']]
    a=pd.read_csv(data/'Fig10_replay.csv')
    assert len(a)==40 and a.repeats.eq(3).all() and a.unique_rounds.eq(50).all()
    f=plt.figure(figsize=(W,3.78))
    f.legend(handles=[Patch(label=t,**colors(k)) for k,t in enumerate(['IID','Non-IID'])],ncol=2,frameon=False,loc='upper center',bbox_to_anchor=(.5,1.01),columnspacing=2.2,handlelength=1.9,handletextpad=.55,prop={'weight':'bold','size':9.5})
    for k,(left,width,labs,keys,limit,xt,xlab,title) in enumerate([
       (.142,.331,['Mean service\ntime','Max. completion\ndelay'],['mean_audit_s','max_audit_delay_s'],4.45,[0,1,2,3,4],None,'(a) Online audit time (s)'),
       (.644,.345,['FinalTx\n(per round)','InitTx\n(once)','Deployment\n(once)'],['mean_gas','initial_gas','deployment_gas'],525000,[0,100000,200000,300000,400000],['0','100k','200k','300k','400k'],'(b) Blockchain gas consumption')]):
        txt(f,.241 if k==0 else .757,.882,title,size=10.1)
        ax=f.add_axes([left,.568,width,.26])
        ax.set_yticks(range(len(keys)),labs)
        ax.set_xticks(xt)
        if xlab: ax.set_xticklabels(xlab)
        ax.set_xlim(0,limit);ax.set_ylim(len(keys)-.5,-.5)
        ax.tick_params(axis='y',length=0,pad=4,labelsize=8.6)
        ax.tick_params(axis='x',pad=2)
        ax.grid(axis='x',color=grid,lw=.44)
        for j,key in enumerate(keys):
            for b,v in enumerate(o[key]):
                yy=j+(2*b-1)*(.155 if k==0 else .188)
                ax.barh(yy,v,height=.28 if k==0 else .34,**colors(b))
                s=f'{v:.3f}' if k==0 else f'{v:,.2f}' if j==0 else f'{v:,.0f}'
                ax.annotate(s,(v,yy),xytext=(2.5,0),textcoords='offset points',ha='left',va='center',fontsize=8.4)
    for j,mode in enumerate(['incremental','prefix']):
        title=['(c) Incremental audit replay','(d) Full-prefix audit replay'][j]
        txt(f,[.245,.76][j],.438,title,size=10.2)
        for h,env in enumerate(['offline','chain']):
            x0=[.068,.285,.582,.8][j*2+h];w=.188
            txt(f,x0+w/2,.377,['Offline','Local chain'][h],size=9)
            ax=f.add_axes([x0,.126,w,.217])
            ax.set_xlim(-.54,4.54);ax.set_ylim(0,[.83,5][j])
            ax.set_yticks([0,.2,.4,.6,.8] if j==0 else np.arange(6))
            if h==0:
                ax.set_ylabel('Cumulative time (s)',labelpad=3,fontsize=8.4)
                if j==0:ax.set_yticklabels(['0','0.2','0.4','0.6','0.8'])
            else:ax.tick_params(axis='y',labelleft=False,length=0)
            ax.set_xticks(range(5),['1','5','10','20','50'])
            ax.tick_params(pad=2)
            ax.grid(axis='y',color=grid,lw=.45)
            for b,split in enumerate(['iid','noniid']):
                q=a[(a['mode']==mode)&(a.environment==env)&(a.kind==split)].sort_values('interval')
                assert q.interval.tolist()==[1,5,10,20,50]
                ax.bar(np.arange(5)+(2*b-1)*.194,q.cumulative_mean_s,width=.36,**colors(b),
                    yerr=q.cumulative_sd_s,error_kw={'elinewidth':.55,'ecolor':ink,'capsize':1.15,'capthick':.53})
        txt(f,[.27,.784][j],.027,'Audit interval (rounds)',size=9)
    save(f,'Fig10_audit_blockchain')
if __name__=='__main__':
    fig8()
    fig10()
