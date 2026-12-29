"""Compact 2x2 horizontal layout with figure-specific ranking; unchanged v11 data."""
from pathlib import Path
import argparse
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.patches import Patch, Rectangle
from matplotlib.colors import to_rgb
from matplotlib.ticker import FixedLocator, LogFormatterMathtext, NullFormatter
from matplotlib.backends.backend_pdf import PdfPages

p=argparse.ArgumentParser()
p.add_argument('--data',type=Path,default=Path(__file__).parent/'data')
p.add_argument('--out',type=Path,default=Path(__file__).parent/'figures')
a=p.parse_args(); out=a.out;out.mkdir(parents=True,exist_ok=True)
v=pd.read_csv(a.data/'figure5_6_plot_values.csv')
assert len(v)==18 and v.groupby(['display_scheme','kind']).size().eq(1).all()
order_by_figure={figid:v.groupby('display_scheme',sort=False)[metric].mean().sort_values(kind='stable').index.tolist() for figid,metric in [('fig05','mean_time_s'),('fig06','system_mean')]}
v=v.set_index(['display_scheme','kind'])
kinds=['iid','noniid']
FONT='Times New Roman' if any(f.name=='Times New Roman' for f in font_manager.fontManager.ttflist) else 'Liberation Serif'
plt.rcParams.update({'font.family':FONT,'font.size':9,'axes.labelsize':8.6,'axes.labelweight':'normal','axes.titlesize':10,'axes.titleweight':'bold','xtick.labelsize':8.2,'ytick.labelsize':9,'legend.fontsize':9.4,'legend.frameon':False,'axes.linewidth':.65,'axes.spines.top':False,'axes.spines.right':False,'pdf.fonttype':42,'svg.fonttype':'none','hatch.linewidth':.48,'axes.axisbelow':True,'xtick.major.size':3,'ytick.major.size':0})
W=183/25.4; PRIMARY='#D55E00'; DARK='#25313A'; SILVER='#DCE2E6'
edge=['#2F6A9A','#A17D23']; fill=['#83B6DA','#F0C45A']; hatch=['','//']
panels={
'fig05':[( 'mean_time_s','sd_time_s','Overall round time','s/round'),
('client_time_mean','client_time_sd','Client computation','s/client/round'),
('server_time_mean','server_time_sd','CS computation','s/round'),
('aux_time_mean','aux_time_sd','Auxiliary intervals','s/round')],
'fig06':[( 'system_mean','system_sd','System communication','MiB/round'),
('client_mean','client_sd','Client communication','MiB/client/round'),
('server_mean','server_sd','CS communication','MiB/round'),
('aux_mean','aux_sd','Auxiliary communication','MiB/round')]}
allfigs=[]
def missing(key,sc):
    return 'N/A' if key=='aux_time_mean' and sc in ['FedAvg','Dual-VFL','PriVeriFL-A','PriVeriFL-B'] else 'N/R'
def output(fig,name):
    fig.canvas.draw()
    for ext in ['pdf','png','svg']:
        fig.savefig(out/(name+'.'+ext),dpi=400 if ext=='png' else 144,facecolor='white')
    allfigs.append((name,fig))
def draw_bar_panel(ax,metric,panelidx,left,order):
    key,sd,title,unit=metric
    vals=v[key]
    positive=vals[vals>0]
    floor=10**(np.floor(np.log10(positive.min())*2)/2-.16)
    maxval=(vals+v[sd].fillna(0)).max()
    R=np.log10(maxval/floor)
    upper=floor*10**(R/.82)
    ax.set(xscale='log',xlim=(floor,upper),ylim=(8.52,-.52))
    ticks=np.arange(np.ceil(np.log10(floor)),np.floor(np.log10(upper))+1,dtype=int)
    if len(ticks)>5:ticks=ticks[::2]
    ax.xaxis.set_major_locator(FixedLocator(10.**ticks))
    ax.xaxis.set_major_formatter(LogFormatterMathtext())
    ax.xaxis.set_minor_locator(FixedLocator([]))
    ax.xaxis.set_minor_formatter(NullFormatter())
    ax.grid(axis='x',lw=.5,color='#E0E5E9')
    for i,sc in enumerate(order):
        if i%2==1:ax.axhspan(i-.5,i+.5,color='#F7F8F9',zorder=0,lw=0)
        row=[v.loc[(sc,k)] for k in kinds]
        for j,r in enumerate(row):
            y=i+(-.25,.25)[j]
            val=r[key];err=r[sd]
            if pd.notna(val) and val>0:
                er=0. if pd.isna(err) else float(err)
                ex=np.array([[min(er,max(0,val-floor))],[er]])
                ax.barh(y,val-floor,left=floor,height=.39,color=fill[j],edgecolor=edge[j],linewidth=.53,hatch=hatch[j],xerr=ex,capsize=1.25,error_kw={'elinewidth':.55,'ecolor':edge[j]},zorder=3)
                ax.annotate(f'{val:.3f}',(val+er,y),xytext=(2.1,0),textcoords='offset points',ha='left',va='center',fontsize=7.35,color=DARK,annotation_clip=False)
            elif pd.notna(val):
                ax.annotate(f'{val:.3f}',(floor,y),xytext=(2,0),textcoords='offset points',ha='left',va='center',fontsize=7.35,color='#53616C')
            elif j==0:
                ax.annotate(missing(key,sc),(floor,i),xytext=(2,0),textcoords='offset points',ha='left',va='center',fontsize=7.6,color='#747F87')
    ax.set_yticks(np.arange(len(order)),order if left else [])
    for l,sc in zip(ax.get_yticklabels(),order):
        l.set_color(PRIMARY if sc=='VRAC-FL' else DARK)
        l.set_fontweight('bold' if sc=='VRAC-FL' else 'normal')
        l.set_fontsize(9.1)
    ax.tick_params(axis='y',pad=5,length=0)
    ax.tick_params(axis='x',pad=2,labelsize=8)
    ax.spines['left'].set_color('#87939A')
    ax.spines['bottom'].set_color('#87939A')
    ax.set_title(f'({chr(97+panelidx)}) {title} ({unit})',loc='left',pad=4,fontsize=9.5)
def bar_figure(figid,metrics):
    fig=plt.figure(figsize=(W,4.55))
    gs=fig.add_gridspec(2,2,left=.153,right=.98,top=.897,bottom=.053,hspace=.245,wspace=.145)
    for idx,metric in enumerate(metrics):
        ax=fig.add_subplot(gs[idx//2,idx%2]);draw_bar_panel(ax,metric,idx,idx%2==0,order_by_figure[figid])
    fig.legend(handles=[Patch(facecolor=fill[0],edgecolor=edge[0],label='IID'),Patch(facecolor=fill[1],edgecolor=edge[1],hatch=hatch[1],label='Non-IID')],loc='upper center',bbox_to_anchor=(.56,.995),ncol=2,handlelength=1.7,columnspacing=1.8)
    output(fig,figid+'_horizontal_sorted_2x2')


for figid,mm in panels.items():bar_figure(figid,mm)
with PdfPages(out/'horizontal_sorted_preview.pdf') as pdf:
    for _,f in allfigs:pdf.savefig(f,facecolor='white')
for _,f in allfigs:plt.close(f)

for name,methods in order_by_figure.items():print(name,methods)
