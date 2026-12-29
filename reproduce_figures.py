from pathlib import Path
import subprocess,sys
r=Path(__file__).resolve().parent;out=r/'regenerated';out.mkdir(exist_ok=True)
for name,args in [('plot_fig4_7_9.py',['--out',str(out)]),('plot_fig5_6.py',['--data',str(r/'data'),'--out',str(out)]),('plot_fig8_10.py',[])]:
 subprocess.run([sys.executable,str(r/'analysis'/name),*args],cwd=r,check=True)
for name in ('fig04_model_performance','fig05_horizontal_sorted_2x2','fig06_horizontal_sorted_2x2','fig07_client_scalability','Fig8_model_data_scalability','fig09_dropout','Fig10_audit_blockchain'):assert (out/(name+'.pdf')).stat().st_size>0
print('All seven manuscript figure groups generated in',out)
