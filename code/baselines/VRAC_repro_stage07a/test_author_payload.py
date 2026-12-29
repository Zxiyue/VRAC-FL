"""Exercise unchanged author's payload and thread schedule with mocks only.
No EVM, Kubo, Web3, signatures, or live transport here.
"""
import ast,json,time,threading,logging
from pathlib import Path
from typing import Dict,List,Optional
from types import SimpleNamespace
class Web3:
    @staticmethod
    def to_bytes(text):return text.encode()
class Pin:
    def __init__(self):self.pins={};self.lock=threading.Lock()
    def pin_json(self,d,name):
        with self.lock:self.pins[name]=json.loads(json.dumps(d))
        return 'mock:'+name
    def pin_model(self,d,name):
        with self.lock:self.pins[name]=dict(d)
        return 'mock:'+name
src=Path(__file__).parent/'author/fl_blockchain_evm/infra/blockchain.py'
tree=ast.parse(src.read_text())
cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='EVMBlockchain')
exec(compile(ast.Module(body=[cls],type_ignores=[]),str(src),'exec'))
for opt in (False,True):
    b=EVMBlockchain.__new__(EVMBlockchain);b._optimized=opt;b._perf=logging.getLogger('mock');b._ipfs=Pin();b._round_cids={};b._ipfs_threads=[];b.w3=SimpleNamespace(eth=SimpleNamespace(gas_price=1));b.contract=SimpleNamespace(functions=SimpleNamespace(addBlock=lambda *args:args))
    tx=[];checks=[]
    b._send_transaction=lambda f,**kw:tx.append(f);b.wait_for_pending=lambda:None;b.verify_chain=lambda:checks.append(True) or True
    b.add_global_model_block(0,{'w':[0,0,0]},.0,.0,.0,.0,0)
    clients=[dict(client_id=i,train_loss=i/10,num_examples=1,training_time=.1,active_classes=2) for i in range(1,6)]
    b.add_round_summary_block(1,clients,.3,.141421356,.441421356)
    b.add_global_model_block(1,{'w':[1,2,3]},.0,.0,.0,.0,5)
    assert [(r,k) for r,k,p in tx]==[(0,'GLOBAL'),(1,'LOCAL'),(1,'VOTE'),(1,'GLOBAL')]
    assert len(b._ipfs.pins)==6 and len(b._round_cids[0])==2 and len(b._round_cids[1])==4
    for r,k,raw in tx:
        p=json.loads(raw)
        keys=['ipfs_cid'] if k!='GLOBAL' else ['ipfs_model_cid','ipfs_metrics_cid']
        assert all((x in p)==(not opt) for x in keys)
    assert len(checks)==(0 if opt else 2)
    print('PASS author payload schedule mocked:', 'optimized' if opt else 'baseline')
