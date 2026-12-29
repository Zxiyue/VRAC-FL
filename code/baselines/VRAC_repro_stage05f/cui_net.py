"""Stage05F: paper-aligned Cui, qualified DSC, original N2/QUAL, RA revocation.
Reimplementation, not author code; documented ambiguous cases and transport limits.
"""
import argparse, contextlib, csv, datetime, hashlib, json, math, multiprocessing as mp
import os, secrets, sys, time, uuid, zipfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import wire
import hf48
from verify_archive import model_hash
from shen_crypto import Group as Base,F
import ref_crypto as ref
SCALE=2**32
now=time.perf_counter
check=wire.check
def rnd(): return secrets.randbelow(F-1)+1
def raw(x):return int(x).to_bytes(32,'big')
def hashb(x):return hashlib.sha256(wire.encode(x)).digest()
def signkey(x):return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b'Cui05-sign'+raw(x)).digest())
def public(k):return k.public_key().public_bytes_raw()
def sign(k,x):return k.sign(wire.encode(x))
def valid(pk,sig,x):Ed25519PublicKey.from_public_bytes(pk).verify(sig,wire.encode(x))
def pol(a,x):return ref.evalpoly(a,x)
def coeff(xs,x=0):return ref.lagrange(xs,x)
def reconstruct(shares,t):
    check(len(shares)>=t,'insufficient shares')
    xs=sorted(map(int,shares))[:t]
    return sum(shares[str(i)]*k for i,k in zip(xs,coeff(xs)))%F
def pack(v):return b''.join(raw(x%F) for x in v)
def unpack(b,d):
    check(len(b)==32*d,'vector size')
    v=[int.from_bytes(b[i:i+32],'big') for i in range(0,len(b),32)]
    check(all(x<F for x in v),'field encoding');return v
def vsum(vs,d):
    a=[0]*d
    for v in vs:a=[(x+y)%F for x,y in zip(a,v,strict=True)]
    return a
def centered(x):return x if x<=F//2 else x-F
def fixture(i,r,d):return [((-1)**(i+k))*(i+k+r)/100 for k in range(d)]
def save(p,v):p.write_text(json.dumps(v,indent=2,allow_nan=False)+'\n')
class G(Base):
    def sum2(self,ps): 
        a=self.mul(self.Q,0)
        for p in ps:a=self.add(a,p)
        return a
    def pair(self,left,right):
        if self.kind=='reference':return ref.pairing_equal(left,right)
        def prod(pairs):
            a=None
            for p,q in pairs:
                v=self.lib.miller_loop(p,q);a=v if a is None else a*v
            return a
        return self.lib.final_verify(prod(left),prod(right))
    def proof(self,C,tau,w,u):
        return self.mul(self.add(C,self.mul(self.Q,-u)),pow((tau-w)%F,-1,F))
    def forward(self,C,tau,records):
        xs=[x['w'] for x in records];ys=[x['u'] for x in records]
        check(len(xs)==len(set(xs))>0,'identity index')
        val=sum(v*k for v,k in zip(ys,coeff(xs,tau)))%F
        den=math.prod((tau-x)%F for x in xs)%F
        pi=self.sum2(self.mul(self.decode2(a['pi']),pow(math.prod((x-y)%F for y in xs if y!=x)%F,-1,F)) for x,a in zip(xs,records))
        return self.pair([(self.G,self.add(C,self.mul(self.Q,-val)))],[(self.mul(self.G,den),pi)])
    def hf(self,vec):
        check(hasattr(self,'bases'),'HF public key missing')
        return hf48.evaluate(self,self.bases,vec)
    def reverse(self,C,tau,coords,left,z):
        h=self.add(self.hf(z),self.G)
        rhs=[(h,self.mul(C,len(coords)))]+[(self.mul(h,c['w']-tau),self.decode2(c['pi'])) for c in coords]
        return self.pair([(left,self.Q)],rhs)
    def recover(self,shares,t,*,all_providers=False):
        ids=sorted(map(int,shares));check(len(ids)>=t,'insufficient group shares')
        if not all_providers:ids=ids[:t]
        return self.sum(self.mul(self.decode(shares[str(i)]),k) for i,k in zip(ids,coeff(ids)))
    def mask(self,sk,pk,r,d):
        seed=self.encode(self.mul(self.decode(pk),sk))
        return ref.shakevec('Cui05-mask',seed.hex(),r,d)
    def seal(self,pk,m,r,label):
        # Reproducible pseudonym from fresh secret r; deterministic nonce/key only for this unique r,label.
        eph=int.from_bytes(hashlib.sha256(b'Cui05-Ephemeral'+raw(r)+label).digest(),'big')%(F-1)+1
        ep=self.encode(self.mul(self.G,eph))
        key=hashlib.sha256(b'Cui05-ECDH'+self.encode(self.mul(self.decode(pk),eph))+label).digest()
        return ep+AESGCM(key).encrypt(b'\0'*12,wire.encode(m),label)
    def open(self,sk,cipher,label):
        check(isinstance(cipher,bytes) and len(cipher)>64,'pseudonym ciphertext')
        ep=self.decode(cipher[:48]);check(not self.eq(ep,self.zero),'pseudonym point')
        key=hashlib.sha256(b'Cui05-ECDH'+self.encode(self.mul(ep,sk))+label).digest()
        return wire.decode(AESGCM(key).decrypt(b'\0'*12,cipher[48:],label))
def alias(c):return 'P'+hashlib.sha256(c['eid']).hexdigest()
def certbody(c):return {k:c[k] for k in ('eid','w','pk','sigpk')}
def gradient_digest(b):return raw(int.from_bytes(hashlib.sha512(b).digest(),'big')%F)
def uploadbody(v):return {k:v[k] for k in ('eid','w','u','hf','masked_hash')}
def signed_content(body,kind):
    # Original protocol signatures cover precisely the specified statement.
    if kind in ('N2','D1'):return body['set']
    if kind=='QUAL':return ['complaint',body['accused']]
    return body  # other signatures implement authenticated message delivery
class Actor:
    def __init__(self,cfg,http):
        self.cfg=cfg;self.http=http;self.g=G(cfg['backend']);self.id=cfg['id'];self.d=cfg['d'];self.t=cfg['t'];self.q=cfg['q'];self.L=cfg['L'];self.r=0;self.peers={};self.test_omit=set()
    def send(self,ident,path,payload,measure=True):
        return self.http.call(self.peers[ident],role(ident),path,payload,measure)
    def fan(self,ids,path,fn):
        # Sequential per sender, actual parallel independent actors; avoids L^2 client threads.
        return {i:self.send(i,path,fn(i)) for i in ids if i not in self.test_omit}
    def post(self,path,x):
        if path=='/peers':self.peers=x;return True
        if path=='/test_omit_delivery':
            # Explicit diagnostic delivery fault only; real transport exceptions still fail.
            check(set(x['ids'])<=set(self.cfg['coords']),'invalid test omission');self.test_omit=set(x['ids']);return True
        if path=='/revoke_notice':
            check(set(x)=={'eid','w','pk','revocation'} and x['revocation'] is True,'revocation notice')
            if not hasattr(self,'revocation_list'):self.revocation_list=set()
            self.revocation_list.add(alias(x));return True
        if path=='/register':
            self.priv=x;self.sk=x['sk'];self.key=signkey(self.sk);return True
        if path=='/context':
            self.ctx=x;self.C=self.g.decode2(x['C']);self.tau=x['tau'];return True
        return self.run(path,x)
    def checkcert(self,c):
        valid(self.ctx['master'],c['cert'],certbody(c))
    def signed(self,body,kind=None):return {'body':body,'sig':sign(self.key,signed_content(body,kind))}
    def checkmsg(self,id,msg,kind=None):
        valid(self.ctx['records'][id]['sigpk'],msg['sig'],signed_content(msg['body'],kind));return msg['body']
class RA(Actor):
    """Trusted registration authority (Alg.1/2, IV-F, Fig.7).
    Internal synthetic identities stay in this actor and test-control routing.
    """
    def __init__(self,cfg,http):
        super().__init__(cfg,http);self.master=rnd();self.key=signkey(self.master);self.pk=self.g.encode(self.g.mul(self.g.G,self.master))
        self.ids=cfg['clients']+cfg['coords'];self.active={};self.tsl=[];self.pending={}
        self.registered={};self.revoked={};self.ipool={};self.enrolled=set()
        self.values={i:rnd() for i in range(1,2*len(self.ids)+6)}
        self.tau=rnd();check(self.tau not in self.values,'tau collision')
        self.Ls=dict(zip(self.values,coeff(list(self.values),self.tau)));self.pool=set(self.values)
        self.C=self.g.mul(self.g.Q,sum(self.values[w]*self.Ls[w] for w in self.values)%F)
    def issue(self,id,cid=None,*,rotate_co=False):
        # Benchmark enrollment: RA authenticates against preconfigured synthetic roster.
        # No claim of real-world identity proof; stable IDs are private RA handles.
        check(id in self.ids,'unrecognized enrollee')
        if cid is None:
            check(id not in self.enrolled,'duplicate enrollee')
            cid=self.g.seal(self.pk,id,rnd(),b'cid')
        else:
            check(self.registered.get(cid,{}).get('id')==id and cid not in self.revoked,'registration status')
        w=min(self.pool);self.pool.remove(w);u=self.values[w];sk=rnd();r=rnd()
        # Appendix D Fig.7 specifies the shorter CO replacement pseudonym.
        payload=[cid,w,u,r] if rotate_co else [cid,w,u,r,sk]
        eid=self.g.seal(self.pk,payload,r,b'eid')
        c=dict(eid=eid,w=w,u=u,pk=self.g.encode(self.g.mul(self.g.G,sk)),sigpk=public(signkey(sk)))
        c['cert']=sign(self.key,certbody(c))
        return dict(c=c,sk=sk,r=r,cid=cid)
    def activate(self,id,p):
        c=p['c'];self.active[id]=p;self.enrolled.add(id)
        self.registered[p['cid']]=dict(id=id,sk=p['sk'],pk=c['pk'])
        self.ipool[c['eid']]=dict(cid=p['cid'],w=c['w'],u=c['u'],L=self.Ls[c['w']])
    def aliases(self):
        return {alias(p['c']):i for i,p in self.active.items() if i in self.cfg['clients']}
    def context(self):
        records={}
        for i,p in self.active.items():
            c=p['c'].copy();c['pi']=self.g.encode(self.g.proof(self.C,self.tau,c['w'],c.pop('u')))
            records[alias(c) if i in self.cfg['clients'] else i]=c
        return dict(records=records,C=self.g.encode(self.C),tau=self.tau,master=public(self.key),master_dh=self.pk)
    def publish(self):
        ctx=self.context()
        self.fan(list(self.active),'/context',lambda i:ctx)
        return ctx
    def run(self,path,x):
        if path=='/init':
            for i in self.ids:
                p=self.issue(i);self.activate(i,p);self.send(i,'/register',p)
            ctx=self.publish()
            t=now();k=hf48.keygen(self.g,self.d);keygen_s=now()-t
            digest=hf48.fingerprint(k);body=dict(key=k,digest=digest);packet=self.signed(body)
            t=now();ack=self.fan(self.cfg['clients'],'/hf_setup',lambda i:packet);distribution_s=now()-t
            check(all(v['digest']==digest for v in ack.values()),'HF key acknowledgement')
            ctx['hf_setup']=dict(profile=hf48.PROFILE,digest=digest,dimension=self.d,width=k['width'],public_key_bytes=len(k['bases']),keygen_s=keygen_s,distribution_s=distribution_s,client_load_s={i:v['load_s'] for i,v in ack.items()})
            return ctx
        if path=='/test_routing':
            # Test harness only; never sent in training/verification payloads.
            return {i:k for k,i in self.aliases().items()}
        if path=='/prepare':
            r=x['r'];check(r==self.r+1 and not self.pending,'RA round')
            self.prepared={j:{} for j in self.cfg['coords']};self.released=set();a=self.aliases()
            check(len(x['clients'])==len(set(x['clients'])) and set(x['clients'])<=set(a),'RA candidates')
            for k in x['clients']:
                i=a[k];prev=self.active[i];check(prev['c']['eid'] in self.ipool and prev['cid'] in self.registered,'registration status')
                p=self.issue(i,prev['cid']);self.pending[k]=p
                polys=[[v]+[rnd() for _ in range(self.t-1)] for v in [p['c']['w'],p['c']['u'],p['r'],p['sk']]]
                proof=self.g.encode(self.g.proof(self.C,self.tau,prev['c']['w'],prev['c']['u']))
                for j in self.prepared:
                    self.prepared[j][k]=dict(values=[pol(a,int(j[1:])) for a in polys],cert=p['c']['cert'],pi=proof)
            return True
        if path=='/release':
            # Alg.3 step14: coordinator requests its already-prepared shares AFTER local N2 quorum.
            j=x['sender'];check(x['r']==self.r+1 and j in self.prepared and j not in self.released,'RA release')
            check(set(x['n2'])<=set(self.pending),'RA release set');self.released.add(j)
            return {i:self.prepared[j][i] for i in x['n2']}
        if path=='/commit':
            check(x['r']==self.r+1,'RA commit round')
            accepted=x['clients'];revoked=x['revoked'];rotate=x['rotate']
            check(set(accepted)<=set(self.pending) and set(revoked)<=set(self.pending) and not set(accepted)&set(revoked) and set(rotate)<=set(self.cfg['coords']),'RA commit set')
            a=self.aliases();old=self.g.encode(self.C);notices=[];revealed=0;decryptions=0;renewed=0
            def retire(i,p,action):
                prev=self.active[i];c=prev['c'];w=c['w'];u=rnd();delta=(u-self.values[w])%F
                self.C=self.g.add(self.C,self.g.mul(self.g.Q,delta*self.Ls[w]));self.values[w]=u;self.pool.add(w)
                del self.ipool[c['eid']]
                # Full old/new TSL mapping remains private at RA, not written to archive.
                self.tsl.append(dict(r=x['r'],action=action,old=dict(eid=c['eid'],w=w,u=c['u'],L=self.Ls[w]),new=dict(eid=p['c']['eid'],w=p['c']['w'],u=p['c']['u'],L=self.Ls[p['c']['w']]) if p else None,uN=u))
                if p is None:del self.active[i]
                else:self.activate(i,p)
            for k,p in self.pending.items():
                i=a[k];prev=self.active[i]
                if k in accepted:
                    retire(i,p,'renew');renewed+=1
                else:
                    self.pool.add(p['c']['w'])
                    if k in revoked:
                        # IV-F two actual ES.Dec calls, only RA sees plaintext identity.
                        e=self.g.open(self.master,prev['c']['eid'],b'eid');decryptions+=1
                        check(e==[prev['cid'],prev['c']['w'],prev['c']['u'],prev['r'],prev['sk']],'revocation pseudonym')
                        cid=e[0];real=self.g.open(self.master,cid,b'cid');decryptions+=1
                        check(real==i and self.registered[cid]['id']==real,'revocation real identity')
                        entry=self.registered.pop(cid);self.revoked[cid]=dict(id=real,pk=entry['pk'],sk=entry['sk'],revocation=True)
                        notices.append(dict(eid=prev['c']['eid'],w=prev['c']['w'],pk=prev['c']['pk'],revocation=True));revealed+=1
                        retire(i,None,'revoke')
            for i in rotate:
                prev=self.active[i]
                cid=self.g.open(self.master,prev['c']['eid'],b'eid')[0]
                check(cid==prev['cid'],'CO rotation pseudonym')
                p=self.issue(i,cid,rotate_co=True);retire(i,p,'co_rotate');self.send(i,'/register',p)
            # RevokSet private, broadcast ONLY paper public revocation details.
            for n in notices:self.fan(list(self.active),'/revoke_notice',lambda _:n)
            self.pending={};self.prepared={};self.r=x['r']
            ctx=self.publish()
            return dict(ctx=ctx,old_commitment=old,new_commitment=ctx['C'],pool_active=len(self.active),pool_free=len(self.pool),tsl_count=len(self.tsl),revoked=revoked,rotated=rotate,renewed=renewed,revealed=revealed,revocation_decryptions=decryptions,revocation_notices=len(notices),registration_count=len(self.registered),revoked_registry_count=len(self.revoked),identity_releases=len(self.released))
        if path=='/diagnostic':
            # Explicit off-clock invariant check, not a required protocol operation.
            check(self.g.eq(self.C,self.g.mul(self.g.Q,sum(self.values[w]*self.Ls[w] for w in self.values)%F)),'commit update mismatch')
            check(set(self.pool).isdisjoint({v['c']['w'] for v in self.active.values()}) and len(self.pool)+len(self.active)==len(self.values),'pool invariant')
            check(len(self.ipool)==len(self.active)==len(self.registered) and set(self.registered).isdisjoint(self.revoked),'registry invariant')
            return True
        raise ValueError('invalid RA route')
class CO(Actor):
    def __init__(self,cfg,http):
        super().__init__(cfg,http);self.deals={};self.d1={};self.n2={};self.uploads={};self.updates={};self.keyshares={};self.offline=False;self.complaints={};self.answers={};self.qual_complaints={}
    def valid_deal(self,b):
        H=self.g.hashpoint('Cui05-DSC-H');j=int(b['to'][1:])
        if len(b['items'])!=len(self.clients):return False
        for item in b['items']:
            lhs=self.g.add(self.g.mul(self.g.G,item['a']),self.g.mul(H,item['b']))
            rhs=self.g.sum(self.g.mul(self.g.decode(c),pow(j,k,F)) for k,c in enumerate(item['com']))
            if not self.g.eq(lhs,rhs):return False
        return True
    def run(self,path,x):
        if path=='/resume':
            self.offline=False
            if 'r' in x:check(x['r'] in (self.r,self.r+1),'resume round');self.r=x['r']
            return True
        if path=='/go_offline':self.offline=True;return True
        check(not self.offline,'co offline')
        if path=='/clear_keyshares':
            for j in x['ids']:self.keyshares.pop(j,None)
            return True
        if path=='/keyshare':
            b=self.checkmsg(x['body']['sender'],x);check(b['to']==self.id,'keyshare recipient')
            check(b['sender'] not in self.keyshares,'duplicate key share');self.keyshares[b['sender']]=b['share'];return True
        if path=='/keydeal':
            a=[self.sk]+[rnd() for _ in range(self.t-1)]
            self.fan(self.cfg['coords'],'/keyshare',lambda j:self.signed(dict(sender=self.id,to=j,share=pol(a,int(j[1:])))))
            return True
        if path=='/begin':
            check(x['r']==self.r+1,'CO round');self.r=x['r'];self.clients=x['clients'];self.deals={};self.deal_packets={};self.d1={};self.n2={};self.uploads={};self.complaints={};self.answers={};self.qual_complaints={};self.n1=None;self.accepted=None;self.qual=None;self.proposed=None;self.n2_confirmed=False
            return True
        if path=='/deal':
            b=self.checkmsg(x['body']['sender'],x);check(b['to']==self.id and b['r']==self.r and b['sender'] not in self.deals,'DSC envelope')
            self.deals[b['sender']]=b;self.deal_packets=getattr(self,'deal_packets',{});self.deal_packets[b['sender']]=x;return True
        if path=='/distribute':
            H=self.g.hashpoint('Cui05-DSC-H')
            data=[]
            for k in range(len(self.clients)):
                a=[self.priv['c']['u'] if k==0 else rnd()]+[rnd() for _ in range(self.t-1)]
                b=[rnd() for _ in range(self.t)]
                com=[self.g.encode(self.g.add(self.g.mul(self.g.G,v),self.g.mul(H,w))) for v,w in zip(a,b)]
                data.append((a,b,com))
            self.original={j:dict(sender=self.id,to=j,r=self.r,items=[dict(a=pol(a,int(j[1:])),b=pol(b,int(j[1:])),com=c) for a,b,c in data]) for j in self.cfg['coords']}
            self.fault=x.get('fault')
            def packet(j):
                import copy
                b=copy.deepcopy(self.original[j])
                if self.id=='E1' and j=='E2' and self.fault in ('dsc_repair','dsc_bad_answer'):b['items'][0]['a']=(b['items'][0]['a']+1)%F
                return self.signed(b)
            self.fan(self.cfg['coords'],'/deal',packet)
            return True
        if path=='/d1':
            b=self.checkmsg(x['body']['sender'],x,'D1');check(b['r']==self.r and b['sender'] not in self.d1,'D1 replay');self.d1[b['sender']]=b['set'];return True
        if path=='/complaint':
            b=self.checkmsg(x['body']['sender'],x);check(b['r']==self.r,'complaint round')
            accused=b['accused'];recipient=b['sender']
            check(accused in self.cfg['coords'] and recipient in self.cfg['coords'],'complaint roster')
            self.complaints[(accused,recipient)]=b;return True
        if path=='/answer':
            b=self.checkmsg(x['body']['sender'],x);key=(b['sender'],b['recipient'])
            check(b['r']==self.r and key in self.complaints,'answer without complaint')
            self.answers[key]=b;return True
        if path=='/dsc_check':
            bad=[j for j,b in self.deals.items() if not self.valid_deal(b)]
            check(len(self.deals)-len(bad)>=self.q,'insufficient valid DSC shares')
            for j in bad:
                self.fan(self.cfg['coords'],'/complaint',lambda _:self.signed(dict(sender=self.id,accused=j,r=self.r)))
            return len(bad)
        if path=='/dsc_answer':
            import copy
            for (accused,recipient) in list(self.complaints):
                if accused!=self.id:continue
                b=copy.deepcopy(self.original[recipient])
                if self.fault=='dsc_bad_answer':b['items'][0]['a']=(b['items'][0]['a']+1)%F
                self.fan(self.cfg['coords'],'/answer',lambda _:self.signed(dict(sender=self.id,r=self.r,recipient=recipient,deal=b)))
            return True
        if path=='/dsc_vote':
            excluded=set()
            for (j,recipient),c in self.complaints.items():
                ans=self.answers.get((j,recipient));original=self.deals.get(j)
                if not ans or not original or not self.valid_deal(ans['deal']) or ans['deal']['sender']!=j or ans['deal']['to']!=recipient or ans['deal']['r']!=self.r or [v['com'] for v in ans['deal']['items']]!=[v['com'] for v in original['items']]:excluded.add(j)
                elif recipient==self.id:self.deals[j]=ans['deal']
            for j in self.cfg['coords']:
                if sum(a==j for a,b in self.complaints)>self.q:excluded.add(j)
            self.qualified=[j for j in self.cfg['coords'] if j in self.deals and j not in excluded]
            self.fan(self.cfg['coords'],'/d1',lambda j:self.signed(dict(sender=self.id,r=self.r,set=self.qualified),'D1'))
            return dict(complaints=len(self.complaints),excluded=sorted(excluded))
        if path=='/dsc_finish':
            check(sum(v==self.qualified for v in self.d1.values())>=self.q,'D1 quorum')
            check(len(self.qualified)>=self.q,'DSC qualified threshold')
            self.shares=[sum(self.deals[j]['items'][k]['a'] for j in self.qualified)%F for k in range(len(self.clients))]
            self.deals={};self.original={};self.deal_packets={};return dict(qualified=self.qualified,quorum=sum(v==self.qualified for v in self.d1.values()))
        if path=='/upload':
            id=x['id'];check(id not in getattr(self,'revocation_list',set()) and id in self.ctx['records'],'revoked identity');c=self.ctx['records'][id];self.checkcert(dict(eid=x['eid'],w=x['w'],pk=c['pk'],sigpk=c['sigpk'],cert=x['cert']))
            check(id in self.clients and x['r']==self.r and id not in self.uploads,'upload replay')
            check(id==alias(x) and x['eid']==c['eid'] and x['w']==c['w'],'identity mismatch')
            check(gradient_digest(x['masked'])==x['masked_hash'],'masked digest')
            valid(c['sigpk'],x['sig'],uploadbody(x));self.g.decode(x['hf']);unpack(x['masked'],self.d)
            self.uploads[id]=x;return True
        if path=='/n2':
            b=self.checkmsg(x['body']['sender'],x,'N2');check(b['r']==self.r and b['sender'] not in self.n2,'N2 replay');self.n2[b['sender']]=b['set'];return True
        if path=='/forward':
            self.n1=[i for i in self.clients if i in self.uploads];check(len(self.n1)>1,'client quorum')
            def rec(i):return dict(self.ctx['records'][i],u=self.uploads[i]['u'])
            # Eq3 batch first; individual verification identifies N3 only on failure.
            self.accepted=self.n1.copy() if self.g.forward(self.C,self.tau,[rec(i) for i in self.n1]) else [i for i in self.n1 if self.g.forward(self.C,self.tau,[rec(i)])]
            check(len(self.accepted)>1,'client quorum')
            self.fan(self.cfg['coords'],'/n2',lambda j:self.signed(dict(sender=self.id,r=self.r,set=self.accepted),'N2'))
            return True
        if path=='/confirm_n2':
            # Original quorum only. No expanded N2 certificate to client or RA.
            q=sum(v==self.accepted for v in self.n2.values())
            check(q>=self.q,'N2 quorum')
            self.updates=self.send('RA','/release',dict(sender=self.id,r=self.r,n2=self.accepted))
            check(set(self.updates)==set(self.accepted),'identity release set');self.n2_confirmed=True
            return dict(n1=self.n1,n2=self.accepted,n2_quorum=q)
        if path=='/qual_notice':
            check(set(x['proposed'])<=set(self.cfg['coords']),'QUAL notice')
            self.proposed=list(x['proposed']);self.qual=self.proposed.copy();return True
        if path=='/qual_complaint':
            b=self.checkmsg(x['body']['sender'],x,'QUAL')
            check(b['r']==self.r and b['sender']==b['accused'],'QUAL complaint')
            # No new peer signatures: each recipient verifies the accused's original signature.
            self.qual_complaints[b['sender']]=x;return True
        if path=='/qual_complain':
            check(self.proposed is not None and self.id in self.proposed,'QUAL complaint not needed')
            peers=[j for j in self.cfg['coords'] if j not in self.proposed]
            packet=self.signed(dict(sender=self.id,r=self.r,accused=self.id),'QUAL')
            acks=self.fan(peers,'/qual_complaint',lambda _:packet)
            confirmations=sum(v is True for v in acks.values());check(confirmations>=self.q,'QUAL complaint quorum')
            self.qual_complaints[self.id]=packet
            return dict(accused=self.id,confirmations=confirmations)
        if path=='/finalize':
            check(self.n2_confirmed,'N2 quorum')
            check(self.proposed is not None and set(x['qual'])<=set(self.proposed),'QUAL set')
            check(set(self.proposed)-set(x['qual'])<=set(self.qual_complaints),'QUAL correction without complaint')
            self.qual=x['qual']
            # Client indices are current-round positions, not stable client identities.
            ids=list(range(1,len(self.n1)+1));cs=coeff(ids)
            betas={i:pol(self.shares[:len(self.n1)],k)*a%F for i,k,a in zip(self.n1,ids,cs)}
            ver={i:self.g.encode(self.g.add(self.g.mul(self.g.decode(self.uploads[i]['hf']),self.shares[0]),self.g.mul(self.g.G,betas[i]))) for i in self.accepted}
            lam=pack(vsum((self.g.mask(self.sk,self.ctx['records'][i]['pk'],self.r,self.d) for i in self.accepted),self.d))
            gamma=self.g.encode(self.g.mul(self.g.G,sum(betas[i] for i in self.n1 if i not in self.accepted)%F))
            self.fan(self.accepted,'/share',lambda i:self.signed(dict(sender=self.id,r=self.r,to=i,update={k:self.updates[i][k] for k in ('values','cert')},gamma=gamma)))
            body=dict(sender=self.id,r=self.r,n2=self.accepted,masked={i:self.uploads[i]['masked'] for i in self.accepted},ver=ver,lam=lam,recovery={j:self.keyshares[j] for j in self.qual})
            if self.qualified!=self.cfg['coords']:body['qualified']=self.qualified
            return self.signed(body)
        if path=='/revoked_probe':
            check(x['id'] not in self.ctx['records'],'revocation failed')
            try:self.run('/upload',self.uploads[x['id']])
            except ValueError as e:check(str(e)=='revoked identity','unexpected replay rejection');return True
            raise ValueError('revoked upload accepted')
        raise ValueError('invalid CO route')
class Client(Actor):
    def __init__(self,cfg,http):
        super().__init__(cfg,http);self.model=cfg['initial'];self.shares={};self.dataset=None
    def run(self,path,x):
        if path=='/hf_setup':
            t=now();check(not hasattr(self.g,'bases') and self.r==0,'HF repeated setup')
            body=x['body'];valid(self.ctx['master'],x['sig'],body)
            k=body['key'];check(hf48.fingerprint(k)==body['digest'],'HF digest mismatch')
            self.g.bases=hf48.load(self.g,k,self.d);self.hf_digest=body['digest']
            return dict(digest=self.hf_digest,load_s=now()-t)
        if path=='/begin':
            check(hasattr(self.g,'bases'),'HF public key missing')
            check(x['r']==self.r+1,'client round');self.r=x['r'];self.shares={};return True
        if path=='/train':
            t=now()
            if self.cfg['fixture']:z=fixture(int(self.id[1:]),self.r,self.d)
            else:
                import torch
                from torch.utils.data import Subset
                from vrac import fl
                from vrac.legacy_execution import round_client_seed
                torch.set_num_threads(1)
                if self.dataset is None:self.dataset=fl.dataset('mnist',self.cfg['data'],False)[0]
                mod=fl.make_tinycnn();fl.restore(mod,self.model)
                mod=fl.local_train(mod,Subset(self.dataset,self.cfg['part']),epochs=1,batch_size=32,lr=.15,seed=round_client_seed(2026,self.r,int(self.id[1:]),'reference_v5'),device=self.cfg['device'])
                z=[a-b for a,b in zip(fl.vector(mod),self.model)][:self.d]
            train=now()-t;t=now()
            check(len(z)==self.d and all(math.isfinite(v) and abs(v)<=100 for v in z),'gradient bound')
            q=[round(v*SCALE)%F for v in z];hf=self.g.encode(self.g.hf(q))
            masked=pack(vsum([q]+[self.g.mask(self.sk,self.ctx['records'][j]['pk'],self.r,self.d) for j in self.cfg['coords']],self.d))
            c=self.priv['c'];b=dict(r=self.r,id=alias(c),eid=c['eid'],w=c['w'],u=c['u'],hf=hf,masked_hash=gradient_digest(masked),masked=masked)
            b['cert']=c['cert']
            if x.get('tamper') in ('identity','revoke') and self.id=='C1':b['u']=(b['u']+1)%F
            b['sig']=sign(self.key,uploadbody(b))
            if x.get('tamper')=='mask' and self.id=='C1':b['masked']=bytes([b['masked'][0]^1])+b['masked'][1:]
            crypto=now()-t;t=now()
            self.fan(self.cfg['coords'],'/upload',lambda j:b)
            return dict(train_s=train,crypto_s=crypto,upload_s=now()-t)
        if path=='/share':
            b=self.checkmsg(x['body']['sender'],x);check(b['r']==self.r and b['to']==alias(self.priv['c']) and b['sender'] not in self.shares,'share replay')
            self.shares[b['sender']]=b;return True
        if path=='/verify':
            t=now();z=unpack(x['aggregate'],self.d);check(len(self.shares)>=self.t,'missing identity shares')
            gam=self.g.recover({j[1:]:v['gamma'] for j,v in self.shares.items()},self.t)
            lhs=self.g.add(gam,self.g.decode(x['ver']))
            check(self.g.reverse(self.C,self.tau,[self.ctx['records'][j] for j in x.get('qualified',self.cfg['coords'])],lhs,z),'Eq4 failed')
            check(all(abs(centered(v))<=len(x['n2'])*100*SCALE for v in z),'aggregate bound')
            # Appendix D: recover 4 secrets locally, reproduce pseudonym and check RA signature.
            vals=[reconstruct({j[1:]:v['update']['values'][k] for j,v in self.shares.items()},self.t) for k in range(4)]
            w,u,r,sk=vals;cid=self.priv['cid']
            eid=self.g.seal(self.ctx['master_dh'],[cid,w,u,r,sk],r,b'eid')
            c=dict(eid=eid,w=w,u=u,pk=self.g.encode(self.g.mul(self.g.G,sk)),sigpk=public(signkey(sk)))
            sigs={v['update']['cert'] for v in self.shares.values()};check(len(sigs)==1,'identity certificate mismatch');c['cert']=next(iter(sigs));self.checkcert(c)
            self.priv=dict(c=c,sk=sk,r=r,cid=cid);self.sk=sk;self.key=signkey(sk)
            self.model=[a+centered(v)/(len(x['n2'])*SCALE) for a,v in zip(self.model,z)]+self.model[self.d:]
            return dict(hash=model_hash(self.model),verify_s=now()-t,updated_identity=True,hf_digest=self.hf_digest)
        if path=='/snapshot':return self.model
        raise ValueError('invalid client route')
def role(id):return 'RA' if id=='RA' else 'CO' if id.startswith('E') else 'CLIENT'
class Runner:
    def __init__(self,a,initial,parts):
        self.a=a;self.g=G(a.backend);self.d=a.diagnostic_coordinates or len(initial);self.clients=['C'+str(i) for i in range(1,6)];self.coords=['E'+str(i) for i in range(1,a.coordinators+1)]
        l=(a.coordinators-1)//3;self.t=l+1;self.q=2*l+1
        self.ctx=mp.get_context('spawn');self.count=self.ctx.Array('Q',len(wire.EDGES)+len(wire.ROUTES));self.token=secrets.token_hex(32);self.http=wire.HTTP('CS',self.count,self.token,a.timeout)
        self.ps=[];self.urls={};self.pids={'CS':os.getpid()};self.initial=initial;self.parts=parts
    def __enter__(self):
        try:
            for id in ['RA']+self.coords+self.clients:
                cfg=dict(id=id,backend=self.a.backend,L=len(self.coords),d=self.d,t=self.t,q=self.q,clients=self.clients if id=='RA' else [],coords=self.coords,initial=self.initial if id in self.clients else None,part=self.parts.get(id[1:]),fixture=self.a.fixture,data=self.a.data,device=self.a.device)
                x,y=self.ctx.Pipe(False);p=self.ctx.Process(target=wire.start,args=(RA if id=='RA' else CO if id in self.coords else Client,cfg,role(id),self.count,self.token,self.a.timeout,y));p.start();y.close();self.ps.append(p)
                check(x.poll(self.a.timeout),'actor startup timeout');v=x.recv();x.close();check('url'in v,'actor startup failure');self.urls[id]=v['url'];self.pids[id]=v['pid']
            for id in self.urls:
                peers=self.urls if id=='RA' else {j:self.urls[j] for j in ['RA']+self.coords}
                self.call(id,'/peers',peers,False)
            t=now();self.public=self.call('RA','/init',{});self.hf_setup=self.public.pop('hf_setup');self.parallel(self.coords,'/keydeal',{})
            self.setup=dict(setup_s=now()-t,setup_http_bytes=sum(self.count[:len(wire.EDGES)]),actor_pids=self.pids,threshold=self.t,quorum=self.q,pool_size=len(self.public['records']),hf=self.hf_setup)
            return self
        except BaseException:self.__exit__(None,None,None);raise
    def __exit__(self,*_):
        for p in self.ps:
            if p.is_alive():p.terminate()
        for p in self.ps:p.join(5)
        for p in self.ps:
            if p.is_alive():p.kill();p.join()
    def call(self,id,path,data,measure=True):return self.http.call(self.urls[id],role(id),path,data,measure)
    def parallel(self,ids,path,data):
        with ThreadPoolExecutor(max_workers=min(32,len(ids))) as e:
            jobs={i:e.submit(self.call,i,path,data) for i in ids};return {i:j.result() for i,j in jobs.items()}
    def reset_count(self):
        with self.count.get_lock():
            for i in range(len(self.count)):self.count[i]=0
    def round(self,r,tamper=None):
        # The controller knows endpoint/seed mapping for reproducible experiments.
        # Protocol data use fresh aliases; endpoint unlinkability is NOT claimed.
        starting_model=self.model[:] if hasattr(self,'model') else self.initial[:]
        routing=self.call('RA','/test_routing',{},False)
        active=sorted(routing[i] for i in self.clients);physical={routing[i]:i for i in self.clients}
        peers={j:self.urls[j] for j in ['RA']+self.coords}
        peers.update({k:self.urls[i] for k,i in physical.items()})
        for j in self.coords:self.call(j,'/peers',peers,False)
        fault=self.a.fault if r==1 else 'none'
        early=self.coords[-self.a.drop_count:] if fault=='co_dropout_early' else []
        participants=[j for j in self.coords if j not in early]
        # Simulate a logical omission at the delivery layer, not a claimed network
        # discovery algorithm and not a trusted online list fed to the protocol.
        if early:
            self.parallel(early,'/go_offline',{})
            for j in participants+self.clients:self.call(j,'/test_omit_delivery',dict(ids=early),False)
        self.reset_count();t=now();phase={}
        def mark(name,start):phase[name]=now()-start
        def logical_parallel(ids,path,data):
            out=self.parallel([physical[k] for k in ids],path,data);return {k:out[physical[k]] for k in ids}
        self.parallel(participants+self.clients,'/begin',dict(r=r,clients=active))
        self.call('RA','/prepare',dict(r=r,clients=active));mark('identity_prepare_s',t)
        s=now();uploaders=[k for k in active if not (fault=='client_dropout' and physical[k]=='C1')]
        def dsc():
            dealers=participants[1:] if fault=='dsc_missing_dealer' else participants
            if fault=='dsc_below_threshold':dealers=participants[self.t:]
            self.parallel(dealers,'/distribute',dict(fault=fault));self.parallel(participants,'/dsc_check',{})
            self.parallel(dealers,'/dsc_answer',{});votes=self.parallel(participants,'/dsc_vote',{})
            done=self.parallel(participants,'/dsc_finish',{});return votes,done
        with ThreadPoolExecutor(max_workers=2) as e:
            d=e.submit(dsc);train=e.submit(logical_parallel,uploaders,'/train',dict(tamper='revoke' if fault=='client_revoke' else tamper));(dv,dsc_done)=d.result();ct=train.result()
        mark('parallel_training_dsc_s',s)
        s=now()
        # Algorithm 3: signatures exchanged before local quorum confirmation / release.
        self.parallel(participants,'/forward',{});sets=self.parallel(participants,'/confirm_n2',{})
        from collections import Counter
        n2tuple,n2votes=Counter(tuple(v['n2']) for v in sets.values()).most_common(1)[0]
        check(n2votes>=self.q,'N2 quorum')
        selected=next(v for v in sets.values() if tuple(v['n2'])==n2tuple);n2=list(n2tuple);n1=selected['n1'];revoked=[i for i in n1 if i not in n2]
        if tamper=='identity':check(not revoked,'Eq3 failed')
        # Logical late dropouts are harness-controlled delivery omissions; not protocol evidence.
        dropped=self.coords[-self.a.drop_count:] if fault=='co_dropout' else early.copy()
        if fault=='below_quorum':dropped=self.coords[-(len(self.coords)-self.q+1):]
        reachable=[j for j in self.coords if j not in dropped]
        if dropped and not early:self.parallel(dropped,'/go_offline',{})
        check(len(reachable)>=self.q,'coordinator quorum')
        proposed=dropped+([reachable[0]] if fault=='false_qual' else [])
        # Send proposed QUAL to reachable actors (including falsely accused online actor).
        self.parallel(reachable,'/qual_notice',dict(proposed=proposed))
        complaints={}
        for j in proposed:
            if j in reachable:
                c=self.call(j,'/qual_complain',{})
                check(c['accused']==j and c['confirmations']>=self.q,'QUAL complaint quorum');complaints[j]=c['confirmations']
        qual=[j for j in proposed if j not in complaints];online=[j for j in self.coords if j not in qual]
        check(set(online)==set(reachable),'QUAL harness delivery mismatch')
        rows=self.parallel(online,'/finalize',dict(qual=qual))
        for j,v in rows.items():
            valid(self.public['records'][j]['sigpk'],v['sig'],v['body'])
            check(v['body']['sender']==j and v['body']['r']==r and v['body']['n2']==n2 and set(v['body']['recovery'])==set(qual),'result set')
        vals={j:v['body'] for j,v in rows.items()}
        qualified=list(vals[online[0]].get('qualified',self.coords))
        check(all(v.get('qualified',self.coords)==qualified for v in vals.values()),'DSC provider set disagreement')
        check(len(qualified)>=self.q,'DSC qualified threshold')
        first=vals[online[0]]['masked'];check(all(v['masked']==first for v in vals.values()),'masked gradients disagree')
        cs_compute_start=now()
        agg=vsum((unpack(v,self.d) for v in first.values()),self.d)
        masks=[unpack(v['lam'],self.d) for v in vals.values()]
        for j in qual:
            sk=reconstruct({k[1:]:v['recovery'][j] for k,v in vals.items()},self.t)
            check(self.g.encode(self.g.mul(self.g.G,sk))==self.public['records'][j]['pk'],'recovered key mismatch')
            masks.append(vsum((self.g.mask(sk,self.public['records'][i]['pk'],r,self.d) for i in n2),self.d))
        z=[(a-b)%F for a,b in zip(agg,vsum(masks,self.d))]
        # Alg.4 steps19-20: ALL auxiliary verification providers; thresholds only for actual secret recovery.
        ver=self.g.sum(self.g.recover({j[1:]:v['ver'][i] for j,v in vals.items()},self.t,all_providers=True) for i in n2)
        cs_compute_s=now()-cs_compute_start
        mark('forward_aggregate_s',s)
        if tamper=='aggregate':z[0]=(z[0]+1)%F
        s=now()
        # Appendix B qualified-dealer interpretation: reverse Eq4 binds sum of actual
        # DSC contributors. Normal path qualified==D, no extra message field.
        payload=dict(aggregate=pack(z),ver=self.g.encode(ver),n2=n2)
        if qualified!=self.coords:payload['qualified']=qualified
        v=logical_parallel(n2,'/verify',payload)
        check(len({x['hash'] for x in v.values()})==1,'model consensus')
        check(all(x['hf_digest']==self.hf_setup['digest'] for x in v.values()),'HF key consistency');mark('reverse_verify_s',s)
        s=now();oldkeys={j:self.public['records'][j]['pk'] for j in qual}
        if qual:self.parallel(qual,'/resume',dict(r=r))
        if early:
            # Delivery-layer fault ends; rejoining coordinators receive renewed key shares.
            for j in participants+self.clients:self.call(j,'/test_omit_delivery',dict(ids=[]),False)
        p=self.call('RA','/commit',dict(r=r,clients=n2,revoked=revoked,rotate=qual));self.public=p.pop('ctx');check(p['old_commitment']!=p['new_commitment'],'commit unchanged')
        if qual:
            check(all(self.public['records'][j]['pk']!=oldkeys[j] for j in qual),'key rotation failed')
            self.parallel(self.coords,'/clear_keyshares',dict(ids=qual));self.parallel(qual,'/keydeal',{})
        mark('identity_commit_s',s)
        # Stop measurement before test-only model reads, RA invariant checks, independent oracle.
        wall=now()-t;http_bytes=sum(self.count[:len(wire.EDGES)]);edges=dict(zip(wire.EDGES,self.count[:len(wire.EDGES)]));routes=dict(zip(wire.ROUTES,self.count[len(wire.EDGES):]));check(sum(routes.values())==http_bytes,'route byte count');s=now()
        self.model=self.call(physical[n2[0]],'/snapshot',{},False)
        h=model_hash(self.model);check(all(a['hash']==h for a in v.values()),'archived model mismatch')
        check(self.call('RA','/diagnostic',{},False),'RA invariant')
        for i in revoked:
            for j in self.coords:check(self.call(j,'/revoked_probe',dict(id=i),False),'revoked replay')
        newrouting=self.call('RA','/test_routing',{},False)
        check(all(newrouting[physical[k]]!=k for k in n2),'identity alias not renewed')
        check(all(physical[k] not in newrouting for k in revoked),'revoked alias retained')
        diag_s=now()-s
        # Independent replay diagnostic. No private updates collected from actors.
        oracle_s=0.;oracle_error=None;oracle_exact=None
        if self.a.fixture or self.a.oracle:
            ts=now()
            if self.a.fixture:
                terms=[[round(fixture(int(physical[i][1:]),r,self.d)[k]*SCALE)%F for k in range(self.d)] for i in n2]
            else:
                from torch.utils.data import Subset
                from vrac import fl
                from vrac.legacy_execution import round_client_seed
                train=fl.dataset('mnist',self.a.data,False)[0];terms=[]
                for k in n2:
                    i=physical[k];m=fl.make_tinycnn();fl.restore(m,starting_model)
                    m=fl.local_train(m,Subset(train,self.parts[i[1:]]),epochs=1,batch_size=32,lr=.15,seed=round_client_seed(2026,r,int(i[1:]),'reference_v5'),device=self.a.device)
                    terms.append([round((a-b)*SCALE)%F for a,b in zip(fl.vector(m),starting_model)][:self.d])
            expect=vsum(terms,self.d);diff=max(abs(centered((a-b)%F)) for a,b in zip(z,expect,strict=True))
            oracle_s=now()-ts;oracle_exact=diff==0;oracle_error=diff/SCALE/len(n2)
            check(oracle_error<= (0 if self.a.fixture else 1e-7),'plaintext replay discrepancy')
        self.clients=[physical[k] for k in n2]
        return dict(round=r,wall_clock_s=wall,cs_aggregate_compute_s=cs_compute_s,diagnostic_s=diag_s,oracle_s=oracle_s,oracle_max_abs_error=oracle_error,oracle_exact=oracle_exact,phases=phase,client_train=ct,client_verify=v,verified_clients=len(v),dsc_dealers=len(qualified),dsc_qualified=qualified,dsc_quorum_min=min(x['quorum'] for x in dsc_done.values()),quorum=self.q,n2_quorum_min=min(x['n2_quorum'] for x in sets.values()),identity_updates=len(v),identity_releases=p['identity_releases'],identity_aliases_renewed=len(n2),hash=h,http_bytes=http_bytes,bytes_by_direction=edges,bytes_by_route=routes,pool_active=p['pool_active'],pool_free=p['pool_free'],tsl_count=p['tsl_count'],revocation_decryptions=p['revocation_decryptions'],revocation_notices=p['revocation_notices'],revoked_registry_count=p['revoked_registry_count'],fault=fault,n0=active,n1=n1,n2=n2,n3=revoked,qual=qual,qual_proposed=proposed,qual_complaint_confirmations=complaints,qual_unconditional_votes=0,ver_provider_count=len(vals),ver_combination_terms=len(vals)*len(n2),recovered_keys=len(qual),rotated_keys=len(qual),dsc_votes=dv,revoked_replay_rejected=len(revoked),recovery_threshold=self.t,online_coordinators=len(online))
def main():
    p=argparse.ArgumentParser();p.add_argument('--home',default='/root/VRAC');p.add_argument('--data',default='/root/VRAC/data');p.add_argument('--device',default='cuda:0');p.add_argument('--kind',choices=['iid','noniid'],default='iid');p.add_argument('--rounds',type=int,default=2);p.add_argument('--coordinators',type=int,default=4);p.add_argument('--backend',choices=['native','reference'],default='reference');p.add_argument('--fixture',action='store_true');p.add_argument('--fixture-d',type=int,default=3);p.add_argument('--tamper',choices=['aggregate','identity','mask']);p.add_argument('--diagnostic-coordinates',type=int,default=0);p.add_argument('--timeout',type=int,default=14400);p.add_argument('--allow-adapted-fl',action='store_true');p.add_argument('--fault',choices=['none','co_dropout','co_dropout_early','false_qual','below_quorum','client_dropout','client_revoke','dsc_repair','dsc_bad_answer','dsc_missing_dealer','dsc_below_threshold'],default='none');p.add_argument('--drop-count',type=int,default=1);p.add_argument('--allow-fault-fl',action='store_true');p.add_argument('--oracle',action='store_true')
    a=p.parse_args();check(a.coordinators>=4 and (a.coordinators-1)%3==0 and a.rounds>0,'invalid cluster/rounds')
    check(a.fixture or a.diagnostic_coordinates or a.allow_adapted_fl and a.backend=='native','full FL experimental only: native + --allow-adapted-fl');check(not a.tamper or a.fixture and a.rounds==1,'tamper fixture only')
    check(not a.diagnostic_coordinates or (not a.fixture and a.rounds==1 and 1<=a.diagnostic_coordinates<6794),'diagnostic must be one round, proper prefix')
    check(1<=a.drop_count<a.coordinators and (a.fault=='none' or a.fixture or a.allow_fault_fl and a.allow_adapted_fl and a.backend=='native') and (not a.tamper or a.fault=='none'),'fault gate requires fixture or explicit native full-model opt-in')
    os.umask(0o077);tag='cui05f_'+a.kind+'_'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ_')+uuid.uuid4().hex[:8];out=Path(a.home)/'outputs/repro_stage05f'/tag;out.mkdir(parents=True);start=now();status='FAIL';completed=0;current_round=0
    try:
        save(out/'config.json',dict(**vars(a),scope='network_fixture' if a.fixture else 'mnist_prefix_DIAGNOSTIC' if a.diagnostic_coordinates else 'paper_aligned_full_fl_PENDING_ADMISSION',HF=hf48.PROFILE,qualification='reference [48] G1 projection; logical delivery faults; D1 subset Eq4 interpretation; synthetic RA enrollment and loopback transport; no author code or security certification'))
        def read_limit(path):
            try:return Path(path).read_text().strip()
            except OSError:return None
        import socketserver,platform,resource
        transport=dict(python=sys.version,platform=platform.platform(),default_queue=socketserver.TCPServer.request_queue_size,configured_queue=wire.LISTEN_BACKLOG,somaxconn=read_limit('/proc/sys/net/core/somaxconn'),tcp_abort_on_overflow=read_limit('/proc/sys/net/ipv4/tcp_abort_on_overflow'),nofile=list(resource.getrlimit(resource.RLIMIT_NOFILE)),cpu_affinity=len(os.sched_getaffinity(0)),cpu_max=read_limit('/sys/fs/cgroup/cpu.max'),automatic_retries=False,body_count_scope='completed measured RPC request + response bodies only')
        save(out/'transport.json',transport);os.environ['CUI_TRANSPORT_EVENTS']=str(out/'transport_events.jsonl')
        print('Backend check',a.backend,'listen backlog',wire.LISTEN_BACKLOG,flush=True);G(a.backend).backend_gate()
        if a.fixture:initial=[0.]*a.fixture_d;parts={str(i):[i] for i in range(1,6)}
        else:
            from assets33 import load
            from vrac import fl
            initial=load('initial');parts=load(a.kind);train,test=fl.dataset('mnist',a.data,False);mod=fl.make_tinycnn();check(len(initial)==6794 and {len(v) for v in parts.values()}=={12000},'configuration mismatch')
            save(out/'dataset.json',dict(train_sha256=hashlib.sha256(train.data.numpy().tobytes()).hexdigest(),test_sha256=hashlib.sha256(test.data.numpy().tobytes()).hexdigest()))
        save(out/'model_0.json',initial);save(out/'partition.json',parts)
        save(out/'source.json',{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in Path(__file__).resolve().parent.glob('*.py')})
        with Runner(a,initial,parts) as run:
            save(out/'setup.json',run.setup);print('Setup',run.setup,flush=True)
            rows=[]
            for r in range(1,a.rounds+1):
                current_round=r
                if a.tamper:
                    try:run.round(r,a.tamper)
                    except ValueError as e:
                        # wire returns safe allow-listed error string here.
                        check(str(e)=={'aggregate':'Eq4 failed','identity':'Eq3 failed','mask':'masked digest'}[a.tamper],'unexpected tamper failure: '+str(e))
                        check(all(model_hash(run.call(i,'/snapshot',{},False))==model_hash(initial) for i in run.clients),'tamper changed model');save(out/'tamper.json',dict(status='PASS',reason=str(e),model_unchanged=True));break
                    raise ValueError('tampered result accepted')
                if a.fault in ('below_quorum','dsc_below_threshold'):
                    try:run.round(r)
                    except ValueError as e:
                        expected={'below_quorum':'coordinator quorum','dsc_below_threshold':'insufficient valid DSC shares'}[a.fault]
                        check(str(e)==expected,'unexpected fault failure: '+str(e));save(out/'tamper.json',dict(status='PASS',reason=str(e)));break
                    raise ValueError('expected controlled rejection')
                v=run.round(r);save(out/f'detail_{r}.json',v);save(out/f'model_{r}.json',run.model)
                acc=None;loss=None
                if not a.fixture and not a.diagnostic_coordinates:
                    fl.restore(mod,run.model);m=fl.evaluate(mod,test,device=a.device);acc=m['test_accuracy'];loss=m['test_loss'];mod.cpu()
                row=dict(round=r,wall_clock_s=v['wall_clock_s'],http_bytes=v['http_bytes'],http_MiB=v['http_bytes']/2**20,accuracy_pct=acc,loss=loss,model_sha256=v['hash'],oracle_s=v['oracle_s'],oracle_exact=v['oracle_exact'],oracle_max_abs_error=v['oracle_max_abs_error'],diagnostic_s=v['diagnostic_s']);rows.append(row)
                with (out/'rounds.csv').open('w') as f:w=csv.DictWriter(f,fieldnames=list(row));w.writeheader();w.writerows(rows)
                completed=r;print(row,flush=True)
        status='PASS'
    except BaseException as e:
        import traceback
        save(out/'failure.json',dict(exception=type(e).__name__,reason=str(e) if type(e) is ValueError and (str(e).isidentifier() or str(e) in ('coordinator quorum','DSC disqualified: restart required','Eq3 failed','Eq4 failed','masked digest')) else None,current_round=current_round,completed_rounds=completed,frames=[dict(file=Path(v.filename).name,function=v.name,line=v.lineno) for v in traceback.extract_tb(e.__traceback__)]))
        raise
    finally:
        save(out/'status.json',dict(status=status,elapsed_s=now()-start,completed_rounds=completed,current_round=current_round));dest=Path(a.home)/'exports/experiment_packages';dest.mkdir(parents=True,exist_ok=True);z=dest/(tag+'.zip')
        with zipfile.ZipFile(z,'w',zipfile.ZIP_DEFLATED) as f:
            for x in out.iterdir():f.write(x,x.name)
            for x in Path(__file__).resolve().parent.glob('*.py'):f.write(x,'source/'+x.name)
        print(status,z,flush=True)
if __name__=='__main__':main()
