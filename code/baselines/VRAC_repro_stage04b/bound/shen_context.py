"""Explicit context binding for strengthened Shen variant (not original paper)."""
import hashlib, struct

def session(n, pubs):
    if type(n) is not int or n.bit_length()!=2048:raise ValueError('invalid context modulus')
    if set(pubs)!=set(map(str,range(1,6))) or any(type(h) is not bytes or len(h)!=96 for h in pubs.values()):
        raise ValueError('invalid context roster')
    return hashlib.sha256(b'Shen04b/session/v1\0'+n.to_bytes(256,'big')+
        b''.join(bytes([int(i)])+pubs[i] for i in sorted(pubs))).digest()

def message(h,sid,r,model_hash,i,k):
    if type(h) is not bytes or len(h)!=48 or type(sid) is not bytes or len(sid)!=32:
        raise ValueError('invalid signature context')
    if type(r) is not int or not 1<=r<2**64 or type(k) is not int or not 0<=k<2**32 or i not in tuple(map(str,range(1,6))):
        raise ValueError('invalid signature context')
    if type(model_hash) is not str or len(model_hash)!=64 or any(c not in '0123456789abcdef' for c in model_hash):
        raise ValueError('invalid context model hash')
    return hashlib.sha256(b'Shen04b/commitment/v1\0'+sid+struct.pack('>QBI',r,int(i),k)+bytes.fromhex(model_hash)+h).digest()
