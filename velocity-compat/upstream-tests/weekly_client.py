"""Local synthetic 26.4 / 26.4.1 client, no real account or public network.
Independent X25519 transcript/CFB8 implementation; deliberately not an auth bypass.
"""
import hashlib, hmac, os, socket, struct, sys, time, uuid
from pathlib import Path
ROOT=next(p for p in Path(__file__).resolve().parents if (p/'versions/B/tools').is_dir())
sys.path.insert(0,str(ROOT/'versions/B/tools'))
from smoke_local import vi,string,take_vi,frame
from probe_velocity import Wire,offline_uuid
from run_integration import readlog
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key,Encoding,PublicFormat
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes

class SecureSocket:
    def __init__(self,s): self.s=s;self.enc=self.dec=None
    def activate(self,keys):
        s2c,siv,c2s,civ=keys
        self.enc=Cipher(algorithms.AES(c2s),modes.CFB8(civ)).encryptor()
        self.dec=Cipher(algorithms.AES(s2c),modes.CFB8(siv)).decryptor()
    def sendall(self,d): self.s.sendall(self.enc.update(d) if self.enc else d)
    def recv(self,n):
        d=self.s.recv(n)
        return self.dec.update(d) if self.dec else d

def java_random_ivs(digest):
    # Java Arrays.hashCode(byte[]) and Random.nextBytes, for wire interoperability.
    code=1
    for b in digest: code=(31*code+(b if b<128 else b-256))&0xffffffff
    if code>=2**31:code-=2**32
    state=(code^0x5deece66d)&((1<<48)-1)
    out=b''
    for _ in range(8):
        state=(state*0x5deece66d+11)&((1<<48)-1)
        out+=(state>>16).to_bytes(4,'little')
    return out[:16],out[16:]

def exchange(name,data,proto=778):
    salt=data[:8]; n,o=take_vi(data,8); server=data[o:o+n]; o+=n
    n,o=take_vi(data,o); der=data[o:o+n];o+=n
    assert o+1==len(data) and data[o] in (0,1)
    assert data[o]==0,'refusing external online account authentication'
    remote=load_der_public_key(der); assert isinstance(remote,X25519PublicKey),'expected X25519'
    local=X25519PrivateKey.generate(); pub=local.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    shared=local.exchange(remote)
    salt2=struct.pack('>qqq',3195254534265565831,8302438179253405948,6794457759077931664)
    prk=hmac.digest(salt+salt2,shared,'sha256')
    def expand(info,n): return hmac.digest(prk,info+b'\x01','sha256')[:n]
    labeling=b'a='+server+b';b='+name.encode()
    base=labeling+b';protocol='+str(proto).encode()
    s2c=expand(b'a_to_b;'+base,16); c2s=expand(b'b_to_a;'+base,16)
    transcript=b'+'.join([struct.pack('>i',proto),salt,b'\x02',server,der,name.encode(),pub])
    digest=hmac.digest(expand(b'verify;'+labeling,32),transcript,'sha256')
    siv,civ=java_random_ivs(digest)
    return vi(len(pub))+pub+digest,(s2c,siv,c2s,civ)

def connect(port,name,kind='ok',replay=None,source='127.0.0.1',proto=778):
    s=socket.create_connection(('127.0.0.1',port),timeout=12,source_address=(source,0))
    s.sendall(frame(vi(0)+vi(proto)+string('localhost')+struct.pack('>H',port)+vi(2))+frame(vi(0)+string(name)+offline_uuid(name).bytes))
    s.settimeout(10); wrapped=SecureSocket(s);w=Wire(wrapped)
    try:
        p,d=w.read()
        assert p==1,f'expected encryption request, packet {p}'
        response,keys=exchange(name,d,proto)
        if kind=='bad-signature':response=response[:-1]+bytes([response[-1]^1])
        if kind=='replay':response=replay
        if kind=='early-options':w.send(5)
        else:w.send(1,response)
        if kind!='ok':
            try:
                p,d=w.read()
                if p!=0:raise AssertionError(f'unexpected response after invalid handshake: {p}')
            except (EOFError,ConnectionResetError,BrokenPipeError):pass
            s.close();return None,response
        p,d=w.read();assert p==6 and d==b'\x01',f'expected encryption options; got {p}, {d.hex()[:24]}'
        w.send(5);wrapped.activate(keys)
        pending=None
        for _ in range(24):
            p,d=w.read()
            if p==0:raise AssertionError('encrypted LOGIN rejected: '+d.hex()[:160])
            if p==3:pending,_=take_vi(d)
            elif p==6:
                assert len(d)==1 and d[0]&1==0,'unexpected second encryption'
                w.send(5)
                if d[0]&2:assert pending is not None;w.threshold=pending
            elif p==2:
                print('PASS encrypted LOGIN success from HZL',flush=True)
                w.send(3)
                if d[-1]&2:assert pending is not None;w.threshold=pending
                return (s,w),response
            elif p==4:
                tx,_=take_vi(d);w.send(2,vi(tx)+b'\x00')
            else:raise AssertionError(f'unexpected encrypted LOGIN packet {p}')
        raise AssertionError('no encrypted login success')
    except BaseException:
        s.close();raise

def configure(w):
    w.send(0,string('en_us')+b'\x04\x00\x01\x7f\x01\x00\x01\x00')
    for _ in range(512):
        p,d=w.read()
        if p==2:raise AssertionError('disconnected in CONFIGURATION: '+d.hex()[:160])
        if p==3:w.send(3);return
        if p in (4,5):w.send(p,d)
        elif p==15:w.send(7,b'\x00')
        elif p==0:w.send(1,d+b'\x00')
    raise AssertionError('no CONFIGURATION finish')

def play(port,name,command,backend_log,expect_join,stay=5,source='127.0.0.1',proto=778):
    before=readlog(backend_log).count(f'{name} joined the game')
    (sock,w),_=connect(port,name,source=source,proto=proto)
    with sock:
        configure(w)
        staged=False;sent=False;at=None;end=time.monotonic()+35
        sock.settimeout(1.5)
        while time.monotonic()<end:
            actual=readlog(backend_log).count(f'{name} joined the game')>before
            if actual:
                assert expect_join and sent,'player entered backend before authentication'
                return
            if staged and not sent and time.monotonic()-at>=1:
                if command:w.send(7,string(command))
                sent=True;at=time.monotonic()
            if sent and not expect_join and time.monotonic()-at>=stay:return
            try:p,d=w.read()
            except socket.timeout:continue
            if p==0x21:raise AssertionError('disconnected in PLAY: '+d.hex()[:160])
            if p==0x2e:w.send(0x1c,d)
            if p==0x79:
                sock.settimeout(15);w.send(0x10);configure(w);sock.settimeout(1.5)
            if p==0x33 and not staged:
                staged=True;at=time.monotonic()
                print('PLAY waiting-area JoinGame (not backend proof)',flush=True)
        raise AssertionError('no confirmed backend join / waiting-area verdict')
