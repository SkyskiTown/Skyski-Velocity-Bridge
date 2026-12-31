"""Synthetic loopback-only clients for 1.20.6 (766), 1.8.9 (47), 1.7.10 (5).
Only synthetic identities and local offline accounts; never contacts an authentication service.
Packet IDs cross-checked against ViaVersion protocol enums. No gameplay automation.
"""
import os,socket,struct,time,sys
from pathlib import Path
ROOT=next(p for p in Path(__file__).resolve().parents if (p/'versions/B/tools').is_dir())
sys.path.insert(0,str(ROOT/'versions/B/tools'))
FIXTURES=ROOT/'velocity-compat/tests' if (ROOT/'velocity-compat/tests').is_dir() else ROOT/'next/velocity-compat/tests'
sys.path.insert(0,str(FIXTURES))
from smoke_local import vi,string,frame,take_vi
from probe_velocity import Wire,offline_uuid
from client import SecureSocket
from run_integration import readlog
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15

def payload(d,o,proto):
    if proto==5:n=int.from_bytes(d[o:o+2],'big');o+=2
    else:n,o=take_vi(d,o)
    assert 0<=n<=8192 and o+n<=len(d)
    return d[o:o+n],o+n

def connect(port,name,proto,source):
    raw=socket.create_connection(('127.0.0.1',port),timeout=12,source_address=(source,0));wrapped=SecureSocket(raw);w=Wire(wrapped)
    w.send(0,vi(proto)+string('localhost')+struct.pack('>H',port)+vi(2));w.send(0,string(name)+(offline_uuid(name).bytes if proto==766 else b''))
    try:
        for _ in range(24):
            p,d=w.read()
            if p==0:raise AssertionError('legacy LOGIN disconnect: '+d.hex()[:180])
            if p==1:
                n,o=take_vi(d);o+=n;der,o=payload(d,o,proto);challenge,o=payload(d,o,proto)
                assert d[o:]==(b'\x00' if proto==766 else b''),'unexpected online mode or encryption packet'
                key=os.urandom(16);rsa=load_der_public_key(der)
                secret=rsa.encrypt(key,PKCS1v15());token=rsa.encrypt(challenge,PKCS1v15());length=lambda x:(len(x).to_bytes(2,'big') if proto==5 else vi(len(x)))+x
                w.send(1,length(secret)+length(token));wrapped.activate((key,key,key,key));print('PASS legacy encrypted LOGIN handshake',proto,flush=True)
            elif p==3:
                w.threshold,_=take_vi(d)
            elif p==2:
                if proto==766:w.send(3)
                print('PASS legacy LOGIN success',proto,flush=True);return raw,w
            elif p==4:
                tx,_=take_vi(d);w.send(2,vi(tx)+b'\x00')
            else:raise AssertionError(f'legacy unexpected packet {p}')
        raise AssertionError('no legacy LOGIN success')
    except BaseException:raw.close();raise

def configure(w):
    w.send(0,string('en_us')+b'\x04\x00\x01\x7f\x01\x00\x01')
    for _ in range(512):
        p,d=w.read()
        if p==2:raise AssertionError('legacy CONFIGURATION disconnect: '+d.hex()[:180])
        if p==3:w.send(3);return
        if p in (4,5):w.send(p,d)
        elif p==14:w.send(7,b'\x00')
        elif p==0:w.send(1,d+b'\x00')
    raise AssertionError('no legacy CONFIGURATION finish')

def play(port,name,command,backend_log,expect_join,stay=5,source='127.0.0.20',proto=766, expect_wait=True):
    before=readlog(backend_log).count(f'{name} joined the game');s,w=connect(port,name,proto,source)
    with s:
        if proto==766:configure(w)
        s.settimeout(1.0);staged=sent=False;at=None;end=time.monotonic()+25
        while time.monotonic()<end:
            actual=readlog(backend_log).count(f'{name} joined the game')>before
            if actual:
                assert expect_join and (sent or not expect_wait),'joined backend before auth'; return
            if staged and not sent and time.monotonic()-at>=1:
                if command:w.send(4 if proto==766 else 1,string(command if proto==766 else '/'+command))
                sent=True;at=time.monotonic()
            if sent and not expect_join and time.monotonic()-at>=stay:return
            try:p,d=w.read()
            except socket.timeout:continue
            if p==(0x1d if proto==766 else 0x40):raise AssertionError('legacy PLAY disconnect: '+d.hex()[:180])
            if p==(0x26 if proto==766 else 0):w.send(0x18 if proto==766 else 0,d)
            if proto==766 and p==0x69:
                s.settimeout(15);w.send(0xc);configure(w);s.settimeout(1.5)
            if p==(0x2b if proto==766 else 1) and not staged:
                staged=True;at=time.monotonic();print('PLAY JoinGame',proto,'(backend log needed for main join)',flush=True)
                if proto==47:w.send(0x15,string('en_US')+b'\x04\x00\x01\x7f')
        raise AssertionError('legacy waiting area / backend join not verified')
