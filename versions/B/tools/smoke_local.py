#!/usr/bin/env python3
"""Negative/positive wire probes for an ALREADY RUNNING isolated 26.4 testing backend.

No external hosts. Uses a disposable test secret/profile. Does not replace files.
Login success is an intermediate checkpoint, not a complete gameplay/HyperZoneLogin test.
Set network-compression-threshold=-1 in the disposable backend for this probe only.
"""
import argparse, hashlib, hmac, socket, struct, uuid
from pathlib import Path

def vi(n):
    out=bytearray()
    while n & ~127:
        out.append((n & 127)|128); n >>= 7
    out.append(n)
    return bytes(out)

def string(s):
    a=s.encode('utf-8'); return vi(len(a))+a

def frame(p): return vi(len(p))+p

def read_exact(s,n):
    b=bytearray()
    while len(b)<n:
        c=s.recv(n-len(b))
        if not c: raise EOFError()
        b.extend(c)
    return bytes(b)

def read_vi(s):
    val=0
    for i in range(5):
        x=read_exact(s,1)[0]; val|=(x&127)<<(7*i)
        if not x&128: return val
    raise ValueError('VarInt overflow')

def read_packet(s):
    n=read_vi(s)
    if not 0<n<=1048576: raise ValueError('bad packet length')
    return read_exact(s,n)

def take_vi(p,o=0):
    val=0
    for i in range(5):
        x=p[o+i];val|=(x&127)<<(7*i)
        if not x&128:return val,o+i+1
    raise ValueError('VarInt overflow')

def open_login(port,player,player_id,host):
    s=socket.create_connection(('127.0.0.1',port),timeout=12)
    s.sendall(frame(vi(0)+vi(778)+string(host)+struct.pack('>H',port)+vi(2))+
              frame(vi(0)+string(player)+player_id.bytes))
    return s

def query(s):
    p=read_packet(s); packet_id,o=take_vi(p)
    if packet_id!=4: raise AssertionError('expected LOGIN custom query, got '+str(packet_id))
    transaction,o=take_vi(p,o); length,o=take_vi(p,o)
    if p[o:o+length]!=b'velocity:player_info' or p[o+length:]!=b'\x04':
        raise AssertionError('unexpected forwarding query')
    return transaction

def denied(s,label):
    try: p=read_packet(s)
    except (EOFError,ConnectionResetError,BrokenPipeError):
        print('PASS '+label);return
    pid,_=take_vi(p)
    if pid==0: print('PASS '+label);return
    raise AssertionError(label+' reached unexpected packet '+str(pid))

def respond(s,tx,payload,success=True):
    s.sendall(frame(vi(2)+vi(tx)+bytes([int(success)])+payload))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--test-secret',type=Path,required=True)
    parser.add_argument('--isolated-test',action='store_true',required=True)
    a=parser.parse_args()
    key=''.join(a.test_secret.read_text(encoding='utf-8').splitlines()).encode()
    if len(key)<32: raise ValueError('test-only secret must contain 32+ bytes')
    # Random unprivileged identity; never use an existing player's name/UUID.
    player='BridgeTest'+uuid.uuid4().hex[:5]
    uid=uuid.uuid4()
    def signed(secret):
        body=vi(4)+string('192.0.2.1')+uid.bytes+string(player)+vi(0)
        return hmac.new(secret,body,hashlib.sha256).digest()+body
    with open_login(a.port,player,uid,'test.local') as s:
        tx=query(s); respond(s,tx,b'',False); denied(s,'direct vanilla client lacking forwarding')
    with open_login(a.port,player,uid,'test.local') as s:
        tx=query(s); respond(s,tx,signed(b'wrong-test-secret')); denied(s,'wrong signature')
    with open_login(a.port,player,uid,'test.local\0'+'192.0.2.1\0'+uid.hex+'\0[]') as s:
        denied(s,'direct legacy handshake')
    with open_login(a.port,player,uid,'test.local') as s:
        tx=query(s); respond(s,tx+1,signed(key)); denied(s,'wrong login transaction')
    with open_login(a.port,player,uid,'test.local') as s:
        tx=query(s); respond(s,tx,signed(key))
        for _ in range(8):
            p=read_packet(s); pid,o=take_vi(p)
            if pid==0: raise AssertionError('valid test profile disconnected')
            if pid==2:
                if p[o:o+16]!=uid.bytes: raise AssertionError('UUID not preserved')
                length,o=take_vi(p,o+16)
                if p[o:o+length].decode()!=player: raise AssertionError('name not preserved')
                print('PASS authenticated LOGIN success, UUID and name match')
                break
            if pid==6:
                # Native 26.4 ApplyOptions; smoke only allows zero options.
                options, end=take_vi(p,o)
                if options!=0 or end!=len(p):
                    raise AssertionError('test requires encryption/compression disabled')
                s.sendall(frame(vi(5)))
            else:
                raise AssertionError('unexpected response '+str(pid)+'; disable compression and other test plugins')
        else: raise AssertionError('no login success')
    print('Wire smoke tests complete; actual Velocity + HyperZoneLogin and PLAY tests still required.')

if __name__=='__main__': main()
