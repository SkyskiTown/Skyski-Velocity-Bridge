"""Offline-auth integration probe, limited to local disposable test identities."""
import socket, time
from smoke_local import string, take_vi, open_login
from probe_velocity import Wire, offline_uuid
from run_integration import readlog

def test(port, name, command, backend_log, expect_join, stay=10):
    before=readlog(backend_log).count(f'{name} joined the game')
    expected = offline_uuid(name)
    with open_login(port,name,expected,'localhost') as sock:
        sock.settimeout(12)
        w=Wire(sock); pending=None
        for _ in range(12):
            p,d=w.read()
            if p==0: raise AssertionError('HZL proxy disconnected during LOGIN')
            if p==3: pending,_=take_vi(d)
            elif p==6:
                assert len(d)==1 and not d[0]&1,'unexpected online encryption'
                w.send(5)
                if d[0]&2: assert pending is not None; w.threshold=pending
            elif p==2:
                w.send(3)
                if d[-1]&2: assert pending is not None; w.threshold=pending
                break
            else: raise AssertionError(f'unexpected login packet {p}')
        else: raise AssertionError('no LOGIN success')
        def configure():
            w.send(0,string('en_us')+b'\x04\x00\x01\x7f\x01\x00\x01\x00')
            for _ in range(512):
                p,d=w.read()
                if p==2:raise AssertionError('disconnected in CONFIGURATION')
                if p==3:w.send(3);return
                if p in (4,5):w.send(p,d)
                elif p==15:w.send(7,b'\x00')
                elif p==0:w.send(1,d+b'\x00')
            raise AssertionError('no CONFIGURATION completion')
        configure()
        staged=False; sent=False; at=None; end=time.monotonic()+35
        sock.settimeout(4)
        while time.monotonic()<end:
            if readlog(backend_log).count(f'{name} joined the game')>before:
                assert expect_join and sent,'unauthenticated player entered backend'
                print('PASS authenticated backend server join after command',flush=True);return
            if sent and not expect_join and time.monotonic()-at>=stay:
                print('PASS no backend join after invalid credential / unauthenticated wait',flush=True);return
            try:p,d=w.read()
            except socket.timeout:continue
            if p==0x21: raise AssertionError('disconnected in PLAY')
            if p==0x2e:w.send(0x1c,d)
            if p==0x76:
                w.send(0x10); configure()
            if p==0x33 and not staged:
                staged=True;at=time.monotonic()
                print('PLAY waiting-area JoinGame (not backend proof)',flush=True)
            if staged and not sent and time.monotonic()-at>=1:
                assert readlog(backend_log).count(f'{name} joined the game')==before,'backend entered before authentication'
                if command:w.send(7,string(command))
                sent=True;at=time.monotonic()
        raise AssertionError('no confirmed backend join / waiting-area verdict')
