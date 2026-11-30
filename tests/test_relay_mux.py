#!/usr/bin/env python3
"""Host POSIX socket test of the experimental *raw* shared-buffer relay.

This tests backpressure and TCP stream/half-close handling. No ESP-IDF,
transparent redirect, encryption, WebSocket, DNS, or physical Wi-Fi is used.
"""
import ctypes
import errno
import fcntl
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
N=12
TCP=os.environ.get('RELAY_TEST_TCP')=='1'
def pair():
    if not TCP:return socket.socketpair()
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1)
        client=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:
            client.connect(listener.getsockname());peer,_=listener.accept();return client,peer
        except BaseException:
            client.close();raise

def main():
    with tempfile.TemporaryDirectory(prefix='relay-mux-') as tmp:
        lib=Path(tmp)/'relay_mux.so'
        subprocess.run([os.environ.get('CC','cc'),'-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',
                        str(ROOT/'main/experimental/relay_mux.c'),'-o',str(lib)],check=True)
        m=ctypes.CDLL(str(lib),use_errno=True)
        m.relay_mux_create.argtypes=[ctypes.c_size_t]*3;m.relay_mux_create.restype=ctypes.c_void_p
        m.relay_mux_add.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_int];m.relay_mux_add.restype=ctypes.c_int
        m.relay_mux_step.argtypes=[ctypes.c_void_p,ctypes.c_uint];m.relay_mux_step.restype=ctypes.c_int
        m.relay_mux_active.argtypes=[ctypes.c_void_p];m.relay_mux_active.restype=ctypes.c_size_t
        m.relay_mux_buffers_in_use.argtypes=[ctypes.c_void_p];m.relay_mux_buffers_in_use.restype=ctypes.c_size_t
        m.relay_mux_bytes_forwarded.argtypes=[ctypes.c_void_p];m.relay_mux_bytes_forwarded.restype=ctypes.c_uint64
        m.relay_mux_destroy.argtypes=[ctypes.c_void_p]
        h=m.relay_mux_create(N,4,512);assert h
        peers=[]
        try:
            for i in range(N):
                client,relay_a=pair();server,relay_b=pair()
                for s in (client,relay_a,server,relay_b):
                    s.setblocking(False);s.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,2048)
                a,b=relay_a.detach(),relay_b.detach()
                if m.relay_mux_add(h,a,b):os.close(a);os.close(b);raise OSError(ctypes.get_errno(),'add failed')
                size=131072 if i==0 else 8192
                upload=bytes(((j*7+i)%251 for j in range(size)))
                download=bytes(((j*11+i+17)%251 for j in range(8192)))
                peers.append({'client':client,'server':server,'tx':[upload,download],
                              'sent':[0,0],'closed':[False,False],'rx':[bytearray(),bytearray()],'eof':[False,False]})
            assert m.relay_mux_active(h)==N
            # Admission at capacity must fail without taking or changing fds.
            extra_a,extra_b=pair()
            try:
                flags_a=fcntl.fcntl(extra_a.fileno(),fcntl.F_GETFL)
                assert m.relay_mux_add(h,extra_a.fileno(),extra_b.fileno())==-1
                assert ctypes.get_errno()==errno.ENOSPC
                assert fcntl.fcntl(extra_a.fileno(),fcntl.F_GETFL)==flags_a
            finally:extra_a.close();extra_b.close()
            start=time.monotonic();release=start+1.0;fast_finished_before_release=False;max_buffers=0;slow_send_blocked=0
            while time.monotonic()-start<35:
                for i,p in enumerate(peers):
                    for d,s in enumerate((p['client'],p['server'])):
                        data=p['tx'][d];pos=p['sent'][d]
                        if pos<len(data):
                            try:p['sent'][d]+=s.send(data[pos:pos+4096])
                            except BlockingIOError:
                                if i==0 and d==0 and time.monotonic()<release:slow_send_blocked+=1
                            except InterruptedError:pass
                        elif not p['closed'][d]:s.shutdown(socket.SHUT_WR);p['closed'][d]=True
                    for d,s in enumerate((p['server'],p['client'])):
                        if i==0 and d==0 and time.monotonic()<release:continue
                        try:
                            chunk=s.recv(4096)
                            if chunk:p['rx'][d].extend(chunk)
                            else:p['eof'][d]=True
                        except (BlockingIOError,InterruptedError):pass
                if time.monotonic()<release and all(all(p['eof']) for p in peers[1:]):fast_finished_before_release=True
                assert m.relay_mux_step(h,1)>=0
                max_buffers=max(max_buffers,m.relay_mux_buffers_in_use(h));assert max_buffers<=4
                if all(all(p['eof']) for p in peers) and m.relay_mux_active(h)==0:break
            else:raise AssertionError(f'timeout; active={m.relay_mux_active(h)}, buffers={m.relay_mux_buffers_in_use(h)}')
            assert fast_finished_before_release,'slow connection blocked other connections'
            assert slow_send_blocked>0,'slow receiver did not generate sender backpressure'
            for p in peers:
                for d in (0,1):assert bytes(p['rx'][d])==p['tx'][d]
            expected=sum(sum(map(len,p['tx'])) for p in peers)
            assert m.relay_mux_bytes_forwarded(h)==expected
            assert m.relay_mux_buffers_in_use(h)==0
            # A disconnected endpoint must release the relay without breaking
            # the process or leaking the shared buffer.
            client,ra=pair();server,rb=pair()
            a,b=ra.detach(),rb.detach();assert m.relay_mux_add(h,a,b)==0
            server.close();client.setblocking(False)
            try:client.send(b'x'*4096)
            except (BlockingIOError,BrokenPipeError):pass
            client.close();deadline=time.monotonic()+3
            while m.relay_mux_active(h) and time.monotonic()<deadline:assert m.relay_mux_step(h,5)>=0
            assert m.relay_mux_active(h)==0 and m.relay_mux_buffers_in_use(h)==0
            print(f'PASS: {N} simultaneous raw relays over {"loopback TCP" if TCP else "Unix socketpair"}, 4 shared 512-byte buffers, {expected} bytes, slow receiver, half-close, admission and reset cleanup')
        finally:
            m.relay_mux_destroy(h)
            for p in peers:p['client'].close();p['server'].close()

if __name__=='__main__':main()
