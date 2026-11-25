#!/usr/bin/env python3
"""NXDOMAIN fixture for a child in a *separate network namespace*.

The caller must isolate network and mount namespaces and bind a resolv.conf
pointing at 127.50.0.2. It must provide UDP/123 egress for the numeric server.
"""
import os
import socket
import struct
import subprocess
import sys
import threading

if os.environ.get('SNTP_ISOLATED_DNS')!='1' or len(sys.argv)<2:
    raise SystemExit('Run only in an isolated network namespace with SNTP_ISOLATED_DNS=1')
if os.environ.get('PROXY_TEST_MODES') not in ('T','W'):
    raise SystemExit('Use a separate namespace for each PROXY_TEST_MODES=T or W run')
capture=os.environ.get('SNTP_CAPTURE_PATH')
if capture:
    output=open(capture,'w',buffering=1)
    os.dup2(output.fileno(),1);os.dup2(output.fileno(),2)
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind(('127.50.0.2',53));sock.settimeout(.2)
stop=threading.Event();seen=[];errors=[]

def serve():
    while not stop.is_set():
        try:q,peer=sock.recvfrom(2048)
        except socket.timeout:continue
        except OSError:return
        try:
            pos=12;labels=[]
            while q[pos]:
                n=q[pos];pos+=1
                if n>63 or pos+n>len(q):raise ValueError('bad DNS name')
                labels.append(q[pos:pos+n].decode('ascii').lower());pos+=n
            pos+=1
            if pos+4>len(q):continue
            name='.'.join(labels);seen.append(name)
            reply=q[:2]+struct.pack('!HHHHH',0x8183,1,0,0,0)+q[12:pos+4]
            sock.sendto(reply,peer)
            print('DNS NXDOMAIN:',name,flush=True)
        except (IndexError,ValueError,UnicodeError,struct.error) as e:errors.append(str(e))

thread=threading.Thread(target=serve,daemon=True);thread.start()
try:code=subprocess.run(sys.argv[1:],env=os.environ.copy()).returncode
finally:stop.set();sock.close();thread.join(2)
if code:raise SystemExit(code)
if errors or not {'pool.ntp.org','time.google.com'}.issubset(seen):
    raise SystemExit(f'expected both SNTP DNS failures; saw {seen}, errors {errors}')
print('PASS: both SNTP names returned NXDOMAIN before numeric fallback succeeded',flush=True)
