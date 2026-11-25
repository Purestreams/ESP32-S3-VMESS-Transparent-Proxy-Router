#!/usr/bin/env python3
"""Answer a local test hostname and run a child inside an isolated netns."""
import os
import socket
import struct
import subprocess
import sys
import threading
import time

NAME='proxy-node.test'


def main():
    if len(sys.argv)<2:raise SystemExit('usage: hostname_dns_fixture.py COMMAND ...')
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.bind(('127.0.0.1',53));sock.settimeout(.2)
    stop=threading.Event();hits=[];errors=[];queries=[];first_seen=[];dropped=[]
    def serve():
        while not stop.is_set():
            try:q,peer=sock.recvfrom(2048)
            except socket.timeout:continue
            except OSError:return
            try:
                if len(q)<17:continue
                pos=12;labels=[]
                while q[pos]:
                    n=q[pos];pos+=1
                    if n>63 or pos+n>len(q):raise ValueError('bad DNS name')
                    labels.append(q[pos:pos+n].decode('ascii').lower());pos+=n
                pos+=1
                if pos+4>len(q):continue
                qtype,qclass=struct.unpack('!HH',q[pos:pos+4]);question=q[12:pos+4]
                queries.append(('.'.join(labels),qtype))
                match='.'.join(labels)==NAME and qtype==1 and qclass==1
                answer=b'\xc0\x0c'+struct.pack('!HHIH',1,1,60,4)+socket.inet_aton('10.0.2.1') if match else b''
                flags=0x8180 if match else 0x8183
                response=q[:2]+struct.pack('!HHHHH',flags,1,1 if match else 0,0,0)+question+answer
                if match:
                    hits.append(1)
                    if not first_seen:first_seen.append(time.monotonic())
                    delay=float(os.environ.get('DNS_FIXTURE_DROP_FOR_SECONDS','0'))
                    gate=os.environ.get('DNS_FIXTURE_GATE_FILE')
                    if (gate and not os.path.exists(gate)) or (os.environ.get('DNS_FIXTURE_DROP_FIRST')=='1' and len(hits)==1) or time.monotonic()-first_seen[0]<delay:
                        dropped.append(1);print('Dropped node DNS query',flush=True);continue
                if match:print(f'DNS fixture replied id={int.from_bytes(q[:2],"big")}',flush=True)
                sock.sendto(response,peer)
            except (ValueError,UnicodeError,IndexError,struct.error) as exc:errors.append(str(exc))
    thread=threading.Thread(target=serve,daemon=True);thread.start()
    try:code=subprocess.run(sys.argv[1:],env=os.environ.copy()).returncode
    finally:stop.set();sock.close();thread.join(2)
    print(f'Local DNS fixture queries: {queries}; errors: {errors}',flush=True)
    if code:raise SystemExit(code)
    if not hits:raise SystemExit(f'fixture saw no A query for {NAME}; parser errors: {errors}')
    if (os.environ.get('DNS_FIXTURE_GATE_FILE') or float(os.environ.get('DNS_FIXTURE_DROP_FOR_SECONDS','0'))) and not dropped:raise SystemExit('fixture did not drop a query')
    print(f'PASS: local DNS fixture observed {len(hits)} A queries, dropped {len(dropped)} and answered {len(hits)-len(dropped)} for {NAME}',flush=True)
if __name__=='__main__':main()
