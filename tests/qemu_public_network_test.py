#!/usr/bin/env python3
"""Optional real Internet test: AP DNS interception and HTTP via VMess/Xray.

Needs working outbound TCP to the configured public DNS and example.com:80.
This is intentionally not part of the deterministic offline suite.
"""
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time
import qemu_dns_relay_test as dns
import qemu_transparent_relay_test as base

NAME=b'\x07example\x03com\x00'
QUESTION=NAME+b'\x00\x01\x00\x01'
QUERY=struct.pack('!HHHHHH',0x5a31,0x0100,1,0,0,0)+QUESTION
REQUEST=b'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'


def skip_name(message, pos):
    while True:
        if pos>=len(message):raise ValueError('truncated DNS name')
        n=message[pos];pos+=1
        if not n:return pos
        if n&0xc0==0xc0:
            if pos>=len(message):raise ValueError('truncated DNS pointer')
            return pos+1
        if n&0xc0 or pos+n>len(message):raise ValueError('invalid DNS label')
        pos+=n


def address_from_response(response):
    if len(response)<12:raise ValueError('short DNS response')
    ident,flags,qd,an,_,_=struct.unpack('!HHHHHH',response[:12])
    if ident!=0x5a31 or flags&0x800f!=0x8000 or qd!=1 or not an:raise ValueError('DNS response not successful')
    p=skip_name(response,12)
    if response[12:p+4].lower()!=QUESTION.lower():raise ValueError('DNS question mismatch')
    p+=4
    for _ in range(an):
        p=skip_name(response,p)
        if p+10>len(response):raise ValueError('truncated DNS RR')
        typ,cls,_,n=struct.unpack('!HHIH',response[p:p+10]);p+=10
        if p+n>len(response):raise ValueError('truncated DNS data')
        if typ==1 and cls==1 and n==4:return socket.inet_ntoa(response[p:p+4])
        p+=n
    raise ValueError('no IPv4 answer')


def http_exchange(c):
    c.settimeout(35);seq=0x12345678
    base.send_frame(c,base.packet(seq,0,2));remote,ack,flags,data=base.receive(c)
    assert flags&0x12==0x12 and ack==seq+1 and not data
    seq+=1;expected=remote+1
    base.send_frame(c,base.packet(seq,expected,0x10))
    base.send_frame(c,base.packet(seq,expected,0x18,REQUEST));seq+=len(REQUEST)
    # End the request side while retaining the response side.
    base.send_frame(c,base.packet(seq,expected,0x11));seq+=1
    result=bytearray();fin=False;deadline=time.monotonic()+40
    while time.monotonic()<deadline and not fin:
        remote,_,flags,data=base.receive(c)
        if flags&4:raise AssertionError('HTTP connection reset')
        if data:
            if remote==expected:result.extend(data);expected+=len(data)
            elif remote>expected:raise AssertionError('out-of-order HTTP response')
            base.send_frame(c,base.packet(seq,expected,0x10))
        if flags&1:
            if remote+len(data)==expected:expected+=1
            base.send_frame(c,base.packet(seq,expected,0x10));fin=True
    if not fin:raise TimeoutError('HTTP response did not finish')
    class MemorySocket:
        def makefile(self,*args,**kwargs):return io.BytesIO(result)
    response=http.client.HTTPResponse(MemorySocket());response.begin();body=response.read()
    if response.status!=200 or b'Example Domain' not in body:raise AssertionError(f'HTTP response: {response.status}, body={body[:160]!r}')
    return len(result),len(body)


def run(mode,flash,temp):
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'finalRules':[{'action':'allow'}]}}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));logpath=temp/'qemu.log';xlogpath=temp/'xray.log'
    with base.make_listener(19000) as clock,base.make_listener(19004) as bridge,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if xray.poll() is not None:raise RuntimeError(xlogpath.read_text(errors='replace'))
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                c.settimeout(35);base.wait_line(logpath,'relay_test: READY',qemu)
                requested=socket.inet_aton('8.8.8.8')
                base.send_frame(c,dns.udp_packet(requested,52001,QUERY))
                source,port,response=dns.recv_udp(c)
                assert source==requested and port==52001
                address=address_from_response(response);base.DST=socket.inet_aton(address)
                wire_bytes,body_bytes=http_exchange(c)
            base.wait_line(logpath,'relay_test: DONE',qemu);xlog.flush();log.flush()
            output=xlogpath.read_text(errors='replace');assert f'accepted tcp:{dns.RESOLVER}:53' in output and f'accepted tcp:{address}:80' in output
            line=next(x for x in logpath.read_text(errors='replace').splitlines() if 'relay_test: DONE' in x)
            match=re.search(r'heap_before=(\d+) heap_after=(\d+) heap_min=(\d+)',line)
            assert match and int(match.group(2))+8192>=int(match.group(1)),line
            print(json.dumps({'result':'PASS','mode':mode,'resolver':dns.RESOLVER,'dns_requested':'8.8.8.8','resolved_ipv4':address,'http_status':200,'http_wire_bytes':wire_bytes,'http_body_bytes':body_bytes,'heap_before':int(match.group(1)),'heap_after':int(match.group(2)),'minimum_free_heap':int(match.group(3)),'scope':'real public DNS and HTTP through QEMU lwIP, VMess and local Xray; synthetic AP netif; no physical RF'}),flush=True)
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-6000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            for p in (qemu,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-public-') as d:
        temp=Path(d)
        for mode in os.environ.get('PROXY_TEST_MODES','TW'):
            if mode not in 'TW':raise ValueError('modes must be T or W')
            flash=temp/f'{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),'0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,temp)

if __name__=='__main__':main()
