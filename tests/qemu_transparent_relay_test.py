#!/usr/bin/env python3
"""Host TCP packets -> QEMU lwIP redirect -> firmware relay -> Xray -> HTTP."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[1]; BUILD=ROOT/os.environ.get('PROXY_TEST_BUILD','build-relay-test')
QEMU=os.environ.get('QEMU_ESP32','qemu-system-xtensa'); XRAY=os.environ.get('XRAY','xray')
UUID='01234567-89ab-cdef-0123-456789abcdef'
IDLE_SECONDS=float(os.environ.get('PROXY_TEST_IDLE_SECONDS','0'))
SRC=socket.inet_aton('192.168.4.2'); DST=socket.inet_aton('8.8.8.8'); DST_PORT=80
REQUEST=b'POST /payload HTTP/1.1\r\nHost: test\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n'+bytes(i%239 for i in range(5000))
BODY=bytes(i%251 for i in range(4096))
RESPONSE=b'HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n'+BODY


def checksum(data):
    if len(data)%2: data+=b'\0'
    s=sum(struct.unpack('!%dH'%(len(data)//2),data)); s=(s&65535)+(s>>16); s=(s&65535)+(s>>16)
    return (~s)&65535


def packet(seq,ack,flags,payload=b''):
    tcp=struct.pack('!HHIIBBHHH',50123,DST_PORT,seq,ack,5<<4,flags,32768,0,0)+payload
    pseudo=SRC+DST+struct.pack('!BBH',0,6,len(tcp))
    tcp=tcp[:16]+struct.pack('!H',checksum(pseudo+tcp))+tcp[18:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp),123,0x4000,64,6,0,SRC,DST)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return ip+tcp


def fragment_ip(packet, first_payload=32):
    ihl=(packet[0]&15)*4; payload=packet[ihl:]
    assert ihl==20 and first_payload%8==0 and 0<first_payload<len(payload)
    def make(part,offset,more):
        h=bytearray(packet[:ihl]); h[2:4]=struct.pack('!H',ihl+len(part));
        h[6:8]=struct.pack('!H',(offset//8)|(0x2000 if more else 0));h[10:12]=b'\0\0'
        h[10:12]=struct.pack('!H',checksum(bytes(h)));return bytes(h)+part
    return make(payload[:first_payload],0,True),make(payload[first_payload:],first_payload,False)

def fragment_ip_with_options(packet,first_payload=32):
    # Non-copied NOP/EOL options appear only in the first fragment.
    assert packet[0]==0x45 and first_payload%8==0
    payload=packet[20:];assert 0<first_payload<len(payload)
    def make(part,offset,more,options):
        h=bytearray(packet[:20]+options);h[0]=0x40+len(h)//4
        h[2:4]=struct.pack('!H',len(h)+len(part));h[6:8]=struct.pack('!H',(offset//8)|(0x2000 if more else 0));h[10:12]=b'\0\0'
        h[10:12]=struct.pack('!H',checksum(bytes(h)));return bytes(h)+part
    return make(payload[:first_payload],0,True,b'\x01\x01\x01\x00'),make(payload[first_payload:],first_payload,False,b'')

def read_exact(conn,n):
    data=b''
    while len(data)<n:
        part=conn.recv(n-len(data))
        if not part: raise EOFError('bridge closed')
        data+=part
    return data


def send_frame(conn,p): conn.sendall(struct.pack('!H',len(p))+p)


def receive(conn, ignore_other_flows=False):
    while True:
        n=struct.unpack('!H',read_exact(conn,2))[0]; p=read_exact(conn,n)
        if ignore_other_flows and len(p)>=40 and p[0]>>4==4 and p[9]==6:
            ihl=(p[0]&15)*4
            if ihl>=20 and len(p)>=ihl+20 and struct.unpack('!HH',p[ihl:ihl+4])!=(DST_PORT,50123):
                continue
        return parse_tcp(p)


def parse_tcp(p):
    assert len(p)>=40 and p[0]>>4==4
    ihl=(p[0]&15)*4; total=struct.unpack('!H',p[2:4])[0]; assert total==len(p) and checksum(p[:ihl])==0
    assert p[12:16]==DST and p[16:20]==SRC and p[9]==6
    tcp=p[ihl:]; assert checksum(DST+SRC+struct.pack('!BBH',0,6,len(tcp))+tcp)==0
    sport,dport,seq,ack,hlen,flags,window,_,_=struct.unpack('!HHIIBBHHH',tcp[:20])
    assert (sport,dport)==(DST_PORT,50123)
    return seq,ack,flags,tcp[(hlen>>4)*4:]


def downstream(conn, induce_loss=False, ignore_other_flows=False):
    conn.settimeout(max(20,IDLE_SECONDS+15)); seq=0x12345678
    def receive_flow():
        return receive(conn,True) if ignore_other_flows else receive(conn)
    send_frame(conn,packet(seq,0,2)); server_seq,ack,flags,data=receive_flow()
    assert flags&0x12==0x12 and ack==seq+1 and not data
    seq+=1; expected=server_seq+1
    send_frame(conn,packet(seq,expected,0x10))
    for offset in range(0,len(REQUEST),1200):
        part=REQUEST[offset:offset+1200]
        segment=packet(seq,expected,0x18,part)
        if offset==0 and len(part)>32:
            first,last=fragment_ip_with_options(segment)
            send_frame(conn,last); send_frame(conn,first)  # out-of-order IPv4 fragments
        else: send_frame(conn,segment)
        seq+=len(part)
    send_frame(conn,packet(seq,expected,0x11)); seq+=1
    body=bytearray(); fin=False; retransmitted=False
    deadline=time.monotonic()+max(30,IDLE_SECONDS+20)
    while time.monotonic()<deadline and not fin:
        remote_seq,_,flags,data=receive_flow()
        if flags&4: raise AssertionError('TCP reset from relay')
        if data:
            if remote_seq==expected:
                body.extend(data); expected+=len(data)
            elif remote_seq>expected: raise AssertionError('out-of-order response')
            else: retransmitted=True
            if not induce_loss or retransmitted:
                send_frame(conn,packet(seq,expected,0x10))
        if flags&1:
            if remote_seq+len(data)==expected: expected+=1
            send_frame(conn,packet(seq,expected,0x10)); fin=True
    assert fin and bytes(body)==RESPONSE, f'FIN={fin}, received={len(body)}, expected={len(RESPONSE)}'
    assert not induce_loss or retransmitted, 'expected TCP retransmission was not observed'


def make_listener(port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',port)); s.listen(4); s.settimeout(40); return s


def http_service(sock,errors):
    try:
        with sock.accept()[0] as conn:
            conn.settimeout(10); data=b''
            while len(data)<len(REQUEST):
                b=conn.recv(4096)
                if not b: raise EOFError('incomplete request')
                data+=b
            assert data==REQUEST
            if IDLE_SECONDS: time.sleep(IDLE_SECONDS)
            conn.sendall(RESPONSE)
    except BaseException as e: errors.append(e)


def wait_line(path,word,proc,timeout=20):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        text=path.read_text(errors='replace')
        if 'relay_test: FAIL' in text or proc.poll() is not None: raise RuntimeError(text[-6000:])
        # Serial output can be observed while the matching line is still
        # being written; consumers need the complete metrics and newline.
        if any(word in line for line in text.splitlines(keepends=True) if line.endswith('\n')): return
        time.sleep(.1)
    raise TimeoutError(path.read_text(errors='replace')[-6000:])


def run_one(mode,flash,xray_config,temp):
    cfg=temp/'xray.json'; cfg.write_text(json.dumps(xray_config)); logpath=temp/'qemu.log'; xlogpath=temp/'xray.log'
    with make_listener(19000) as clock, make_listener(19003) as http, make_listener(19004) as bridge, logpath.open('wb') as log, xlogpath.open('wb') as xlog:
        errors=[]; worker=threading.Thread(target=http_service,args=(http,errors),daemon=True); worker.start()
        xray=subprocess.Popen([XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT); qemu=None
        try:
            time.sleep(.3)
            if xray.poll() is not None: raise RuntimeError(xlogpath.read_text(errors='replace'))
            qemu=subprocess.Popen([QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw',
                                   '-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c: c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                wait_line(logpath,'relay_test: READY',qemu); downstream(c,induce_loss=(mode=='T'))
            worker.join(timeout=5)
            if errors or worker.is_alive(): raise AssertionError(f'HTTP target: {errors}')
            wait_line(logpath,'relay_test: DONE',qemu)
            log.flush(); xlog.flush()
            firmware_log=logpath.read_text(errors='replace')
            if os.environ.get('PROXY_TEST_REQUIRE_REF')=='1':assert 'external reference RX pbufs enabled' in firmware_log
            assert 'forwarded=1' in firmware_log
            assert 'PASS: five failed gateway attachments rolled back' in firmware_log
            assert 'PASS: stale network generation cannot overwrite proxy status' in firmware_log
            assert 'accepted tcp:8.8.8.8:80' in xlogpath.read_text(errors='replace')
            print(next(line for line in firmware_log.splitlines() if 'five failed gateway attachments rolled back' in line))
            print(next(line for line in firmware_log.splitlines() if 'stale network generation cannot overwrite proxy status' in line))
            print(next(line for line in firmware_log.splitlines() if '16 downstream timeout option failures closed sockets and restored slots' in line))
            print(next(line for line in firmware_log.splitlines() if 'relay_test: DONE' in line))
            server_label=os.environ.get('PROXY_TEST_SERVER_LABEL','Xray')
            print(f'PASS {mode}: original destination, out-of-order IPv4 fragments, 5000-byte upload, 4096-byte response and FIN through firmware and {server_label} (TCP mode includes lost ACK; idle={IDLE_SECONDS}s)')
        except BaseException:
            log.flush(); xlog.flush(); print(logpath.read_text(errors='replace')[-6000:]); print(xlogpath.read_text(errors='replace')[-3000:]); raise
        finally:
            for p in (qemu,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try: p.wait(timeout=5)
                    except subprocess.TimeoutExpired: p.kill(); p.wait()


def main():
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':UUID,'alterId':0}]},
         'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    with tempfile.TemporaryDirectory(prefix='esp32-relay-') as d:
        temp=Path(d)
        for mode in os.environ.get('PROXY_TEST_MODES','TW'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
                '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
            run_one(mode,flash,config,temp)

if __name__=='__main__': main()
