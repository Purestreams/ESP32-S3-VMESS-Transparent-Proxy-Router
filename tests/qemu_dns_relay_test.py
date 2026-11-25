#!/usr/bin/env python3
"""DNS UDP packets -> firmware -> VMess/Xray -> host DNS-over-TCP server."""
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import qemu_transparent_relay_test as base

ROOT=Path(__file__).resolve().parents[1]
base.BUILD=ROOT/os.environ.get('PROXY_TEST_BUILD','build-relay-test')
RESOLVER=os.environ.get('PROXY_TEST_DNS_RESOLVER','223.5.5.5')
SRC=socket.inet_aton('192.168.4.2')
QUERY_NAME=b'\x07example\x04test\x00\x00\x01\x00\x01'


def query(identifier): return struct.pack('!HHHHHH',identifier,0x0100,1,0,0,0)+QUERY_NAME

def edns_query(identifier):
    q=query(identifier)
    return q[:10]+b'\x00\x01'+q[12:]+b'\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00'

def compressed_record_query(identifier,pointer=12):
    q=query(identifier)
    return q[:10]+b'\x00\x01'+q[12:]+struct.pack('!H',0xc000|pointer)+b'\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00'

def nested_compressed_query(identifier):
    q=compressed_record_query(identifier)
    return q[:10]+b'\x00\x02'+q[12:]+struct.pack('!H',0xc000|len(query(identifier)))+b'\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00'

def cookie_query(identifier):
    # RFC 7873 permits a DNS COOKIE exchange without a question.
    return struct.pack('!HHHHHH',identifier,0x0100,0,0,0,1)+b'\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x0c\x00\x0a\x00\x08abcdefgh'

def cookie_answer(q):
    return q[:2]+struct.pack('!HHHHH',0x8180,0,0,0,1)+q[12:]

def large_answer(q):
    txt=(b'\xc8'+b'x'*200)*3
    return q[:2]+struct.pack('!HHHHH',0x8180,1,1,0,0)+QUERY_NAME+b'\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c'+struct.pack('!H',len(txt))+txt

def answer(q):
    return q[:2]+struct.pack('!HHHHH',0x8180,1,1,0,0)+q[12:]+b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xcb\x00\x71\x63'


def udp_packet(dest,port,q,corrupt=False,ttl=64):
    udp=struct.pack('!HHHH',port,53,8+len(q),0)+q
    s=base.checksum(SRC+dest+struct.pack('!BBH',0,17,len(udp))+udp) or 0xffff
    udp=udp[:6]+struct.pack('!H',s^(1 if corrupt else 0))+udp[8:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),777,0x4000,ttl,17,0,SRC,dest)
    ip=ip[:10]+struct.pack('!H',base.checksum(ip))+ip[12:]
    return ip+udp

def add_ip_options(packet):
    h=bytearray(packet[:20]+b'\x01\x01\x01\x00');h[0]=0x46
    h[2:4]=struct.pack('!H',len(packet)+4);h[10:12]=b'\0\0'
    h[10:12]=struct.pack('!H',base.checksum(bytes(h)))
    return bytes(h)+packet[20:]


def recv_udp(conn):
    n=struct.unpack('!H',base.read_exact(conn,2))[0]; p=base.read_exact(conn,n)
    return parse_udp(p)


def parse_udp(p):
    assert p[0]>>4==4 and p[9]==17 and p[16:20]==SRC
    ihl=(p[0]&15)*4; assert struct.unpack('!H',p[2:4])[0]==len(p) and base.checksum(p[:ihl])==0
    udp=p[ihl:]; source,dest,length,checksum=struct.unpack('!HHHH',udp[:8]); assert source==53 and length==len(udp)
    assert checksum and base.checksum(p[12:20]+struct.pack('!BBH',0,17,len(udp))+udp)==0
    return p[12:16],dest,udp[8:]


def dns_server(listener,errors):
    try:
        for ident in (0x1234,0x9876,0x1212,0x1213,0x7778,0x9999,0x9998,0xcccc,0x4444,0xaaaa,0xbbbb,0xdddd,0x6666,0x7777,0x1357,0x1358):
            with listener.accept()[0] as c:
                c.settimeout(15); length=struct.unpack('!H',base.read_exact(c,2))[0]
                q=base.read_exact(c,length); assert q==(nested_compressed_query(ident) if ident==0x1358 else compressed_record_query(ident) if ident==0x1357 else edns_query(ident) if ident==0x7777 else cookie_query(ident) if ident in (0x9999,0x9998) else query(ident))
                response=cookie_answer(q) if ident in (0x9999,0x9998) else answer(query(ident) if ident in (0x1357,0x1358) else q)
                if ident==0x9998:response=response[:5]+b'\x01'+response[6:]
                if ident==0xcccc: response=response[:13]+b'E'+response[14:]
                if ident==0x4444: response=b'\x55\x55'+response[2:]
                if ident in (0xaaaa,0xbbbb):
                    response=response[:13]+b'X'+response[14:]
                    if ident==0xbbbb: response+=b'X'*600
                if ident==0xdddd: response=response[:27]+b'\x1c'+response[28:]
                if ident==0x6666: response=response+b'X'*600
                if ident==0x7777: response=large_answer(q)
                c.sendall(struct.pack('!H',len(response))+response)
    except BaseException as e: errors.append(e)


def run(mode,flash,config,temp):
    cfg=temp/'dns-xray.json';cfg.write_text(__import__('json').dumps(config)); logpath=temp/'dns-qemu.log'; xlogpath=temp/'dns-xray.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as dns,base.make_listener(19004) as bridge,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        errors=[]; worker=threading.Thread(target=dns_server,args=(dns,errors),daemon=True); worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT); qemu=None
        try:
            time.sleep(.3)
            if xray.poll() is not None: raise RuntimeError(xlogpath.read_text(errors='replace'))
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c: c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                c.settimeout(20); base.wait_line(logpath,'relay_test: READY',qemu)
                servers=[socket.inet_aton('8.8.8.8'),socket.inet_aton('192.168.4.1')]
                # With at most one question, no earlier DNS name exists for
                # its first QNAME to reference. Drop header, self and cyclic
                # pointers without forwarding them to the resolver.
                for name in (b'\xc0\x00', b'\xc0\x0c', b'\x01a\xc0\x0c'):
                    malformed=struct.pack('!HHHHHH',0x4321,0x0100,1,0,0,0)+name+b'\x00\x01\x00\x01'
                    base.send_frame(c,udp_packet(servers[0],52000,malformed))
                c.settimeout(1)
                try:recv_udp(c);raise AssertionError('malformed question produced a DNS reply')
                except socket.timeout:pass
                c.settimeout(20)
                for server,port,ident in zip(servers,(52001,52002),(0x1234,0x9876)):
                    q=query(ident); datagram=udp_packet(server,port,q)
                    if ident==0x1234:
                        first,last=base.fragment_ip(datagram,16)
                        base.send_frame(c,last); base.send_frame(c,first)
                    else: base.send_frame(c,datagram)
                    source,dport,response=recv_udp(c)
                    assert (source,dport,response)==(server,port,answer(q))
                base.send_frame(c,udp_packet(servers[0],52015,query(0x1211),corrupt=True,ttl=1))
                c.settimeout(1)
                try:base.read_exact(c,2);raise AssertionError('invalid UDP checksum elicited ICMP')
                except socket.timeout:pass
                base.send_frame(c,udp_packet(socket.inet_aton('255.255.255.255'),52015,query(0x1211),ttl=1))
                try:base.read_exact(c,2);raise AssertionError('broadcast DNS elicited ICMP')
                except socket.timeout:pass
                c.settimeout(20)
                for options in (False,True):
                    expired=udp_packet(servers[0],52015,query(0x1211),ttl=1)
                    if options:expired=add_ip_options(expired)
                    base.send_frame(c,expired)
                    n=struct.unpack('!H',base.read_exact(c,2))[0];icmp=base.read_exact(c,n)
                    ihl=(icmp[0]&15)*4
                    assert icmp[9]==1 and icmp[12:16]==servers[1] and icmp[16:20]==SRC
                    assert base.checksum(icmp[:ihl])==0 and base.checksum(icmp[ihl:])==0
                    assert icmp[ihl:ihl+2]==b'\x0b\x00' and icmp[ihl+8:]==expired[:(expired[0]&15)*4+8]
                for ident,server,ttl,port in ((0x1212,servers[0],2,52016),(0x1213,servers[1],1,52017)):
                    q=query(ident);base.send_frame(c,udp_packet(server,port,q,ttl=ttl))
                    assert recv_udp(c)==(server,port,answer(q))
                q=query(0x7778);first,last=base.fragment_ip_with_options(udp_packet(servers[0],52014,q),16)
                base.send_frame(c,last);base.send_frame(c,first)
                assert recv_udp(c)==(servers[0],52014,answer(q))
                q=cookie_query(0x9999);base.send_frame(c,udp_packet(servers[0],52012,q))
                assert recv_udp(c)==(servers[0],52012,cookie_answer(q))
                q=cookie_query(0x9998);base.send_frame(c,udp_packet(servers[0],52013,q))
                c.settimeout(1)
                try:recv_udp(c);raise AssertionError('question-count mismatch received response')
                except socket.timeout:pass
                q=query(0xcccc);base.send_frame(c,udp_packet(servers[0],52010,q))
                source,dport,response=recv_udp(c)
                expected=answer(q);expected=expected[:13]+b'E'+expected[14:]
                assert (source,dport,response)==(servers[0],52010,expected)
                base.send_frame(c,udp_packet(servers[0],52004,query(0x4444)))
                c.settimeout(1)
                try: recv_udp(c); raise AssertionError('mismatched DNS transaction ID received response')
                except socket.timeout: pass
                for ident,port in ((0xaaaa,52008),(0xbbbb,52009),(0xdddd,52011)):
                    base.send_frame(c,udp_packet(servers[0],port,query(ident)))
                    try: recv_udp(c); raise AssertionError('mismatched DNS question received response')
                    except socket.timeout: pass
                q=query(0x6666); base.send_frame(c,udp_packet(servers[0],52005,q))
                source,dport,response=recv_udp(c)
                assert source==servers[0] and dport==52005 and response[:2]==q[:2]
                assert response[2]&0x82==0x82 and response[4:6]==b'\x00\x01' and response[6:12]==b'\0'*6 and response[12:]==q[12:]
                q=edns_query(0x7777); base.send_frame(c,udp_packet(servers[0],52006,q))
                source,dport,response=recv_udp(c)
                assert (source,dport,response)==(servers[0],52006,large_answer(q))
                # Compression must refer to an earlier valid name, never the
                # DNS header, the pointer itself, or a later byte.
                record_offset=len(query(0x1356))
                for pointer in (0,record_offset,record_offset+2):
                    base.send_frame(c,udp_packet(servers[0],52018,compressed_record_query(0x1356,pointer)))
                q=compressed_record_query(0x1357);base.send_frame(c,udp_packet(servers[0],52019,q))
                assert recv_udp(c)==(servers[0],52019,answer(query(0x1357)))
                q=nested_compressed_query(0x1358);base.send_frame(c,udp_packet(servers[0],52020,q))
                assert recv_udp(c)==(servers[0],52020,answer(query(0x1358)))
                # Overlap/duplicate fragments must not complete a datagram.
                first,last=base.fragment_ip(udp_packet(servers[0],52007,query(0x8888)),16)
                base.send_frame(c,first); base.send_frame(c,first); base.send_frame(c,last)
                c.settimeout(1)
                try: recv_udp(c); raise AssertionError('overlapping IPv4 fragments accepted')
                except socket.timeout: pass
                base.send_frame(c,udp_packet(servers[0],52003,query(0x5555),corrupt=True))
                c.settimeout(1)
                try: recv_udp(c); raise AssertionError('invalid UDP checksum received response')
                except socket.timeout: pass
            worker.join(timeout=5)
            if errors or worker.is_alive(): raise AssertionError(f'DNS target: {errors}')
            base.wait_line(logpath,'relay_test: DONE',qemu); xlog.flush()
            if os.environ.get('PROXY_TEST_REQUIRE_REF')=='1':assert 'external reference RX pbufs enabled' in logpath.read_text(errors='replace')
            assert xlogpath.read_text(errors='replace').count(f'accepted tcp:{RESOLVER}:53')==16
            print(f'PASS {mode}: DNS-over-TCP, original source, IDs, forged response, EDNS, truncation, valid and invalid record compression, cyclic first-question rejection, fragments and checksum rejection')
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-6000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            for p in (qemu,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    config={'log':{'loglevel':'warning'},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    with tempfile.TemporaryDirectory(prefix='esp32-dns-') as d:
        temp=Path(d)
        for mode in ('T','W'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
                '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,config,temp)

if __name__=='__main__':main()
