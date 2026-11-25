#!/usr/bin/env python3
"""Optional public DNS + HTTP through simulated AP/STA and VMess/Xray."""
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
import espemu_wifi_test as wifi
import qemu_dns_relay_test as dns
import qemu_public_network_test as public
import qemu_transparent_relay_test as base

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/os.environ.get('WIFI_TEST_BUILD','build-wifi-sntp-proxy')
PUBLIC_SNTP=os.environ.get('WIFI_TEST_PUBLIC_SNTP')=='1'
FAILOVER=os.environ.get('WIFI_TEST_SNTP_FAILOVER')=='1'
base.SRC=socket.inet_aton('192.168.4.3');dns.SRC=base.SRC


def public_ntp(conn):
    # The destination is public; only address resolution here uses the host.
    ip=socket.gethostbyname(os.environ.get('PUBLIC_NTP_HOST','time.cloudflare.com'))
    destination=socket.inet_aton(ip); source=base.SRC
    request=bytearray(48);request[0]=0x23
    struct.pack_into('!II',request,40,int(time.time())+2208988800,0x12345678)
    udp=struct.pack('!HHHH',53001,123,56,0)+request
    checksum=base.checksum(source+destination+struct.pack('!BBH',0,17,len(udp))+udp) or 0xffff
    udp=udp[:6]+struct.pack('!H',checksum)+udp[8:]
    ip_header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),4381,0,64,17,0,source,destination)
    ip_header=ip_header[:10]+struct.pack('!H',base.checksum(ip_header))+ip_header[12:]
    base.send_frame(conn,ip_header+udp)
    n=struct.unpack('!H',base.read_exact(conn,2))[0];packet=base.read_exact(conn,n)
    ihl=(packet[0]&15)*4;reply=packet[ihl:]
    assert packet[9]==17 and packet[12:16]==destination and packet[16:20]==source
    assert len(packet)==struct.unpack('!H',packet[2:4])[0] and base.checksum(packet[:ihl])==0
    src,dst,length,checksum=struct.unpack('!HHHH',reply[:8])
    assert (src,dst,length)==(123,53001,len(reply)) and len(reply)==56
    if checksum:assert base.checksum(packet[12:20]+struct.pack('!BBH',0,17,len(reply))+reply)==0
    payload=reply[8:];assert payload[0]&7==4 and 1<=payload[1]<=15 and payload[24:32]==request[40:48]
    server_time=struct.unpack('!I',payload[40:44])[0]-2208988800
    assert abs(server_time-int(time.time()))<600
    return ip


def run(mode,temp):
    header=(BUILD/'config/sdkconfig.h').read_text()
    assert ('#define CONFIG_PROXY_TEST_LOCAL_SNTP 1' in header)==(not PUBLIC_SNTP)
    assert ('#define CONFIG_PROXY_TEST_PUBLIC_SNTP 1' in header)==PUBLIC_SNTP
    assert ('#define CONFIG_PROXY_TEST_SNTP_FAILOVER 1' in header)==FAILOVER
    if FAILOVER and PUBLIC_SNTP:raise ValueError('failover fixture and public SNTP are mutually exclusive')
    assert f'#define CONFIG_PROXY_DNS_RESOLVER "{dns.RESOLVER}"' in header
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));web_port=sock.getsockname()[1]
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'finalRules':[{'action':'allow'}]}}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/f'{mode}.bin';logpath=temp/'wifi.log';xlogpath=temp/'xray.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as ntp,socket.socket() as bridge,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        stop=threading.Event();requests=[];release=threading.Event();release.set();thread=None
        if not PUBLIC_SNTP:
            ntp.bind(('127.0.0.1',19123))
            thread=threading.Thread(target=wifi.ntp_fixture,args=(ntp,stop,requests,threading.Event(),release),daemon=True);thread.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);proc=None
        try:
            time.sleep(.3)
            if xray.poll() is not None:raise RuntimeError(xlogpath.read_text(errors='replace'))
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web_port}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','configure-me','--save-state'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            wifi.wait_for(web_port,proc,'/api/config',lambda _:True)
            settings=dict(wifi.CONFIG,address='10.0.2.1',port=19002 if mode=='W' else 19001,transport='ws' if mode=='W' else 'tcp',path='/vmess',host='example.test')
            assert b'Saved' in wifi.request(web_port,'/api/config',settings)
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled') and s.get('time_synced'),timeout=90)
            assert (PUBLIC_SNTP or requests) and abs(status['unix_time']-int(time.time()))<120
            if FAILOVER:
                log.flush();trace=logpath.read_text(errors='replace')
                first=trace.find('SNTP destination=192.0.2.1');second=trace.find('SNTP destination=198.51.100.1');third=trace.find('SNTP destination=10.0.2.1')
                assert 0<=first<second<third, 'SNTP did not try both unresponsive servers before the fixture'
            baseline=status['free_heap']
            bridge.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);bridge.bind(('127.0.0.1',19004));bridge.listen(4);bridge.settimeout(30)
            assert b'Bridge starting' in wifi.request(web_port,'/api/test/bridge-start',{})
            with bridge.accept()[0] as c:
                c.settimeout(40);c.sendall(bytes(8));requested=socket.inet_aton('8.8.8.8')
                ntp_address=public_ntp(c)
                xlog.flush();assert 'accepted tcp:' not in xlogpath.read_text(errors='replace'), 'NTP must not open a VMess session'
                base.send_frame(c,dns.udp_packet(requested,52001,public.QUERY))
                source,port,response=dns.recv_udp(c);assert source==requested and port==52001
                address=public.address_from_response(response);base.DST=socket.inet_aton(address)
                wire,body=public.http_exchange(c)
            deadline=time.monotonic()+10;match=None
            while time.monotonic()<deadline:
                log.flush();match=re.search(r'wifi_inject_test: DONE heap_free=(\d+) heap_min=(\d+) internal_min=(\d+)',logpath.read_text(errors='replace'))
                if match:break
                time.sleep(.1)
            if not match:raise TimeoutError('test bridge did not report heap')
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('proxy')=='connected' and s.get('forwarded_connections',0)>=1,timeout=15)
            xlog.flush();output=xlogpath.read_text(errors='replace')
            assert f'accepted tcp:{dns.RESOLVER}:53' in output and f'accepted tcp:{address}:80' in output
            assert int(match.group(1))+16384>=baseline
            print(json.dumps({'result':'PASS','mode':mode,'sta_ip':status['sta_ip'],'resolver':dns.RESOLVER,'resolved_ipv4':address,'http_status':200,'http_wire_bytes':wire,'http_body_bytes':body,'heap_before':baseline,'heap_after':int(match.group(1)),'minimum_free_heap':int(match.group(2)),'minimum_internal_heap':int(match.group(3)),'time_source':'public SNTP servers' if PUBLIC_SNTP else 'fallback SNTP fixture' if FAILOVER else 'local SNTP fixture','sntp_attempts':['192.0.2.1','198.51.100.1','10.0.2.1'] if FAILOVER else [],'public_ntp_direct':ntp_address,'scope':'public DNS and HTTP via injected AP IP and simulated Wi-Fi STA; no physical RF'}),flush=True)
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-8000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            stop.set();release.set();ntp.close()
            if thread:thread.join(timeout=2)
            for p in (proc,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-wifi-public-') as d:
        for mode in os.environ.get('PROXY_TEST_MODES','TW'):
            if mode not in 'TW':raise ValueError('modes must be T or W')
            run(mode,Path(d))

if __name__=='__main__':main()
