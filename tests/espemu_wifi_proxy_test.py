#!/usr/bin/env python3
"""Inject AP-side IP traffic into Wi-Fi build, then relay via its real STA."""
import json
import errno
import os
import re
import select
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_dns_relay_test as dns
import qemu_relay_concurrency_test as stress

ROOT=Path(__file__).resolve().parents[1];BUILD=ROOT/os.environ.get('WIFI_TEST_BUILD','build-wifi-inject')
base.SRC=socket.inet_aton('192.168.4.3');dns.SRC=base.SRC
DNS_NODE_RECOVERY=os.environ.get('PROXY_TEST_DNS_NODE_RECOVERY')=='1'
RECOVERY=os.environ.get('PROXY_TEST_RECOVERY')=='1' or DNS_NODE_RECOVERY
TARGET_EOF=os.environ.get('PROXY_TEST_TARGET_EOF')=='1'
WIFI_RECONNECT=os.environ.get('PROXY_TEST_WIFI_RECONNECT')=='1'
STATUS_RECONNECT=os.environ.get('PROXY_TEST_STATUS_RECONNECT')=='1'
LOCAL_SNTP=os.environ.get('WIFI_TEST_LOCAL_SNTP')=='1'
DIRECT_NTP=os.environ.get('WIFI_TEST_NTP_DIRECT')=='1'
DIRECT_LAN=os.environ.get('WIFI_TEST_LAN_DIRECT')=='1'
NODE_ADDRESS=os.environ.get('PROXY_TEST_NODE_ADDRESS','10.0.2.1')
NTP_REQUEST=b'\x23'+bytes(range(1,48))
NTP_RESPONSE=b'\x24\x01'+bytes(range(2,48))
LAN_ADDRESS=socket.inet_aton('10.0.2.1')
LAN_REQUEST=b'local network request\n'
LAN_RESPONSE=b'local network response\n'

def lan_packet(seq,ack,flags,data=b''):
    tcp=struct.pack('!HHIIBBHHH',53002,19006,seq,ack,5<<4,flags,32768,0,0)+data
    pseudo=dns.SRC+LAN_ADDRESS+struct.pack('!BBH',0,6,len(tcp))
    tcp=tcp[:16]+struct.pack('!H',base.checksum(pseudo+tcp))+tcp[18:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp),1300,0x4000,64,6,0,dns.SRC,LAN_ADDRESS)
    ip=ip[:10]+struct.pack('!H',base.checksum(ip))+ip[12:]
    return ip+tcp

def receive_lan(conn):
    n=struct.unpack('!H',base.read_exact(conn,2))[0];packet=base.read_exact(conn,n)
    ihl=(packet[0]&15)*4;tcp=packet[ihl:]
    assert packet[9]==6 and packet[12:16]==LAN_ADDRESS and packet[16:20]==dns.SRC
    assert struct.unpack('!H',packet[2:4])[0]==n and base.checksum(packet[:ihl])==0
    assert base.checksum(packet[12:20]+struct.pack('!BBH',0,6,len(tcp))+tcp)==0
    source,dest,seq,ack,hlen,flags,_,_,_=struct.unpack('!HHIIBBHHH',tcp[:20])
    assert (source,dest)==(19006,53002)
    return seq,ack,flags,tcp[(hlen>>4)*4:]

def direct_lan_exchange(conn):
    seq=0x24567890;base.send_frame(conn,lan_packet(seq,0,2))
    remote,ack,flags,data=receive_lan(conn)
    assert flags&0x12==0x12 and ack==seq+1 and not data
    seq+=1;expected=remote+1;base.send_frame(conn,lan_packet(seq,expected,0x10))
    base.send_frame(conn,lan_packet(seq,expected,0x18,LAN_REQUEST));seq+=len(LAN_REQUEST)
    base.send_frame(conn,lan_packet(seq,expected,0x11));seq+=1
    result=bytearray();fin=False
    while not fin:
        remote,_,flags,data=receive_lan(conn)
        if flags&4:raise AssertionError('local network connection reset')
        if data:
            if remote==expected:result.extend(data);expected+=len(data)
            elif remote>expected:raise AssertionError('local network response out of order')
            base.send_frame(conn,lan_packet(seq,expected,0x10))
        if flags&1:
            if remote+len(data)==expected:expected+=1
            base.send_frame(conn,lan_packet(seq,expected,0x10));fin=True
    assert bytes(result)==LAN_RESPONSE

def direct_ntp_packet(source=None,payload=NTP_REQUEST):
    source=dns.SRC if source is None else source
    dst=socket.inet_aton('10.0.2.1');udp=struct.pack('!HHHH',53001,123,8+len(payload),0)+payload
    checksum=base.checksum(source+dst+struct.pack('!BBH',0,17,len(udp))+udp) or 0xffff
    udp=udp[:6]+struct.pack('!H',checksum)+udp[8:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1234,0,64,17,0,source,dst)
    ip=ip[:10]+struct.pack('!H',base.checksum(ip))+ip[12:]
    return ip+udp

def check_ntp_response(conn):
    n=struct.unpack('!H',base.read_exact(conn,2))[0];packet=base.read_exact(conn,n)
    ihl=(packet[0]&15)*4;udp=packet[ihl:]
    assert packet[9]==17 and packet[12:16]==socket.inet_aton('10.0.2.1') and packet[16:20]==dns.SRC
    assert struct.unpack('!H',packet[2:4])[0]==n and base.checksum(packet[:ihl])==0
    source,dest,length,checksum=struct.unpack('!HHHH',udp[:8])
    assert (source,dest,length)==(123,53001,len(udp)),(source,dest,length,len(udp))
    # IPv4 permits a zero UDP checksum; validate it when one is present.
    if checksum:assert base.checksum(packet[12:20]+struct.pack('!BBH',0,17,len(udp))+udp)==0
    assert udp[8:]==NTP_RESPONSE


def dns_server(listener,errors):
    try:
        expected={dns.query(0x1234),dns.query(0x1235)} if DIRECT_LAN else {dns.query(0x1234)}
        for _ in range(len(expected)):
            with listener.accept()[0] as c:
                c.settimeout(20); n=struct.unpack('!H',base.read_exact(c,2))[0];q=base.read_exact(c,n)
                assert q in expected;expected.remove(q)
                answer=dns.answer(q);c.sendall(struct.pack('!H',len(answer))+answer)
        assert not expected
    except BaseException as e: errors.append(e)


def run(mode,temp):
    if STATUS_RECONNECT and not LOCAL_SNTP:raise ValueError('status reconnect test requires local SNTP')
    config_header=(BUILD/'config/sdkconfig.h').read_text()
    assert ('#define CONFIG_PROXY_TEST_LOCAL_SNTP 1' in config_header)==LOCAL_SNTP
    assert f'#define CONFIG_PROXY_DNS_RESOLVER "{dns.RESOLVER}"' in config_header, 'test resolver does not match firmware'
    with socket.socket() as s:s.bind(('127.0.0.1',0));web_port=s.getsockname()[1]
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'routing':{'rules':[{'type':'field','port':'53','outboundTag':'dns'}]},
        'outbounds':[{'tag':'http','protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}},
                     {'tag':'dns','protocol':'freedom','settings':{'redirect':'127.0.0.1:19005','finalRules':[{'action':'allow'}]}}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/f'flash-{mode}.bin';logpath=temp/'firmware.log';xlogpath=temp/'xray.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
    with base.make_listener(19003) as http,socket.socket() as bridge,base.make_listener(19005) as resolver,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        errors=[];request_arrived=threading.Event();dns_completed=threading.Event()
        def http_server():
            try:
                with http.accept()[0] as c:
                    c.settimeout(30)
                    assert base.read_exact(c,len(base.REQUEST))==base.REQUEST
                    request_arrived.set()
                    if not dns_completed.wait(20):raise TimeoutError('DNS did not finish while HTTP session was open')
                    if TARGET_EOF and c.recv(1)!=b'':raise AssertionError('unexpected bytes after HTTP request')
                    c.sendall(base.RESPONSE)
            except BaseException as e:errors.append(e);request_arrived.set()
        workers=[threading.Thread(target=http_server,daemon=True),threading.Thread(target=dns_server,args=(resolver,errors),daemon=True)]
        for w in workers:w.start()
        if RECOVERY:
            for port in (19001,19002):
                with socket.socket() as probe:
                    probe.settimeout(1)
                    assert probe.connect_ex(('127.0.0.1',port))==errno.ECONNREFUSED, f'node port {port} is already in use'
        xray=None if RECOVERY else subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);proc=None
        ntp_sock=None;ntp_thread=None;ntp_requests=[];ntp_stop=threading.Event();release_valid=threading.Event()
        direct_sock=None;direct_thread=None;direct_done=threading.Event()
        lan_listener=None;lan_thread=None;lan_done=threading.Event()
        try:
            if LOCAL_SNTP:
                ntp_sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);ntp_sock.bind(('127.0.0.1',19123))
                release_valid.set();invalid_sent=threading.Event()
                ntp_thread=threading.Thread(target=wifi.ntp_fixture,args=(ntp_sock,ntp_stop,ntp_requests,invalid_sent,release_valid),daemon=True);ntp_thread.start()
            if DIRECT_NTP:
                direct_sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);direct_sock.bind(('127.0.0.1',123));direct_sock.settimeout(30)
                def direct_server():
                    try:
                        for _ in range(2):
                            data,peer=direct_sock.recvfrom(512)
                            if data!=NTP_REQUEST:
                                print('unexpected upstream NTP payload:',repr(data),flush=True)
                                raise AssertionError('upstream received forged or invalid NTP packet')
                            direct_sock.sendto(NTP_RESPONSE,peer)
                        direct_done.set()
                    except BaseException as e:errors.append(e);direct_done.set()
                direct_thread=threading.Thread(target=direct_server,daemon=True);direct_thread.start()
            if DIRECT_LAN:
                lan_listener=base.make_listener(19006)
                def lan_server():
                    try:
                        with lan_listener.accept()[0] as c:
                            c.settimeout(20);assert base.read_exact(c,len(LAN_REQUEST))==LAN_REQUEST
                            c.sendall(LAN_RESPONSE);c.shutdown(socket.SHUT_WR)
                            while c.recv(512):pass
                        lan_done.set()
                    except BaseException as e:errors.append(e);lan_done.set()
                lan_thread=threading.Thread(target=lan_server,daemon=True);lan_thread.start()
            cmd=[wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web_port}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','configure-me','--save-state']
            if os.environ.get('WIFI_TEST_PSRAM'):cmd+=['--psram-size',os.environ['WIFI_TEST_PSRAM']]
            proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            wifi.wait_for(web_port,proc,'/api/config',lambda c:True)
            cfgdata=dict(wifi.CONFIG,address=NODE_ADDRESS,port=19002 if mode=='W' else 19001,transport='ws' if mode=='W' else 'tcp',path='/vmess',host='example.test')
            assert b'Saved' in wifi.request(web_port,'/api/config',cfgdata)
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled') and (not LOCAL_SNTP or s.get('time_synced')),timeout=90)
            if os.environ.get('PROXY_TEST_PRESERVE_SECRETS')=='1':
                stored=json.loads(wifi.request(web_port,'/api/config'))
                assert all(k not in stored for k in ('sta_password','ap_password','uuid'))
                log.flush(); boot_count=logpath.read_text(errors='replace').count('main_task: Calling app_main()')
                assert b'Saved' in wifi.request(web_port,'/api/config',stored)
                deadline=time.monotonic()+30
                while time.monotonic()<deadline:
                    log.flush()
                    if logpath.read_text(errors='replace').count('main_task: Calling app_main()')>boot_count: break
                    time.sleep(.2)
                else: raise TimeoutError('reboot after redacted configuration save')
                status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled') and (not LOCAL_SNTP or s.get('time_synced')),timeout=90)
            assert status['dns_resolver']==dns.RESOLVER and status['dns_resolver_valid'] is True
            if LOCAL_SNTP:assert ntp_requests and abs(status['unix_time']-int(time.time()))<120
            baseline_heap=status['free_heap']
            if WIFI_RECONNECT:
                log.flush();initial=logpath.read_text(errors='replace')
                connects=initial.count('wifi:connected with myssid');disconnects=initial.count('wifi_manager: STA disconnected')
                assert connects>=1 and b'Cycling' in wifi.request(web_port,'/api/test/wifi-cycle',{})
                deadline=time.monotonic()+25
                while time.monotonic()<deadline:
                    if proc.poll() is not None:raise RuntimeError('emulator exited during Wi-Fi reconnect')
                    try:status=json.loads(wifi.request(web_port,'/api/status'))
                    except (OSError,ValueError):status={}
                    log.flush();lines=logpath.read_text(errors='replace')
                    if lines.count('wifi_manager: STA disconnected')>disconnects and lines.count('wifi:connected with myssid')>connects and status.get('sta_connected') and status.get('napt_enabled'):break
                    time.sleep(.1)
                else:raise TimeoutError('Wi-Fi did not reconnect before proxy test')
            bridge.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            bridge.bind(('127.0.0.1',19004));bridge.listen(4)
            assert b'Bridge starting' in wifi.request(web_port,'/api/test/bridge-start',{})
            bridge.settimeout(30)
            with bridge.accept()[0] as c:
                c.settimeout(30)
                c.sendall((0 if LOCAL_SNTP else int(time.time())).to_bytes(8,'big'))
                if DIRECT_NTP:
                    # A forged off-subnet source must not reach the upstream
                    # NTP fixture; it rejects this distinctive payload.
                    spoof=direct_ntp_packet(socket.inet_aton('192.168.5.2'),b'forged source')
                    base.send_frame(c,spoof)
                    base.send_frame(c,direct_ntp_packet());check_ntp_response(c)
                    first,last=base.fragment_ip(direct_ntp_packet(),24)
                    base.send_frame(c,last);base.send_frame(c,first);check_ntp_response(c)
                    assert direct_done.wait(5) and not errors,errors
                    xlog.flush();assert 'accepted tcp:' not in xlogpath.read_text(errors='replace'), 'NTP opened a VMess session'
                if DIRECT_LAN:
                    direct_lan_exchange(c)
                    assert lan_done.wait(5) and not errors,errors
                    xlog.flush();assert 'accepted tcp:' not in xlogpath.read_text(errors='replace'), 'local network traffic opened a VMess session'
                if RECOVERY:
                    probe_baseline=json.loads(wifi.request(web_port,'/api/status'))
                    # First open a downstream TCP connection while no VMess
                    # server is listening; it must terminate and free its slot.
                    port=50124;seq=0x31500000
                    base.send_frame(c,stress.packet(port,seq,0,2))
                    dp,remote,ack,flags,data=stress.recv_packet(c)
                    assert dp==port and flags&0x12==0x12 and ack==seq+1 and not data
                    seq+=1;expected=remote+1;base.send_frame(c,stress.packet(port,seq,expected,0x10))
                    while True:
                        dp,remote,ack,flags,data=stress.recv_packet(c)
                        if dp!=port:continue
                        assert not data
                        if flags&4:break
                        if flags&1:
                            base.send_frame(c,stress.packet(port,seq,remote+1,0x10));break
                    # Drain retransmitted packets before the next test uses a
                    # different client port on the same injection bridge.
                    while select.select([c],[],[],.2)[0]:stress.recv_packet(c)
                    offline_status=wifi.wait_for(web_port,proc,'/api/status',lambda s:(not s.get('time_synced') or s.get('proxy')=='last connection failed') and s.get('active_connections')==0,timeout=10)
                    assert offline_status['free_heap']+16384>=baseline_heap, (baseline_heap,offline_status['free_heap'])
                    if DNS_NODE_RECOVERY:
                        assert offline_status['free_heap']+4096>=probe_baseline['free_heap'],(probe_baseline,offline_status)
                        log.flush();assert 'node address resolution failed:' in logpath.read_text(errors='replace')
                        Path(os.environ['DNS_FIXTURE_GATE_FILE']).write_text('ready')
                    xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT)
                    time.sleep(.3)
                    if xray.poll() is not None:raise RuntimeError('Xray did not start')
                q=dns.query(0x1234);server=socket.inet_aton('192.168.4.1')
                queries={52001:(server,q)}
                if DIRECT_LAN:queries[52002]=(LAN_ADDRESS,dns.query(0x1235))
                dns_received=set()
                original_send,original_receive=base.send_frame,base.receive
                send_lock=threading.Lock()
                def send_frame(conn,packet):
                    with send_lock: original_send(conn,packet)
                def receive(conn):
                    while True:
                        n=struct.unpack('!H',base.read_exact(conn,2))[0];packet=base.read_exact(conn,n)
                        if packet[9]==17:
                            source,port,response=dns.parse_udp(packet)
                            assert port in queries and port not in dns_received
                            expected_source,query=queries[port]
                            assert (source,response)==(expected_source,dns.answer(query))
                            dns_received.add(port)
                            if len(dns_received)==len(queries):dns_completed.set()
                            continue
                        return base.parse_tcp(packet)
                def inject_dns():
                    if not request_arrived.wait(20):errors.append(TimeoutError('HTTP request did not arrive'));return
                    try:
                        for port,(destination,query) in queries.items():send_frame(c,dns.udp_packet(destination,port,query))
                    except BaseException as e:errors.append(e)
                injector=threading.Thread(target=inject_dns,daemon=True)
                try:
                    base.send_frame,base.receive=send_frame,receive
                    injector.start();base.downstream(c);injector.join(5)
                    assert dns_completed.is_set() and not injector.is_alive()
                finally:
                    base.send_frame,base.receive=original_send,original_receive
            for w in workers:w.join(10)
            if errors or any(w.is_alive() for w in workers):raise AssertionError(f'targets: {errors}')
            deadline=time.monotonic()+10;match=None
            while time.monotonic()<deadline:
                log.flush();match=re.search(r'wifi_inject_test: DONE heap_free=(\d+) heap_min=(\d+) internal_min=(\d+) psram_min=(\d+) upload_stack_min=(\d+) upload_read_max=(\d+) relay_stack_min=(\d+) dns_stack_min=(\d+) lwip_stack_min=(\d+)',logpath.read_text(errors='replace'))
                if match:break
                time.sleep(.1)
            if not match:raise TimeoutError('Wi-Fi test bridge did not report heap')
            assert int(match.group(5))>=1536 and int(match.group(6))>0 and int(match.group(7))>=1536 and int(match.group(8))>=1536 and int(match.group(9))>=768,match.group(0)
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('forwarded_connections',0)>=1)
            xlog.flush();log.flush(); t=xlogpath.read_text(errors='replace')
            assert f'accepted tcp:{dns.RESOLVER}:53' in t and 'accepted tcp:8.8.8.8:80' in t
            assert t.count(f'accepted tcp:{dns.RESOLVER}:53')==(2 if DIRECT_LAN else 1)
            if DIRECT_NTP:assert 'accepted tcp:10.0.2.1:123' not in t
            if status['time_synced']:assert status['proxy']=='connected'
            if LOCAL_SNTP:assert 'wifi_inject_test: using synchronized SNTP clock' in logpath.read_text(errors='replace')
            if STATUS_RECONNECT:
                assert status['proxy']=='connected'
                lines=logpath.read_text(errors='replace');dis=lines.count('wifi_manager: STA disconnected');con=lines.count('wifi:connected with myssid')
                assert b'Cycling' in wifi.request(web_port,'/api/test/wifi-cycle',{})
                deadline=time.monotonic()+35;reset_status=None
                while time.monotonic()<deadline:
                    log.flush();lines=logpath.read_text(errors='replace')
                    try:s=json.loads(wifi.request(web_port,'/api/status'))
                    except (OSError,ValueError):s={}
                    if lines.count('wifi_manager: STA disconnected')>dis and lines.count('wifi:connected with myssid')>con and s.get('sta_connected') and s.get('proxy')=='not yet tested':
                        reset_status=s;break
                    time.sleep(.2)
                if not reset_status:raise TimeoutError(f'proxy status did not reset after reconnect: {s}')
                q=dns.query(0x3456)
                def recheck_dns():
                    try:
                        with resolver.accept()[0] as sock:
                            sock.settimeout(15);n=struct.unpack('!H',base.read_exact(sock,2))[0]
                            assert base.read_exact(sock,n)==q
                            answer=dns.answer(q);sock.sendall(struct.pack('!H',len(answer))+answer)
                    except BaseException as e:errors.append(e)
                recheck=threading.Thread(target=recheck_dns,daemon=True);recheck.start()
                deadline=time.monotonic()+10
                while time.monotonic()<deadline:
                    try:
                        if b'Bridge starting' in wifi.request(web_port,'/api/test/bridge-start',{}):break
                    except OSError:pass
                    time.sleep(.2)
                else:raise TimeoutError('test bridge could not restart after reconnect')
                with bridge.accept()[0] as c:
                    c.settimeout(20);c.sendall(bytes(8));server=socket.inet_aton('192.168.4.1')
                    base.send_frame(c,dns.udp_packet(server,52100,q))
                    while True:
                        n=struct.unpack('!H',base.read_exact(c,2))[0];packet=base.read_exact(c,n)
                        if packet[9]!=17:continue
                        assert dns.parse_udp(packet)==(server,52100,dns.answer(q));break
                recheck.join(10)
                if errors or recheck.is_alive():raise AssertionError(f'new DNS test: {errors}')
                status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('proxy')=='connected',timeout=15)
            log.flush();firmware_text=logpath.read_text(errors='replace')
            lookup_retries=firmware_text.count('node address lookup failed; retrying')
            dns_trace=[line for line in firmware_text.splitlines() if 'dns_trace:' in line]
            if os.environ.get('PROXY_TEST_EXPECT_LOOKUP_RETRY')=='1':assert lookup_retries>=1,'firmware did not retry the failed node lookup'
            print(json.dumps({'mode':mode,'result':'PASS','wifi_reconnected':WIFI_RECONNECT or STATUS_RECONNECT,'status_reconnect':STATUS_RECONNECT,'proxy_after_reconnect':reset_status['proxy'] if STATUS_RECONNECT else None,'offline_recovery':RECOVERY,'dns_node_recovery':DNS_NODE_RECOVERY,'offline_status':offline_status['proxy'] if RECOVERY else None,'heap_before_failure':baseline_heap,'heap_before_probe':probe_baseline['free_heap'] if RECOVERY else None,'heap_after_failure':offline_status['free_heap'] if RECOVERY else None,'sta_ip':status['sta_ip'],'proxy':status['proxy'],'resolver':dns.RESOLVER,'node_address':NODE_ADDRESS,'node_lookup_retries':lookup_retries,'upstream_dns_trace':dns_trace,'forwarded':status['forwarded_connections'],'free_heap':status['free_heap'],'bridge_free_heap':int(match.group(1)),'minimum_free_heap':int(match.group(2)),'minimum_upload_stack':int(match.group(5)),'maximum_upload_read':int(match.group(6)),'minimum_relay_stack':int(match.group(7)),'minimum_dns_stack':int(match.group(8)),'minimum_lwip_stack':int(match.group(9)),'time_synced':status['time_synced'],'clock_source':'local SNTP fixture' if LOCAL_SNTP else 'host test bridge','direct_ntp':DIRECT_NTP,'spoofed_ntp_rejected':DIRECT_NTP,'fragmented_ntp':DIRECT_NTP,'direct_lan_tcp':DIRECT_LAN,'target_waited_for_eof':TARGET_EOF,'scope':'IP injected into simulated Wi-Fi AP netif; STA uses Wi-Fi emulation; no physical RF'}))
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-9000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            if lan_listener:
                lan_listener.close()
                if lan_thread:lan_thread.join(timeout=2)
            if direct_sock:
                direct_sock.close()
                if direct_thread:direct_thread.join(timeout=2)
            if ntp_sock:
                ntp_stop.set();release_valid.set();ntp_sock.close()
                if ntp_thread:ntp_thread.join(timeout=2)
            for p in (proc,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-wifi-proxy-') as d:
        modes=os.environ.get('PROXY_TEST_MODES','TW')
        assert modes and set(modes)<=set('TW')
        for mode in modes:run(mode,Path(d))
if __name__=='__main__':main()
