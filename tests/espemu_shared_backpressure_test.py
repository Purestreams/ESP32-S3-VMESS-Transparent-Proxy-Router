#!/usr/bin/env python3
"""Exercise transparent VMess with a real closed downstream TCP window.

Four synthetic AP clients advertise window zero; eight read small replies.
The simulator bridges actual IPv4/TCP packets into the ESP AP netif.
"""
import contextlib, json, os, re, shutil, socket, struct, subprocess, tempfile, threading, time
from pathlib import Path
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_relay_concurrency_test as tcp
import qemu_dns_relay_test as dns

BUILD=base.ROOT/os.environ.get('WIFI_TEST_BUILD','build-shared-worker-12-test')
FLASH_SIZE=os.environ.get('WIFI_TEST_FLASH_SIZE','4MB')
PSRAM=os.environ.get('WIFI_TEST_PSRAM','')
CLIENTS=int(os.environ.get('SHARED_TEST_CLIENTS','12'));SLOW=int(os.environ.get('SHARED_TEST_SLOW','4'));FIRST=52000
SERVICES=os.environ.get('SHARED_TEST_SERVICES')=='1'
UDP_GUARD=os.environ.get('SHARED_TEST_UDP_GUARD')=='1'
UDP_COUNT=int(os.environ.get('SHARED_TEST_UDP_COUNT','1'))
assert 1<=UDP_COUNT<=1000
assert 1<=CLIENTS<=12 and 1<=SLOW<=CLIENTS

@contextlib.contextmanager
def clock_fixture():
    header=(BUILD/'config/sdkconfig.h').read_text()
    if '#define CONFIG_PROXY_TEST_LOCAL_SNTP 1' not in header:
        yield False
        return
    stop=threading.Event();release=threading.Event();release.set()
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1',19123))
        thread=threading.Thread(target=wifi.ntp_fixture,args=(sock,stop,[],threading.Event(),release),daemon=True)
        thread.start()
        try:yield True
        finally:
            stop.set();sock.close();thread.join(timeout=2)

base.SRC=socket.inet_aton('192.168.4.3')
dns.SRC=base.SRC
pcap_path=os.environ.get('SHARED_TEST_PCAP')
if pcap_path:
    capture=open(pcap_path,'wb')
    capture.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,101)) # DLT_RAW IPv4
    def record(packet):
        if len(packet)<20 or packet[0]>>4!=4:return
        now=time.time();sec=int(now);usec=int((now-sec)*1000000)
        capture.write(struct.pack('<IIII',sec,usec,len(packet),len(packet))+packet);capture.flush()
    real_send=base.send_frame;real_read=base.read_exact
    def send_frame(conn,packet):record(packet);return real_send(conn,packet)
    def read_exact(conn,n):
        data=real_read(conn,n)
        if n>=20:record(data)
        return data
    base.send_frame=send_frame;base.read_exact=read_exact

def packet(port,seq,ack,flags,data=b'',window=32768):
    p=bytearray(tcp.packet(port,seq,ack,flags,data))
    p[34:36]=struct.pack('!H',window);p[36:38]=b'\0\0'
    pseudo=p[12:20]+struct.pack('!BBH',0,6,len(p)-20)
    p[36:38]=struct.pack('!H',base.checksum(pseudo+p[20:]));return bytes(p)

def unsupported_udp(port,payload,destination_port=443):
    source=base.SRC;destination=socket.inet_aton('8.8.8.8')
    udp=struct.pack('!HHHH',port,destination_port,8+len(payload),0)+payload
    checksum=base.checksum(source+destination+struct.pack('!BBH',0,17,len(udp))+udp) or 0xffff
    udp=udp[:6]+struct.pack('!H',checksum)+udp[8:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),777,0,64,17,0,source,destination)
    ip=ip[:10]+struct.pack('!H',base.checksum(ip))+ip[12:]
    return ip+udp

def response(slow):
    body=bytes(i%251 for i in range(65536 if slow else 128))
    return f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode()+body

def main():
    with tempfile.TemporaryDirectory(prefix='shared-backpressure-') as d:
        p=Path(d);flash=p/'flash.bin';log=p/'fw.log';xlog=p/'xray.log';cfg=p/'xray.json'
        config={'log':{'loglevel':os.environ.get('SHARED_TEST_XRAY_LOGLEVEL','warning')},'inbounds':[{'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}}], 'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
        if os.environ.get('SHARED_TEST_XRAY_EXPERIMENTS'):
            config['inbounds'][0]['settings']['clients'][0]['experiments']=os.environ['SHARED_TEST_XRAY_EXPERIMENTS']
        if 'SHARED_TEST_XRAY_DOWNLINK_ONLY' in os.environ:
            config['policy']={'levels':{'0':{'downlinkOnly':int(os.environ['SHARED_TEST_XRAY_DOWNLINK_ONLY'])}}}
        if SERVICES:
            config['outbounds'][0]['tag']='http'
            config['outbounds'].append({'tag':'dns','protocol':'freedom','settings':{'redirect':'127.0.0.1:19005','finalRules':[{'action':'allow'}]}})
            config['routing']={'rules':[{'type':'field','ip':['223.5.5.5/32'],'port':'53','outboundTag':'dns'}]}
        cfg.write_text(json.dumps(config))
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size',FLASH_SIZE,'0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with socket.socket() as s:s.bind(('127.0.0.1',0));web=s.getsockname()[1]
        with clock_fixture() as local_sntp,base.make_listener(19003) as target,base.make_listener(19004) as bridge,base.make_listener(19005) as dns_target,log.open('wb') as out,xlog.open('wb') as xo:
            errors=[];threads=[];server=None;emu=None;barrier=threading.Barrier(CLIENTS,timeout=30)
            dns_query=dns.query(0x6871);dns_done=False;web_done=threading.Event();service_started=False
            def serve_dns():
                try:
                    with dns_target.accept()[0] as c:
                        c.settimeout(20);n=struct.unpack('!H',base.read_exact(c,2))[0];q=base.read_exact(c,n)
                        assert q==dns_query
                        answer=dns.answer(q);c.sendall(struct.pack('!H',len(answer))+answer)
                except BaseException as e:errors.append(e)
            def check_web():
                try:
                    page=wifi.request(web,'/');status=json.loads(wifi.request(web,'/api/status'))
                    assert b'ESP32 Proxy Router' in page and status.get('napt_enabled')
                except BaseException as e:errors.append(e)
                finally:web_done.set()
            if SERVICES:threading.Thread(target=serve_dns,daemon=True).start()
            def handle(c):
                try:
                    with c:
                        c.settimeout(45);req=b''
                        while b'\r\n\r\n' not in req:
                            b=c.recv(1024)
                            if not b:raise EOFError('request ended')
                            req+=b
                        assert req in (b'GET /slow HTTP/1.1\r\n\r\n',b'GET /fast HTTP/1.1\r\n\r\n')
                        barrier.wait()
                        time.sleep(float(os.environ.get('SHARED_TEST_BARRIER_DELAY','0')))
                        c.sendall(response(b'/slow' in req))
                except BaseException as e:errors.append(e)
            def serve():
                try:
                    for _ in range(CLIENTS):
                        c,_=target.accept();t=threading.Thread(target=handle,args=(c,),daemon=True);t.start();threads.append(t)
                    for t in threads:t.join(45)
                except BaseException as e:errors.append(e)
            thread=threading.Thread(target=serve,daemon=True);thread.start()
            try:
                server=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xo,stderr=subprocess.STDOUT)
                command=[wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state']
                if PSRAM:command+=['--psram-size',PSRAM]
                emu=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
                wifi.wait_for(web,emu,'/api/config',lambda c:True)
                assert b'Saved' in wifi.request(web,'/api/config',dict(wifi.CONFIG,port=19001,transport='tcp',path='/vmess',host=''))
                before=wifi.wait_for(web,emu,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled') and (not local_sntp or s.get('time_synced')),timeout=90)
                assert b'Bridge starting' in wifi.request(web,'/api/test/bridge-start',{})
                bridge.settimeout(30)
                with bridge.accept()[0] as c:
                    c.settimeout(45);c.sendall(int(time.time()).to_bytes(8,'big'));peers={};started=time.monotonic();release_elapsed=None
                    if UDP_GUARD:
                        for i in range(UDP_COUNT):base.send_frame(c,unsupported_udp(52998,b'unsupported-udp-test',443+i))
                    for i in range(CLIENTS):
                        port=FIRST+i;seq=0x40000000+i*0x10000
                        peers[port]={'send':seq+1,'recv':None,'data':bytearray(),'done':False,'slow':i<SLOW}
                        base.send_frame(c,packet(port,seq,0,2))
                    released=False;blocked_status=None;deadline=time.monotonic()+100;out_of_order=0
                    while time.monotonic()<deadline and not all(v['done'] for v in peers.values()):
                        packet_len=struct.unpack('!H',base.read_exact(c,2))[0];raw=base.read_exact(c,packet_len)
                        if raw[9]==17:
                            source,port,dns_response=dns.parse_udp(raw)
                            assert SERVICES and source==socket.inet_aton('8.8.8.8') and port==52999 and dns_response==dns.answer(dns_query)
                            dns_done=True
                            continue
                        ihl=(raw[0]&15)*4;segment=raw[ihl:]
                        assert raw[9]==6 and raw[12:16]==base.DST and raw[16:20]==base.SRC
                        assert base.checksum(raw[:ihl])==0 and base.checksum(raw[12:20]+struct.pack('!BBH',0,6,len(segment))+segment)==0
                        source,port,seq,ack,offset,flags,_,_,_=struct.unpack('!HHIIBBHHH',segment[:20]);assert source==80
                        data=segment[(offset>>4)*4:]
                        if port not in peers:continue
                        peer=peers[port];window=0 if peer['slow'] and not released else 32768
                        if peer['done']:continue
                        if peer['recv'] is None:
                            assert flags&0x12==0x12 and ack==peer['send']
                            peer['recv']=seq+1
                            base.send_frame(c,packet(port,peer['send'],peer['recv'],0x10,window=window))
                            req=b'GET /slow HTTP/1.1\r\n\r\n' if peer['slow'] else b'GET /fast HTTP/1.1\r\n\r\n'
                            base.send_frame(c,packet(port,peer['send'],peer['recv'],0x18,req,window));peer['send']+=len(req)
                            base.send_frame(c,packet(port,peer['send'],peer['recv'],0x11,window=window));peer['send']+=1
                        else:
                            assert not flags&4, f'unexpected reset: {port}'
                            if peer['slow'] and not released:
                                # Zero-window probes do not consume stream bytes.
                                base.send_frame(c,packet(port,peer['send'],peer['recv'],0x10,window=0))
                            else:
                                if data:
                                    if seq<=peer['recv']<seq+len(data):
                                        accepted=data[peer['recv']-seq:];peer['data'].extend(accepted);peer['recv']+=len(accepted)
                                    elif seq>peer['recv']:out_of_order+=1 # duplicate ACK; sender must retransmit
                                    base.send_frame(c,packet(port,peer['send'],peer['recv'],0x10,window=window))
                                if flags&1:
                                    if seq+len(data)==peer['recv']:
                                        peer['recv']+=1;peer['done']=True
                                    base.send_frame(c,packet(port,peer['send'],peer['recv'],0x10,window=window))
                        if not released and all(peer['recv'] is not None for peer in peers.values()) and all(bytes(peers[FIRST+i]['data'])==response(False) for i in range(SLOW,CLIENTS)):
                            if SERVICES and not service_started:
                                service_started=True;threading.Thread(target=check_web,daemon=True).start()
                                base.send_frame(c,dns.udp_packet(socket.inet_aton('8.8.8.8'),52999,dns_query))
                                continue
                            if SERVICES and (not web_done.is_set() or not dns_done):
                                if errors:raise AssertionError(f'service errors: {errors}')
                                continue
                            print(f'all {CLIENTS-SLOW} fast responses complete while slow windows remain closed',flush=True)
                            # Give worker time to fill lwIP's send queue against window zero.
                            deadline_block=time.monotonic()+15
                            while time.monotonic()<deadline_block:
                                out.flush();diagnostics=log.read_text(errors='replace')
                                if 'shared_vmess: downstream not writable' in diagnostics or 'shared_vmess: downstream backpressure' in diagnostics:break
                                time.sleep(.2)
                            assert 'shared_vmess: downstream not writable' in diagnostics or 'shared_vmess: downstream backpressure' in diagnostics
                            assert all(not peers[FIRST+i]['done'] for i in range(SLOW))
                            released=True
                            release_elapsed=time.monotonic()-started
                            print('opening slow windows',flush=True)
                            for i in range(SLOW):
                                port=FIRST+i;peer=peers[port]
                                base.send_frame(c,packet(port,peer['send'],peer['recv'],0x10,window=32768))
                    for port,peer in peers.items():assert peer['done'] and bytes(peer['data'])==response(peer['slow']),(port,len(peer['data']),peer['done'])
                thread.join(20);assert not errors and not thread.is_alive(),errors
                if SERVICES:assert web_done.is_set() and dns_done and not errors,errors
                status=wifi.wait_for(web,emu,'/api/status',lambda s:s.get('active_connections')==0 and s.get('shared_pool_in_use')==0 and s.get('shared_pool_waiters')==0,timeout=30)
                if UDP_GUARD:
                    entries=status.get('unsupported_udp',[])
                    assert any(e['source']=='192.168.4.3' and e['destination']=='8.8.8.8' and e['port']==443 and e['packets']==1 and e['reason']=='unsupported_udp_proxy_mode' for e in entries),entries
                    assert len(entries)==min(UDP_COUNT,16) and status.get('unsupported_udp_untracked')==max(0,UDP_COUNT-16),status
                assert status.get('shared_claimed_mappings')==0,status
                assert status.get('shared_pool_waiters')==0,status
                assert status.get('shared_pool_in_use')==0,status
                out.flush();states=[int(n) for n in re.findall(r'shared_vmess: memory pressure=(\d+)',log.read_text(errors='replace'))]
                print(json.dumps({'result':'PASS','slow':SLOW,'fast':CLIENTS-SLOW,'dns_web_during_zero':SERVICES,'slow_body_bytes':65536,'release_elapsed_seconds':round(release_elapsed,3) if release_elapsed is not None else None,'total_elapsed_seconds':round(time.monotonic()-started,3),'out_of_order_packets':out_of_order,'blocked_cycles':status.get('shared_downstream_blocked'),'eagain':status.get('shared_downstream_eagain'),'pool_waiters':status.get('shared_pool_waiters'),'final_active':status['active_connections'],'claimed_mappings':status.get('shared_claimed_mappings'),'final_pressure':status.get('shared_memory_pressure'),'baseline_internal':before.get('internal_heap_free'),'minimum_internal':status.get('internal_heap_minimum'),'final_internal':status.get('internal_heap_free'),'final_largest':status.get('internal_heap_largest'),'allocation_failed_delta':status.get('allocation_failed_attempts',0)-before.get('allocation_failed_attempts',0),'last_failed_size':status.get('allocation_last_failed_size'),'last_failed_caps':status.get('allocation_last_failed_caps'),'pressure_transitions':states,'scope':'AP IP packet injection and simulated Wi-Fi; not physical RF'}))
            except BaseException:
                if 'peers' in locals():
                    print('peer_progress='+json.dumps({p:{'bytes':len(v['data']),'done':v['done'],'slow':v['slow']} for p,v in peers.items()}),flush=True)
                try:print('failure_status='+wifi.request(web,'/api/status').decode(),flush=True)
                except Exception:pass
                out.flush();xo.flush();print(log.read_text(errors='replace')[-12000:]);print(xlog.read_text(errors='replace')[-3000:]);raise
            finally:
                if os.environ.get('SHARED_TEST_LOG'):
                    out.flush();shutil.copyfile(log,os.environ['SHARED_TEST_LOG'])
                for proc in (emu,server):
                    if proc and proc.poll() is None:
                        proc.terminate()
                        try:proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=='__main__':main()
