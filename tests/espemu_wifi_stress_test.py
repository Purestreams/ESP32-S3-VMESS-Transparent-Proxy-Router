#!/usr/bin/env python3
"""Repeated concurrent relays through the simulated Wi-Fi AP and STA."""
import json
import os
import re
import select
import shutil
import struct
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_relay_concurrency_test as stress
import qemu_dns_relay_test as dns

ROOT=Path(__file__).resolve().parents[1];BUILD=ROOT/os.environ.get('WIFI_TEST_BUILD','build-wifi-inject')
PSRAM=os.environ.get('WIFI_TEST_PSRAM','')
FLASH_SIZE=os.environ.get('WIFI_TEST_FLASH_SIZE','4MB')
WITH_DNS=os.environ.get('WIFI_STRESS_DNS')=='1'
WITH_WEB=os.environ.get('WIFI_STRESS_WEB')=='1'
WITH_DEVICE_INFO=os.environ.get('WIFI_TEST_DEVICE_INFO')=='1'
SHARED=os.environ.get('WIFI_EXPECT_SHARED')=='1'
DIAG=os.environ.get('WIFI_STRESS_MEMORY_DIAG')=='1'
SWEEP=os.environ.get('WIFI_STRESS_MAPPING_SWEEP')=='1'
FULL_TEST=os.environ.get('WIFI_STRESS_FULL_TEST')=='1'
LOCAL_SNTP=os.environ.get('WIFI_STRESS_LOCAL_SNTP')=='1'
WARMUP=int(os.environ.get('WIFI_STRESS_WARMUP_CONNECTIONS','0'))
assert WARMUP>=0 and WARMUP%stress.CONNECTIONS==0 and WARMUP<=stress.ROUNDS*stress.CONNECTIONS
if stress.ROUNDS>1000:
    # Reused ports must remain unavailable for at least 2 MSL plus slack.
    assert 0<stress.RATE and 1000*stress.CONNECTIONS/stress.RATE>130
DIAG_FIRST=int(os.environ.get('WIFI_STRESS_DIAG_FIRST','30'))
DIAG_SECOND=int(os.environ.get('WIFI_STRESS_DIAG_SECOND','100'))
assert 0<=DIAG_FIRST<=300 and 0<=DIAG_SECOND<=300
RECOVERY_SECONDS=int(os.environ.get('WIFI_STRESS_RECOVERY_SECONDS','0'))
assert 0 <= RECOVERY_SECONDS <= 300
base.SRC=socket.inet_aton('192.168.4.3')
dns.SRC=base.SRC
capture_conn=None
if os.environ.get('WIFI_STRESS_PCAP'):
    capture=open(os.environ['WIFI_STRESS_PCAP'],'wb')
    capture.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,101))
    real_send,real_read=base.send_frame,base.read_exact
    def record(packet):
        if len(packet)<20 or packet[0]>>4!=4:return
        now=time.time();sec=int(now)
        capture.write(struct.pack('<IIII',sec,int((now-sec)*1000000),len(packet),len(packet))+packet);capture.flush()
    def send_frame(conn,packet):
        if conn is capture_conn:record(packet)
        return real_send(conn,packet)
    def read_exact(conn,n):
        data=real_read(conn,n)
        if conn is capture_conn and n>=20:record(data)
        return data
    base.send_frame,base.read_exact=send_frame,read_exact


def dns_server(listener,errors):
    try:
        for round_no in range(stress.ROUNDS):
            barrier=threading.Barrier(2,timeout=15);workers=[]
            def serve(c):
                try:
                    with c:
                        c.settimeout(15)
                        length=struct.unpack('!H',base.read_exact(c,2))[0]
                        q=base.read_exact(c,length)
                        assert q in (dns.query(0x4000+round_no*2),dns.query(0x4001+round_no*2))
                        barrier.wait()
                        response=dns.answer(q);c.sendall(struct.pack('!H',len(response))+response)
                except BaseException as e:errors.append(e)
            for _ in range(2):
                c,_=listener.accept();t=threading.Thread(target=serve,args=(c,),daemon=True);t.start();workers.append(t)
            for t in workers:t.join(20)
            if any(t.is_alive() for t in workers):raise TimeoutError('DNS target worker stuck')
    except BaseException as e:errors.append(e)


def query_during_relay(c,round_no):
    server=socket.inet_aton('8.8.8.8');expected={}
    for i in range(2):
        port=53000+round_no*2+i;q=dns.query(0x4000+round_no*2+i)
        expected[port]=dns.answer(q);base.send_frame(c,dns.udp_packet(server,port,q))
    while expected:
        n=struct.unpack('!H',base.read_exact(c,2))[0];p=base.read_exact(c,n)
        if p[9]==6:
            ihl=(p[0]&15)*4;flags=p[ihl+13]
            assert not (flags&5) and len(p)==ihl+((p[ihl+12]>>4)*4), 'active relay terminated while DNS pending'
            continue
        source,port,response=dns.parse_udp(p)
        assert source==server and port in expected and response==expected.pop(port)


def run(mode,temp):
    global capture_conn
    if os.environ.get('WIFI_STRESS_EVIDENCE_DIR'):
        evidence=Path(os.environ['WIFI_STRESS_EVIDENCE_DIR']);evidence.mkdir(parents=True,exist_ok=True)
        shutil.copy2(BUILD/'esp32_transparent_proxy.elf',evidence/f'firmware-{mode}.elf')
        shutil.copy2(BUILD/'esp32_transparent_proxy.bin',evidence/f'firmware-{mode}.bin')
    with socket.socket() as s:s.bind(('127.0.0.1',0));web_port=s.getsockname()[1]
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':30}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    if WITH_DNS:
        config['outbounds'][0]['tag']='http'
        config['outbounds'].append({'tag':'dns','protocol':'freedom','settings':{'redirect':'127.0.0.1:19005','finalRules':[{'action':'allow'}]}})
        config['routing']={'rules':[{'type':'field','ip':['223.5.5.5/32'],'port':'53','outboundTag':'dns'}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/f'flash-{mode}.bin';logpath=temp/'firmware.log';xlogpath=temp/'xray.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size',FLASH_SIZE,'0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
    with base.make_listener(19003) as target,base.make_listener(19004) as bridge,base.make_listener(19005) as dns_target,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        ntp_stop=threading.Event();ntp_count=[];ntp_sock=None
        if LOCAL_SNTP:
            assert '#define CONFIG_PROXY_TEST_LOCAL_SNTP 1' in (BUILD/'config/sdkconfig.h').read_text()
            ntp_sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);ntp_sock.bind(('127.0.0.1',19123));ntp_sock.settimeout(.2)
            def ntp_fixture():
                while not ntp_stop.is_set():
                    try:data,peer=ntp_sock.recvfrom(512)
                    except socket.timeout:continue
                    except OSError:return
                    if len(data)!=48 or data[0]&7!=3:continue
                    response=bytearray(48);response[0]=0x24;response[1]=1;response[24:32]=data[40:48]
                    timestamp=int((time.time()+2208988800)*2**32)
                    struct.pack_into('!Q',response,32,timestamp);struct.pack_into('!Q',response,40,timestamp)
                    try:ntp_sock.sendto(response,peer);ntp_count.append(1)
                    except OSError:return
            threading.Thread(target=ntp_fixture,daemon=True).start()
        ready=[threading.Semaphore(0) for _ in range(stress.ROUNDS)];release=[threading.Event() for _ in range(stress.ROUNDS)]
        errors=[];abort_ready=threading.Event();abort_done=threading.Event()
        worker=threading.Thread(target=stress.serve,args=(target,ready,release,errors,abort_ready,abort_done),daemon=True);worker.start()
        dns_worker=threading.Thread(target=dns_server,args=(dns_target,errors),daemon=True) if WITH_DNS else None
        if dns_worker:dns_worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);proc=None
        try:
            cmd=[wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web_port}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state']
            if PSRAM:cmd+=['--psram-size',PSRAM]
            proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            wifi.wait_for(web_port,proc,'/api/config',lambda c:True)
            if WITH_DEVICE_INFO:
                device=json.loads(wifi.request(web_port,'/api/device'))
                assert device['firmware_version']=='0.1.0' and device['chip']=='esp32s3' and device['cpu_cores']==2
                assert device['flash_bytes']==int(FLASH_SIZE[:-2])*1024*1024
                assert device['psram_bytes']==(int(PSRAM[:-1])*1024*1024 if PSRAM else 0)
            cfgdata=dict(wifi.CONFIG,port=19002 if mode=='W' else 19001,transport='ws' if mode=='W' else 'tcp',path='/vmess',host='example.test')
            assert b'Saved' in wifi.request(web_port,'/api/config',cfgdata)
            before=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled') and (not LOCAL_SNTP or s.get('time_synced')),timeout=90)
            # Provisioning intentionally restarts the firmware once. Only
            # compare boots after configuration has completed.
            log.flush();baseline_boots=logpath.read_text(errors='replace').count('ESP-ROM:esp32s3-')
            def snapshot(label,trim=False):
                prior=json.loads(wifi.request(web_port,'/api/status'))
                for attempt in range(20):
                    try:
                        wifi.request(web_port,'/api/test/memory?trim='+('1' if trim else '0'),{})
                        break
                    except Exception:
                        if attempt==19:raise
                        time.sleep(.2)
                snap=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('pcb_snapshot_seq',0)>prior.get('pcb_snapshot_seq',0) and (not trim or s.get('pool_trim_seq',0)>prior.get('pool_trim_seq',0)),timeout=20)
                if os.environ.get('WIFI_STRESS_REQUIRE_NO_ALLOC_FAILURE')=='1':
                    assert snap.get('allocation_failed_attempts')==0,(label,snap)
                skew=snap.get('unix_time',0)-time.time()
                if LOCAL_SNTP:assert snap.get('time_synced') and abs(skew)<20,(label,skew,snap)
                print('memory_snapshot='+json.dumps({'label':label,'status':snap,'host_clock_skew_seconds':round(skew,3),'ntp_requests':len(ntp_count)}),flush=True)
                return snap
            if DIAG:snapshot('baseline')
            assert b'Bridge starting' in wifi.request(web_port,'/api/test/bridge-start',{})
            bridge.settimeout(30)
            samples=[]
            with bridge.accept()[0] as c:
                capture_conn=c
                c.sendall(int(time.time()).to_bytes(8,'big'))
                def while_held(conn,round_no):
                    sample=json.loads(wifi.request(web_port,'/api/status'))
                    assert sample['active_connections']==stress.CONNECTIONS, sample
                    samples.append({k:sample[k] for k in ('active_connections','internal_heap_free','internal_heap_minimum','internal_heap_largest','peak_connections','capacity_rejections')})
                    if WITH_DNS:query_during_relay(conn,round_no)
                    if WITH_WEB:
                        page=wifi.request(web_port,'/')
                        assert b'ESP32 Proxy Router' in page and len(page)<=25000
                def after_round(round_no):
                    completed=(round_no+1)*stress.CONNECTIONS
                    if DIAG and (completed==WARMUP or (completed>WARMUP and (completed-WARMUP)%100==0)):
                        wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('active_connections')==0 and s.get('shared_pool_in_use')==0,timeout=30)
                        snapshot('warm_baseline' if completed==WARMUP else f'drained_{completed-WARMUP}')
                cycle_started=time.monotonic()
                try:
                    stress.stress(c,ready,release,abort_ready,abort_done,while_held,after_round)
                except stress.MappingFullRejected as exc:
                    if not FULL_TEST:raise
                    full=json.loads(wifi.request(web_port,'/api/status'))
                    assert full.get('shared_mapping_full_events',0)>0,full
                    assert full.get('shared_unclaimed_mappings',0)+full.get('shared_claimed_mappings',0)==1024,full
                    if os.environ.get('WIFI_STRESS_EXPECT_REJECT_COUNTER')=='1':
                        assert full.get('shared_mapping_reject_queued',0)>0 and full.get('shared_mapping_reject_errors')==0,full
                    print('mapping_full='+json.dumps({'rejected_port':exc.port,'seq':exc.seq,'ack':exc.ack,'status':full}),flush=True)
                    # Connections admitted in the same batch remain usable.
                    release[exc.round_no].set();completed=0;end=time.monotonic()+15
                    while time.monotonic()<end and not completed:
                        dest,rseq,ack,flags,data=stress.recv_packet(c)
                        if dest not in exc.peers or dest==exc.port:continue
                        peer=exc.peers[dest]
                        if flags&4:
                            assert peer['recv'] is None,'reset an already admitted connection'
                            continue
                        if peer['recv'] is None and flags&0x12==0x12:
                            assert ack==peer['send'];peer['recv']=rseq+1
                            base.send_frame(c,stress.packet(dest,peer['send'],peer['recv'],0x10))
                            base.send_frame(c,stress.packet(dest,peer['send'],peer['recv'],0x18,stress.REQUEST));peer['send']+=len(stress.REQUEST)
                            base.send_frame(c,stress.packet(dest,peer['send'],peer['recv'],0x11));peer['send']+=1
                        elif peer['recv'] is not None:
                            if data and rseq==peer['recv']:
                                peer['body'].extend(data);peer['recv']+=len(data)
                            if data:base.send_frame(c,stress.packet(dest,peer['send'],peer['recv'],0x10))
                            if flags&1 and rseq+len(data)==peer['recv']:
                                peer['recv']+=1;base.send_frame(c,stress.packet(dest,peer['send'],peer['recv'],0x10))
                                assert bytes(peer['body'])==stress.RESPONSE
                                completed+=1
                    assert completed,'no admitted connection finished after rejection'
                    # A distinct SYN with data checks SEG.LEN and 32-bit wrap.
                    port=64998;seq=0xfffffffd;payload=b'abcdef'
                    base.send_frame(c,stress.packet(port,seq,0,2,payload))
                    while True:
                        dest,rseq,ack,flags,data=stress.recv_packet(c)
                        if dest==port:break
                    assert flags&0x14==0x14 and rseq==0 and ack==(seq+1+len(payload))&0xffffffff and not data,(rseq,ack,flags)
                    # Destination equals the local redirect listener and the
                    # client port overlaps a live synthetic slot. The reply
                    # must not pass through output_rewrite a second time.
                    port=40000;seq=0x56780000;pkt=bytearray(stress.packet(port,seq,0,2))
                    pkt[22:24]=struct.pack('!H',15000);pkt[36:38]=b'\0\0'
                    pkt[36:38]=struct.pack('!H',base.checksum(pkt[12:20]+struct.pack('!BBH',0,6,len(pkt)-20)+pkt[20:]))
                    base.send_frame(c,bytes(pkt))
                    while True:
                        n=struct.unpack('!H',base.read_exact(c,2))[0];raw=base.read_exact(c,n);h=(raw[0]&15)*4;segment=raw[h:]
                        assert raw[9]==6 and raw[12:16]==base.DST and raw[16:20]==base.SRC
                        assert base.checksum(raw[:h])==0 and base.checksum(raw[12:20]+struct.pack('!BBH',0,6,len(segment))+segment)==0
                        sp,dp,rseq,ack,off,flags,_,_,_=struct.unpack('!HHIIBBHHH',segment[:20])
                        if dp==port:break
                    assert sp==15000 and flags&0x14==0x14 and rseq==0 and ack==seq+1,(sp,dp,rseq,ack,flags)
                    event_count=json.loads(wifi.request(web_port,'/api/status'))['shared_mapping_full_events']
                    # A previously mapped tuple must not count as a new refusal.
                    base.send_frame(c,stress.packet(51000,0x10000000,0,2))
                    # Invalid checksum and SYN+RST must not elicit a reset or a full event.
                    invalid=bytearray(stress.packet(64997,0x12345678,0,2));invalid[36]^=1
                    base.send_frame(c,bytes(invalid))
                    base.send_frame(c,stress.packet(64996,0x12345678,0,6))
                    base.send_frame(c,stress.packet(64993,0x12345678,0,3))
                    base.send_frame(c,stress.packet(64992,0x12345678,0,0x10))
                    until=time.monotonic()+1
                    while time.monotonic()<until:
                        if select.select([c],[],[],.1)[0]:
                            dest,_,_,_,_=stress.recv_packet(c)
                            assert dest not in (64992,64993,64996,64997),'reply to malformed or ambiguous packet'
                    assert json.loads(wifi.request(web_port,'/api/status'))['shared_mapping_full_events']==event_count
                    skip_recovery=os.environ.get('WIFI_STRESS_FULL_SKIP_RECOVERY')=='1'
                    if not skip_recovery:
                        # Keep the bridge open while the unchanged tombstone lifetime expires.
                        for _ in range(13):time.sleep(10)
                        port=64995;seq=0x45670000;base.send_frame(c,stress.packet(port,seq,0,2))
                        while True:
                            dest,rseq,ack,flags,data=stress.recv_packet(c)
                            if dest==port:break
                        assert flags&0x12==0x12 and not flags&4 and ack==seq+1,(rseq,ack,flags)
                        base.send_frame(c,stress.packet(port,seq+1,rseq+1,0x14))
                        time.sleep(1)
                    recovered=json.loads(wifi.request(web_port,'/api/status'))
                    if not skip_recovery:assert recovered['shared_unclaimed_mappings']<1024,recovered
                    print('mapping_full_test='+json.dumps({'result':'PASS','first_rejection_port':exc.port,'rst_ack':True,'admitted_connections_completed':completed,'syn_data_and_wrap':True,'redirect_port_collision':True,'old_tuple_no_new_refusal':True,'invalid_checksum_no_new_refusal':True,'syn_rst_no_new_refusal':True,'syn_fin_no_new_refusal':True,'unmapped_ack_no_new_refusal':True,'recovery_synack':None if skip_recovery else True,'unclaimed_after_recovery':None if skip_recovery else recovered['shared_unclaimed_mappings'],'full_events':recovered['shared_mapping_full_events'],'scope':'simulated AP packet injection, not physical RF'}),flush=True)
                    return
                if FULL_TEST:raise AssertionError('mapping table did not reach capacity')
                cycle_seconds=time.monotonic()-cycle_started
                print('cycle_timing='+json.dumps({'connections':stress.ROUNDS*stress.CONNECTIONS,'seconds':round(cycle_seconds,3),'connections_per_second':round(stress.ROUNDS*stress.CONNECTIONS/cycle_seconds,3),'configured_rate':stress.RATE}),flush=True)
            worker.join(20)
            if errors or worker.is_alive():raise AssertionError(f'target: {errors}')
            if dns_worker:
                dns_worker.join(20)
                if errors or dns_worker.is_alive():raise AssertionError(f'DNS target: {errors}')
            deadline=time.monotonic()+10;match=None
            while time.monotonic()<deadline:
                log.flush();match=re.search(r'wifi_inject_test: DONE heap_free=(\d+) heap_min=(\d+) internal_min=(\d+) psram_min=(\d+) upload_stack_min=(\d+) upload_read_max=(\d+) relay_stack_min=(\d+) dns_stack_min=(\d+) lwip_stack_min=(\d+)',logpath.read_text(errors='replace'))
                if match:break
                time.sleep(.1)
            if not match:raise TimeoutError('Wi-Fi test bridge did not report heap')
            if not SHARED or mode=='W':
                assert int(match.group(5))>=1536 and int(match.group(6))>0 and int(match.group(7))>=1536,match.group(0)
            assert (not WITH_DNS or int(match.group(8))>=1536) and int(match.group(9))>=768,match.group(0)
            if PSRAM:
                assert 'RX buffer memory=PSRAM' in logpath.read_text(errors='replace'), 'PSRAM was requested but receive buffer was not allocated there'
                assert PSRAM in ('2M','8M'),f'unsupported test PSRAM capacity: {PSRAM}'
                expected_bytes=int(PSRAM[:-1])*1024*1024
                assert int(match.group(4))>=expected_bytes-256*1024,match.group(0)
            if mode=='W' and os.environ.get('WIFI_TEST_WS_PSRAM_HANDSHAKE')=='1':
                handshake_count=logpath.read_text(errors='replace').count('handshake buffer=PSRAM bytes=4097')
                assert handshake_count>=stress.ROUNDS*stress.CONNECTIONS,handshake_count
            expected=stress.ROUNDS*stress.CONNECTIONS+1
            if SHARED:
                shared_count=logpath.read_text(errors='replace').count('shared_vmess: accepted transparent VMess TCP session')
                assert shared_count==(expected if mode=='T' else 0),shared_count
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('forwarded_connections')==expected)
            immediate_heap=status['free_heap']
            if DIAG:
                wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('active_connections')==0 and s.get('shared_pool_in_use')==0 and s.get('shared_pool_waiters')==0,timeout=30)
                snapshot('after_drain')
                time.sleep(DIAG_FIRST);snapshot(f'after_{DIAG_FIRST}s')
                time.sleep(DIAG_SECOND);snapshot(f'after_{DIAG_FIRST+DIAG_SECOND}s')
                snapshot('after_trim',trim=True)
                if SWEEP:
                    assert b'Bridge starting' in wifi.request(web_port,'/api/test/bridge-start',{})
                    bridge.settimeout(30)
                    with bridge.accept()[0] as sweep:
                        sweep.settimeout(20);sweep.sendall(int(time.time()).to_bytes(8,'big'))
                        port=64999;seq=0x41234000;base.send_frame(sweep,stress.packet(port,seq,0,2))
                        while True:
                            dest,remote,ack,flags,_=stress.recv_packet(sweep)
                            if dest==port and flags&0x12==0x12:break
                        base.send_frame(sweep,stress.packet(port,seq+1,remote+1,0x14))
                    time.sleep(1);snapshot('after_new_flow_sweep')
                status=json.loads(wifi.request(web_port,'/api/status'))
            if RECOVERY_SECONDS:
                time.sleep(RECOVERY_SECONDS)
                status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('active_connections')==0,timeout=15)
            if os.environ.get('WIFI_STRESS_REQUIRE_NO_ALLOC_FAILURE')=='1':
                assert status.get('allocation_failed_attempts')==0,status
            if os.environ.get('WIFI_STRESS_REQUIRE_NO_REBOOT')=='1':
                log.flush();firmware=logpath.read_text(errors='replace')
                assert baseline_boots>=1 and firmware.count('ESP-ROM:esp32s3-')==baseline_boots,'unexpected reboot or missing boot marker'
                assert 'Guru Meditation Error' not in firmware and 'Task watchdog got triggered' not in firmware, 'panic or watchdog'
            assert status['free_heap']+16384>=before['free_heap'],(before['free_heap'],immediate_heap,status['free_heap'])
            xlog.flush();assert xlogpath.read_text(errors='replace').count('accepted tcp:8.8.8.8:80')==expected
            if WITH_DNS:assert xlogpath.read_text(errors='replace').count('accepted tcp:223.5.5.5:53')==2*stress.ROUNDS
            print(json.dumps({'mode':mode,'result':'PASS','rounds':stress.ROUNDS,'concurrent':stress.CONNECTIONS,'response_bytes':stress.RESPONSE_BYTES,'dns_per_round':2 if WITH_DNS else 0,'web_per_round':1 if WITH_WEB else 0,'device_info_checked':WITH_DEVICE_INFO,'forwarded':status['forwarded_connections'],'psram':PSRAM or 'disabled','recovery_delay_seconds':RECOVERY_SECONDS,'baseline_internal':before.get('internal_heap_free'),'baseline_largest':before.get('internal_heap_largest'),'final_internal':status.get('internal_heap_free'),'final_largest':status.get('internal_heap_largest'),'allocation_failed_attempts':status.get('allocation_failed_attempts'),'memory_rejections':status.get('memory_rejections'),'held_samples':samples,'heap_before':before['free_heap'],'heap_immediate':immediate_heap,'heap_after':status['free_heap'],'minimum_free_heap':int(match.group(2)),'minimum_internal_heap':int(match.group(3)),'minimum_psram_heap':int(match.group(4)),'maximum_rx_buffer_bytes':max((int(n) for n in re.findall(r'RX buffer memory=\w+ bytes=(\d+)',logpath.read_text(errors='replace'))),default=None),'minimum_upload_stack':int(match.group(5)),'maximum_upload_read':int(match.group(6)),'minimum_relay_stack':int(match.group(7)),'minimum_dns_stack':int(match.group(8)),'minimum_lwip_stack':int(match.group(9)),'scope':'simulated Wi-Fi AP netif and STA; IP injection; host time; no physical RF'}))
        except BaseException:
            try: print('failure_status='+wifi.request(web_port,'/api/status').decode(),flush=True)
            except Exception: pass
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-9000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            ntp_stop.set()
            if ntp_sock:ntp_sock.close()
            for e in release:e.set()
            for p in (proc,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
            evidence=os.environ.get('WIFI_STRESS_EVIDENCE_DIR')
            if evidence:
                destination=Path(evidence);destination.mkdir(parents=True,exist_ok=True)
                log.flush();xlog.flush()
                shutil.copy2(logpath,destination/f'firmware-{mode}.log')
                shutil.copy2(xlogpath,destination/f'xray-{mode}.log')


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-wifi-stress-') as d:
        for mode in stress.MODES:run(mode,Path(d))
if __name__=='__main__':main()
