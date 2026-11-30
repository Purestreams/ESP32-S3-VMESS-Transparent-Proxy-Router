#!/usr/bin/env python3
"""Same AP source port, different destinations, plus delayed old packets."""
import json,os,select,socket,struct,subprocess,tempfile,threading,time
from pathlib import Path
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_relay_concurrency_test as tcp
from espemu_shared_backpressure_test import clock_fixture
BUILD=base.ROOT/os.environ.get('WIFI_TEST_BUILD','build-shared-memory-diag')
FLASH_SIZE=os.environ.get('WIFI_TEST_FLASH_SIZE','4MB')
PSRAM=os.environ.get('WIFI_TEST_PSRAM','')
base.SRC=socket.inet_aton('192.168.4.3')
A=socket.inet_aton('8.8.8.8');B=socket.inet_aton('9.9.9.9');PORT=52000
RESP={A:b'old-destination',B:b'new-destination'}
REPEAT=os.environ.get('TUPLE_REPEAT_EXPIRED')=='1'
capture_conn=None
if os.environ.get('TUPLE_PCAP'):
    capture=open(os.environ['TUPLE_PCAP'],'wb');capture.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,101))
    real_send,real_read=base.send_frame,base.read_exact
    def record(packet):
        if len(packet)<20 or packet[0]>>4!=4:return
        now=time.time();sec=int(now);capture.write(struct.pack('<IIII',sec,int((now-sec)*1000000),len(packet),len(packet))+packet);capture.flush()
    def send_frame(conn,p):
        if conn is capture_conn:record(p)
        return real_send(conn,p)
    def read_exact(conn,n):
        data=real_read(conn,n)
        if conn is capture_conn and n>=20:record(data)
        return data
    base.send_frame,base.read_exact=send_frame,read_exact
def packet(dst,seq,ack,flags,data=b''):
    base.DST=dst
    return tcp.packet(PORT,seq,ack,flags,data)
def recv(c):
    n=struct.unpack('!H',base.read_exact(c,2))[0];p=base.read_exact(c,n);h=(p[0]&15)*4;t=p[h:]
    assert p[9]==6 and p[12:16] in (A,B) and p[16:20]==base.SRC and base.checksum(p[:h])==0
    assert base.checksum(p[12:20]+struct.pack('!BBH',0,6,len(t))+t)==0
    sp,dp,seq,ack,off,flags,_,_,_=struct.unpack('!HHIIBBHHH',t[:20]);assert sp==80 and dp==PORT
    return p[12:16],seq,ack,flags,t[(off>>4)*4:]
def main():
    global capture_conn
    with tempfile.TemporaryDirectory(prefix='mapping-tuple-') as d:
        p=Path(d);flash=p/'flash.bin';log=p/'fw.log';cfg=p/'xray.json';xlog=p/'xray.log'
        cfg.write_text(json.dumps({'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':30}}},'inbounds':[{'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID}]}}], 'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}))
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size',FLASH_SIZE,'0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with socket.socket() as s:s.bind(('127.0.0.1',0));web=s.getsockname()[1]
        with clock_fixture() as local_sntp,base.make_listener(19003) as target,base.make_listener(19004) as bridge,log.open('wb') as out,xlog.open('wb') as xo:
            if REPEAT:target.settimeout(180)
            errors=[];arrived=threading.Event();release=threading.Event();arrived_again=threading.Event();release_again=threading.Event();accepted=[]
            def handle(c):
                try:
                    with c:
                        c.settimeout(30);r=b''
                        while b'\r\n\r\n' not in r:
                            z=c.recv(1024)
                            if not z:raise EOFError('request ended')
                            r+=z
                        assert r in (b'GET /A HTTP/1.1\r\n\r\n',b'GET /B HTTP/1.1\r\n\r\n',b'GET /C HTTP/1.1\r\n\r\n'),r
                        if b'/B' in r:
                            arrived.set()
                            if not release.wait(20):raise TimeoutError('B was not released')
                            if select.select([c],[],[],.5)[0]:assert c.recv(1,socket.MSG_PEEK)==b'', 'old bytes entered B stream'
                            c.sendall(RESP[B])
                        elif b'/C' in r:
                            arrived_again.set()
                            if not release_again.wait(20):raise TimeoutError('reused tuple was not released')
                            if select.select([c],[],[],.5)[0]:assert c.recv(1,socket.MSG_PEEK)==b'', 'old bytes entered reused stream'
                            c.sendall(RESP[A])
                        else:c.sendall(RESP[A])
                except BaseException as e:errors.append(repr(e))
            def serve():
                try:
                    for _ in range(3 if REPEAT else 2):
                        c,_=target.accept();accepted.append(c);threading.Thread(target=handle,args=(c,),daemon=True).start()
                except BaseException as e:errors.append(repr(e))
            threading.Thread(target=serve,daemon=True).start()
            x=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xo,stderr=subprocess.STDOUT)
            command=[wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state']
            if PSRAM:command+=['--psram-size',PSRAM]
            proc=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
            try:
                wifi.wait_for(web,proc,'/api/config',lambda x:True)
                assert b'Saved' in wifi.request(web,'/api/config',dict(wifi.CONFIG,port=19001,transport='tcp'))
                wifi.wait_for(web,proc,'/api/status',lambda x:x.get('sta_connected') and x.get('napt_enabled') and (not local_sntp or x.get('time_synced')),timeout=90)
                assert b'Bridge starting' in wifi.request(web,'/api/test/bridge-start',{})
                bridge.settimeout(30)
                with bridge.accept()[0] as c:
                    capture_conn=c
                    c.settimeout(30);c.sendall(int(time.time()).to_bytes(8,'big'))
                    def connect(dst,seq,label):
                        base.send_frame(c,packet(dst,seq,0,2))
                        while True:
                            src,rx,ack,flags,data=recv(c)
                            if src==dst and flags&0x12==0x12 and ack==seq+1:break
                        assert not data
                        state={'send':seq+1,'recv':rx+1,'data':bytearray()}
                        print('connect_state='+json.dumps({'target':socket.inet_ntoa(dst),'client_isn':seq,'server_isn':rx}),flush=True)
                        if label==b'A' and os.environ.get('TUPLE_DUP_SYN')=='1':
                            base.send_frame(c,packet(dst,seq,0,2))
                            while True:
                                src,again,ack,flags,data=recv(c)
                                if src==dst and flags&0x12==0x12 and ack==seq+1:break
                            assert again==rx and not data,'SYN retransmission changed the pending connection'
                        base.send_frame(c,packet(dst,state['send'],state['recv'],0x10))
                        req=b'GET /'+label+b' HTTP/1.1\r\n\r\n'
                        base.send_frame(c,packet(dst,state['send'],state['recv'],0x18,req));state['send']+=len(req)
                        base.send_frame(c,packet(dst,state['send'],state['recv'],0x11));state['send']+=1
                        return state
                    def complete(dst,state):
                        while True:
                            src,seq,ack,flags,data=recv(c)
                            if src!=dst:continue
                            if os.environ.get('TUPLE_TRACE')=='1':print('packet='+json.dumps({'target':socket.inet_ntoa(src),'seq':seq,'ack':ack,'flags':flags,'length':len(data),'expected':state['recv']}),flush=True)
                            if flags&4 and flags&0x10 and ack!=state['send']:continue
                            assert not flags&4,('unexpected reset',dst,flags)
                            if data and seq<=state['recv']<seq+len(data):
                                z=data[state['recv']-seq:];state['data'].extend(z);state['recv']+=len(z)
                            if data:base.send_frame(c,packet(dst,state['send'],state['recv'],0x10))
                            if flags&1 and seq+len(data)==state['recv']:
                                state['recv']+=1;base.send_frame(c,packet(dst,state['send'],state['recv'],0x10));break
                        assert bytes(state['data'])==RESP[dst],state
                    old=connect(A,0x11000000,b'A');complete(A,old)
                    new=connect(B,0x22000000,b'B');assert arrived.wait(20)
                    # Reinject stale segments from the old four-tuple while B is open.
                    for flags,data in ((0x10,b''),(0x11,b''),(0x18,b'stale-data'),(0x02,b'')):
                        base.send_frame(c,packet(A,old['send'],old['recv'],flags,data))
                    base.send_frame(c,packet(A,0x11000000,0,0x02))
                    release.set();complete(B,new)
                    assert not select.select([target],[],[],2)[0], 'unexpected extra upstream connection'
                    if REPEAT:
                        for _ in range(13):time.sleep(10)
                        again=connect(A,0x33000000,b'C');assert arrived_again.wait(20)
                        # Old bytes after same-four-tuple reuse must not enter
                        # the new application stream or reset that connection.
                        for flags,data in ((0x10,b''),(0x11,b''),(0x18,b'stale-data'),(0x02,b'')):
                            base.send_frame(c,packet(A,old['send'],old['recv'],flags,data))
                        base.send_frame(c,packet(A,0x11000000,0,0x02))
                        release_again.set();complete(A,again)
                        assert not select.select([target],[],[],2)[0], 'unexpected extra upstream connection'
                status=wifi.wait_for(web,proc,'/api/status',lambda s:s.get('active_connections')==0 and s.get('shared_claimed_mappings')==0,timeout=30)
                assert status['forwarded_connections']==(3 if REPEAT else 2) and not errors,(status,errors)
                print(json.dumps({'result':'PASS','same_client_port':PORT,'old_destination':'8.8.8.8:80','new_destination':'9.9.9.9:80','delayed':['ACK','FIN','data','SYN'],'same_four_tuple_after_expiry':REPEAT,'old_packets_after_same_tuple_reuse':REPEAT,'responses_exact':True,'forwarded':status['forwarded_connections'],'scope':'AP packet injection, not physical Wi-Fi'}))
            except BaseException:
                out.flush();xo.flush();print('errors',errors);print(log.read_text(errors='replace')[-5000:]);print(xlog.read_text(errors='replace')[-2000:]);raise
            finally:
                release.set();release_again.set()
                for proc_ in (proc,x):
                    if proc_.poll() is None:
                        proc_.terminate()
                        try:proc_.wait(timeout=5)
                        except subprocess.TimeoutExpired:proc_.kill();proc_.wait()
if __name__=='__main__':main()
