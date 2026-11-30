#!/usr/bin/env python3
"""Twelve transparent VMess sessions; inject one malformed upstream response."""
import hashlib, json, os, socket, struct, subprocess, tempfile, threading, time
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_relay_concurrency_test as tcp
import qemu_vmess_halfclose_mock_test as mock
from qemu_vmess_crypto_test import kdf
from espemu_shared_backpressure_test import clock_fixture

BUILD=base.ROOT/os.environ.get('WIFI_TEST_BUILD','build-shared-abort-test')
MODE=os.environ.get('ABORT_TEST_MODE','frame')
FLASH_SIZE=os.environ.get('WIFI_TEST_FLASH_SIZE','4MB');PSRAM=os.environ.get('WIFI_TEST_PSRAM','')
base.SRC=socket.inet_aton('192.168.4.3')
RESPONSE=b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK'
capture_socket=None
if os.environ.get('ABORT_TEST_PCAP'):
    capture=open(os.environ['ABORT_TEST_PCAP'],'wb')
    capture.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,101))
    real_send,real_read=base.send_frame,base.read_exact
    def record(packet):
        if len(packet)<20 or packet[0]>>4!=4:return
        now=time.time();sec=int(now)
        capture.write(struct.pack('<IIII',sec,int((now-sec)*1000000),len(packet),len(packet))+packet);capture.flush()
    def send_frame(conn,packet):
        if conn is capture_socket:record(packet)
        return real_send(conn,packet)
    def read_exact(conn,n):
        data=real_read(conn,n)
        if conn is capture_socket and n>=20:record(data)
        return data
    base.send_frame,base.read_exact=send_frame,read_exact

def header(key,iv,marker):
    rk=hashlib.sha256(key).digest()[:16];ri=hashlib.sha256(iv).digest()[:16]
    h=bytes((marker,0,0,0))
    return (AESGCM(kdf(rk,b'AEAD Resp Header Len Key')[:16]).encrypt(kdf(ri,b'AEAD Resp Header Len IV')[:12],len(h).to_bytes(2,'big'),None)+AESGCM(kdf(rk,b'AEAD Resp Header Key')[:16]).encrypt(kdf(ri,b'AEAD Resp Header IV')[:12],h,None),rk,ri)

def main():
    global capture_socket
    with tempfile.TemporaryDirectory(prefix='shared-abort-') as d:
        p=Path(d);flash=p/'flash.bin';log=p/'fw.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size',FLASH_SIZE,'0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with socket.socket() as s:s.bind(('127.0.0.1',0));web=s.getsockname()[1]
        with clock_fixture() as local_sntp,base.make_listener(19001) as upstream,base.make_listener(19004) as bridge,log.open('wb') as out:
            errors=[];barrier=threading.Barrier(12,timeout=45);threads=[]
            def handle(c):
                try:
                    with c:
                        c.settimeout(50);stream=mock.Stream(c,False);key,iv,marker=mock.open_header(stream);req=b'';counter=0
                        while True:
                            n=int.from_bytes(stream.read(2),'big');chunk=AESGCM(key).decrypt(counter.to_bytes(2,'big')+iv[2:12],stream.read(n),None);counter+=1
                            if not chunk:break
                            req+=chunk
                        assert req in (b'GET /fault HTTP/1.1\r\n\r\n',b'GET /ok HTTP/1.1\r\n\r\n')
                        barrier.wait()
                        if b'/fault' not in req or MODE=='normal':mock.write_response(stream,key,iv,marker,RESPONSE)
                        elif MODE=='header':stream.write(bytes(18))
                        elif MODE=='handshake_eof':stream.write(b'\0')
                        elif MODE=='reset':c.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
                        else:
                            h,rk,ri=header(key,iv,marker);cipher=AESGCM(rk).encrypt(b'\0\0'+ri[2:12],b'PRIVATE-UNAUTHENTICATED',None)
                            if MODE=='frame':cipher=cipher[:-1]+bytes([cipher[-1]^1]);stream.write(h+len(cipher).to_bytes(2,'big')+cipher)
                            elif MODE=='partial':stream.write(h+len(cipher).to_bytes(2,'big')+cipher[:1])
                            elif MODE=='partial_header':stream.write(h+b'\x00')
                            elif MODE=='boundary':
                                cipher=AESGCM(rk).encrypt(b'\0\0'+ri[2:12],RESPONSE,None)
                                stream.write(h+len(cipher).to_bytes(2,'big')+cipher)
                            else:raise ValueError(MODE)
                except BaseException as e:errors.append(repr(e))
            def serve():
                try:
                    for _ in range(12):
                        c,_=upstream.accept();t=threading.Thread(target=handle,args=(c,),daemon=True);t.start();threads.append(t)
                    for t in threads:t.join(50)
                except BaseException as e:errors.append(repr(e))
            thread=threading.Thread(target=serve,daemon=True);thread.start()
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
                    capture_socket=c
                    c.settimeout(60);c.sendall(int(time.time()).to_bytes(8,'big'));peers={}
                    for i in range(12):
                        port=52000+i;seq=0x40000000+i*0x10000;peers[port]={'send':seq+1,'recv':None,'data':bytearray(),'end':None}
                        base.send_frame(c,tcp.packet(port,seq,0,2))
                    deadline=time.monotonic()+90
                    while time.monotonic()<deadline and not all(x['end'] for x in peers.values()):
                        port,seq,ack,flags,data=tcp.recv_packet(c)
                        if port not in peers:continue
                        x=peers[port]
                        if x['end']:continue
                        if x['recv'] is None:
                            assert flags&0x12==0x12 and ack==x['send'];x['recv']=seq+1
                            base.send_frame(c,tcp.packet(port,x['send'],x['recv'],0x10))
                            req=b'GET /fault HTTP/1.1\r\n\r\n' if port==52000 else b'GET /ok HTTP/1.1\r\n\r\n'
                            base.send_frame(c,tcp.packet(port,x['send'],x['recv'],0x18,req));x['send']+=len(req)
                            base.send_frame(c,tcp.packet(port,x['send'],x['recv'],0x11));x['send']+=1
                        elif flags&4:x['end']='RST'
                        else:
                            if data and seq<=x['recv']<seq+len(data):
                                accepted=data[x['recv']-seq:];x['data'].extend(accepted);x['recv']+=len(accepted)
                            if data:base.send_frame(c,tcp.packet(port,x['send'],x['recv'],0x10))
                            if flags&1 and seq+len(data)==x['recv']:
                                x['recv']+=1;x['end']='FIN';base.send_frame(c,tcp.packet(port,x['send'],x['recv'],0x10))
                    for port,x in peers.items():
                        bad=port==52000 and MODE!='normal'
                        boundary=bad and MODE=='boundary'
                        expect_fin=boundary and os.environ.get('ABORT_EXPECT_BOUNDARY_FIN')=='1'
                        assert x['end']==('RST' if bad and not expect_fin else 'FIN'),(port,x)
                        assert bytes(x['data'])==(RESPONSE if not bad or boundary else b''),(port,x)
                thread.join(10);assert not errors and not thread.is_alive(),errors
                status=wifi.wait_for(web,proc,'/api/status',lambda s:s.get('active_connections')==0 and s.get('shared_pool_in_use')==0 and s.get('shared_pool_waiters')==0 and s.get('shared_claimed_mappings')==0,timeout=30)
                assert status.get('shared_abort_linger_failures')==0,status
                print(json.dumps({'result':'PASS','fault':MODE,'sessions':12,'fault_end':peers[52000]['end'],'other_fin':sum(x['end']=='FIN' for p,x in peers.items() if p!=52000),'claimed_mappings':status['shared_claimed_mappings'],'pool_in_use':status['shared_pool_in_use'],'scope':'simulated AP IP packets; no physical Wi-Fi'}))
            except BaseException:
                print('server_errors:',errors,flush=True)
                if 'peers' in locals():print('peers:',{p:(x['end'],len(x['data'])) for p,x in peers.items()},flush=True)
                out.flush();print(log.read_text(errors='replace')[-5000:]);raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=='__main__':main()
