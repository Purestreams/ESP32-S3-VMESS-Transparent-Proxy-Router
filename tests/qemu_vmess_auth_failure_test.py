#!/usr/bin/env python3
"""Reject forged VMess responses while upload is open, then recover slots."""
import hashlib
import os
import re
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import qemu_transparent_relay_test as base
import qemu_relay_concurrency_test as stress
import qemu_vmess_halfclose_mock_test as mock
from qemu_ws_test import client_frame

# stress imports have their own profile selector; restore this test's choice.
base.BUILD=base.ROOT/os.environ.get('PROXY_TEST_BUILD','build-relay-test')

WS_FRAME_FAILURE=os.environ.get('PROXY_TEST_WS_FRAME_FAILURE')=='1'
LATE_FRAME_FAILURE=os.environ.get('PROXY_TEST_LATE_FRAME_FAILURE')=='1'
if WS_FRAME_FAILURE and LATE_FRAME_FAILURE:raise ValueError('choose only one failure mode')
LATE_LARGE=os.environ.get('PROXY_TEST_LATE_LARGE')=='1'
if LATE_LARGE and not LATE_FRAME_FAILURE:raise ValueError('large late-frame test requires PROXY_TEST_LATE_FRAME_FAILURE=1')
AUTHENTICATED=bytes(i%251 for i in range(8192)) if LATE_LARGE else b'authenticated response'
FAILURE_COUNT=int(os.environ.get('PROXY_TEST_FAILURE_COUNT','4'))
if not 1<=FAILURE_COUNT<=100:
    raise ValueError('PROXY_TEST_FAILURE_COUNT must be between 1 and 100')


def bad_server(listener,mode,errors,done):
    try:
        cases=((b'\x89\x80',1002), (b'\x88\x04\x03\xe8\xc0\x80',1007),
               (b'\x82\x7f'+(1048577).to_bytes(8,'big'),1009), (b'\x81\x00',1003))
        for i in range(FAILURE_COUNT):
            frame,code=cases[i%len(cases)]
            with listener.accept()[0] as c:
                c.settimeout(15);stream=mock.Stream(c,mode=='W');key,iv,marker=mock.open_header(stream)
                n=int.from_bytes(stream.read(2),'big')
                assert AESGCM(key).decrypt(b'\0\0'+iv[2:12],stream.read(n),None)==b'x'
                if WS_FRAME_FAILURE:
                    assert mode=='W';c.sendall(frame)
                    assert client_frame(c)==(8,code.to_bytes(2,'big'))
                else:
                    rk=hashlib.sha256(key).digest()[:16];ri=hashlib.sha256(iv).digest()[:16]
                    wire=bytearray(AESGCM(mock.kdf(rk,b'AEAD Resp Header Len Key')[:16]).encrypt(
                        mock.kdf(ri,b'AEAD Resp Header Len IV')[:12],b'\0\x04',None))
                    if LATE_FRAME_FAILURE:
                        header=bytes((marker,0,0,0))
                        encrypted=AESGCM(mock.kdf(rk,b'AEAD Resp Header Key')[:16]).encrypt(
                            mock.kdf(ri,b'AEAD Resp Header IV')[:12],header,None)
                        stream.write(wire+encrypted)
                        valid=AESGCM(rk).encrypt(b'\0\0'+ri[2:12],AUTHENTICATED,None)
                        stream.write(len(valid).to_bytes(2,'big')+valid)
                        time.sleep(1.5 if LATE_LARGE else .5)
                        bad=bytearray(AESGCM(rk).encrypt(b'\0\1'+ri[2:12],b'forged',None));bad[-1]^=1
                        stream.write(len(bad).to_bytes(2,'big')+bad)
                    else:
                        wire[-1]^=1;stream.write(wire)
                while c.recv(512):pass
        mock.mock_server(listener,mode,errors,done)
    except BaseException as e:errors.append(e);done.set()


def failed_client(c,port):
    seq=0x23450000+port;base.send_frame(c,stress.packet(port,seq,0,2))
    while True:
        dp,rseq,ack,flags,data=stress.recv_packet(c)
        if dp==port and flags&0x12==0x12:
            assert ack==seq+1 and not data;seq+=1;expected=rseq+1;break
    base.send_frame(c,stress.packet(port,seq,expected,0x10))
    base.send_frame(c,stress.packet(port,seq,expected,0x18,b'x'));seq+=1
    received=bytearray()
    while True:
        dp,rseq,ack,flags,data=stress.recv_packet(c)
        if dp!=port:continue
        if data:
            assert LATE_FRAME_FAILURE and rseq==expected, 'unauthenticated or out-of-order response'
            received.extend(data);expected+=len(data)
            assert AUTHENTICATED.startswith(received), 'unauthenticated response leaked to client'
            base.send_frame(c,stress.packet(port,seq,expected,0x10))
        if flags&4 or flags&1:
            if flags&1:base.send_frame(c,stress.packet(port,seq,rseq+len(data)+1,0x11))
            assert bytes(received)==(AUTHENTICATED if LATE_FRAME_FAILURE else b'')
            return

def receive_valid_client(c):
    while True:
        port,seq,ack,flags,data=stress.recv_packet(c)
        if port==50123:return seq,ack,flags,data


def run(mode,flash,temp):
    log=temp/'qemu.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,base.make_listener(19002 if mode=='W' else 19001) as server,log.open('wb') as out:
        errors=[];done=threading.Event();eof=threading.Event()
        workers=[threading.Thread(target=bad_server,args=(server,mode,errors,done),daemon=True),threading.Thread(target=mock.target_server,args=(target,errors,eof),daemon=True)]
        for worker in workers:worker.start()
        qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
        try:
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                c.settimeout(20);base.wait_line(log,'relay_test: READY',qemu)
                for port in range(52010,52010+FAILURE_COUNT):failed_client(c,port)
                base.receive=receive_valid_client
                base.downstream(c,induce_loss=mode=='T')
            for worker in workers:worker.join(timeout=5)
            assert done.is_set() and eof.is_set() and not errors and not any(w.is_alive() for w in workers),errors
            base.wait_line(log,'relay_test: DONE',qemu);out.flush();text=log.read_text(errors='replace')
            if os.environ.get('PROXY_TEST_REQUIRE_REF')=='1':
                assert 'external reference RX pbufs enabled' in text
                print(f'PASS {mode}: external reference RX pbuf profile confirmed')
            expected=FAILURE_COUNT+1
            m=re.search(rf'DONE forwarded={expected} heap_before=(\d+) heap_after=(\d+)',text)
            assert m and int(m.group(2))+8192>=int(m.group(1)),text[-6000:]
            if LATE_FRAME_FAILURE:
                states=[int(x) for x in re.findall(r'proxy_result_after_relay=(\d+)',text)]
                assert states==[2]*FAILURE_COUNT+[1],f'expected failures followed by recovery, got {states}'
            failure=(f'{FAILURE_COUNT} forged chunks after authenticated data' if LATE_FRAME_FAILURE else
                     f'{FAILURE_COUNT} invalid WebSocket frames' if WS_FRAME_FAILURE else f'{FAILURE_COUNT} forged response tags')
            if LATE_LARGE:failure+=' (after 8192-byte authenticated chunk)'
            print(f'PASS {mode}: {failure} aborted open uploads, then a valid relay succeeded; heap before={m.group(1)} after={m.group(2)}')
        except BaseException:
            out.flush();print(log.read_text(errors='replace')[-6000:]);raise
        finally:
            if qemu.poll() is None:
                qemu.terminate()
                try:qemu.wait(timeout=5)
                except subprocess.TimeoutExpired:qemu.kill();qemu.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-vmess-failure-') as d:
        temp=Path(d)
        for mode in (('W',) if WS_FRAME_FAILURE else ('T','W')):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),'0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,temp)
if __name__=='__main__':main()
