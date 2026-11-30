#!/usr/bin/env python3
"""Twelve VMess AEAD sessions with real 16 KiB frames and stalled holders.

Independent host VMess fixture. Four peers pause inside a maximum frame; only
2 large slabs exist, so remaining peers must wait until the holders progress.
"""
import hashlib, os, re, socket, struct, subprocess, tempfile, threading, time
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import qemu_vmess_halfclose_mock_test as mock

ROOT=Path(__file__).resolve().parents[1];BUILD=ROOT/os.environ.get('EVENT_VMESS_BUILD','build-event-vmess-large-test')
EVICT=os.environ.get('EVENT_EXPECT_EVICT')=='1'
BAD_FRAME=os.environ.get('EVENT_BAD_FRAME')=='1'
ELASTIC=os.environ.get('EVENT_EXPECT_ELASTIC')=='1'
QEMU=os.environ.get('QEMU_ESP32','qemu-system-xtensa');COUNT=12;SLOW=4
REQUEST=b'GET /event HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n'
RESPONSE=b'HTTP/1.1 200 OK\r\nContent-Length: 16384\r\nConnection: close\r\n\r\n'+bytes(i%251 for i in range(16384))

def listener(port):
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',port));s.listen(32);s.settimeout(70);return s

def main():
    with tempfile.TemporaryDirectory(prefix='event-frame-max-') as d:
        p=Path(d);flash=p/'flash.bin';logpath=p/'qemu.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with listener(19000) as clock,listener(19001) as server,logpath.open('wb') as log:
            errors=[];barrier=threading.Barrier(COUNT,timeout=40);fast=threading.Event();release=threading.Event();threads=[];held=[]
            def sync():
                try:
                    with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big'))
                except BaseException as e:errors.append(e)
            def handle(c,index):
                try:
                    with c:
                        c.settimeout(60);stream=mock.Stream(c,False)
                        key,iv,marker=mock.open_header(stream,struct.pack('!HB4s',19003,1,b'\x7f\0\0\x01'))
                        n=int.from_bytes(stream.read(2),'big');data=AESGCM(key).decrypt(b'\0\0'+iv[2:12],stream.read(n),None)
                        assert data==REQUEST
                        rk=hashlib.sha256(key).digest()[:16];ri=hashlib.sha256(iv).digest()[:16]
                        hlen=AESGCM(mock.kdf(rk,b'AEAD Resp Header Len Key')[:16]).encrypt(mock.kdf(ri,b'AEAD Resp Header Len IV')[:12],b'\0\x04',None)
                        header=AESGCM(mock.kdf(rk,b'AEAD Resp Header Key')[:16]).encrypt(mock.kdf(ri,b'AEAD Resp Header IV')[:12],bytes((marker,0,0,0)),None)
                        chunk=AESGCM(rk).encrypt(b'\0\0'+ri[2:12],RESPONSE[:16384],None)
                        tail=AESGCM(rk).encrypt(b'\0\1'+ri[2:12],RESPONSE[16384:],None)
                        barrier.wait();stream.write(hlen+header)
                        if index<SLOW:
                            stream.write(len(chunk).to_bytes(2,'big')+chunk[:1]);held.append(1)
                            if not release.wait(45):raise TimeoutError('slow maximum frames not released')
                            stream.write(chunk[1:])
                        else:
                            if not fast.wait(45):raise TimeoutError('fast maximum frames not released')
                            if BAD_FRAME and index==SLOW:
                                chunk=chunk[:-1]+bytes((chunk[-1]^1,))
                            stream.write(len(chunk).to_bytes(2,'big')+chunk)
                            if BAD_FRAME and index==SLOW:return
                        stream.write(len(tail).to_bytes(2,'big')+tail)
                except OSError:
                    if not (EVICT and index<SLOW):
                        errors.append(RuntimeError(f'unexpected disconnect for session {index}'));barrier.abort()
                except BaseException as e:errors.append(e);barrier.abort()
            def serve():
                try:
                    for index in range(COUNT):
                        c,_=server.accept();t=threading.Thread(target=handle,args=(c,index),daemon=True);t.start();threads.append(t)
                    for t in threads:t.join(55)
                    if any(t.is_alive() for t in threads):raise TimeoutError('fixture stuck')
                except BaseException as e:errors.append(e);barrier.abort()
            clock_thread=threading.Thread(target=sync,daemon=True);server_thread=threading.Thread(target=serve,daemon=True)
            clock_thread.start();server_thread.start()
            qemu=subprocess.Popen([QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            waiting_verified=False
            try:
                deadline=time.monotonic()+110
                while time.monotonic()<deadline:
                    log.flush();text=logpath.read_text(errors='replace')
                    if errors or 'event_vmess_test: FAIL' in text:raise AssertionError(f'fixture errors: {errors}')
                    if len(held)==SLOW and 'event_vmess_test: frame granted in_use=2\n' in text:fast.set()
                    samples=[int(x) for x in re.findall(r'event_vmess_test: pool waiters=10 loops=(\d+)',text)]
                    if not waiting_verified and len(samples)>=2:
                        assert samples[-1]-samples[-2]<=10,samples
                        assert 'event_vmess_test: session_done count=1\n' not in text
                        waiting_verified=True
                        if not EVICT:release.set()
                    if EVICT and re.search(r'event_vmess_test: pool waiters=[1-9]\d* loops=',text):
                        waiting_verified=True
                    if EVICT and 'event_vmess_test: session_done count=8\n' in text:release.set()
                    if 'event_vmess_test: PASS completed=' in text:
                        server_thread.join(5);clock_thread.join(5)
                        assert waiting_verified and len(held)==SLOW and not errors,(waiting_verified,len(held),errors)
                        assert 'event_vmess_test: frame required=16402' in text
                        if ELASTIC:
                            allocations=[int(n) for n in re.findall(r'event_vmess_test: pool allocated=(\d+)',text)]
                            assert 'event_vmess_test: pool bytes=3072' in text
                            assert allocations and max(allocations)<=44068 and max(allocations)>=3072+2*16402
                            print(f'Elastic pool: initial=3072 B, observed maximum={max(allocations)} B, budget=44068 B')
                        if EVICT:
                            match=re.search(r'PASS completed=(\d+) evicted=(\d+)',text)
                            completed,evicted=map(int,match.groups())
                            assert completed>=8 and 1<=evicted<=4 and completed+evicted==COUNT
                            assert len(re.findall(r'stalled frame evicted count=\d+ authenticated_bytes=0',text))==evicted
                        elif BAD_FRAME:
                            assert 'PASS completed=11 evicted=0' in text and 'failed=1' in text
                            assert 'session_failed count=1 authenticated_bytes=0' in text
                            assert text.index('session_failed count=1') < text.index('session_done count=11')
                        else:assert 'PASS completed=12 evicted=0' in text and 'failed=0' in text
                        print(next(l for l in text.splitlines() if 'event_vmess_test: PASS completed=' in l))
                        detail=(f'{evicted} pressure-stalled sessions closed, {completed} completed' if EVICT else 'one invalid AEAD frame isolated, 11 complete' if BAD_FRAME else '2 large blocks exhausted, 10 wait without busy polling, all recover after slow release')
                        print('PASS: 12 independent VMess TCP sessions, exact 16384-byte AEAD plaintext; '+detail+'; QEMU only')
                        return
                    if qemu.poll() is not None:raise RuntimeError(f'QEMU exited {qemu.returncode}')
                    time.sleep(.2)
                raise TimeoutError('maximum frame pool test timed out')
            except BaseException:
                log.flush();print(logpath.read_text(errors='replace')[-12000:]);raise
            finally:
                fast.set();release.set();barrier.abort();qemu.terminate()
                try:qemu.wait(timeout=5)
                except subprocess.TimeoutExpired:qemu.kill();qemu.wait()
if __name__=='__main__':main()
