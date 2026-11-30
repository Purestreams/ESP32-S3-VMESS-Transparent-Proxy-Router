#!/usr/bin/env python3
"""12 direct event-driven VMess TCP sessions -> real Xray -> barrier HTTP.

Requires QEMU, Xray and ESP-IDF tools. This is not a transparent proxy test.
"""
import json, os, re, socket, subprocess, tempfile, threading, time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/os.environ.get('EVENT_VMESS_BUILD','build-event-vmess-test')
QEMU=os.environ.get('QEMU_ESP32','qemu-system-xtensa');XRAY=os.environ.get('XRAY','xray')
UUID='01234567-89ab-cdef-0123-456789abcdef';COUNT=12
SLOW=int(os.environ.get('EVENT_VMESS_SLOW','1'))
SLOW_FRAME=os.environ.get('EVENT_VMESS_SLOW_FRAME')=='1'
EXHAUSTION=os.environ.get('EVENT_EXPECT_EXHAUSTION')=='1'
assert not EXHAUSTION or (SLOW_FRAME and SLOW==5)
BODY_BYTES=int(os.environ.get('EVENT_VMESS_BODY_BYTES','6'))
assert 6<=BODY_BYTES<=16384
assert 1<=SLOW<COUNT
REQUEST=b'GET /event HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n'
RESPONSE=f'HTTP/1.1 200 OK\r\nContent-Length: {BODY_BYTES}\r\nConnection: close\r\n\r\n'.encode()+(b'OK123\n' if BODY_BYTES==6 else bytes(i%251 for i in range(BODY_BYTES)))

def listener(port):
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',port));s.listen(32);s.settimeout(70);return s

def main():
    cfg={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':90}}},
         'inbounds':[{'listen':'127.0.0.1','port':19011 if SLOW_FRAME else 19001,'protocol':'vmess','settings':{'clients':[{'id':UUID,'alterId':0}]}}],
         'outbounds':[{'protocol':'freedom','settings':{'finalRules':[{'action':'allow','ip':['127.0.0.1/32'],'port':'19003'}]}}]}
    with tempfile.TemporaryDirectory(prefix='event-vmess-') as directory:
        p=Path(directory);flash=p/'flash.bin';config=p/'xray.json';logpath=p/'qemu.log';xlogpath=p/'xray.log';config.write_text(json.dumps(cfg))
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with listener(19000) as clock,listener(19003) as target,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
            errors=[];barrier=threading.Barrier(COUNT,timeout=40);workers=[];requests=[];release_slow=threading.Event();fast_ready=threading.Event();slow_held=[];slow_checked=False;proxy_listener=None
            def clock_serve():
                try:
                    with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big'))
                except BaseException as e:errors.append(e)
            def handler(c,index):
                try:
                    with c:
                        c.settimeout(50);data=b''
                        while b'\r\n\r\n' not in data:
                            v=c.recv(1024)
                            if not v:raise EOFError('request truncated')
                            data+=v
                            if len(data)>4096:raise ValueError('request too long')
                        if data!=REQUEST:raise AssertionError('request mismatch')
                        requests.append(1);barrier.wait()
                        if not SLOW_FRAME and index<SLOW and not release_slow.wait(45):raise TimeoutError('slow session was not released')
                        c.sendall(RESPONSE)
                except BaseException as e:errors.append(e);barrier.abort()
            def serve():
                try:
                    for index in range(COUNT):
                        c,_=target.accept();t=threading.Thread(target=handler,args=(c,index),daemon=True);t.start();workers.append(t)
                    for t in workers:t.join(55)
                    if any(t.is_alive() for t in workers):raise TimeoutError('target worker stuck')
                except BaseException as e:errors.append(e);barrier.abort()
            def proxy_handler(client,index):
                upstream=None
                try:
                    upstream=socket.create_connection(('127.0.0.1',19011),timeout=15)
                    client.settimeout(60);upstream.settimeout(60)
                    def uplink():
                        try:
                            while True:
                                data=client.recv(8192)
                                if not data:break
                                upstream.sendall(data)
                        except OSError:pass
                        try:upstream.shutdown(socket.SHUT_WR)
                        except OSError:pass
                    thread=threading.Thread(target=uplink,daemon=True);thread.start()
                    if index<SLOW:
                        # Xray response header is 38 B in this fixture. Send
                        # the frame length and one ciphertext byte, then pause.
                        left=41
                        while left:
                            data=upstream.recv(left)
                            if not data:raise EOFError('short slow encrypted response')
                            client.sendall(data);left-=len(data)
                        slow_held.append(1)
                        if not release_slow.wait(45):raise TimeoutError('slow partial frame was not released')
                    elif not fast_ready.wait(45):raise TimeoutError('fast frames were not released')
                    while True:
                        data=upstream.recv(8192)
                        if not data:break
                        client.sendall(data)
                except OSError:pass # normal closure after fixture response
                except BaseException as e:errors.append(e)
                finally:
                    client.close()
                    if upstream:upstream.close()
            def proxy_serve():
                try:
                    for index in range(COUNT):
                        client,_=proxy_listener.accept()
                        threading.Thread(target=proxy_handler,args=(client,index),daemon=True).start()
                except BaseException as e:errors.append(e)
            if SLOW_FRAME:proxy_listener=listener(19001)
            ts=[threading.Thread(target=clock_serve,daemon=True),threading.Thread(target=serve,daemon=True)]
            if SLOW_FRAME:ts.append(threading.Thread(target=proxy_serve,daemon=True))
            for t in ts:t.start()
            xray=subprocess.Popen([XRAY,'run','-config',str(config)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
            try:
                time.sleep(.3)
                if xray.poll() is not None:raise RuntimeError('Xray failed')
                qemu=subprocess.Popen([QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
                deadline=time.monotonic()+100
                while time.monotonic()<deadline:
                    log.flush();text=logpath.read_text(errors='replace')
                    if 'event_vmess_test: FAIL' in text or errors:raise AssertionError(f'fixture errors: {errors}')
                    if SLOW_FRAME and len(slow_held)==SLOW and f'event_vmess_test: frame granted in_use={SLOW}\n' in text:fast_ready.set()
                    if EXHAUSTION and not slow_checked:
                        samples=[int(x) for x in re.findall(r'event_vmess_test: pool waiters=7 loops=(\d+)',text)]
                        if len(samples)>=2:
                            assert samples[-1]-samples[-2]<=10, samples
                            slow_checked=True;release_slow.set()
                    elif not EXHAUSTION and f'event_vmess_test: session_done count={COUNT-SLOW}\n' in text and not slow_checked:
                        slow_checked=True;release_slow.set()
                    if 'event_vmess_test: PASS completed=' in text:
                        for t in ts:t.join(5)
                        assert not errors and len(requests)==COUNT and slow_checked,(errors,len(requests),slow_checked)
                        if SLOW_FRAME:assert len(slow_held)==SLOW and fast_ready.is_set()
                        assert 'event_vmess_test: PASS corrupted response header rejected' in text
                        assert not any(t.is_alive() for t in ts)
                        sizes=[int(n) for n in re.findall(r'event_vmess_test: frame required=(\d+)',text)]
                        assert sizes
                        if os.environ.get('EVENT_REQUIRE_LARGE')=='1':assert max(sizes)>2048,sizes
                        print(f'frames={len(sizes)} max_frame_allocation={max(sizes)} bytes pool_data_bytes=44068')
                        print(next(l for l in text.splitlines() if 'event_vmess_test: PASS corrupted' in l))
                        print(next(l for l in text.splitlines() if 'event_vmess_test: PASS completed=' in l))
                        print(('PASS: pool exhaustion waited without busy polling and recovered after release; ' if EXHAUSTION else f'PASS: {COUNT-SLOW} finish while {SLOW} '+('hold partial authenticated frames; ' if SLOW_FRAME else 'stall before response; '))+f'12 concurrent VMess TCP sessions, {BODY_BYTES}-byte body, one select loop, Xray; QEMU Ethernet, not transparent AP or WS')
                        return
                    if qemu.poll() is not None or xray.poll() is not None:raise RuntimeError('process exited')
                    time.sleep(.2)
                raise TimeoutError('event-driven VMess test timed out')
            except BaseException:
                log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-8000:]);print(xlogpath.read_text(errors='replace')[-2000:]);raise
            finally:
                fast_ready.set();release_slow.set();barrier.abort()
                if proxy_listener:proxy_listener.close()
                for proc in (qemu,xray):
                    if proc and proc.poll() is None:
                        proc.terminate()
                        try:proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=='__main__':main()
