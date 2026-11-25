#!/usr/bin/env python3
"""Run firmware VMess TCP/WS sessions through a real local Xray into HTTP."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build-vmess-test'
QEMU = os.environ.get('QEMU_ESP32', 'qemu-system-xtensa')
XRAY = os.environ.get('XRAY', 'xray')
UUID = '01234567-89ab-cdef-0123-456789abcdef'
RESPONSE = b'HTTP/1.1 200 OK\r\nContent-Length: 20000\r\nConnection: close\r\n\r\n' + bytes(i % 251 for i in range(20000))


def serve(listener, time_only, errors, count):
    try:
        for index in range(count):
            with listener.accept()[0] as conn:
                conn.settimeout(20)
                if time_only:
                    conn.sendall(int(time.time()).to_bytes(8, 'big'))
                    continue
                data = b''
                while b'\r\n\r\n' not in data:
                    part = conn.recv(4096)
                    if not part: raise EOFError('truncated HTTP request')
                    data += part
                    if len(data)>8192: raise ValueError('HTTP header too long')
                assert data == b'GET /payload HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n'
                if index<2: time.sleep(2.5)  # exceed firmware's 1-second receive poll
                conn.sendall(RESPONSE)
                conn.shutdown(socket.SHUT_WR)
    except BaseException as exc:
        errors.append(exc)


def listener(port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(('127.0.0.1',port)); s.listen(8); s.settimeout(55); return s


def main():
    config = {'log': {'loglevel': 'warning'}, 'policy': {'levels': {'0': {'downlinkOnly': 30}}}, 'inbounds': [
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess', 'settings':{'clients':[{'id':UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess', 'settings':{'clients':[{'id':UUID,'alterId':0}]},
         'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'finalRules':[{'action':'allow','ip':['127.0.0.1/32'],'port':'19003'}]}}]}
    with tempfile.TemporaryDirectory(prefix='esp32-vmess-xray-') as td:
        td=Path(td); flash=td/'flash.bin'; cfg=td/'xray.json'; log_path=td/'qemu.log'; xlog_path=td/'xray.log'
        cfg.write_text(json.dumps(config))
        subprocess.run([XRAY, 'run', '-test', '-config', str(cfg)],check=True)
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
        with listener(19000) as clock, listener(19003) as http, xlog_path.open('wb') as xlog, log_path.open('wb') as log:
            errors=[]
            threads=[threading.Thread(target=serve,args=(clock,True,errors,1),daemon=True),
                     threading.Thread(target=serve,args=(http,False,errors,6),daemon=True)]
            for t in threads: t.start()
            xray=subprocess.Popen([XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT)
            qemu=None
            try:
                time.sleep(.3)
                if xray.poll() is not None: raise RuntimeError(xlog_path.read_text(errors='replace'))
                qemu=subprocess.Popen([QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw',
                    '-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
                end=time.monotonic()+60
                while time.monotonic()<end:
                    log.flush(); xlog.flush(); text=log_path.read_text(errors='replace')
                    if 'vmess_session_test: FAIL' in text or errors:
                        raise AssertionError(f'HTTP errors: {errors}\n{text[-6000:]}\nXray:\n{xlog_path.read_text(errors="replace")}')
                    if 'vmess_session_test: PASS' in text:
                        for t in threads: t.join(timeout=3)
                        assert not errors and not any(t.is_alive() for t in threads), errors
                        print(next(x for x in text.splitlines() if 'timeout option failures: 16 closed sockets' in x))
                        print(next(x for x in text.splitlines() if 'vmess_session_test: PASS' in x))
                        print('PASS: three TCP and three WS sessions via Xray, delayed responses, 20000-byte bodies and response EOF')
                        return
                    if qemu.poll() is not None or xray.poll() is not None:
                        raise RuntimeError(f'process exited\n{text[-6000:]}\n{xlog_path.read_text(errors="replace")}')
                    time.sleep(.2)
                raise TimeoutError(f'{log_path.read_text(errors="replace")[-6000:]}\n{xlog_path.read_text(errors="replace")}')
            finally:
                for p in (qemu,xray):
                    if p and p.poll() is None:
                        p.terminate()
                        try: p.wait(timeout=5)
                        except subprocess.TimeoutExpired: p.kill(); p.wait()

if __name__=='__main__': main()
