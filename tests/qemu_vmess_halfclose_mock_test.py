#!/usr/bin/env python3
"""A small independent VMess server propagates request EOF to its TCP target.

Only the exact AEAD/AES-GCM profile emitted by this firmware is implemented;
this is a local interoperability test fixture, not a general-purpose server.
"""
import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import zlib
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import qemu_transparent_relay_test as base
from qemu_vmess_crypto_test import kdf

UUID=bytes.fromhex(base.UUID.replace('-',''))
CMD_KEY=hashlib.md5(UUID+b'c48619fe-8f02-49e0-b9e9-edf763e17e21').digest()
GUID='258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
VARIABLE_CHUNKS=os.environ.get('PROXY_TEST_VARIABLE_CHUNKS')=='1'
CHUNK_SIZES=(1,127,2048,16384,128,16384)
if VARIABLE_CHUNKS:base.RESPONSE=bytes(i%251 for i in range(sum(CHUNK_SIZES)))


class Stream:
    def __init__(self,c,ws):
        self.c=c; self.ws=ws; self.buffer=b''
        if ws:
            request=b''
            while not request.endswith(b'\r\n\r\n'):
                request+=base.read_exact(c,1)
                assert len(request)<4096
            lines=request.decode('ascii').split('\r\n')
            assert lines[0]=='GET /vmess HTTP/1.1'
            headers=dict(x.split(': ',1) for x in lines[1:] if x)
            accept=base64.b64encode(hashlib.sha1((headers['Sec-WebSocket-Key']+GUID).encode()).digest())
            c.sendall(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+b'\r\n\r\n')
    def read(self,n):
        if not self.ws:return base.read_exact(self.c,n)
        while len(self.buffer)<n:
            a,b=base.read_exact(self.c,2);assert a==0x82 and b&0x80
            length=b&127
            if length==126:length=int.from_bytes(base.read_exact(self.c,2),'big')
            elif length==127:length=int.from_bytes(base.read_exact(self.c,8),'big')
            assert length<=65535
            mask=base.read_exact(self.c,4);data=base.read_exact(self.c,length)
            self.buffer+=bytes(x^mask[i%4] for i,x in enumerate(data))
        data,self.buffer=self.buffer[:n],self.buffer[n:];return data
    def write(self,data):
        if not self.ws:self.c.sendall(data);return
        n=len(data)
        h=bytes((0x82,n)) if n<126 else b'\x82\x7e'+n.to_bytes(2,'big')
        self.c.sendall(h+data)
    def ping_after_request_end(self):
        assert self.ws
        self.c.sendall(b'\x89\x04ping')
        a,b=base.read_exact(self.c,2)
        assert a==0x8a and b==0x84, 'expected masked WebSocket pong after request EOF'
        mask=base.read_exact(self.c,4);data=base.read_exact(self.c,4)
        assert bytes(v^mask[i%4] for i,v in enumerate(data))==b'ping'


def open_header(stream, expected_destination=None):
    auth=stream.read(16);length=stream.read(18);nonce=stream.read(8)
    aes=Cipher(algorithms.AES(kdf(CMD_KEY,b'AES Auth ID Encryption')[:16]),modes.ECB()).decryptor()
    plain=aes.update(auth)+aes.finalize()
    assert abs(int.from_bytes(plain[:8],'big')-int(time.time()))<120
    assert int.from_bytes(plain[12:],'big')==zlib.crc32(plain[:12])
    n=int.from_bytes(AESGCM(kdf(CMD_KEY,b'VMess Header AEAD Key_Length',auth,nonce)[:16]).decrypt(
        kdf(CMD_KEY,b'VMess Header AEAD Nonce_Length',auth,nonce)[:12],length,auth),'big')
    assert n==49
    data=AESGCM(kdf(CMD_KEY,b'VMess Header AEAD Key',auth,nonce)[:16]).decrypt(
        kdf(CMD_KEY,b'VMess Header AEAD Nonce',auth,nonce)[:12],stream.read(n+16),auth)
    assert data[0]==1 and data[34:38]==bytes([1,3,0,1])
    if expected_destination is None:expected_destination=b'\x00\x50\x01\x08\x08\x08\x08'
    assert data[38:45]==expected_destination
    fnv=2166136261
    for x in data[:-4]:fnv=((fnv^x)*16777619)&0xffffffff
    assert data[-4:]==fnv.to_bytes(4,'big')
    return data[17:33],data[1:17],data[33]


def write_response(stream,key,iv,marker,payload):
    rk=hashlib.sha256(key).digest()[:16];ri=hashlib.sha256(iv).digest()[:16]
    header=bytes((marker,0,0,0))
    hlen=AESGCM(kdf(rk,b'AEAD Resp Header Len Key')[:16]).encrypt(kdf(ri,b'AEAD Resp Header Len IV')[:12],len(header).to_bytes(2,'big'),None)
    encrypted=AESGCM(kdf(rk,b'AEAD Resp Header Key')[:16]).encrypt(kdf(ri,b'AEAD Resp Header IV')[:12],header,None)
    stream.write(hlen+encrypted)
    if VARIABLE_CHUNKS:
        sizes=CHUNK_SIZES; chunks=[];offset=0
        for size in sizes: chunks.append(payload[offset:offset+size]);offset+=size
        assert offset==len(payload)
        chunks.append(b'')
    else:chunks=(payload,b'')
    for counter,chunk in enumerate(chunks):
        cipher=AESGCM(rk).encrypt(counter.to_bytes(2,'big')+ri[2:12],chunk,None)
        stream.write(len(cipher).to_bytes(2,'big')+cipher)


def mock_server(listener,mode,errors,complete):
    try:
        with listener.accept()[0] as c, socket.create_connection(('127.0.0.1',19003),timeout=15) as target:
            c.settimeout(20);target.settimeout(20);stream=Stream(c,mode=='W')
            key,iv,marker=open_header(stream); counter=0
            while True:
                n=int.from_bytes(stream.read(2),'big'); assert 16<=n<=16384+16
                payload=AESGCM(key).decrypt(counter.to_bytes(2,'big')+iv[2:12],stream.read(n),None);counter+=1
                if not payload:
                    target.shutdown(socket.SHUT_WR)
                    if mode=='W':stream.ping_after_request_end()
                    break
                target.sendall(payload)
            result=b''
            while True:
                part=target.recv(4096)
                if not part:break
                result+=part
            assert result==base.RESPONSE
            write_response(stream,key,iv,marker,result)
            complete.set()
    except BaseException as e:errors.append(e);complete.set()


def target_server(listener,errors,saw_eof):
    try:
        with listener.accept()[0] as c:
            c.settimeout(20);received=b''
            while True:
                part=c.recv(4096)
                if not part:break
                received+=part
            assert received==base.REQUEST
            saw_eof.set();c.sendall(base.RESPONSE);c.shutdown(socket.SHUT_WR)
    except BaseException as e:errors.append(e);saw_eof.set()


def run(mode,flash,temp):
    qlog=temp/'qemu.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,base.make_listener(19002 if mode=='W' else 19001) as server,qlog.open('wb') as out:
        errors=[];complete=threading.Event();saw_eof=threading.Event()
        threads=[threading.Thread(target=target_server,args=(target,errors,saw_eof),daemon=True),threading.Thread(target=mock_server,args=(server,mode,errors,complete),daemon=True)]
        for t in threads:t.start()
        qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
        try:
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                base.wait_line(qlog,'relay_test: READY',qemu);base.downstream(c,induce_loss=(mode=='T'))
            for t in threads:t.join(timeout=5)
            assert not errors and saw_eof.is_set() and complete.is_set() and not any(t.is_alive() for t in threads),errors
            base.wait_line(qlog,'relay_test: DONE',qemu)
            extra='; WebSocket ping/pong after request EOF' if mode=='W' else ''
            if VARIABLE_CHUNKS:extra+='; authenticated receive chunks 1, 127, 2048, 16384, 128 and 16384 bytes'
            print(f'PASS {mode}: mock VMess server sent target TCP FIN; EOF-dependent target returned full response{extra}')
        except BaseException:
            out.flush();print(qlog.read_text(errors='replace')[-6000:]);raise
        finally:
            if qemu.poll() is None:
                qemu.terminate()
                try:qemu.wait(timeout=5)
                except subprocess.TimeoutExpired:qemu.kill();qemu.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-halfclose-mock-') as d:
        temp=Path(d)
        for mode in ('T','W'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),'0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,temp)
if __name__=='__main__':main()
