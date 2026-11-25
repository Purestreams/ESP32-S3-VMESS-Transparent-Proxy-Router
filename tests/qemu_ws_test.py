#!/usr/bin/env python3
"""Exercise the firmware's WebSocket implementation against a host peer."""
import base64
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build-ws-test'
QEMU = os.environ.get('QEMU_ESP32', 'qemu-system-xtensa')
GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'


def exact(conn, n):
    data = b''
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            raise EOFError('truncated frame')
        data += part
    return data


def client_frame(conn):
    a, b = exact(conn, 2)
    assert a & 0x80 and b & 0x80, 'client frame must be final and masked'
    n = b & 127
    if n == 126:
        n = int.from_bytes(exact(conn, 2), 'big')
    elif n == 127:
        n = int.from_bytes(exact(conn, 8), 'big')
    mask = exact(conn, 4)
    data = exact(conn, n)
    return a & 15, bytes(v ^ mask[i % 4] for i, v in enumerate(data))


def handshake(conn, valid, frames=True):
    request = b''
    while not request.endswith(b'\r\n\r\n'):
        request += exact(conn, 1)
        assert len(request) <= 4096
    lines = request.decode('ascii').split('\r\n')
    assert lines[0] == 'GET /vmess?x=1 HTTP/1.1'
    headers = dict(line.split(': ', 1) for line in lines[1:] if line)
    assert headers['Host'] == 'example.test'
    assert len(base64.b64decode(headers['Sec-WebSocket-Key'], validate=True)) == 16
    accept = base64.b64encode(hashlib.sha1((headers['Sec-WebSocket-Key'] + GUID).encode()).digest()).decode()
    if not valid:
        accept = 'invalid'
    response = ('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                'Connection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n').encode()
    if valid and frames:
        # Coalesce the first byte of the frame with the HTTP response, then
        # pause longer than the socket read timeout in the middle of a header.
        conn.sendall(response+b'\x02')
        time.sleep(1.6)
        conn.sendall(b'\x00'+b'\x00\x00'+b'\x89\x04ping'+b'\x00\x04frag'+
                     b'\x00\x00'+b'\x80\x06mented'+b'\x82\x00'+
                     b'\x82\x7e\x00\x82'+bytes(range(130)))
        conn.sendall(b'\x82\x7f'+(65536).to_bytes(8,'big')+bytes(i%251 for i in range(65536)))
    else:
        conn.sendall(response)


def peer(listener, errors):
    try:
        with listener.accept()[0] as conn:
            conn.settimeout(15)
            handshake(conn, True)
            assert client_frame(conn) == (2, bytes(range(130)))
            assert client_frame(conn) == (10, b'ping')
            conn.sendall(b'\x88\x05\x03\xe8\xe2\x9c\x93')
            assert client_frame(conn) == (8, b'\x03\xe8\xe2\x9c\x93')
        with listener.accept()[0] as conn:
            conn.settimeout(15)
            handshake(conn, False)
        with listener.accept()[0] as conn:
            conn.settimeout(15)
            handshake(conn, True, frames=False)
            assert conn.recv(1)==b''
        # Each byte arrives within the socket idle timeout, but the complete
        # handshake must still fail once the absolute deadline passes.
        with listener.accept()[0] as conn:
            conn.settimeout(15)
            request=b''
            while not request.endswith(b'\r\n\r\n'):request+=exact(conn,1)
            for byte in b'HTTP/1':
                try:conn.sendall(bytes([byte]))
                except BrokenPipeError:break
                time.sleep(.7)
            assert conn.recv(1)==b''
        # Outbound frames span longer than the receive idle limit. They must
        # keep an otherwise silent read side alive until the reply arrives.
        with listener.accept()[0] as conn:
            conn.settimeout(15);handshake(conn,True,frames=False)
            for _ in range(8):assert client_frame(conn)==(2,b'x')
            conn.sendall(b'\x82\x02ok')
        cases=((b'\x88\x02\x03\xee',1002), (b'\x88\x04\x03\xe8\xc0\x80',1007),
               (b'\x89\x80',1002), (b'\x82\x7f'+(1048577).to_bytes(8,'big'),1009),
               (b'\x81\x00',1003), (b'\x82\x00\x80\x00',1002),
               (b'\x02\x00\x82\x00',1002))
        for frame,code in cases:
            with listener.accept()[0] as conn:
                conn.settimeout(15);handshake(conn,True,frames=False);conn.sendall(frame)
                assert client_frame(conn)==(8,code.to_bytes(2,'big'))
                assert conn.recv(1)==b''
    except BaseException as exc:
        errors.append(exc)


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-ws-') as td:
        flash, log_path = Path(td) / 'flash.bin', Path(td) / 'qemu.log'
        subprocess.run(['esptool.py', '--chip', 'esp32s3', 'merge_bin', '-o', str(flash),
                        '--fill-flash-size', '4MB', '0x0', str(BUILD/'bootloader/bootloader.bin'),
                        '0x8000', str(BUILD/'partition_table/partition-table.bin'),
                        '0x10000', str(BUILD/'esp32_transparent_proxy.bin')], check=True)
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('127.0.0.1', 18765)); listener.listen(2); listener.settimeout(40)
            errors = []
            thread = threading.Thread(target=peer, args=(listener, errors), daemon=True); thread.start()
            with log_path.open('wb') as log:
                proc = subprocess.Popen([QEMU, '-nographic', '-machine', 'esp32s3', '-drive',
                    f'file={flash},if=mtd,format=raw', '-nic', 'user,model=open_eth'],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
                try:
                    deadline = time.monotonic() + 45
                    while time.monotonic() < deadline:
                        log.flush(); text = log_path.read_text(errors='replace')
                        if 'ws_selftest: FAIL' in text or errors:
                            raise AssertionError(f'firmware/peer failed: {errors}\n{text[-5000:]}')
                        if 'ws_selftest: PASS' in text:
                            thread.join(timeout=3)
                            assert not thread.is_alive() and not errors, errors
                            print('PASS: QEMU WebSocket handshake, masks, fragmented binary, 64-bit frame, ping/pong, Close 1002/1003/1007/1009, invalid accept, empty fragments, invalid continuation, slow handshake deadline and activity timeout')
                            return
                        if proc.poll() is not None:
                            raise RuntimeError(f'QEMU exited {proc.returncode}\n{text[-5000:]}')
                        time.sleep(.2)
                    raise TimeoutError(log_path.read_text(errors='replace')[-5000:])
                finally:
                    proc.terminate()
                    try: proc.wait(timeout=5)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait()

if __name__ == '__main__':
    main()
