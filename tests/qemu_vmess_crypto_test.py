#!/usr/bin/env python3
"""Cross-check QEMU VMess AEAD bytes with Python cryptography and upstream KDF vector."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import zlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build-crypto-test'
QEMU = os.environ.get('QEMU_ESP32', 'qemu-system-xtensa')


def kdf(key, *path):
    keys = [b'VMess AEAD KDF', *path]
    def nested(level, msg):
        if not level:
            return hashlib.sha256(msg).digest()
        key = keys[level-1]
        assert len(key) <= 64
        key = key.ljust(64, b'\0')
        inner = nested(level-1, bytes(x ^ 0x36 for x in key) + msg)
        return nested(level-1, bytes(x ^ 0x5c for x in key) + inner)
    return nested(len(keys), key)


def verify(text):
    assert kdf(b'Demo Key for KDF Value Test', b'Demo Path for KDF Value Test',
               b'Demo Path for KDF Value Test2', b'Demo Path for KDF Value Test3').hex() == '53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892'
    header = bytes.fromhex(re.search(r'VMESS_HEADER=([0-9a-f]+)', text).group(1))
    chunk = bytes.fromhex(re.search(r'VMESS_CHUNK=([0-9a-f]+)', text).group(1))
    key = hashlib.md5(bytes(range(16)) + b'c48619fe-8f02-49e0-b9e9-edf763e17e21').digest()
    auth = header[:16]
    decryptor = Cipher(algorithms.AES(kdf(key, b'AES Auth ID Encryption')[:16]), modes.ECB()).decryptor()
    auth_plain = decryptor.update(auth) + decryptor.finalize()
    assert auth_plain[:8] == (1700000000).to_bytes(8, 'big')
    assert auth_plain[8:12] == bytes(range(0x10, 0x14))
    assert int.from_bytes(auth_plain[12:], 'big') == zlib.crc32(auth_plain[:12])
    conn = header[34:42]
    assert conn == bytes(range(0x20, 0x28))
    length = AESGCM(kdf(key, b'VMess Header AEAD Key_Length', auth, conn)[:16]).decrypt(
        kdf(key, b'VMess Header AEAD Nonce_Length', auth, conn)[:12], header[16:34], auth)
    payload = AESGCM(kdf(key, b'VMess Header AEAD Key', auth, conn)[:16]).decrypt(
        kdf(key, b'VMess Header AEAD Nonce', auth, conn)[:12], header[42:], auth)
    assert int.from_bytes(length, 'big') == len(payload) == 49
    assert payload[:1] == b'\x01'
    assert payload[1:17] == bytes(range(0xa0, 0xb0))
    assert payload[17:33] == bytes(range(0x40, 0x50))
    assert payload[33:45] == bytes([0x23,1,3,0,1,1,0xbb,1,203,0,113,7])
    fnv = 2166136261
    for byte in payload[:-4]:
        fnv = ((fnv ^ byte) * 16777619) & 0xffffffff
    assert payload[-4:] == fnv.to_bytes(4, 'big')
    assert int.from_bytes(chunk[:2], 'big') == len(chunk)-2
    nonce = (7).to_bytes(2, 'big') + bytes(range(0xa2, 0xac))
    assert AESGCM(key).decrypt(nonce, chunk[2:], None) == b'hello vmess'


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-vmess-') as td:
        flash, log_path = Path(td)/'flash.bin', Path(td)/'qemu.log'
        subprocess.run(['esptool.py', '--chip', 'esp32s3', 'merge_bin', '-o', str(flash),
            '--fill-flash-size', '4MB', '0x0', str(BUILD/'bootloader/bootloader.bin'),
            '0x8000', str(BUILD/'partition_table/partition-table.bin'), '0x10000',
            str(BUILD/'esp32_transparent_proxy.bin')], check=True)
        with log_path.open('wb') as log:
            proc = subprocess.Popen([QEMU, '-nographic', '-machine', 'esp32s3', '-drive',
                f'file={flash},if=mtd,format=raw', '-nic', 'user,model=open_eth'],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            try:
                end = time.monotonic() + 45
                while time.monotonic() < end:
                    log.flush(); text = log_path.read_text(errors='replace')
                    if 'vmess_crypto_test: FAIL' in text:
                        raise AssertionError(text[-5000:])
                    if any('vmess_crypto_test: PASS' in line and line.endswith('\n') for line in text.splitlines(keepends=True)):
                        verify(text)
                        assert 'single 2048-byte chunk, counter exhaustion, authenticated EOF and TCP activity timeout' in text
                        cfg=(BUILD/'config/sdkconfig.h').read_text()
                        match=re.search(r'^#define CONFIG_PROXY_TX_CHUNK_BYTES (\d+)$',cfg,re.M)
                        if match and int(match.group(1))>2048:
                            assert f'large chunk PASS bytes={match.group(1)}' in text
                            print(f'PASS: authenticated configured-size upload chunk ({match.group(1)} bytes)')
                        print('PASS: upstream KDF vector; Auth ID CRC/timestamp; AEAD request/chunk independent decryption, altered tag rejection, single 2048-byte chunk, counter exhaustion, authenticated EOF and TCP activity timeout')
                        return
                    if proc.poll() is not None:
                        raise RuntimeError(f'QEMU exited {proc.returncode}\n{text[-5000:]}')
                    time.sleep(.2)
                raise TimeoutError(log_path.read_text(errors='replace')[-5000:])
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=5)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait()

if __name__ == '__main__':
    main()
