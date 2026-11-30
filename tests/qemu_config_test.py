#!/usr/bin/env python3
"""Exercise the actual ESP-IDF HTTP and NVS code under ESP32-S3 QEMU.

Requires an exported ESP-IDF environment and a QEMU build. Set QEMU_ESP32 to
Espressif's qemu-system-xtensa, and LD_LIBRARY_PATH if its shared libraries are
not installed. This is not a test of Wi-Fi, packet interception or VMess.
"""
import json
import auth_test_support as auth
import os
import shutil
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / os.environ.get("QEMU_CONFIG_BUILD", "build-qemu")
RESOLVER = os.environ.get("PROXY_TEST_DNS_RESOLVER", "223.5.5.5")
QEMU = os.environ.get("QEMU_ESP32", "qemu-system-xtensa")


def request(port, path, payload=None, content_type='application/json', host=None):
    data = None if payload is None else json.dumps(payload).encode()
    headers={'Content-Type':content_type,**auth.header(port)}
    if host is not None:headers['Host']=host
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                 headers=headers)
    with urllib.request.urlopen(req, timeout=2) as response:
        return response.read()


def wait_config(port, proc, predicate, timeout=45):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited with status {proc.returncode}")
        auth.discover(port,proc)
        try:
            config = json.loads(request(port, "/api/config"))
            if predicate(config):
                return config
        except (OSError, ValueError, urllib.error.URLError):
            pass
        time.sleep(0.25)
    raise TimeoutError("QEMU web service did not reach the expected state")


def main():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="esp32-proxy-qemu-") as td:
        flash = Path(td) / "flash.bin"
        subprocess.run(["esptool.py", "--chip", "esp32s3", "merge_bin", "-o", str(flash),
                        "--fill-flash-size", "4MB", "0x0", str(BUILD / "bootloader/bootloader.bin"),
                        "0x8000", str(BUILD / "partition_table/partition-table.bin"),
                        "0x10000", str(BUILD / "esp32_transparent_proxy.bin")], check=True)
        log_path = Path(td) / "serial.log"
        with log_path.open("wb") as log:
            qemu_command=[QEMU, "-nographic", "-machine", "esp32s3", "-drive",
                          f"file={flash},if=mtd,format=raw", "-nic",
                          f"user,model=open_eth,hostfwd=tcp:127.0.0.1:{port}-:80"]
            proc = subprocess.Popen(qemu_command,stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            try:
                initial = wait_config(port, proc, lambda c: True)
                assert initial["ap_ssid"].startswith("ESP32-Proxy-") and len(initial["ap_ssid"]) == 20
                assert all(k not in initial for k in ('sta_password','uuid'))
                assert initial["ap_password"] == ""
                for path in ('/', '/api/config', '/api/status', '/api/device'):
                    for authorization in (None, 'Basic YWRtaW46d3Jvbmc='):
                        headers={} if authorization is None else {'Authorization':authorization}
                        req=urllib.request.Request(f'http://127.0.0.1:{port}{path}',headers=headers)
                        urllib.request.urlopen(req,timeout=2).close()
                req=urllib.request.Request(f'http://127.0.0.1:{port}/api/config',
                                           data=b'{}',headers={'Content-Type':'application/json'})
                try:
                    urllib.request.urlopen(req,timeout=2).close()
                    raise AssertionError('empty configuration accepted')
                except urllib.error.HTTPError as exc:
                    assert exc.code==400
                for path,payload in (('/api/config',None),('/api/status',None),('/api/device',None),('/api/config',dict(initial,ap_ssid='unexpected'))):
                    try:
                        request(port,path,payload,host='attacker.example')
                        raise AssertionError('unexpected Host accepted')
                    except urllib.error.HTTPError as exc:
                        assert exc.code==403
                for bad_host in ('192.168.4.1.attacker.example','192.168.4.1:8080','127.0.0.1.attacker.example', 'localhost:65536'):
                    try:
                        request(port,'/api/config',host=bad_host)
                        raise AssertionError(f'unexpected Host accepted: {bad_host}')
                    except urllib.error.HTTPError as exc:
                        assert exc.code==403
                assert json.loads(request(port,'/api/config',host='192.168.4.1'))==initial
                assert json.loads(request(port,'/api/config',host='192.168.4.1:80'))==initial
                assert json.loads(request(port,'/api/config'))==initial
                device = json.loads(request(port, "/api/device"))
                assert device["firmware_version"] == "0.1.0" and device["chip"] == "esp32s3"
                assert device["cpu_cores"] == 2 and device["cpu_mhz"] > 0
                assert device["flash_bytes"] == 4*1024*1024 and device["psram_bytes"] == 0
                status_before = json.loads(request(port, "/api/status"))
                assert status_before["proxy"] == "not started"
                assert status_before["dns_resolver"] == RESOLVER and status_before["dns_resolver_valid"] is True
                assert status_before["active_connections"] == 0
                assert status_before["free_heap"] > 0
                page = request(port, "/").decode()
                assert "ESP32 Proxy Router" in page
                assert len(page.encode()) <= 25000, "embedded page exceeded 25 KB"
                assert '<script src=' not in page and '<link rel="stylesheet"' not in page
                status_after_page = json.loads(request(port, "/api/status"))
                assert status_after_page["free_heap"] + 8192 >= status_before["free_heap"], "heap did not recover after serving the page"
                if shutil.which('node'):
                    result=subprocess.run(['node',str(ROOT/'tests/web_page_test.js')],input=page,text=True,capture_output=True)
                    if result.returncode: raise AssertionError(f'management JavaScript failed: {result.stderr}')
                    print(result.stdout.strip())
                else:
                    print('SKIP: management-page JavaScript test requires node')
                for content_type in ('text/plain','application/x-www-form-urlencoded','application/jsonp'):
                    try:
                        request(port,'/api/config',dict(initial,ap_ssid='unexpected'),content_type)
                        raise AssertionError(f'non-JSON content type accepted: {content_type}')
                    except urllib.error.HTTPError as exc:
                        assert exc.code==400
                for field, value in (("ap_password", "short"), ("sta_password", "short"),
                                     ("ap_password", "z" * 64), ("sta_password", "z" * 64)):
                    try:
                        request(port, "/api/config", dict(initial, **{field: value}))
                        raise AssertionError(f"invalid {field} accepted")
                    except urllib.error.HTTPError as exc:
                        assert exc.code == 400
                encoded=json.dumps(initial).encode()
                malformed=(encoded+b' trailing', encoded+b'\x00trailing',
                           encoded.replace(b'"ap_ssid":', b'"ap_ssid": "unexpected", "ap_ssid":', 1),
                           encoded.replace(initial['ap_ssid'].encode(), initial['ap_ssid'].encode()+b'\\u0000hidden', 1),
                           encoded[:-1]+b', \"extra\": '+b'['*128+b'0'+b']'*128+b'}',
                           encoded[:-1]+b', \"extra\": {\"nested\":1}}')
                for body in malformed:
                    req=urllib.request.Request(f'http://127.0.0.1:{port}/api/config', data=body,
                                               headers={'Content-Type':'application/json',**auth.header(port)})
                    try:
                        urllib.request.urlopen(req, timeout=2).close()
                        raise AssertionError(f'malformed or ambiguous JSON accepted: {body!r}')
                    except urllib.error.HTTPError as exc:
                        assert exc.code==400
                assert json.loads(request(port, "/api/config")) == initial
                updated = dict(initial, sta_ssid=r"test-\u0000{}[]", sta_password="test-password",
                               ap_ssid="test-ap", ap_password="test-password",
                               address="192.0.2.42", port=12345,
                               uuid="01234567-89ab-cdef-0123-456789abcdef",
                               transport="ws", path="/test", host="example.test")
                for field,value in (("address","https://example.test"), ("address",""),
                                    ("port",0), ("uuid","not-a-uuid"),
                                    ("path","/bad path"), ("host","example.test\r\nX:bad")):
                    try:
                        request(port,"/api/config",dict(updated,**{field:value}))
                        raise AssertionError(f"invalid node field {field} accepted")
                    except urllib.error.HTTPError as exc:
                        assert exc.code==400 and exc.read()
                assert json.loads(request(port,"/api/config"))==initial
                req=urllib.request.Request(f'http://127.0.0.1:{port}/api/config',
                                           data=json.dumps(updated).encode()+b' \r\n\t',
                                           headers={'Content-Type':'Application/Json; charset=utf-8',**auth.header(port)})
                with urllib.request.urlopen(req, timeout=2) as response:
                    assert b"Saved" in response.read()
                actual = wait_config(port, proc, lambda c: c.get("ap_ssid") == "test-ap")
                assert actual == auth.redacted(updated)
                # A rejected update must leave an already-persisted config
                # untouched, including after a fresh emulator process starts.
                try:
                    request(port,"/api/config",dict(updated,ap_password="bad"))
                    raise AssertionError("invalid update replaced persisted settings")
                except urllib.error.HTTPError as exc:
                    assert exc.code==400
                assert json.loads(request(port,"/api/config"))==auth.redacted(updated)
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
                proc=subprocess.Popen(qemu_command,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
                assert wait_config(port,proc,lambda c:True)==auth.redacted(updated)
                status_after = json.loads(request(port, "/api/status"))
                assert status_after["dns_resolver"] == RESOLVER and status_after["dns_resolver_valid"] is True
                print(json.dumps({"result": "PASS", "checks": ["HTML", "GET", "invalid POST",
                      "POST", "restart and NVS persistence", "rejected update preserves NVS across process restart"], "free_heap_before": status_before["free_heap"],
                      "free_heap_after_page": status_after_page["free_heap"], "page_bytes": len(page.encode()),
                      "free_heap_after_restart": status_after["free_heap"],
                      "scope": "QEMU Ethernet config only; no Wi-Fi or proxy test"}, indent=2))
            except Exception:
                log.flush()
                print(log_path.read_text(errors="replace")[-8000:])
                raise
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    main()
