"""Test-only WS shim: append an intentionally nonstandard VMess zero length.

Never use this shim for actual traffic. It distinguishes a server EOF parsing
problem from downstream half-close handling; production firmware sends only
the authenticated VMess end chunk required for AES-GCM.
"""
import socket
import threading
import qemu_transparent_relay_test as base


def run(listener,inserted,errors):
    try:
        client,_=listener.accept()
        with client, socket.create_connection(('127.0.0.1',19006),timeout=10) as server:
            client.settimeout(15);server.settimeout(15)
            header=bytearray()
            while not header.endswith(b'\r\n\r\n'):
                header.extend(base.read_exact(client,1))
                if len(header)>8192:raise ValueError('oversized WebSocket request')
            server.sendall(header)
            def downstream():
                try:
                    while True:
                        data=server.recv(16384)
                        if not data:break
                        client.sendall(data)
                except (OSError,EOFError):pass
            t=threading.Thread(target=downstream,daemon=True);t.start()
            while True:
                try:h=base.read_exact(client,2)
                except EOFError:break
                if not (h[1]&0x80):raise ValueError('unmasked client frame')
                length=h[1]&0x7f;ext=b''
                if length==126:
                    ext=base.read_exact(client,2);length=int.from_bytes(ext,'big')
                elif length==127:
                    ext=base.read_exact(client,8);length=int.from_bytes(ext,'big')
                if length>1024*1024:raise ValueError('oversized WebSocket frame')
                mask=base.read_exact(client,4);payload=base.read_exact(client,length)
                server.sendall(h+ext+mask+payload)
                plain=bytes(v^mask[i&3] for i,v in enumerate(payload))
                if not inserted.is_set() and (h[0]&15)==2 and len(plain)==18 and plain[:2]==b'\x00\x10':
                    # Diagnostic probe, not a valid AES-GCM end frame.
                    server.sendall(b'\x82\x82\x00\x00\x00\x00\x00\x00')
                    inserted.set()
    except (OSError,EOFError) as e:
        if not inserted.is_set():errors.append(e)
    except BaseException as e:errors.append(e)
