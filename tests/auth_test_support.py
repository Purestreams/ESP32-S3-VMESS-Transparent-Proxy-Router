"""Discover the first-boot password from the disposable emulator's serial log."""
import base64
import os
import re
from pathlib import Path

passwords = {}
def discover(port, proc):
    try:
        path = Path(os.readlink(f'/proc/{proc.pid}/fd/1'))
        found = re.findall(r'web_admin_initial=admin:([0-9a-f]{32})', path.read_text(errors='replace'))
        if found:
            passwords[port] = found[-1]
    except (OSError, ValueError):
        pass

def header(port):
    if port not in passwords:
        return {}
    token = base64.b64encode(('admin:' + passwords[port]).encode()).decode()
    return {'Authorization': 'Basic ' + token}

def redacted(config):
    result={k:v for k,v in config.items() if k not in ('sta_password','ap_password','uuid')}
    for k in ('sta_password','ap_password','uuid'):
        result[k+'_set']=bool(config.get(k,''))
    return result
