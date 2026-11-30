#!/usr/bin/env python3
"""Archive the exact files needed to investigate an ESP-IDF build failure."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import time

root=Path(__file__).resolve().parents[1]
profile=sys.argv[1]
build=root/'build-profiles'/profile
config=root/'build-profiles'/f'sdkconfig.{profile}'
sources={
    'firmware.elf':build/'esp32_transparent_proxy.elf',
    'firmware.map':build/'esp32_transparent_proxy.map',
    'firmware.bin':build/'esp32_transparent_proxy.bin',
    'sdkconfig':config,
    'sdkconfig.h':build/'config/sdkconfig.h',
    'bootloader.bin':build/'bootloader/bootloader.bin',
    'partition-table.bin':build/'partition_table/partition-table.bin',
}
missing=[str(p) for p in sources.values() if not p.is_file()]
if missing:raise SystemExit('Cannot archive missing build artifacts: '+', '.join(missing))
stamp=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+f'-{time.time_ns()%1_000_000_000:09d}'
dest=Path(os.environ.get('ESP_BUILD_ARCHIVE',str(root/'test-results/heap-builds')))/profile/stamp
dest.mkdir(parents=True,exist_ok=False)
hashes={}
for name,src in sources.items():
    target=dest/name;shutil.copy2(src,target)
    hashes[name]=hashlib.sha256(target.read_bytes()).hexdigest()
snapshot=dest/'source.tar.gz'
with tarfile.open(snapshot,'w:gz') as tar:
    for name in ('main','cmake','scripts','tests','CMakeLists.txt','version.txt'):
        path=root/name
        if path.exists():
            tar.add(path,arcname=name,filter=lambda item:None if '__pycache__' in item.name or item.name.endswith('.pyc') else item)
    for path in sorted((root/'configs').glob('sdkconfig.*')):
        if path.is_file() and '.generated' not in path.name:tar.add(path,arcname=f'configs/{path.name}')
hashes[snapshot.name]=hashlib.sha256(snapshot.read_bytes()).hexdigest()
def git(args,cwd):
    return subprocess.run(['git',*args],cwd=cwd,text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=False).stdout.strip()
idf=Path(os.environ.get('IDF_PATH','/tmp/esp-idf'))
manifest={'profile':profile,'created_utc':stamp,'git_head':git(['rev-parse','HEAD'],root),
          'worktree_status':git(['status','--short'],root),'idf_head':git(['rev-parse','HEAD'],idf),
          'esp_lwip_head':git(['rev-parse','HEAD'],idf/'components/lwip/lwip'), 'sha256':hashes}
(dest/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(f'Build artifacts archived: {dest}')
