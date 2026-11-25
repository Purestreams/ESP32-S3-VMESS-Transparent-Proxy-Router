#!/usr/bin/env python3
"""Compare synthetic-client packet/window settings through the real relay."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
CASES=(('original',512,2048,0),('segment',1200,2048,0),
       ('window',1200,4096,0),('nodelay',1200,4096,1))


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--bytes',type=int,default=65536)
    parser.add_argument('--repeats',type=int,default=3);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if not 16384<=args.bytes<=4*1024*1024 or not 1<=args.repeats<=20:parser.error('invalid bytes or repeats')
    args.output.mkdir(parents=True,exist_ok=True)
    report={'scope':'synthetic downstream IP -> QEMU redirect -> VMess -> local Xray; not physical Wi-Fi',
            'bytes_each_direction':args.bytes,'repeats':args.repeats,'cases':[]}
    for label,segment,window,nodelay in CASES:
        for mode in ('T','W'):
            for trial in range(1,args.repeats+1):
                env=os.environ.copy()
                for key in list(env):
                    if key.startswith(('PROXY_TEST_','PROXY_DUPLEX_','PROXY_STRESS_')):env.pop(key)
                env.update(PROXY_TEST_MODES=mode,PROXY_DUPLEX_BYTES=str(args.bytes),PROXY_DUPLEX_TIMEOUT='300',
                           PROXY_DUPLEX_SEGMENT=str(segment),PROXY_DUPLEX_WINDOW=str(window),PROXY_DUPLEX_NODELAY=str(nodelay))
                logfile=args.output/f'{label}-{mode}-{trial}.log'
                with logfile.open('w') as out:
                    try:code=subprocess.run([sys.executable,'-u',str(ROOT/'tests/qemu_duplex_test.py')],cwd=ROOT,env=env,stdout=out,stderr=subprocess.STDOUT,timeout=360).returncode
                    except subprocess.TimeoutExpired:code=124
                text=logfile.read_text(errors='replace')
                match=re.search(rf'^PASS {mode}: {args.bytes} bytes in each direction in ([0-9.]+)s',text,re.M)
                row={'case':label,'mode':mode,'trial':trial,'segment':segment,'window':window,'nodelay':bool(nodelay),
                     'exit_code':code,'log':logfile.name}
                if code==0 and match:
                    elapsed=float(match.group(1));row.update(seconds=elapsed,
                        aggregate_mbps=round(2*args.bytes*8/elapsed/1e6,4),
                        note='aggregate over full duplex test duration; not a unidirectional measurement')
                else:row['error']='test failed or missing integrity PASS'
                report['cases'].append(row);(args.output/'transparent.json').write_text(json.dumps(report,indent=2)+'\n')
                print(json.dumps(row),flush=True)
    if any('error' in x for x in report['cases']):raise SystemExit('One or more benchmark trials failed; see report and logs')


if __name__=='__main__':main()
