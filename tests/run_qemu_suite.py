#!/usr/bin/env python3
"""Build the firmware profiles and save QEMU interoperability test results.

Run in an exported ESP-IDF environment. QEMU_ESP32 and XRAY may name binaries;
any dynamic-library search path needed by QEMU must already be exported.
"""
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
PROFILES=('qemu','ws-test','crypto-test','vmess-test','redirect-test','relay-test')
TESTS=('qemu_config_test.py','qemu_nvs_recovery_test.py','qemu_ws_test.py','qemu_vmess_crypto_test.py',
       'qemu_vmess_xray_test.py','qemu_redirect_test.py','qemu_transparent_relay_test.py','qemu_multi_client_test.py',
       'qemu_dns_relay_test.py','qemu_dns_tcp_fallback_test.py','qemu_dns_concurrency_test.py','qemu_dns_queue_saturation_test.py','qemu_dns_failure_soak_test.py',
       'qemu_duplex_test.py','qemu_halfclose_test.py','qemu_vmess_halfclose_mock_test.py',
       'qemu_vmess_auth_failure_test.py','qemu_relay_concurrency_test.py')
DUAL_MODE_TESTS={
    'qemu_transparent_relay_test','qemu_multi_client_test','qemu_dns_relay_test',
    'qemu_dns_tcp_fallback_test','qemu_dns_concurrency_test','qemu_dns_queue_saturation_test','qemu_dns_failure_soak_test',
    'qemu_duplex_test','qemu_duplex_loss','qemu_halfclose_test','qemu_vmess_halfclose_mock_test',
    'qemu_vmess_auth_failure_test','qemu_relay_concurrency_test',
    'v2ray-qemu_transparent_relay_test','v2ray-qemu_dns_relay_test',
    'ref-qemu_transparent_relay_test','ref-qemu_dns_relay_test','ref-qemu_dns_failure_soak_test','ref-qemu-late-auth',
    'qemu_public_network','qemu_late_auth_failure','qemu_singbox_proxy',
    'qemu_xray_patched_halfclose','qemu_singbox_patched_halfclose',
    'qemu_v2ray_patched_halfclose_stats_0','qemu_v2ray_patched_halfclose_stats_1',
}

def clean_test_environment(source):
    """Keep suite options, but discard single-test overrides from the caller."""
    return {k:v for k,v in source.items() if k!='PROXY_EOF_SERVER' and
            not k.startswith(('PROXY_TEST_','PROXY_STRESS_','PROXY_DUPLEX_'))}

def missing_modes(name, output):
    if name not in DUAL_MODE_TESTS:return []
    passed=set(re.findall(r'^\s*PASS ([TW]):',output,re.M))
    for line in output.splitlines():
        try:item=json.loads(line)
        except ValueError:continue
        if isinstance(item,dict) and item.get('result')=='PASS':passed.add(item.get('mode'))
    return [mode for mode in ('T','W') if mode not in passed]


def main():
    if not os.environ.get('IDF_PATH') or not shutil.which('idf.py') or not shutil.which('esptool.py'):
        raise SystemExit('Export the ESP-IDF environment before running this suite.')
    for name,default in (('QEMU_ESP32','qemu-system-xtensa'),('XRAY','xray')):
        if not shutil.which(os.environ.get(name,default)):
            raise SystemExit(f'{name} executable not found')
    timestamp=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    directory=ROOT/'test-results'/timestamp;directory.mkdir(parents=True)
    report={'started_utc':timestamp,'idf_path':os.environ['IDF_PATH'],
            'qemu':os.environ.get('QEMU_ESP32','qemu-system-xtensa'),
            'xray':os.environ.get('XRAY','xray'),'status':'running','steps':[]}
    def save(): (directory/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    def run(name,cmd,env):
        print(f'[{name}]',flush=True);start=time.monotonic()
        logfile=directory/f'{name}.log'
        with logfile.open('w') as f:
            try:
                completed=subprocess.run(cmd,cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=300)
                code=completed.returncode
            except subprocess.TimeoutExpired:
                f.write('\nTIMEOUT after 300 seconds\n');code=124
        output=logfile.read_text(errors='replace')
        missing=missing_modes(name,output)
        if code==0 and missing:
            with logfile.open('a') as f:f.write(f'\nMissing PASS result for mode(s): {", ".join(missing)}\n')
            code=1
        metrics=[line for line in output.splitlines() if re.search(r'heap_(?:before|after|min)|free_heap',line)]
        step={'name':name,'exit_code':code,'duration_seconds':round(time.monotonic()-start,2),
              'log':logfile.name,'heap_samples':metrics}
        report['steps'].append(step);save()
        for line in output.splitlines():
            if 'PASS' in line or 'heap_' in line or '"result"' in line: print(' ',line,flush=True)
        if code: raise RuntimeError(f'{name} failed ({code}); see {logfile}')
    try:
        env=clean_test_environment(os.environ)
        run('serial-wait-regression',[sys.executable,str(ROOT/'tests/test_serial_wait.py')],env)
        run('suite-contract-regression',[sys.executable,str(ROOT/'tests/test_qemu_suite_contract.py')],env)
        run('build-production',['idf.py','reconfigure','build'],env)
        run('production-build-check',[sys.executable,str(ROOT/'tests/check_production_build.py')],env)
        for profile in PROFILES:
            profile_env=env.copy();profile_env['SDKCONFIG_DEFAULTS']=f'configs/sdkconfig.defaults;configs/sdkconfig.{profile}'
            run('build-'+profile,['idf.py','-B','build-'+profile,'-D',f'SDKCONFIG=sdkconfig.{profile}.generated','reconfigure','build'],profile_env)
        for test in TESTS:run(Path(test).stem,[sys.executable,'-u',str(ROOT/'tests'/test)],env)
        run('qemu_duplex_loss',[sys.executable,'-u',str(ROOT/'tests/qemu_duplex_test.py')],
            dict(env,PROXY_DUPLEX_DROP_ONCE='1'))
        if env.get('V2RAY'):
            if not shutil.which(env['V2RAY']): raise RuntimeError('V2RAY executable not found')
            v2ray_env=dict(env,XRAY=env['V2RAY'],PROXY_TEST_SERVER_LABEL='V2Ray',PROXY_TEST_MODES='TW')
            for name in ('qemu_transparent_relay_test.py','qemu_dns_relay_test.py'):
                run('v2ray-'+Path(name).stem,[sys.executable,'-u',str(ROOT/'tests'/name)],v2ray_env)
        if env.get('PROXY_SUITE_REF')=='1':
            run('build-relay-ref',['idf.py','-B','build-relay-ref-test','-D','SDKCONFIG=sdkconfig.relay-ref-test.generated','reconfigure','build'],
                dict(env,SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.relay-test;configs/sdkconfig.relay-ref-test'))
            ref_env=dict(env,PROXY_TEST_BUILD='build-relay-ref-test',PROXY_TEST_REQUIRE_REF='1')
            for name in ('qemu_transparent_relay_test.py','qemu_dns_relay_test.py','qemu_dns_failure_soak_test.py'):
                run('ref-'+Path(name).stem,[sys.executable,'-u',str(ROOT/'tests'/name)],ref_env)
            run('ref-qemu-late-auth',[sys.executable,'-u',str(ROOT/'tests/qemu_vmess_auth_failure_test.py')],
                dict(ref_env,PROXY_TEST_LATE_FRAME_FAILURE='1'))
        if env.get('PROXY_SUITE_PUBLIC')=='1':
            run('qemu_public_network',[sys.executable,'-u',str(ROOT/'tests/qemu_public_network_test.py')],env)
        late_error_env=env.copy();late_error_env['PROXY_TEST_LATE_FRAME_FAILURE']='1'
        run('qemu_late_auth_failure',[sys.executable,'-u',str(ROOT/'tests/qemu_vmess_auth_failure_test.py')],late_error_env)
        ws_error_env=env.copy();ws_error_env['PROXY_TEST_WS_FRAME_FAILURE']='1'
        run('qemu_ws_error_recovery',[sys.executable,'-u',str(ROOT/'tests/qemu_vmess_auth_failure_test.py')],ws_error_env)
        if env.get('SING_BOX'):
            if not shutil.which(env['SING_BOX']): raise RuntimeError('SING_BOX executable not found')
            run('qemu_singbox_proxy',[sys.executable,'-u',str(ROOT/'tests/qemu_singbox_proxy_test.py')],env)
            optional_env=env.copy();optional_env['PROXY_EOF_SERVER']='sing-box';optional_env['PROXY_TEST_MODES']='T'
            run('qemu_singbox_halfclose',[sys.executable,'-u',str(ROOT/'tests/qemu_server_halfclose_test.py')],optional_env)
        for variable,server in (('XRAY_EOF_FIXED','xray'),('SING_BOX_EOF_FIXED','sing-box')):
            binary=env.get(variable)
            if not binary: continue
            if not shutil.which(binary): raise RuntimeError(f'{variable} executable not found')
            optional_env=env.copy();optional_env['PROXY_EOF_SERVER']=server;optional_env['PROXY_TEST_MODES']='TW'
            optional_env['XRAY' if server=='xray' else 'SING_BOX']=binary
            optional_env.pop('PROXY_TEST_SINGBOX_TRAILER',None)
            run(f'qemu_{server.replace("-", "")}_patched_halfclose',
                [sys.executable,'-u',str(ROOT/'tests/qemu_server_halfclose_test.py')],optional_env)
        if env.get('V2RAY_EOF_FIXED'):
            if not shutil.which(env['V2RAY_EOF_FIXED']): raise RuntimeError('V2RAY_EOF_FIXED executable not found')
            for stats in ('0','1'):
                optional_env=dict(env,PROXY_EOF_SERVER='v2ray',PROXY_TEST_MODES='TW',
                                  PROXY_TEST_SERVER_STATS=stats,V2RAY=env['V2RAY_EOF_FIXED'])
                optional_env.pop('PROXY_TEST_SINGBOX_TRAILER',None)
                run('qemu_v2ray_patched_halfclose_stats_'+stats,
                    [sys.executable,'-u',str(ROOT/'tests/qemu_server_halfclose_test.py')],optional_env)
        report['status']='passed'
    except BaseException as exc:
        report['status']='failed';report['error']=str(exc)
        raise
    finally:
        report['finished_utc']=dt.datetime.now(dt.timezone.utc).isoformat();save()
        print(f'Report: {directory / "report.json"}',flush=True)

if __name__=='__main__':main()
