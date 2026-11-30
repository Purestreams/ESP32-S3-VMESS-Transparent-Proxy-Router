#!/usr/bin/env python3
"""Build and run the deterministic esp-emu Wi-Fi integration checks.

Requires exported ESP-IDF, ESP_EMU, XRAY and Linux unprivileged user/network
namespaces. All flash images and server configurations are disposable.
"""
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]


def passing_samples(text):
    """Read both one-line and pretty-printed JSON objects from test output."""
    decoder=json.JSONDecoder();samples=[];buffer=''
    for line in text.splitlines():
        if not buffer and not line.lstrip().startswith('{'):continue
        buffer+=line+'\n'
        try:item,end=decoder.raw_decode(buffer.lstrip())
        except ValueError:
            if len(buffer)>65536:buffer=''
            continue
        buffer=''
        if isinstance(item,dict) and item.get('result')=='PASS':samples.append(item)
    return samples


def sample_error(name,samples,expected_samples):
    if len(samples)!=expected_samples:
        return f'Expected {expected_samples} PASS samples, found {len(samples)}'
    if expected_samples==2 and {item.get('mode') for item in samples}!={'T','W'}:
        return 'Expected one TCP and one WS PASS sample'
    if name=='wifi-duplex-loss' and any(item.get('dropped_first_segment') is not True for item in samples):
        return 'Duplex loss injection was not confirmed in both modes'
    if name in ('wifi-client-halfclose','wifi-v2ray-client-halfclose') and any(item.get('target_waited_for_eof') is not True for item in samples):
        return 'EOF-dependent target was not confirmed in both modes'
    return None


def main():
    env=os.environ.copy()
    include_psram=env.get('WIFI_SUITE_PSRAM')=='1'
    if not env.get('IDF_PATH'):raise SystemExit('Export the ESP-IDF environment first')
    for key,default in (('ESP_EMU','esp-emu'),('XRAY','xray')):
        if not shutil.which(env.get(key,default)):raise SystemExit(f'{key} executable not found')
    for command in ('idf.py','esptool.py','unshare','mount','ip'):
        if not shutil.which(command):raise SystemExit(f'{command} executable not found')
    # Avoid silently changing the test matrix through an inherited optional flag.
    for key in list(env):
        if key in ('AP_DNS_DIAGNOSTIC','AP_CLIENT_STARTUP_TIMEOUT') or key.startswith(('WIFI_TEST_','WIFI_STRESS_','PROXY_TEST_','PROXY_STRESS_','PROXY_DUPLEX_','AP_TEST_','AP_CLIENT_TEST_','STA_TEST_','HOSTNAME_TEST_','DNS_FIXTURE_')):
            env.pop(key)
    stamp=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    directory=ROOT/'test-results'/f'{stamp}-wifi';directory.mkdir(parents=True)
    report={'started_utc':stamp,'idf_path':env['IDF_PATH'],'esp_emu':env.get('ESP_EMU','esp-emu'),
            'xray':env.get('XRAY','xray'),'status':'running','steps':[],
            'include_psram':include_psram,
            'scope':'simulated AP/STA, injected downstream IP where indicated; no physical RF'}
    def save(): (directory/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    def run(name,cmd,overrides=None,expected_samples=0):
        print(f'[{name}]',flush=True);start=time.monotonic();step_env=env.copy();step_env.update(overrides or {})
        path=directory/f'{name}.log'
        with path.open('w') as out:
            try:
                code=subprocess.run(cmd,cwd=ROOT,env=step_env,stdout=out,stderr=subprocess.STDOUT,timeout=300).returncode
            except subprocess.TimeoutExpired:
                out.write('\nTIMEOUT after 300 seconds\n');code=124
        samples=passing_samples(path.read_text(errors='replace'))
        for item in samples:print(' ',json.dumps(item),flush=True)
        error=sample_error(name,samples,expected_samples)
        if code==0 and error:
            with path.open('a') as out:out.write(f'\n{error}\n')
            code=1
        report['steps'].append({'name':name,'exit_code':code,'duration_seconds':round(time.monotonic()-start,2),
                                'log':path.name,'samples':samples});save()
        if code:raise RuntimeError(f'{name} failed ({code}); see {path}')
    try:
        run('suite-contract-regression',[sys.executable,'-u','tests/test_wifi_suite_contract.py'])
        run('build-production',['idf.py','build'])
        for profile,defaults in (
            ('wifi-sntp','configs/sdkconfig.defaults;configs/sdkconfig.wifi-sntp-test'),
            ('wifi-inject','configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test'),
            ('wifi-dns-trace','configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.wifi-dns-trace-test'),
            ('wifi-dns-invalid-inject','configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.dns-invalid-test'),
            ('wifi-sntp-proxy','configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.wifi-sntp-test')):
            run('build-'+profile,['idf.py','-B','build-'+profile,'-D',f'SDKCONFIG=sdkconfig.{profile}.generated','reconfigure','build'],
                {'SDKCONFIG_DEFAULTS':defaults})
        run('wifi-provisioning',[sys.executable,'-u','tests/espemu_wifi_test.py'],
            {'WIFI_TEST_BUILD':'build-wifi-sntp','WIFI_TEST_LOCAL_SNTP':'1'},expected_samples=1)
        run('wifi-subnet-conflict',[sys.executable,'-u','tests/espemu_wifi_subnet_conflict_test.py'],expected_samples=1)
        run('wifi-subnet-conflict-empty-node',[sys.executable,'-u','tests/espemu_wifi_subnet_conflict_test.py'],
            {'WIFI_TEST_EMPTY_NODE':'1'},expected_samples=1)
        run('wifi-config-bounds',[sys.executable,'-u','tests/espemu_wifi_config_bounds_test.py'],
            {'WIFI_TEST_BUILD':'build-wifi-inject'},expected_samples=1)
        run('wifi-multiclient',[sys.executable,'-u','tests/espemu_wifi_multi_client_test.py'],expected_samples=2)
        run('wifi-duplex-loss',[sys.executable,'-u','tests/espemu_wifi_duplex_test.py'],
            {'PROXY_DUPLEX_DROP_ONCE':'1'},expected_samples=2)
        run('wifi-node-hostname',[sys.executable,'-u','tests/espemu_wifi_hostname_test.py'],expected_samples=2)
        run('wifi-node-dns-recovery',[sys.executable,'-u','tests/espemu_wifi_hostname_test.py'],{'HOSTNAME_TEST_RECOVERY':'1'},expected_samples=2)
        run('wifi-concurrency-dns',[sys.executable,'-u','tests/espemu_wifi_stress_test.py'],{'WIFI_STRESS_DNS':'1'},expected_samples=2)
        run('wifi-active-disconnect',[sys.executable,'-u','tests/espemu_wifi_active_disconnect_test.py'],expected_samples=2)
        run('wifi-status-reconnect',[sys.executable,'-u','tests/espemu_wifi_proxy_test.py'],
            {'PROXY_TEST_STATUS_RECONNECT':'1','WIFI_TEST_BUILD':'build-wifi-sntp-proxy','WIFI_TEST_LOCAL_SNTP':'1'},expected_samples=2)
        # The namespace grants a private UDP/123 bind and does not alter host networking.
        run('wifi-fail-closed',['unshare','--user','--map-root-user','--net','sh','-c',
                                'ip link set lo up && exec "$@"','wifi-suite',sys.executable,'-u','tests/espemu_wifi_fail_closed_test.py'],expected_samples=1)
        run('wifi-ntp-lan-proxy',['unshare','--user','--map-root-user','--net','sh','-c',
                                 'ip link set lo up && exec "$@"','wifi-suite',sys.executable,'-u','tests/espemu_wifi_proxy_test.py'],
            {'WIFI_TEST_NTP_DIRECT':'1','WIFI_TEST_LAN_DIRECT':'1','WIFI_TEST_BUILD':'build-wifi-sntp-proxy','WIFI_TEST_LOCAL_SNTP':'1'},expected_samples=2)
        if env.get('PROXY_SUITE_PUBLIC')=='1':
            run('build-production-public',['idf.py','build'],env)
            run('wifi-real-ap-client-dns',[sys.executable,'-u','tests/espemu_ap_client_dns_test.py'],expected_samples=2)
            run('wifi-real-ap-client-http-payload',[sys.executable,'-u','tests/espemu_ap_client_dns_test.py'],
                {'AP_CLIENT_TEST_HTTP':'1'},expected_samples=2)
            run('wifi-public-network',[sys.executable,'-u','tests/espemu_wifi_public_network_test.py'],
                {'WIFI_TEST_BUILD':'build-wifi-sntp-proxy'},expected_samples=2)
            run('build-wifi-public-sntp',['idf.py','-B','build-wifi-public-sntp','-D','SDKCONFIG=sdkconfig.wifi-public-sntp.generated','reconfigure','build'],
                {'SDKCONFIG_DEFAULTS':'configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.wifi-public-sntp-test'})
            run('wifi-public-sntp-network',[sys.executable,'-u','tests/espemu_wifi_public_network_test.py'],
                {'WIFI_TEST_BUILD':'build-wifi-public-sntp','WIFI_TEST_PUBLIC_SNTP':'1'},expected_samples=2)
            run('build-wifi-sntp-failover',['idf.py','-B','build-wifi-sntp-failover','-D','SDKCONFIG=sdkconfig.wifi-sntp-failover.generated','reconfigure','build'],
                {'SDKCONFIG_DEFAULTS':'configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.wifi-sntp-test;configs/sdkconfig.wifi-dns-trace-test;configs/sdkconfig.wifi-sntp-failover-test'})
            run('wifi-sntp-failover',[sys.executable,'-u','tests/espemu_wifi_public_network_test.py'],
                {'WIFI_TEST_BUILD':'build-wifi-sntp-failover','WIFI_TEST_SNTP_FAILOVER':'1'},expected_samples=2)
        if env.get('PROXY_SUITE_DNS_OUTAGE')=='1':
            run('build-production-dns-outage',['idf.py','build'])
            run('wifi-sntp-dns-outage',[sys.executable,'-u','tests/espemu_sntp_dns_outage_test.py'],expected_samples=2)
        for variable,name in (('XRAY_EOF_FIXED','wifi-client-halfclose'),('V2RAY_EOF_FIXED','wifi-v2ray-client-halfclose')):
            if not env.get(variable):continue
            if not shutil.which(env[variable]):raise RuntimeError(f'{variable} executable not found')
            run(name,[sys.executable,'-u','tests/espemu_wifi_proxy_test.py'],
                {'XRAY':env[variable],'PROXY_TEST_TARGET_EOF':'1',
                 'WIFI_TEST_BUILD':'build-wifi-sntp-proxy','WIFI_TEST_LOCAL_SNTP':'1'},expected_samples=2)
        if include_psram:
            for capacity,defaults,flash_size in (
                ('2','configs/sdkconfig.defaults;configs/sdkconfig.psram2-quad;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.relay4-test','4MB'),
                ('8','configs/sdkconfig.defaults;configs/sdkconfig.flash8;configs/sdkconfig.psram8-octal;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.relay4-test','8MB')):
                build='build-wifi-psram'+capacity
                generated='sdkconfig.wifi-psram'+capacity+'-relay4.generated'
                run('build-wifi-psram'+capacity,['idf.py','-B',build,'-D','SDKCONFIG='+generated,'reconfigure','build'],
                    {'SDKCONFIG_DEFAULTS':defaults})
                run('wifi-psram'+capacity+'-stress',[sys.executable,'-u','tests/espemu_wifi_stress_test.py'],
                    {'WIFI_TEST_BUILD':build,'WIFI_TEST_PSRAM':capacity+'M','WIFI_TEST_FLASH_SIZE':flash_size,
                     'WIFI_STRESS_DNS':'1','PROXY_STRESS_CONNECTIONS':'4'},expected_samples=2)
        report['status']='passed'
    except BaseException as exc:
        report['status']='failed';report['error']=str(exc);raise
    finally:
        report['finished_utc']=dt.datetime.now(dt.timezone.utc).isoformat();save()
        print(f'Report: {directory / "report.json"}',flush=True)

if __name__=='__main__':main()
