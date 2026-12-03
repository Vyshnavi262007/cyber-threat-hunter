"""Pure validation tests for the backend threat-intelligence adapter."""
import sys
sys.path.insert(0, '.')
from backend.hunter.services.threat_intel import validate_indicator

assert validate_indicator('8.8.8.8') == ('ip', '8.8.8.8')
assert validate_indicator('2001:4860:4860::8888')[0] == 'ip'
assert validate_indicator('example.com') == ('domain', 'example.com')
assert validate_indicator('https://example.com/path')[0] == 'url'
assert validate_indicator('a' * 32) == ('hash', 'a' * 32)
for bad in ('', 'not a domain', 'http://', 'x' * 2050, '999.999.999.999'):
    try: validate_indicator(bad)
    except ValueError: pass
    else: raise AssertionError(f'accepted invalid indicator: {bad!r}')
print('threat intelligence validation tests passed')

# VirusTotal adapter uses only the configured backend key and normalizes provider data.
import os
from agents.threat_intel import VirusTotalProvider
os.environ['VIRUSTOTAL_API_KEY'] = 'test-key-never-return-this'
calls=[]
def fake_http(url, headers, timeout):
    calls.append((url, headers, timeout))
    return 200, {'data': {'attributes': {'reputation': 4, 'last_analysis_stats': {'malicious': 2, 'harmless': 8}}}}, {}
vt=VirusTotalProvider(); result=vt.lookup('8.8.8.8',fake_http)
assert result['status']=='ok' and result['reputation']==4 and result['last_analysis_stats']['malicious']==2
assert calls and calls[0][1]['x-apikey']=='test-key-never-return-this'
assert 'test-key-never-return-this' not in repr(result)
del os.environ['VIRUSTOTAL_API_KEY']
print('VirusTotal adapter mock test passed')
