"""Provider-backed threat intelligence. No keys or provider exceptions are returned to browsers."""
import hashlib, ipaddress, json, os, re, time
from urllib.parse import quote
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

TIMEOUT = 12

def validate_indicator(value):
    value = str(value or '').strip()
    if not value or len(value) > 2048:
        raise ValueError('Indicator is required and must be at most 2048 characters.')
    try:
        return 'ip', str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if re.fullmatch(r'[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}', value):
        return 'hash', value.lower()
    if value.startswith(('http://', 'https://')):
        from urllib.parse import urlsplit
        u = urlsplit(value)
        if not u.hostname or any(c.isspace() for c in value): raise ValueError('Invalid URL indicator.')
        return 'url', value
    host = value.rstrip('.').lower()
    if len(host) <= 253 and re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', host):
        return 'domain', host
    raise ValueError('Provide a valid IP address, domain, URL or MD5/SHA1/SHA256 hash.')

def _request(url, headers=None, method='GET', data=None):
    req = Request(url, headers=headers or {}, method=method, data=data)
    try:
        with urlopen(req, timeout=TIMEOUT) as r: return r.status, json.loads(r.read().decode('utf-8'))
    except HTTPError as e:
        if e.code == 429: return 429, {'message': 'Provider rate limit reached.'}
        return e.code, {'message': 'Provider returned an HTTP error.'}
    except (URLError, TimeoutError, ValueError): return 0, {'message': 'Provider unavailable or response could not be parsed.'}

def lookup(provider, kind, indicator):
    if provider == 'abuseipdb':
        key = os.getenv('ABUSEIPDB_API_KEY')
        if not key: return 'not_configured', {'message':'ABUSEIPDB_API_KEY is not configured.'}
        if kind != 'ip': return 'unsupported', {'message':'AbuseIPDB supports IP indicators only.'}
        code, d = _request('https://api.abuseipdb.com/api/v2/check?ipAddress='+quote(indicator)+'&maxAgeInDays=90', {'Key':key,'Accept':'application/json'})
        if code == 200:
            x=d.get('data',{}); return 'confirmed', {'abuse_confidence_score':x.get('abuseConfidenceScore'),'total_reports':x.get('totalReports'),'country_code':x.get('countryCode'),'isp':x.get('isp'),'last_reported_at':x.get('lastReportedAt')}
    elif provider == 'virustotal':
        key=os.getenv('VIRUSTOTAL_API_KEY')
        if not key: return 'not_configured', {'message':'VIRUSTOTAL_API_KEY is not configured.'}
        paths={'ip':f'ip_addresses/{indicator}','domain':f'domains/{indicator}','hash':f'files/{indicator}','url':f'urls/{__import__("base64").urlsafe_b64encode(indicator.encode()).decode().rstrip("=")}'}
        code,d=_request('https://www.virustotal.com/api/v3/'+paths[kind],{'x-apikey':key})
        if code==200:
            a=d.get('data',{}).get('attributes',{}); s=a.get('last_analysis_stats',{})
            return 'confirmed', {'reputation':a.get('reputation'),'last_analysis_stats':s,'last_analysis_date':a.get('last_analysis_date')}
    elif provider == 'otx':
        key=os.getenv('OTX_API_KEY')
        if not key: return 'not_configured', {'message':'OTX_API_KEY is not configured.'}
        sections={'ip':'IPv4','domain':'domain','hash':'file','url':'url'}
        code,d=_request(f'https://otx.alienvault.com/api/v1/indicators/{sections[kind]}/{quote(indicator,safe="")}/general',{'X-OTX-API-KEY':key})
        if code==200:
            return 'confirmed', {'pulse_info':d.get('pulse_info',{}),'reputation':d.get('reputation'),'indicator':indicator}
    else: return 'unsupported', {'message':'Unknown provider.'}
    return ('rate_limited' if code==429 else 'unavailable'), d
