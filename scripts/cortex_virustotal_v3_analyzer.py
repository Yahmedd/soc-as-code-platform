#!/usr/bin/env python3
# Minimal VirusTotal v3 analyzer for Cortex
import requests
import json
from cortexutils.analyzer import Analyzer

class VirusTotalSimpleAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.api_key = self.get_param('config.key', None, 'Missing VirusTotal API key')
        self.polling_interval = int(self.get_param('config.polling_interval', 60))
        self.base = 'https://www.virustotal.com/api/v3'

    def _get(self, path):
        headers = {'x-apikey': self.api_key, 'User-Agent': 'cortex/1.0'}
        url = self.base + path
        r = requests.get(url, headers=headers, timeout=30)
        r.raise_for_status()
        return r.json()

    def run(self):
        try:
            dt = self.data_type
            data = self.get_data()
            if dt == 'ip':
                path = '/ip_addresses/{}'.format(data)
            elif dt == 'domain':
                path = '/domains/{}'.format(data)
            elif dt in ('hash','file'):
                path = '/files/{}'.format(data)
            elif dt == 'url':
                path = '/urls/{}'.format(requests.utils.requote_uri(data))
            else:
                return self.notSupported()

            resp = self._get(path)
            # Wrap resp in expected structure
            result = {'values': [resp], 'query_type': 'vt_get'}
            self.report(result)
        except requests.HTTPError as e:
            self.unexpectedError('HTTP error: %s' % str(e))
        except Exception as e:
            self.unexpectedError(e)

    def summary(self, raw):
        taxonomies = []
        try:
            if not raw or 'values' not in raw or not raw['values']:
                return {'taxonomies': []}
            data = raw['values'][0].get('data', {})
            attrs = data.get('attributes', {})
            stats = attrs.get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            total = sum(stats.values()) if isinstance(stats, dict) else 0
            value = f"{malicious + suspicious}/{total}"
            if malicious > 0:
                level = 'malicious'
            elif suspicious > 0:
                level = 'suspicious'
            else:
                level = 'safe'
            taxonomies.append(self.build_taxonomy(level, 'VirusTotal', 'GetReport', value))
        except Exception:
            pass
        return {'taxonomies': taxonomies}

if __name__ == '__main__':
    a = VirusTotalSimpleAnalyzer()
    a.run()
