#!/usr/bin/env python3
"""Enable and configure Cortex analyzers for an organization.

This helper uses the Cortex HTTP API. It performs a dry-run by default and
only makes changes when run with `--apply`.

It expects an API key in environment variable `CORTEX_API_KEY` and optional
analyzer-specific keys in `VIRUSTOTAL_KEY`, `ABUSEIPDB_KEY`, `MISP_URL`, `MISP_KEY`.
"""
import argparse
import json
import os
import sys
import time
from copy import deepcopy

try:
    import requests
except Exception:
    print("requests module is required. Install with pip3 install requests", file=sys.stderr)
    sys.exit(2)


def get_xsrf(session, base):
    url = base.rstrip('/') + '/api/user/current'
    r = session.get(url, timeout=10)
    # even on 401 we may get a Set-Cookie header
    token = None
    if 'CORTEX-XSRF-TOKEN' in session.cookies:
        token = session.cookies.get('CORTEX-XSRF-TOKEN')
    else:
        # fallback: parse Set-Cookie header
        sc = r.headers.get('Set-Cookie', '')
        for part in sc.split(','):
            if 'CORTEX-XSRF-TOKEN=' in part:
                token = part.split('CORTEX-XSRF-TOKEN=')[-1].split(';')[0].strip()
                break
    return token


def get_json(session, base, path):
    url = base.rstrip('/') + path
    r = session.get(url, timeout=20)
    if r.status_code in (200, 201):
        try:
            return r.json(), r.status_code
        except Exception:
            return None, r.status_code
    return None, r.status_code


def post(session, base, path, data=None):
    url = base.rstrip('/') + path
    r = session.post(url, json=data, timeout=20)
    try:
        return r.json(), r.status_code
    except Exception:
        return r.text, r.status_code


def delete(session, base, path):
    url = base.rstrip('/') + path
    r = session.delete(url, timeout=20)
    try:
        return r.json(), r.status_code
    except Exception:
        return r.text, r.status_code


def mask_secrets(obj):
    """Return a deep-copied object with likely secret values masked."""
    secret_keys = {
        'key', 'api_key', 'apikey', 'token', 'password', 'secret',
        'VIRUSTOTAL_API_KEY', 'ABUSEIPDB_API_KEY', 'MISP_API_KEY',
    }

    def _mask_value(value):
        if not value:
            return value
        if isinstance(value, str):
            if len(value) <= 8:
                return '***'
            return value[:2] + '***' + value[-2:]
        if isinstance(value, list):
            return [_mask_value(v) for v in value]
        return '***'

    def _walk(node):
        if isinstance(node, dict):
            for k in list(node.keys()):
                if str(k).lower() in secret_keys or k in secret_keys:
                    node[k] = _mask_value(node[k])
                else:
                    node[k] = _walk(node[k])
            return node
        if isinstance(node, list):
            return [_walk(x) for x in node]
        return node

    return _walk(deepcopy(obj))


def find_by_name(items, name):
    for it in items:
        if isinstance(it, dict) and (it.get('name') == name or it.get('id') == name or it.get('_id') == name):
            return it
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cortex-url', required=True)
    parser.add_argument('--apply', action='store_true', help='Apply changes (default is dry-run)')
    parser.add_argument('--force', action='store_true', help='Reconfigure analyzers even if already present (delete + recreate)')
    args = parser.parse_args()

    base = args.cortex_url
    api_key = os.environ.get('CORTEX_API_KEY')
    if not api_key:
        print('CORTEX_API_KEY not set', file=sys.stderr)
        sys.exit(3)

    # analyzer keys from environment
    vt = os.environ.get('VIRUSTOTAL_API_KEY') or os.environ.get('VIRUSTOTAL_KEY')
    abuse = os.environ.get('ABUSEIPDB_API_KEY') or os.environ.get('ABUSEIPDB_KEY')
    misp_url = os.environ.get('MISP_URL')
    misp_key = os.environ.get('MISP_API_KEY') or os.environ.get('MISP_KEY')
    misp_cert_check_raw = os.environ.get('MISP_CERT_CHECK', 'true')
    misp_cert_check = str(misp_cert_check_raw).strip().lower() in ('1', 'true', 'yes', 'y', 'on')

    session = requests.Session()
    session.headers.update({'Authorization': f'Bearer {api_key}'})

    print('Fetching XSRF token...')
    xsrf = get_xsrf(session, base)
    if xsrf:
        session.headers.update({'X-XSRF-TOKEN': xsrf})
        print('XSRF token obtained')
    else:
        print('No XSRF token obtained (requests may still work if server accepts Bearer auth)')

    # gather analyzer definitions (available workers) and active analyzers
    print('Listing analyzer definitions...')
    defs_json, dstatus = get_json(session, base, '/api/analyzerdefinition?range=0-5000')
    if defs_json is None:
        print(f'/api/analyzerdefinition returned {dstatus}; trying scan and retry')
        _, _ = post(session, base, '/api/analyzerdefinition/scan')
        time.sleep(2)
        defs_json, dstatus = get_json(session, base, '/api/analyzerdefinition?range=0-5000')
    if defs_json is None:
        print('Failed to list analyzer definitions; aborting')
        print('definitions_status=', dstatus)
        sys.exit(4)

    print('Listing analyzers...')
    analyzers_json, astatus = get_json(session, base, '/api/analyzer?range=0-1000')
    if analyzers_json is None:
        print(f'/api/analyzer returned {astatus}; trying /api/analyzer')
        analyzers_json, astatus = get_json(session, base, '/api/analyzer')
    if analyzers_json is None:
        print('Failed to list analyzers; aborting')
        print('analyzers_status=', astatus)
        sys.exit(4)

    # Build indexes
    definitions = defs_json if isinstance(defs_json, list) else defs_json.get('items', defs_json)
    analyzers = analyzers_json if isinstance(analyzers_json, list) else analyzers_json.get('items', analyzers_json)

    # mapping examples to enable
    wanted = [
        {
            'definition_name': 'VirusTotal_GetReport',
            'name': 'VirusTotal_GetReport',
            'config': {'key': vt},
        },
        {
            'definition_name': 'AbuseIPDB',
            'name': 'AbuseIPDB',
            'config': {'key': abuse},
        },
        {
            'definition_name': 'MISP',
            'name': 'MISP',
            # MISP analyzer expects url/key as multi values.
            'config': {
                'url': [misp_url] if misp_url else [],
                'key': [misp_key] if misp_key else [],
                'cert_check': misp_cert_check,
            },
        },
    ]

    results = []
    for w in wanted:
        definition_name = w['definition_name']
        name = w['name']
        cfg = w['config']
        print('\nProcessing analyzer:', name)

        found = find_by_name(analyzers, name) if analyzers else None

        # find definition ID (workerDefinitionId)
        definition = find_by_name(definitions, definition_name) if definitions else None
        if not definition:
            print('Could not find analyzer definition for', definition_name)
            results.append({'name': name, 'status': 'definition-not-found'})
            continue

        def_id = definition.get('id') or definition.get('_id') or definition_name
        payload = {'name': name, 'configuration': cfg}
        endpoint = f'/api/organization/analyzer/{def_id}'
        if found and args.force and args.apply:
            an_id = found.get('_id') or found.get('id') or found.get('_source', {}).get('id')
            if an_id:
                # Try deleting via the likely endpoints (org analyzer first, then analyzer).
                for del_path in (f'/api/organization/analyzer/{an_id}', f'/api/analyzer/{an_id}'):
                    print('Attempting DELETE', del_path, 'for', name)
                    dresp, dst = delete(session, base, del_path)
                    if dst in (200, 202, 204):
                        print('Delete succeeded for', name)
                        break
                else:
                    print('WARNING: could not delete existing analyzer; proceeding with create attempt')

        print('Will POST to', endpoint, 'payload:', json.dumps(mask_secrets(payload), ensure_ascii=False))
        if args.apply:
            resp, st = post(session, base, endpoint, payload)
            print('Create response status', st, 'body:', mask_secrets(resp) if isinstance(resp, (dict, list)) else resp)
            if st in (200, 201):
                results.append({'name': name, 'definitionId': def_id, 'status': 'created'})
            else:
                results.append({'name': name, 'definitionId': def_id, 'status': f'failed-{st}'})
        else:
            print('Dry-run: not creating')
            results.append({'name': name, 'definitionId': def_id, 'status': 'would-create'})

    print('\nSummary:')
    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
