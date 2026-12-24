# coding: utf-8
"""aaPanel adapter. Do not import the server core into the panel interpreter."""
import json
import os
import secrets
import subprocess
from flask import request, session

class pontamanager_main:
    def rpc(self, args):
        # aaPanel supplies args; read only Flask's authenticated HTTP request.
        del args
        try:
            if request.method != 'POST' or request.headers.get('X-Requested-With') != 'XMLHttpRequest':
                raise ValueError('POST / XMLHttpRequest required')
            if request.headers.get('Sec-Fetch-Site') not in (None,'same-origin'):
                raise ValueError('Same-origin only')
            if not session.get('login'):
                raise ValueError('aaPanel administrator login required')
            token = session.setdefault('_ponta_csrf', secrets.token_hex(32))
            raw = request.form.get('payload', '')
            if not raw or len(raw) > 64000:
                raise ValueError('Invalid request size')
            data = json.loads(raw)
            if data.get('op') == 'hello':
                return {'ok': True, 'data': {'token': token, 'version': '1.5.0'}}
            if not secrets.compare_digest(str(data.pop('csrf','')), token):
                raise ValueError('Reload Ponta Manager to refresh session')
            if os.geteuid() != 0:
                raise ValueError('aaPanel requires root for local system administration')
            data['_owner'] = token
            proc = subprocess.run(['/usr/bin/python3','-I','/usr/local/lib/pontamanager/manager.py'],
                input=json.dumps(data).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                timeout=90,cwd='/',env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                                       'HOME':'/root','LC_ALL':'C.UTF-8','DEBIAN_FRONTEND':'noninteractive'})
            if proc.returncode:
                raise ValueError('Ponta backend unavailable. Check install.sh and Python 3.10+.')
            return json.loads(proc.stdout.decode())
        except Exception as exc:
            return {'ok': False,'error': str(exc)[:400]}
