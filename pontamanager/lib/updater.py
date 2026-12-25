"""Stable public GitHub releases. Verify checksum and GitHub asset digests."""
import contextlib, hashlib, io, json, os, re, stat, time, urllib.request, urllib.parse, zipfile
from pathlib import Path
import ponta_console as c
from ponta_console import require, run, put, read, regular, say

VERSION='1.5.0'
REPO='ngotuananh101/ponta-manager'
API='https://api.github.com/repos/'+REPO+'/releases/latest'
PANEL=Path('/www/server/panel/plugin/pontamanager')
LIB=Path('/usr/local/lib/pontamanager')
CACHE=c.PM_HOME/'release.json'
PREVIOUS=c.PM_HOME/'previous.zip'
INFO_JSON='info.json'
ARCHIVE_PREFIX='pontamanager/'
NAMES=(INFO_JSON,'index.html','icon.png','install.sh','README.md','pontamanager_main.py',
       'lib/manager.py','lib/ponta_console.py','lib/updater.py')
ASSETS=('pontamanager.zip','SHA256SUMS')
LIMIT=4*1024*1024
def version(s):
    require(isinstance(s,str) and re.fullmatch(r'(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})',s),'Invalid release version')
    return tuple(map(int,s.split('.')))

def sha(b):
    return hashlib.sha256(b).hexdigest()

def check_url(url):
    u=urllib.parse.urlsplit(url)
    require(u.scheme=='https' and u.netloc in ('api.github.com','github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'),'Unexpected release host')

class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        check_url(newurl)
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def download(url,cap):
    check_url(url)
    req=urllib.request.Request(url,headers={'User-Agent':'PontaManager/'+VERSION,'Accept':'application/vnd.github+json' if url==API else 'application/octet-stream'})
    with urllib.request.build_opener(Redirect()).open(req,timeout=15) as res:
        require(res.status==200,'GitHub download failed')
        data=res.read(cap+1)
    require(0<len(data)<=cap,'Unexpected release size')
    return data

def latest():
    data=json.loads(download(API,1024*1024))
    tag=data['tag_name']
    require(tag.startswith('v') and not data['draft'] and not data['prerelease'],'Not a stable release')
    version(tag[1:])
    assets={}
    for a in data['assets']:
        if a['name'] in ASSETS:
            require(a['state']=='uploaded' and a['name'] not in assets,'Invalid release asset')
            assets[a['name']]=[a['id'],a['size'],a.get('digest')]
    require(len(assets)==len(ASSETS),'Missing release assets')
    for _,length,digest in assets.values():
        require(type(length) is int and 0<length<=LIMIT and isinstance(digest,str) and
                re.fullmatch('sha256:[0-9a-f]{64}',digest),'Missing GitHub SHA-256 digest')
    return {'version': tag[1:], 'notes': (data.get('body') or '')[:6000], 'assets': assets}

def refresh():
    with c.lock('ponta-release-check'):
        record={'checked': int(time.time())}
        try:
            record.update(latest())
        except Exception as exc:
            record['error']=c.safe(exc)[:240]
            raise
        finally:
            put(CACHE,json.dumps(record),0o600)
    return record

def cached():
    try:return json.loads(read(CACHE) or '{}')
    except ValueError:return {}

def status():
    r=cached()
    previous=''
    if PREVIOUS.is_file():
        with contextlib.suppress(Exception):
            previous=json.loads(unpack(PREVIOUS.read_bytes())[INFO_JSON])['versions']
            if version(previous)>=version(VERSION):previous=''
    return {'current': VERSION, 'latest': r.get('version',''), 'error': r.get('error',''),
            'checked': r.get('checked'), 'notes': r.get('notes',''),
            'available': version(r.get('version','0.0.0'))>version(VERSION), 'previous': previous,
            'timer': c.active('pontamanager-check.timer')}

def plan(d):
    task=d['task']
    if task=='revert_release':
        regular(PREVIOUS)
        payload=PREVIOUS.read_bytes()
        prior=json.loads(unpack(payload)[INFO_JSON])['versions']
        require(version(prior)<version(VERSION),'No older release')
        return {'current': VERSION, 'target': prior, 'archive': sha(payload)}
    r=cached()
    require(version(r.get('version','0.0.0'))>version(VERSION),'No newer release')
    require(d.get('target')==r['version'],'State changed. Preview again.')
    return {'current': VERSION, 'target': r['version'], 'assets': r['assets']}

def verified(p):
    current=latest()
    require(current['version']==p['target'] and current['assets']==p['assets'],'State changed. Preview again.')
    base='https://github.com/'+REPO+'/releases/download/v'+p['target']+'/'
    checks=download(base+ASSETS[1],256)
    _,size,manifest_digest=current['assets'][ASSETS[1]]
    require(size==len(checks) and manifest_digest=='sha256:'+sha(checks) and
            re.fullmatch(rb'[0-9a-f]{64} {2}pontamanager\.zip\n',checks),'Invalid release manifest')
    blob=download(base+ASSETS[0],LIMIT)
    require(sha(blob)==checks[:64].decode(),'SHA-256 mismatch')
    _,length,digest=current['assets'][ASSETS[0]]
    require(length==len(blob) and digest=='sha256:'+sha(blob),'GitHub asset mismatch')
    return blob

def unpack(blob):
    require(len(blob)<=LIMIT,'Archive too large')
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        members=z.infolist()
        expected={ARCHIVE_PREFIX+k for k in NAMES}
        require(len(members)==len(expected) and set(z.namelist())==expected,'Unexpected archive layout')
        require(sum(x.file_size for x in members)<=LIMIT,'Unpacked archive too large')
        for x in members:
            require(stat.S_IFMT(x.external_attr>>16) in (0,stat.S_IFREG) and x.file_size>0,'Invalid archive member')
        return {n:z.read(ARCHIVE_PREFIX+n) for n in NAMES}

def validate(files,target):
    info=json.loads(files[INFO_JSON])
    require(info['name']=='pontamanager' and info['versions']==target,'Unexpected package version')
    for name in NAMES:
        if name.endswith('.py'):compile(files[name],name,'exec')
    require(("VERSION='"+target+"'").encode() in files['lib/updater.py'],'Updater version mismatch')
    require(('v'+target+' · LOCAL').encode() in files['index.html'],'UI version mismatch')

def snapshot():
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as z:
        for name in NAMES:z.writestr(ARCHIVE_PREFIX+name,(PANEL/name).read_bytes())
    blob=stream.getvalue()
    validate(unpack(blob),VERSION)
    return blob

def smoke(target):
    require(run('/usr/bin/python3','-I',c.APP,'--version').endswith('-pm'+target),'CLI health check failed')
    require(run('/usr/bin/python3','-I','-B','-c',
        'import runpy,sys;m=runpy.run_path(sys.argv[1]);print(m["updates"].VERSION if m["attached"]() else "failed")',
        LIB/'manager.py')==target,'Backend health check failed')

def deploy(blob,target,rollback=False):
    files=unpack(blob)
    validate(files,target)
    require((version(target)<version(VERSION)) if rollback else (version(target)>version(VERSION)),'Invalid upgrade direction')
    with contextlib.ExitStack() as stack:
        for name in ('ponta-maintenance-manager','ponta-console-fw',c.HOST_LOCK,c.NB_LOCK):
            stack.enter_context(c.lock(name))
        require(not any(x.exists() for x in (c.TRIAL,c.HOST_PENDING,c.NB_PENDING)),'Trial in progress')
        for directory in (PANEL,PANEL/'lib',LIB):
            st=directory.lstat()
            require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o022,'Unsafe plugin directory')
        dest={PANEL/name:(files[name],0o755 if name=='install.sh' else 0o644) for name in NAMES}
        for name in NAMES:
            if name.startswith('lib/'):
                dest[LIB/Path(name).name]=(files[name],0o600)
        dest[c.APP]=(files['lib/ponta_console.py'],0o755)
        for path in dest:regular(path)
        require((LIB/'ponta_console.py').read_bytes()==c.APP.read_bytes(),'CLI installation incomplete')
        for name in NAMES:
            if name.startswith('lib/'):
                require((LIB/Path(name).name).read_bytes()==(PANEL/name).read_bytes(),'Local backend differs from panel')
        prior=snapshot()
        say('[2/3] Backup')
        with c.transaction([*dest,PREVIOUS]):
            if not rollback:put(PREVIOUS,prior,0o600)
            for path,(data,mode) in dest.items():put(path,data,mode)
            say('[3/3] Health check')
            smoke(target)
            if rollback:put(PREVIOUS,None)

def apply(d,p):
    rollback=d['task']=='revert_release'
    say('[1/3] Verification')
    if rollback:
        data=PREVIOUS.read_bytes()
        require(sha(data)==p['archive'],'Backup changed')
    else:data=verified(p)
    deploy(data,p['target'],rollback)
