"""Ponta Manager 1.5.0. Local single-host worker, invoked only by the authenticated aaPanel adapter."""
import sys, os, re, json, time, signal, hashlib, io, contextlib, socket, shutil, secrets, subprocess
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parent))
import ponta_console as c
import updater as updates
from ponta_console import require, Error, run, read, put, say, pm_settings, pm_audit, pm_policy, sections
HOME=c.PM_HOME
RUNTIME=Path('/run/pontamanager')
SNAPS=Path('/var/backups/pontamanager')
DAEMON=Path('/etc/docker/daemon.json')
BIN=Path(c.__file__).resolve()
JOBS=tuple(c.JOBS)
RELEASE_TASKS=('install_release','revert_release')
MUTATIONS=RELEASE_TASKS+('remove_cli','cleanup','settings','test','logrotate','timer','ipsum','restore_ipsum','cloudflare','firewall','forward','netbird','zone','backup','restore','deps','nft_install','netcheck')
READ=('overview','docker','firewall','ipsum','cloudflare','netbird','schedule','logs','settings','backup','health')
TOKEN_PATTERN='[0-9a-f]{32}'
TIMER_SUFFIX='.timer'
EVENTS_FILE='events.json'
CLI_INCOMPLETE='CLI installation incomplete'
SERVICE_SUFFIX='.service'
TICKET_SUFFIX='.ticket'
def digest(b):
    return hashlib.sha256(b).hexdigest()

def token(s):
    require(isinstance(s,str) and re.fullmatch(TOKEN_PATTERN,s),'Invalid ID')
    return s

def load(p,default=None):
    return json.loads(read(p)) if p.exists() else default

def save(path,obj):
    put(path,json.dumps(obj,ensure_ascii=False),0o600)

def capture(fn,*args):
    out=io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            fn(*args)
    except Exception as exc:
        out.write('⚠ '+str(exc))
    return c.safe(out.getvalue())[-50000:]

def maybe(fn,default='—'):
    try:
        return fn()
    except Exception:
        return default

def tail(path,length=28000):
    if not path.is_file() or path.is_symlink():return ''
    with path.open('rb') as f:
        f.seek(max(0,path.stat().st_size-length))
        return c.safe(f.read(length).decode('utf8','replace'))

def attached():
    return (c.APP.is_file() and not c.APP.is_symlink() and c.APP.stat().st_uid==0
            and not c.APP.stat().st_mode&0o022 and os.access(c.APP,os.X_OK)
            and BIN.read_bytes()==c.APP.read_bytes())

def calendar_rows():
    result=[]
    for i,(label,color,state,last,nxt) in enumerate(c.schedule_rows()):
        ident=(*JOBS,'restore')[i]
        result.append({'key': ident, 'label': label, 'state': state, 'last': last, 'next': nxt, 'cal': maybe(lambda ident=ident:c.calendar(ident)) if ident in JOBS else '5 min', 'installed': ident in JOBS and (c.UNIT/(c.JOBS[ident]+TIMER_SUFFIX)).exists()})
    return result

def summary():
    return {'releases': updates.status(), 'attached': attached(), 'rows': calendar_rows(), 'events': load(HOME/EVENTS_FILE,[])[:7]}

def scope_state():
    return {'host': c.host_saved(), 'forward': c.saved()}

def schedule_snapshot():
    return {t:{'calendar': c.calendar(t), 'enabled': c.enabled(v+TIMER_SUFFIX), 'active': c.active(v+TIMER_SUFFIX)}
            for t,v in c.JOBS.items() if (c.UNIT/(v+TIMER_SUFFIX)).exists() and c.managed(c.UNIT/(v+TIMER_SUFFIX))}

def backup():
    snap={'schema': 1, 'time': int(time.time()), 'settings': pm_settings(), 'schedules': schedule_snapshot(), **scope_state()}
    key=secrets.token_hex(16)
    save(SNAPS/(key+'.json'),snap)
    say('Backup',key)

def daemon_profile():
    c.regular(DAEMON)
    data=load(DAEMON,{})
    require(isinstance(data,dict),'Invalid daemon.json')
    return data

def forward_status():
    try:
        chains,rules=c.inventory()
    except (Error,ValueError,KeyError,TypeError,OSError) as exc:
        return {'chains': [], 'forwardRows': [], 'forwardError': str(exc) or 'nftables', 'detail': str(exc)}
    keys=[k for k,v in chains.items() if c.allowed(k) and v in ('accept','drop')]
    rows=[{'key': k, 'policy': v, 'editable': k in keys} for k,v in chains.items()]
    detail='\n'.join(capture(c.explain_order,rules.get(k,[]))+run('nft','-a','list','chain',*k.split(),check=False) for k in keys)
    return {'chains': keys, 'forwardRows': rows, 'forwardError': '', 'detail': detail}

def _get_page_overview():
    return summary()

def _get_page_docker():
    profile=maybe(daemon_profile,{})
    return {'df': maybe(c.pm_df,[]), 'settings': pm_settings(), 'status': c.docker_state()[1], 'history': [x for x in load(HOME/EVENTS_FILE,[]) if x['event']=='docker.space'][:24], 'driver': profile.get('log-driver','default'), 'rotation': {k:v for k,v in profile.get('log-opts',{}).items() if k in ['max-file','max-size']}, 'report': capture(c.published_report)}

def _get_page_firewall():
    return {**scope_state(), 'report': capture(c.host_report), **forward_status(), 'devices': maybe(lambda:[name for _,name in socket.if_nameindex() if name!='lo'],[]), 'wan': maybe(lambda:json.loads(run('ip','-j','-4','route','show','default'))[0]['dev'],'')}

def _get_page_ipsum(d):
    raw=read(c.CACHE)
    query=d.get('query','').strip()
    require(len(query)<64,'Query too long')
    hits=[v for v in raw.splitlines() if query and query in v][:100]
    return {'level': pm_settings()['ipsum_level'], 'cachedLevel': c.cache_level(raw), 'attached': attached(), 'count': len(raw.splitlines()), 'live': c.live(), 'updated': int(c.CACHE.stat().st_mtime) if raw else 0, 'matches': hits, 'report': run('nft','list','chain','inet','ipsum','input',check=False), 'logs': run('journalctl','-k','-g','IPSUM DROP:','-n','60','--no-pager',check=False)}

def _get_page_cloudflare():
    txt=tail(c.REAL)
    return {'path': str(c.REAL), 'config': txt, 'count': txt.count('set_real_ip_from'), 'check': capture(lambda:say(c.prerequisite('cloudflare'))), 'updated': int(c.REAL.stat().st_mtime) if txt else 0}

def _get_page_netbird():
    nets=maybe(c.nb_networks,{})
    return {'connection': maybe(lambda:c.nb_status()[0].get('Management','').split()[0],''), 'report': capture(c.nb_report), 'nodes': [{'id': k, 'on': set(v)<=c.nb_selected(nets)} for k,v in c.nb_exits(nets).items()], 'networks': maybe(lambda:c.nb('networks','list')), 'installed': bool(shutil.which('netbird',path=c.ENV['PATH']))}

def _get_page_schedule():
    return {'rows': calendar_rows(), 'clock': time.strftime('%Y-%m-%d %H:%M %Z'), 'attached': attached(), 'settings': pm_settings()}

def _get_page_logs(d):
    key=d.get('key','docker')
    require(key in JOBS,'Invalid log')
    return {'log': tail(c.LOG[key]), 'events': load(HOME/EVENTS_FILE,[])}

def _get_page_backup():
    snaps=sorted(SNAPS.glob('*.json'),key=lambda f:f.stat().st_mtime,reverse=True)
    return [{'id': f.stem, 'ts': int(f.stat().st_mtime), 'size': f.stat().st_size} for f in snaps if re.fullmatch(TOKEN_PATTERN,f.stem)]

def _get_page_health():
    return {'report': capture(c.status, 'all', True)}

def get_page(d):
    tab=d['tab']
    require(tab in READ,'Invalid page')
    handlers={
        'overview': lambda: _get_page_overview(),
        'docker': lambda: _get_page_docker(),
        'firewall': lambda: _get_page_firewall(),
        'ipsum': lambda: _get_page_ipsum(d),
        'cloudflare': lambda: _get_page_cloudflare(),
        'netbird': lambda: _get_page_netbird(),
        'schedule': lambda: _get_page_schedule(),
        'logs': lambda: _get_page_logs(d),
        'backup': lambda: _get_page_backup(),
        'health': lambda: _get_page_health(),
    }
    if tab in handlers:
        return handlers[tab]()
    return {'releases': updates.status(), 'settings': pm_settings(), 'attached': attached(), 'cli': maybe(lambda:run(c.APP,'--version')) if attached() else '—', 'zone': maybe(c.system_zone), 'mail': Path('/usr/sbin/sendmail').is_file()}

def _firewall_ports(part,d,action):
    proto=d['proto']
    require(proto in ('tcp','udp','both'),'Invalid protocol')
    value=c.host_sources(d['sources']) if action=='restrict' else action
    protocols=['tcp','udp'] if proto=='both' else [proto]
    for port in c.host_ports(d['ports']):
        for protocol in protocols:
            key=protocol+'/'+str(port)
            if action=='delete':
                part['ports'].pop(key,None)
            else:
                part['ports'][key]=value

def _firewall_interfaces(part,prev,d,action):
    if not prev or action=='interfaces':
        part['wan']=c.iface_names(d['wan'])
        require(set(part['wan'])<={v for _,v in socket.if_nameindex()},'Invalid WAN')
        part['bridges']=c.iface_names(d['bridges'],True)
    if not prev or action=='proxy':
        part['proxy_group']=c.proxy_probe()

def _firewall_part(prev,idx,d,action):
    if action=='remove':
        return None
    if not prev and action=='delete':
        return prev
    policy='drop' if idx else 'accept'
    part={**prev, 'ports': dict(prev['ports'])} if prev else {'ports': {}, 'policy': policy}
    if idx:
        _firewall_interfaces(part,prev,d,action)
    if action=='policy':
        part['policy']=d['policy']
    elif action=='unproxy':
        part.pop('proxy_group',None)
    elif action not in ('interfaces','proxy'):
        _firewall_ports(part,d,action)
    return part

def fw_config(d):
    scope=d['scope']
    require(scope in ('vps','docker','both'),'Invalid scope')
    old=c.host_saved()
    parts=list(sections(old))
    action=d['mode']
    require(action in ('remove','accept','drop','restrict','delete','interfaces','proxy','unproxy','policy'),'Invalid rule')
    if action in ('interfaces','proxy','unproxy'):
        require(scope=='docker' and parts[1],'Select an existing Docker scope')
    for idx in ([0,1] if scope=='both' else [int(scope=='docker')]):
        parts[idx]=_firewall_part(parts[idx],idx,d,action)
    return {'vps':parts[0],'docker':parts[1]} if parts[1] else parts[0]

def validate_forward(cfg):
    require(isinstance(cfg,dict) and set(cfg)<={'mode','wan','chain','policy_open','placement'},'Invalid forward')
    require(cfg.get('mode') in ('open','docker','off'),'Invalid FORWARD mode')
    require(isinstance(cfg.get('chain'),str) and c.allowed(cfg['chain']),'FORWARD unavailable')
    c.validate_fw(cfg)
    if cfg['mode']=='docker':
        require(cfg['wan'] in {v for _,v in socket.if_nameindex()},'Invalid interface')
        c.iface_names(cfg['wan'])
    return cfg

def restore_data(d):
    snap=load(SNAPS/(token(d['id'])+'.json'))
    require(snap and snap['schema']==1,'Backup missing')
    section=d['section']
    require(section in ('host','forward','settings','schedules'),'Invalid section')
    return snap[section]

def fw_plan(cfg):
    old=c.host_saved()
    require(cfg!=old,'No changes')
    if cfg is not None:c.host_validate(cfg)
    if sections(old)[0]!=sections(cfg)[0]:c.host_ssh_guard(sections(cfg)[0])
    batch=c.host_batch(cfg,c.host_live())
    if batch:c.nft(batch,True)
    port=maybe(lambda:int(read(Path('/www/server/panel/data/port.pl'))),None)
    vps=sections(cfg)[0]
    access=vps['ports'].get('tcp/'+str(port),vps['policy']) if vps and port else None
    report={'panelTCP':port,'panelRule':access}
    if access=='drop':
        report['warning']='Direct aaPanel access will be blocked. Kiểm tra đường truy cập aaPanel dự phòng.'
    return {'old': old, 'cfg': cfg, 'preview': batch, **report}

def forward_plan(cfg):
    cfg=validate_forward(dict(cfg))
    if cfg['mode']=='open':cfg['policy_open']=True
    if cfg['mode']=='docker':cfg['placement']='before-deny'
    previous=c.saved()
    require(not previous or previous['chain']==cfg['chain'],'FORWARD saved chain mismatch')
    require(cfg['mode']!='off' or previous,'No saved forward')
    snapshot=c.inventory()
    require(cfg['chain'] in snapshot[0],'FORWARD unavailable')
    batch=c.plan(cfg,snapshot)
    if batch:c.nft(batch,True)
    return {'cfg': cfg, 'old': c.saved(), 'preview': batch}

def removal_plan():
    require(attached(),CLI_INCOMPLETE)
    check_pending()
    for path in (c.FW,c.FWUNIT,c.FWHOOK,c.HOST_CFG,c.HOST_UNIT,c.HOST_HOOK,c.PROXY_HOOK):
        require(not path.exists() and not path.is_symlink(),'CLI required by firewall: '+str(path))
    schedules={}
    for key,base in c.JOBS.items():
        timer=c.UNIT/(base+TIMER_SUFFIX)
        if not timer.exists():continue
        c.check_units(c.unit_paths(key))
        require(c.EXEC+' _scheduled '+key in read(c.UNIT/(base+SERVICE_SUFFIX)),'Unmanaged scheduler: '+key)
        schedules[key]=c.calendar(key)
    require('ipsum' in schedules or not any(p.exists() for p in
        (c.HOOK,c.UNIT/(c.REST+TIMER_SUFFIX),c.UNIT/(c.REST+SERVICE_SUFFIX))),'Check IPsum restore units first')
    return {'cli': str(c.APP), 'version': c.VERSION, 'schedules': schedules}

def _plan_remove_cli():
    return removal_plan()

def _plan_cleanup(d):
    types=d['types']
    days=d['days']
    candidates=pm_policy(types,days,pm_settings()['protect'])
    require(len(candidates)<=2000,'Too many objects. Increase retention or narrow selection.')
    return {'types': types, 'days': days, 'deep': d.get('deep') is True, 'candidates': candidates}

def _plan_settings(d):
    return pm_settings({**d['settings'], 'ipsum_level': pm_settings()['ipsum_level']})

def _plan_ipsum(d):
    old=pm_settings()['ipsum_level']
    level=d.get('level',old)
    pm_settings({'ipsum_level':level})
    if old!=level and c.APP.exists():require(attached(),CLI_INCOMPLETE)
    return {'level': level, 'previous': old}

def _plan_test():
    require(pm_settings()['email'] and Path('/usr/sbin/sendmail').is_file(),'Configure email and sendmail first')
    return {'to': pm_settings()['email']}

def _plan_logrotate(d):
    mb,count=d['mb'],d['count']
    require(type(mb)is int and type(count)is int and 1<=mb<=4096 and 1<=count<=100,'Invalid size/count')
    cfg=daemon_profile()
    require(cfg.get('log-driver','json-file') in ('json-file','local'),'Unsupported logging driver')
    return {'mb': mb, 'count': count, 'original': digest(DAEMON.read_bytes()) if DAEMON.exists() else None}

def _plan_timer(d):
    action,t=d['mode'],d['key']
    require(t in JOBS and action in ('install','enable','disable','uninstall','schedule'),'Invalid timer')
    cal=d['cal'] if action=='schedule' else c.calendar(t)
    c.validate_calendar(cal)
    return {'action': action, 'key': t, 'calendar': cal}

def _plan_firewall(d):
    return fw_plan(fw_config(d))

def _plan_forward(d):
    cfg={'mode': d['mode'], 'chain': d['chain']}
    if cfg['mode']=='docker':cfg['wan']=d['wan']
    return forward_plan(cfg)

def _plan_netbird(d):
    mode=d['mode']
    require(mode in ('up','down','install','exit','off'),'Invalid NetBird action')
    if mode in ('off','exit'):
        rows=c.nb_networks()
        wanted=c.nb_exits(rows).get(d.get('target')) if mode=='exit' else []
        require(wanted is not None,'Unknown exit node')
        return {'mode': mode, 'target': wanted, 'current': sorted(c.nb_selected(rows)), 'private': sorted(c.nb_selected(rows,False))}
    return {'mode': mode}

def _plan_restore(d):
    section=d['section']
    data=restore_data(d)
    if section=='host':return fw_plan(data)
    if section=='forward':
        if not data:
            require(c.saved(),'No saved forward')
            data={'mode': 'off', 'chain': c.saved()['chain']}
        return forward_plan(data)
    if section=='settings':return pm_settings(data)
    for k,v in data.items():
        require(k in JOBS and (c.UNIT/(c.JOBS[k]+TIMER_SUFFIX)).is_file(),'Install timer first: '+k)
        c.validate_calendar(v['calendar'])
    require(data,'No timers in snapshot')
    return data

def _plan_netcheck(d):
    target=d.get('target','').strip()
    require(not target or re.fullmatch(r'[\w][\w.-]{0,200}',target),'Invalid container')
    return {'target': target or None}

def plan(d):
    op=d['task']
    require(op in MUTATIONS,'Unsupported operation')
    if op in ('firewall','forward','timer','restore'):
        require(attached(),CLI_INCOMPLETE)
    if op in RELEASE_TASKS:return updates.plan(d)
    handlers={
        'remove_cli': lambda: _plan_remove_cli(),
        'cleanup': lambda: _plan_cleanup(d),
        'settings': lambda: _plan_settings(d),
        'ipsum': lambda: _plan_ipsum(d),
        'test': lambda: _plan_test(),
        'logrotate': lambda: _plan_logrotate(d),
        'timer': lambda: _plan_timer(d),
        'firewall': lambda: _plan_firewall(d),
        'forward': lambda: _plan_forward(d),
        'netbird': lambda: _plan_netbird(d),
        'restore': lambda: _plan_restore(d),
        'netcheck': lambda: _plan_netcheck(d),
    }
    if op in handlers:
        return handlers[op]()
    return {'operation': op}

def write_daemon(plan):
    with c.lock('pontamanager-rotation'):
        cfg=daemon_profile()
        prev=DAEMON.read_bytes() if DAEMON.exists() else None
        require((digest(prev) if prev else None)==plan['original'],'daemon.json changed')
        cfg.setdefault('log-opts',{}).update({'max-size':str(plan['mb'])+'m','max-file':str(plan['count'])})
        cfg.setdefault('log-driver','json-file')
        path=HOME/'daemon.check.json'
        save(path,cfg)
        try:
            run('dockerd','--validate','--config-file',path)
            if prev is not None:put(SNAPS/('daemon-'+secrets.token_hex(8)+'.bak'),prev,0o600)
            save(DAEMON,cfg)
        finally:path.unlink(missing_ok=True)
    say('daemon.json saved. Restart Docker separately, then recreate containers to apply.')

def _apply_remove_cli(p):
    require(removal_plan()==p,'State changed. Preview again.')
    backup()
    if p['schedules']:c.configure('uninstall','all')
    with c.lock('ponta-maintenance-manager'):
        require(not removal_plan()['schedules'],'Check remaining timers')
        with c.transaction([c.APP]):c.put(c.APP,None)

def _apply_cleanup(p, chosen):
    require(isinstance(chosen,list) and len(chosen)==len(set(chosen)) and all(type(i)is int and 0<=i<len(p['candidates']) for i in chosen),'Invalid selection')
    require(chosen or 'builder' in p['types'],'Select at least one object')
    c.pm_clean(p['types'],p['days'],[p['candidates'][i] for i in chosen],p['deep'])

def _apply_settings(p):
    save(c.PM_PREF, p)

def _apply_test():
    return None

def _apply_logrotate(p):
    write_daemon(p)

def _apply_ipsum(p):
    c.job('ipsum',level=p['level'])
    if p['level']!=p['previous']:save(c.PM_PREF,pm_settings({**pm_settings(),'ipsum_level':p['level']}))

def _apply_restore_ipsum():
    c.job('ipsum', 'restore')

def _apply_cloudflare():
    c.job('cloudflare')

def _apply_netcheck(p):
    c.netcheck(p['target'])

def _apply_timer(p):
    c.configure(p['action'], p['key'], p['calendar'])

def _apply_zone():
    c.set_vietnam_zone()

def _apply_deps():
    c.execute('deps', yes=True)

def _apply_nft_install():
    subprocess.run(['apt-get','update'],check=True,env=c.ENV)
    subprocess.run(['apt-get','install','--no-remove','-y','nftables','iproute2'],check=True,env=c.ENV)

def _apply_netbird(p):
    if p['mode'] in ('exit','off'):c.nb_trial(c.nb_networks(),p['target'])
    else:c.nb_action(p['mode'])

def _apply_firewall(p):
    c.host_trial(p['old'], p['cfg'])

def _apply_forward(p):
    c.trial(p['cfg'])

def _apply_backup():
    backup()

def _apply_restore(d, p):
    backup()
    if d['section']=='host':c.host_trial(p['old'],p['cfg'])
    elif d['section']=='forward':c.trial(p['cfg'])
    elif d['section']=='settings':save(c.PM_PREF,p)
    else:
        _restore_schedules(p)

def _restore_schedules(schedules):
    for key, state in schedules.items():
        c.configure('schedule',key,state['calendar'])
        c.configure('enable' if state['enabled'] else 'disable',key)
        if state['active']!=state['enabled']:
            run(*c.SYS,'start' if state['active'] else 'stop',c.JOBS[key]+TIMER_SUFFIX)

def apply(d,p,chosen):
    op=d['task']
    if op in RELEASE_TASKS:return updates.apply(d,p)
    handlers={
        'remove_cli': lambda: _apply_remove_cli(p),
        'cleanup': lambda: _apply_cleanup(p, chosen),
        'settings': lambda: _apply_settings(p),
        'test': lambda: _apply_test(),
        'logrotate': lambda: _apply_logrotate(p),
        'ipsum': lambda: _apply_ipsum(p),
        'restore_ipsum': lambda: _apply_restore_ipsum(),
        'cloudflare': lambda: _apply_cloudflare(),
        'netcheck': lambda: _apply_netcheck(p),
        'timer': lambda: _apply_timer(p),
        'zone': lambda: _apply_zone(),
        'deps': lambda: _apply_deps(),
        'nft_install': lambda: _apply_nft_install(),
        'netbird': lambda: _apply_netbird(p),
        'firewall': lambda: _apply_firewall(p),
        'forward': lambda: _apply_forward(p),
        'backup': lambda: _apply_backup(),
        'restore': lambda: _apply_restore(d, p),
    }
    if isinstance(op,str) and op in handlers:
        return handlers[op]()

def check_pending():
    require(not any(x.exists() for x in [c.HOST_PENDING,c.TRIAL,c.NB_PENDING]),'Finish the existing network trial first')

def _trial_decision(prompt, folder, progress, nb_end, undone):
    require('LUU' in prompt,'Unsupported input request')
    trial=next((x for x in (c.HOST_PENDING,c.TRIAL,c.NB_PENDING) if x.exists()),None)
    require(trial,'Trial ended')
    state=load(trial)
    end=state.get('deadline',nb_end[0])-2
    progress('trial',until=time.time()+max(0,end-time.monotonic()))
    while time.monotonic()<end and trial.exists():
        choice=read(folder/'choice')
        if choice=='keep':
            progress('saving')
            return 'LUU'
        if choice=='undo':break
        time.sleep(.4)
    progress('undo')
    undone[0]=True
    return ''

def _worker_error(op, exc, progress):
    say('✕',exc)
    pm_audit(op,False,str(exc) if op!='netbird' else 'NetBird error')
    progress('error')

def worker(key):
    folder=RUNTIME/token(key)
    status=folder/'state'
    def progress(phase,**data):
        save(status,{'id': key, 'task': op, 'phase': phase, 'updated': time.time(), **data})
    def decision(prompt):
        return _trial_decision(prompt,folder,progress,nb_end,undone)
    nb_end=[0]
    undone=[False]
    def arm(state):
        nb_end[0]=time.monotonic()+120
        return real_arm(state)
    real_arm=c.nb_arm
    c.nb_arm=arm
    c.confirm=lambda message,*a,**kw:say(message)
    c.input=decision
    c.root()
    signal.signal(signal.SIGTERM,c.interrupted)
    data=load(folder/'request')
    d=data['request']
    op=d['task']
    with (folder/'output').open('w') as stream:
        os.dup2(stream.fileno(),1)
        os.dup2(stream.fileno(),2)
        try:
            with c.lock('pontamanager-change'):
                progress('running')
                check_pending()
                if op!='cleanup':
                    require(plan(d)==data['plan'],'State changed. Preview again.')
                say('▶',op)
                apply(d,data['plan'],data.get('chosen',[]))
                pm_audit(op,True,'Rollback' if undone[0] else 'OK')
                say('↶ Rollback' if undone[0] else '✓ OK')
                progress('rolledback' if undone[0] else 'done')
        except Exception as exc:
            _worker_error(op, exc, progress)
        except BaseException as exc:
            _worker_error(op, exc, progress)
            raise
        finally:
            (folder/'request').unlink(missing_ok=True)

def sweep():
    for f in RUNTIME.iterdir():
        try:age=time.time()-f.stat().st_mtime
        except FileNotFoundError:continue
        if re.fullmatch(TOKEN_PATTERN,f.name) and f.is_dir() and age>86400:
            shutil.rmtree(f)
        elif f.suffix==TICKET_SUFFIX and age>1800:f.unlink(missing_ok=True)

def owned_job(key,owner):
    folder=RUNTIME/token(key)
    require(read(folder/'owner')==owner,'Unknown job')
    return folder

def _dispatch_release_check():
    try:updates.refresh()
    except Exception:pass
    return updates.status()

def _dispatch_page(d):
    return get_page(d)

def _dispatch_prepare(d, owner):
    sweep()
    check_pending()
    data=d['params']
    preview=plan(data)
    key=secrets.token_hex(16)
    save(RUNTIME/(key+TICKET_SUFFIX),{'owner': owner, 'request': data, 'plan': preview, 'ts': time.time()})
    return {'key': key, 'plan': preview}

def _dispatch_start(d, owner):
    key=token(d['id'])
    with c.lock('pontamanager-ticket'):
        file=RUNTIME/(key+TICKET_SUFFIX)
        ticket=load(file)
        require(ticket and ticket['owner']==owner and 0<=time.time()-ticket['ts']<=600,'Preview expired')
        require(d.get('confirmed') is True,'Confirmation required')
        folder=RUNTIME/key
        folder.mkdir(mode=0o700)
        ticket['chosen']=d.get('chosen',[])
        save(folder/'request',ticket)
        put(folder/'owner',owner,0o600)
        save(folder/'state',{'phase': 'queued', 'task': ticket['request']['task'], 'id': key, 'updated': time.time()})
        file.unlink()
        run('systemd-run','--quiet','--collect','--unit=pontamanager-'+key,
            '--property=RuntimeMaxSec=3600','--property=UMask=0077',
            '--setenv=DEBIAN_FRONTEND=noninteractive','/usr/bin/python3','-I','-u',Path(__file__).resolve(),'worker',key)
        put(RUNTIME/(owner+'.latest'),key,0o600)
    return {'id': key}

def _dispatch_poll(d, owner):
    key=d.get('id') or read(RUNTIME/(owner+'.latest'))
    if not key or not (RUNTIME/token(key)).is_dir():return {}
    folder=owned_job(key,owner)
    state=load(folder/'state')
    state['remaining']=max(0,int(state.get('until',0)-time.time()))
    state['log']=tail(folder/'output',18000)
    if state['phase'] in ('running','queued','trial','saving','undo') and time.time()-state['updated']>12:
        if not c.active('pontamanager-'+key+SERVICE_SUFFIX) and load(folder/'state')=={k:v for k,v in state.items() if k not in ('remaining','log')}:
            state['phase']='error'
            state['log']+='\nWorker stopped. Check systemd journal and active rules.'
    return state

def _dispatch_decision(d, owner):
    folder=owned_job(d['id'],owner)
    state=load(folder/'state')
    require(state['phase']=='trial' and state['until']>time.time(),'Trial ended')
    require(d['choice'] in ('keep','undo'),'Invalid decision')
    with c.lock('pontamanager-choice'):
        require(not (folder/'choice').exists(),'Decision already submitted')
        put(folder/'choice',d['choice'],0o600)
    return True

def dispatch(d):
    op=d['op']
    owner=digest(token(d['_owner'][:32]).encode()+d['_owner'][32:].encode())
    handlers={
        'release_check': lambda: _dispatch_release_check(),
        'page': lambda: _dispatch_page(d),
        'prepare': lambda: _dispatch_prepare(d, owner),
        'start': lambda: _dispatch_start(d, owner),
        'poll': lambda: _dispatch_poll(d, owner),
        'decision': lambda: _dispatch_decision(d, owner),
    }
    if isinstance(op,str) and op in handlers:
        return handlers[op]()
    raise Error('Unsupported operation')

def main():
    os.umask(0o077)
    c.root()
    for directory in (RUNTIME,HOME,SNAPS):
        directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        require(not directory.is_symlink() and directory.stat().st_uid==0 and not directory.stat().st_mode&0o077,'Unsafe directory')
    if sys.argv[1:]==['check-release']:
        updates.refresh()
        return
    if sys.argv[1:2]==['worker']:
        worker(sys.argv[2])
        return
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            value=dispatch(json.load(sys.stdin))
        response={'ok':True,'data':value,'notes':out.getvalue()[-2000:]}
    except Exception as exc:
        response={'ok':False,'error':str(exc)[:1500]}
    print(json.dumps(response,ensure_ascii=True))

if __name__=='__main__':main()
