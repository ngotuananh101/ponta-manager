import unittest as u
from unittest.mock import patch
from pathlib import Path
import tempfile,contextlib,os,json,time,subprocess,io
import ponta_console as p
class Tests(u.TestCase):
 def setUp(self):
    self.stack=contextlib.ExitStack()
    self.addCleanup(self.stack.close)
    self.dir=d=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
    self.out=self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
    self.stack.enter_context(patch.multiple(p,FW=d/'fw',UNIT=d,APP=d/'app',FWUNIT=d/'test.service',FWHOOK=d/'hook.conf',HOOK=d/'ipsum.conf',TRIAL=d/'state/trial',CACHE=d/'cache.txt',BACKUP=d/'bak',REAL=d/'cf.conf',NGINX='/bin/true'))
    self.k='inet filter forward'
    self.cfg=dict(chain=self.k,mode='docker',wan='eth0')
    self.open=dict(chain=self.k,mode='open')
    self.snapshot=({self.k:"drop"},{self.k:[{'handle':56,'comment':'wg0'},{'handle':74,'comment':p.TAG+'open'}]})
 def test_inventory(self):
    data={"nftables":[{"chain":{"name":"forward","hook":"forward","type":"filter","family":"inet","table":"filter","policy":"drop"}},{"rule":{"table":"filter","chain":"forward","family":"inet","comment":p.TAG+"open","handle":74}}]}
    with patch.object(p,'run',return_value=json.dumps(data)):
        self.assertEqual(p.plan(self.cfg),p.plan(self.cfg,self.snapshot))
 def test_isolation(self):
    q=p.plan(self.cfg,self.snapshot)
    self.assertIn("handle 74",q)
    self.assertNotIn("56",q)
    self.assertEqual(q.count("add rule"),4)
    for x in ['flush','wg0','0.0.0.0','policy','masquerade','input']:
        self.assertNotIn(x,q)
    self.assertEqual(p.plan(dict(self.cfg,mode='off'),self.snapshot).count('add'),0)
    self.assertEqual(p.plan(self.open,self.snapshot).count('counter accept'),1)
 def test_bad(self):
    for key in ['ip filter FORWARD','inet firewalld forward','inet ipsum forward','ip docker-bridges filter-forward','inet a b; flush ruleset']:
        with self.assertRaises(p.Error):p.fw_rules(dict(self.cfg,chain=key))
    with self.assertRaises(p.Error):p.fw_rules(dict(self.cfg,wan='e";drop'))
 def test_scheduler(self):
    path=p.UNIT/'ipsum-nft.timer'
    p.put(path,p.MARK+'\nOnCalendar=*-*-* 03:47:00\n')
    self.assertEqual(p.calendar('ipsum'),"*-*-* 03:47:00")
    p.put(path,'OnCalendar=daily\nOnCalendar=hourly\n')
    with self.assertRaises(p.Error):p.calendar('ipsum')
    with self.assertRaises(p.Error):p.check_units([path])
    with self.assertRaises(p.Error):p.validate_calendar('daily\nExecStart=x')
 def test_units(self):
    paths=[]
    for t in p.JOBS:
        p.validate_calendar(p.calendar(t))
        for path,data in p.unit_files(t,p.calendar(t),True).items():
            p.put(path,data)
            if path.suffix!='.conf':paths.append(path)
    p.put(p.FWUNIT,p.fw_service())
    p.run('systemd-analyze','verify',*paths,p.FWUNIT)
 def test_app(self):
    p.install_app()
    self.assertEqual(p.run(p.APP,'--version'),p.VERSION)
 def test_transaction(self):
    path=p.UNIT/'saved'
    path.write_text("old")
    with patch.object(p,'run'):
        class RollbackRequested(RuntimeError):
            pass
        def change_then_fail():
            with p.transaction([path,p.FW]):
                p.put(path,"new")
                p.put(p.FW,"add")
                raise RollbackRequested()
        with self.assertRaises(RollbackRequested):
            change_then_fail()
    self.assertEqual(path.read_text(),'old')
    self.assertFalse(p.FW.exists())
 def test_cf(self):
    p.put(p.REAL,'old')
    with patch.object(p,'run',side_effect=['','',p.Error('reload failed'),'','']) as call,patch.object(p,'cf_config',return_value='new'):
        with self.assertRaises(p.Error):p.cloudflare()
        self.assertEqual(call.call_count,5)
        self.assertEqual(p.read(p.REAL),'old')
 def test_ipsum(self):
    self.assertEqual(len(p.normalize('\n'.join(['1.2.3.'+str(i) for i in range(130)]))),130)
    for data in ['10.1.1.1','invalid','example.com','1.2.3.4; flush ruleset']:
        with self.assertRaises(ValueError if data!='10.1.1.1' else p.Error):p.normalize(data)
    self.assertNotIn('flush',p.ipsum_batch(['192.0.2.1']))
    self.assertNotIn('forward',p.ipsum_batch(['192.0.2.1']))
 def test_dry(self):
    with patch.object(p,'run') as r:
        p.main(['run','docker','--dry-run'])
        r.assert_not_called()
        self.assertNotIn('volume',self.out.getvalue())
    with self.assertRaises(p.Error):p.main(['run','ipsum','--dry-run'])
 def fake(self):
    for k,v in dict(lock=lambda *a:contextlib.nullcontext(),root=lambda:None,
                 inventory=lambda:self.snapshot,install_app=lambda:None,confirm=lambda *a:None,
                 active=lambda u:u.endswith('.timer'),run=lambda *a,**kw:'',enabled=lambda u:False).items():
        self.stack.enter_context(patch.object(p,k,v))
    return self.stack.enter_context(patch.object(p,"nft"))
 def test_confirm_off(self):
    self.fake()
    with patch('builtins.input',return_value='LUU'):
        p.trial(self.cfg)
        self.assertEqual(p.saved(),dict(self.cfg,placement='before-deny'))
        self.assertTrue(p.FWUNIT.exists())
        p.trial(dict(self.cfg,mode='off'))
        self.assertFalse(p.FWUNIT.exists())
        self.assertFalse(p.FW.exists())
 def test_rollback(self):
    nf=self.fake()
    p.put(p.FW,json.dumps(self.cfg))
    with patch("builtins.input",return_value=""),patch.object(p,"verify_open"):
        p.trial(self.open)
    self.assertFalse(p.TRIAL.exists())
    self.assertEqual(nf.call_args.args[0].count("add rule"),4)
    self.assertEqual(p.saved(),self.cfg)
 def test_expired(self):
    nf=self.fake()
    p.put(p.TRIAL,json.dumps(dict(token="a",deadline=time.monotonic()-2,cfg=self.cfg)))
    with self.assertRaises(p.Error):p.commit('a')
    p.rollback('b')
    nf.assert_not_called()
    p.rollback('a')
    self.assertFalse(p.TRIAL.exists())
    self.assertNotIn("add rule",nf.call_args.args[0])
 def test_timer_fail(self):
    nf=self.fake()
    with patch.object(p,'active',return_value=False):
        with self.assertRaises(p.Error):p.trial(self.open)
    for call in nf.call_args_list:
        if len(call.args)==1:self.assertNotIn("add rule",call.args[0])
 def test_cancel_signal(self):
    nf=self.fake()
    with patch('builtins.input',side_effect=EOFError):
        with self.assertRaises(EOFError):p.trial(self.cfg)
    self.assertFalse(p.TRIAL.exists())
    self.assertNotIn("add rule",nf.call_args.args[0])
 def test_pty(self):
    import pexpect
    term=patch.dict(os.environ, {'TERM':'xterm-256color'})
    term.start()
    self.addCleanup(term.stop)
    c=pexpect.spawn('/usr/bin/python3',['-I','ponta_console.py'],encoding="utf-8",timeout=3,dimensions=(24,80))
    log=io.StringIO()
    c.logfile=log
    c.expect('Tổng quan')
    c.sendline('5')
    c.expect('Chạy thủ công')
    c.sendline('1')
    c.expect('docker network prune')
    c.sendline('')
    c.expect('Tổng quan')
    c.sendline("2")
    c.expect("Mạng  /  FORWARD")
    c.sendline('0')
    c.expect('Tổng quan')
    c.sendline('0')
    c.expect(pexpect.EOF)
    c.close()
    self.assertGreaterEqual(log.getvalue().count("\x1b[2J\x1b[H"),6)
    self.assertIn("\x1b[?1049l",log.getvalue())
    self.assertEqual(c.exitstatus,0)
 def test_page(self):
    with patch.object(p,'INTERACTIVE',True),patch.object(p,'tty',return_value=True),patch("builtins.input",side_effect=['n','p','']):
        p.show_pages('log',p.say,'line\n'*100)
    self.assertIn("2/",self.out.getvalue())
 def config_stub(self):
    for name,val in dict(lock=lambda *a:contextlib.nullcontext(),root=lambda:None,active=lambda name:False,enabled=lambda name:False,prerequisite=lambda t:'ok',rotation=lambda t:{},run=lambda *a,**kw:'',install_app=lambda:None).items():
        self.stack.enter_context(patch.object(p,name,val))
    files=p.unit_files('docker','*-*-* 05:51:00',False)
    for f,txt in files.items():
        p.put(f,txt.replace(p.EXEC,'/bin/bash /usr/local/sbin/ponta-maintenance'))
    return tuple(files)
 def test_migrate_disabled(self):
    service,timer=self.config_stub()
    p.configure('install','docker')
    self.assertIn(p.EXEC,p.read(service))
    self.assertEqual(p.calendar('docker'),'*-*-* 05:51:00')
    self.assertTrue((next(p.BACKUP.iterdir())/service.relative_to('/')).exists())
 def test_unmanaged(self):
    service,timer=self.config_stub()
    p.put(service,'my custom file')
    with self.assertRaises(p.Error):p.configure('install','docker')
    self.assertEqual(p.read(service),'my custom file')
 def test_no_reload_firewall(self):
    service,timer=self.config_stub()
    with patch.object(p,"run",return_value="") as call:
        p.configure('schedule','docker','*-*-* 02:01:00')
        self.assertEqual(p.calendar('docker'),'*-*-* 02:01:00')
        for c in call.call_args_list:
            self.assertNotIn('reload',c.args)
            self.assertNotIn('restart',c.args)
 def test_rollback_install(self):
    service,timer=self.config_stub()
    old=service.read_text()
    def reject(*args,**options):
        if 'verify' in args: raise p.Error("unit verification failed")
        return ''
    with patch.object(p,'run',side_effect=reject):
        with self.assertRaises(p.Error):p.configure('install','docker')
    self.assertEqual(service.read_text(),old)
 def supplied(self,h=18):
    return [
        {"handle":15,"expr":[{"match":{"left":{"ct":{"key":"state"}},"op":"==","right":"invalid"}},{"drop":None}]},
        {"handle":16,"expr":[{"match":{"left":{"ct":{"key":"state"}},"op":"in","right":{"set":["established","related"]}}},{"counter":{}},{"accept":None}]},
        {"handle":17,"expr":[{"match":{"left":{"meta":{"key":"iifname"}},"op":"==","right":"wg0"}},{"counter":{}},{"accept":None}]},
        {"handle":h,"expr":[{"counter":{"packets":240,"bytes":16214}},{"drop":None}]},
        *[{"handle":i,"expr":[{"match":{"left":{"meta":{"key":"iifname"}},"op":"==","right":dev}},{"accept":None}]} for i,dev in [(19,"docker0"),(20,"br-*")]]]
 def test_ponta_vn_trial(self):
    nf=self.fake()
    with patch.object(p,'inventory',return_value=({self.k:"drop"},{self.k:self.supplied()})),patch('builtins.input',return_value='LUU'):
        p.trial(self.cfg)
    for call in nf.call_args_list:
        batch=call.args[0]
        self.assertEqual(batch.count('insert rule inet filter forward handle 18 '),4)
        self.assertNotIn('delete',batch)
        self.assertNotIn('handle 15',batch)
    self.assertNotIn("18",p.read(p.FW))
    self.assertEqual(p.plan(p.saved(),({self.k:"drop"},{self.k:self.supplied(96)})).count("handle 96 "),4)
 def test_report(self):
    p.explain_order(self.supplied())
    self.assertIn("handle 18",self.out.getvalue())
    self.assertIn("19, 20",self.out.getvalue())
 def test_old_configs(self):
    batch=p.plan(self.cfg,({self.k:"drop"},{self.k:self.supplied()}))
    self.assertNotIn("insert",batch)
 def test_no_bypass(self):
    self.assertIsNone(p.barrier(self.supplied()[:3]))
    self.assertIsNone(p.barrier([{"expr":[{"limit":{}},{"drop":None}],"handle":4}]))
    self.assertEqual(p.barrier([{"expr":[{"reject":None}],"handle":2}]),(0,2,"REJECT"))
    nf=self.fake()
    with patch.object(p,'inventory',return_value=({self.k:"drop"},{self.k:self.supplied()})):
        with self.assertRaises(p.Error):p.trial(self.open)
    nf.assert_not_called()
 def test_no_running(self):
    self.fake()
    with patch.object(p,'probe',return_value=(True,True,True)) as pro,patch.object(p.shutil,'which',return_value='nft'),patch.object(p,'inventory',return_value=({self.k:"drop"},{self.k:self.supplied()})):
        p.netcheck()
        pro.assert_called_once()
    self.assertIn("Thử alpine:3.22",self.out.getvalue())
    self.assertIn("handle 18",self.out.getvalue())
    self.assertNotIn("TCP container OK",self.out.getvalue())
 def test_running(self):
    self.fake()
    def rpc(*args,**k):
        if 'ps' in args:return 'example bridge'
        if 'inspect' in args:return '111 /tmp/fake'
        return ''
    with patch.object(p,'probe',return_value=(True,True,True)) as pro,patch.object(p,'run',side_effect=rpc):
        p.netcheck()
        self.assertEqual(pro.call_count,2)
        self.assertIn('thành công',self.out.getvalue())
        self.assertNotIn('đều lỗi',self.out.getvalue())
 def real_rows(self):
    rows=self.supplied()
    for r in rows[-2:]:
        r['expr'].insert(1,{'match':{'op':'==','left':{'meta':{'key':'oifname'}},'right':'eth0'}})
    return rows
 def opened(self):
    return ({self.k:'accept'},{self.k:self.real_rows()[:3]+[{'handle':59,'expr':[{'counter':{'packets':0,'bytes':0}}],'comment':p.POLICY_TAG+'drop:cdb'}]})
 def test_open_exact(self):
    cfg=dict(self.open,policy_open=True)
    batch=p.plan(cfg,({self.k:"drop"},{self.k:self.real_rows()}))
    self.assertEqual(batch.splitlines(),[
        'add chain inet filter forward { policy accept; }',
        'delete rule inet filter forward handle 18',
        'delete rule inet filter forward handle 19',
        'delete rule inet filter forward handle 20',
        'add rule inet filter forward counter comment "ponta-console:v2:policy:drop:cdb"'])
    self.assertEqual(p.plan(cfg,self.opened()),'')
 def test_open_rollback_tail(self):
    batch=p.plan(dict(self.open,mode='off'),self.opened())
    self.assertEqual(batch.splitlines(),['add chain inet filter forward { policy drop; }',
        'insert rule inet filter forward handle 59 counter drop',
        'insert rule inet filter forward handle 59 iifname "docker0" oifname "eth0" accept',
        'insert rule inet filter forward handle 59 iifname "br-*" oifname "eth0" accept',
        'delete rule inet filter forward handle 59'])
 def test_open_different_handles(self):
    cfg=dict(self.open,policy_open=True)
    rows=self.real_rows()
    for r in rows:r["handle"]+=60
    rows.insert(3,dict(handle=201,comment=p.TAG+"bridge-out"))
    batch=p.plan(cfg,({self.k:'drop'},{self.k:rows}))
    for n in (201,78,79,80):self.assertIn(f'delete rule {self.k} handle {n}',batch)
    self.assertNotIn('handle 18',batch)
 def test_open_after_reboot(self):
    cfg=dict(self.open,policy_open=True)
    for rows,code in [(self.real_rows()[:4],'c'),(self.real_rows()[:3],''),(self.real_rows()[:4]+self.real_rows()[-1:],'cb')]:
        batch=p.plan(cfg,({self.k:'drop'},{self.k:rows}))
        self.assertIn(f'{p.POLICY_TAG}drop:{code}"',batch)
        self.assertNotIn('handle 15',batch)
 def test_open_rejects_unrelated_cleanup(self):
    cfg=dict(self.open,policy_open=True)
    for n in (0,1,2,3):
        rows=self.real_rows()
        if n==0:rows[-1]['expr'][1]['match']['right']='wg0'
        if n==1:rows[-1]['comment']='hand-managed'
        if n==2:rows[-3]['expr'][0]={'counter':'named'}
        if n==3:rows[-1]['expr'][0]['match']['op']='!='
        with self.assertRaises(p.Error):p.plan(cfg,({self.k:'drop'},{self.k:rows}))
 def test_open_switch_docker(self):
    batch=p.plan(dict(self.cfg,placement='before-deny'),self.opened())
    self.assertLess(batch.index('default-out'),batch.index('counter drop'))
    self.assertIn('policy drop',batch)
 def test_open_lifecycle(self):
    self.fake()
    base=({self.k:'drop'},{self.k:self.real_rows()})
    state=[base]
    def apply(batch,only_check=False):
        if only_check:return
        state[0]=self.opened() if 'policy accept' in batch else base
    with patch.object(p,'inventory',side_effect=lambda:state[0]),patch.object(p,'nft',side_effect=apply):
        with patch('builtins.input',return_value=''):
            p.trial(self.open)
        self.assertEqual(state[0],base)
        self.assertFalse(p.FW.exists())
        with patch('builtins.input',return_value='LUU'):
            p.trial(self.open)
            self.assertTrue(p.saved()["policy_open"])
            state[0]=base
            p.restore_fw()
            self.assertEqual(state[0],self.opened())
            p.trial(dict(self.open,mode="off"))
            self.assertEqual(state[0],base)
            self.assertFalse(p.FW.exists())
 def test_real_shell_mock_clients(self):
    for name,cmd in [('ping','echo "0% packet loss"'),('nslookup','echo "Address: 192.0.2.1"'),('wget','printf "198.51.100.91"')]:
        path=self.dir/name
        path.write_text('#!/bin/sh\n'+cmd+'\n');path.chmod(0o755)
    env=dict(os.environ,PATH=str(self.dir)+':/usr/bin:/bin')
    output=subprocess.check_output(['/bin/sh','-c',p.ALPINE_SH],text=True,env=env)
    self.assertIn('PONTA_RESULT 0 0 0 198.51.100.91',output)
    p.alpine_report(output)
    self.assertIn('HTTPS OK',self.out.getvalue())
    (self.dir/'ping').write_text('#!/bin/sh\nexit 1\n')
    p.alpine_report(subprocess.check_output(['/bin/sh','-c',p.ALPINE_SH],text=True,env=env))
    self.assertIn("ICMP",self.out.getvalue())
 def test_alpine_auto(self):
    self.fake()
    calls=[]
    def fake(*args,**kw):
        if args[0]=='docker':
            calls.append(args)
            if 'run' in args:return 'PONTA_RESULT 0 0 0 203.0.113.9'
        return ''
    with patch.object(p,'run',side_effect=fake),patch.object(p,'probe',return_value=(True,True,True)),patch.object(p.shutil,'which',return_value=None):
        p.netcheck()
    self.assertEqual(len(calls),3)
    check=calls[1]
    for x in ('run','--rm','bridge','--pull=missing','alpine:3.22','--network','--read-only','--label','--name'):self.assertIn(x,check)
    self.assertIn('label='+check[check.index('--label')+1],calls[2])
    self.assertIn("203.0.113.9",self.out.getvalue())
 def test_no_probe_if_running(self):
    self.fake()
    def rpc(*args,**k):
        if 'ps' in args:return 'example bridge'
        if 'inspect' in args:return '111 /tmp/fake'
        return ''
    with patch.object(p,'probe',return_value=(True,True,True)),patch.object(p,'run',side_effect=rpc),patch.object(p,'alpine_netcheck') as tmp:
        p.netcheck()
        tmp.assert_not_called()
 def test_explicit_target(self):
    self.fake()
    with patch.object(p,'probe',return_value=(True,True,True)),patch.object(p,'run',side_effect=lambda *a,**kw:'11 /tmp/path' if 'inspect' in a else ''),patch.object(p,'alpine_netcheck') as tmp:
        p.netcheck('specific')
        tmp.assert_not_called()
 def test_alpine_ctrlc_timeout_and_abort(self):
    for error in [KeyboardInterrupt(), p.Error('timeout'),SystemExit(143)]:
        cid='a'*64
        name='ponta-netcheck-abc'
        with patch.object(p.secrets,'token_hex',return_value='abc'),patch.object(p,'run',side_effect=[error,cid+' '+name,cid,'']) as rpc:
            if isinstance(error,p.Error):p.alpine_netcheck()
            else:
                with self.assertRaises(type(error)):p.alpine_netcheck()
            self.assertEqual(rpc.call_args_list[2].args,(*p.DOCKER,'container','rm','--force',cid))
            self.assertEqual(rpc.call_count,4)
 def test_incorrect_name(self):
    with patch.object(p,'run',return_value='f'*64+' important') as rpc:
        with self.assertRaises(p.Error):p.remove_probe('other','a=b')
        self.assertEqual(rpc.call_count,1)
 def test_pull_failed(self):
    with patch.object(p,'run',side_effect=[p.Error('pull failed'),'']) as rpc:
        p.alpine_netcheck()
    self.assertIn("pull failed",self.out.getvalue())
    self.assertNotIn("HTTPS OK",self.out.getvalue())
    self.assertEqual(rpc.call_count,2)
 def test_docker_no_timer(self):
    with patch.object(p.shutil,"which",return_value="/usr/bin/docker"),patch.object(p,'active',return_value=False),patch.object(p,"run",return_value="29.0.0"):
        p.dashboard()
        p.status('docker')
    out=self.out.getvalue()
    self.assertIn('Đang chạy · 29.0.0',out)
    self.assertIn('Lịch dọn Docker · chưa cấu hình',out)
    self.assertNotIn('chưa cài',out)
 def test_docker_offline(self):
    with patch.object(p.shutil,"which",return_value='/usr/bin/docker'),patch.object(p,"active",return_value=False),patch.object(p,'run',side_effect=p.Error('offline')):
        self.assertIn("không kết nối",p.docker_state()[1])
    with patch.object(p.shutil,"which",return_value='/usr/bin/docker'),patch.object(p,"active",side_effect=[True,False]),patch.object(p,'run') as rpc:
        self.assertIn("chưa chạy",p.docker_state()[1])
        rpc.assert_not_called()
 def test_no_bad_ip(self):
    p.alpine_report('PONTA_RESULT 0 0 0 <html>error</html>')
    self.assertNotIn('HTTPS OK',self.out.getvalue())
 def test_timer_epoch(self):
    self.assertEqual(p.epoch(1798000000123456),1798000000)
    self.assertEqual(p.epoch('@1798000000'),1798000000)
    for v in [None,"n/a","",0,18446744073709551615,-1,"infinity"]:
        self.assertEqual(p.epoch(v),0)
 def test_timer_list(self):
    u='ipsum-nft.timer'
    data=[dict(unit=u,last=1798000000123456,next=1799000000000000),dict(unit='other',last=99)]
    with patch.object(p,'run',return_value=json.dumps(data)):
        self.assertEqual(p.timer_times([u]),{u:(1798000000,1799000000)})
 def test_timer_fallback(self):
    u='ipsum-nft.timer'
    with patch.object(p,'run',side_effect=['bad output',f'Id={u}\nLastTriggerUSec=@1798000000\nNextElapseUSecRealtime=@1798000500']):
        self.assertEqual(p.timer_times([u]),{u:(1798000000,1798000500)})
 def test_timer_manual(self):
    with patch.object(p,'HISTORY',self.dir/'history'),patch.object(p.time,'time',return_value=1798000000):
        p.record_start('ipsum','default')
        p.record_start('ipsum','ensure')
        self.assertEqual(p.recent_start('ipsum'),1798000000)
        self.assertEqual(list(p.schedule_rows())[1][3:],(1798000000,0))
 def test_log_history(self):
    logfile=self.dir/'ipsum.log'
    logfile.write_text("2026-12-22T06:00:00+07:00 Bắt đầu ipsum default\n2026-12-22T12:01:01+07:00 Bắt đầu ipsum restore\n")
    with patch.object(p,'LOG',{'ipsum':logfile}),patch.object(p,'HISTORY',self.dir):
        self.assertEqual(p.recent_start('ipsum'),int(p.dt.datetime.fromisoformat("2026-12-22T06:00:00+07:00").timestamp()))
 def test_disabled_timers(self):
    data={}
    for u in [*p.JOBS.values(),p.REST]:
        name=u+'.timer'
        (p.UNIT/name).touch()
        data[name]=(1798000000,1799000000)
    with patch.object(p,'timer_times',return_value=data),patch.object(p,'recent_start',return_value=1798011111),patch.object(p,'run',side_effect=['active','inactive','failed','active']):
        rows=list(p.schedule_rows())
        self.assertEqual(len(rows),4)
        self.assertEqual(rows[0][3:],(1798011111,1799000000))
        self.assertEqual(rows[1][3:],(1798011111,0))
        self.assertEqual(rows[2][-1],0)
        self.assertEqual(rows[3][3:],(1798000000,1799000000))
 def test_refresh(self):
    with patch.object(p,'dashboard') as d,patch('builtins.input',side_effect=['R','7']):
        self.assertEqual(p.choose('Tổng quan',list('1234567'),home=True),6)
        self.assertEqual(d.call_count,2)
 def test_no_legacy_vpn(self):
    self.assertNotRegex(Path(p.__file__).read_text().lower(),r'wireguard|angristan|wg_cache')
    with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as e:
        p.main(["wireguard"])
    self.assertEqual(e.exception.code,2)
 def test_netbird_slot(self):
    with patch.object(p,'nb_menu') as menu:
        p.call_ui(3)
        menu.assert_called_once()
if __name__=='__main__':u.main()
