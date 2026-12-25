import contextlib, tempfile, unittest, io, os, json, subprocess
from unittest.mock import patch
from pathlib import Path
import ponta_console as p

STATUS="""Peers detail:
 demo-laptop.netbird.cloud:
  NetBird IP: 100.100.20.3
  NetBird IPv6: fdf8:aaaa::125
  Status: Connected
  -- detail --
  Connection type: Relayed
  Relay server address: rels://streamline-sg-sin1-0.relay.netbird.io:443
  Transfer status (received/sent) 44.1 MiB/54.9 MiB
  Networks: 0.0.0.0/0, ::/0
  Latency: 0s

 demo-vps.netbird.cloud:
  NetBird IP: 100.100.20.6
  Status: Connected
  Connection type: P2P
  Relay server address: rels://streamline-sg-sin1-0.relay.netbird.io:443
  Networks: -
  Latency: 7.864655ms

Events:
  [INFO] NETWORK
    Metadata: id: Ponta VN, network: 0.0.0.0/0, peer: foo
OS: linux/amd64
Daemon version: 0.85.2
Management: Connected to https://api.netbird.io:443
Relays:
  [stun:stun.netbird.io:443] is Available
FQDN: example-client.netbird.cloud
NetBird IP: 100.100.20.5/16
Networks: -
Peers count: 2/4 Connected"""

class V3(unittest.TestCase):
 def setUp(self):
    self.c=contextlib.ExitStack()
    self.addCleanup(self.c.close)
    self.out=self.c.enter_context(contextlib.redirect_stdout(io.StringIO()))
    self.d=Path(self.c.enter_context(tempfile.TemporaryDirectory()))
    self.c.enter_context(patch.multiple(p, NB_DIR=self.d,NB_PENDING=self.d/'pending',root=lambda:None,lock=lambda *a:contextlib.nullcontext(),confirm=lambda *a:None))
    self.all={'Ponta Home':'0.0.0.0/0','Ponta VN':'0.0.0.0/0','LAN':'192.168.0.0/16'}
    self.selected={'Ponta VN','LAN'}
    self.calls=[]
    def mock(*args,**kw):
        self.calls.append(args)
        if args[0]=="status": return STATUS
        if args[0] in ('up','down'):return ''
        if args[1]=='list':return self.raw()
        if args[1]=='select':
            self.assertEqual(args[2],'-a')
            self.selected.update(args[3:])
        elif args[1]=='deselect':
            self.assertNotIn('all',args)
            self.selected.difference_update(args[2:])
        else: self.fail(args)
        return ''
    self.nb=mock
    self.c.enter_context(patch.object(p,'nb',side_effect=mock))
    self.run=self.c.enter_context(patch.object(p,'run',return_value='active'))
    self.c.enter_context(patch.object(p.os,'geteuid',return_value=0))
    self.c.enter_context(patch.object(p,'nb_arm',side_effect=lambda state:p.put(p.NB_PENDING,json.dumps(state))))
 def raw(self):
    return "Available Networks:\n"+''.join(f"  - ID: {k}\n    Network: {v}\n    Status: {'Selected' if k in self.selected else 'Not Selected'}\n" for k,v in self.all.items())
 def trial(self,answer,target=['Ponta Home']):
    with patch('builtins.input',side_effect=[answer]):
        p.nb_trial(p.nb_networks(),target)
 def test_report(self):
    p.main(['netbird'])
    v=self.out.getvalue()
    self.assertIn('Exit demo-laptop · Relay',v)
    self.assertIn('P2P',v)
    self.assertIn('7.864655ms',v)
    self.assertNotIn('0s',v)
    self.assertIn('100.100.20.5',v)
    self.assertEqual(v.count('rels://'),1)
    self.assertIn("100.100.20.6",v)
 def test_switch(self):
    self.trial('LUU')
    self.assertEqual(self.selected,{'LAN','Ponta Home'})
    self.assertIn(('networks','select','-a','Ponta Home'),self.calls)
    self.assertFalse(p.NB_PENDING.exists())
 def test_auto_deselect(self):
    def mock(*a,**kw):
        if a[:2]==('networks','select'):self.selected.remove('Ponta VN')
        return self.nb(*a,**kw)
    with patch.object(p,'nb',side_effect=mock):
        self.trial('LUU')
    self.assertEqual(self.selected,{'LAN','Ponta Home'})
    self.assertFalse(any('deselect' in a for a in self.calls))
 def test_pair(self):
    self.all.update({'Ponta Home-v6':'::/0','Ponta VN-v6':'::/0'})
    self.selected.add('Ponta VN-v6')
    with patch('builtins.input',side_effect=['1','LUU']):
        p.main(['netbird','exit'])
    self.assertEqual(self.selected,{'LAN','Ponta Home','Ponta Home-v6'})
 def test_off(self):
    self.trial('LUU',[])
    self.assertEqual(self.selected,{'LAN'})
    self.assertNotIn(('down',),self.calls)
 def test_noop(self):
    self.trial('LUU',['Ponta VN'])
    self.assertFalse(p.NB_PENDING.exists())
    p.nb_arm.assert_not_called()
 def test_abort(self):
    for response in ['',KeyboardInterrupt(),EOFError()]:
        with contextlib.suppress(KeyboardInterrupt,EOFError):
            self.trial(response)
        self.assertEqual(self.selected,{'LAN','Ponta VN'})
        self.assertFalse(p.NB_PENDING.exists())
 def test_failure_after_select(self):
    counter=[0]
    def mock(*args,**kw):
        if 'deselect' in args and not counter[0]:
            counter[0]=1
            raise p.Error("disconnected")
        return self.nb(*args,**kw)
    with patch.object(p,'nb',side_effect=mock),self.assertRaises(p.Error):
        self.trial('LUU')
    self.assertTrue(counter[0])
    self.assertEqual(self.selected,{'LAN','Ponta VN'})
 def test_stale_token(self):
    p.put(p.NB_PENDING,json.dumps({'token':'a'*16,'action':'down'}))
    p.main(['_nb-revert','b'*16])
    self.assertTrue(p.NB_PENDING.exists())
    p.main(['_nb-revert','a'*16])
    self.assertEqual(self.calls,[('up',),('status','-d')])
    self.assertFalse(p.NB_PENDING.exists())
 def test_timeout_while_prompted(self):
    def auto(*a):
        p.nb_revert()
        return 'LUU'
    with patch('builtins.input',side_effect=auto),self.assertRaises(p.Error):
        p.nb_trial(p.nb_networks(),['Ponta Home'])
    self.assertEqual(self.selected,{'LAN','Ponta VN'})
 def test_down(self):
    with patch('builtins.input',return_value=''):
        p.main(['netbird','down'])
    self.assertEqual(self.calls[-3:-1],[('down',),('up',)])
 def test_timer_failure(self):
    p.nb_arm.side_effect=p.Error('failed')
    with self.assertRaises(p.Error): self.trial('LUU')
    self.assertEqual(self.selected,{'LAN','Ponta VN'})
    self.assertTrue(all(a[1]=='list' for a in self.calls))
 def test_change_while_prompted(self):
    stale=p.nb_networks()
    self.selected.clear()
    with self.assertRaises(p.Error):p.nb_trial(stale,['Ponta Home'])
    p.nb_arm.assert_not_called()
 def test_unsafe(self):
    for bad in ('all','ALL','--help','-a','bad\x1b[2Xxx','a\tb',''):
        raw=self.raw().replace('Ponta Home',bad)
        with self.assertRaises(p.Error):p.nb_parse(raw)
    for raw in ('',self.raw()+self.raw(),self.raw().replace('Selected','?'),self.raw().replace('0.0.0.0/0','0.0.0.0/0, 172.23.0.0/16')):
        with self.assertRaises(p.Error):p.nb_parse(raw)
 def test_width(self):
    for n in (34,40,48,59,60,64,66,68,70,76,78,79,80,88,100,120):
        with patch.object(p.shutil,'get_terminal_size',return_value=os.terminal_size((n,24))),patch.object(p.shutil,'which',return_value='/bin/true'),patch.object(p,'tty',return_value=False),patch.object(p,'schedule_rows',return_value=[('Lịch dọn Docker','32','Chưa cấu hình',1798000000,1799000000)]),contextlib.redirect_stdout(io.StringIO()) as x:
            p.main(['dashboard'])
            for line in x.getvalue().splitlines():
                self.assertLess(len(line),n,(n,line))
 def test_cli_sim(self):
    # Execute an actual mock CLI locally, including arguments with spaces and shell characters.
    fake=self.d/'netbird'
    fake.write_text('#!/usr/bin/python3\nimport sys,json\nprint(json.dumps(sys.argv[1:]))\n')
    fake.chmod(0o700)
    with patch.object(p,'nb_bin',return_value=str(fake)),patch.object(p,'run',real_run):
        result=REAL_NB('networks','select','-a','Ponta Home; echo 1')
        self.assertEqual(json.loads(result),['networks','select','-a','Ponta Home; echo 1'])
 def test_arm_copy(self):
    with patch.object(p,'NB_DIR',self.d/'nb'),patch.object(p,'NB_PENDING',self.d/'nb'/'nb.json'),patch.object(p,'stat',wraps=p.stat) as st:
        from types import SimpleNamespace
        orig=Path.lstat
        def lstat(path):
            if path==p.NB_DIR:return SimpleNamespace(st_uid=0,st_mode=0o40700)
            return orig(path)
        with patch.object(Path,'lstat',lstat):
            real_arm({'token':'a'*16,'action':'down'})
        self.assertIn('systemd-run',self.run.call_args_list[0].args)
        script=next(p.NB_DIR.glob('*.py'))
        self.assertEqual(script.read_bytes(),Path(p.__file__).read_bytes())
        self.assertEqual(script.stat().st_mode&0o777,0o600)
        self.assertTrue(p.NB_PENDING.exists())

 def test_menu_paging(self):
    labels=[f'Ponta Home {i}' for i in range(36)]
    with patch.object(p.shutil,"get_terminal_size",return_value=os.terminal_size((40,15))),patch("builtins.input",side_effect=['n','n','p','9']):
        self.assertEqual(p.choose("Chọn Exit Node",labels),8)
        self.assertIn("Ponta Home 12",self.out.getvalue())
 def test_constrained_home(self):
    with patch.object(p.shutil,"get_terminal_size",return_value=os.terminal_size((40,24))),patch.object(p.shutil,"which",return_value="/bin/true"),patch("builtins.input",side_effect=['7']),patch.object(p,'schedule_rows',return_value=[(name,'32','Đang bật',1798000000,1799000000) for name in [*p.SCHEDULE_LABELS.values(),"Khôi phục IPsum"]]):
        self.assertEqual(p.choose("Tổng quan",["Option"]*8,home=True),6)
        lines=self.out.getvalue().split("Option")[0].splitlines()
        self.assertLessEqual(len(lines)-2,24)
        self.assertLess(max(map(len,lines)),40)
 def test_container_selection(self):
    self.run.return_value='foo host\ncontainer1 bridge\ncontainer2 private'
    with patch("builtins.input",return_value="2"),patch.object(p,"netcheck") as check:
        p.call_ui(-1)
    check.assert_called_once_with("container2")
 def test_nb_pty(self):
    import pexpect
    c=pexpect.spawn('/usr/bin/python3',['-I','ponta_console.py'],encoding='utf8',env=dict(os.environ,TERM="xterm-256color"),dimensions=(24,80),timeout=5)
    c.expect("Tổng quan")
    c.sendline("4")
    c.expect("Chọn hoặc đổi Exit Node")
    c.sendline("0")
    c.expect("Tổng quan")
    c.sendline("0")
    c.expect(pexpect.EOF)
    c.close()
    self.assertEqual(c.exitstatus,0)
 def test_report_transfer(self):
    p.main(["netbird","status"])
    self.assertIn("44.1 MiB/54.9 MiB",self.out.getvalue())

REAL_NB=p.nb
real_arm=p.nb_arm

real_run=p.run
