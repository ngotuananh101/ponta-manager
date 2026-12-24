import contextlib, io, json, os, tempfile, unittest
from unittest.mock import patch
from pathlib import Path
import ponta_console as p
real_run=p.run
class Host(unittest.TestCase):
 def setUp(self):
    c=contextlib.ExitStack()
    self.addCleanup(c.close)
    self.out=c.enter_context(contextlib.redirect_stdout(io.StringIO()))
    d=Path(c.enter_context(tempfile.TemporaryDirectory()))
    c.enter_context(patch.dict(os.environ,SSH_CONNECTION='192.0.2.100 3313 198.51.100.3 2201'))
    c.enter_context(patch.multiple(p,HOST_CFG=d/'input.json',HOST_PENDING=d/'trial.json',
        TRIAL=d/'forward',NB_PENDING=d/'nb',BACKUP=d/'backup',HOST_UNIT=d/'ponta-console-input.service',
        HOST_HOOK=d/'hook.conf',root=lambda:None,lock=lambda *a:contextlib.nullcontext(),
        confirm=lambda *a:None,install_app=lambda:None,enabled=lambda u:False))
    self.active=c.enter_context(patch.object(p,'active',return_value=True))
    c.enter_context(patch.object(p.shutil,"which",return_value="/usr/sbin/nft"))
    self.nft=c.enter_context(patch.object(p,'nft'))
    self.run=c.enter_context(patch.object(p,'run',return_value='{"nftables":[]}'))
    self.cfg={'policy':'drop','ports':{'tcp/2201':['192.0.2.0/24'],'tcp/443':'accept','udp/53':'drop'}}
 def test_multiple(self):
    self.assertEqual(p.host_ports('80, 443,443'),[80,443])
    self.assertEqual(p.host_sources('192.0.2.3,2001:db8::/32'),['192.0.2.3/32','2001:db8::/32'])
 def test_invalid_ports(self):
    for s in ['0','-1','65536','1,','1; flush ruleset','']:
        with self.assertRaises(p.Error):p.host_ports(s)
 def test_invalid_sources(self):
    for s in ['192.0.2.4/24','0.0.0.0/0','::/0','::1%foo','1.2.3.4; drop','']:
        with self.assertRaises((p.Error,ValueError)):p.host_sources(s)
 def test_batch(self):
    self.cfg['ports']['tcp/2201'].append('2001:db8::/32')
    batch=p.host_batch(self.cfg,True)
    self.assertTrue(batch.startswith('delete table inet ponta_input\nadd table inet ponta_input'))
    self.assertIn('hook input priority 5; policy drop;',batch)
    self.assertIn('tcp dport 443 counter accept',batch)
    self.assertIn('udp dport 53 counter drop',batch)
    for x in ['ip saddr 192.0.2.0/24','ip6 saddr 2001:db8::/32']:
        self.assertLess(batch.index(x),batch.index('tcp dport 2201 counter drop'))
    for word in ('forward','masquerade','ipsum','flush','docker'):
        self.assertNotIn(word,batch)
 def test_malicious(self):
    for cfg in [{'policy':'drop; flush ruleset','ports':{}},{'policy':'accept','ports':{'tcp/22; drop':'accept'}},{'policy':'accept','ports':{'tcp/1':'invalid'}}]:
        with self.assertRaises(p.Error):p.host_batch(cfg,True)
 def test_ssh(self):
    p.host_ssh_guard(self.cfg)
    for v in ['drop',['203.0.113.0/24'],['::1/128']]:
        self.cfg['ports']['tcp/2201']=v
        with self.assertRaises(p.Error):p.host_trial(None,self.cfg)
    self.nft.assert_not_called()
 def test_ssh_discovery(self):
    os.environ.pop("SSH_CONNECTION")
    self.run.return_value='LISTEN 0 128 0.0.0.0:2201 0.0.0.0:* users:(("sshd",pid=2,fd=3))'
    with self.assertRaises(p.Error):p.host_ssh_guard(self.cfg)
    self.cfg['ports']['tcp/2201']='accept'
    p.host_ssh_guard(self.cfg)
 def test_foreign_table(self):
    self.run.side_effect=['{"nftables":[{"table":{"family":"inet","name":"ponta_input"}}]}','{"nftables":[{"chain":{"name":"foreign"}}]}']
    with self.assertRaises(p.Error):p.host_live()
 def test_timer_failed(self):
    self.active.return_value=False
    with self.assertRaises(p.Error):p.host_trial(None,self.cfg)
    self.assertEqual(self.nft.call_count,1)
    self.assertTrue(self.nft.call_args.args[1])
    self.assertFalse(p.HOST_PENDING.exists())
 def test_commit(self):
    with patch('builtins.input',return_value='LUU'):p.host_trial(None,self.cfg)
    self.assertEqual(p.host_saved(),self.cfg)
    self.assertFalse(p.HOST_PENDING.exists())
    real_run("systemd-analyze","verify",p.HOST_UNIT)
    self.assertIn('_restore-input',p.read(p.HOST_HOOK))
    with patch('builtins.input',return_value='LUU'),patch.object(p,'host_live',return_value=True):
        p.host_trial(self.cfg,None)
    self.assertIsNone(p.host_saved())
    self.assertFalse(p.HOST_UNIT.exists())
    self.assertFalse(p.HOST_HOOK.exists())
 def test_cancel(self):
    with patch('builtins.input',return_value=''),patch.object(p,'host_live',side_effect=[False,False,True]):
        p.host_trial(None,self.cfg)
    self.nft.assert_called_with('delete table inet ponta_input\n')
    self.assertFalse(p.HOST_PENDING.exists())
 def test_disconnect(self):
    p.put(p.HOST_CFG,json.dumps(self.cfg))
    with patch('builtins.input',side_effect=EOFError),patch.object(p,'host_live',return_value=True),self.assertRaises(EOFError):
        p.host_trial(self.cfg,{'ports':{},'policy':'accept'})
    self.nft.assert_called_with(p.host_batch(self.cfg,True))
    self.assertEqual(p.host_saved(),self.cfg)
 def test_expiry(self):
    def expired(*args):
        p.main(['firewall','rollback'])
        return 'LUU'
    with patch('builtins.input',side_effect=expired),self.assertRaises(p.Error):
        p.host_trial(None,self.cfg)
    self.assertIsNone(p.host_saved())
 def test_menu(self):
    with patch('builtins.input',side_effect=['4','1','3','443,80','192.0.2.1']),patch.object(p,'host_trial') as trial:
        p.call_ui(2)
    self.assertEqual(trial.call_args.args[1]['ports'],{k:['192.0.2.1/32'] for k in ('tcp/80','udp/80','tcp/443','udp/443')})
 def test_restore(self):
    p.put(p.HOST_CFG,json.dumps(self.cfg))
    p.main(['_restore-input'])
    self.nft.assert_called_once_with(p.host_batch(self.cfg,False))
 def test_token(self):
    p.put(p.HOST_PENDING,json.dumps(dict(token='old',old=None)))
    p.main(['_rollback-input','other'])
    self.assertTrue(p.HOST_PENDING.exists())
    self.nft.assert_not_called()
