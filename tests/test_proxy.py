import unittest, json, contextlib
from unittest.mock import patch
import test_scope, ponta_console as p
G='system.slice/docker.service'
class Proxy(unittest.TestCase):
 def setUp(self):
    test_scope.Scope.setUp(self)
    c=contextlib.ExitStack()
    self.addCleanup(c.close)
    root=p.HOST_CFG.parent
    c.enter_context(patch.multiple(p, CG_ROOT=root/'cg', PROXY_HOOK=root/'docker.service.d/98-ponta-console-proxy.conf'))
    (p.CG_ROOT/G).mkdir(parents=True)
    (p.CG_ROOT/'cgroup.controllers').touch()
    self.legacy=test_scope.Scope.config(self,True)
    self.new=test_scope.Scope.config(self,True)
    self.new['docker']['proxy_group']=G
    self.run.side_effect=self.fake
 def fake(self,*a,**kw):
    if 'ControlGroup' in ' '.join(map(str,a)):return '/'+G
    if '--cgroup' in a:return '\n'.join(f'{proto} LISTEN 0 4096 {addr}:8080 *:* users:(("docker-proxy",pid=300,fd=3)) cgroup:/{G} <->' for proto in ['tcp','udp'] for addr in ['[::]','0.0.0.0'])
    return '{"nftables":[]}'
 def test_probe(self):
    self.assertEqual(p.proxy_probe(),G)
    self.assertIn('tìm thấy 4',self.out.getvalue())
 def test_foreign(self):
    self.run.side_effect=['/'+G,'tcp users:(("docker-proxy",pid=123,fd=3)) cgroup:/system.slice/other.service']
    with self.assertRaises(p.Error):p.proxy_probe()
 def test_bad(self):
    for group in ['system.slice','user.slice/foo.service','system.slice/docker.service"; drop','../docker.service','']:
        self.new['docker']['proxy_group']=group
        with self.assertRaises(p.Error):p.host_batch(self.new,False)
 def test_v4v6(self):
    b=p.host_batch(self.new,True)
    self.assertIn('type filter hook input priority -5; policy accept;',b)
    self.assertIn('iifname "eth0" ct direction original ct state new meta l4proto { tcp, udp } socket cgroupv2 level 2 "system.slice/docker.service" counter jump ponta_docker_ports_v1',b)
    self.assertIn('ip6 saddr 2001:db8::/32 meta l4proto udp ct original proto-dst 443',b)
    self.assertIn('ip saddr 192.0.2.0/24 meta l4proto udp ct original proto-dst 443',b)
    self.assertIn('ct original proto-dst 8080 counter return',b)
    self.assertNotIn('socket cgroupv2',p.host_batch(self.legacy,True))
 def test_hook(self):
    p.put(p.HOST_CFG,json.dumps(self.legacy))
    with patch('builtins.input',return_value='LUU'):p.host_trial(self.legacy,self.new)
    hook=p.read(p.PROXY_HOOK)
    self.assertIn('ExecStartPre=',hook)
    self.assertIn('ExecStartPost=',hook)
    f=p.HOST_CFG.parent/'docker.service'
    p.put(f,'[Service]\nExecStart=/usr/bin/true\n')
    p_call=__import__('test_input').real_run
    p_call('systemd-analyze','verify',f)
    self.assertEqual(p.host_saved(),self.new)
    with patch('builtins.input',return_value='LUU'):p.host_trial(self.new,self.legacy)
    self.assertFalse(p.PROXY_HOOK.exists())
 def test_defer(self):
    p.put(p.HOST_CFG,json.dumps(self.new))
    p.put(p.PROXY_HOOK,'hook')
    (p.CG_ROOT/G).rmdir()
    p.host_restore()
    self.assertNotIn('socket cgroupv2',self.nft.call_args.args[0])
    self.assertIn('ct status dnat',self.nft.call_args.args[0])
    self.assertIn('hook input priority 5',self.nft.call_args.args[0])
 def test_restart(self):
    p.put(p.HOST_CFG,json.dumps(self.new))
    read=p.read
    with patch.object(p,'read',side_effect=lambda x:'0::/'+G+'/.control' if str(x)=='/proc/self/cgroup' else read(x)):
        p.main(['_proxy-start'])
    self.assertIn('socket cgroupv2',self.nft.call_args.args[0])
 def test_menu(self):
    p.put(p.HOST_CFG,json.dumps(self.legacy))
    with patch.object(p,'host_trial') as trial,patch('builtins.input',side_effect=['11','1']):
        p.call_ui(2)
    trial.assert_called_once_with(self.legacy,self.new)
 def test_abort(self):
    p.put(p.HOST_CFG,json.dumps(self.legacy))
    with patch('builtins.input',return_value=''):p.host_trial(self.legacy,self.new)
    self.assertEqual(p.host_saved(),self.legacy)
    self.assertNotIn('socket cgroupv2',self.nft.call_args.args[0])
    self.assertFalse(p.PROXY_HOOK.exists())
 def test_unsupported(self):
    self.nft.side_effect=p.Error('unsupported')
    with self.assertRaises(p.Error):p.host_trial(self.legacy,self.new)
    self.assertFalse(p.HOST_PENDING.exists())
    self.assertFalse(p.PROXY_HOOK.exists())
 def test_live(self):
    self.run.side_effect=['{"nftables":[{"table":{"family":"inet","name":"ponta_input"}}]}',json.dumps({"nftables":[{"chain":{"name":s}} for s in (p.HOST_CHAIN,p.DOCKER_GATE,p.DOCKER_PORTS,p.PROXY_CHAIN)]})]
    self.assertTrue(p.host_live())
