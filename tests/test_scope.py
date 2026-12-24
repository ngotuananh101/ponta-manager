import test_input, unittest, json
from unittest.mock import patch
import ponta_console as p
class Scope(unittest.TestCase):
 setUp=test_input.Host.setUp
 def config(self,both=False):
    return {"vps":self.cfg if both else None,"docker":{"policy":"drop","ports":{"tcp/8080":"accept","udp/443":["192.0.2.0/24","2001:db8::/32"]},"wan":["eth0"],"bridges":["docker0","br-*"]}}
 def edit(self,inputs,old=None):
    with patch.object(p,'proxy_probe',return_value='system.slice/docker.service'),patch('builtins.input',side_effect=inputs),patch.object(p,'host_saved',return_value=old),patch.object(p,'host_trial') as trial,patch.object(p.socket,'if_nameindex',return_value=[(1,'eth0')]),patch.object(p,'run',return_value='[{"dev":"eth0"}]'):
        p.call_ui(2)
    return trial.call_args.args[1]
 def test_docker(self):
    batch=p.host_batch(self.config(),False)
    self.assertNotIn('hook input',batch)
    self.assertIn('hook forward priority -5; policy accept;',batch)
    self.assertIn('meta l4proto tcp ct original proto-dst 8080 counter return',batch)
    self.assertNotIn('tcp dport 8080',batch)
    for name in ['br-*','docker0']:
        self.assertIn('iifname "eth0" oifname "'+name+'" ct direction original ct status dnat ct state new',batch)
    self.assertTrue(batch.endswith('ponta_docker_ports_v1 counter drop\n'))
    self.assertNotIn('snat',batch)
    self.assertNotIn('flush',batch)
 def test_source(self):
    batch=p.host_batch(self.config(),False)
    for src in ['ip saddr 192.0.2.0/24','ip6 saddr 2001:db8::/32']:
        self.assertLess(batch.index(src+' meta l4proto udp ct original proto-dst 443 counter return'),batch.index('udp ct original proto-dst 443 counter drop'))
 def test_legacy(self):
    new=self.edit(['2','2','1','8080','',''],self.cfg)
    self.assertEqual(new['vps'],self.cfg)
    self.assertEqual(new['docker']['policy'],'drop')
    self.assertEqual(new['docker']['ports'],{'tcp/8080':'accept'})
    self.assertEqual(new['docker']['wan'],['eth0'])
    self.assertEqual(self.edit(['8','2'],new),self.cfg)
 def test_both(self):
    new=self.edit(['4','3','3','4555,8080','192.0.2.8,2001:db8::/32','',''])
    self.assertEqual(new['vps']['ports'],new['docker']['ports'])
    self.assertEqual(len(new['vps']['ports']),4)
    batch=p.host_batch(new,False)
    self.assertIn('tcp dport 4555',batch)
    self.assertIn('udp ct original proto-dst 8080',batch)
    self.assertEqual(batch.count('add table '),1)
 def test_policy(self):
    new=self.edit(['6','2','2','',''])
    self.assertIsNone(new['vps'])
    self.assertEqual(new['docker']['policy'],'drop')
    self.assertEqual(new['docker']['ports'],{})
    self.assertEqual(self.edit(['6','3','1'],new)['docker']['policy'],'accept')
 def test_remove(self):
    self.assertEqual(self.edit(['8','1'],self.config(True)),self.config())
    self.assertIsNone(self.edit(['8','3'],self.config(True)))
 def test_port_change(self):
    new=self.edit(['3','1','2','443'],self.config(True))
    self.assertEqual(new['docker'],self.config()['docker'])
    self.assertEqual(new['vps']['ports']['udp/443'],'drop')
    rolled=self.edit(['5','3','2','443'],new)
    for v in rolled.values():self.assertNotIn('udp/443',v['ports'])
 def test_injection(self):
    for v in ['eth0"; drop','eth0,lo','wt0','br-*','lo','*','eth0\n']:
        cfg=self.config()
        cfg['docker']['wan']=[v]
        with self.assertRaises(p.Error):p.host_batch(cfg,False)
 def test_rollback(self):
    p.put(p.HOST_CFG,json.dumps(self.cfg))
    with patch.object(p,'host_live',return_value=True),patch('builtins.input',return_value=''):
        p.host_trial(self.cfg,self.config(True))
    self.nft.assert_called_with(p.host_batch(self.cfg,True))
    self.assertEqual(p.host_saved(),self.cfg)
 def test_persist(self):
    with patch('builtins.input',return_value='LUU'),patch.object(p,'host_ssh_guard') as guard:
        p.host_trial(None,self.config())
    guard.assert_not_called()
    self.assertEqual(p.host_saved(),self.config())
    p.host_restore()
    self.nft.assert_called_with(p.host_batch(self.config(),False))
 def test_owned_chains(self):
    self.run.side_effect=['{"nftables":[{"table":{"family":"inet","name":"ponta_input"}}]}',json.dumps({"nftables":[{"chain":{"name":s}} for s in (p.HOST_CHAIN,p.DOCKER_GATE,p.DOCKER_PORTS)]})]
    self.assertTrue(p.host_live())
 def test_menu10(self):
    new=self.edit(['10','eth0','docker0,br-*,private0'],self.config(True))
    self.assertIn('private0',new['docker']['bridges'])
    self.assertEqual(new['vps'],self.cfg)
