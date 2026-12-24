from unittest.mock import patch
import test_manager as q
m=q.m
c=m.c
class Release(q.unittest.TestCase):
 setUp=q.Manager.setUp
 def test_managed(self):
  chains={'ip filter FORWARD':'accept','ip netbird netbird-acl-forward-filter':'accept','inet ponta_input ponta_docker_forward_v1':'accept'}
  with patch.object(c,'inventory',return_value=(chains,{})):
   self.assertEqual(m.forward_status()['chains'],[])
   for name in [*chains,'','inet filter missing']:
    with self.assertRaises(c.Error):m.forward_plan(dict(mode='open',chain=name))
 def test_host(self):
  key='inet filter forward'
  with patch.object(c,'inventory',return_value=({key:'accept'},{})):
   self.assertEqual(m.forward_status()['chains'],[key])
 def test_nft_error(self):
  with patch.object(c,'inventory',side_effect=c.Error('missing nft')):
   self.assertEqual(m.forward_status()['forwardError'],'missing nft')
 def test_invalid_level(self):
  for v in [True,9,0,'3',None,2.5]:
   with self.assertRaises(c.Error):m.plan(dict(task='ipsum',level=v))
 def test_levels(self):
  with patch.object(c,'CACHE',self.t/'blacklist.txt'),patch.object(c,'fetch',return_value='\n'.join('192.0.2.'+str(i) for i in range(120))) as fetch,patch.object(c,'nft'):
   for k in range(1,9):
    c.ipsum('update',k)
    self.assertTrue(fetch.call_args.args[0].endswith('/levels/%d.txt'%k))
    self.assertEqual(c.cache_level(c.read(c.CACHE)),k)
   self.assertIsNone(c.cache_level('changed'))
   m.save(c.PM_PREF,dict(ipsum_level=5))
   c.ipsum('update')
   self.assertTrue(fetch.call_args.args[0].endswith('/levels/5.txt'))
   self.assertEqual(m.plan(dict(task='settings',settings=dict(days=21)))['ipsum_level'],5)
 def test_level_save(self):
  d=dict(task='ipsum',level=6)
  p=m.plan(d)
  with patch.object(c,'job',side_effect=c.Error('down')),self.assertRaises(c.Error):m.apply(d,p,[])
  self.assertEqual(c.pm_settings()['ipsum_level'],3)
  with patch.object(c,'job') as job:
   m.apply(d,p,[])
   job.assert_called_once_with('ipsum',level=6)
   self.assertEqual(c.pm_settings()['ipsum_level'],6)
