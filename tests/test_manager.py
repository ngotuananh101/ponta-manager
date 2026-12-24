import sys,json,contextlib,tempfile,unittest,types,os,time
from unittest.mock import patch,Mock
from pathlib import Path
import manager as m
c=m.c
class Manager(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory()
  self.addCleanup(self.tmp.cleanup)
  t=Path(self.tmp.name)
  self.t=t
  s=contextlib.ExitStack()
  self.addCleanup(s.close)
  s.enter_context(patch.multiple(m,RUNTIME=t,HOME=t,SNAPS=t,DAEMON=t/'daemon.json',run=Mock(return_value='')))
  s.enter_context(patch.multiple(c,PM_HOME=t,PM_PREF=t/'p',UNIT=t,HOST_PENDING=t/'pending',NB_PENDING=t/'nb',TRIAL=t/'trial',APP=t/'app',root=lambda:None,lock=lambda *a:contextlib.nullcontext()))
 def dispatch(self,op,owner='a',**kw):return m.dispatch(dict(op=op,_owner=owner*64,**kw))
 def test_csrf(self):
  sys.path.insert(0,str(Path('../pontamanager').resolve()))
  req=types.SimpleNamespace(method='POST',form={'payload':'{"op":"hello"}'},headers={'X-Requested-With':'XMLHttpRequest'})
  session={}
  with patch.dict(sys.modules,flask=types.SimpleNamespace(request=req,session=session)):
   import pontamanager_main as a
   call=a.pontamanager_main().rpc
   self.assertFalse(call(None)['ok'])
   session['login']=True
   token=call(None)['data']['token']
   req.form['payload']='{"op":"page"}'
   self.assertFalse(call(None)['ok'])
   req.form['payload']=json.dumps(dict(op='page',csrf=token))
   with patch.object(a.os,'geteuid',return_value=0),patch.object(a.subprocess,'run',return_value=types.SimpleNamespace(returncode=0,stdout=b'{"ok":true}')):
    self.assertTrue(call(None)['ok'])
    req.headers['Sec-Fetch-Site']='cross-site'
    self.assertFalse(call(None)['ok'])
 def test_validation(self):
  for params in [dict(task='shell'),dict(task='settings',settings={'days':-1}),dict(task='settings',settings={'email':'a@b\nCc:h'}),dict(task='netcheck',target='--help'),dict(task='timer'),dict(task='logrotate',mb=0,count=2),dict(task='netbird',mode='exec')]:
   with self.assertRaises(c.Error):m.plan(params)
  with self.assertRaises(c.Error):m.restore_data({'id':'../passwd'})
 def test_snap(self):
  with patch.object(m,'scope_state',return_value=dict(host=None,forward=None)):m.backup()
  x=m.get_page(dict(tab='backup'))[0]
  self.assertEqual(m.restore_data(dict(id=x['id'],section='settings')),c.PM_DEFAULT)
 def test_docker(self):
  stamp='2021-01-01T00:00:00.123Z'
  self.assertEqual(c.pm_time(stamp),c.pm_time('2021-01-01 00:00:00.123 +0000 UTC'))
  with patch.object(c,'pm_docker',return_value='a b c'),patch.object(c,'pm_objects',return_value=[(x,x,dict(Status='exited',FinishedAt=stamp),y) for x,y in [('a',{}),('b',{}),('c',{'ponta.protect':'true'})]]):
   self.assertEqual([x['id'] for x in c.pm_policy(['container'],7,'b')],['a'])
  with patch.object(c,'pm_space',return_value=1),patch.object(c,'pm_policy',return_value=[]),patch.object(c,'pm_docker') as cmd:
   with self.assertRaises(c.Error):c.pm_clean(['volume'],0)
   with self.assertRaises(c.Error):c.pm_clean(['volume'],0,[dict(id='foo',kind='volume',label='foo',ts=1)])
   cmd.assert_not_called()
 def test_rotation(self):
  m.save(m.DAEMON,dict(debug=True))
  params=m.plan(dict(task='logrotate',mb=20,count=3))
  m.write_daemon(params)
  self.assertEqual(m.load(m.DAEMON)['log-opts']['max-file'],'3')
  self.assertTrue(m.load(m.DAEMON)['debug'])
  with self.assertRaises(c.Error):m.write_daemon(params)
 def test_ticket(self):
  x=self.dispatch('prepare',params=dict(task='settings',settings=dict(days=17)))
  k=x['key']
  for owner,flag in [('b',True),('a',False),('a','true'),('a',1),('a',None)]:
   with self.assertRaises(c.Error):self.dispatch('start',owner,id=k,confirmed=flag)
  self.dispatch('start',id=k,confirmed=True)
  with self.assertRaises(c.Error):self.dispatch('start',id=k,confirmed=True)
  with self.assertRaises(c.Error):self.dispatch('poll','b',id=k)
  self.worker(k)
  self.assertEqual(self.dispatch('poll')['phase'],'done')
  self.assertEqual(c.pm_settings()['days'],17)
 def worker(self,k):
  sys.stdout.flush()
  pid=os.fork()
  if not pid:
   try:m.worker(k)
   except BaseException:os._exit(2)
   os._exit(0)
  self.assertEqual(os.waitpid(pid,0)[1],0)
 def trial(self,choice):
  def apply(*args):
   m.save(c.TRIAL,dict(deadline=time.monotonic()+(2 if choice=='timeout' else 10)))
   if choice!='timeout':c.put(self.t/k/'choice',choice)
   assert c.input('LUU')==('LUU' if choice=='keep' else '')
  k=self.dispatch('prepare',params=dict(task='zone'))['key']
  self.dispatch('start',id=k,confirmed=True)
  with patch.object(m,'apply',apply):self.worker(k)
  self.assertEqual(self.dispatch('poll')['phase'],'done' if choice=='keep' else 'rolledback')
 def test_keep(self):self.trial('keep')
 def test_undo(self):self.trial('undo')
 def test_timeout(self):self.trial('timeout')
