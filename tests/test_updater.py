import contextlib, io, json, os, shutil, subprocess, sys, tempfile, unittest, zipfile
from pathlib import Path
from unittest.mock import patch
import updater as u
import ponta_console as c
ROOT=Path(os.environ['PONTA_ROOT'])
sys.path.insert(0,str(ROOT/'scripts'))
import build

class ReleaseTests(unittest.TestCase):
 def setUp(self):
  stack=contextlib.ExitStack()
  self.addCleanup(stack.close)
  t=self.t=Path(stack.enter_context(tempfile.TemporaryDirectory()))
  self.panel=t/'panel'
  self.lib=t/'backend'
  self.lib.mkdir()
  shutil.copytree(ROOT/'pontamanager',self.panel)
  stack.enter_context(patch.multiple(u,PANEL=self.panel,LIB=self.lib,PREVIOUS=t/'prior.zip',CACHE=t/'cache'))
  stack.enter_context(patch.multiple(c,BACKUP=t/'backup',APP=t/'cli',TRIAL=t/'fw',NB_PENDING=t/'nb',HOST_PENDING=t/'host',lock=lambda *a:contextlib.nullcontext()))
  for name in ('updater.py','manager.py','ponta_console.py'):shutil.copy(self.panel/'lib'/name,self.lib/name)
  shutil.copy(self.lib/'ponta_console.py',c.APP)
  self.target='.'.join([*u.VERSION.split('.')[:2],str(u.version(u.VERSION)[2]+1)])
 def build(self):
  return build.build(self.t/'dist','v'+self.target).read_bytes()
 def test_checksums_and_tamper(self):
  blob=self.build()
  files={k:(self.t/'dist'/k).read_bytes() for k in u.ASSETS}
  meta=dict(tag_name='v'+self.target,prerelease=False,draft=False,assets=[dict(id=i,name=k,size=len(v),state='uploaded',digest='sha256:'+u.sha(v)) for i,(k,v) in enumerate(files.items())])
  with patch.object(u,'download',side_effect=lambda url,n:json.dumps(meta).encode() if url==u.API else files[url.split('/')[-1]]):
   u.refresh()
   plan=u.plan(dict(task='install_release',target=self.target))
   self.assertEqual(u.verified(plan),blob)
   files['pontamanager.zip']=blob+b'x'
   with self.assertRaises(c.Error):u.verified(plan)
   files['pontamanager.zip']=blob
   files['SHA256SUMS']=bytes(83)
   with self.assertRaises(c.Error):u.verified(plan)
   meta['prerelease']=True
   with self.assertRaises(c.Error):u.refresh()
   self.assertIn('error',u.cached())
 def test_missing_digest(self):
  data=dict(tag_name='v'+self.target,prerelease=False,draft=False,assets=[dict(id=i,name=n,size=83,state='uploaded') for i,n in enumerate(u.ASSETS)])
  with patch.object(u,'download',return_value=json.dumps(data).encode()),self.assertRaises(c.Error):u.latest()
 def test_deploy_and_restore(self):
  blob=self.build()
  original=c.APP.read_bytes()
  def check(v):
   self.assertTrue(subprocess.check_output(['/usr/bin/python3','-I',c.APP,'--version']).decode().strip().endswith('-pm'+v))
   self.assertEqual((self.lib/'manager.py').read_bytes(),(self.panel/'lib/manager.py').read_bytes())
  with patch.object(u,'smoke',side_effect=check):
   u.deploy(blob,self.target)
   self.assertNotEqual(original,c.APP.read_bytes())
   with patch.object(u,'VERSION',self.target):
    u.apply(dict(task='revert_release'),u.plan(dict(task='revert_release')))
   self.assertEqual(original,c.APP.read_bytes())
   self.assertFalse(u.PREVIOUS.exists())
 def test_failed_healthcheck(self):
  before=u.snapshot()
  blob=self.build()
  with patch.object(u,'smoke',side_effect=c.Error('failed')),self.assertRaisesRegex(c.Error,'failed'):u.deploy(blob,self.target)
  self.assertEqual(u.unpack(before),u.unpack(u.snapshot()))
  self.assertFalse(u.PREVIOUS.exists())
  self.assertEqual(c.APP.read_bytes(),(self.panel/'lib/ponta_console.py').read_bytes())
 def test_pending(self):
  c.TRIAL.touch()
  blob=self.build()
  with self.assertRaisesRegex(c.Error,'Trial in progress'):u.deploy(blob,self.target)
 def test_format(self):
  for v in ['1.2','v1.2.3','../1.5.3','1.0.00','1.5.1-rc.0']:
   with self.assertRaises(c.Error):u.version(v)
  for url in ['https://third.invalid/a','http://github.com/a','https://github.com@third.invalid/']:
   with self.assertRaises(c.Error):u.check_url(url)

 def test_archive(self):
  buf=io.BytesIO()
  with zipfile.ZipFile(buf,'w') as z:z.writestr('../unexpected','test')
  payload=buf.getvalue()
  with self.assertRaises(c.Error):u.unpack(payload)
