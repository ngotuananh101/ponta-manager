import unittest, tempfile, contextlib, io
from pathlib import Path
from unittest.mock import patch, Mock
import ponta_console as p

class Install(unittest.TestCase):
 def setUp(self):
    c=contextlib.ExitStack()
    self.addCleanup(c.close)
    d=Path(c.enter_context(tempfile.TemporaryDirectory()))
    self.d=d
    c.enter_context(contextlib.redirect_stdout(io.StringIO()))
    self.apt=Mock()
    self.ask=Mock()
    self.runner=Mock(side_effect=self.run_mock)
    c.enter_context(patch.multiple(p,root=lambda:None, lock=lambda *args:contextlib.nullcontext(),
        NB_KEY=d/'key.gpg',NB_LIST=d/'netbird.list',NB_PENDING=d/'state',BACKUP=d/'backup',
        confirm=self.ask,run=self.runner,nb_apt=self.apt,nb=Mock(return_value='0.85.2')))
    self.which=c.enter_context(patch.object(p.shutil,'which',side_effect=lambda cmd,**kw:cmd=='apt-get'))
    real=Path.is_dir
    c.enter_context(patch.object(Path,'is_dir',lambda path: str(path)=='/run/systemd/system' or real(path)))
 def run_mock(self,*args,**kw):
    if args[0]=='curl': Path(args[-2]).write_text('fake')
    if '--dearmor' in args: Path(args[-2]).write_bytes(b'key')
    if '--show-keys' in args:return 'pub:test'
    if 'is-active' in args:return 'active'
    return ''
 def test_new(self):
    p.main(['netbird','install'])
    self.assertIn('signed-by=',p.NB_LIST.read_text())
    self.assertEqual(p.NB_KEY.read_bytes(),b'key')
    self.apt.assert_called_with('install','-y','--no-remove','netbird')
    p.nb.assert_called_once_with('version')
    self.runner.assert_any_call(*p.SYS,'enable','--now','netbird.service',timeout=90)
 def test_existing(self):
    self.which.side_effect=None
    self.which.return_value='/usr/bin/netbird'
    p.nb_install()
    self.ask.assert_not_called()
    self.apt.assert_not_called()
 def test_abort(self):
    self.ask.side_effect=p.Back
    with self.assertRaises(p.Back):p.nb_install()
    self.apt.assert_not_called()
    self.assertFalse(p.NB_LIST.exists())
 def test_repo_failed(self):
    self.apt.side_effect=[None,None,p.Error('update')]
    with self.assertRaises(p.Error):p.nb_install()
    self.assertFalse(p.NB_LIST.exists())
    self.assertFalse(p.NB_KEY.exists())
 def test_conflict(self):
    p.NB_LIST.write_text('custom')
    with self.assertRaises(p.Error):p.nb_install()
    self.assertEqual(p.NB_LIST.read_text(),'custom')
    self.apt.assert_not_called()
 def test_menu(self):
    with patch('builtins.input',return_value='8'),patch.object(p,'nb_install') as install:
        p.call_ui(3)
        install.assert_called_once()
 def test_invalid_key(self):
    self.runner.side_effect=lambda *a,**kw:'' if '--show-keys' in a else self.run_mock(*a,**kw)
    with self.assertRaises(p.Error):p.nb_install()
    self.assertFalse(p.NB_LIST.exists())
