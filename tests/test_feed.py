from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import contextlib, tempfile, io
import ponta_console as p

warning="[!] feed 'feodotrackerip' returned 0 indicators; using the 1 it had 1.0 day(s) ago"
data='\n'.join('192.0.2.'+str(i) for i in range(1,121))
class Feed(TestCase):
 def setUp(self):
    c=contextlib.ExitStack()
    self.addCleanup(c.close)
    self.out=c.enter_context(contextlib.redirect_stdout(io.StringIO()))
    self.d=Path(c.enter_context(tempfile.TemporaryDirectory()))
    c.enter_context(patch.multiple(p,CACHE=self.d/'cache', lock=lambda *a:contextlib.nullcontext(),live=lambda:True))
    self.nft=c.enter_context(patch.object(p,'nft'))
    self.feed=c.enter_context(patch.object(p,'fetch'))
 def test_real_warning(self):
    self.feed.return_value='# comment\n  '+warning+'\r\n'+data+'\n'+warning+'\n192.0.2.1'
    p.ipsum('update')
    self.assertEqual(len(p.read(p.CACHE).splitlines()),120)
    self.assertNotIn('[!]',p.read(p.CACHE))
    self.assertNotIn('[!]',self.nft.call_args.args[0])
    self.assertIn('bỏ qua 2',self.out.getvalue())
 def test_corrupt(self):
    p.CACHE.write_text(data)
    for raw in (warning,warning+'\n1.2.3.4',data+'\ninvalid',data+'\n1.1.1.1; flush ruleset',data+'\n<html>'):
        self.feed.return_value=raw
        with self.assertRaises((ValueError,p.Error)):p.ipsum('update')
        self.assertEqual(p.read(p.CACHE),data)
        self.nft.assert_not_called()
 def test_restore(self):
    p.CACHE.write_text(data)
    self.feed.return_value=warning
    with patch.object(p,'live',return_value=False),self.assertRaises(p.Error):p.ipsum('update')
    self.nft.assert_called_once_with(p.ipsum_batch(p.normalize(data)))
 def test_nft_fail(self):
    p.CACHE.write_text(data)
    self.feed.return_value=warning+'\n'+data+'\n203.0.113.5'
    self.nft.side_effect=p.Error('nft')
    with self.assertRaises(p.Error):p.ipsum('update')
    self.assertEqual(p.read(p.CACHE),data)
