import unittest,contextlib,io
from unittest.mock import patch,call
import ponta_console as p
class Zone(unittest.TestCase):
 def setUp(self):
    c=contextlib.ExitStack()
    self.addCleanup(c.close)
    c.enter_context(contextlib.redirect_stdout(io.StringIO()))
    c.enter_context(patch.dict(p.os.environ, TZ='UTC'))
    c.enter_context(patch.dict(p.ENV, TZ='UTC'))
    c.enter_context(patch.object(p,'root'))
    self.confirm=c.enter_context(patch.object(p,'confirm'))
    self.run=c.enter_context(patch.object(p,'run'))
    self.refresh=c.enter_context(patch.object(p.time,'tzset'))
 def test_menu(self):
    self.run.side_effect=['America/New_York','','Asia/Ho_Chi_Minh']
    with patch('builtins.input',return_value='5'):p.call_ui(7)
    self.assertEqual(self.run.call_count,3)
    self.assertEqual(self.run.call_args_list[1],call('timedatectl','set-timezone','Asia/Ho_Chi_Minh',timeout=30))
    self.refresh.assert_called_once()
    self.assertNotIn('TZ',p.ENV)
    self.assertNotIn('TZ',p.os.environ)
 def test_same(self):
    self.run.return_value=p.VN_ZONE
    p.set_vietnam_zone()
    self.confirm.assert_not_called()
    self.run.assert_called_once()
 def test_abort(self):
    self.run.return_value='UTC'
    self.confirm.side_effect=p.Back
    with self.assertRaises(p.Back):p.set_vietnam_zone()
    self.run.assert_called_once()
 def test_mismatch(self):
    self.run.side_effect=['UTC','','UTC']
    with self.assertRaises(p.Error):p.set_vietnam_zone()
    self.refresh.assert_not_called()
 def test_missing(self):
    self.run.return_value='UTC'
    with patch.object(p.Path,'is_file',return_value=False),self.assertRaises(p.Error):p.set_vietnam_zone()
    self.run.assert_called_once()
