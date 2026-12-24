import test_manager as q
from unittest.mock import patch
m,c=q.m,q.c
class Install(q.unittest.TestCase):
 setUp=q.Manager.setUp
 def test_guard(self):
  with patch.object(m,'attached',return_value=True),patch.object(c,'FW',self.t/'fw'):
   c.FW.touch()
   with self.assertRaisesRegex(c.Error,'required by firewall'):m.plan(dict(task='remove_cli'))
 def test_uninstall(self):
  c.APP.write_bytes(b'test')
  with patch.object(m,'attached',return_value=True),patch.object(c,'BACKUP',self.t/'backup'),patch.object(m,'backup') as backup,patch.object(c,'configure') as configure:
   d=dict(task='remove_cli')
   m.apply(d,m.plan(d),[])
   backup.assert_called_once()
   configure.assert_not_called()
   self.assertFalse(c.APP.exists())
 def test_unmanaged(self):
  with patch.object(m,'attached',return_value=True):
   (c.UNIT/'ponta-docker-clean.timer').write_text('OnCalendar=daily\n')
   with self.assertRaises(c.Error):m.removal_plan()
