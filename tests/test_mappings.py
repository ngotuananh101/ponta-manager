import unittest, io, contextlib
from unittest.mock import patch
import ponta_console as p
class TestMappings(unittest.TestCase):
 def report(self,data):
    out=io.StringIO()
    with contextlib.redirect_stdout(out),patch.object(p,'run',return_value=data):
        p.published_report()
    return out.getvalue()
 def test_dynamic(self):
    result=self.report("web\t0.0.0.0:9001->80/tcp, [::]:9001->80/tcp, 8888/tcp\ndb\t5432/tcp\napp\t127.0.0.1:5000-5001->7000-7001/udp")
    for item in ('web','[::]:9001 → 80/tcp','0.0.0.0:9001 → 80/tcp','127.0.0.1:5000-5001 → 7000-7001/udp'):
        self.assertIn(item,result)
    for item in ('8888/tcp','5432/tcp'):
        self.assertNotIn(item,result)
 def test_empty(self):
    for raw in ('','db\t5432/tcp','web'):
        self.assertIn('Không có ánh xạ',self.report(raw))
