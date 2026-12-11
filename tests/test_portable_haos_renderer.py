import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location("portable_haos",ROOT/"scripts/portable-haos-intel/render_configs.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class RendererTests(unittest.TestCase):
 def test_secret_is_private_from_the_moment_of_creation(self):
    (ROOT/".tmp").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/".tmp") as tmp:
        output=Path(tmp)/"transport.json"
        original_fchmod=os.fchmod
        def verify_first_mode(fd,mode):
            self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode)&0o077,0)
            original_fchmod(fd,mode)
        old_umask=os.umask(0)
        try:
            with patch.object(mod.os,"fchmod",side_effect=verify_first_mode):
                mod.save(output,{"example":"private"})
        finally:os.umask(old_umask)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o600)

if __name__=="__main__": unittest.main()
