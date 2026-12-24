import base64
import hashlib
import importlib.util
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
spec = importlib.util.spec_from_file_location('paired', pathlib.Path(__file__).with_name('deploy-rybbit-paired-ingress.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ByteRoundtrip(unittest.TestCase):
    def test_config_newlines_are_preserved(self):
        for data in (b'backend x\n', b'backend x\n\n', b'backend x'):
            encoded = base64.b64encode(data)
            restored = base64.b64decode(encoded)
            self.assertEqual(restored, data)
            self.assertEqual(module.digest(restored), hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    unittest.main()
