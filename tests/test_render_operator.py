import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("render_operator", ROOT / "scripts/render-operator.py")
operator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(operator)


def render(text, **values):
    table = {"10.0.0.1": "172.20.0.9", "vpn.test": "edge.invalid"}
    return operator.compile_renderer(operator.read_values({"version": 1, "values": table | values}))(text)


class Renderer(unittest.TestCase):
    def test_every_spelling_of_a_value(self):
        self.assertEqual(render("10.0.0.1 vpn.test"), "172.20.0.9 edge.invalid")
        self.assertEqual(render(r"10\.0\.0\.1 10[.]0[.]0[.]1 10-0-0-1"), r"172\.20\.0\.9 172[.]20[.]0[.]9 172-20-0-9")

    def test_a_longer_address_is_left_alone(self):
        for text in ("10.0.0.12", "110.0.0.1", "10.0.0.1.5", "7.10.0.0.1"):
            self.assertEqual(render(text), text)
        self.assertEqual(render("Ask 10.0.0.1."), "Ask 172.20.0.9.")

    def test_a_result_is_not_rendered_again(self):
        self.assertEqual(render("a-host b-host", **{"a-host": "b-host", "b-host": "c-host"}), "b-host c-host")

    def test_bad_values_are_refused(self):
        for document in ({}, {"version": 2, "values": {}}, {"version": 1, "values": {"10.0.0.1": ""}},
                         {"version": 1, "values": {"10.0.0.1": "1.1.1.1", "10-0-0-1": "2-2-2-2"}}):
            with self.assertRaises(ValueError):
                operator.read_values(document)

    def test_command_builds_a_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            source, output, overlay = (Path(folder) / name for name in ("source", "out", "overlay"))
            files = {"deploy/edge.cfg": "server 10.0.0.1", "deploy/run.sh": "#!/bin/sh\n",
                     "scripts/tool/main.go": "// 10.0.0.1", "rust/app.rs": "10.0.0.1",
                     "private/values.json": "{}",
                     "deploy/haos/transparent-smart-edge-addon/rootfs/run.sh": "10.0.0.1"}
            for name, text in files.items():
                (source / name).parent.mkdir(parents=True, exist_ok=True)
                (source / name).write_text(text)
            (source / "deploy/run.sh").chmod(0o755)
            (overlay / "deploy").mkdir(parents=True)
            (overlay / "deploy/fleet.json").write_text("{}")
            for command in (["init", "-q"], ["add", "."]):
                subprocess.run(["git", *command], cwd=source, check=True)
            values = Path(folder) / "values.json"
            values.write_text(json.dumps({"version": 1, "values": {"10.0.0.1": "172.20.0.9"}}))
            command = [sys.executable, str(ROOT / "scripts/render-operator.py"), "--source", str(source),
                       "--values", str(values), "--overlay", str(overlay), "--output", str(output)]
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual((output / "deploy/edge.cfg").read_text(), "server 172.20.0.9")
            self.assertEqual(
                (output / "deploy/haos/transparent-smart-edge-addon/rootfs/run.sh").read_text(), "10.0.0.1"
            )
            self.assertEqual((output / "scripts/tool/main.go").read_text(), "// 10.0.0.1")
            self.assertEqual((output / "rust/app.rs").read_text(), "10.0.0.1")
            self.assertTrue((output / "deploy/run.sh").stat().st_mode & 0o100)
            self.assertTrue((output / "deploy/fleet.json").is_file())
            self.assertFalse((output / "private").exists())
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 1)


if __name__ == "__main__":
    unittest.main()
