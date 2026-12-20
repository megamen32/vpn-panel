import runpy, os, stat
from pathlib import Path
p = runpy.run_path(str(Path(__file__).with_name("publish-public.py")))
scripts = {"test": "tsx --test --test-concurrency=4 tests/*.test.ts",
           "test:serial": "tsx --test --test-concurrency=1 tests/*.test.ts",
           "test:paired": "tsx --test --test-concurrency=2 tests/*.test.ts"}
plan = p["validation_checks"](Path("fixture"), scripts, 2, "1.82.0", True)
assert [name for name, _, _ in plan] == [
  "node-install", "rust-planner-build", "node-test", "node-build",
  "rust-format", "rust-check", "rust-clippy", "rust-test",
]
assert plan[1][1] == ["cargo", "+1.82.0", "build", "--locked", "-p", "bez-plan", "--bin", "bez-plan"]
assert plan[2][1] == ["npm", "run", "test:paired"]
for bad in ({"test:paired": "tsx --test tests/only-some.test.ts"}, {"test": "placeholder"}):
  try:
    p["node_test_argv"](scripts | bad, 2)
  except ValueError:
    pass
  else:
    raise AssertionError("an alternate test filter cannot pass")
assert p["node_test_argv"](scripts, 1) == ["npm", "run", "test:serial"]
assert p["node_test_argv"](scripts, 4) == ["npm", "test"]
with p["validation_scratch"]() as scratch:
    path = Path(scratch)
    assert len(os.fsencode(path / "tsx-1000" / ("9" * 24 + ".pipe"))) < 104
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
assert not path.exists()
