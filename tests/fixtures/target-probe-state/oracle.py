"""Evaluate only the production scheduler's state blocks with fake effects."""
import ast
from copy import deepcopy
from pathlib import Path
import sys
from types import SimpleNamespace

source = Path(sys.argv[1])
tree = ast.parse(source.read_text())
main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
reserve, = (
    n for n in ast.walk(main)
    if isinstance(n, ast.If) and isinstance(n.test, ast.Name) and n.test.id == "scheduled"
    and 'lastScheduledAttemptEpoch' in ast.unparse(n)
)
settle, = (
    n for n in ast.walk(main)
    if isinstance(n, ast.For) and isinstance(n.target, ast.Name) and n.target.id == "future"
)
blocks = compile(ast.Module(body=[reserve, settle], type_ignores=[]), str(source), "exec")


class FakeFuture:
    def __init__(self, code):
        self.code = code

    def result(self):
        if self.code is None:
            raise RuntimeError("synthetic crash")
        return "fixture", self.code


for scheduled in [True, False]:
    for outcome, code in [("completed", 0), ("nonzero", 17), ("crashed", None)]:
        future = FakeFuture(code)
        seen = []
        target = {"id": "fixture", "profile": "health"}
        original = {"lastScheduledAttemptEpoch": 1, "lastScheduledSuccessEpoch": 2, "other": 3}
        state = {"schemaVersion": 1, "targets": {"fixture": original.copy(), "other": {"keep": True}}}
        exec(blocks, {
            "__builtins__": {"RuntimeError": RuntimeError, "Exception": Exception},
            "future": None, "futures": {future: target}, "selected": [target],
            "scheduled": scheduled, "state": state, "STATE": None, "now": 123, "sys": sys,
            "as_completed": iter, "os": SimpleNamespace(environ={}), "print": lambda *_args, **_kwargs: None,
            "atomic_write": lambda _dummy, snapshot: seen.append(deepcopy(snapshot)),
        })
        mode = "scheduled" if scheduled else "manual"
        before = original
        for snapshot in seen:
            assert snapshot["schemaVersion"] == 1 and snapshot["targets"]["other"] == {"keep": True}
            after = snapshot["targets"]["fixture"]
            assert after["other"] == 3
            changed, = [key for key in ("lastScheduledAttemptEpoch", "lastScheduledSuccessEpoch")
                        if after.get(key) != before.get(key)]
            print(mode, outcome, "fixture", changed, after[changed], after["profile"])
            before = after
