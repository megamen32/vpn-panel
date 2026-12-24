"""Run actual scheduler branch/order with fake dispatch and replace only its state-update leaves."""
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import types

source, runner, work = map(Path, sys.argv[1:])
tree = ast.parse(source.read_text())
main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
writer = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "atomic_write")
lock_block, = (n for n in main.body if isinstance(n, ast.With))
start, = (i for i, n in enumerate(lock_block.body) if isinstance(n, ast.If)
          and isinstance(n.test, ast.Name) and n.test.id == "scheduled")
body = lock_block.body[start:]
replacements = []


class ReplaceUpdate(ast.NodeTransformer):
    def visit_Expr(self, node):
        call = node.value
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and call.func.attr == "update" and len(call.args) == 1
                and isinstance(call.args[0], ast.Dict)):
            return self.generic_visit(node)
        keys = [k.value for k in call.args[0].keys if isinstance(k, ast.Constant)]
        if keys == ["lastScheduledAttemptEpoch", "profile"]:
            event, id_expr = "attempt", 'target["id"]'
        elif keys == ["lastScheduledSuccessEpoch", "profile"]:
            event, id_expr = "success", "target_id"
        else:
            return self.generic_visit(node)
        replacements.append(event)
        return ast.copy_location(ast.Expr(value=ast.Call(func=call.func, args=[
            ast.parse(f'rust_patch({id_expr}, target["profile"], now, {event!r})', mode="eval").body
        ], keywords=[])), node)


fixture = ast.parse("def scheduler_body():\n    pass")
transform = ReplaceUpdate()
fixture.body[0].body = [transform.visit(n) for n in body]
assert replacements == ["attempt", "success"], replacements
fixture.body.append(writer)
fixture.body.extend(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "rust_state_patch")
module = compile(ast.fix_missing_locations(fixture), str(source), "exec")

for scheduled, opt_in in [(True, False), (False, False), (True, True), (False, True)]:
    state_path = work / f"{scheduled}.json"
    expected_ids = ["good", "nonzero", "crashed"]
    targets = [{"id": id, "profile": "fixture"} for id in expected_ids]
    events = []
    state = {"schemaVersion": 1, "targets": {
        "good": {"opaque": ["extra", {"nested": True}], "lastScheduledSuccessEpoch": 1},
        "nonzero": {"lastScheduledSuccessEpoch": 2},
        "crashed": {"lastScheduledSuccessEpoch": 3},
        "unselected": {"lastScheduledAttemptEpoch": 9},
    }, "futureField": {"preserve": "me"}}
    state_path.write_text(json.dumps(state), encoding="utf-8")
    initial = json.loads(state_path.read_text())

    def rust_patch(id, profile, now, event):
        events.append((event, id))
        response = subprocess.run([runner.resolve(), id, profile, str(now), event],
                                  check=True, capture_output=True, text=True).stdout.rstrip("\n")
        key, epoch, returned_profile = response.split("\t")
        assert key == {"attempt": "lastScheduledAttemptEpoch",
                       "success": "lastScheduledSuccessEpoch"}[event]
        return {key: int(epoch), "profile": returned_profile}

    def fake_subprocess(args, **options):
        assert args == [runner, "--target-probe-state-patch"]
        assert options["timeout"] == 3 and options["check"]
        request = json.loads(options["input"])
        assert request["schema_version"] == 1
        patch = rust_patch(request["target_id"], request["profile"],
                           request["tick_epoch"], request["event"])
        key, = set(patch) - {"profile"}
        return types.SimpleNamespace(stdout=json.dumps({
            "schema_version": 1, "target_id": request["target_id"], "profile": patch["profile"],
            "epoch_field": key, "epoch": patch[key],
        }))

    class FakeFuture:
        def __init__(self, id):
            self.id = id

        def result(self):
            if self.id == "crashed":
                raise RuntimeError("fixture")
            return self.id, 0 if self.id == "good" else 7

    class FakePool:
        def __init__(self, max_workers):
            assert max_workers == 2

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def submit(self, fake, target):
            assert fake is None
            id = target["id"]
            events.append(("dispatch", id))
            disk = json.loads(state_path.read_text())
            if scheduled:
                assert all(disk["targets"][id]["lastScheduledAttemptEpoch"] == 123
                           for id in expected_ids)
                assert [disk["targets"][id]["lastScheduledSuccessEpoch"] for id in expected_ids] == [1, 2, 3]
            else:
                assert disk == initial
            return FakeFuture(id)

    context = {
        "selected": targets, "scheduled": scheduled, "state": state, "STATE": state_path, "now": 123,
        "os": types.SimpleNamespace(environ={"TARGET_PROBE_RUST_STATE": "1"} if opt_in else {}, chmod=os.chmod),
        "DEFAULT_CONCURRENCY": 2, "ThreadPoolExecutor": FakePool, "as_completed": iter,
        "run_target": None, "sys": sys, "print": lambda *_args, **_kwargs: None,
        "json": json, "Path": Path, "rust_patch": rust_patch, "REPO": work, "DISPATCHER": runner,
        "subprocess": types.SimpleNamespace(run=fake_subprocess, SubprocessError=subprocess.SubprocessError),
    }
    exec(module, context)
    assert context["scheduler_body"]() == 1
    disk = json.loads(state_path.read_text())
    if not scheduled:
        assert disk == initial and events == [("dispatch", id) for id in expected_ids]
        continue
    assert events == ([("attempt", id) for id in expected_ids]
                      + [("dispatch", id) for id in expected_ids] + [("success", "good")])
    assert [disk["targets"][id]["lastScheduledSuccessEpoch"] for id in expected_ids] == [123, 2, 3]
    assert disk["targets"]["good"]["opaque"] == initial["targets"]["good"]["opaque"]
    assert disk["targets"]["unselected"] == initial["targets"]["unselected"]
    assert disk["futureField"] == initial["futureField"]

# The exact Python adapter rejects mismatched replies and never falls back
# to legacy field decisions after opt-in. This invokes no additional process.
context["subprocess"].run = lambda *_a, **_kw: types.SimpleNamespace(stdout='{"epoch": true}')
try:
    context["rust_state_patch"]("fixture", "health", 123, "attempt")
except RuntimeError as err:
    assert str(err) == "Rust state projection did not match request"
else:
    raise AssertionError("mismatched Rust reply accepted")

print("Boundary: default/opt-in attempted before dispatch; only success persisted; manual/unknown JSON intact; mismatched reply rejected.")
