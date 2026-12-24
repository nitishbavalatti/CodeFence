"""Replay parent snapshots, without executing repository code. Requires tiktoken."""
from concurrent.futures import ProcessPoolExecutor
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from unittest.mock import patch

import yaml

from codefence.config import CodeFenceConfig
from codefence import context_manager as cm

HERE = Path(__file__).parent


def measure(case):
    import tiktoken
    enc = tiktoken.get_encoding("cl100k_base")
    name, ref, task, gold, tree = case
    targets = {p for p in gold if p.endswith(".py")}
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        if isinstance(tree, dict):
            for path, body in tree.items():
                dest = root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(body, encoding="utf8")
        else:
            raw = subprocess.check_output(["git", "archive", ref + "^", "--", "*.py"], cwd=tree)
            with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
                archive.extractall(root, members=[m for m in archive if m.isfile()], filter="data")
        cfg = CodeFenceConfig.load(directory)
        boundary = cfg.build_confidentiality_boundary()
        graph = cfg.build_graph(boundary)
        bodies = {}
        for path in sorted(graph.files):
            body, decision, _ = boundary.safe_read(directory, path)
            if body is not None and decision.classification != cm.Classification.CONFIDENTIAL:
                bodies[path] = body
        def count(contents):
            return sum(len(enc.encode_ordinary(text)) for text in contents)
        row = dict(repo=name, ref=ref, task=task, targets=sorted(targets),
                   source_tokens=count(bodies.values()), sources=len(bodies))
        rank = cm.rank_files
        for variant in ("prior", "current"):
            with patch.object(cm, "rank_files", rank if variant == "current" else
                              lambda task, graph, **kwargs: rank(task, graph)):
                pack = cm.build_context(cfg, task)
            paths = {i.path for i in pack.items}
            writable = {i.path for i in pack.items if i.mode == "full" and not i.truncated}
            # A deliberately indiscriminate scripted editor. Never touch the checkout.
            with tempfile.TemporaryDirectory() as scratch:
                for name in writable:
                    file = Path(scratch) / name
                    file.parent.mkdir(exist_ok=True, parents=True)
                    file.write_text(bodies[name] + "\n# scripted edit\n", encoding="utf8")
                edited = {p.relative_to(scratch).as_posix() for p in Path(scratch).rglob("*.py")}
                assert edited == writable
            row[variant] = dict(tokens=count(i.content for i in pack.items), selected=sorted(paths),
                                hits=len(paths & targets), editable_hits=len(writable & targets),
                                off_target=len(edited - targets))
        return row


def main():
    tasks = yaml.safe_load((HERE / "before_after_tasks.yaml").read_text(encoding="utf8"))["tasks"]
    gold = yaml.safe_load((HERE / "before_after_gold.yaml").read_text(encoding="utf8"))["gold"]
    cases = [("seed", t["id"], t["prompt"], gold[t["id"]], t["repo"]) for t in tasks]
    data = json.loads((HERE / "results/readiness_repeat.json").read_text(encoding="utf8"))
    for name in ("fastapi/fastapi", "pallets/click"):
        for c in data[name]["commits"]:
            cases.append((name, c["sha"], c["planner"]["task"], c["py_files"],
                          Path(sys.argv[1]) / name.replace("/", "__")))
    with ProcessPoolExecutor(4) as pool:
        rows = list(pool.map(measure, cases))
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
