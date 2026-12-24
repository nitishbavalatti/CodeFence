"""CI smoke test of the built distribution from outside the source checkout."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import venv
import zipfile


def check():
    project = Path(__file__).resolve().parents[1]
    wheel, = (project / "dist").glob("codefence-*.whl")
    with zipfile.ZipFile(wheel) as package:
        for member in ("codefence/data/default_policy.yaml", "codefence/data/github_workflow.yml",
                       "codefence/cli.py"):
            if package.read(member) != (project / member).read_bytes():
                raise RuntimeError(f"Wheel content differs for {member}")

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        repo = root / "smoke"
        repo.mkdir()
        env = root / "venv"
        venv.create(env, with_pip=True)
        scripts = env / ("Scripts" if os.name == "nt" else "bin")
        child_env = dict(os.environ)
        child_env.pop("PYTHONPATH", None)
        child_env["PATH"] = str(scripts) + os.pathsep + child_env["PATH"]

        def run(*args):
            subprocess.run(args, cwd=repo, env=child_env, check=True, timeout=240)

        python = scripts / ("python.exe" if os.name == "nt" else "python")
        run(python, "-m", "pip", "install", "--quiet", str(wheel))
        run(python, "-m", "pip", "check")
        run(python, "-I", "-c", "import codefence, sys, pathlib; "
            "assert pathlib.Path(codefence.__file__).resolve().is_relative_to(pathlib.Path(sys.prefix).resolve())")
        run("git", "init", "-q")
        cf = scripts / ("cf.exe" if os.name == "nt" else "cf")
        run(cf, "--version")
        run(cf, "init", "--with-ci")
        run(cf, "policy", "validate")
        for name in (".codefence/policy.yaml", ".github/workflows/codefence.yml"):
            if not (repo / name).stat().st_size:
                raise RuntimeError(f"Empty packaged output {name}")
        print(f"Wheel verified on {sys.platform}")


if __name__ == "__main__":
    check()
