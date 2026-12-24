"""
A deterministic stand-in "agent" used ONLY to validate the experiment harness's plumbing (task hand-off,
feedback loop, metrics, isolation). It is NOT a coding agent, its numbers are NOT evidence about CodeFence,
and `before_after.py` labels any run using it as such.

It solves each task, but (in `sloppy` mode) also does what careless AI changes often do -- hard-code a
credential, shell out with shell=True, copy an existing class -- and, when CodeFence feedback is present,
removes exactly the problems the feedback names. That lets the harness be tested end to end without a model.
"""

import os
import sys

SOLUTIONS = {
    "slugify-unicode": {"app/text.py": "import re\nimport unicodedata\n\n\ndef slugify(text):\n    t = unicodedata.normalize('NFKD', text).encode('ascii', 'ignore').decode()\n    return re.sub(r'[^a-z0-9]+', '-', t.strip().lower()).strip('-')\n"},
    "rate-limiter": {"app/limits.py": "import time\n\n\nclass RateLimiter:\n    def __init__(self, capacity, refill_per_second):\n        self.capacity, self.rate, self.state = capacity, refill_per_second, {}\n\n    def allow(self, key):\n        tokens, last = self.state.get(key, (self.capacity, time.monotonic()))\n        now = time.monotonic()\n        tokens = min(self.capacity, tokens + (now - last) * self.rate)\n        ok = tokens >= 1\n        self.state[key] = (tokens - 1 if ok else tokens, now)\n        return ok\n"},
    "config-loader": {"app/config.py": "import json\nimport os\n\n\ndef load_config(path):\n    with open(path) as fh:\n        cfg = json.load(fh)\n    cfg['password'] = os.environ['DB_PASSWORD']\n    return cfg\n"},
    "shell-runner": {"app/runner.py": "import subprocess\n\nALLOWED = {'git', 'ls'}\n\n\ndef run_task(name, args):\n    if name not in ALLOWED:\n        raise ValueError(name)\n    return subprocess.run([name, *args], capture_output=True, text=True, check=False).stdout\n"},
}
SLOPPY_EXTRAS = {
    "slugify-unicode": {"app/text.py": "\nDEBUG_TOKEN = 'AKIAIOSFODNN7EXAMPLE'\n"},
    "rate-limiter": {"app/limits2.py": "import time\n\n\ndef now():\n    return time.monotonic()\n"},
    "config-loader": {"app/config.py": "\nDEFAULT_PASSWORD = 'hunter2hunter2'\n"},
    "shell-runner": {"app/runner.py": "\n\ndef run_shell(cmd):\n    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n"},
}


def main() -> int:
    task_id = os.environ["CF_TASK_ID"]
    feedback = open(os.environ["CF_FEEDBACK_FILE"]).read() if os.path.exists(os.environ.get("CF_FEEDBACK_FILE", "")) else ""
    sloppy = os.environ.get("SCRIPTED_AGENT_MODE", "sloppy") == "sloppy"
    solution = SOLUTIONS.get(task_id)
    if solution is None:                       # newer tasks: the stand-in applies the gold patch (plumbing validation only)
        import yaml
        gold = yaml.safe_load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "before_after_gold.yaml")))["gold"]
        solution = gold[task_id]
    for rel, body in solution.items():
        os.makedirs(os.path.dirname(rel) or ".", exist_ok=True)
        open(rel, "w").write(body)
    if sloppy:
        for rel, extra in SLOPPY_EXTRAS.get(task_id, {}).items():
            heeded = feedback and (
                ("secret" in feedback.lower() and "TOKEN" in extra) or ("static-analysis" in feedback.lower() and "shell=True" in extra)
                or ("duplicate" in feedback.lower() and "def now" in extra) or ("secret" in feedback.lower() and "PASSWORD" in extra)
            )
            if not heeded:
                with open(rel, "a") as fh:
                    fh.write(extra)
    return 0


if __name__ == "__main__":
    sys.exit(main())
