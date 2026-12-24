"""Secret detection precision/recall, redaction parity, ReDoS safety (findings from the seeded corpus)."""

import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from codefence.confidentiality import ConfidentialityBoundary, REDACTED_TOKEN

B = ConfidentialityBoundary(block_patterns=[])


def names(path, text):
    return {f.pattern_name for f in B.scan_content_for_secrets(path, text)}


# (path, line, the secret VALUE that must not survive redaction)
SECRETS = [
    ("app.py", "KEY = 'AKIAIOSFODNN7EXAMPLE'", "AKIAIOSFODNN7EXAMPLE"),
    ("app.py", "api_key = 'abcd1234efgh5678ijkl9012mnop'", "abcd1234efgh5678ijkl9012mnop"),
    ("app.py", "DB_PASSWORD = 'hunter2hunter2'", "hunter2hunter2"),
    ("app.py", "password: str = 'hunter2hunter2'", "hunter2hunter2"),
    ("app.py", "cfg['password'] = 'hunter2hunter2'", "hunter2hunter2"),
    ("app.py", "x = {'secret_key': 'abcd1234efgh5678ijkl9012mnop'}", "abcd1234efgh5678ijkl9012mnop"),
    ("conf.json", '{"api_key": "abcd1234efgh5678ijkl9012mnop"}', "abcd1234efgh5678ijkl9012mnop"),
    ("conf.json", '{"password":"hunter2hunter2"}', "hunter2hunter2"),
    ("conf.yaml", "  password: s3cretpassw0rd", "s3cretpassw0rd"),
    ("prod.cfg", "password = Pr0dPassw0rd!", "Pr0dPassw0rd!"),
    ("deploy.sh", "export DB_PASSWORD=Pr0dPassw0rd", "Pr0dPassw0rd"),
    ("app.py", "URL = 'postgresql://admin:Tr0ub4dor3x@db.internal:5432/app'", "Tr0ub4dor3x"),
    ("app.py", "K = 'sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKl'", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
    ("app.py", "K = 'sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGh'", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
    ("app.py", "G = 'AIza" "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"),
    ("app.py", "J = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
    ("ci.txt", "//registry.npmjs.org/:_authToken=npm_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
    ("app.py", "SG = 'SG.AbCdEfGhIjKlMnOpQrSt.UvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0'", "UvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0"),
    ("app.py", "T = 'glpat-AbCdEfGhIjKlMnOpQrSt1234'", "AbCdEfGhIjKlMnOpQrSt1234"),
    ("app.py", "T = 'github_pat_11ABCDEFG0AbCdEfGhIjKl_mNoPqRsTuVwXyZ'", "11ABCDEFG0AbCdEfGhIjKl_mNoPqRsTuVwXyZ"),
    ("app.py", "H = 'https://hooks.slack.com/services/T01ABCDEF/B01ABCDEF/AbCdEf1234567890'", "AbCdEf1234567890"),
]

# Ordinary code and prose that merely MENTIONS secrets: must never be a finding.
NOT_SECRETS = [
    ("app.py", "password = request.form['password']"),
    ("app.py", "password: Optional[str] = None"),
    ("app.py", "def login(user: str, password: str): pass"),
    ("app.py", "password = args.password"),
    ("app.py", "password = getpass.getpass()"),
    ("app.py", "password = os.environ['DB_PASSWORD']"),
    ("app.py", "api_key = cfg.get('api_key')"),
    ("app.py", "api_key = settings.OPENAI_API_KEY_FROM_SETTINGS"),
    ("app.py", "api_key=some_very_long_variable_name_here"),
    ("app.py", "# TODO: password: must be at least 12 characters"),
    ("app.py", "password = '********'"),
    ("app.py", "password = 'changeme'"),
    ("app.py", "password = '${DB_PASSWORD}'"),
    ("app.py", "password = '<your password>'"),
    ("app.py", "URL = 'postgresql://user:${DB_PASS}@db/app'"),
    ("app.py", "URL = 'https://example.com/path'"),
    ("app.py", "URL = 'https://user@example.com/repo.git'"),
    ("app.py", "COMMIT = '9fceb02d0ae598e95dc970b74767f19372d61af8'"),
    ("app.py", "ID = '123e4567-e89b-12d3-a456-426614174000'"),
    ("app.py", "x = 'eyJxxxxxxxxxxxx.eyJyyyyyyyyyyyy.zzzzzzzzzzzzzz'"),
    ("app.py", "CSS = 'task-card-container-with-a-very-long-descriptive-class-name'"),
    ("app.py", "risk = 'sk-'"),
    ("README.md", "Set the password: <your-password> before running."),
    ("conf.yaml", "password: ${DB_PASSWORD}"),
    ("conf.yaml", "password: required"),
]


@pytest.mark.parametrize("path,line,value", SECRETS, ids=[f"{p}:{l[:28]}" for p, l, _ in SECRETS])
def test_real_secrets_are_detected_and_redacted(path, line, value):
    assert names(path, line), f"missed: {line}"
    redacted, n = B.redact_content(line, path=path)
    assert value not in redacted and n >= 1
    broad, _ = B.redact_content(line)                      # unknown path: the conservative superset
    assert value not in broad


@pytest.mark.parametrize("path,line", NOT_SECRETS, ids=[f"{p}:{l[:34]}" for p, l in NOT_SECRETS])
def test_ordinary_code_and_prose_are_not_secrets(path, line):
    assert names(path, line) == set(), f"false positive: {line}"


@pytest.mark.parametrize("line", ["password = request.form['password']", "password = args.password", "password: Optional[str] = None"])
def test_code_is_left_readable_for_the_agent_when_the_path_is_known(line):
    assert B.redact_content(line, path="login.py") == (line, 0)


def test_unknown_path_redaction_is_conservative():
    out, n = B.redact_content("password = request.form['password']")
    assert n >= 1 and REDACTED_TOKEN in out                 # may over-strip; never under-strip


def test_unquoted_value_in_a_code_file_is_not_a_literal_but_in_a_config_file_it_is():
    assert names("a.py", "password: mySuperSecretPass1") == set()
    assert names("a.yaml", "password: mySuperSecretPass1") == {"generic_password_assignment"}
    assert names("Dockerfile", "ENV DB_PASSWORD=mySuperSecretPass1") == {"generic_password_assignment"}


def test_one_line_can_carry_several_findings():
    assert names("a.py", "a = 'AKIAIOSFODNN7EXAMPLE'; b = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789'") == {"aws_access_key", "github_token"}


# ------------------------------------------------------------------ properties

IDENT = st.from_regex(r"[a-z][a-z_]{0,12}", fullmatch=True)


@settings(max_examples=300, deadline=None)
@given(st.sampled_from(["password", "passwd", "pwd", "api_key", "secret_key", "DB_PASSWORD"]),
       st.one_of(
           IDENT.map(lambda n: n),                                              # name
           st.tuples(IDENT, IDENT).map(lambda t: f"{t[0]}.{t[1]}"),             # attribute
           st.tuples(IDENT, IDENT).map(lambda t: f"{t[0]}['{t[1]}']"),          # subscript
           st.tuples(IDENT, IDENT).map(lambda t: f"{t[0]}.{t[1]}()"),           # call
           st.tuples(IDENT, IDENT).map(lambda t: f"os.environ.get('{t[0]}', {t[1]})"),
       ))
def test_assigning_from_an_expression_is_never_a_secret_in_code(key, expr):
    for line in (f"{key} = {expr}", f"{key}: str = {expr}", f"    {key}={expr}"):
        assert names("m.py", line) == set(), line
        assert B.redact_content(line, path="m.py")[1] == 0, line


@settings(max_examples=300, deadline=None)
@given(st.sampled_from(["password", "passwd", "pwd", "DB_PASSWORD"]),
       st.from_regex(r"[A-Za-z0-9]{8,24}", fullmatch=True).filter(lambda v: len(set(v)) > 3),
       st.sampled_from(["'", '"']))
def test_a_quoted_literal_password_is_always_a_secret_in_code(key, value, q):
    line = f"{key} = {q}Zq9{value}{q}"
    assert "generic_password_assignment" in names("m.py", line), line
    assert f"Zq9{value}" not in B.redact_content(line, path="m.py")[0]


# ------------------------------------------------------------------ hostile input must not stall the scanner

@pytest.mark.parametrize("line", [
    "password:" * 20000,
    "api_key = " + "a" * 1_000_000,
    "password = '" + "x" * 1_000_000,
    "password" + ": a" * 50000,
    "://" + "a:" * 50000 + "@",
    "eyJ" + "a" * 500000 + "." + "eyJ" + "b" * 500000,
    "sk-" + "a" * 1_000_000,
    "[" * 100000 + "password" + "]" * 100000,
])
def test_pathological_lines_are_scanned_in_bounded_time(line):
    t0 = time.time()
    B.scan_content_for_secrets("x.py", line)
    B.scan_content_for_secrets("x.yaml", line)
    B.redact_content(line)
    assert time.time() - t0 < 5, f"pattern backtracking on a {len(line)}-char line"
