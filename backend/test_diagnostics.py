"""
Full regression + false-positive test suite for CodeSentry AI (Step 16B).
Calls analyze_code() directly (no HTTP layer) to test the AST analysis engine.
"""
import sys
sys.path.insert(0, ".")

from main import analyze_code, CodeRequest, calculate_score, calculate_summary

PASS = []
FAIL = []


def run(code):
    return analyze_code(CodeRequest(code=code))


def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
    else:
        FAIL.append((name, detail))
        print(f"[FAIL] {name} :: {detail}")


def types_in(result):
    return [i["type"] for i in result["issues"]]


def find(result, issue_type):
    return [i for i in result["issues"] if i["type"] == issue_type]


# ──────────────────────────────────────────────────────────────────────────
# 1. SyntaxError
# ──────────────────────────────────────────────────────────────────────────
r = run("def foo(:\n    pass")
check("SyntaxError-A-detected", "SyntaxError" in types_in(r), r)
check("SyntaxError-A-severity-HIGH", find(r, "SyntaxError") and find(r, "SyntaxError")[0]["severity"] == "HIGH")
check("SyntaxError-A-score", r["score"] == 75, r["score"])

r = run("x = 1\ny = 2\nprint(x + y)\n")
check("SyntaxError-B-clean-no-syntaxerror", "SyntaxError" not in types_in(r))

# ──────────────────────────────────────────────────────────────────────────
# 2. UndefinedVariable
# ──────────────────────────────────────────────────────────────────────────
r = run("print(undefined_var)\n")
check("UndefinedVariable-A-detected", "UndefinedVariable" in types_in(r), r)
uv = find(r, "UndefinedVariable")
check("UndefinedVariable-A-severity-MEDIUM", uv and uv[0]["severity"] == "MEDIUM")
check("UndefinedVariable-A-line", uv and uv[0]["line"] == 1, uv)

r = run("x = 5\nprint(x)\n")
check("UndefinedVariable-B-defined-not-flagged", "UndefinedVariable" not in types_in(r), r)

# 8/9/10: params, builtins, imports
r = run("def foo(a, b, *args, c=1, **kwargs):\n    return a + b + c + sum(args) + len(kwargs)\n")
check("UndefinedVariable-params-not-flagged", "UndefinedVariable" not in types_in(r), r)

r = run("print(len([1,2,3]))\nx = str(5)\ny = list()\n")
check("UndefinedVariable-builtins-not-flagged", "UndefinedVariable" not in types_in(r), r)

r = run("import os\nimport json as j\nfrom collections import OrderedDict\nprint(os.getcwd())\nprint(j.dumps({}))\n")
check("UndefinedVariable-imports-not-flagged (import/alias)", "UndefinedVariable" not in types_in(r), r)

# loop variables
r = run("for i in range(10):\n    print(i)\n")
check("UndefinedVariable-loopvar", "UndefinedVariable" not in types_in(r), r)

# exception aliases
r = run("try:\n    x = 1\nexcept Exception as e:\n    print(e)\n")
check("UndefinedVariable-exceptalias", "UndefinedVariable" not in types_in(r), r)

# context manager aliases
r = run("with open('f.txt') as f:\n    print(f.read())\n")
check("UndefinedVariable-contextmanager", "UndefinedVariable" not in types_in(r), r)

# comprehension variables
r = run("nums = [1,2,3]\nsquares = [n*n for n in nums]\nprint(squares)\n")
check("UndefinedVariable-comprehension", "UndefinedVariable" not in types_in(r), r)

# ──────────────────────────────────────────────────────────────────────────
# 3 & 4. DangerousEval / DangerousExec
# ──────────────────────────────────────────────────────────────────────────
r = run("user_input = '1+1'\nresult = eval(user_input)\n")
check("DangerousEval-A-detected", "DangerousEval" in types_in(r), r)
de = find(r, "DangerousEval")
check("DangerousEval-A-severity-HIGH", de and de[0]["severity"] == "HIGH")
check("DangerousEval-A-line", de and de[0]["line"] == 2)
check("DangerousEval-A-no-duplicate-Security-type", "Security" not in types_in(r), r)
check("DangerousEval-A-exactly-one-issue-for-this-call", len(r["issues"]) == 1, r["issues"])

r = run("x = ast_literal_eval_result = 5\nprint(x)\n")
check("DangerousEval-B-safe-not-triggered", "DangerousEval" not in types_in(r), r)

r = run("exec(malicious_code)\n")
check("DangerousExec-A-detected", "DangerousExec" in types_in(r), r)
r = run("x = 1\nprint(x)\n")
check("DangerousExec-B-safe-not-triggered", "DangerousExec" not in types_in(r), r)

# ──────────────────────────────────────────────────────────────────────────
# 5. HardcodedSecret
# ──────────────────────────────────────────────────────────────────────────
r = run('password = "super-secret"\n')
check("HardcodedSecret-A-detected", "HardcodedSecret" in types_in(r), r)
hs = find(r, "HardcodedSecret")
check("HardcodedSecret-A-severity-HIGH", hs and hs[0]["severity"] == "HIGH")
check("HardcodedSecret-A-line", hs and hs[0]["line"] == 1)

r = run('password = ""\n')
check("HardcodedSecret-B-empty-not-flagged", "HardcodedSecret" not in types_in(r), r)

r = run('import os\npassword = os.environ.get("DB_PASSWORD")\n')
check("HardcodedSecret-B-env-call-not-flagged", "HardcodedSecret" not in types_in(r), r)

r = run('token = os.getenv("TOKEN")\n')
check("HardcodedSecret-B-getenv-not-flagged (undefined os aside)", "HardcodedSecret" not in types_in(r), r)

# ──────────────────────────────────────────────────────────────────────────
# 6. UnsafeSubprocess  (+ legacy "Security" dup from SubprocessChecker)
# ──────────────────────────────────────────────────────────────────────────
r = run("import subprocess\ncommand = ['ls']\nsubprocess.run(command, shell=True)\n")
check("UnsafeSubprocess-A-detected", "UnsafeSubprocess" in types_in(r), r)
usp = find(r, "UnsafeSubprocess")
check("UnsafeSubprocess-A-severity-HIGH", usp and usp[0]["severity"] == "HIGH")
check("UnsafeSubprocess-A-line", usp and usp[0]["line"] == 3)
check("UnsafeSubprocess-A-no-duplicate-Security-type", "Security" not in types_in(r), r)
check("UnsafeSubprocess-A-exactly-one-issue-for-this-call", len(r["issues"]) == 1, r["issues"])

r = run("import subprocess\nsubprocess.run(['ls', '-l'])\n")
check("UnsafeSubprocess-B-safe-no-shell-not-flagged", "UnsafeSubprocess" not in types_in(r), r)
check("UnsafeSubprocess-B-safe-no-Security-either", "Security" not in types_in(r), r)

# ──────────────────────────────────────────────────────────────────────────
# 7. PotentialSQLInjection
# ──────────────────────────────────────────────────────────────────────────
r = run('user_id = "1"\nquery = f"SELECT * FROM users WHERE id = \'{user_id}\'"\n')
check("PotentialSQLInjection-A-detected", "PotentialSQLInjection" in types_in(r), r)
sqli = find(r, "PotentialSQLInjection")
check("PotentialSQLInjection-A-severity-HIGH", sqli and sqli[0]["severity"] == "HIGH")
check("PotentialSQLInjection-A-line", sqli and sqli[0]["line"] == 2)

r = run('query = "SELECT * FROM users WHERE id = 1"\n')
check("PotentialSQLInjection-B-static-string-not-flagged", "PotentialSQLInjection" not in types_in(r), r)

r = run('name = "world"\nmsg = f"hello {name}, welcome"\n')
check("PotentialSQLInjection-B-nonSQL-fstring-not-flagged", "PotentialSQLInjection" not in types_in(r), r)

r = run('status = "ok"\nreport = "Order status is: " + status\n')
check("PotentialSQLInjection-B-nonSQL-concat-not-flagged", "PotentialSQLInjection" not in types_in(r), r)

# os.system() should still be caught (unique detection, not superseded by any other checker)
r = run('import os\nos.system("rm -rf /tmp/x")\n')
check("Security-osSystem-still-detected", "Security" in types_in(r), r)
sec = find(r, "Security")
check("Security-osSystem-severity-HIGH", sec and sec[0]["severity"] == "HIGH")

# ImportFrom names recognized
r = run("from collections import OrderedDict\nd = OrderedDict()\nprint(d)\n")
check("UndefinedVariable-fromimport-recognized", "UndefinedVariable" not in types_in(r), r)

r = run("from os import path as p\nprint(p.join('a', 'b'))\n")
check("UndefinedVariable-fromimport-alias-recognized", "UndefinedVariable" not in types_in(r), r)

# tuple unpacking assignment
r = run("a, b = 1, 2\nprint(a, b)\n")
check("UndefinedVariable-tupleunpack-recognized", "UndefinedVariable" not in types_in(r), r)

# for-loop tuple unpacking
r = run("d = {'a': 1}\nfor k, v in d.items():\n    print(k, v)\n")
check("UndefinedVariable-forloop-tupleunpack-recognized", "UndefinedVariable" not in types_in(r), r)

# recursive function calling itself
r = run("def fact(n):\n    if n <= 1:\n        return 1\n    return n * fact(n - 1)\nprint(fact(5))\n")
check("UndefinedVariable-recursive-function-recognized", "UndefinedVariable" not in types_in(r), r)

# ──────────────────────────────────────────────────────────────────────────
# 8. UnsafeYamlLoad
# ──────────────────────────────────────────────────────────────────────────
r = run("import yaml\ndata = yaml.load(raw)\n")
check("UnsafeYamlLoad-A-detected", "UnsafeYamlLoad" in types_in(r), r)
uy = find(r, "UnsafeYamlLoad")
check("UnsafeYamlLoad-A-severity-HIGH", uy and uy[0]["severity"] == "HIGH")
check("UnsafeYamlLoad-A-line", uy and uy[0]["line"] == 2)

r = run("import yaml\ndata = yaml.safe_load(raw)\n")
check("UnsafeYamlLoad-B-safeload-not-flagged", "UnsafeYamlLoad" not in types_in(r), r)

r = run("import yaml\ndata = yaml.load(raw, Loader=yaml.SafeLoader)\n")
check("UnsafeYamlLoad-B-explicit-safeloader-not-flagged", "UnsafeYamlLoad" not in types_in(r), r)

# ──────────────────────────────────────────────────────────────────────────
# 9. BareExcept
# ──────────────────────────────────────────────────────────────────────────
r = run("try:\n    x = 1\nexcept:\n    pass\n")
check("BareExcept-A-detected", "BareExcept" in types_in(r), r)
be = find(r, "BareExcept")
check("BareExcept-A-severity-MEDIUM", be and be[0]["severity"] == "MEDIUM")

r = run("try:\n    x = 1\nexcept ValueError:\n    pass\n")
check("BareExcept-B-specific-not-flagged", "BareExcept" not in types_in(r), r)

r = run("try:\n    x = 1\nexcept Exception as e:\n    print(e)\n")
check("BareExcept-B-exceptionas-not-flagged", "BareExcept" not in types_in(r), r)

# ──────────────────────────────────────────────────────────────────────────
# 10. UnsafePickleDeserialization
# ──────────────────────────────────────────────────────────────────────────
r = run("import pickle\ndata = pickle.loads(payload)\n")
check("UnsafePickleDeserialization-A-detected", "UnsafePickleDeserialization" in types_in(r), r)
upd = find(r, "UnsafePickleDeserialization")
check("UnsafePickleDeserialization-A-severity-HIGH", upd and upd[0]["severity"] == "HIGH")

r = run("import json\ndata = json.loads(payload)\n")
check("UnsafePickleDeserialization-B-json-not-flagged", "UnsafePickleDeserialization" not in types_in(r), r)

# ──────────────────────────────────────────────────────────────────────────
# 11. InsecureTempFile
# ──────────────────────────────────────────────────────────────────────────
r = run("import tempfile\nfilename = tempfile.mktemp()\n")
check("InsecureTempFile-A-detected", "InsecureTempFile" in types_in(r), r)
itf = find(r, "InsecureTempFile")
check("InsecureTempFile-A-severity-MEDIUM", itf and itf[0]["severity"] == "MEDIUM")

r = run("import tempfile\nf = tempfile.NamedTemporaryFile()\n")
check("InsecureTempFile-B-namedtempfile-not-flagged", "InsecureTempFile" not in types_in(r), r)

r = run("import tempfile\nfd, path = tempfile.mkstemp()\n")
check("InsecureTempFile-B-mkstemp-not-flagged", "InsecureTempFile" not in types_in(r), r)

# ──────────────────────────────────────────────────────────────────────────
# Clean code -> score 100
# ──────────────────────────────────────────────────────────────────────────
r = run("def add(a, b):\n    return a + b\n\nprint(add(1, 2))\n")
check("CleanCode-score-100", r["score"] == 100, r)
check("CleanCode-status-success", r["status"] == "success", r)
check("CleanCode-no-issues", r["issues"] == [], r)

# ──────────────────────────────────────────────────────────────────────────
# Score never below 0 (many HIGH issues)
# ──────────────────────────────────────────────────────────────────────────
many_high_code = "\n".join([f'password{i} = "secret{i}"' for i in range(10)])
r = run(many_high_code)
check("Score-floor-at-0", r["score"] == 0, r["score"])

# ──────────────────────────────────────────────────────────────────────────
# Combined sample from prompt
# ──────────────────────────────────────────────────────────────────────────
combined_code = '''import subprocess
import pickle
import tempfile
password = "super-secret"
user_id = "1"
user_input = "1+1"
payload = b""
command = ["ls"]
query = f"SELECT * FROM users WHERE id = '{user_id}'"
result = eval(user_input)
try:
    data = pickle.loads(payload)
except:
    pass
subprocess.run(command, shell=True)
filename = tempfile.mktemp()
'''
r = run(combined_code)
print("\n=== COMBINED SAMPLE RESULT ===")
for i in r["issues"]:
    print(f"  line {i['line']:>3}  {i['type']:<28} {i['severity']:<6} {i['message']}")
print("summary:", r["summary"], "score:", r["score"])

expected_types = {
    "HardcodedSecret", "PotentialSQLInjection", "DangerousEval",
    "UnsafePickleDeserialization", "BareExcept", "UnsafeSubprocess", "InsecureTempFile"
}
got_types = set(types_in(r))
check("Combined-all-expected-types-present", expected_types.issubset(got_types), got_types - expected_types)
check("Combined-no-legacy-Security-type", "Security" not in got_types, got_types)

check("Combined-summary-total-matches", r["summary"]["total_issues"] == len(r["issues"]))
manual_high = sum(1 for i in r["issues"] if i["severity"] == "HIGH")
manual_med = sum(1 for i in r["issues"] if i["severity"] == "MEDIUM")
manual_low = sum(1 for i in r["issues"] if i["severity"] == "LOW")
check("Combined-summary-high-matches", r["summary"]["high"] == manual_high)
check("Combined-summary-medium-matches", r["summary"]["medium"] == manual_med)
check("Combined-summary-low-matches", r["summary"]["low"] == manual_low)
manual_score = max(0, 100 - (manual_high*25 + manual_med*10 + manual_low*5))
check("Combined-score-matches-manual-calc", r["score"] == manual_score, (r["score"], manual_score))

# No duplicate issues for the same AST node: exactly one issue per eval call,
# and exactly one per subprocess(shell=True) call.
eval_issue_count = sum(1 for i in r["issues"] if i["line"] == 10)
check("Combined-eval-line-exactly-one-issue", eval_issue_count == 1, eval_issue_count)

subprocess_issue_count = sum(1 for i in r["issues"] if i["line"] == 15)
check("Combined-subprocess-line-exactly-one-issue", subprocess_issue_count == 1, subprocess_issue_count)

# ──────────────────────────────────────────────────────────────────────────
# calculate_score used for ALL results (error / warning / success paths)
# ──────────────────────────────────────────────────────────────────────────
r_err = run("def bad(:\n  pass")
check("calculate_score-used-in-error-path", r_err["score"] == calculate_score(r_err["issues"]))
r_warn = run('password = "x"\n')
check("calculate_score-used-in-warning-path", r_warn["score"] == calculate_score(r_warn["issues"]))
r_ok = run("x = 1\n")
check("calculate_score-used-in-success-path", r_ok["score"] == calculate_score(r_ok["issues"]))


print(f"\n\n=== RESULTS: {len(PASS)} passed, {len(FAIL)} failed ===")
if FAIL:
    print("\nFAILURES:")
    for name, detail in FAIL:
        print(f" - {name}: {detail}")