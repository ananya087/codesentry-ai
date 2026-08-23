from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import ast
import builtins
from pydantic import BaseModel

app = FastAPI(title="CodeSentry AI")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["POST", "GET"],
    allow_headers=["Content-Type"],
)


# ── Authoritative built-in name set ──────────────────────────────────────────
#
# Built directly from the `builtins` module at runtime, so it is always
# complete and correct for whatever Python version is running the server.
# This replaces the hand-written PYTHON_BUILTINS + PYTHON_BUILTIN_EXCEPTIONS
# sets and prevents false-positive UndefinedVariable reports for names like
# True, False, None, type, super, isinstance, all dunder globals, etc.
#
PYTHON_BUILTINS: frozenset = frozenset(dir(builtins))


# Variable name substrings that suggest sensitive information
SECRET_KEYWORDS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "api_secret",
    "token",
    "access_token",
    "auth_token",
    "private_key",
}

# Centralized severity mapping keyed by issue type
SEVERITY_MAP = {
    "SyntaxError":                 "HIGH",
    "HardcodedSecret":             "HIGH",
    "Security":                    "HIGH",
    "DangerousEval":               "HIGH",
    "DangerousExec":               "HIGH",
    "UnsafeSubprocess":            "HIGH",
    "PotentialSQLInjection":       "HIGH",
    "UnsafeYamlLoad":              "HIGH",
    "UndefinedVariable":           "MEDIUM",
    "BareExcept":                  "MEDIUM",
    "UnsafePickleDeserialization": "HIGH",
    "InsecureTempFile":            "MEDIUM",
}

# Fallback for any issue type not explicitly listed above
DEFAULT_SEVERITY = "LOW"

# Numeric rank used only for sorting within the same line (lower = more severe)
_SEVERITY_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

# Points deducted per issue based on severity
SCORE_DEDUCTIONS = {
    "HIGH":   25,
    "MEDIUM": 10,
    "LOW":     5,
}

# Centralized suggestion map
SUGGESTION_MAP = {
    "SyntaxError": (
        "Fix the syntax error reported above. Check for missing colons, "
        "unmatched brackets, or invalid indentation near the indicated line."
    ),
    "UndefinedVariable": (
        "Define the variable before using it, or verify that the correct "
        "variable name is being used."
    ),
    "HardcodedSecret": (
        "Store secrets in environment variables or a secure secret-management "
        "system instead of hardcoding them."
    ),
    "DangerousEval": (
        "Avoid eval(). Use safe parsing or explicit validation instead."
    ),
    "DangerousExec": (
        "Avoid exec(). Redesign the code to use explicit, controlled logic instead."
    ),
    "UnsafeSubprocess": (
        "Avoid shell=True and pass commands as a list of arguments whenever possible."
    ),
    "PotentialSQLInjection": (
        "Use parameterized queries or prepared statements instead of string "
        "concatenation or interpolation."
    ),
    "UnsafeYamlLoad": (
        "Use yaml.safe_load() or explicitly provide a safe loader."
    ),
    "BareExcept": (
        "Catch specific exception types, such as except ValueError: or "
        "except Exception: when appropriate."
    ),
    "UnsafePickleDeserialization": (
        "Avoid pickle for untrusted input. Use safer serialization formats "
        "such as JSON when appropriate."
    ),
    "InsecureTempFile": (
        "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp() instead."
    ),
}

DEFAULT_SUGGESTION = "Review this issue and apply the appropriate fix."


# ── Core helpers ──────────────────────────────────────────────────────────────

def get_severity(issue_type: str) -> str:
    """Return the severity level for a given issue type."""
    return SEVERITY_MAP.get(issue_type, DEFAULT_SEVERITY)


def make_issue(issue_type: str, message: str, line: int, suggestion: str = None) -> dict:
    """Build a consistently structured issue dict."""
    return {
        "type":       issue_type,
        "severity":   get_severity(issue_type),
        "message":    message,
        "suggestion": suggestion or SUGGESTION_MAP.get(issue_type, DEFAULT_SUGGESTION),
        "line":       line,
    }


def deduplicate_issues(issues: list) -> list:
    """
    Remove exact duplicate findings.

    Two issues are considered duplicates when they share the same
    (type, line, message) triple.  Using all three fields means that two
    genuinely different problems of the same type on the same line — e.g.
    two different hardcoded secrets assigned on the same line — are still
    kept as separate entries.
    """
    seen = set()
    unique = []
    for issue in issues:
        key = (issue["type"], issue["line"], issue["message"])
        if key not in seen:
            seen.add(key)
            unique.append(issue)
    return unique


def sort_issues(issues: list) -> list:
    """
    Sort issues in a professional, predictable order:
      primary   — line number ascending
      secondary — severity: HIGH → MEDIUM → LOW
    """
    return sorted(
        issues,
        key=lambda i: (i["line"], _SEVERITY_RANK.get(i["severity"], 99)),
    )


def calculate_score(issues: list) -> int:
    """Return a 0–100 score by deducting points for each issue's severity.

    This must be called on the already-deduplicated list so that removed
    duplicates do not continue to penalise the score.
    """
    deductions = sum(SCORE_DEDUCTIONS.get(issue["severity"], 0) for issue in issues)
    return max(0, 100 - deductions)


def calculate_summary(issues: list) -> dict:
    """Return a breakdown of issue counts grouped by severity."""
    high   = sum(1 for i in issues if i["severity"] == "HIGH")
    medium = sum(1 for i in issues if i["severity"] == "MEDIUM")
    low    = sum(1 for i in issues if i["severity"] == "LOW")
    return {
        "total_issues": len(issues),
        "high":         high,
        "medium":       medium,
        "low":          low,
    }


def finalize_issues(raw_issues: list) -> list:
    """Deduplicate then sort a combined list of raw issues.

    Called once in the /analyze endpoint after all checkers have run.
    Keeping this as a named function makes the endpoint easy to read and
    the two-step pipeline easy to test independently.
    """
    return sort_issues(deduplicate_issues(raw_issues))


# ── Request model ─────────────────────────────────────────────────────────────

class CodeRequest(BaseModel):
    code: str


# ── AST checkers ─────────────────────────────────────────────────────────────

class VariableChecker(ast.NodeVisitor):
    """
    Detects uses of names that have not been defined anywhere visible in the
    module, while carefully excluding:

    - All Python built-ins (True, False, None, type, super, …) via the
      runtime-generated PYTHON_BUILTINS frozenset.
    - All built-in exception types (ValueError, OSError, …) — also in
      PYTHON_BUILTINS since Python 3.
    - Function arguments (positional, keyword-only, *args, **kwargs,
      positional-only).
    - Lambda arguments.
    - Function names and class names (registered when their def/class is
      visited).
    - Loop variables (for / async for).
    - With-statement aliases (with … as x).
    - Exception aliases (except E as e).
    - Comprehension/generator targets.
    - Walrus-operator targets (x := value).
    - Names declared global or nonlocal.
    - Any name that could come from a star import (from module import *).
    - Regular imports (import x, import x as y, from m import x as y).
    - Annotated assignments (x: int = 5) and augmented assignments (x += 1).
    - Tuple/list unpacking in assignments.
    """

    def __init__(self):
        self.defined = set()
        # When True, a star import was encountered and we suppress all
        # UndefinedVariable reports for this module because we cannot know
        # what names the star import introduced.
        self._has_star_import = False
        self.issues = []

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _add_target(self, target):
        """Recursively register all Name nodes bound by an assignment-like target."""
        if isinstance(target, ast.Name):
            self.defined.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._add_target(elt)
        elif isinstance(target, ast.Starred):
            self._add_target(target.value)

    def _register_args(self, args: ast.arguments):
        """Register every argument name from a function's argument list."""
        for arg in args.args:
            self.defined.add(arg.arg)
        for arg in args.posonlyargs:
            self.defined.add(arg.arg)
        for arg in args.kwonlyargs:
            self.defined.add(arg.arg)
        if args.vararg:
            self.defined.add(args.vararg.arg)
        if args.kwarg:
            self.defined.add(args.kwarg.arg)

    # ── Visitor methods ───────────────────────────────────────────────────────

    def visit_Import(self, node):
        for alias in node.names:
            name = alias.asname if alias.asname else alias.name.split(".")[0]
            self.defined.add(name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        for alias in node.names:
            if alias.name == "*":
                # Star import: we cannot know what names are introduced, so
                # disable all UndefinedVariable reporting for this module.
                self._has_star_import = True
            else:
                name = alias.asname if alias.asname else alias.name
                self.defined.add(name)
        self.generic_visit(node)

    def visit_Assign(self, node):
        for target in node.targets:
            self._add_target(target)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        self._add_target(node.target)
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        self._add_target(node.target)
        self.generic_visit(node)

    def visit_NamedExpr(self, node):
        # Walrus operator: (x := value) — register x before visiting the value
        self._add_target(node.target)
        self.generic_visit(node)

    def visit_Global(self, node):
        # `global x` declares that x refers to the module-level name; treat it
        # as defined so uses of x inside the function are not flagged.
        for name in node.names:
            self.defined.add(name)
        self.generic_visit(node)

    def visit_Nonlocal(self, node):
        # Same rationale as Global — the name lives in an enclosing scope.
        for name in node.names:
            self.defined.add(name)
        self.generic_visit(node)

    def _visit_function(self, node):
        # The function's own name is visible after its definition.
        self.defined.add(node.name)
        self._register_args(node.args)
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node):
        self._visit_function(node)

    def visit_Lambda(self, node):
        # Lambda arguments must be registered before the body is visited.
        self._register_args(node.args)
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        self.defined.add(node.name)
        self.generic_visit(node)

    def visit_For(self, node):
        self._add_target(node.target)
        self.generic_visit(node)

    def visit_AsyncFor(self, node):
        self._add_target(node.target)
        self.generic_visit(node)

    def visit_With(self, node):
        for item in node.items:
            if item.optional_vars is not None:
                self._add_target(item.optional_vars)
        self.generic_visit(node)

    def visit_AsyncWith(self, node):
        for item in node.items:
            if item.optional_vars is not None:
                self._add_target(item.optional_vars)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.name:
            self.defined.add(node.name)
        self.generic_visit(node)

    def _visit_comprehension(self, node):
        # Register targets before visiting the rest so uses in the element
        # expression or conditions are not incorrectly flagged.
        for generator in node.generators:
            self._add_target(generator.target)
        self.generic_visit(node)

    def visit_ListComp(self, node):
        self._visit_comprehension(node)

    def visit_SetComp(self, node):
        self._visit_comprehension(node)

    def visit_DictComp(self, node):
        self._visit_comprehension(node)

    def visit_GeneratorExp(self, node):
        self._visit_comprehension(node)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            if (
                not self._has_star_import
                and node.id not in self.defined
                and node.id not in PYTHON_BUILTINS
            ):
                self.issues.append(make_issue(
                    "UndefinedVariable",
                    f"Variable '{node.id}' is not defined",
                    node.lineno,
                ))
        self.generic_visit(node)


class SecurityChecker(ast.NodeVisitor):
    """Detects os.system() calls."""

    def __init__(self):
        self.issues = []

    def visit_Call(self, node):
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "os"
            and node.func.attr == "system"
        ):
            self.issues.append(make_issue(
                "Security",
                "Use of os.system() may allow command execution",
                node.lineno,
                "Replace os.system() with subprocess.run() and pass a list of "
                "arguments instead of a shell string to avoid command injection.",
            ))
        self.generic_visit(node)


class SecretChecker(ast.NodeVisitor):
    """Detects hardcoded credentials assigned to suspiciously named variables."""

    def __init__(self):
        self.issues = []

    def visit_Assign(self, node):
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if node.value.value == "":
                self.generic_visit(node)
                return
            for target in node.targets:
                if isinstance(target, ast.Name):
                    var_name = target.id.lower()
                    for keyword in SECRET_KEYWORDS:
                        if keyword in var_name:
                            self.issues.append(make_issue(
                                "HardcodedSecret",
                                "A potential hardcoded credential or secret was detected.",
                                node.lineno,
                            ))
                            break  # one report per assignment, even if multiple keywords match
        self.generic_visit(node)


class AdvancedSecurityChecker(ast.NodeVisitor):
    """Batch 1: DangerousEval and DangerousExec."""

    def __init__(self):
        self.issues = []

    def visit_Call(self, node):
        if isinstance(node.func, ast.Name) and node.func.id == "eval":
            self.issues.append(make_issue(
                "DangerousEval",
                "Use of eval() can execute arbitrary code and may create a serious security vulnerability.",
                node.lineno,
            ))
        if isinstance(node.func, ast.Name) and node.func.id == "exec":
            self.issues.append(make_issue(
                "DangerousExec",
                "Use of exec() can execute arbitrary code and may create a serious security vulnerability.",
                node.lineno,
            ))
        self.generic_visit(node)


class Batch2Checker(ast.NodeVisitor):
    """Batch 2: UnsafeSubprocess, PotentialSQLInjection, UnsafeYamlLoad."""

    SQL_KEYWORDS = {"SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER"}
    UNSAFE_SUBPROCESS_FUNCS = {"run", "call", "Popen", "check_output", "check_call"}

    def __init__(self):
        self.issues = []

    def visit_Call(self, node):
        self._check_subprocess(node)
        self._check_yaml(node)
        self.generic_visit(node)

    def _check_subprocess(self, node):
        if not (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
            and node.func.attr in self.UNSAFE_SUBPROCESS_FUNCS
        ):
            return
        for kw in node.keywords:
            if (
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
            ):
                self.issues.append(make_issue(
                    "UnsafeSubprocess",
                    "subprocess execution with shell=True can allow command injection "
                    "when input is not properly controlled.",
                    node.lineno,
                ))
                break

    def _check_yaml(self, node):
        if not (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "yaml"
            and node.func.attr == "load"
        ):
            return
        for kw in node.keywords:
            if kw.arg == "Loader":
                return
        if len(node.args) >= 2:
            return
        self.issues.append(make_issue(
            "UnsafeYamlLoad",
            "yaml.load() without a safe loader can deserialize untrusted data "
            "and lead to security vulnerabilities.",
            node.lineno,
        ))

    def visit_Assign(self, node):
        self._check_sql(node.value, node.lineno)
        self.generic_visit(node)

    def _looks_like_sql(self, node) -> bool:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            upper = node.value.upper()
            return any(kw in upper for kw in self.SQL_KEYWORDS)
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    if any(kw in part.value.upper() for kw in self.SQL_KEYWORDS):
                        return True
        if isinstance(node, ast.BinOp):
            return self._looks_like_sql(node.left) or self._looks_like_sql(node.right)
        return False

    def _is_dynamic(self, node) -> bool:
        if isinstance(node, ast.JoinedStr):
            return any(not isinstance(p, ast.Constant) for p in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return True
        return False

    def _check_sql(self, value_node, lineno: int):
        if self._looks_like_sql(value_node) and self._is_dynamic(value_node):
            self.issues.append(make_issue(
                "PotentialSQLInjection",
                "A SQL query appears to be dynamically constructed using potentially "
                "untrusted input.",
                lineno,
            ))


class Batch3Checker(ast.NodeVisitor):
    """Batch 3: BareExcept, UnsafePickleDeserialization, InsecureTempFile."""

    PICKLE_UNSAFE_FUNCS = {"loads", "load"}

    def __init__(self):
        self.issues = []

    def visit_Try(self, node):
        for handler in node.handlers:
            if handler.type is None:
                self.issues.append(make_issue(
                    "BareExcept",
                    "A bare except clause catches all exceptions and can hide "
                    "unexpected errors.",
                    handler.lineno,
                ))
        self.generic_visit(node)

    def visit_Call(self, node):
        self._check_pickle(node)
        self._check_mktemp(node)
        self.generic_visit(node)

    def _check_pickle(self, node):
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "pickle"
            and node.func.attr in self.PICKLE_UNSAFE_FUNCS
        ):
            self.issues.append(make_issue(
                "UnsafePickleDeserialization",
                "Deserializing untrusted data with pickle can execute arbitrary code.",
                node.lineno,
            ))

    def _check_mktemp(self, node):
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "tempfile"
            and node.func.attr == "mktemp"
        ):
            self.issues.append(make_issue(
                "InsecureTempFile",
                "tempfile.mktemp() can create race conditions and insecure "
                "temporary files.",
                node.lineno,
            ))


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/")
def home():
    return {"message": "CodeSentry AI backend is running!"}


@app.post("/analyze")
def analyze_code(request: CodeRequest):
    code = request.code

    # 1. Syntax check first — cannot build an AST if this fails
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        syntax_issues = [make_issue("SyntaxError", e.msg, e.lineno)]
        return {
            "status":  "error",
            "message": "Syntax error detected!",
            "score":   calculate_score(syntax_issues),
            "summary": calculate_summary(syntax_issues),
            "issues":  syntax_issues,
        }

    # 2. Run all checkers independently
    checkers = [
        VariableChecker(),
        SecurityChecker(),
        SecretChecker(),
        AdvancedSecurityChecker(),
        Batch2Checker(),
        Batch3Checker(),
    ]
    for checker in checkers:
        checker.visit(tree)

    # 3. Collect all raw issues from every checker
    raw_issues = []
    for checker in checkers:
        raw_issues.extend(checker.issues)

    # 4. Deduplicate then sort — score is calculated on the clean list
    issues = finalize_issues(raw_issues)

    if issues:
        return {
            "status":  "warning",
            "message": "Potential code issues detected!",
            "score":   calculate_score(issues),
            "summary": calculate_summary(issues),
            "issues":  issues,
        }

    return {
        "status":  "success",
        "message": "No issues detected!",
        "score":   calculate_score(issues),
        "summary": calculate_summary(issues),
        "issues":  [],
    }