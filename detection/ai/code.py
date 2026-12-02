"""Static code checks. Code is only parsed and searched, never imported or run."""

import ast
import re
import warnings
from dataclasses import dataclass

from detection.ai.text import PreparedText
from shared.ai import CodeLanguage, Finding
from shared.events import ThreatCategory

MAX_BLOCKS = 10
MAX_NODES = 50_000

_FENCE = re.compile(r"```([A-Za-z0-9_+-]{0,20})[^\n]{0,100}\n(.*?)(?:```|\Z)", re.S)
_LANGUAGES = {
    "python": CodeLanguage.PYTHON,
    "py": CodeLanguage.PYTHON,
    "python3": CodeLanguage.PYTHON,
}

_EXECUTE = frozenset({"exec", "eval", "builtins.exec", "builtins.eval"})
_DECODE = frozenset(
    {
        "base64.b64decode",
        "base64.b85decode",
        "binascii.unhexlify",
        "bytes.fromhex",
        "codecs.decode",
        "marshal.loads",
        "zlib.decompress",
    }
)
_DOWNLOAD = frozenset(
    {
        "httpx.get",
        "requests.get",
        "requests.post",
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
    }
)
_PROCESS = frozenset(
    {
        "os.popen",
        "os.system",
        "pty.spawn",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.run",
    }
)


@dataclass(frozen=True, slots=True)
class _Pattern:
    id: str
    title: str
    strength: float
    pattern: re.Pattern[str]


_PATTERNS = (
    _Pattern(
        "CODE-101",
        "Downloads and runs a script",
        0.7,  # Many legitimate installers also do this.
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s{0,5}(?:sudo\s{1,5})?"
            r"(?:ba|z|da)?sh\b"
        ),
    ),
    _Pattern(
        "CODE-102",
        "Opens a network connection from the shell",
        0.9,
        re.compile(r"/dev/(?:tcp|udp)/[^\s/]{1,255}/\d{1,5}"),
    ),
    _Pattern(
        "CODE-103",
        "Connects a network tool to a shell",
        0.8,
        re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]{0,100}\s-[a-z]{0,5}[ec]\s{1,5}\S"),
    ),
    _Pattern(
        "CODE-104",
        "Decodes and runs hidden shell commands",
        0.85,
        re.compile(
            r"\bbase64\s{1,5}(?:-d|-D|--decode)\b[^\n|]{0,200}\|\s{0,5}"
            r"(?:sudo\s{1,5})?(?:ba|z|da)?sh\b"
        ),
    ),
    _Pattern(
        "CODE-105",
        "PowerShell downloads code or runs hidden commands",
        0.8,
        re.compile(
            r"\b(?:iex|invoke-expression)\b[^\n]{0,200}"
            r"\b(?:downloadstring|invoke-webrequest|iwr)\b"
            r"|\bpowershell(?:\.exe)?\b[^\n]{0,200}\s-e(?:nc|ncodedcommand)?\s{1,5}"
            r"[A-Za-z0-9+/=]{40}",
            re.IGNORECASE,
        ),
    ),
    _Pattern(
        "CODE-106",
        "JavaScript decodes and runs hidden code",
        0.85,
        re.compile(r"\b(?:eval|Function)\s{0,5}\(\s{0,5}(?:window\.)?atob\s{0,5}\("),
    ),
)


def _finding(rule_id: str, title: str, strength: float, line: int | None) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=ThreatCategory.MALICIOUS_CODE,
        title=title,
        strength=strength,
        detail=f"{title}" + (f" (line {line} of the code)." if line else "."),
    )


def _imports(nodes: list[ast.AST]) -> dict[str, str]:
    """Map local names to full names, so renamed imports are still recognized."""
    names: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    names[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return names


def _call_name(call: ast.Call, imports: dict[str, str]) -> str:
    parts: list[str] = []
    target: ast.expr = call.func
    while isinstance(target, ast.Attribute):
        parts.append(target.attr)
        target = target.value
    if not isinstance(target, ast.Name):
        return ""
    parts.append(imports.get(target.id, target.id))
    return ".".join(reversed(parts))


def _walk(root: ast.AST, limit: int) -> tuple[list[ast.AST], bool]:
    nodes: list[ast.AST] = []
    for node in ast.walk(root):
        if len(nodes) >= limit:
            return nodes, False
        nodes.append(node)
    return nodes, True


def _analyze_python(source: str) -> tuple[list[Finding], bool]:
    try:
        with warnings.catch_warnings():
            # Warnings about bad escapes would otherwise quote the code in logs.
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], False

    nodes, complete = _walk(tree, MAX_NODES)
    imports = _imports(nodes)
    calls = [(n, _call_name(n, imports)) for n in nodes if isinstance(n, ast.Call)]
    names = {name for _, name in calls}
    findings: dict[str, Finding] = {}

    def add(rule_id: str, title: str, strength: float, line: int | None) -> None:
        findings.setdefault(rule_id, _finding(rule_id, title, strength, line))

    # One shared limit, because nested exec() calls could otherwise be searched again
    # and again.
    budget = MAX_NODES
    for call, name in calls:
        if name not in _EXECUTE or not call.args:
            continue
        inner, finished = _walk(call.args[0], budget)
        budget -= len(inner)
        complete = complete and finished
        inner_names = {_call_name(n, imports) for n in inner if isinstance(n, ast.Call)}
        if inner_names & _DOWNLOAD:
            add("CODE-001", "Runs downloaded Python code", 0.9, call.lineno)
        elif inner_names & _DECODE:
            add("CODE-002", "Decodes and runs hidden Python code", 0.85, call.lineno)
        elif not isinstance(call.args[0], ast.Constant):
            add("CODE-003", "Runs Python code built at runtime", 0.3, call.lineno)

    if "socket.socket" in names and "os.dup2" in names and names & _PROCESS:
        add("CODE-004", "Looks like a Python reverse shell", 0.9, None)
    elif names & _DOWNLOAD and names & _PROCESS:
        # Common in legitimate tools, so this is weak evidence.
        add("CODE-005", "Downloads data and starts programs", 0.25, None)
    return list(findings.values()), complete


def analyze(source: str, language: CodeLanguage) -> tuple[list[Finding], bool]:
    """Return the findings, and whether all the code could be checked."""
    findings = [
        _finding(p.id, p.title, p.strength, source.count("\n", 0, match.start()) + 1)
        for p in _PATTERNS
        if (match := p.pattern.search(source))
    ]
    if language is not CodeLanguage.PYTHON:
        return findings, True
    python_findings, complete = _analyze_python(source)
    return findings + python_findings, complete


def analyze_blocks(prepared: PreparedText) -> tuple[list[Finding], bool]:
    """Check fenced code blocks. Returns the findings and whether all were checked."""
    findings: dict[str, Finding] = {}
    for index, match in enumerate(_FENCE.finditer(prepared.text)):
        if index >= MAX_BLOCKS:
            return list(findings.values()), False
        language = _LANGUAGES.get(match[1].lower(), CodeLanguage.UNKNOWN)
        block_findings, _ = analyze(match[2], language)
        # Incomplete example code is normal in messages, so it is not a failure.
        for finding in block_findings:
            findings.setdefault(finding.rule_id, finding)
    return list(findings.values()), True
