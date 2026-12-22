# WikPoint — Design for v2

Status: proposal · Applies to: `WikPoint.py` (v1, single script) → `wikpoint` package (v2)

---

## 1. Why redesign

v1 is a good prototype: it shows the right instincts (local-only, clear severities, several scan surfaces). Before anyone can rely on it, though, four problems have to be fixed:

| Problem in v1 | Consequence |
|---|---|
| Findings are printed directly inside scanners | Results can't be saved, compared, filtered or fed to CI |
| Detection is mostly unanchored regex on raw text | Many false positives (any URL, any `localhost`), easy false negatives (encoded payloads, multi-line code) |
| Interactive menu is the only interface | Can't be scripted, used in pipelines or tested automatically |
| No tests, no config, no rule IDs | Nobody can tell whether a change made detection better or worse |

There are also correctness gaps: the README promises an HTTP-header scan that doesn't exist, `requests` is listed but unused, and the password "entropy" assumes random characters, so it overrates passwords made of words.

## 2. Goals and non-goals

**Goals**

1. **Trustworthy output.** Every finding has a stable rule ID, severity, confidence, evidence, location, CWE reference and remediation. If the tool can't tell, it says so instead of guessing.
2. **Usable in automation.** Non-interactive CLI, machine-readable output (JSON, SARIF), predictable exit codes, config file, baselines.
3. **Safe by default.** Offline unless a network scan is requested explicitly; secrets are never printed in full; active network scans only touch targets the user has declared in scope.
4. **Extensible.** Adding a check means adding one class and one test file. The core doesn't change.
5. **Few dependencies.** The core runs on the standard library only. Optional extras add capability (for example `wikpoint[http]`).

**Non-goals**

- Replacing a full SAST suite (Semgrep, CodeQL), a full port scanner (nmap) or a DAST tool (ZAP). WikPoint is a fast first-pass triage tool and should say so.
- Exploitation. WikPoint detects and explains; it never sends attack payloads.
- A GUI or web dashboard in v2. The JSON output makes one possible later.

## 3. Architecture

```
                ┌──────────────────────────────┐
  CLI / API ──► │  Engine                      │
                │  - loads config & scope      │
                │  - selects scanners/rules    │
                │  - runs with limits/timeouts │
                └──────┬───────────────┬───────┘
                       │               │
              ┌────────▼───┐     ┌─────▼──────────┐
              │ Scanners   │     │ Policy         │
              │ (targets)  │     │ - suppressions │
              │  ├ Rules   │     │ - baseline     │
              └────────┬───┘     │ - fail-on      │
                       │         └─────┬──────────┘
                       ▼               ▼
                 list[Finding] ──► Reporters (text · json · sarif · html)
```

Three rules hold the design together:

- **Scanners never print.** They return `Finding` objects. Only reporters format output.
- **Rules are data plus a function.** Metadata (ID, title, CWE, severity, remediation) is declared once and validated at load time.
- **The engine owns all side effects:** network access, file reading, timeouts, concurrency, scope checks.

### 3.1 Package layout

```
wikpoint/
  __init__.py
  __main__.py            # python -m wikpoint
  cli.py                 # argparse subcommands
  engine.py              # orchestration, limits, scope
  config.py              # .wikpoint.toml / pyproject [tool.wikpoint]
  model.py               # Finding, Severity, Confidence, Location, Evidence
  registry.py            # rule discovery and validation
  redact.py              # secret masking used by every reporter
  policy.py              # suppressions, baseline, fail-on
  scanners/
    url.py
    password.py
    code/
      walker.py          # file discovery, .gitignore, size/binary limits
      python_ast.py      # AST rules for .py
      generic_regex.py   # line rules for other languages
      secrets.py         # provider-specific + entropy secret detection
    net/
      ports.py           # async TCP connect scan
      tls.py             # certificate & protocol checks
      http_headers.py    # security headers & cookie flags
  reporters/
    text.py
    json.py
    sarif.py
  data/
    common_passwords.txt # top 10k, bundled
    rules.toml           # rule metadata
tests/
  fixtures/              # known-good and known-bad samples per rule
  test_<scanner>.py
pyproject.toml
```

### 3.2 Core data model

```python
from dataclasses import dataclass, field
from enum import IntEnum

class Severity(IntEnum):
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

class Confidence(IntEnum):
    LOW = 1      # heuristic, expect false positives
    MEDIUM = 2
    HIGH = 3     # structural match (AST, parsed header, verified format)

@dataclass(frozen=True)
class Location:
    target: str                 # file path, URL, host:port
    line: int | None = None
    column: int | None = None

@dataclass(frozen=True)
class Finding:
    rule_id: str                # e.g. "WP-PY-001"
    title: str
    severity: Severity
    confidence: Confidence
    location: Location
    message: str                # specific to this occurrence
    evidence: str = ""          # already redacted
    cwe: str | None = None      # e.g. "CWE-95"
    remediation: str = ""
    references: tuple[str, ...] = ()
    fingerprint: str = ""       # stable hash used for baselines
```

`PASS` stops being a severity. "Checks passed" goes in the report summary (`rules_run`, `rules_matched`), so findings only ever describe problems.

**Severity and confidence are separate on purpose.** `eval(user_input)` found by AST is HIGH severity / HIGH confidence. A string that merely looks like SQL is MEDIUM / LOW. Users filter on both (`--min-confidence medium`).

### 3.3 Rule interface

```python
class Rule(Protocol):
    meta: RuleMeta                      # id, title, severity, cwe, remediation, tags
    def applies_to(self, target: Target) -> bool: ...
    def check(self, target: Target, ctx: Context) -> Iterable[Finding]: ...
```

Rules register with a decorator. At startup the registry checks that IDs are unique, every rule has a CWE or an explicit `cwe=None`, every rule has at least one positive and one negative fixture, and every regex compiles. A rule that fails these checks stops the tool from loading. It is never skipped silently.

## 4. Scanners

### 4.1 Code and file scanner

v1 searches lines with regex. v2 uses three layers:

1. **File walker.** Respects `.gitignore` and `--exclude`. Skips binary files (NUL-byte sniff), files over 2 MB by default, and vendored folders (`node_modules`, `.venv`, `dist`). Doesn't follow symlinks out of the scan root. Reads files as UTF-8 with replacement.
2. **Python AST rules (high confidence).** Built on the standard `ast` module. This removes most v1 false positives:
   - `eval`/`exec` calls with a non-literal argument (WP-PY-001, CWE-95)
   - `subprocess.*(..., shell=True)` and `os.system` with non-literal input (CWE-78)
   - `pickle.load(s)`, `marshal.loads` (CWE-502)
   - `yaml.load` without `Loader=SafeLoader` (CWE-502)
   - `cursor.execute(f"...{x}")` or `"..." % x` / `.format` passed to `execute` (CWE-89). This targets the real SQL-injection pattern, not every SQL keyword.
   - `requests.*(verify=False)`, `ssl._create_unverified_context` (CWE-295)
   - `hashlib.md5/sha1` without `usedforsecurity=False` (CWE-327)
   - `random.*` whose result goes into names like `token`, `secret`, `nonce` (CWE-338)
   - `DEBUG = True`, `ALLOWED_HOSTS = ["*"]` at module level in settings-like files
   - `tempfile.mktemp`, `assert` used for access control, bare `except: pass` around auth code
3. **Generic regex rules (medium/low confidence)** for JS/TS, PHP, Go, Java, shell and config files: `innerHTML =`, `document.write`, `child_process.exec`, `dangerouslySetInnerHTML`, `Runtime.exec`, and so on. Every regex is anchored and bounded (no nested quantifiers) to avoid ReDoS. Tests include a performance check against a pathological input.

**Secrets detection** gets its own module because it matters most and goes wrong most often:

- Provider-specific patterns with known prefixes and checksums where possible (AWS `AKIA…`, GitHub `ghp_`/`github_pat_`, Slack `xox[bp]-`, Stripe `sk_live_`, private-key PEM headers, JWTs). HIGH confidence.
- Generic `secret = "..."` assignments are reported only if the value's Shannon entropy and length pass thresholds and it isn't a placeholder (`changeme`, `xxx`, `${VAR}`, `<your-key>`). MEDIUM confidence.
- **Evidence is always redacted** (`AKIA************WXYZ`). The full secret is never written to stdout, JSON, SARIF or logs.

Comments, docstrings and test fixtures can be downgraded by config, never ignored silently.

### 4.2 URL analyser

Parse once with `urllib.parse`, **then decode** (percent-decoding up to 2 rounds, HTML entities), and run checks on the normalised form. This closes v1's easiest bypass: encoded payloads.

Checks to keep (with corrected logic):
- Plain-HTTP scheme; credentials embedded in the URL (`user:pass@host`)
- `@` trick: `https://paypal.com@evil.io` (the real host is `evil.io`)
- IP literal hosts, including decimal and hex forms (`http://3232235777`)
- **IDN / punycode homographs:** hosts with `xn--` labels or mixed-script characters
- Open-redirect parameters, reported only when the value is itself an absolute URL or starts with `//`
- XSS, SQLi and traversal markers in decoded parameter values (LOW confidence: these suggest an attack attempt, not a vulnerability in the site)
- Tokens or keys in the query string (redacted)
- Lookalike-domain check against a small bundled list of high-value brands, using edit distance

Percent-encoding on its own is no longer flagged. It's normal.

### 4.3 Password auditor

- **Replace the character-set "entropy" formula** with a pattern-based guess estimate: split the password into dictionary words (bundled top-10k passwords plus common English words), keyboard runs, sequences, dates and repeats, then estimate guesses for the cheapest split. This is the zxcvbn approach. Either use the `zxcvbn` package as an optional extra or ship a small stdlib implementation.
- Report a crack-time estimate for an offline fast-hash attacker and an online throttled attacker, not just a label.
- **Optional breach check** (`--hibp`, off by default): Have I Been Pwned k-anonymity range API. Only the first 5 characters of the SHA-1 hash leave the machine. Document this clearly.
- The password is read only through `getpass` or stdin, never as a CLI argument (it would end up in shell history and the process list). It is never stored or logged. Reports describe it only by length and findings.

### 4.4 Network scanners (active: scope-gated)

These send traffic to other machines, so they come with safeguards:

- **Scope file required for non-local targets.** `--scope scope.txt` lists allowed hosts and CIDRs. Targets outside it are refused. `localhost` and RFC 1918 ranges can be allowed by a flag. An interactive run shows a one-time "I am authorised to test this target" confirmation, and the CLI needs `--i-am-authorized` the first time.
- **Rate limited and bounded:** default 100 concurrent connections, a configurable per-host delay, and a maximum of 1024 ports per run unless raised.

**Ports (`net/ports.py`):** asyncio TCP connect scan (no raw sockets, no admin rights needed). Optional banner read of the first 256 bytes with a short timeout, used only to identify the service. Risk is reported in context: Redis, MongoDB, Elasticsearch, Memcached or Docker API (2375) answering without authentication is HIGH. An open SSH port is INFO.

**TLS (`net/tls.py`):** standard `ssl` module. Checks certificate expiry (warns at 30 days), hostname mismatch, self-signed or untrusted chain, protocol versions offered (TLS 1.0/1.1 are flagged), weak ciphers, and missing OCSP stapling (INFO).

**HTTP headers (`net/http_headers.py`):** the mode the README already promises. Implemented with `urllib.request` so there's no hard dependency on `requests`. Checks:
- `Strict-Transport-Security` present, `max-age` ≥ 15552000, `includeSubDomains`
- `Content-Security-Policy` present and not trivially defeated (`unsafe-inline` together with `unsafe-eval`, `*` sources)
- `X-Content-Type-Options: nosniff`, `frame-ancestors` or `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`
- Cookies: `Secure`, `HttpOnly`, `SameSite` on session-looking cookies
- Information leaks: `Server` or `X-Powered-By` with version numbers
- CORS: `Access-Control-Allow-Origin: *` together with credentials, or an Origin that is reflected back
- HTTP→HTTPS redirect behaviour

Only one `GET`/`HEAD` request per URL. No crawling, no payloads.

## 5. Interface

### 5.1 CLI

```
wikpoint code   PATH...           [--lang py,js] [--exclude GLOB]
wikpoint url    URL...            [--stdin]
wikpoint password                 (prompts; or --stdin)
wikpoint ports  HOST [-p 1-1024]  --scope FILE
wikpoint tls    HOST[:PORT]       --scope FILE
wikpoint headers URL              --scope FILE
wikpoint rules  [--list|--show ID]
wikpoint interactive              (v1-style menu, built on the same engine)

Common options:
  -f, --format text|json|sarif     -o, --output FILE
  --min-severity LEVEL             --min-confidence LEVEL
  --fail-on LEVEL (default: high)  --baseline FILE  --update-baseline
  --config FILE                    -q / -v           --no-color
```

**Exit codes:** `0` = no findings at or above `--fail-on`; `1` = findings at or above the threshold; `2` = usage or config error; `3` = scan error (target unreachable, file unreadable). These codes let teams put WikPoint in CI.

Colour turns off automatically when stdout isn't a TTY, when `NO_COLOR` is set, or on Windows consoles without VT support.

### 5.2 Config (`.wikpoint.toml` or `[tool.wikpoint]` in pyproject)

```toml
fail_on = "high"
min_confidence = "medium"
exclude = ["tests/fixtures/**", "migrations/**"]

[rules]
disable = ["WP-GEN-019"]          # hardcoded URL
[rules.severity]
"WP-PY-011" = "low"               # md5 is used for cache keys here

[scope]
allow = ["10.0.0.0/24", "staging.example.com"]
```

### 5.3 Suppressions and baseline

- Inline suppression needs a rule ID and a reason: `# wikpoint: ignore[WP-PY-001] reason="literal only"`. A suppression without a reason is itself a LOW finding.
- `--baseline wikpoint-baseline.json` records fingerprints (rule + path + normalised code line, so it survives line shifts). Only **new** findings fail the build. This is how a legacy codebase adopts the tool without being swamped.

## 6. Engineering standards

- **Python 3.10+** (needed for `match` and `X | Y` types). Packaged with `pyproject.toml`; console entry point `wikpoint`.
- **Type-checked** with `mypy --strict`; linted and formatted with `ruff`.
- **Tests:** pytest. Every rule has at least one fixture that must match and one that must not. Golden-file tests cover the JSON and SARIF reporters. Property tests (hypothesis) check that the URL parser and redactor don't crash on arbitrary input. Coverage target: 90% on `model`, `engine`, `redact` and `policy`.
- **Detection quality is tracked:** a small benchmark corpus (OWASP samples plus clean popular projects) reports precision and recall per rule in CI. A change that drops precision fails review.
- **The tool's own security:** no `eval`, `exec`, `shell=True` or `pickle` anywhere in WikPoint (enforced by running WikPoint on itself in CI). Time and size limits on every file read and network call. Network scanners never follow redirects to hosts outside the scope.
- **Versioned rules:** rule IDs are permanent. A retired rule's ID is never reused. `CHANGELOG.md` records rule additions and changes in severity.
- **CI:** GitHub Actions on Windows, macOS and Linux for Python 3.10–3.13, plus a SARIF upload example for GitHub code scanning.

## 7. Migration from v1

| v1 | v2 |
|---|---|
| `scan_url` | `scanners/url.py`: adds decoding, `@` trick, IDN, decimal IPs; stops flagging plain percent-encoding |
| `scan_password` | `scanners/password.py`: pattern-based guess estimate, larger wordlist, optional HIBP |
| `scan_code` / `scan_file` | `scanners/code/*`: AST for Python, bounded regex elsewhere, separate secrets module |
| `scan_ports` | `scanners/net/ports.py`: async, scope-gated, context-aware risk |
| *(missing)* | `scanners/net/http_headers.py`, `scanners/net/tls.py` |
| menu | `wikpoint interactive`, on top of the same engine |
| `PASS` severity | removed; summary shows rules run vs matched |

v1 bugs to fix along the way: the code-paste prompt needs two blank lines; the password audit returns early on a common password and skips the summary; the README lists modes and a dependency that don't exist.

## 8. Delivery plan

| Phase | Scope | Done when |
|---|---|---|
| **1. Foundation** | Package layout, `model`, `registry`, `engine`, text and JSON reporters, CLI skeleton, exit codes, pytest/ruff/mypy/CI | v1 checks ported as-is behind the new model; tests green on 3 OSes |
| **2. Code quality** | Python AST rules, secrets module with redaction, file walker, config, suppressions, baseline, SARIF | Precision ≥ 80% on the benchmark corpus; runs on its own repo with zero HIGH findings |
| **3. Web surface** | URL analyser v2, HTTP headers, TLS, scope enforcement | Scope refusal is tested; headers checks match a reference site set |
| **4. Network & password** | Async port scan, banner ID, pattern-based password estimator, optional HIBP | Port scan of /24 × top-100 ports under 30 s with default limits |
| **5. Polish** | `interactive` mode, HTML report, docs site, PyPI release | `pipx install wikpoint` works; README matches behaviour |

Each phase ships on its own and leaves the tool usable.
