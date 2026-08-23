import { useState, useEffect, useRef, useCallback } from "react";
import "./App.css";

// ── Types ─────────────────────────────────────────────────────────────────────

type Severity = "HIGH" | "MEDIUM" | "LOW";

interface Issue {
  type: string;
  severity: Severity;
  message: string;
  suggestion: string;
  line: number;
}

interface AnalysisResult {
  status: string;
  score: number;
  summary: {
    total_issues: number;
    high: number;
    medium: number;
    low: number;
  };
  issues: Issue[];
}

const SEV_ORDER: Record<Severity, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };

// ── Example snippets ──────────────────────────────────────────────────────────

interface ExampleDef {
  label: string;
  code: string;
}

const EXAMPLES: Record<"clean" | "undefined" | "security", ExampleDef> = {
  clean: {
    label: "Clean example",
    code: `def calculate_total(items):
    return sum(items)
`,
  },
  undefined: {
    label: "Undefined variable",
    code: `def calculate_total():
    return sum(items)
`,
  },
  security: {
    label: "Security issue",
    code: `import subprocess
import yaml

# Hardcoded secret — should use env vars
api_key = "sk-prod-abc123secret"

def run_query(user_id):
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    return query

def load_config(data):
    return yaml.load(data)   # unsafe loader

subprocess.run(user_cmd, shell=True)
`,
  },
};

type ExampleKey = keyof typeof EXAMPLES;

// ── API ───────────────────────────────────────────────────────────────────────

async function analyzeCode(code: string): Promise<AnalysisResult> {
  const response = await fetch("http://localhost:8000/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code }),
  });
  if (!response.ok) throw new Error(`API error ${response.status}`);
  return await response.json();
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function scoreColor(s: number | null): string {
  if (s === null) return "var(--text-dim)";
  if (s >= 80) return "var(--green)";
  if (s >= 50) return "var(--amber)";
  return "var(--red)";
}

function scoreLabel(s: number | null): string {
  if (s === null) return "Not analyzed";
  if (s >= 80) return "Secure";
  if (s >= 50) return "Moderate";
  return "Critical";
}

function sevClass(severity: Severity): string {
  return `sev-${severity.toLowerCase()}`;
}

function sevLabel(severity: Severity): string {
  if (severity === "MEDIUM") return "MED";
  return severity;
}

function isMac(): boolean {
  if (typeof navigator === "undefined") return false;
  return /Mac|iPod|iPhone|iPad/.test(navigator.platform ?? navigator.userAgent ?? "");
}

// ── Icons ─────────────────────────────────────────────────────────────────────

function PlayIcon() {
  return (
    <svg viewBox="0 0 16 16" width="11" height="11" fill="currentColor" aria-hidden="true">
      <path d="M4.5 3.2l8 4.8-8 4.8V3.2z" />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" width="14" height="14" aria-hidden="true">
      <path
        d="M12 2L4 6v5c0 5 3.5 9.5 8 11 4.5-1.5 8-6 8-11V6L12 2z"
        stroke="currentColor" strokeWidth="1.75" strokeLinejoin="round"
        fill="rgba(99,102,241,0.1)"
      />
      <path d="M8.5 12l2.5 2.5 4.5-5" stroke="currentColor" strokeWidth="1.75"
        strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function SunIcon() {
  return (
    <svg viewBox="0 0 16 16" fill="none" width="11" height="11" aria-hidden="true">
      <circle cx="8" cy="8" r="3" stroke="currentColor" strokeWidth="1.3" />
      <path d="M8 1v2M8 13v2M1 8h2M13 8h2M3.2 3.2l1.4 1.4M11.4 11.4l1.4 1.4M3.2 12.8l1.4-1.4M11.4 4.6l1.4-1.4"
        stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
    </svg>
  );
}

function MoonIcon() {
  return (
    <svg viewBox="0 0 16 16" fill="none" width="11" height="11" aria-hidden="true">
      <path d="M13.5 9A6 6 0 017 2.5a6 6 0 100 11 6 6 0 006.5-4.5z"
        stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
    </svg>
  );
}

function TrashIcon() {
  return (
    <svg viewBox="0 0 16 16" fill="none" width="11" height="11" aria-hidden="true">
      <path d="M2.5 4.5h11M6 4.5V3a1 1 0 011-1h2a1 1 0 011 1v1.5M6.5 7.5v4M9.5 7.5v4M3.5 4.5l.6 8a1 1 0 001 .9h5.8a1 1 0 001-.9l.6-8"
        stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function ChevronIcon() {
  return (
    <svg viewBox="0 0 12 12" fill="none" width="9" height="9" aria-hidden="true">
      <path d="M3 4.5L6 7.5L9 4.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

// ── Sidebar ───────────────────────────────────────────────────────────────────

function Sidebar({ result, loading, onAnalyze, codeEmpty, theme, onThemeToggle }: {
  result: AnalysisResult | null;
  loading: boolean;
  onAnalyze: () => void;
  codeEmpty: boolean;
  theme: string;
  onThemeToggle: () => void;
}) {
  const score = result?.score ?? null;
  const s = result?.summary;
  const color = scoreColor(score);
  const shortcutHint = isMac() ? "⌘ Enter" : "Ctrl Enter";

  return (
    <aside className="sidebar" role="complementary" aria-label="CodeSentry controls">
      <div className="sb-brand">
        <div className="sb-logo"><ShieldIcon /></div>
        <div>
          <div className="sb-name">CodeSentry</div>
          <div className="sb-sub">Security Analyzer</div>
        </div>
      </div>

      <div className="sb-score">
        <span className="sb-section-label">Security Score</span>
        <div className="score-display">
          <span className="score-num" style={{ color }}>
            {score === null ? "—" : score}
          </span>
          {score !== null && <span className="score-denom">/100</span>}
        </div>
        <div className="score-label" style={{ color, marginBottom: 10 }}>
          {scoreLabel(score)}
        </div>
        <div
          className="score-bar"
          role="meter"
          aria-valuenow={score ?? 0}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={`Security score: ${score ?? 0} out of 100`}
        >
          <div className="score-bar-fill" style={{ width: `${score ?? 0}%`, background: color }} />
        </div>
      </div>

      <div className="sb-breakdown">
        <span className="sb-section-label">Issue Breakdown</span>
        <div className="breakdown-grid">
          <div className="bd-cell">
            <div className="bd-val">{s ? s.total_issues : "—"}</div>
            <div className="bd-lbl">Total</div>
          </div>
          <div className="bd-cell is-high">
            <div className="bd-val">{s ? s.high : "—"}</div>
            <div className="bd-lbl">Critical</div>
          </div>
          <div className="bd-cell is-medium">
            <div className="bd-val">{s ? s.medium : "—"}</div>
            <div className="bd-lbl">Medium</div>
          </div>
          <div className="bd-cell">
            <div className="bd-val">{s ? s.low : "—"}</div>
            <div className="bd-lbl">Low</div>
          </div>
        </div>
      </div>

      <button
        className={`run-btn${loading ? " loading" : ""}`}
        onClick={onAnalyze}
        disabled={loading || codeEmpty}
        aria-busy={loading}
        aria-label={`Run Analysis (${shortcutHint})`}
        title={`Run Analysis (${shortcutHint})`}
      >
        {loading
          ? <><span className="spinner" aria-hidden="true" /><span>Analyzing…</span></>
          : <><PlayIcon /><span>Run Analysis</span></>}
      </button>
      {!loading && <div className="run-hint" aria-live="polite">{shortcutHint} to run</div>}

      <div className="sb-footer">
        <span className="sb-footer-meta">AST · Python Engine</span>
        <button className="theme-toggle" onClick={onThemeToggle} aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}>
          {theme === "dark" ? <SunIcon /> : <MoonIcon />}
          {theme === "dark" ? "Light" : "Dark"}
        </button>
      </div>
    </aside>
  );
}

// ── Editor pane ───────────────────────────────────────────────────────────────

function EditorPane({
  code,
  onChange,
  onClear,
  onLoadExample,
  textareaRef,
}: {
  code: string;
  onChange: (v: string) => void;
  onClear: () => void;
  onLoadExample: (key: ExampleKey) => void;
  textareaRef: React.RefObject<HTMLTextAreaElement | null>;
}) {
  const [examplesOpen, setExamplesOpen] = useState(false);
  const examplesRef = useRef<HTMLDivElement | null>(null);
  const lineNumsRef = useRef<HTMLDivElement | null>(null);
  const editorBodyRef = useRef<HTMLDivElement | null>(null);

  const lines = code === "" ? 1 : code.split("\n").length;
  const codeEmpty = code.trim() === "";

  // Close dropdown on outside click
  useEffect(() => {
    if (!examplesOpen) return;
    const handleClick = (e: MouseEvent) => {
      if (examplesRef.current && !examplesRef.current.contains(e.target as Node)) {
        setExamplesOpen(false);
      }
    };
    document.addEventListener("mousedown", handleClick);
    return () => document.removeEventListener("mousedown", handleClick);
  }, [examplesOpen]);

  // Sync line numbers scroll with textarea scroll
  useEffect(() => {
    const ta = textareaRef.current;
    const ln = lineNumsRef.current;
    if (!ta || !ln) return;
    const onScroll = () => { ln.scrollTop = ta.scrollTop; };
    ta.addEventListener("scroll", onScroll, { passive: true });
    return () => ta.removeEventListener("scroll", onScroll);
  }, [textareaRef]);

  const handleSelectExample = (key: ExampleKey) => {
    onLoadExample(key);
    setExamplesOpen(false);
  };

  // Tab / Shift+Tab handling
  const handleKeyDown = useCallback((e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key !== "Tab") return;
    e.preventDefault();
    const ta = e.currentTarget;
    const start = ta.selectionStart;
    const end = ta.selectionEnd;
    const value = ta.value;

    if (!e.shiftKey) {
      // Insert 4 spaces at caret (or before each selected line)
      if (start === end) {
        const next = value.slice(0, start) + "    " + value.slice(end);
        onChange(next);
        requestAnimationFrame(() => {
          ta.selectionStart = ta.selectionEnd = start + 4;
        });
      } else {
        // Indent each line in selection
        const lineStart = value.lastIndexOf("\n", start - 1) + 1;
        const lineEnd = value.indexOf("\n", end - 1);
        const slice = value.slice(lineStart, lineEnd === -1 ? undefined : lineEnd);
        const indented = slice.split("\n").map(l => "    " + l).join("\n");
        const next = value.slice(0, lineStart) + indented + (lineEnd === -1 ? "" : value.slice(lineEnd));
        const addedChars = indented.length - slice.length;
        onChange(next);
        requestAnimationFrame(() => {
          ta.selectionStart = start + 4;
          ta.selectionEnd = end + addedChars;
        });
      }
    } else {
      // Shift+Tab: remove up to 4 leading spaces from current line
      const lineStart = value.lastIndexOf("\n", start - 1) + 1;
      const lineContent = value.slice(lineStart);
      const spaces = lineContent.match(/^ {1,4}/)?.[0].length ?? 0;
      if (spaces === 0) return;
      const next = value.slice(0, lineStart) + value.slice(lineStart + spaces);
      onChange(next);
      requestAnimationFrame(() => {
        const newPos = Math.max(lineStart, start - spaces);
        ta.selectionStart = ta.selectionEnd = newPos;
      });
    }
  }, [onChange]);

  return (
    <div className="pane editor-pane">
      <div className="pane-header">
        <div className="pane-title-group">
          <span className="pane-eyebrow">Input</span>
          <span className="pane-title">analysis.py</span>
        </div>
        <span className="lang-badge">
          <svg viewBox="0 0 14 14" width="11" height="11" fill="currentColor" aria-hidden="true">
            <path d="M7 1C5 1 4 1.7 4 2.5v1h3v.5H2.5C1 4 0 5.2 0 7s1 3 2.5 3H4V9c0-.8.7-1.5 3-1.5S10 8.2 10 9v3.5C10 13.3 9 14 7 14S4 13.3 4 12.5v-1h3V11h2.5c1.5 0 2.5-1.2 2.5-3S10.5 5 9 5V6.5C9 7.3 8.3 8 7 8S5 7.3 5 6.5V2.5C5 1.7 6 1 7 1z" />
          </svg>
          Python 3
        </span>
      </div>

      <div className="editor-chrome">
        <div className="editor-titlebar">
          <span className="chrome-path">~/workspace/analysis.py</span>
          <div className="editor-toolbar-actions">
            <div className="examples-menu" ref={examplesRef}>
              <button
                className="tool-btn"
                onClick={() => setExamplesOpen(o => !o)}
                aria-haspopup="listbox"
                aria-expanded={examplesOpen}
                aria-label="Load example code"
              >
                Examples <ChevronIcon />
              </button>
              {examplesOpen && (
                <div className="examples-dropdown" role="listbox" aria-label="Example code snippets">
                  {(Object.keys(EXAMPLES) as ExampleKey[]).map(key => (
                    <button
                      key={key}
                      className="examples-dropdown-item"
                      role="option"
                      onClick={() => handleSelectExample(key)}
                    >
                      {EXAMPLES[key].label}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <button
              className="tool-btn tool-btn-danger"
              onClick={onClear}
              disabled={codeEmpty}
              title="Clear code and results"
              aria-label="Clear code and results"
            >
              <TrashIcon /> Clear
            </button>
          </div>
        </div>

        <div className="editor-body" ref={editorBodyRef}>
          <div className="line-nums" ref={lineNumsRef} aria-hidden="true">
            {Array.from({ length: lines }, (_, i) => (
              <span key={i + 1}>{i + 1}</span>
            ))}
          </div>
          <textarea
            ref={textareaRef}
            className="code-ta"
            value={code}
            onChange={e => onChange(e.target.value)}
            onKeyDown={handleKeyDown}
            spellCheck={false}
            placeholder="# Paste Python code here…"
            aria-label="Python code editor"
            aria-multiline="true"
            autoCapitalize="off"
            autoCorrect="off"
          />
        </div>
      </div>

      <div className="editor-meta" role="status" aria-live="polite" aria-atomic="true">
        <span>{lines} line{lines !== 1 ? "s" : ""}</span>
        <span>{code.length} char{code.length !== 1 ? "s" : ""}</span>
        <span>UTF-8</span>
      </div>
    </div>
  );
}

// ── Results pane ──────────────────────────────────────────────────────────────

function ResultsPane({ result, loading, error, onRetry }: {
  result: AnalysisResult | null;
  loading: boolean;
  error: boolean;
  onRetry: () => void;
}) {
  const [selected, setSelected] = useState<number | null>(null);
  const activeRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => { setSelected(null); }, [result]);

  useEffect(() => {
    if (selected !== null && activeRef.current) {
      activeRef.current.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }, [selected]);

  const sorted = result
    ? [...result.issues].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity])
    : [];

  const badgeClass = result
    ? (result.summary.total_issues === 0 ? "badge-ok"
      : result.summary.high > 0 ? "badge-issues" : "badge-warn")
    : "";

  const badgeText = result
    ? (result.summary.total_issues === 0
      ? "✓ Clean"
      : `${result.summary.total_issues} issue${result.summary.total_issues !== 1 ? "s" : ""} found`)
    : "";

  return (
    <div className="pane results-pane">
      <div className="pane-header">
        <div className="pane-title-group">
          <span className="pane-eyebrow">Output</span>
          <span className="pane-title">Findings</span>
        </div>
        {result && !loading && (
          <span className={`status-badge ${badgeClass}`} role="status">{badgeText}</span>
        )}
      </div>

      <div className="results-scroll" role="region" aria-label="Analysis results" aria-live="polite">

        {/* Loading */}
        {loading && (
          <div className="state-view" role="status" aria-label="Analyzing code">
            <div className="ring" aria-hidden="true" />
            <p className="state-ttl">Analyzing code…</p>
            <p className="state-sub">Running security and static analysis checks</p>
          </div>
        )}

        {/* Error */}
        {error && !loading && (
          <div className="state-view" role="alert">
            <div className="state-icon err" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" width="36" height="36">
                <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="1.5" />
                <path d="M12 8v4M12 16h.01" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" />
              </svg>
            </div>
            <p className="state-ttl err">Unable to connect</p>
            <p className="state-sub">
              Unable to connect to the CodeSentry backend.
              Make sure the FastAPI server is running on port 8000.
            </p>
            <button className="retry-btn" onClick={onRetry} aria-label="Retry analysis">Retry</button>
          </div>
        )}

        {/* Empty / waiting */}
        {!loading && !error && !result && (
          <div className="state-view">
            <div className="state-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" width="36" height="36">
                <circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="1.25" strokeDasharray="3 2.5" />
                <path d="M8 12h8M12 8v8" stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" />
              </svg>
            </div>
            <p className="state-ttl">No results yet</p>
            <p className="state-sub">Paste Python code in the editor and click Run Analysis.</p>
          </div>
        )}

        {/* Success — no issues */}
        {!loading && !error && result && result.summary.total_issues === 0 && (
          <div className="state-view" role="status">
            <div className="state-icon ok" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" width="36" height="36">
                <path d="M12 2L4 6v5c0 4.5 3.3 8.7 8 9.9 4.7-1.2 8-5.4 8-9.9V6L12 2z"
                  stroke="currentColor" strokeWidth="1.5" fill="rgba(34,197,94,0.07)" />
                <path d="M8.5 12l2.5 2.5 4.5-5" stroke="currentColor" strokeWidth="1.75"
                  strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <p className="state-ttl ok">No issues detected</p>
            <p className="state-sub">Your code passed all current CodeSentry checks.</p>
          </div>
        )}

        {/* Warning banner */}
        {!loading && !error && result && sorted.length > 0 && (
          <div className="warning-banner" role="alert">
            <svg viewBox="0 0 16 16" fill="none" width="13" height="13" aria-hidden="true">
              <path d="M8 2L1.5 13.5h13L8 2z" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" fill="rgba(245,158,11,0.12)" />
              <path d="M8 7v3M8 11.5h.01" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
            </svg>
            <span>Potential code issues detected</span>
          </div>
        )}

        {/* Issue list */}
        {!loading && !error && result && sorted.length > 0 && (
          <>
            <div className="tbl-head" role="row">
              <span className="th" role="columnheader">#</span>
              <span className="th" role="columnheader">Sev</span>
              <span className="th th-type" role="columnheader">Type</span>
              <span className="th" role="columnheader">Finding</span>
              <span className="th right" role="columnheader">Line</span>
            </div>

            {sorted.map((issue, i) => {
              const isActive = selected === i;
              return (
                <div
                  key={i}
                  className={`issue-block${isActive ? " active" : ""}`}
                  ref={isActive ? activeRef : null}
                >
                  <button
                    className="issue-row"
                    onClick={() => setSelected(isActive ? null : i)}
                    aria-expanded={isActive}
                    aria-label={`${issue.severity} severity: ${issue.type} — ${issue.message} at line ${issue.line}. Click to ${isActive ? "collapse" : "expand"} details.`}
                  >
                    <span className="r-idx" aria-hidden="true">{String(i + 1).padStart(2, "0")}</span>
                    <span className={`sev-pill ${sevClass(issue.severity)}`} title={issue.severity}>
                      {sevLabel(issue.severity)}
                    </span>
                    <span className="r-type">{issue.type}</span>
                    <span className="r-msg">{issue.message}</span>
                    <span className="r-line">L{issue.line}</span>
                  </button>

                  {isActive && (
                    <div className="issue-detail" role="region" aria-label={`Details for issue ${i + 1}`}>
                      <span className="detail-line-badge">Line {issue.line}</span>
                      <p className="detail-message">{issue.message}</p>
                      <div className="detail-suggestion">
                        <span className="suggestion-label">Suggestion</span>
                        <span className="suggestion-text">{issue.suggestion}</span>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </>
        )}
      </div>
    </div>
  );
}

// ── App ───────────────────────────────────────────────────────────────────────

const MIN_PANEL_PERCENT = 25;
const MAX_PANEL_PERCENT = 75;
const DESKTOP_BREAKPOINT = 900;

export default function App() {
  const [code, setCode]       = useState("");
  const [result, setResult]   = useState<AnalysisResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState(false);
  const [theme, setTheme]     = useState<"dark" | "light">("dark");

  const [editorWidth, setEditorWidth] = useState(50);
  const [isDragging, setIsDragging]   = useState(false);
  const workspaceRef  = useRef<HTMLDivElement | null>(null);
  const isDraggingRef = useRef(false);
  const textareaRef   = useRef<HTMLTextAreaElement | null>(null);

  // Auto-focus editor on mount
  useEffect(() => {
    textareaRef.current?.focus();
  }, []);

  const toggleTheme = useCallback(() => setTheme(t => t === "dark" ? "light" : "dark"), []);

  // ── Resize handle ──────────────────────────────────────────────────────────

  const handleDividerMouseDown = useCallback((e: React.MouseEvent) => {
    if (window.innerWidth < DESKTOP_BREAKPOINT) return;
    e.preventDefault();
    isDraggingRef.current = true;
    setIsDragging(true);
  }, []);

  useEffect(() => {
    if (!isDragging) return;
    const prevCursor = document.body.style.cursor;
    const prevSelect = document.body.style.userSelect;
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
    return () => {
      document.body.style.cursor = prevCursor;
      document.body.style.userSelect = prevSelect;
    };
  }, [isDragging]);

  useEffect(() => {
    const onMouseMove = (e: MouseEvent) => {
      if (!isDraggingRef.current || !workspaceRef.current) return;
      const rect = workspaceRef.current.getBoundingClientRect();
      const pct = ((e.clientX - rect.left) / rect.width) * 100;
      setEditorWidth(Math.min(MAX_PANEL_PERCENT, Math.max(MIN_PANEL_PERCENT, pct)));
    };
    const onMouseUp = () => {
      if (!isDraggingRef.current) return;
      isDraggingRef.current = false;
      setIsDragging(false);
    };
    window.addEventListener("mousemove", onMouseMove);
    window.addEventListener("mouseup", onMouseUp);
    return () => {
      window.removeEventListener("mousemove", onMouseMove);
      window.removeEventListener("mouseup", onMouseUp);
    };
  }, []);

  // ── Code change / clear / examples ────────────────────────────────────────

  const codeEmpty = code.trim() === "";

  const handleCodeChange = useCallback((value: string) => {
    setCode(value);
    // Clear stale result/error whenever code changes
    setResult(null);
    setError(false);
  }, []);

  const handleClear = useCallback(() => {
    setCode("");
    setResult(null);
    setError(false);
    // Re-focus editor after clear
    requestAnimationFrame(() => textareaRef.current?.focus());
  }, []);

  const handleLoadExample = useCallback((key: ExampleKey) => {
    handleCodeChange(EXAMPLES[key].code);
  }, [handleCodeChange]);

  // ── Run analysis ───────────────────────────────────────────────────────────

  const runAnalysis = useCallback(async () => {
    if (loading || code.trim() === "") return;
    setLoading(true);
    setError(false);
    setResult(null);
    try {
      const data = await analyzeCode(code);
      setResult(data);
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  }, [code, loading]);

  // ── Keyboard shortcut: Cmd/Ctrl + Enter ───────────────────────────────────

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        e.preventDefault();
        if (!loading && !codeEmpty) runAnalysis();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [runAnalysis, loading, codeEmpty]);

  // ── Render ─────────────────────────────────────────────────────────────────

  return (
    <div className="app" data-theme={theme}>
      <Sidebar
        result={result}
        loading={loading}
        onAnalyze={runAnalysis}
        codeEmpty={codeEmpty}
        theme={theme}
        onThemeToggle={toggleTheme}
      />
      <div
        className="workspace"
        ref={workspaceRef}
        style={{ gridTemplateColumns: `${editorWidth}% 6px 1fr` }}
      >
        <EditorPane
          code={code}
          onChange={handleCodeChange}
          onClear={handleClear}
          onLoadExample={handleLoadExample}
          textareaRef={textareaRef}
        />
        <div
          className={`resize-handle${isDragging ? " dragging" : ""}`}
          onMouseDown={handleDividerMouseDown}
          role="separator"
          aria-orientation="vertical"
          aria-label="Drag to resize editor and results panels"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "ArrowLeft") setEditorWidth(w => Math.max(MIN_PANEL_PERCENT, w - 5));
            if (e.key === "ArrowRight") setEditorWidth(w => Math.min(MAX_PANEL_PERCENT, w + 5));
          }}
        />
        <ResultsPane result={result} loading={loading} error={error} onRetry={runAnalysis} />
      </div>
    </div>
  );
}