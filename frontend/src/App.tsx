import { useState } from "react";
import "./App.css";

// ── Types ────────────────────────────────────────────────────────────────────

type Severity = "HIGH" | "MEDIUM" | "LOW";

interface Issue {
  type: string;
  severity: Severity;
  message: string;
  suggestion: string;
  line: number;
}

interface AnalysisSummary {
  total_issues: number;
  high: number;
  medium: number;
  low: number;
}

interface AnalysisResult {
  status: string;
  message: string;
  score: number;
  summary: AnalysisSummary;
  issues: Issue[];
}

type AppState = "idle" | "loading" | "success" | "error";

const EXAMPLE_CODE = `def calculate_total(items):\n    return sum(items)`;

// ── Sub-components ────────────────────────────────────────────────────────────

function Header() {
  return (
    <header className="header">
      <div className="header-inner">
        <div className="header-brand">
          <span className="brand-icon">⬡</span>
          <div className="brand-text">
            <span className="brand-name">CodeSentry</span>
            <span className="brand-sub">
              Intelligent Code Analysis &amp; Security Review
            </span>
          </div>
        </div>
        <div className="header-badge">
          <span className="badge-dot" />
          Static Analysis
        </div>
      </div>
    </header>
  );
}

function FeatureCard({
  symbol,
  title,
  description,
}: {
  symbol: string;
  title: string;
  description: string;
}) {
  return (
    <div className="feature-card">
      <span className="feature-symbol">{symbol}</span>
      <h3 className="feature-title">{title}</h3>
      <p className="feature-desc">{description}</p>
    </div>
  );
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`severity-badge severity-${severity.toLowerCase()}`}>
      {severity}
    </span>
  );
}

function IssueCard({ issue }: { issue: Issue }) {
  return (
    <div className={`issue-card issue-${issue.severity.toLowerCase()}`}>
      <div className="issue-header">
        <span className="issue-type">{issue.type}</span>
        <SeverityBadge severity={issue.severity} />
        <span className="issue-line">Line {issue.line}</span>
      </div>
      <p className="issue-message">{issue.message}</p>
      <div className="issue-suggestion">
        <span className="suggestion-label">Fix →</span>
        <span className="suggestion-text">{issue.suggestion}</span>
      </div>
    </div>
  );
}

function ScoreMeter({ score }: { score: number }) {
  const color =
    score >= 80 ? "var(--green)" : score >= 60 ? "var(--amber)" : "var(--red)";
  return (
    <div className="score-meter">
      <div className="score-readout" style={{ color }}>
        <span className="score-bracket">[</span>
        <span className="score-value">{score}</span>
        <span className="score-sep">/</span>
        <span className="score-max">100</span>
        <span className="score-bracket">]</span>
        <span className="score-cursor">▌</span>
      </div>
      <div className="score-bar-track">
        <div
          className="score-bar-fill"
          style={{ width: `${score}%`, backgroundColor: color }}
        />
      </div>
      <span className="score-label">Security Score</span>
    </div>
  );
}

function SummaryGrid({ summary }: { summary: AnalysisSummary }) {
  return (
    <div className="summary-grid">
      <div className="summary-stat">
        <span className="stat-value">{summary.total_issues}</span>
        <span className="stat-label">Issues Found</span>
      </div>
      <div className="summary-stat">
        <span className="stat-value stat-high">{summary.high}</span>
        <span className="stat-label">High</span>
      </div>
      <div className="summary-stat">
        <span className="stat-value stat-medium">{summary.medium}</span>
        <span className="stat-label">Medium</span>
      </div>
      <div className="summary-stat">
        <span className="stat-value stat-low">{summary.low}</span>
        <span className="stat-label">Low</span>
      </div>
    </div>
  );
}

// ── Results Dashboard states ──────────────────────────────────────────────────

function EmptyState() {
  return (
    <div className="dashboard-state empty-state">
      <span className="state-icon">◎</span>
      <p className="state-title">Analysis results will appear here</p>
      <p className="state-sub">
        Paste your Python code above and click{" "}
        <strong>Analyze Code</strong> to begin.
      </p>
    </div>
  );
}

function LoadingState() {
  return (
    <div className="dashboard-state loading-state">
      <span className="state-icon loading-pulse">◌</span>
      <p className="state-title">Analyzing code...</p>
      <p className="state-sub">Running static analysis checks.</p>
    </div>
  );
}

function ErrorState() {
  return (
    <div className="dashboard-state error-state">
      <span className="state-icon">⊗</span>
      <p className="state-title">Unable to analyze code</p>
      <p className="state-sub">
        Make sure the CodeSentry backend is running and try again.
      </p>
    </div>
  );
}

function SuccessState({ score }: { score: number }) {
  return (
    <div className="dashboard-state success-state">
      <span className="state-icon">✓</span>
      <p className="state-title">No issues detected</p>
      <p className="state-sub">
        Your code passed all current static analysis checks.
      </p>
      <div className="success-score">
        <span className="success-score-value">{score}</span>
        <span className="success-score-sep">/</span>
        <span className="success-score-max">100</span>
      </div>
    </div>
  );
}

function ResultsDashboard({ result }: { result: AnalysisResult }) {
  if (result.summary.total_issues === 0) {
    return <SuccessState score={result.score} />;
  }

  return (
    <div className="results-body">
      <div className="results-overview">
        <ScoreMeter score={result.score} />
        <SummaryGrid summary={result.summary} />
      </div>

      <div className="issues-list">
        <span className="issues-list-label">
          Detected Issues — {result.summary.total_issues} found
        </span>
        {result.issues.map((issue, i) => (
          <IssueCard key={i} issue={issue} />
        ))}
      </div>
    </div>
  );
}

// ── Main App ──────────────────────────────────────────────────────────────────

export default function App() {
  const [code, setCode] = useState(EXAMPLE_CODE);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [appState, setAppState] = useState<AppState>("idle");

  const handleAnalyze = async () => {
    setAppState("loading");
    setResult(null);

    try {
      const response = await fetch("http://127.0.0.1:8000/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      });

      if (!response.ok) {
        throw new Error(`Backend returned ${response.status}`);
      }

      const data: AnalysisResult = await response.json();
      setResult(data);
      setAppState("success");
    } catch (err) {
      console.error(err);
      setAppState("error");
    }
  };

  const isClean = appState === "success" && result?.summary.total_issues === 0;

  return (
    <div className="app">
      <Header />

      <main className="main">

        {/* ── Hero ── */}
        <section className="hero">
          <h1 className="hero-heading">Analyze Your Python Code</h1>
          <p className="hero-description">
            Detect potential bugs, security vulnerabilities, and code quality
            issues before your code runs.
          </p>
        </section>

        {/* ── Editor + Button ── */}
        <section className="editor-section">
          <div className="editor-chrome">
            <div className="editor-titlebar">
              <span className="chrome-dot chrome-red" />
              <span className="chrome-dot chrome-amber" />
              <span className="chrome-dot chrome-green" />
              <span className="chrome-filename">analysis.py</span>
            </div>
            <textarea
              className="code-editor"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              spellCheck={false}
              placeholder="# Paste your Python code here…"
              aria-label="Python code input"
            />
          </div>

          <div className="editor-actions">
            <span className="editor-hint">
              ↑ Paste your Python code above
            </span>
            <button
              className="analyze-btn"
              onClick={handleAnalyze}
              disabled={appState === "loading"}
            >
              <span className="btn-icon">▶</span>
              {appState === "loading" ? "Analyzing..." : "Analyze Code"}
            </button>
          </div>
        </section>

        {/* ── Features ── */}
        <section className="features-section">
          <h2 className="section-label">What CodeSentry checks</h2>
          <div className="features-grid">
            <FeatureCard
              symbol="⟨/⟩"
              title="Syntax Analysis"
              description="Detect Python syntax errors before execution."
            />
            <FeatureCard
              symbol="⚠"
              title="Bug Detection"
              description="Identify potential programming mistakes and undefined variables."
            />
            <FeatureCard
              symbol="⛨"
              title="Security Checks"
              description="Detect potentially unsafe coding patterns and hardcoded secrets."
            />
            <FeatureCard
              symbol="◈"
              title="Code Quality"
              description="Understand issue severity and overall code health score."
            />
          </div>
        </section>

        {/* ── Results Dashboard ── */}
        <section className="results-section">
          <div className="results-header">
            <h2 className="section-label results-label">Analysis Results</h2>
            {appState === "success" && (
              <span className={`results-status ${isClean ? "status-ok" : "status-warn"}`}>
                {isClean ? "All checks passed" : "Potential issues detected"}
              </span>
            )}
          </div>

          {appState === "idle"    && <EmptyState />}
          {appState === "loading" && <LoadingState />}
          {appState === "error"   && <ErrorState />}
          {appState === "success" && result && (
            <ResultsDashboard result={result} />
          )}
        </section>

      </main>

      <footer className="footer">
        <span>CodeSentry — Static Analysis Engine</span>
        <span className="footer-sep">·</span>
        <span>AST-powered · Python 3</span>
      </footer>
    </div>
  );
}