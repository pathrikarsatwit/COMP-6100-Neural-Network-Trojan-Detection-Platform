import { useCallback, useEffect, useMemo, useState } from "react";

const navigation = [
  { id: "overview", label: "Overview", icon: "◫" },
  { id: "models", label: "Models", icon: "◇" },
  { id: "datasets", label: "Datasets", icon: "▤" },
  { id: "registry", label: "Production registry", icon: "▣", role: "Security Analyst" },
  { id: "audit", label: "Audit log", icon: "≡", role: "Security Analyst" },
];

async function api(path, options = {}) {
  const response = await fetch(`/api${path}`, {
    credentials: "include",
    ...options,
    headers: {
      ...(options.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...(options.headers || {}),
    },
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(payload.error || "The request could not be completed.");
    error.status = response.status;
    throw error;
  }
  return payload;
}

function formatDate(value) {
  return new Date(value).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

function shortHash(value) {
  return value ? `${value.slice(0, 12)}…${value.slice(-8)}` : "—";
}

function StatusBadge({ status }) {
  const style = status?.toLowerCase().replace(/[^a-z]/g, "") || "unknown";
  return <span className={`badge badge-${style}`}>{status || "Unknown"}</span>;
}

function Login({ onLogin, busy, error }) {
  const [username, setUsername] = useState("analyst");
  const [password, setPassword] = useState("ChangeMe123!");

  function submit(event) {
    event.preventDefault();
    onLogin(username, password);
  }

  return (
    <main className="login-shell">
      <section className="login-art">
        <div className="brand brand-light">
          <span className="brand-mark">M</span>
          <span>Neural Network Trojan Detection Platform</span>
        </div>
        <div className="login-message">
          <span className="eyebrow">MODEL SECURITY OPERATIONS</span>
          <h1>Trust every model before it reaches production.</h1>
          <p>Secure registration, provenance, integrity scanning, and human approval in one place.</p>
        </div>
        <div className="security-orbit" aria-hidden="true">
          <div className="orbit orbit-one" />
          <div className="orbit orbit-two" />
          <div className="orbit-core"><span>✓</span></div>
          <span className="orbit-node node-one">HASH</span>
          <span className="orbit-node node-two">SCAN</span>
          <span className="orbit-node node-three">REVIEW</span>
        </div>
        <p className="login-footnote">A controlled path from artifact intake to approved deployment.</p>
      </section>
      <section className="login-panel">
        <form className="login-form" onSubmit={submit}>
          <span className="eyebrow">WELCOME BACK</span>
          <h2>Sign in to your workspace</h2>
          <p className="muted">Use your assigned account to continue.</p>
          {error && <div className="alert alert-error" role="alert">{error}</div>}
          <label>
            Username
            <input autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value)} required />
          </label>
          <label>
            Password
            <input type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} required />
          </label>
          <button className="button button-primary button-wide" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
          <div className="demo-accounts">
            <span className="eyebrow">DEMO ACCOUNTS</span>
            <p><b>curator</b> · Data Curator</p>
            <p><b>engineer</b> · ML Engineer</p>
            <p><b>analyst</b> · Security Analyst</p>
            <small>Default password: ChangeMe123!</small>
          </div>
        </form>
      </section>
    </main>
  );
}

function MetricCard({ label, value, hint, icon }) {
  return (
    <article className="metric-card">
      <div className="metric-top"><span>{label}</span><span className="metric-icon">{icon}</span></div>
      <strong>{value}</strong>
      <small>{hint}</small>
    </article>
  );
}

function EmptyState({ title, description }) {
  return <div className="empty-state"><span>◇</span><h3>{title}</h3><p>{description}</p></div>;
}

function ModelCard({ model, user, onReview, onDeploy, onMitigate, onAlert, busyId }) {
  const [notes, setNotes] = useState("");
  const canReview = user.role === "Security Analyst" && model.status === "PendingReview";
  const canDeploy = user.role === "Security Analyst" && model.status === "Approved";
  const isBusy = busyId === model.id;
  return (
    <article className="model-card">
      <div className="model-main">
        <div className="model-title-row">
          <div className="model-icon">◇</div>
          <div className="model-title">
            <h3>{model.name}</h3>
            <span>{model.filename}</span>
          </div>
          <StatusBadge status={model.status} />
        </div>
        <p className="model-description">{model.description || "No model description provided."}</p>
        <div className="model-meta">
          <span><b>Submitted by</b>{model.uploadedBy}</span>
          <span><b>Dataset</b>{model.datasetName}</span>
          <span><b>Training record</b>{model.trainingRecord}</span>
          <span><b>Submitted</b>{formatDate(model.createdAt)}</span>
        </div>
        <div className="hash-line"><span>SHA-256</span><code title={model.sha256}>{shortHash(model.sha256)}</code></div>
      </div>
      <div className="scan-panel">
        <div className="scan-heading">
          <div><span className="eyebrow">AUTOMATED SECURITY REPORT</span><h4>Integrity & provenance scan</h4></div>
          <StatusBadge status={model.scan?.status || "Not scanned"} />
        </div>
        {model.scan?.checks?.length ? (
          <div className="scan-checks">
            {model.scan.checks.map((check) => (
              <div className="scan-check" key={check.name}>
                <span className={check.passed ? "check-icon passed" : "check-icon failed"}>{check.passed ? "✓" : "!"}</span>
                <span><b>{check.name}</b><small>{check.detail}</small></span>
              </div>
            ))}
          </div>
        ) : <p className="muted">No scan report is available.</p>}
        <p className="scan-disclaimer">Automated checks are heuristics, not a guarantee against neural-network Trojans. Analyst review is required.</p>
        {canReview && <label>Review notes<textarea value={notes} onChange={(event) => setNotes(event.target.value)} maxLength={1000} rows={2} /></label>}
        {model.status === "Quarantined" && user.role === "ML Engineer" && model.uploadedById === user.id && (
          <form onSubmit={(event) => { event.preventDefault(); onMitigate(model, new FormData(event.currentTarget)); }}>
            <p>{model.mitigationAttempts || 0} of 3 failed mitigation attempts. Upload a corrected artifact to rescan.</p>
            <label>Corrected artifact<input name="file" type="file" accept=".onnx,.pt,.pth,.h5,.keras,.safetensors" required /></label>
            <button className="button button-primary" disabled={isBusy}>Submit correction & rescan</button>
          </form>
        )}
        {model.status === "Deployed" && user.role === "Security Analyst" && (
          <form onSubmit={(event) => { event.preventDefault(); onAlert(model, new FormData(event.currentTarget)); }}>
            <p>Record external runtime evidence. Confidence above 0.8 revokes deployment and quarantines the model.</p>
            <label>Confidence<input name="confidence" type="number" min="0" max="1" step="0.01" required /></label>
            <label>Evidence<textarea name="reason" maxLength={1000} required rows={2} /></label>
            <button className="button button-danger-soft" disabled={isBusy}>Record runtime alert</button>
          </form>
        )}
        {(canReview || canDeploy) && (
          <div className="action-row">
            {canReview && (
              <>
                <button className="button button-primary" disabled={isBusy || model.scan?.status !== "Passed"} onClick={() => onReview(model, "Approved", notes)}>Approve</button>
                <button className="button button-soft" disabled={isBusy} onClick={() => onReview(model, "Quarantined", notes)}>Quarantine</button>
                <button className="button button-danger-soft" disabled={isBusy} onClick={() => onReview(model, "Rejected", notes)}>Reject</button>
              </>
            )}
            {canDeploy && <button className="button button-primary" disabled={isBusy} onClick={() => onDeploy(model)}>Promote to registry</button>}
          </div>
        )}
      </div>
    </article>
  );
}

function DatasetTable({ datasets }) {
  if (!datasets.length) return <EmptyState title="No datasets registered" description="A Data Curator can register a validated dataset to start a model's provenance chain." />;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Dataset</th><th>Schema</th><th>Label</th><th>SHA-256</th><th>Uploaded by</th><th>Status</th></tr></thead>
        <tbody>{datasets.map((dataset) => (
          <tr key={dataset.id}>
            <td><b>{dataset.name}</b><small>{dataset.filename}</small></td>
            <td>{dataset.schema.rowCount.toLocaleString()} rows · {dataset.schema.columns.length} columns</td>
            <td>{dataset.labelColumn || "—"}</td>
            <td><code title={dataset.sha256}>{shortHash(dataset.sha256)}</code></td>
            <td>{dataset.uploadedBy}</td>
            <td><StatusBadge status={dataset.status} /></td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}

function AuditTable({ events }) {
  if (!events.length) return <EmptyState title="Audit log is clear" description="Security-relevant activity will appear here as it occurs." />;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Event</th><th>Actor</th><th>Resource</th><th>Details</th><th>Timestamp</th></tr></thead>
        <tbody>{events.map((event) => (
          <tr key={event.id}>
            <td><span className="event-name">{event.eventType.replaceAll("_", " ")}</span></td>
            <td>{event.actor}<small>{event.role || "No authenticated role"}</small></td>
            <td>{event.resourceType ? `${event.resourceType} · ${event.resourceId?.slice(0, 8) || "—"}` : "—"}</td>
            <td><code>{JSON.stringify(event.details)}</code></td>
            <td>{formatDate(event.createdAt)}</td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}

function App() {
  const [user, setUser] = useState(null);
  const [csrfToken, setCsrfToken] = useState("");
  const [tab, setTab] = useState("overview");
  const [models, setModels] = useState([]);
  const [datasets, setDatasets] = useState([]);
  const [registry, setRegistry] = useState([]);
  const [audit, setAudit] = useState([]);
  const [auditIntegrity, setAuditIntegrity] = useState(null);
  const [dashboard, setDashboard] = useState({ models: {}, datasets: 0, registry: 0 });
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [busyId, setBusyId] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const request = useCallback((path, options = {}) => {
    const headers = { ...(options.headers || {}) };
    if (options.method && options.method !== "GET") headers["X-CSRF-Token"] = csrfToken;
    return api(path, { ...options, headers }).catch((failure) => {
      if (failure.status === 401) {
        setUser(null);
        setCsrfToken("");
      }
      throw failure;
    });
  }, [csrfToken]);

  const refresh = useCallback(async () => {
    if (!user) return;
    // Integrity checks may revoke a registry entry or quarantine a dataset.
    if (user.role === "Security Analyst") setRegistry(await request("/registry"));
    const datasetData = await request("/datasets");
    const [dashboardData, modelData] = await Promise.all([
      request("/dashboard"),
      request("/models"),
    ]);
    setDashboard(dashboardData);
    setModels(modelData);
    setDatasets(datasetData);
    if (user.role === "Security Analyst") {
      setAudit(await request("/audit"));
      setAuditIntegrity(await request("/audit/integrity"));
    }
  }, [request, user]);

  useEffect(() => {
    let mounted = true;
    api("/auth/me")
      .then((data) => {
        if (mounted) {
          setUser(data.user);
          setCsrfToken(data.csrfToken);
        }
      })
      .catch(() => {})
      .finally(() => { if (mounted) setLoading(false); });
    return () => { mounted = false; };
  }, []);

  useEffect(() => {
    if (!user) return;
    refresh().catch((failure) => setError(failure.message));
  }, [refresh, user]);

  async function login(username, password) {
    setBusy(true);
    setError("");
    try {
      const data = await api("/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setUser(data.user);
      setCsrfToken(data.csrfToken);
      setTab("overview");
    } catch (failure) {
      setError(failure.message);
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    try {
      await request("/auth/logout", { method: "POST" });
      setUser(null);
      setCsrfToken("");
      setModels([]);
      setDatasets([]);
      setRegistry([]);
      setAudit([]);
      setAuditIntegrity(null);
      setError("");
      setNotice("");
    } catch (failure) {
      setError(failure.message);
    }
  }

  async function act(action) {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await action();
      await refresh();
    } catch (failure) {
      setError(failure.message);
      // A rejected approval/deployment can also quarantine an artifact.
      if (failure.status !== 401) await refresh().catch(() => {});
    } finally {
      setBusy(false);
      setBusyId("");
    }
  }

  async function submitDataset(event) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    await act(async () => {
      await request("/datasets", { method: "POST", body: form });
      formElement.reset();
      setNotice("Dataset registered and its SHA-256 fingerprint recorded.");
    });
  }

  async function submitModel(event) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    await act(async () => {
      const result = await request("/models", { method: "POST", body: form });
      setNotice(`Model submitted to ${result.status === "PendingReview" ? "the analyst review queue" : "quarantine"}.`);
      formElement.reset();
    });
  }

  async function review(model, decision, notes) {
    setBusyId(model.id);
    await act(async () => {
      await request(`/models/${model.id}/review`, {
        method: "POST",
        body: JSON.stringify({ decision, notes }),
      });
      setNotice(`Model ${decision.toLowerCase()}.`);
    });
  }

  async function deploy(model) {
    setBusyId(model.id);
    await act(async () => {
      await request(`/models/${model.id}/deploy`, { method: "POST", body: "{}" });
      setNotice("Model promoted to the verified production registry.");
    });
  }

  async function mitigate(model, form) {
    setBusyId(model.id);
    await act(async () => {
      const result = await request(`/models/${model.id}/mitigate`, { method: "POST", body: form });
      setNotice(`Rescan complete: ${result.status}.`);
    });
  }

  async function runtimeAlert(model, form) {
    setBusyId(model.id);
    await act(async () => {
      const result = await request(`/models/${model.id}/runtime-alert`, {
        method: "POST", body: JSON.stringify({ confidence: Number(form.get("confidence")), reason: form.get("reason") }),
      });
      setNotice(`Runtime evidence recorded. Model status: ${result.status}.`);
    });
  }

  const title = useMemo(() => navigation.find((item) => item.id === tab)?.label || "Overview", [tab]);
  const visibleNavigation = navigation.filter((item) => !item.role || item.role === user?.role);
  const modelCounts = dashboard.models || {};
  const registeredDatasets = datasets.filter((dataset) => dataset.status === "Registered");
  const pending = models.filter((model) => model.status === "PendingReview").length;

  if (loading) return <div className="app-loading"><span className="spinner" /> Loading workspace…</div>;
  if (!user) return <Login onLogin={login} busy={busy} error={error} />;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark">N</span><span>Neural Network Trojan Detection Platform</span></div>
        <div className="workspace-label">SECURITY WORKSPACE</div>
        <nav aria-label="Main navigation">
          {visibleNavigation.map((item) => (
            <button key={item.id} className={`nav-item ${tab === item.id ? "active" : ""}`} onClick={() => { setTab(item.id); setError(""); setNotice(""); }}>
              <span className="nav-icon">{item.icon}</span>{item.label}
              {item.id === "models" && pending > 0 && user.role === "Security Analyst" && <span className="nav-count">{pending}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="security-note"><span className="shield-icon">✓</span><span><b>Security controls active</b><small>Server-validated · audited</small></span></div>
          <button className="user-card" onClick={logout} title="Sign out">
            <span className="avatar">{user.displayName.split(" ").map((part) => part[0]).slice(0, 2).join("")}</span>
            <span className="user-meta"><b>{user.displayName}</b><small>{user.role}</small></span>
            <span className="logout-icon">↗</span>
          </button>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumbs"><span>Workspace</span><b>/</b><strong>{title}</strong></div>
          <div className="topbar-right"><span className="system-status"><i /> System operational</span><span className="topbar-divider" /><span className="role-chip">{user.role}</span></div>
        </header>
        <div className="content">
          <div className="page-heading">
            <div><span className="eyebrow">MODEL SECURITY PLATFORM</span><h1>{tab === "overview" ? `Good ${new Date().getHours() < 12 ? "morning" : "afternoon"}, ${user.displayName.split(" ")[0]}` : title}</h1><p>{headingDescription(tab, user.role)}</p></div>
            <span className="date-chip">{new Date().toLocaleDateString([], { weekday: "short", month: "long", day: "numeric" })}</span>
          </div>
          {error && <div className="alert alert-error" role="alert">{error}<button onClick={() => setError("")}>×</button></div>}
          {notice && <div className="alert alert-success" role="status">{notice}<button onClick={() => setNotice("")}>×</button></div>}

          {tab === "overview" && (
            <>
              <section className="metrics-grid">
                <MetricCard label="Registered models" value={models.length} hint="Across all lifecycle stages" icon="◇" />
                <MetricCard label="Awaiting review" value={modelCounts.PendingReview || 0} hint="Requires analyst decision" icon="◷" />
                <MetricCard label="Approved / deployed" value={(modelCounts.Approved || 0) + (modelCounts.Deployed || 0)} hint="Passed analyst review" icon="✓" />
                <MetricCard label="Registered datasets" value={dashboard.datasets} hint="Provenance sources" icon="▤" />
              </section>
              <section className="section-block">
                <div className="section-heading"><div><h2>Recent model activity</h2><p>Submission status and latest security checks</p></div><button className="text-button" onClick={() => setTab("models")}>View all models <span>→</span></button></div>
                {models.length ? <div className="model-list">{models.slice(0, 3).map((model) => <ModelCard key={model.id} model={model} user={user} onReview={review} onDeploy={deploy} onMitigate={mitigate} onAlert={runtimeAlert} busyId={busyId} />)}</div> : <EmptyState title="Your model workspace is ready" description="Register a dataset, then upload a model with its training record to begin." />}
              </section>
              <section className="workflow-banner">
                <div className="workflow-icon">⌁</div>
                <div><b>Every artifact follows a controlled path</b><p>Upload → integrity & provenance scan → independent analyst review → production registry</p></div>
                <span className="workflow-gate">APPROVAL GATE ACTIVE</span>
              </section>
            </>
          )}

          {tab === "models" && (
            <section className="section-block">
              {user.role === "ML Engineer" && <form className="upload-panel" onSubmit={submitModel}>
                <div className="section-heading"><div><h2>Submit a model</h2><p>Supported formats: ONNX, PyTorch, HDF5/Keras, and SafeTensors. Files are never deserialized.</p></div><span className="upload-lock">20 MiB max</span></div>
                <div className="form-grid">
                  <label>Model name<input name="name" maxLength="120" placeholder="e.g. Fraud classifier v2" required /></label>
                  <label>Training dataset<select name="datasetId" required defaultValue=""><option value="" disabled>Select a registered dataset</option>{registeredDatasets.map((dataset) => <option key={dataset.id} value={dataset.id}>{dataset.name}</option>)}</select></label>
                  <label>Training record<input name="trainingRecord" maxLength="200" placeholder="e.g. train-run-2026-04" required /></label>
                  <label>Model artifact<input name="file" type="file" accept=".onnx,.pt,.pth,.h5,.keras,.safetensors" required /></label>
                  <label className="form-wide">Description<textarea name="description" maxLength="1000" rows="2" placeholder="Purpose, version, or relevant context" /></label>
                </div>
                <button className="button button-primary" disabled={busy || registeredDatasets.length === 0}>{busy ? "Scanning…" : "Upload & scan model"}</button>
                {registeredDatasets.length === 0 && <small className="form-hint">A registered dataset is required before model submission.</small>}
              </form>}
              <div className="section-heading"><div><h2>{user.role === "Security Analyst" ? "Review queue & model inventory" : "Model inventory"}</h2><p>{models.length} registered model{models.length === 1 ? "" : "s"}</p></div></div>
              {models.length ? <div className="model-list">{models.map((model) => <ModelCard key={model.id} model={model} user={user} onReview={review} onDeploy={deploy} onMitigate={mitigate} onAlert={runtimeAlert} busyId={busyId} />)}</div> : <EmptyState title="No models registered" description={user.role === "ML Engineer" ? "Use the secure submission form above to register a model." : "Submitted models and their scan reports will appear here."} />}
            </section>
          )}

          {tab === "datasets" && (
            <section className="section-block">
              {user.role === "Data Curator" && <form className="upload-panel" onSubmit={submitDataset}>
                <div className="section-heading"><div><h2>Register a dataset</h2><p>CSV and JSON are validated for basic structure before being stored.</p></div><span className="upload-lock">20 MiB max</span></div>
                <div className="form-grid">
                  <label>Dataset name<input name="name" maxLength="120" placeholder="e.g. Transaction training set" required /></label>
                  <label>Label column <span className="optional">(optional)</span><input name="labelColumn" maxLength="120" placeholder="e.g. is_fraud" /></label>
                  <label className="form-wide">Dataset file<input name="file" type="file" accept=".csv,.json" required /></label>
                </div>
                <button className="button button-primary" disabled={busy}>{busy ? "Validating…" : "Register dataset"}</button>
              </form>}
              <div className="section-heading"><div><h2>Registered datasets</h2><p>Content fingerprints and schema summaries</p></div></div>
              <DatasetTable datasets={datasets} />
            </section>
          )}

          {tab === "registry" && <section className="section-block"><div className="section-heading"><div><h2>Production model registry</h2><p>Every entry is re-verified against its approved artifact digest.</p></div><span className="registry-total">{registry.length} active</span></div>{registry.length ? <div className="table-wrap"><table><thead><tr><th>Model</th><th>Artifact digest</th><th>Submitted by</th><th>Promoted</th><th>Status</th></tr></thead><tbody>{registry.map((entry) => <tr key={entry.id}><td><b>{entry.name}</b><small>{entry.id.slice(0, 8)}</small></td><td><code title={entry.sha256}>{shortHash(entry.sha256)}</code></td><td>{entry.uploadedBy}</td><td>{formatDate(entry.deployedAt)}</td><td><StatusBadge status="Deployed" /></td></tr>)}</tbody></table></div> : <EmptyState title="Production registry is empty" description="Models enter the registry only after a passing scan and independent Security Analyst approval." />}</section>}

          {tab === "audit" && <section className="section-block"><div className="section-heading"><div><h2>Append-only security events</h2><p>Most recent 200 authentication, upload, scan, review, and deployment events.</p></div><span className="audit-protected">◉ Protected</span></div><p role="status">{auditIntegrity ? (auditIntegrity.valid ? `Audit hash chain verified: ${auditIntegrity.checkedEntries} events.` : "Audit integrity check failed. Investigate the stored records.") : "Audit integrity has not been checked."}</p><AuditTable events={audit} /></section>}
        </div>
      </main>
    </div>
  );
}

function headingDescription(tab, role) {
  if (tab === "overview") return "A clear view of model provenance, scan results, and release readiness.";
  if (tab === "models") return role === "Security Analyst" ? "Review security reports and enforce the approval gate." : "Track model provenance, integrity scans, and review status.";
  if (tab === "datasets") return "Registered data sources provide verifiable provenance for model submissions.";
  if (tab === "registry") return "Only approved, hash-verified model artifacts are eligible for production.";
  return "A protected record of security-relevant activity across the platform.";
}

export default App;
