const MAX_CHARS = 25000;

const SAMPLE_SNIPPETS = {
  python: `import sqlite3

API_KEY = "DEMO_HARDCODED_KEY_EXPOSED_123456"

def find_duplicate_users(users):
    duplicates = []
    for i in range(len(users)):
        for j in range(i + 1, len(users)):
            if users[i]["email"] == users[j]["email"]:
                duplicates.append(users[i])
    return duplicates

def get_user_by_name(db_path, username):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    query = f"SELECT id, email FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()
`,
  javascript: `const STRIPE_SECRET_KEY = "DEMO_SECRET_TOKEN_EXPOSED_987654";

export function renderCommentCard(container, comment) {
  // Logic bug: skips index 0 truthy check & XSS risk via innerHTML
  if (!comment.author) {
    comment.author = "Anonymous";
  }
  container.innerHTML =
    "<div class='card'><strong>" +
    comment.author +
    "</strong><p>" +
    comment.body +
    "</p></div>";
}

export function hasCommonItem(listA, listB) {
  for (let i = 0; i <= listA.length; i++) {
    for (let j = 0; j < listB.length; j++) {
      if (listA[i] === listB[j]) return true;
    }
  }
  return false;
}
`,
  "html-css": `<!-- Vulnerable Profile Card Snippet -->
<div class="profile-box" onclick="eval(this.dataset.action)" data-action="alert('hi')">
  <img src="avatar.png">
  <div style="color: #999; background: #bbb;">
    <a href="javascript:void(0)">Edit Profile</a>
  </div>
</div>

<style>
  .profile-box { width: 400px; outline: none; }
  .profile-box:focus { outline: none; }
</style>
`,
};

const els = {
  themeToggle: document.getElementById("theme-toggle"),
  apiStatusPill: document.getElementById("api-status-pill"),
  apiStatusText: document.getElementById("api-status-text"),
  form: document.getElementById("audit-form"),
  languageSelect: document.getElementById("language-select"),
  focusSelect: document.getElementById("focus-select"),
  codeInput: document.getElementById("code-input"),
  charCounter: document.getElementById("char-counter"),
  clearBtn: document.getElementById("clear-btn"),
  analyzeBtn: document.getElementById("analyze-btn"),
  feedbackBanner: document.getElementById("feedback-banner"),
  resultsSection: document.getElementById("results-section"),
  emptyState: document.getElementById("empty-state"),
  resultsContent: document.getElementById("results-content"),
  copyReportBtn: document.getElementById("copy-report-btn"),
  summaryMeta: document.getElementById("summary-meta"),
  summaryScore: document.getElementById("summary-score"),
  summaryGrade: document.getElementById("summary-grade"),
  summaryRisk: document.getElementById("summary-risk"),
  summaryOverview: document.getElementById("summary-overview"),
  bugsCountBadge: document.getElementById("bugs-count-badge"),
  timeComplexityText: document.getElementById("time-complexity-text"),
  spaceComplexityText: document.getElementById("space-complexity-text"),
  optimalComplexityText: document.getElementById("optimal-complexity-text"),
  bugIssuesList: document.getElementById("bug-issues-list"),
  securityCountBadge: document.getElementById("security-count-badge"),
  inputValidationText: document.getElementById("input-validation-text"),
  securityFindingsList: document.getElementById("security-findings-list"),
  refactorImprovementsList: document.getElementById("refactor-improvements-list"),
  refactoredCodeOutput: document.getElementById("refactored-code-output"),
  copyRefactorBtn: document.getElementById("copy-refactor-btn"),
  testFrameworkText: document.getElementById("test-framework-text"),
  testCasesList: document.getElementById("test-cases-list"),
  unitTestsOutput: document.getElementById("unit-tests-output"),
  copyTestsBtn: document.getElementById("copy-tests-btn"),
};

let latestAuditReport = null;

function applyTheme(theme) {
  const safeTheme = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", safeTheme);
  const isLight = safeTheme === "light";
  els.themeToggle.textContent = isLight ? "Dark Contrast" : "Light Contrast";
  els.themeToggle.setAttribute("aria-pressed", String(isLight));
  els.themeToggle.setAttribute(
    "aria-label",
    isLight ? "Switch to high-contrast dark theme" : "Switch to high-contrast light theme"
  );
  try {
    localStorage.setItem("repoguard_theme", safeTheme);
  } catch {
    // Ignore storage failures in restricted contexts.
  }
}

function initTheme() {
  let saved = "dark";
  try {
    saved = localStorage.getItem("repoguard_theme") || "dark";
  } catch {
    saved = "dark";
  }
  applyTheme(saved);
}

function updateCharCounter() {
  const len = els.codeInput.value.length;
  els.charCounter.textContent = `${len.toLocaleString("en-US")} / ${MAX_CHARS.toLocaleString("en-US")} chars`;
  els.charCounter.classList.toggle("is-warning", len > MAX_CHARS * 0.9);
}

function showBanner(message, type = "info") {
  els.feedbackBanner.hidden = false;
  els.feedbackBanner.textContent = message;
  els.feedbackBanner.className = "feedback-banner";
  if (type === "error") {
    els.feedbackBanner.classList.add("is-error");
    els.feedbackBanner.setAttribute("role", "alert");
  } else if (type === "success") {
    els.feedbackBanner.classList.add("is-success");
    els.feedbackBanner.setAttribute("role", "status");
  } else {
    els.feedbackBanner.setAttribute("role", "status");
  }
}

function hideBanner() {
  els.feedbackBanner.hidden = true;
  els.feedbackBanner.textContent = "";
}

function clearElement(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function buildFindingCard({ severity, badgeText, extraTag, title, description, actionLabel, actionText }) {
  const li = document.createElement("li");
  const safeSeverity = ["critical", "high", "medium", "low"].includes(severity)
    ? severity
    : "medium";
  li.className = `finding-card severity-${safeSeverity}`;

  const header = document.createElement("div");
  header.className = "finding-header";

  const sevPill = document.createElement("span");
  sevPill.className = "severity-pill";
  sevPill.textContent = safeSeverity.toUpperCase();
  header.appendChild(sevPill);

  if (badgeText) {
    const tag = document.createElement("span");
    tag.className = "tag-pill";
    tag.textContent = badgeText;
    header.appendChild(tag);
  }

  if (extraTag) {
    const tag2 = document.createElement("span");
    tag2.className = "tag-pill";
    tag2.textContent = extraTag;
    header.appendChild(tag2);
  }

  const h4 = document.createElement("h4");
  h4.className = "finding-title";
  h4.textContent = title;

  const desc = document.createElement("p");
  desc.className = "finding-body";
  desc.textContent = description;

  li.appendChild(header);
  li.appendChild(h4);
  li.appendChild(desc);

  if (actionText) {
    const fix = document.createElement("p");
    fix.className = "finding-fix";
    const strong = document.createElement("strong");
    strong.textContent = `${actionLabel}: `;
    fix.appendChild(strong);
    fix.appendChild(document.createTextNode(actionText));
    li.appendChild(fix);
  }

  return li;
}

function renderEmptyListMessage(listEl, text) {
  const li = document.createElement("li");
  li.className = "finding-card severity-low";
  const p = document.createElement("p");
  p.className = "finding-body";
  p.textContent = text;
  li.appendChild(p);
  listEl.appendChild(li);
}

function renderBulletList(listEl, items, fallbackText) {
  clearElement(listEl);
  const safeItems = Array.isArray(items) && items.length > 0 ? items : [fallbackText];
  for (const item of safeItems) {
    const li = document.createElement("li");
    li.textContent = item;
    listEl.appendChild(li);
  }
}

function renderAuditReport(report) {
  latestAuditReport = report;
  els.emptyState.hidden = true;
  els.resultsContent.hidden = false;
  els.copyReportBtn.disabled = false;

  els.summaryMeta.textContent = `${report.meta.languageLabel} · Model: ${report.meta.model}`;
  els.summaryScore.textContent = `${report.summary.score}/100`;
  els.summaryGrade.textContent = report.summary.grade;
  els.summaryRisk.textContent = report.securityAudit.overallRisk.toUpperCase();
  els.summaryOverview.textContent = report.summary.overview;

  // 1. Bug & Complexity Check
  const bugIssues = report.bugAndComplexity.issues || [];
  els.bugsCountBadge.textContent = `${bugIssues.length} ${bugIssues.length === 1 ? "issue" : "issues"}`;
  els.timeComplexityText.textContent = report.bugAndComplexity.timeComplexity;
  els.spaceComplexityText.textContent = report.bugAndComplexity.spaceComplexity;
  els.optimalComplexityText.textContent = report.bugAndComplexity.optimalComplexity;

  clearElement(els.bugIssuesList);
  if (bugIssues.length === 0) {
    renderEmptyListMessage(els.bugIssuesList, "No logic bugs or bottlenecks detected.");
  } else {
    for (const issue of bugIssues) {
      els.bugIssuesList.appendChild(
        buildFindingCard({
          severity: issue.severity,
          badgeText: issue.lineHint,
          title: issue.title,
          description: issue.description,
          actionLabel: "Suggested Fix",
          actionText: issue.fixSuggestion,
        })
      );
    }
  }

  // 2. Security Audit
  const secFindings = report.securityAudit.findings || [];
  els.securityCountBadge.textContent = `${secFindings.length} ${secFindings.length === 1 ? "finding" : "findings"}`;
  els.inputValidationText.textContent = report.securityAudit.inputValidationStatus;

  clearElement(els.securityFindingsList);
  if (secFindings.length === 0) {
    renderEmptyListMessage(
      els.securityFindingsList,
      "No security vulnerabilities detected in this snippet."
    );
  } else {
    for (const finding of secFindings) {
      els.securityFindingsList.appendChild(
        buildFindingCard({
          severity: finding.severity,
          badgeText: finding.lineHint,
          extraTag: finding.category,
          title: finding.title,
          description: finding.description,
          actionLabel: "Remediation",
          actionText: finding.remediation,
        })
      );
    }
  }

  // 3A. Refactored Code
  renderBulletList(
    els.refactorImprovementsList,
    report.refactoredCode.improvements,
    "Refactored for clarity, input validation, and security."
  );
  els.refactoredCodeOutput.textContent = report.refactoredCode.code || "// No code returned.";

  // 3B. Unit Tests
  els.testFrameworkText.textContent = `Framework: ${report.unitTests.framework}`;
  renderBulletList(
    els.testCasesList,
    report.unitTests.testCasesCovered,
    "Core behavior and edge-case validation tests."
  );
  els.unitTestsOutput.textContent = report.unitTests.code || "// No unit tests returned.";
}

function buildMarkdownReport(report) {
  const bugLines =
    report.bugAndComplexity.issues.length > 0
      ? report.bugAndComplexity.issues
          .map(
            (i) =>
              `- **[${i.severity.toUpperCase()}] (${i.lineHint}) ${i.title}**: ${i.description} _Fix:_ ${i.fixSuggestion}`
          )
          .join("\n")
      : "- No logic bugs detected.";

  const secLines =
    report.securityAudit.findings.length > 0
      ? report.securityAudit.findings
          .map(
            (f) =>
              `- **[${f.severity.toUpperCase()} · ${f.category}] (${f.lineHint}) ${f.title}**: ${f.description} _Remediation:_ ${f.remediation}`
          )
          .join("\n")
      : "- No security vulnerabilities detected.";

  const codeFenceLang = report.meta.language === "html-css" ? "html" : report.meta.language;

  return [
    `# RepoGuard AI Audit Report (${report.meta.languageLabel})`,
    `- **Score:** ${report.summary.score}/100 (Grade ${report.summary.grade})`,
    `- **Security Risk:** ${report.securityAudit.overallRisk.toUpperCase()}`,
    `- **Model:** ${report.meta.model}`,
    "",
    `## Executive Summary`,
    report.summary.overview,
    "",
    `## 1. Bug & Complexity Check`,
    `- **Time Complexity:** ${report.bugAndComplexity.timeComplexity}`,
    `- **Space Complexity:** ${report.bugAndComplexity.spaceComplexity}`,
    `- **Optimal Target:** ${report.bugAndComplexity.optimalComplexity}`,
    "",
    bugLines,
    "",
    `## 2. Security Audit`,
    `- **Input Validation Posture:** ${report.securityAudit.inputValidationStatus}`,
    "",
    secLines,
    "",
    `## 3. Refactored Code`,
    "```" + codeFenceLang,
    report.refactoredCode.code,
    "```",
    "",
    `## 4. Unit Tests (${report.unitTests.framework})`,
    "```" + codeFenceLang,
    report.unitTests.code,
    "```",
  ].join("\n");
}

async function copyTextWithFeedback(text, buttonEl, defaultLabel) {
  if (!text) {
    showBanner("Nothing to copy yet. Run an audit first.", "error");
    return;
  }

  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const temp = document.createElement("textarea");
      temp.value = text;
      temp.setAttribute("readonly", "");
      temp.style.position = "fixed";
      temp.style.left = "-9999px";
      document.body.appendChild(temp);
      temp.select();
      document.execCommand("copy");
      document.body.removeChild(temp);
    }

    buttonEl.textContent = "Copied!";
    buttonEl.classList.add("is-copied");
    showBanner(`${defaultLabel} copied to clipboard.`, "success");

    window.setTimeout(() => {
      buttonEl.textContent = defaultLabel;
      buttonEl.classList.remove("is-copied");
    }, 2000);
  } catch {
    showBanner("Clipboard write was blocked by your browser permissions.", "error");
  }
}

async function checkApiHealth() {
  try {
    const res = await fetch("/api/health", { cache: "no-store" });
    if (!res.ok) {
      throw new Error("Health check failed");
    }
    const data = await res.json();
    if (data.configured) {
      els.apiStatusPill.className = "status-pill is-ready";
      els.apiStatusText.textContent = `Gemini ready (${data.model})`;
    } else {
      els.apiStatusPill.className = "status-pill is-missing";
      els.apiStatusText.textContent = "GEMINI_API_KEY not configured";
    }
  } catch {
    els.apiStatusPill.className = "status-pill is-missing";
    els.apiStatusText.textContent = "Backend unreachable";
  }
}

async function runAudit(event) {
  if (event) {
    event.preventDefault();
  }

  const code = els.codeInput.value;
  const language = els.languageSelect.value;
  const focus = els.focusSelect.value;

  if (!code.trim()) {
    showBanner("Please paste source code or load a sample before running an audit.", "error");
    els.codeInput.focus();
    return;
  }

  if (code.length > MAX_CHARS) {
    showBanner(
      `Source code exceeds the ${MAX_CHARS.toLocaleString("en-US")} character limit.`,
      "error"
    );
    els.codeInput.focus();
    return;
  }

  hideBanner();
  els.analyzeBtn.disabled = true;
  els.analyzeBtn.textContent = "Auditing with Gemini…";
  els.resultsSection.setAttribute("aria-busy", "true");
  showBanner("Running bug, complexity, security, and unit test audit via @google/genai…", "info");

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, language, focus }),
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.error || `Audit request failed (HTTP ${response.status}).`);
    }

    renderAuditReport(data);
    showBanner("AI audit complete. Review findings, refactored code, and unit tests below.", "success");
  } catch (err) {
    showBanner(err.message || "Unexpected error during audit.", "error");
  } finally {
    els.analyzeBtn.disabled = false;
    els.analyzeBtn.textContent = "Run AI Audit";
    els.resultsSection.setAttribute("aria-busy", "false");
  }
}

// Event Wiring
els.themeToggle.addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme");
  applyTheme(current === "light" ? "dark" : "light");
});

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const lang = btn.getAttribute("data-sample");
    if (SAMPLE_SNIPPETS[lang]) {
      els.languageSelect.value = lang;
      els.codeInput.value = SAMPLE_SNIPPETS[lang];
      updateCharCounter();
      hideBanner();
      els.codeInput.focus();
    }
  });
});

els.codeInput.addEventListener("input", updateCharCounter);

els.codeInput.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
    event.preventDefault();
    runAudit();
  }
});

els.clearBtn.addEventListener("click", () => {
  els.codeInput.value = "";
  updateCharCounter();
  latestAuditReport = null;
  els.resultsContent.hidden = true;
  els.emptyState.hidden = false;
  els.copyReportBtn.disabled = true;
  hideBanner();
  els.codeInput.focus();
});

els.form.addEventListener("submit", runAudit);

els.copyRefactorBtn.addEventListener("click", () => {
  copyTextWithFeedback(
    els.refactoredCodeOutput.textContent,
    els.copyRefactorBtn,
    "Copy Refactored Code"
  );
});

els.copyTestsBtn.addEventListener("click", () => {
  copyTextWithFeedback(
    els.unitTestsOutput.textContent,
    els.copyTestsBtn,
    "Copy Unit Tests"
  );
});

els.copyReportBtn.addEventListener("click", () => {
  if (!latestAuditReport) {
    return;
  }
  copyTextWithFeedback(
    buildMarkdownReport(latestAuditReport),
    els.copyReportBtn,
    "Copy Full Markdown Report"
  );
});

initTheme();
updateCharCounter();
checkApiHealth();
