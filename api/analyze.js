import { GoogleGenAI, Type } from "@google/genai";

const DEFAULT_MODEL = "gemini-3.5-flash-lite";
const FALLBACK_MODELS = ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-3.5-flash"];
const MAX_CODE_CHARS = 25000;
const MAX_BODY_BYTES = 120000;

const LANGUAGE_LABELS = {
  python: "Python",
  javascript: "JavaScript",
  html: "HTML/CSS",
};

const FOCUS_INSTRUCTIONS = {
  full: "Perform a comprehensive audit covering bugs, algorithmic/Big-O complexity, security vulnerabilities/secrets, concrete refactoring, and unit tests.",
  bugs: "Prioritize logic bugs, edge cases, runtime failures, and algorithmic/Big-O complexity bottlenecks.",
  security: "Prioritize injection flaws, hardcoded secrets/credentials, unsafe execution/DOM sinks, and security hardening.",
  refactor: "Prioritize readability, modularity, performance, and clean idiomatic refactoring.",
  tests: "Prioritize edge cases, failure modes, and thorough unit tests.",
};

const ALLOWED_SEVERITIES = new Set(["critical", "high", "medium", "low"]);
const ALLOWED_GRADES = new Set(["A", "B", "C", "D", "F"]);
const ALLOWED_RISK_LEVELS = new Set(["critical", "high", "medium", "low", "none"]);

const AUDIT_RESPONSE_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    summary: {
      type: Type.OBJECT,
      properties: {
        overview: { type: Type.STRING },
        qualityScore: { type: Type.INTEGER },
        grade: { type: Type.STRING },
        securityRisk: { type: Type.STRING },
      },
      required: ["overview", "qualityScore", "grade", "securityRisk"],
    },
    complexity: {
      type: Type.OBJECT,
      properties: {
        timeComplexity: { type: Type.STRING },
        spaceComplexity: { type: Type.STRING },
        bottleneckSummary: { type: Type.STRING },
      },
      required: ["timeComplexity", "spaceComplexity", "bottleneckSummary"],
    },
    findings: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          title: { type: Type.STRING },
          category: { type: Type.STRING },
          severity: { type: Type.STRING },
          lineHint: { type: Type.STRING },
          description: { type: Type.STRING },
          fix: { type: Type.STRING },
        },
        required: ["title", "category", "severity", "lineHint", "description", "fix"],
      },
    },
    refactoredCode: { type: Type.STRING },
    unitTests: { type: Type.STRING },
    nextSteps: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
  },
  required: ["summary", "complexity", "findings", "refactoredCode", "unitTests", "nextSteps"],
};

function sendJson(res, statusCode, payload) {
  if (res.writableEnded) return;
  res.statusCode = statusCode;
  if (!res.headersSent) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
  }
  res.end(JSON.stringify(payload));
}

function isValidApiKey(apiKey) {
  if (typeof apiKey !== "string") return false;
  const trimmed = apiKey.trim();
  if (trimmed.length < 20 || /\s/.test(trimmed)) return false;
  const lower = trimmed.toLowerCase();
  if (
    lower.includes("your_") ||
    lower.includes("placeholder") ||
    lower.includes("example") ||
    lower.includes("changeme")
  ) {
    return false;
  }
  return trimmed.startsWith("AIza") || trimmed.startsWith("AQ.");
}

function maskSecret(value) {
  if (typeof value !== "string" || value.length < 10) return "[REDACTED]";
  return `${value.slice(0, 4)}...${value.slice(-4)}`;
}

function redactSecretsFromText(text, secretsToRedact = []) {
  if (typeof text !== "string" || !text) return "";
  let out = text;
  for (const secret of secretsToRedact) {
    if (typeof secret === "string" && secret.length >= 6) {
      out = out.split(secret).join(maskSecret(secret));
    }
  }
  out = out.replace(/AIza[0-9A-Za-z\-_]{10,}/g, (m) => maskSecret(m));
  out = out.replace(/AQ\.[0-9A-Za-z\-_]{10,}/g, (m) => maskSecret(m));
  return out;
}

function runDeterministicPreChecks(code, language) {
  const findings = [];
  const detectedSecrets = [];
  const lines = code.split(/\r?\n/);

  const secretPatterns = [
    { regex: /\bAIza[0-9A-Za-z\-_]{20,}\b/g, label: "Google API key" },
    { regex: /\bAQ\.[0-9A-Za-z\-_]{20,}\b/g, label: "Google Auth/API token" },
    { regex: /\bAKIA[0-9A-Z]{16}\b/g, label: "AWS Access Key ID" },
    { regex: /\bsk-[A-Za-z0-9]{16,}\b/g, label: "Secret API key" },
    {
      regex: /(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*["'][^"'\n]{8,}["']/gi,
      label: "Hardcoded credential",
    },
  ];

  lines.forEach((line, idx) => {
    const lineNum = `Line ${idx + 1}`;
    for (const pat of secretPatterns) {
      pat.regex.lastIndex = 0;
      const match = pat.regex.exec(line);
      if (match) {
        const rawMatch = match[0];
        const valMatch = rawMatch.match(/["']([^"']{8,})["']/);
        if (valMatch && valMatch[1]) {
          detectedSecrets.push(valMatch[1]);
        } else {
          detectedSecrets.push(rawMatch);
        }
        findings.push({
          title: `Potential ${pat.label} in source`,
          category: "security",
          severity: "critical",
          lineHint: lineNum,
          description: `Detected a ${pat.label.toLowerCase()} pattern (${maskSecret(rawMatch)}) directly in source code.`,
          fix: "Move secrets to environment variables (e.g. process.env) and rotate any exposed key.",
        });
        break;
      }
    }

    if (language === "python") {
      if (/\beval\s*\(|\bexec\s*\(/i.test(line)) {
        findings.push({
          title: "Dynamic code execution with eval/exec",
          category: "security",
          severity: "high",
          lineHint: lineNum,
          description: "Using eval() or exec() on untrusted or dynamic strings risks arbitrary code execution.",
          fix: "Replace eval()/exec() with ast.literal_eval() or explicit parsing/dispatch logic.",
        });
      }
      if (/subprocess\.[^\n]*shell\s*=\s*True/i.test(line)) {
        findings.push({
          title: "Shell injection risk in subprocess",
          category: "security",
          severity: "high",
          lineHint: lineNum,
          description: "Passing shell=True to subprocess increases command injection risk.",
          fix: "Pass command arguments as a list with shell=False.",
        });
      }
      if (/(?:execute|executemany)\s*\(\s*f["']|(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]*\{[^}]+\}/i.test(line)) {
        findings.push({
          title: "Possible SQL injection via string interpolation",
          category: "security",
          severity: "critical",
          lineHint: lineNum,
          description: "Interpolating variables directly into SQL strings can allow SQL injection.",
          fix: "Use parameterized queries (?, %s, or bound placeholders) instead of string formatting.",
        });
      }
    } else if (language === "javascript") {
      if (/\beval\s*\(|new\s+Function\s*\(/i.test(line)) {
        findings.push({
          title: "Dynamic code execution risk",
          category: "security",
          severity: "high",
          lineHint: lineNum,
          description: "eval() or new Function() executes strings dynamically and weakens security.",
          fix: "Use JSON.parse() or safe structured logic instead of dynamic code evaluation.",
        });
      }
      if (/innerHTML\s*=|outerHTML\s*=|document\.write\s*\(/i.test(line)) {
        findings.push({
          title: "Potential DOM XSS sink",
          category: "security",
          severity: "high",
          lineHint: lineNum,
          description: "Writing unescaped strings to HTML sinks can introduce Cross-Site Scripting (XSS).",
          fix: "Use textContent or sanitize/escape untrusted HTML before rendering.",
        });
      }
    } else if (language === "html") {
      if (/<script[^>]*\bsrc\s*=\s*["']http:\/\//i.test(line)) {
        findings.push({
          title: "Insecure HTTP script source",
          category: "security",
          severity: "medium",
          lineHint: lineNum,
          description: "Loading scripts over plain HTTP exposes the page to active network tampering.",
          fix: "Use HTTPS URLs and include a Subresource Integrity (SRI) hash where applicable.",
        });
      }
    }
  });

  return { preFindings: findings, detectedSecrets };
}

async function readJsonBody(req) {
  if (req && typeof req.body === "object" && req.body !== null) {
    return req.body;
  }
  if (req && typeof req.body === "string") {
    return JSON.parse(req.body);
  }
  return await new Promise((resolve, reject) => {
    let raw = "";
    let bytes = 0;
    req.on("data", (chunk) => {
      bytes += Buffer.byteLength(chunk);
      if (bytes > MAX_BODY_BYTES) {
        reject(new Error("Request body too large."));
        req.destroy();
        return;
      }
      raw += chunk.toString("utf8");
    });
    req.on("end", () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error("Invalid JSON request body."));
      }
    });
    req.on("error", (err) => reject(err));
  });
}

function getModelCandidates() {
  const envModel = typeof process.env.GEMINI_MODEL === "string" ? process.env.GEMINI_MODEL.trim() : "";
  const list = [];
  if (envModel && /^[a-zA-Z0-9._-]+$/.test(envModel)) {
    list.push(envModel);
  }
  for (const m of FALLBACK_MODELS) {
    if (!list.includes(m)) list.push(m);
  }
  return list;
}

function normalizeAuditResult(raw, language, focus, preFindings, detectedSecrets) {
  const safeRaw = raw && typeof raw === "object" ? raw : {};
  const rawSummary = safeRaw.summary && typeof safeRaw.summary === "object" ? safeRaw.summary : {};
  const rawComplexity = safeRaw.complexity && typeof safeRaw.complexity === "object" ? safeRaw.complexity : {};

  let qualityScore = Number(rawSummary.qualityScore);
  if (!Number.isFinite(qualityScore)) qualityScore = 75;
  qualityScore = Math.max(0, Math.min(100, Math.round(qualityScore)));

  const upperGrade = String(rawSummary.grade || "").trim().toUpperCase();
  const grade = ALLOWED_GRADES.has(upperGrade)
    ? upperGrade
    : qualityScore >= 90
      ? "A"
      : qualityScore >= 80
        ? "B"
        : qualityScore >= 70
          ? "C"
          : qualityScore >= 60
            ? "D"
            : "F";

  const lowerRisk = String(rawSummary.securityRisk || "").trim().toLowerCase();
  const hasCriticalPre = preFindings.some((f) => f.severity === "critical");
  const hasHighPre = preFindings.some((f) => f.severity === "high");
  const securityRisk = ALLOWED_RISK_LEVELS.has(lowerRisk)
    ? lowerRisk
    : hasCriticalPre
      ? "critical"
      : hasHighPre
        ? "high"
        : "low";

  const aiFindings = Array.isArray(safeRaw.findings) ? safeRaw.findings : [];
  const normalizedAiFindings = aiFindings.map((item) => {
    const sev = String(item?.severity || "medium").trim().toLowerCase();
    return {
      title: redactSecretsFromText(String(item?.title || "Code observation"), detectedSecrets),
      category: redactSecretsFromText(String(item?.category || focus || "general"), detectedSecrets),
      severity: ALLOWED_SEVERITIES.has(sev) ? sev : "medium",
      lineHint: redactSecretsFromText(String(item?.lineHint || "General"), detectedSecrets),
      description: redactSecretsFromText(String(item?.description || ""), detectedSecrets),
      fix: redactSecretsFromText(String(item?.fix || ""), detectedSecrets),
    };
  });

  const combinedFindings = [...preFindings, ...normalizedAiFindings];

  const nextSteps = Array.isArray(safeRaw.nextSteps)
    ? safeRaw.nextSteps
        .map((s) => redactSecretsFromText(String(s || "").trim(), detectedSecrets))
        .filter(Boolean)
    : [];

  return {
    language,
    focus,
    summary: {
      overview:
        redactSecretsFromText(String(rawSummary.overview || "").trim(), detectedSecrets) ||
        `Completed ${LANGUAGE_LABELS[language] || language} audit.`,
      qualityScore,
      grade,
      securityRisk,
    },
    complexity: {
      timeComplexity: redactSecretsFromText(String(rawComplexity.timeComplexity || "O(n)"), detectedSecrets),
      spaceComplexity: redactSecretsFromText(String(rawComplexity.spaceComplexity || "O(1)"), detectedSecrets),
      bottleneckSummary: redactSecretsFromText(
        String(rawComplexity.bottleneckSummary || "No major bottleneck identified."),
        detectedSecrets
      ),
    },
    findings: combinedFindings,
    refactoredCode: redactSecretsFromText(String(safeRaw.refactoredCode || ""), detectedSecrets),
    unitTests: redactSecretsFromText(String(safeRaw.unitTests || ""), detectedSecrets),
    nextSteps,
  };
}

export default async function handler(req, res) {
  try {
    const method = String(req?.method || "GET").toUpperCase();
    if (method === "OPTIONS") {
      res.statusCode = 204;
      res.end();
      return;
    }
    if (method !== "POST") {
      res.setHeader("Allow", "POST, OPTIONS");
      sendJson(res, 405, { error: "Method not allowed. Use POST /api/analyze." });
      return;
    }

    const body = await readJsonBody(req);
    const language = String(body?.language || "python").trim().toLowerCase();
    const focus = String(body?.focus || "full").trim().toLowerCase();
    const code = typeof body?.code === "string" ? body.code : "";

    if (!Object.prototype.hasOwnProperty.call(LANGUAGE_LABELS, language)) {
      sendJson(res, 400, { error: "Unsupported language. Choose python, javascript, or html." });
      return;
    }
    if (!Object.prototype.hasOwnProperty.call(FOCUS_INSTRUCTIONS, focus)) {
      sendJson(res, 400, { error: "Unsupported audit focus." });
      return;
    }
    if (!code.trim()) {
      sendJson(res, 400, { error: "Please provide source code to audit." });
      return;
    }
    if (code.length > MAX_CODE_CHARS) {
      sendJson(res, 400, {
        error: `Code exceeds maximum length of ${MAX_CODE_CHARS.toLocaleString()} characters.`,
      });
      return;
    }

    const apiKey = String(process.env.GEMINI_API_KEY || "").trim();
    if (!isValidApiKey(apiKey)) {
      sendJson(res, 503, {
        error: "GEMINI_API_KEY is missing or invalid on the server.",
      });
      return;
    }

    const { preFindings, detectedSecrets } = runDeterministicPreChecks(code, language);
    const ai = new GoogleGenAI({ apiKey });

    const prompt = [
      `Language: ${LANGUAGE_LABELS[language]}`,
      `Audit Focus: ${FOCUS_INSTRUCTIONS[focus]}`,
      "Audit the following code carefully. Return structured JSON matching the schema.",
      "Never output raw secrets or tokens verbatim in any field.",
      "",
      "--- CODE START ---",
      code,
      "--- CODE END ---",
    ].join("\n");

    const candidates = getModelCandidates();
    let lastError = null;
    let parsedJson = null;
    let usedModel = DEFAULT_MODEL;

    for (const modelName of candidates) {
      try {
        const response = await ai.models.generateContent({
          model: modelName,
          contents: prompt,
          config: {
            responseMimeType: "application/json",
            responseSchema: AUDIT_RESPONSE_SCHEMA,
            temperature: 0.2,
          },
        });

        const rawText = typeof response?.text === "string" ? response.text.trim() : "";
        if (!rawText) {
          throw new Error(`Empty response from model ${modelName}`);
        }
        parsedJson = JSON.parse(rawText);
        usedModel = modelName;
        lastError = null;
        break;
      } catch (err) {
        lastError = err;
      }
    }

    if (!parsedJson) {
      const detail = lastError instanceof Error ? lastError.message : "Unknown Gemini error";
      sendJson(res, 502, {
        error: `AI audit failed: ${detail}`,
      });
      return;
    }

    const result = normalizeAuditResult(parsedJson, language, focus, preFindings, detectedSecrets);
    sendJson(res, 200, {
      ...result,
      model: usedModel,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unexpected server error.";
    sendJson(res, 500, { error: `AI audit failed: ${message}` });
  }
}