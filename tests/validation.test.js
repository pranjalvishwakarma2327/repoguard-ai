import test from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import {
  MAX_BODY_BYTES,
  MAX_CODE_CHARS,
  getConfiguredModel,
  isValidApiKey,
  maskSecret,
  runDeterministicPreChecks,
  validateAnalyzePayload,
} from "../lib/validation.js";
import { analyzeCode, normalizeAuditResult } from "../lib/analyzer.js";
import handler from "../api/analyze.js";
import healthHandler from "../api/health.js";

function createMockRes() {
  const headers = new Map();
  let body = "";
  return {
    statusCode: 200,
    setHeader(name, value) {
      headers.set(String(name).toLowerCase(), String(value));
    },
    getHeader(name) {
      return headers.get(String(name).toLowerCase());
    },
    end(chunk = "") {
      body += chunk ? String(chunk) : "";
    },
    getJson() {
      return JSON.parse(body);
    },
    getRawBody() {
      return body;
    },
  };
}

function createJsonStreamReq({ method = "POST", contentType = "application/json", chunks = [] }) {
  const stream = Readable.from(chunks);
  stream.method = method;
  stream.headers = contentType === null ? {} : { "content-type": contentType };
  return stream;
}

test("validateAnalyzePayload accepts supported languages, aliases, boundaries, and focus modes", () => {
  const py = validateAnalyzePayload({ code: "print('hi')", language: " py " });
  assert.equal(py.ok, true);
  assert.equal(py.value.language, "python");
  assert.equal(py.value.languageLabel, "Python");
  assert.equal(py.value.focus, "all");

  const js = validateAnalyzePayload({ code: "const x = 1;", language: "JS", focus: "SECURITY" });
  assert.equal(js.ok, true);
  assert.equal(js.value.language, "javascript");
  assert.equal(js.value.focus, "security");

  for (const alias of ["html", "css", "html/css", "html-css"]) {
    const res = validateAnalyzePayload({ code: "<h1>Hello</h1>", language: alias });
    assert.equal(res.ok, true);
    assert.equal(res.value.language, "html-css");
  }

  const exactMax = validateAnalyzePayload({
    code: "x".repeat(MAX_CODE_CHARS),
    language: "python",
    focus: "refactor",
  });
  assert.equal(exactMax.ok, true);
  assert.equal(exactMax.value.focus, "refactor");
});

test("validateAnalyzePayload rejects invalid payloads, types, sizes, and prototype pollution", () => {
  assert.equal(validateAnalyzePayload(null).ok, false);
  assert.equal(validateAnalyzePayload(undefined).ok, false);
  assert.equal(validateAnalyzePayload("string").ok, false);
  assert.equal(validateAnalyzePayload([]).ok, false);

  assert.equal(validateAnalyzePayload({ code: 123, language: "python" }).field, "code");
  assert.equal(validateAnalyzePayload({ code: "   \n\t ", language: "python" }).field, "code");
  assert.equal(validateAnalyzePayload({ code: "x\0y", language: "python" }).field, "code");
  assert.equal(
    validateAnalyzePayload({ code: "a".repeat(MAX_CODE_CHARS + 1), language: "python" }).field,
    "code"
  );

  assert.equal(validateAnalyzePayload({ code: "x = 1" }).field, "language");
  assert.equal(validateAnalyzePayload({ code: "x = 1", language: 42 }).field, "language");
  assert.equal(validateAnalyzePayload({ code: "x = 1", language: "ruby" }).field, "language");

  assert.equal(
    validateAnalyzePayload({ code: "x = 1", language: "python", focus: 123 }).field,
    "focus"
  );
  assert.equal(
    validateAnalyzePayload({ code: "x = 1", language: "python", focus: "invalid" }).field,
    "focus"
  );

  for (const key of ["__proto__", "constructor", "prototype"]) {
    const payload = JSON.parse(`{"code":"x=1","language":"python","${key}":{}}`);
    assert.equal(validateAnalyzePayload(payload).ok, false);
  }
});

test("isValidApiKey and maskSecret handle edge cases safely", () => {
  assert.equal(isValidApiKey(null), false);
  assert.equal(isValidApiKey(undefined), false);
  assert.equal(isValidApiKey(12345), false);
  assert.equal(isValidApiKey(""), false);
  assert.equal(isValidApiKey("short_key_12345"), false);
  assert.equal(isValidApiKey("your_gemini_api_key_here"), false);
  assert.equal(isValidApiKey("your_api_key_value_123"), false);
  assert.equal(isValidApiKey("replace_with_real_key"), false);
  assert.equal(isValidApiKey("example_key_123456789"), false);
  assert.equal(isValidApiKey("test_key_123456789012"), false);
  assert.equal(isValidApiKey("placeholder-1234567890"), false);
  assert.equal(isValidApiKey("random-non-google-key-123456"), false);
  assert.equal(isValidApiKey("AIza short with spaces 12345"), false);
  assert.equal(isValidApiKey("AQ.short"), false);
  assert.equal(isValidApiKey("AQ." + "1234567890123456"), false); // length 19 < 20
  assert.equal(isValidApiKey("AQ." + "12345678901234567"), true); // length 20
  assert.equal(isValidApiKey(`  ${"AIza" + "SyDummyValidLookingKey123456"}  `), true);
  assert.equal(isValidApiKey(`  ${"AQ." + "Ab8RN6DummyValidKey123456789"}  `), true);

  assert.equal(maskSecret("short"), "[REDACTED]");
  assert.equal(maskSecret("12345678"), "[REDACTED]");
  assert.equal(maskSecret("abcd12345678wxyz"), "abcd...wxyz");
});

test("runDeterministicPreChecks covers Python, JavaScript, HTML/CSS, and clean inputs", () => {
  const fakeGoogleKey = "AIza" + "SySecretKey123456789012345";
  const fakeAqKey = "AQ." + "Ab8RN6SecretAuthKey1234567890";
  const fakeAwsKey = "AKIA" + "IOSFODNN7EXAMPLE";
  const fakeSkKey = "sk-" + "demoTokenValue123456789012";

  const pyFindings = runDeterministicPreChecks(
    [
      `API_KEY = "${fakeGoogleKey}"`,
      `AUTH_KEY = "${fakeAqKey}"`,
      `AWS_KEY = "${fakeAwsKey}"`,
      `subprocess.run(cmd, shell=True)`,
      `eval(user_expr)`,
      `q = f"SELECT * FROM users WHERE id = {uid}"`,
    ].join("\n"),
    "python"
  );
  assert.equal(pyFindings.filter((f) => f.category === "hardcoded-secret").length, 3);
  assert.equal(pyFindings.filter((f) => f.category === "injection").length, 3);
  assert.equal(pyFindings.some((f) => f.description.includes(fakeGoogleKey)), false);
  assert.equal(pyFindings.some((f) => f.description.includes(fakeAqKey)), false);
  assert.equal(pyFindings.some((f) => f.description.includes(fakeAwsKey)), false);

  const jsFindings = runDeterministicPreChecks(
    [
      `const secret_key = "${fakeSkKey}";`,
      `el.innerHTML = userInput;`,
      `document.write(msg);`,
      `const fn = new Function("return " + expr);`,
    ].join("\n"),
    "javascript"
  );
  assert.equal(jsFindings.some((f) => f.category === "hardcoded-secret"), true);
  assert.equal(jsFindings.filter((f) => f.category === "xss").length, 2);
  assert.equal(jsFindings.some((f) => f.category === "injection"), true);
  assert.equal(jsFindings.some((f) => f.description.includes(fakeSkKey)), false);

  const htmlFindings = runDeterministicPreChecks(
    `<img src="x" onerror="steal()"><a href="JAVASCRIPT:alert(1)">Link</a>`,
    "html-css"
  );
  assert.equal(htmlFindings.length, 2);
  assert.equal(htmlFindings.every((f) => f.category === "xss"), true);

  const cleanPy = runDeterministicPreChecks("def add(a: int, b: int) -> int:\n    return a + b", "python");
  assert.equal(cleanPy.length, 0);
});

test("normalizeAuditResult clamps scores, validates enums, and deduplicates security findings", () => {
  const normalized = normalizeAuditResult(
    {
      summary: { score: 150, grade: "Z", overview: "" },
      bugAndComplexity: {
        issues: [{ severity: "unknown", title: "Off by one", lineHint: "Line 2" }],
      },
      securityAudit: {
        overallRisk: "invalid",
        findings: [
          {
            category: "hardcoded-secret",
            severity: "critical",
            title: "Gemini reported key",
            lineHint: "line 1",
            description: "Key exposed",
            remediation: "Use env",
          },
        ],
      },
    },
    [
      {
        category: "hardcoded-secret",
        severity: "critical",
        title: "Static scanner key",
        lineHint: "Line 1",
        description: "Duplicate on line 1",
        remediation: "Use env",
      },
      {
        category: "xss",
        severity: "high",
        title: "DOM XSS",
        lineHint: "Line 4",
        description: "innerHTML sink",
        remediation: "Use textContent",
      },
    ],
    { language: "javascript", languageLabel: "JavaScript", model: "gemini-2.5-flash" }
  );

  assert.equal(normalized.summary.score, 100);
  assert.equal(normalized.summary.grade, "C");
  assert.equal(normalized.bugAndComplexity.issues[0].severity, "medium");
  // Line 1 hardcoded-secret deduplicated; Line 4 xss merged.
  assert.equal(normalized.securityAudit.findings.length, 2);
  assert.equal(normalized.securityAudit.overallRisk, "critical");
  assert.equal(normalized.unitTests.framework, "node:test");

  const lowClamp = normalizeAuditResult(
    { summary: { score: -20, grade: "A" } },
    [],
    { language: "html-css", languageLabel: "HTML/CSS", model: "gemini-2.5-flash" }
  );
  assert.equal(lowClamp.summary.score, 0);
  assert.equal(lowClamp.summary.grade, "A");
  assert.equal(lowClamp.unitTests.framework, "DOM & Accessibility Checks");
});

test("analyzeCode parses fenced JSON, enforces missing API key 503, and merges static checks", async () => {
  await assert.rejects(
    () =>
      analyzeCode(
        { code: "print(1)", language: "python", languageLabel: "Python" },
        { apiKey: "your_gemini_api_key_here" }
      ),
    (err) => err.statusCode === 503
  );

  const mockAiClient = {
    models: {
      generateContent: async () => ({
        text: [
          "```json",
          JSON.stringify({
            summary: { score: 42, grade: "D", overview: "Needs fixes." },
            bugAndComplexity: {
              timeComplexity: "O(n^2)",
              spaceComplexity: "O(n)",
              optimalComplexity: "O(n)",
              issues: [
                {
                  severity: "high",
                  title: "Quadratic scan",
                  lineHint: "Lines 2-5",
                  description: "Nested loop.",
                  fixSuggestion: "Use Set.",
                },
              ],
            },
            securityAudit: {
              overallRisk: "medium",
              inputValidationStatus: "Missing type validation.",
              findings: [],
            },
            refactoredCode: {
              code: "function hasDup(items) { return new Set(items).size !== items.length; }",
              improvements: ["Replaced nested loops with Set."],
            },
            unitTests: {
              framework: "node:test",
              code: "test('detects duplicates', () => {});",
              testCasesCovered: ["Detects duplicate items"],
            },
          }),
          "```",
        ].join("\n"),
      }),
    },
  };

  const report = await analyzeCode(
    {
      code: `const KEY = "${"AIza" + "SySecretKey123456789012345"}";\nfunction f(a){ return a; }`,
      language: "javascript",
      languageLabel: "JavaScript",
      focus: "all",
    },
    { aiClient: mockAiClient, model: "gemini-2.5-flash" }
  );

  assert.equal(report.summary.score, 42);
  assert.equal(report.securityAudit.overallRisk, "critical");
  assert.equal(report.securityAudit.findings.length >= 1, true);
  assert.match(report.refactoredCode.code, /new Set/);
});

test("Vercel/Node handler enforces HTTP method, Content-Type, body size, and response headers", async () => {
  // 405 on GET
  const resGet = createMockRes();
  await handler({ method: "GET", headers: {} }, resGet);
  assert.equal(resGet.statusCode, 405);
  assert.equal(resGet.getHeader("allow"), "POST");

  // 415 on non-JSON Content-Type
  const resType = createMockRes();
  await handler(
    { method: "POST", headers: { "content-type": "text/plain" }, body: {} },
    resType
  );
  assert.equal(resType.statusCode, 415);

  // Vercel pre-parsed req.body: invalid JSON string -> 400
  const resBadStr = createMockRes();
  await handler(
    { method: "POST", headers: { "content-type": "application/json" }, body: "{bad json" },
    resBadStr
  );
  assert.equal(resBadStr.statusCode, 400);

  // Vercel pre-parsed req.body: oversized Buffer -> 413
  const resBigBuf = createMockRes();
  await handler(
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: Buffer.alloc(MAX_BODY_BYTES + 10, "a"),
    },
    resBigBuf
  );
  assert.equal(resBigBuf.statusCode, 413);

  // Streamed empty body -> 400
  const resEmptyStream = createMockRes();
  await handler(createJsonStreamReq({ chunks: ["   "] }), resEmptyStream);
  assert.equal(resEmptyStream.statusCode, 400);

  // Streamed oversized body -> 413
  const resBigStream = createMockRes();
  await handler(
    createJsonStreamReq({ chunks: ["x".repeat(MAX_BODY_BYTES + 1)] }),
    resBigStream
  );
  assert.equal(resBigStream.statusCode, 413);

  // Vercel pre-parsed object + successful analysis -> 200
  const resOk = createMockRes();
  await handler(
    {
      method: "POST",
      headers: { "content-type": "Application/JSON; charset=utf-8" },
      body: { code: "print('hello')", language: "python" },
    },
    resOk,
    {
      analyzeFn: async (input) => ({ ok: true, language: input.language }),
    }
  );
  assert.equal(resOk.statusCode, 200);
  assert.equal(resOk.getHeader("cache-control"), "no-store");
  assert.deepEqual(resOk.getJson(), { ok: true, language: "python" });

  // Focus normalization maps frontend/alias values and defaults unknown focus strings to "full"
  for (const [rawFocus, expectedFocus] of [
    ["all", "full"],
    ["full_audit", "full"],
    ["bugs_security", "bugs"],
    ["security_audit", "security"],
    ["refactor", "refactor"],
    ["tests", "tests"],
    ["unknown_custom_focus", "full"],
  ]) {
    const resFocus = createMockRes();
    await handler(
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: { code: "print('hello')", language: "python", focus: rawFocus },
      },
      resFocus,
      {
        analyzeFn: async (input) => ({ focus: input.focus }),
      }
    );
    assert.equal(resFocus.statusCode, 200);
    assert.equal(resFocus.getJson().focus, expectedFocus);
  }

  // Upstream error surfaces concise message prefixed with "AI audit failed: "
  const resErr = createMockRes();
  await handler(
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: { code: "print('hello')", language: "python" },
    },
    resErr,
    {
      analyzeFn: async () => {
        throw new Error("Model gemini-2.5-flash is not found");
      },
    }
  );
  assert.equal(resErr.statusCode, 502);
  assert.equal(resErr.getJson().error, "AI audit failed: Model gemini-2.5-flash is not found");

  // Self-contained handler returns 503 when GEMINI_API_KEY is missing/placeholder
  const prevKey = process.env.GEMINI_API_KEY;
  process.env.GEMINI_API_KEY = "your_gemini_api_key_here";
  try {
    const resNoKey = createMockRes();
    await handler(
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: { code: "print('hello')", language: "python" },
      },
      resNoKey
    );
    assert.equal(resNoKey.statusCode, 503);
    assert.match(resNoKey.getJson().error, /GEMINI_API_KEY/);
  } finally {
    if (prevKey === undefined) {
      delete process.env.GEMINI_API_KEY;
    } else {
      process.env.GEMINI_API_KEY = prevKey;
    }
  }
});

test("healthHandler reports status safely without leaking GEMINI_API_KEY and rejects POST", async () => {
  const prevKey = process.env.GEMINI_API_KEY;
  const fakeKey = "AQ." + "Ab8RN6HealthCheckKey1234567890";
  process.env.GEMINI_API_KEY = fakeKey;

  try {
    const resGet = createMockRes();
    await healthHandler({ method: "GET" }, resGet);
    assert.equal(resGet.statusCode, 200);
    const body = resGet.getJson();
    assert.equal(body.status, "ok");
    assert.equal(body.configured, true);
    assert.equal(body.model, getConfiguredModel());
    assert.equal(resGet.getRawBody().includes(fakeKey), false);

    const resPost = createMockRes();
    await healthHandler({ method: "POST" }, resPost);
    assert.equal(resPost.statusCode, 405);
    assert.equal(resPost.getHeader("allow"), "GET, HEAD");

    // Top-level try/catch returns HTTP 200 degraded JSON instead of crashing
    const resCrash = createMockRes();
    await healthHandler(
      {
        get method() {
          throw new Error("boom");
        },
      },
      resCrash
    );
    assert.equal(resCrash.statusCode, 200);
    assert.equal(resCrash.getJson().status, "degraded");

    // Top-level try/catch in /api/analyze returns HTTP 500 JSON instead of crashing
    const resAnalyzeCrash = createMockRes();
    await handler(
      {
        get method() {
          throw new Error("boom");
        },
      },
      resAnalyzeCrash
    );
    assert.equal(resAnalyzeCrash.statusCode, 500);
    assert.ok(resAnalyzeCrash.getJson().error);
  } finally {
    if (prevKey === undefined) {
      delete process.env.GEMINI_API_KEY;
    } else {
      process.env.GEMINI_API_KEY = prevKey;
    }
  }
});
