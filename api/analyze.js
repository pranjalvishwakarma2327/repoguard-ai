import { analyzeCode } from "../lib/analyzer.js";
import { MAX_BODY_BYTES, validateAnalyzePayload } from "../lib/validation.js";

function sendJson(res, statusCode, payload) {
  if (res.writableEnded) {
    return;
  }
  res.statusCode = statusCode;
  if (!res.headersSent) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
  }
  res.end(JSON.stringify(payload));
}

async function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  if (req.body !== undefined) {
    if (Buffer.isBuffer(req.body)) {
      if (req.body.length > maxBytes) {
        const err = new Error("Request body exceeds maximum allowed size (64 KB).");
        err.statusCode = 413;
        throw err;
      }
      const raw = req.body.toString("utf8");
      if (!raw.trim()) {
        const err = new Error("Empty request body.");
        err.statusCode = 400;
        throw err;
      }
      try {
        return JSON.parse(raw);
      } catch {
        const err = new Error("Invalid JSON request body.");
        err.statusCode = 400;
        throw err;
      }
    }

    if (typeof req.body === "string") {
      if (Buffer.byteLength(req.body, "utf8") > maxBytes) {
        const err = new Error("Request body exceeds maximum allowed size (64 KB).");
        err.statusCode = 413;
        throw err;
      }
      if (!req.body.trim()) {
        const err = new Error("Empty request body.");
        err.statusCode = 400;
        throw err;
      }
      try {
        return JSON.parse(req.body);
      } catch {
        const err = new Error("Invalid JSON request body.");
        err.statusCode = 400;
        throw err;
      }
    }

    if (req.body === null || typeof req.body !== "object") {
      const err = new Error("Request body must be a JSON object with 'code' and 'language'.");
      err.statusCode = 400;
      throw err;
    }

    if (Buffer.byteLength(JSON.stringify(req.body), "utf8") > maxBytes) {
      const err = new Error("Request body exceeds maximum allowed size (64 KB).");
      err.statusCode = 413;
      throw err;
    }

    return req.body;
  }

  return new Promise((resolve, reject) => {
    let totalBytes = 0;
    const chunks = [];

    req.on("data", (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        const err = new Error("Request body exceeds maximum allowed size (64 KB).");
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      if (!raw.trim()) {
        const err = new Error("Empty request body.");
        err.statusCode = 400;
        reject(err);
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error("Invalid JSON request body.");
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on("error", () => {
      const err = new Error("Failed to read request body.");
      err.statusCode = 400;
      reject(err);
    });
  });
}

/**
 * HTTP handler for POST /api/analyze (compatible with Node http server & Vercel serverless).
 * Exports only a default handler so Vercel's Node runtime never hits ESM export mismatches.
 *
 * @param {import("node:http").IncomingMessage & { body?: any }} req
 * @param {import("node:http").ServerResponse} res
 * @param {{ analyzeFn?: typeof analyzeCode }} [options]
 */
export default async function handler(req, res, options = {}) {
  try {
    const method = String(req?.method || "").toUpperCase();
    if (method !== "POST") {
      if (!res.headersSent) {
        res.setHeader("Allow", "POST");
      }
      return sendJson(res, 405, { error: "Method not allowed. Use POST /api/analyze." });
    }

    const contentType = String(req?.headers?.["content-type"] || "");
    if (!contentType.toLowerCase().includes("application/json")) {
      return sendJson(res, 415, {
        error: "Unsupported Media Type. Send Content-Type: application/json.",
      });
    }

    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, err.statusCode || 400, { error: err.message });
    }

    const validation = validateAnalyzePayload(body);
    if (!validation.ok) {
      return sendJson(res, 400, {
        error: validation.error,
        field: validation.field || null,
      });
    }

    const runAnalysis = options.analyzeFn || analyzeCode;

    try {
      const result = await runAnalysis(validation.value);
      return sendJson(res, 200, result);
    } catch (err) {
      const statusCode = err?.statusCode && Number.isInteger(err.statusCode) ? err.statusCode : 502;
      const safeMessage =
        statusCode === 503
          ? err.message
          : "AI audit failed. Verify GEMINI_API_KEY, model availability, and try again.";
      console.error("[/api/analyze] Audit error:", err?.message || "Unknown error");
      return sendJson(res, statusCode, { error: safeMessage });
    }
  } catch (err) {
    console.error("[/api/analyze] Unhandled error:", err);
    return sendJson(res, 500, {
      error: "Internal server error while processing analysis request.",
    });
  }
}
