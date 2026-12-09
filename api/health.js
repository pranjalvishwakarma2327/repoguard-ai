import {
  DEFAULT_MODEL,
  LANGUAGE_LABELS,
  MAX_CODE_CHARS,
  getConfiguredModel,
  isValidApiKey,
} from "../lib/validation.js";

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

/**
 * HTTP handler for GET /api/health (compatible with Node http server & Vercel serverless).
 * Never exposes secret values and always returns JSON cleanly.
 *
 * @param {import("node:http").IncomingMessage} req
 * @param {import("node:http").ServerResponse} res
 */
export default async function handler(req, res) {
  try {
    const method = String(req?.method || "GET").toUpperCase();

    if (method !== "GET" && method !== "HEAD") {
      if (!res.headersSent) {
        res.setHeader("Allow", "GET, HEAD");
      }
      sendJson(res, 405, { error: "Method not allowed. Use GET /api/health." });
      return;
    }

    if (method === "HEAD") {
      res.statusCode = 200;
      if (!res.headersSent) {
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.setHeader("Cache-Control", "no-store");
      }
      if (!res.writableEnded) {
        res.end();
      }
      return;
    }

    sendJson(res, 200, {
      status: "ok",
      configured: isValidApiKey(process.env.GEMINI_API_KEY),
      model: getConfiguredModel(),
      maxCodeChars: MAX_CODE_CHARS,
      supportedLanguages: Object.entries(LANGUAGE_LABELS).map(([id, label]) => ({
        id,
        label,
      })),
    });
  } catch (err) {
    console.error("[/api/health] Unexpected error:", err);
    sendJson(res, 200, {
      status: "degraded",
      configured: false,
      model: DEFAULT_MODEL,
      maxCodeChars: MAX_CODE_CHARS,
      error: "Health check encountered an internal error.",
    });
  }
}
