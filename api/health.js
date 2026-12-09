import { getConfiguredModel } from "./analyze.js";
import { LANGUAGE_LABELS, MAX_CODE_CHARS, isValidApiKey } from "../lib/validation.js";

/**
 * HTTP handler for GET /api/health (compatible with Node http server & Vercel serverless).
 * Never exposes secret values.
 *
 * @param {import("node:http").IncomingMessage} req
 * @param {import("node:http").ServerResponse} res
 */
export default async function handler(req, res) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.statusCode = 405;
    res.setHeader("Allow", "GET, HEAD");
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.end(JSON.stringify({ error: "Method not allowed. Use GET /api/health." }));
    return;
  }

  res.statusCode = 200;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");

  if (req.method === "HEAD") {
    res.end();
    return;
  }

  res.end(
    JSON.stringify({
      status: "ok",
      configured: isValidApiKey(process.env.GEMINI_API_KEY),
      model: getConfiguredModel(),
      maxCodeChars: MAX_CODE_CHARS,
      supportedLanguages: Object.entries(LANGUAGE_LABELS).map(([id, label]) => ({
        id,
        label,
      })),
    })
  );
}
