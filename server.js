import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import analyzeHandler from "./api/analyze.js";
import healthHandler from "./api/health.js";
import { loadEnv } from "./lib/env.js";
import { isValidApiKey } from "./lib/validation.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
loadEnv(__dirname);

const PUBLIC_DIR = path.resolve(__dirname, "public");
const PORT = Number.parseInt(process.env.PORT || "3000", 10) || 3000;
const HOST = process.env.HOST || "127.0.0.1";

const MIME_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
});

// Simple sliding-window in-memory rate limiter for /api/analyze (20 requests / 60s per IP).
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 20;
const requestBuckets = new Map();

function isRateLimited(clientKey) {
  const now = Date.now();
  const timestamps = requestBuckets.get(clientKey) || [];
  const recent = timestamps.filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);

  if (recent.length >= RATE_LIMIT_MAX_REQUESTS) {
    requestBuckets.set(clientKey, recent);
    return true;
  }

  recent.push(now);
  requestBuckets.set(clientKey, recent);

  // Periodic cleanup to keep memory bounded.
  if (requestBuckets.size > 1000) {
    for (const [key, list] of requestBuckets.entries()) {
      if (list.every((ts) => now - ts >= RATE_LIMIT_WINDOW_MS)) {
        requestBuckets.delete(key);
      }
    }
  }

  return false;
}

function applySecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' data:",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "frame-ancestors 'none'",
    ].join("; ")
  );
}

async function serveStaticFile(reqPath, res) {
  const cleanPath = reqPath === "/" ? "/index.html" : reqPath;
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(cleanPath);
  } catch {
    res.statusCode = 400;
    res.end("Bad Request");
    return;
  }

  const relativePath = decodedPath.replace(/^\/+/, "");
  const resolved = path.resolve(PUBLIC_DIR, relativePath);

  if (resolved !== PUBLIC_DIR && !resolved.startsWith(PUBLIC_DIR + path.sep)) {
    res.statusCode = 403;
    res.end("Forbidden");
    return;
  }

  try {
    const stat = await fs.stat(resolved);
    if (!stat.isFile()) {
      res.statusCode = 404;
      res.end("Not Found");
      return;
    }

    const ext = path.extname(resolved).toLowerCase();
    const contentType = MIME_TYPES[ext] || "application/octet-stream";
    const fileBuffer = await fs.readFile(resolved);

    res.statusCode = 200;
    res.setHeader("Content-Type", contentType);
    res.setHeader("Cache-Control", ext === ".html" ? "no-cache" : "public, max-age=3600");
    res.end(fileBuffer);
  } catch {
    res.statusCode = 404;
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.end("Not Found");
  }
}

export function createAppServer() {
  return http.createServer(async (req, res) => {
    applySecurityHeaders(res);

    const requestUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = requestUrl.pathname;

    if (pathname === "/api/health") {
      await healthHandler(req, res);
      return;
    }

    if (pathname === "/api/analyze") {
      const clientIp = req.socket.remoteAddress || "unknown";
      if (isRateLimited(clientIp)) {
        res.statusCode = 429;
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.setHeader("Retry-After", "60");
        res.end(
          JSON.stringify({
            error: "Rate limit exceeded. Please wait up to 60 seconds before running another audit.",
          })
        );
        return;
      }

      await analyzeHandler(req, res);
      return;
    }

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.statusCode = 405;
      res.setHeader("Allow", "GET, HEAD");
      res.end("Method Not Allowed");
      return;
    }

    await serveStaticFile(pathname, res);
  });
}

const isMainModule =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule && !process.env.VERCEL) {
  const server = createAppServer();
  server.listen(PORT, HOST, () => {
    const keyReady = isValidApiKey(process.env.GEMINI_API_KEY);
    console.log(`RepoGuard AI running at http://${HOST}:${PORT}`);
    console.log(
      `Gemini API Key status: ${keyReady ? "configured (env)" : "NOT configured — set GEMINI_API_KEY in .env"}`
    );
  });
}
