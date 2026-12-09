export default async function handler(req, res) {
  try {
    const method = String(req?.method || "GET").toUpperCase();
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");

    if (method === "HEAD") {
      res.statusCode = 200;
      if (!res.writableEnded) res.end();
      return;
    }

    if (method !== "GET") {
      res.setHeader("Allow", "GET, HEAD");
      res.statusCode = 405;
      res.end(JSON.stringify({ ok: false, error: "Method not allowed" }));
      return;
    }

    const key = String(process.env.GEMINI_API_KEY || "").trim();
    const defaultModel = "gemini-2.5-flash";
    const fallbackModels = ["gemini-2.5-flash", "gemini-3.5-flash-lite", "gemini-3.5-flash"];
    res.statusCode = 200;
    res.end(
      JSON.stringify({
        ok: true,
        status: "ok",
        configured: key.length >= 20,
        model: String(process.env.GEMINI_MODEL || defaultModel).trim() || defaultModel,
        fallbackModels,
      })
    );
  } catch (err) {
    res.statusCode = 200;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.end(
      JSON.stringify({
        ok: false,
        status: "degraded",
        message: err instanceof Error ? err.message : "Health check error",
      })
    );
  }
}