import http from "http";
import fs   from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname  = path.dirname(fileURLToPath(import.meta.url));
const PORT       = 3000;
const OLLAMA_URL = "http://localhost:11434";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css":  "text/css",
  ".js":   "application/javascript",
  ".json": "application/json",
  ".png":  "image/png",
  ".svg":  "image/svg+xml",
};

const server = http.createServer(async (req, res) => {
  // ── CORS headers (for safety) ───────────────────────────
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }

  // ── Proxy /api/* → Ollama ───────────────────────────────
  if (req.url.startsWith("/api/")) {
    const targetUrl = OLLAMA_URL + req.url;
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", async () => {
      const body = Buffer.concat(chunks);
      try {
        const upstream = await fetch(targetUrl, {
          method:  req.method,
          headers: { "Content-Type": "application/json" },
          body:    body.length ? body : undefined,
        });
        const data = await upstream.arrayBuffer();
        res.writeHead(upstream.status, { "Content-Type": "application/json" });
        res.end(Buffer.from(data));
      } catch (e) {
        res.writeHead(502, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Cannot reach Ollama: " + e.message }));
      }
    });
    return;
  }

  // ── Serve static files ──────────────────────────────────
  let filePath = path.join(__dirname, req.url === "/" ? "rbac-ui.html" : req.url);
  const ext    = path.extname(filePath);

  fs.readFile(filePath, (err, data) => {
    if (err) {
      if (err.code === "ENOENT") {
        // fall back to index.html (SPA behaviour)
        fs.readFile(path.join(__dirname, "rbac-ui.html"), (e2, d2) => {
          if (e2) { res.writeHead(404); res.end("Not found"); return; }
          res.writeHead(200, { "Content-Type": MIME[".html"] });
          res.end(d2);
        });
      } else {
        res.writeHead(500); res.end("Server error");
      }
      return;
    }
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
    res.end(data);
  });
});

server.listen(PORT, () => {
  console.log(`\n  ┌──────────────────────────────────────────┐`);
  console.log(`  │  🛡  RBAC Analyzer                        │`);
  console.log(`  │  → http://localhost:${PORT}                  │`);
  console.log(`  │                                          │`);
  console.log(`  │  Proxying Ollama at ${OLLAMA_URL}  │`);
  console.log(`  └──────────────────────────────────────────┘\n`);
});
