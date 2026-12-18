import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { evaluatePayment } from "./policy.js";

const policy = { perTxLimit: 25, dailyLimit: 60, maxTxPerHour: 5, requirePurpose: true,
  merchants: [{ address: process.env.MERCHANT || "GMERCHANTDEMO", name: "Data API (x402)", maxAmount: 25 }] };
const history = [];

createServer((req, res) => {
  if (req.url === "/api/evaluate" && req.method === "POST") {
    let body = ""; req.on("data", c => body += c); req.on("end", () => {
      try {
        const r = JSON.parse(body);
        const v = evaluatePayment(policy, r, history);
        history.push({ ...r, decision: v.decision, at: Date.now() });
        res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(v));
      } catch { res.writeHead(400); res.end("{}"); }
    });
    return;
  }
  if (req.url === "/api/policy") { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(policy)); return; }
  const file = new URL("../public/index.html", import.meta.url);
  res.writeHead(200, { "content-type": "text/html" });
  res.end(existsSync(file) ? readFileSync(file) : "Orbit Guard");
}).listen(process.env.PORT || 8787, () => console.log("Orbit Guard dashboard on http://localhost:" + (process.env.PORT || 8787)));
