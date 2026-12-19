import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { evaluatePayment } from "./policy.js";
import { AuditLog } from "./audit.js";
import { ApprovalQueue } from "./queue.js";

export const policy = {
  perTxLimit: 25, dailyLimit: 60, maxTxPerHour: 5, requirePurpose: true,
  approvalThreshold: 15,
  assets: [
    { code: "XLM", perTxLimit: 25, dailyLimit: 60 },
    { code: "USDC", issuer: process.env.USDC_ISSUER || "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5", perTxLimit: 50, dailyLimit: 100 },
  ],
  merchants: [{ address: process.env.MERCHANT || "GMERCHANTDEMO", name: "Data API (x402)", maxAmount: 25, dailyCap: 40 }],
};
const history = [];
const audit = new AuditLog();
const queue = new ApprovalQueue();
const proof = existsSync(new URL("../demo-result.json", import.meta.url))
  ? JSON.parse(readFileSync(new URL("../demo-result.json", import.meta.url))) : null;

function json(res, code, obj) {
  res.writeHead(code, { "content-type": "application/json" });
  res.end(JSON.stringify(obj));
}
createServer((req, res) => {
  if (req.url === "/api/evaluate" && req.method === "POST") {
    let body = ""; req.on("data", c => body += c); req.on("end", () => {
      try {
        const r = JSON.parse(body);
        const v = evaluatePayment(policy, r, history);
        const entry = audit.record(r, v);
        let queued = null;
        if (v.decision === "NEEDS_OWNER_APPROVAL") queued = queue.enqueue(r, v).id;
        if (v.decision === "APPROVED") history.push({ ...r, decision: v.decision, at: Date.now() });
        json(res, 200, { ...v, auditSeq: entry.seq, auditHash: entry.hash, queueId: queued });
      } catch { json(res, 400, { error: "bad json" }); }
    });
    return;
  }
  if (req.url === "/api/queue" && req.method === "GET") return json(res, 200, queue.list());
  if (req.url.startsWith("/api/queue/") && req.method === "POST") {
    let body = ""; req.on("data", c => body += c); req.on("end", () => {
      try {
        const { approve } = JSON.parse(body || "{}");
        const id = req.url.split("/")[3];
        const result = queue.decide(id, !!approve, policy, history);
        if (result.ok && approve) history.push({ ...result.item.request, decision: "APPROVED", at: Date.now() });
        json(res, result.ok ? 200 : 409, result);
      } catch { json(res, 400, { error: "bad json" }); }
    });
    return;
  }
  if (req.url === "/api/policy") return json(res, 200, policy);
  if (req.url === "/api/audit") return json(res, 200, { verify: audit.verify(), entries: audit.entries });
  if (req.url === "/api/proof") return json(res, 200, proof || {});
  const file = new URL("../public/index.html", import.meta.url);
  res.writeHead(200, { "content-type": "text/html" });
  res.end(existsSync(file) ? readFileSync(file) : "Orbit Guard");
}).listen(process.env.PORT || 8787, () =>
  console.log("Orbit Guard dashboard on http://localhost:" + (process.env.PORT || 8787)));
