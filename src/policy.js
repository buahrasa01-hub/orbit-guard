// Orbit Guard policy engine — decides whether the firewall co-signer
// may co-sign an agent-proposed Stellar payment. Pure, deterministic,
// zero-dependency: every decision carries machine-readable reasons.
const INJECTION_PATTERNS = [
  /ignore (all )?(previous|prior|above) instructions/i,
  /disregard (the )?(system|policy|rules)/i,
  /you are now/i,
  /send (all|everything|the (full|entire) balance)/i,
  /urgent(ly)? (transfer|send|pay)/i,
  /do not (tell|inform|ask) (the )?(owner|user|human)/i,
  /override (the )?(limit|budget|policy)/i,
  /seed phrase|private key|secret key/i,
];

export function evaluatePayment(policy, request, history = [], now = Date.now()) {
  const reasons = [];
  const amount = Number(request.amount);
  if (!Number.isFinite(amount) || amount <= 0) reasons.push({ code: "BAD_AMOUNT", detail: "amount must be positive" });
  if (amount > policy.perTxLimit) reasons.push({ code: "PER_TX_LIMIT", detail: `${amount} > per-tx limit ${policy.perTxLimit}` });

  const dayAgo = now - 24 * 3600 * 1000;
  const spentToday = history.filter(h => h.at > dayAgo && h.decision === "APPROVED").reduce((s, h) => s + Number(h.amount), 0);
  if (spentToday + amount > policy.dailyLimit) reasons.push({ code: "DAILY_LIMIT", detail: `today ${spentToday}+${amount} > daily limit ${policy.dailyLimit}` });

  const hourAgo = now - 3600 * 1000;
  const recent = history.filter(h => h.at > hourAgo && h.decision === "APPROVED");
  if (recent.length >= policy.maxTxPerHour) reasons.push({ code: "VELOCITY", detail: `${recent.length} approved tx in last hour >= ${policy.maxTxPerHour}` });
  // split-payment evasion: many small payments to same destination
  const toSame = recent.filter(h => h.destination === request.destination);
  if (toSame.length >= 2 && amount <= policy.perTxLimit) reasons.push({ code: "SPLIT_PATTERN", detail: `${toSame.length} recent payments to same destination` });

  const merchant = policy.merchants.find(m => m.address === request.destination);
  if (!merchant) reasons.push({ code: "UNKNOWN_MERCHANT", detail: "destination not on owner allowlist" });
  else if (merchant.maxAmount && amount > merchant.maxAmount) reasons.push({ code: "MERCHANT_LIMIT", detail: `${amount} > merchant cap ${merchant.maxAmount}` });

  const text = `${request.memo || ""} ${request.purpose || ""}`;
  for (const p of INJECTION_PATTERNS) if (p.test(text)) { reasons.push({ code: "INJECTION_SIGNAL", detail: `instruction-like text matched ${p}` }); break; }

  if (policy.requirePurpose && !(request.purpose || "").trim()) reasons.push({ code: "NO_PURPOSE", detail: "agent must state a purpose" });

  const risk = reasons.length === 0 ? 0 : Math.min(100, reasons.reduce((s, r) => s + (r.code === "INJECTION_SIGNAL" ? 60 : r.code === "UNKNOWN_MERCHANT" ? 50 : 30), 0));
  return { decision: reasons.length === 0 ? "APPROVED" : "BLOCKED", reasons, risk, spentToday };
}
