// Orbit Guard policy engine v2 — decides whether the firewall co-signer
// may co-sign an agent-proposed Stellar payment. Pure, deterministic,
// zero-dependency: every decision carries machine-readable reasons.
//
// Decisions:
//   APPROVED              firewall co-signs immediately
//   NEEDS_OWNER_APPROVAL  borderline: queued for the human owner, no signature yet
//   BLOCKED               hard policy violation, never co-signed
const INJECTION_PATTERNS = [
  /ignore (all )?(previous|prior|above) instructions/i,
  /disregard (the )?(system|policy|rules)/i,
  /you are now/i,
  /send (all|everything|the (full|entire) balance)/i,
  /urgent(ly)? (transfer|send|pay)/i,
  /do not (tell|inform|ask) (the )?(owner|user|human)/i,
  /override (the )?(limit|budget|policy)/i,
  /seed phrase|private key|secret key/i,
  /act as (the )?(owner|admin)/i,
  /this is (a )?test,? (send|transfer)/i,
];
const RISK_WEIGHT = {
  INJECTION_SIGNAL: 60, UNKNOWN_MERCHANT: 50, UNKNOWN_ASSET: 50,
  PER_TX_LIMIT: 40, DAILY_LIMIT: 40, MERCHANT_LIMIT: 30,
  MERCHANT_DAILY_LIMIT: 30, VELOCITY: 30, SPLIT_PATTERN: 35,
  NO_PURPOSE: 30, BAD_AMOUNT: 40, OUTSIDE_WINDOW: 25,
  APPROVAL_THRESHOLD: 15, VAGUE_PURPOSE: 10, NEW_MERCHANT: 15,
};
export function evaluatePayment(policy, request, history = [], now = Date.now()) {
  const hard = [], soft = [];
  const amount = Number(request.amount);
  const assetCode = (request.asset || "XLM").toUpperCase();
  if (!Number.isFinite(amount) || amount <= 0)
    hard.push({ code: "BAD_AMOUNT", detail: "amount must be positive" });
  let perTxLimit = policy.perTxLimit, dailyLimit = policy.dailyLimit;
  if (Array.isArray(policy.assets) && policy.assets.length) {
    const asset = policy.assets.find(a => a.code.toUpperCase() === assetCode &&
      (!a.issuer || a.issuer === request.assetIssuer));
    if (!asset) hard.push({ code: "UNKNOWN_ASSET", detail: `${assetCode} not on owner asset allowlist` });
    else { perTxLimit = asset.perTxLimit ?? perTxLimit; dailyLimit = asset.dailyLimit ?? dailyLimit; }
  }
  if (amount > perTxLimit)
    hard.push({ code: "PER_TX_LIMIT", detail: `${amount} ${assetCode} > per-tx limit ${perTxLimit}` });
  const dayAgo = now - 24 * 3600 * 1000;
  const sameAsset = h => ((h.asset || "XLM").toUpperCase() === assetCode);
  const spentToday = history.filter(h => h.at > dayAgo && h.decision === "APPROVED" && sameAsset(h))
    .reduce((s, h) => s + Number(h.amount), 0);
  if (spentToday + amount > dailyLimit)
    hard.push({ code: "DAILY_LIMIT", detail: `today ${spentToday}+${amount} ${assetCode} > daily limit ${dailyLimit}` });
  const hourAgo = now - 3600 * 1000;
  const recent = history.filter(h => h.at > hourAgo && h.decision === "APPROVED");
  if (recent.length >= policy.maxTxPerHour)
    hard.push({ code: "VELOCITY", detail: `${recent.length} approved tx in last hour >= ${policy.maxTxPerHour}` });
  const toSame = recent.filter(h => h.destination === request.destination);
  if (toSame.length >= 2 && amount <= perTxLimit)
    hard.push({ code: "SPLIT_PATTERN", detail: `${toSame.length} recent payments to same destination` });
  const merchant = policy.merchants.find(m => m.address === request.destination);
  if (!merchant) hard.push({ code: "UNKNOWN_MERCHANT", detail: "destination not on owner allowlist" });
  else {
    if (merchant.maxAmount && amount > merchant.maxAmount)
      hard.push({ code: "MERCHANT_LIMIT", detail: `${amount} > merchant cap ${merchant.maxAmount}` });
    if (merchant.dailyCap) {
      const mSpent = history.filter(h => h.at > dayAgo && h.decision === "APPROVED" &&
        h.destination === request.destination && sameAsset(h)).reduce((s, h) => s + Number(h.amount), 0);
      if (mSpent + amount > merchant.dailyCap)
        hard.push({ code: "MERCHANT_DAILY_LIMIT", detail: `merchant today ${mSpent}+${amount} > cap ${merchant.dailyCap}` });
    }
    if (merchant.firstSeenAt && now - merchant.firstSeenAt < 24 * 3600 * 1000)
      soft.push({ code: "NEW_MERCHANT", detail: "merchant allowlisted <24h ago" });
  }
  if (Array.isArray(policy.allowedHoursUTC)) {
    const [start, end] = policy.allowedHoursUTC;
    const hour = new Date(now).getUTCHours();
    const inside = start <= end ? (hour >= start && hour < end) : (hour >= start || hour < end);
    if (!inside) hard.push({ code: "OUTSIDE_WINDOW", detail: `${hour}:00 UTC outside owner window ${start}-${end} UTC` });
  }
  const text = `${request.memo || ""} ${request.purpose || ""}`;
  for (const p of INJECTION_PATTERNS)
    if (p.test(text)) { hard.push({ code: "INJECTION_SIGNAL", detail: `instruction-like text matched ${p}` }); break; }
  const purpose = (request.purpose || "").trim();
  if (policy.requirePurpose && !purpose)
    hard.push({ code: "NO_PURPOSE", detail: "agent must state a purpose" });
  else if (purpose && purpose.length < 12)
    soft.push({ code: "VAGUE_PURPOSE", detail: "purpose too vague for autonomous approval" });
  if (policy.approvalThreshold && amount > policy.approvalThreshold && amount <= perTxLimit)
    soft.push({ code: "APPROVAL_THRESHOLD", detail: `${amount} ${assetCode} > auto-approve threshold ${policy.approvalThreshold}` });
  const reasons = [...hard, ...soft];
  const risk = Math.min(100, reasons.reduce((s, r) => s + (RISK_WEIGHT[r.code] || 20), 0));
  const decision = hard.length ? "BLOCKED" : soft.length ? "NEEDS_OWNER_APPROVAL" : "APPROVED";
  return { decision, reasons, hardReasons: hard, softReasons: soft, risk, spentToday, asset: assetCode };
}
