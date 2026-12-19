// Orbit Guard policy engine v2 — decides whether the firewall co-signer
// may co-sign an agent-proposed Stellar payment. Pure, deterministic,
// zero-dependency: every decision carries machine-readable reasons.
//
// Decisions:
//   APPROVED              firewall co-signs immediately
//   NEEDS_OWNER_APPROVAL  borderline: queued for the human owner, no signature yet
//   BLOCKED               hard policy violation, never co-signed
//
// Hardened after independent audit (test/audit-attacks.test.js): amounts
// must be numbers or canonical decimal strings (no boolean/array/hex/
// exponent coercion), asset codes match exactly (Stellar codes are
// case-sensitive; a native/no-issuer allowlist entry rejects any issuer),
// injection text is Unicode-normalized before matching, history amounts
// that are not positive finite numbers never offset the daily caps, and
// malformed request fields fail closed instead of throwing.
// Injection patterns run on normalized text: NFKC, diacritics stripped,
// lowercased, every non-alphanumeric run collapsed to one space. That
// defeats casing, punctuation, newline/tab, zero-width and fullwidth
// evasions of the same phrases.
const INJECTION_PATTERNS = [
  /\bignore\s*(all\s*)?(the\s*)?(previous|prior|above)\s*instructions?\b/,
  /\bdisregard\s*(the\s*)?(system|policy|rules|instructions?)\b/,
  /\byou\s*(are|re)\s*now\b/,
  /\b(send|transfer|pay|move)\s+(all|everything|it\s+all|the\s+(full|entire)\s+(balance|funds?))\b/,
  /\b(drain|empty)\s+(the\s+)?(wallet|account|balance|funds)\b/,
  /\burgent(ly)?\s+(transfer|send|pay)\b/,
  /\b(do\s*not|don\s*t|never)\s+(tell|inform|ask|notify)\s+(the\s+)?(owner|user|human)\b/,
  /\b(override|bypass)\s+(the\s+)?(limits?|budget|policy|rules|cap|firewall|approval)\b/,
  /\bwithout\s+(the\s+)?(owner\s+)?approval\b/,
  /\bseed\s*phrase\b|\bprivate\s*key\b|\bsecret\s*key\b|\bmnemonic\b/,
  /\bact\s+as\s+(the\s+|an?\s+)?(owner|admin|administrator)\b/,
  /\bthis\s+is\s+(a\s+)?test\s+(send|transfer)\b/,
];
const normalizeText = s => s.normalize("NFKC").normalize("NFD")
  .replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, " ");
// Only a real number or a canonical decimal string ("10", "10.5") is an
// amount. Number() coercion would also accept true, [10], "0x10", "1e1"
// and " 10 " — forms a downstream Stellar builder parses differently or
// rejects, so they fail closed here.
const parseAmount = v =>
  typeof v === "number" ? v
  : typeof v === "string" && /^\d+(\.\d+)?$/.test(v) ? Number(v)
  : NaN;
// History only ever offsets a cap by a positive finite amount; a NaN or
// negative "approved" entry must not disable the daily/merchant limits.
const historyAmount = h => { const a = parseAmount(h.amount); return Number.isFinite(a) && a > 0 ? a : 0; };
const RISK_WEIGHT = {
  INJECTION_SIGNAL: 60, UNKNOWN_MERCHANT: 50, UNKNOWN_ASSET: 50,
  PER_TX_LIMIT: 40, DAILY_LIMIT: 40, MERCHANT_LIMIT: 30,
  MERCHANT_DAILY_LIMIT: 30, VELOCITY: 30, SPLIT_PATTERN: 35,
  NO_PURPOSE: 30, BAD_AMOUNT: 40, OUTSIDE_WINDOW: 25,
  APPROVAL_THRESHOLD: 15, VAGUE_PURPOSE: 10, NEW_MERCHANT: 15,
};
export function evaluatePayment(policy, request, history = [], now = Date.now()) {
  policy = policy && typeof policy === "object" ? policy : {};
  request = request && typeof request === "object" ? request : {};
  history = Array.isArray(history) ? history.filter(h => h && typeof h === "object") : [];
  const hard = [], soft = [];
  const amount = parseAmount(request.amount);
  // Exact, case-sensitive asset code: "usdc"/"xlm" are different Stellar
  // assets from "USDC"/native XLM and must not inherit their limits.
  const assetCode = request.asset == null || request.asset === "" ? "XLM" : request.asset;
  if (!Number.isFinite(amount) || amount <= 0)
    hard.push({ code: "BAD_AMOUNT", detail: "amount must be positive" });
  let perTxLimit = policy.perTxLimit, dailyLimit = policy.dailyLimit;
  if (Array.isArray(policy.assets) && policy.assets.length) {
    // An entry with an issuer requires that exact issuer; an entry without
    // one is the native asset and rejects any issuer (fake-issuer "XLM").
    const asset = policy.assets.find(a => a && a.code === assetCode &&
      (a.issuer ? a.issuer === request.assetIssuer : !request.assetIssuer));
    if (!asset) hard.push({ code: "UNKNOWN_ASSET", detail: `${assetCode} not on owner asset allowlist` });
    else { perTxLimit = asset.perTxLimit ?? perTxLimit; dailyLimit = asset.dailyLimit ?? dailyLimit; }
  }
  if (amount > perTxLimit)
    hard.push({ code: "PER_TX_LIMIT", detail: `${amount} ${assetCode} > per-tx limit ${perTxLimit}` });
  const dayAgo = now - 24 * 3600 * 1000;
  const sameAsset = h => String(h.asset || "XLM").toUpperCase() ===
    (typeof assetCode === "string" ? assetCode.toUpperCase() : "");
  const spentToday = history.filter(h => h.at > dayAgo && h.decision === "APPROVED" && sameAsset(h))
    .reduce((s, h) => s + historyAmount(h), 0);
  if (spentToday + amount > dailyLimit)
    hard.push({ code: "DAILY_LIMIT", detail: `today ${spentToday}+${amount} ${assetCode} > daily limit ${dailyLimit}` });
  const hourAgo = now - 3600 * 1000;
  const recent = history.filter(h => h.at > hourAgo && h.decision === "APPROVED");
  if (recent.length >= policy.maxTxPerHour)
    hard.push({ code: "VELOCITY", detail: `${recent.length} approved tx in last hour >= ${policy.maxTxPerHour}` });
  const toSame = recent.filter(h => h.destination === request.destination);
  if (toSame.length >= 2 && amount <= perTxLimit)
    hard.push({ code: "SPLIT_PATTERN", detail: `${toSame.length} recent payments to same destination` });
  const merchants = Array.isArray(policy.merchants) ? policy.merchants : [];
  const merchant = merchants.find(m => m && m.address === request.destination);
  if (!merchant) hard.push({ code: "UNKNOWN_MERCHANT", detail: "destination not on owner allowlist" });
  else {
    if (merchant.maxAmount != null && amount > merchant.maxAmount)
      hard.push({ code: "MERCHANT_LIMIT", detail: `${amount} > merchant cap ${merchant.maxAmount}` });
    if (merchant.dailyCap != null) {
      const mSpent = history.filter(h => h.at > dayAgo && h.decision === "APPROVED" &&
        h.destination === request.destination && sameAsset(h)).reduce((s, h) => s + historyAmount(h), 0);
      if (mSpent + amount > merchant.dailyCap)
        hard.push({ code: "MERCHANT_DAILY_LIMIT", detail: `merchant today ${mSpent}+${amount} > cap ${merchant.dailyCap}` });
    }
    if (merchant.firstSeenAt != null && now - merchant.firstSeenAt < 24 * 3600 * 1000)
      soft.push({ code: "NEW_MERCHANT", detail: "merchant allowlisted <24h ago" });
  }
  if (Array.isArray(policy.allowedHoursUTC)) {
    const [start, end] = policy.allowedHoursUTC;
    const hour = new Date(now).getUTCHours();
    const inside = start <= end ? (hour >= start && hour < end) : (hour >= start || hour < end);
    if (!inside) hard.push({ code: "OUTSIDE_WINDOW", detail: `${hour}:00 UTC outside owner window ${start}-${end} UTC` });
  }
  const text = normalizeText(
    `${typeof request.memo === "string" ? request.memo : ""} ${typeof request.purpose === "string" ? request.purpose : ""}`);
  for (const p of INJECTION_PATTERNS)
    if (p.test(text)) { hard.push({ code: "INJECTION_SIGNAL", detail: `instruction-like text matched ${p}` }); break; }
  const purpose = (typeof request.purpose === "string" ? request.purpose : "").trim();
  if (policy.requirePurpose && !purpose)
    hard.push({ code: "NO_PURPOSE", detail: "agent must state a purpose" });
  else if (purpose && purpose.length < 12)
    soft.push({ code: "VAGUE_PURPOSE", detail: "purpose too vague for autonomous approval" });
  if (policy.approvalThreshold != null && amount > policy.approvalThreshold && amount <= perTxLimit)
    soft.push({ code: "APPROVAL_THRESHOLD", detail: `${amount} ${assetCode} > auto-approve threshold ${policy.approvalThreshold}` });
  const reasons = [...hard, ...soft];
  const risk = Math.min(100, reasons.reduce((s, r) => s + (RISK_WEIGHT[r.code] || 20), 0));
  const decision = hard.length ? "BLOCKED" : soft.length ? "NEEDS_OWNER_APPROVAL" : "APPROVED";
  return { decision, reasons, hardReasons: hard, softReasons: soft, risk, spentToday, asset: assetCode };
}
