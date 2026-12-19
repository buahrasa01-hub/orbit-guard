// Owner approval queue: borderline payments wait here for a human tap.
// Nothing is co-signed while queued; approval re-checks hard policy at
// release time so a stale approval can never bypass a tightened policy.
import { evaluatePayment } from "./policy.js";

export class ApprovalQueue {
  constructor() { this.items = new Map(); this.seq = 0; }
  enqueue(request, verdict, at = Date.now()) {
    const id = `q${++this.seq}`;
    // Deep-clone + freeze: the owner approves exactly what was queued.
    // Mutating the caller's request object after enqueue (amount/asset/
    // destination swap) must never change what gets released.
    const frozenRequest = Object.freeze(structuredClone(request));
    const item = { id, request: frozenRequest, verdict: structuredClone(verdict), status: "PENDING", enqueuedAt: at };
    this.items.set(id, item);
    return item;
  }
  list() { return [...this.items.values()]; }
  decide(id, approve, policy, history = [], now = Date.now()) {
    const item = this.items.get(id);
    if (!item || item.status !== "PENDING") return { ok: false, error: "not pending" };
    if (!approve) { item.status = "REJECTED_BY_OWNER"; item.decidedAt = now; return { ok: true, item }; }
    const recheck = evaluatePayment(policy, { ...item.request, purpose: item.request.purpose || "owner approved payment" }, history, now);
    if (recheck.hardReasons.length) { item.status = "BLOCKED_ON_RECHECK"; item.recheck = recheck; return { ok: false, item, recheck }; }
    item.status = "APPROVED_BY_OWNER"; item.decidedAt = now;
    return { ok: true, item };
  }
}
