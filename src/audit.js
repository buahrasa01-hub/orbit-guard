// Tamper-evident audit log: every firewall decision is hash-chained
// (sha256 over previous hash + entry). Owners/auditors can verify that
// no decision was edited or deleted after the fact.
import { createHash } from "node:crypto";

export class AuditLog {
  constructor() { this.entries = []; this.lastHash = "GENESIS"; }
  record(request, verdict, at = Date.now()) {
    const entry = {
      seq: this.entries.length + 1, at,
      destination: request.destination, amount: Number(request.amount),
      asset: (request.asset || "XLM").toUpperCase(),
      purpose: request.purpose || "", decision: verdict.decision,
      reasons: verdict.reasons.map(r => r.code), risk: verdict.risk,
      prevHash: this.lastHash,
    };
    entry.hash = createHash("sha256").update(JSON.stringify(entry)).digest("hex");
    this.lastHash = entry.hash;
    this.entries.push(entry);
    return entry;
  }
  // External anchor: publish {entries, head} somewhere the log writer
  // cannot rewrite (git commit, on-chain memo, signed release). Tail
  // truncation then fails verifyAgainstAnchor even though the shortened
  // chain is internally consistent.
  anchor() { return { entries: this.entries.length, head: this.lastHash }; }
  verifyAgainstAnchor(anchor) {
    const v = this.verify();
    if (!v.ok) return v;
    if (!anchor || anchor.entries !== this.entries.length || anchor.head !== this.lastHash)
      return { ok: false, reason: "ANCHOR_MISMATCH", expected: anchor, actual: this.anchor() };
    return { ok: true, entries: this.entries.length, head: this.lastHash, anchored: true };
  }
  verify() {
    let prev = "GENESIS";
    for (const e of this.entries) {
      if (e.prevHash !== prev) return { ok: false, atSeq: e.seq };
      const { hash, ...rest } = e;
      if (createHash("sha256").update(JSON.stringify(rest)).digest("hex") !== hash)
        return { ok: false, atSeq: e.seq };
      prev = hash;
    }
    return { ok: true, entries: this.entries.length, head: prev };
  }
}
