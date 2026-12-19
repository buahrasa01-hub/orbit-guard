import { test } from "node:test";
import assert from "node:assert";
import { AuditLog } from "../src/audit.js";
const req={destination:"GME",amount:10,asset:"XLM",purpose:"invoice"};
const ok={decision:"APPROVED",reasons:[],risk:5};
test("anchor detects tail truncation",()=>{
  const a=new AuditLog(); a.record(req,ok,1); a.record(req,ok,2); a.record(req,ok,3);
  const anchor=a.anchor();
  assert.equal(a.verifyAgainstAnchor(anchor).ok,true);
  a.entries.pop(); a.lastHash=a.entries.at(-1).hash;
  assert.equal(a.verify().ok,true); // shortened chain is internally consistent
  assert.equal(a.verifyAgainstAnchor(anchor).ok,false); // anchor catches it
});
test("anchor detects extension after publish",()=>{
  const a=new AuditLog(); a.record(req,ok,1);
  const anchor=a.anchor(); a.record(req,ok,2);
  assert.equal(a.verifyAgainstAnchor(anchor).ok,false);
});
