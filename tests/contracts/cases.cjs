const assert = require("node:assert/strict");
const { test } = require("node:test");
const { SyntheticCases, CaseError } = require("../../apps/fraud-api/dist/cases.js");

const now = Date.parse("2026-12-17T10:00:00Z");
const analyst = { subject: "SIM-ANALYST-A", member: "SIM-BANK-A", role: "analyst", expiresAt: now + 1000 };
const supervisor = { ...analyst, subject: "SIM-SUPERVISOR-A", role: "supervisor" };
const auditor = { ...analyst, subject: "SIM-AUDITOR-A", role: "auditor" };
const other = { ...analyst, member: "SIM-BANK-B", subject: "SIM-ANALYST-B" };
const evidence = [
  { id: "SIM-REQUEST-1", member: "SIM-BANK-A", kind: "REQUEST" },
  { id: "SIM-REQUEST-2", member: "SIM-BANK-A", kind: "REQUEST" },
  { id: "SIM-ACCOUNT-1", member: "SIM-BANK-A", kind: "ACCOUNT" },
  { id: "SIM-ACCOUNT-2", member: "SIM-BANK-A", kind: "ACCOUNT" },
  { id: "SIM-REQUEST-B", member: "SIM-BANK-B", kind: "REQUEST" },
];
const fixture = () => new SyntheticCases(evidence, () => now);
const fails = (code, action) => assert.throws(action, error => error instanceof CaseError && error.code === code);
const create = service => service.create(analyst, "SIM-CASE-1", ["SIM-REQUEST-1", "SIM-ACCOUNT-1"]);

test("complete case lifecycle retains history and multiple scoped evidence links", () => {
  const service = fixture();
  let item = create(service);
  assert.equal(item.state, "OPEN");
  assert.equal(item.history[0].before, null);
  item = service.change(analyst, item.id, 1, "ASSIGN", "SIM-SELF-ASSIGN");
  item = service.change(analyst, item.id, 2, "INVESTIGATE", "SIM-REVIEW-STARTED");
  item = service.link(analyst, item.id, 3, ["SIM-REQUEST-2", "SIM-ACCOUNT-2"], "SIM-RELATED-EVIDENCE");
  assert.equal(item.evidenceIds.length, 4);
  item = service.change(analyst, item.id, 4, "RESOLVE", "SIM-REVIEW-COMPLETE");
  fails("ACCESS_DENIED", () => service.link(supervisor, item.id, 5, ["SIM-REQUEST-2"], "SIM-LINK"));
  fails("INVALID_TRANSITION", () => service.change(analyst, item.id, 5, "REOPEN", "SIM-NEW-EVIDENCE"));
  item = service.change(supervisor, item.id, 5, "REOPEN", "SIM-NEW-EVIDENCE");
  assert.equal(item.state, "REOPENED");
  assert.equal(item.assignee, null);
  item = service.change(supervisor, item.id, 6, "ASSIGN", "SIM-SELF-ASSIGN");
  assert.equal(item.assignee, supervisor.subject);
  assert.deepEqual(item.history.map(event => event.revision), [1, 2, 3, 4, 5, 6, 7]);
  assert.equal(item.history[4].before.state, "INVESTIGATING");
  assert.equal(item.history[4].after.state, "RESOLVED");
  assert.ok(item.history.every(event => event.at === new Date(now).toISOString()));
  assert.deepEqual(service.get(auditor, item.id), item);
  assert.deepEqual(service.list(auditor), [item]);
  for (const key of ["fraudLabel", "paymentState", "dispatch", "replay", "model"]) {
    assert.equal(Object.hasOwn(item, key), false);
    assert.equal(typeof service[key], "undefined");
  }
});

test("member scope applies to details, lists, creation and evidence", () => {
  const service = fixture();
  create(service);
  assert.deepEqual(service.list(other), []);
  fails("NOT_FOUND", () => service.get(other, "SIM-CASE-1"));
  fails("NOT_FOUND", () => service.get(other, "SIM-MISSING"));
  fails("INVALID_INPUT", () => service.create(other, "SIM-CASE-1", ["SIM-REQUEST-1"]));
  const memberCase = service.create(other, "SIM-CASE-1", ["SIM-REQUEST-B"]);
  assert.equal(memberCase.member, other.member);
  assert.equal(service.list(analyst).length, 1);
  const before = service.get(analyst, "SIM-CASE-1");
  fails("INVALID_INPUT", () => service.link(supervisor, before.id, 1, ["SIM-REQUEST-B"], "SIM-RELATED"));
  assert.deepEqual(service.get(analyst, before.id), before);
});

test("roles and exact permission expiry deny mutations without partial history", () => {
  const service = fixture();
  const item = create(service);
  for (const role of ["auditor", "ml", "sre", "member", "admin", "", "ANALYST"]) {
    fails("ACCESS_DENIED", () => service.change({ ...analyst, role }, item.id, 1, "ASSIGN", "SIM-ASSIGN"));
  }
  for (const actor of [{ ...analyst, expiresAt: now }, { ...analyst, expiresAt: NaN },
    { ...analyst, expiresAt: Infinity }, { ...analyst, subject: "real-user" }, null]) {
    fails("ACCESS_DENIED", () => service.get(actor, item.id));
    fails("ACCESS_DENIED", () => service.create(actor, "SIM-DENIED", ["SIM-REQUEST-1"]));
  }
  fails("ACCESS_DENIED", () => service.list({ ...analyst, role: "sre" }));
  assert.deepEqual(service.get(auditor, item.id), item);
});

test("state order, assignee and optimistic revisions reject stale commands", async () => {
  const service = fixture();
  const item = create(service);
  fails("INVALID_TRANSITION", () => service.change(analyst, item.id, 1, "RESOLVE", "SIM-CLOSE"));
  fails("INVALID_TRANSITION", () => service.change(analyst, item.id, 1, "DISPATCH", "SIM-FORBIDDEN"));
  const results = await Promise.allSettled([analyst, supervisor].map(actor =>
    Promise.resolve().then(() => service.change(actor, item.id, 1, "ASSIGN", "SIM-ASSIGN"))));
  assert.equal(results.filter(result => result.status === "fulfilled").length, 1);
  assert.equal(results.find(result => result.status === "rejected").reason.code, "VERSION_CONFLICT");
  const assigned = service.get(analyst, item.id);
  const stranger = { ...analyst, subject: "SIM-OTHER-ANALYST" };
  fails("INVALID_TRANSITION", () => service.change(stranger, item.id, 2, "INVESTIGATE", "SIM-REVIEW"));
  fails("ACCESS_DENIED", () => service.link(stranger, item.id, 2, ["SIM-REQUEST-2"], "SIM-LINK"));
  fails("VERSION_CONFLICT", () => service.change(analyst, item.id, 1, "INVESTIGATE", "SIM-REVIEW"));
  assert.deepEqual(service.get(analyst, item.id), assigned);
});

test("snapshots, history and constructor evidence cannot mutate stored cases", () => {
  const input = structuredClone(evidence);
  const service = new SyntheticCases(input, () => now);
  input[0].member = "SIM-BANK-B";
  const returned = create(service);
  const expected = structuredClone(returned);
  returned.evidenceIds.length = 0;
  returned.history[0].after.state = "RESOLVED";
  const listed = service.list(analyst);
  listed[0].history.length = 0;
  assert.deepEqual(service.get(analyst, expected.id), expected);
});

test("malformed or excessive evidence, reasons and duplicate operations are atomic", () => {
  const service = fixture();
  for (const ids of [[], ["SIM-MISSING"], ["real-reference"], ["SIM-ACCOUNT-1"],
    Array(51).fill("SIM-REQUEST-1"), null]) {
    fails("INVALID_INPUT", () => service.create(analyst, "SIM-INVALID", ids));
    assert.equal(service.list(analyst).length, 0);
  }
  const item = create(service);
  for (const id of ["SIM-TRAILING\n", "SIM-TRAILING\r", "SIM-TRAILING\u2028"]) {
    fails("INVALID_INPUT", () => service.create(analyst, id, ["SIM-REQUEST-1"]));
  }
  fails("CONFLICT", () => create(service));
  fails("INVALID_INPUT", () => service.change(analyst, item.id, 1, "ASSIGN", "free text\n"));
  fails("CONFLICT", () => service.link(supervisor, item.id, 1, ["SIM-REQUEST-1"], "SIM-LINK"));
  fails("INVALID_INPUT", () => service.link(supervisor, item.id, 1, ["SIM-REQUEST-2", "SIM-MISSING"], "SIM-LINK"));
  assert.deepEqual(service.get(analyst, item.id), item);
  fails("INVALID_INPUT", () => new SyntheticCases([...evidence, evidence[0]]));
  fails("INVALID_INPUT", () => new SyntheticCases([{ ...evidence[0], kind: "PAYMENT" }]));
  fails("INVALID_INPUT", () => new SyntheticCases(null));
  fails("INVALID_INPUT", () => new SyntheticCases([{ ...evidence[0], rawAccount: "SIM-PRIVATE" }]));
});
