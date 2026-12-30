import test from "node:test";
import assert from "node:assert/strict";
import { canReadDocument } from "../worker/access-policy.js";

test("patient can read only a document linked to their own patient identity", () => {
  assert.equal(canReadDocument({ role: "patient", isPatientOwner: true }), true);
  assert.equal(canReadDocument({ role: "patient", isPatientOwner: false, isOwner: true }), false);
  assert.equal(canReadDocument({ role: "patient", isPatientOwner: false, hasGrant: true, isAssigned: true, hasActiveConsent: true, grantPurposeMatchesConsent: true }), false);
});

test("doctor and nurse require active patient assignment and consent", () => {
  for (const role of ["doctor", "nurse"]) {
    assert.equal(canReadDocument({ role, isOwner: true, isAssigned: true, hasActiveConsent: true }), true);
    assert.equal(canReadDocument({ role, isOwner: true, isAssigned: false, hasActiveConsent: true }), false);
    assert.equal(canReadDocument({ role, isOwner: true, isAssigned: true, hasActiveConsent: false }), false);
    assert.equal(canReadDocument({ role, isOwner: true, isAssigned: false, hasActiveConsent: false }), false);
  }
});

test("a document grant is accepted only when its purpose matches active consent", () => {
  const base = { role: "doctor", isAssigned: true, hasActiveConsent: true, hasGrant: true };
  assert.equal(canReadDocument({ ...base, grantPurposeMatchesConsent: true }), true);
  assert.equal(canReadDocument({ ...base, grantPurposeMatchesConsent: false }), false);
  assert.equal(canReadDocument({ ...base, hasActiveConsent: false, grantPurposeMatchesConsent: true }), false);
});

test("staff without document ownership or a valid grant are denied", () => {
  for (const role of ["doctor", "nurse"]) {
    assert.equal(canReadDocument({ role, isAssigned: true, hasActiveConsent: true }), false);
    assert.equal(canReadDocument({ role, isAssigned: true, hasActiveConsent: true, hasGrant: true, grantPurposeMatchesConsent: false }), false);
  }
});

test("administrator access is not blanket document access", () => {
  assert.equal(canReadDocument({ role: "admin", isOwner: true, hasActiveConsent: true }), true);
  assert.equal(canReadDocument({ role: "admin", isOwner: false, hasActiveConsent: true }), false);
  assert.equal(canReadDocument({ role: "admin", isOwner: true, hasActiveConsent: false }), false);
});

test("unknown and missing roles are denied", () => {
  for (const role of ["security", "medical_records_officer", ""]) {
    assert.equal(canReadDocument({ role, isOwner: true, isAssigned: true, hasActiveConsent: true }), false);
  }
  assert.equal(canReadDocument({ isOwner: true, isAssigned: true, hasActiveConsent: true }), false);
});

test("irrelevant flags cannot bypass role-specific identity checks", () => {
  assert.equal(canReadDocument({ role: "patient", isPatientOwner: false, isOwner: true, isAssigned: true, hasActiveConsent: true, hasGrant: true, grantPurposeMatchesConsent: true }), false);
  assert.equal(canReadDocument({ role: "doctor", isPatientOwner: true, isOwner: false, isAssigned: false, hasActiveConsent: true, hasGrant: true, grantPurposeMatchesConsent: true }), false);
});
