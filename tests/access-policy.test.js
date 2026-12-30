import test from "node:test";
import assert from "node:assert/strict";
import { canReadDocument } from "../worker/access-policy.js";

test("patient can read only a document linked to their own patient identity",()=>{
  assert.equal(canReadDocument({role:"patient",isPatientOwner:true}),true);
  assert.equal(canReadDocument({role:"patient",isPatientOwner:false,isOwner:true}),false);
});

test("doctor and nurse require active patient assignment and consent",()=>{
  for (const role of ["doctor","nurse"]) {
    assert.equal(canReadDocument({role,isOwner:true,isAssigned:true,hasActiveConsent:true}),true);
    assert.equal(canReadDocument({role,isOwner:true,isAssigned:false,hasActiveConsent:true}),false);
    assert.equal(canReadDocument({role,isOwner:true,isAssigned:true,hasActiveConsent:false}),false);
  }
});

test("a granted document requires an active grant and matching consent purpose",()=>{
  const base={role:"doctor",isAssigned:true,hasActiveConsent:true,hasGrant:true};
  assert.equal(canReadDocument({...base,grantPurposeMatchesConsent:true}),true);
  assert.equal(canReadDocument({...base,grantPurposeMatchesConsent:false}),false);
});

test("staff without ownership or a grant are denied",()=>{
  assert.equal(canReadDocument({role:"nurse",isAssigned:true,hasActiveConsent:true}),false);
});

test("administrators do not receive blanket document access",()=>{
  assert.equal(canReadDocument({role:"admin",isOwner:true,hasActiveConsent:true}),true);
  assert.equal(canReadDocument({role:"admin",isOwner:false,hasActiveConsent:true}),false);
  assert.equal(canReadDocument({role:"admin",isOwner:true,hasActiveConsent:false}),false);
});

test("unknown roles are denied",()=>{
  assert.equal(canReadDocument({role:"security",isOwner:true,isAssigned:true,hasActiveConsent:true}),false);
});
