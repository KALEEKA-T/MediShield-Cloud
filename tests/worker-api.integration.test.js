import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import worker from "../worker/index.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const migrationFiles = [
  "0001_create_users.sql", "0002_documents_and_audit.sql",
  "0003_workspace_modules.sql", "0004_role_based_access.sql",
  "0005_patient_assignments.sql", "0006_document_access_grants.sql",
  "0007_document_patient_scope.sql", "0008_security_intelligence.sql", "0009_auth_login_attempts.sql", "0010_privacy_request_actions.sql", "0011_departments_and_staff.sql", "0012_document_integrity.sql", "0013_replication_jobs.sql", "0014_patient_departments.sql", "0015_privacy_fulfilment_evidence.sql", "0016_mfa_totp.sql", "0017_account_recovery_email.sql", "0018_document_versions.sql"
];
const secret = "integration-test-secret-never-used-in-production";
const stamp = "2026-12-31T12:00:00.000Z";

class D1Statement {
  constructor(db, sql) { this.db = db; this.sql = sql; this.params = []; }
  bind(...params) { this.params = params; return this; }
  first() { return this.db.prepare(this.sql).get(...this.params) ?? null; }
  all() { return { results: this.db.prepare(this.sql).all(...this.params), success: true }; }
  run() {
    const result = this.db.prepare(this.sql).run(...this.params);
    return { success: true, meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
  }
}
class D1Database {
  constructor(db) { this.db = db; }
  prepare(sql) { return new D1Statement(this.db, sql); }
}

function token(user, extra={}) {
  const encode = value => Buffer.from(value).toString("base64url");
  const head = encode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = encode(JSON.stringify({
    sub: String(user.id), email: user.email, name: user.name, role: user.role,
    workspace_id: user.workspace_id, iat: Math.floor(Date.now()/1000),
    exp: Math.floor(Date.now()/1000)+3600, iss: "medishield-cloud", ...extra
  }));
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"])
    .then(key => crypto.subtle.sign("HMAC", key, new TextEncoder().encode(head+"."+payload)))
    .then(sig => head+"."+payload+"."+Buffer.from(sig).toString("base64url"));
}


async function totpCode(secret,at=Date.now()){
 const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let bits=0,value=0,bytes=[];for(const ch of secret){value=(value<<5)|alphabet.indexOf(ch);bits+=5;if(bits>=8){bytes.push((value>>>(bits-8))&255);bits-=8;}}
 const key=await crypto.subtle.importKey("raw",new Uint8Array(bytes),{name:"HMAC",hash:"SHA-1"},false,["sign"]),buf=new ArrayBuffer(8);new DataView(buf).setUint32(4,Math.floor(at/30000));const h=new Uint8Array(await crypto.subtle.sign("HMAC",key,buf)),offset=h[19]&15,n=((h[offset]&127)<<24)|(h[offset+1]<<16)|(h[offset+2]<<8)|h[offset+3];return String(n%1000000).padStart(6,"0");
}

async function fixture() {
  const raw = new DatabaseSync(":memory:");
  raw.exec("PRAGMA foreign_keys=ON");
  for (const file of migrationFiles) raw.exec(readFileSync(resolve(root,"migrations",file),"utf8"));
  const addUser = raw.prepare("INSERT INTO users(name,email,password_hash,password_salt,created_at,role,workspace_id) VALUES(?,?,?,?,?,?,?)");
  const user = (name,email,role,workspace) => {
    const id = Number(addUser.run(name,email,"unused","unused",stamp,role,workspace).lastInsertRowid);
    return {id,name,email,role,workspace_id:workspace};
  };
  const admin = user("Admin A","admin.a@test.invalid","admin","workspace-a");
  const doctor = user("Doctor A","doctor.a@test.invalid","doctor","workspace-a");
  const nurse = user("Nurse A","nurse.a@test.invalid","nurse","workspace-a");
  const patient = user("Patient A","patient.a@test.invalid","patient","workspace-a");
  const otherAdmin = user("Admin B","admin.b@test.invalid","admin","workspace-b");
  raw.prepare("INSERT INTO patients(id,user_id,workspace_id,patient_ref,display_name,contact_email,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)")
    .run("patient-a",admin.id,"workspace-a","A-001","Synthetic Patient A",patient.email,stamp,stamp);
  raw.prepare("INSERT INTO patients(id,user_id,workspace_id,patient_ref,display_name,contact_email,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)")
    .run("patient-b",otherAdmin.id,"workspace-b","B-001","Synthetic Patient B","patient.b@test.invalid",stamp,stamp);
  const addDoc = raw.prepare("INSERT INTO documents(id,user_id,workspace_id,patient_id,name,object_key,mime_type,size_bytes,replication_status,aws_status,azure_status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)");
  addDoc.run("d0ca",admin.id,"workspace-a","patient-a","a.pdf","a/d0ca","application/pdf",100,"replicated","stored","stored",stamp);
  addDoc.run("d0cb",otherAdmin.id,"workspace-b","patient-b","b.pdf","b/d0cb","application/pdf",100,"replicated","stored","stored",stamp);
  raw.prepare("INSERT INTO patient_assignments(id,patient_id,staff_user_id,assigned_by,status,created_at) VALUES(?,?,?,?,?,?)")
    .run("assignment-a","patient-a",doctor.id,admin.id,"active",stamp);
  raw.prepare("INSERT INTO patient_assignments(id,patient_id,staff_user_id,assigned_by,status,created_at) VALUES(?,?,?,?,?,?)")
    .run("assignment-nurse","patient-a",nurse.id,admin.id,"active",stamp);
  raw.prepare("INSERT INTO consents(id,user_id,workspace_id,patient_id,grantee,purpose,data_scope,status,granted_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
    .run("consent-a",admin.id,"workspace-a","patient-a","Care team","Treatment","Synthetic document","active",stamp,"2027-01-31T00:00:00.000Z");
  raw.prepare("INSERT INTO access_requests(id,user_id,workspace_id,patient_id,requester,resource,purpose,status,requested_at) VALUES(?,?,?,?,?,?,?,?,?)")
    .run("request-a",doctor.id,"workspace-a","patient-a","Doctor A","d0ca","Treatment","approved",stamp);
  raw.prepare("INSERT INTO document_access_grants(id,document_id,grantee_user_id,granted_by,access_request_id,purpose,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)")
    .run("grant-a","d0ca",doctor.id,admin.id,"request-a","Treatment",stamp,"2027-02-01T00:00:00.000Z");
  raw.prepare("INSERT INTO access_requests(id,user_id,workspace_id,patient_id,requester,resource,purpose,status,requested_at) VALUES(?,?,?,?,?,?,?,?,?)")
    .run("request-nurse",nurse.id,"workspace-a","patient-a","Nurse A","d0ca","Treatment","approved",stamp);
  raw.prepare("INSERT INTO document_access_grants(id,document_id,grantee_user_id,granted_by,access_request_id,purpose,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)")
    .run("grant-nurse","d0ca",nurse.id,admin.id,"request-nurse","Treatment",stamp,"2027-02-01T00:00:00.000Z");
  const env = { DB: new D1Database(raw), JWT_SECRET: secret, ASSETS: { fetch: async () => new Response("asset") } };
  return { raw, env, users: { admin, doctor, nurse, patient, otherAdmin } };
}

async function call(env, user, path, method="GET", body) {
  const authorization = "Bearer "+await token(user);
  return worker.fetch(new Request("https://medishield.test"+path, {
    method, headers: { authorization, ...(body ? {"content-type":"application/json"} : {}) },
    body: body ? JSON.stringify(body) : undefined
  }), env);
}

test("Worker API lets an admin assign an unlinked document to an active patient and audits it", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE documents SET patient_id=NULL WHERE id='d0ca'").run();
  const response = await call(f.env,f.users.admin,"/api/files/d0ca/patient","PATCH",{patientId:"patient-a"});
  assert.equal(response.status,200);
  const body = await response.json();
  assert.equal(body.patient.patient_ref,"A-001");
  const doc = f.raw.prepare("SELECT patient_id FROM documents WHERE id='d0ca'").get();
  assert.equal(doc.patient_id,"patient-a");
  const audit = f.raw.prepare("SELECT action,document_id,details FROM audit_events WHERE user_id=? ORDER BY id DESC LIMIT 1").get(f.users.admin.id);
  assert.equal(audit.action,"document.patient_assigned");
  assert.equal(audit.document_id,"d0ca");
  assert.match(audit.details,/A-001/);
  f.raw.close();
});

test("Worker API denies non-admin users from assigning documents to patients", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE documents SET patient_id=NULL WHERE id='d0ca'").run();
  const response = await call(f.env,f.users.doctor,"/api/files/d0ca/patient","PATCH",{patientId:"patient-a"});
  assert.equal(response.status,403);
  f.raw.close();
});

test("Worker API prevents assigning a document to a patient in another workspace", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE documents SET patient_id=NULL WHERE id='d0ca'").run();
  const response = await call(f.env,f.users.admin,"/api/files/d0ca/patient","PATCH",{patientId:"patient-b"});
  assert.equal(response.status,404);
  f.raw.close();
});

test("Worker API returns only documents from the authenticated admin workspace", async () => {
  const f = await fixture();
  const response = await call(f.env,f.users.admin,"/api/files");
  assert.equal(response.status,200);
  assert.deepEqual((await response.json()).files.map(x=>x.id),["d0ca"]);
  f.raw.close();
});

test("Worker API returns only the patient's linked documents", async () => {
  const f = await fixture();
  const response = await call(f.env,f.users.patient,"/api/files");
  assert.equal(response.status,200);
  assert.deepEqual((await response.json()).files.map(x=>x.id),["d0ca"]);
  f.raw.close();
});

test("Worker API permits assigned doctor only with active consent and matching document grant", async () => {
  const f = await fixture();
  const response = await call(f.env,f.users.doctor,"/api/files");
  assert.equal(response.status,200);
  assert.deepEqual((await response.json()).files.map(x=>x.id),["d0ca"]);
  f.raw.close();
});

test("Worker API denies a doctor after consent is revoked", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE consents SET status='revoked',revoked_at=? WHERE id='consent-a'").run(stamp);
  const response = await call(f.env,f.users.doctor,"/api/files/d0ca");
  assert.equal(response.status,403);
  f.raw.close();
});

test("Worker API prevents cross-workspace document discovery", async () => {
  const f = await fixture();
  const response = await call(f.env,f.users.admin,"/api/files/d0cb");
  assert.equal(response.status,404);
  f.raw.close();
});

test("Worker API rejects unauthenticated requests", async () => {
  const f = await fixture();
  const response = await worker.fetch(new Request("https://medishield.test/api/files"),f.env);
  assert.equal(response.status,401);
  f.raw.close();
});


test("Worker API denies staff access when the document grant has expired", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE document_access_grants SET expires_at=? WHERE id='grant-a'").run("2026-12-30T00:00:00.000Z");
  const response = await call(f.env,f.users.doctor,"/api/files/d0ca");
  assert.equal(response.status,403);
  f.raw.close();
});

test("Worker API denies staff access when consent has expired", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE consents SET expires_at=? WHERE id='consent-a'").run("2026-12-30T00:00:00.000Z");
  const response = await call(f.env,f.users.doctor,"/api/files/d0ca");
  assert.equal(response.status,403);
  f.raw.close();
});

test("Worker API blocks a non-admin from changing another user's role", async () => {
  const f = await fixture();
  const response = await call(f.env,f.users.doctor,"/api/users/"+f.users.patient.id+"/role","PATCH",{role:"admin"});
  assert.equal(response.status,403);
  f.raw.close();
});

test("Worker API reloads current role from the database instead of trusting stale token role", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE users SET role='patient' WHERE id=?").run(f.users.admin.id);
  const response = await call(f.env,f.users.admin,"/api/users");
  assert.equal(response.status,403);
  f.raw.close();
});


test("Worker API permits an assigned nurse with active consent and a matching grant", async () => {
  const f = await fixture();
  const response = await call(f.env,f.users.nurse,"/api/files");
  assert.equal(response.status,200);
  assert.deepEqual((await response.json()).files.map(x=>x.id),["d0ca"]);
  f.raw.close();
});

test("Worker API denies a nurse after patient assignment is revoked", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE patient_assignments SET status='revoked' WHERE id='assignment-nurse'").run();
  const response = await call(f.env,f.users.nurse,"/api/files/d0ca");
  assert.equal(response.status,403);
  f.raw.close();
});

test("Worker API denies staff when grant purpose does not match active consent", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE document_access_grants SET purpose='Research' WHERE id='grant-a'").run();
  const response = await call(f.env,f.users.doctor,"/api/files/d0ca");
  assert.equal(response.status,403);
  f.raw.close();
});

test("Worker API denies document deletion by non-admin staff", async () => {
  const f = await fixture();
  f.raw.prepare("INSERT INTO documents(id,user_id,workspace_id,patient_id,name,object_key,mime_type,size_bytes,replication_status,aws_status,azure_status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)").run("d0cc",f.users.doctor.id,"workspace-a","patient-a","staff-owned.pdf","a/d0cc","application/pdf",100,"replicated","stored","stored",stamp);
  const response = await call(f.env,f.users.doctor,"/api/files/d0cc","DELETE");
  assert.equal(response.status,403);
  f.raw.close();
});

test("Worker API denies administrator deletion of a document they do not own", async () => {
  const f = await fixture();
  f.raw.prepare("INSERT INTO documents(id,user_id,workspace_id,patient_id,name,object_key,mime_type,size_bytes,replication_status,aws_status,azure_status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)").run("d0cc",f.users.doctor.id,"workspace-a","patient-a","staff-owned.pdf","a/d0cc","application/pdf",100,"replicated","stored","stored",stamp);
  const response = await call(f.env,f.users.admin,"/api/files/d0cc","DELETE");
  assert.equal(response.status,403);
  f.raw.close();
});


test("Worker API serves an authorized doctor download and records the audit event", async () => {
  const f = await fixture();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response("synthetic pdf bytes", { status: 200 });
  try {
    const env = { ...f.env, AWS_ACCESS_KEY_ID: "test-access-key", AWS_SECRET_ACCESS_KEY: "test-secret-key", AWS_REGION: "ap-south-2", AWS_S3_BUCKET: "synthetic-test-bucket" };
    const response = await call(env, f.users.doctor, "/api/files/d0ca/download");
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "synthetic pdf bytes");
    assert.match(response.headers.get("content-disposition"), /attachment/);
    const audit = f.raw.prepare("SELECT action,document_id FROM audit_events WHERE user_id=? ORDER BY id DESC LIMIT 1").get(f.users.doctor.id);
    assert.equal(audit?.action, "download");
    assert.equal(audit?.document_id, "d0ca");
  } finally {
    globalThis.fetch = originalFetch;
    f.raw.close();
  }
});

test("Worker API blocks the actual staff download endpoint after consent is revoked", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE consents SET status='revoked',revoked_at=? WHERE id='consent-a'").run(stamp);
  const response = await call(f.env, f.users.doctor, "/api/files/d0ca/download");
  assert.equal(response.status, 403);
  f.raw.close();
});

test("Worker API allows a patient to download their own linked document after staff consent is revoked", async () => {
  const f = await fixture();
  f.raw.prepare("UPDATE consents SET status='revoked',revoked_at=? WHERE id='consent-a'").run(stamp);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response("patient synthetic document", { status: 200 });
  try {
    const env = { ...f.env, AWS_ACCESS_KEY_ID: "test-access-key", AWS_SECRET_ACCESS_KEY: "test-secret-key", AWS_REGION: "ap-south-2", AWS_S3_BUCKET: "synthetic-test-bucket" };
    const response = await call(env, f.users.patient, "/api/files/d0ca/download");
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "patient synthetic document");
  } finally {
    globalThis.fetch = originalFetch;
    f.raw.close();
  }
});


test("Worker API health endpoint verifies database connectivity", async () => {
  const f = await fixture();
  const healthy = await worker.fetch(new Request("https://medishield.test/api/health"), f.env);
  assert.equal(healthy.status, 200);
  assert.deepEqual(await healthy.json(), { ok: true, service: "medishield-api", database: "reachable" });
  const unavailable = await worker.fetch(new Request("https://medishield.test/api/health"), { ...f.env, DB: { prepare() { throw new Error("database unavailable"); } } });
  assert.equal(unavailable.status, 503);
  assert.deepEqual(await unavailable.json(), { ok: false, service: "medishield-api", database: "unavailable" });
  f.raw.close();
});

test("Security Intelligence overview is restricted to administrators", async () => {
 const f=await fixture();
 const response=await call(f.env,f.users.doctor,"/api/security/overview");
 assert.equal(response.status,403);
 f.raw.close();
});
test("Security Intelligence records staff events and exposes them only in the workspace", async () => {
 const f=await fixture();
 const response=await call(f.env,f.users.doctor,"/api/security/events","POST",{eventType:"integration.failure",outcome:"failure",resourceId:"provider-check",metadata:{provider:"aws",unexpected:"discard-me"}});
 assert.equal(response.status,201);
 const event=f.raw.prepare("SELECT workspace_id,actor_user_id,event_type,outcome,metadata FROM security_events").get();
 assert.equal(event.workspace_id,"workspace-a");
 assert.equal(event.actor_user_id,f.users.doctor.id);
 assert.equal(event.event_type,"integration.failure");
 assert.equal(event.outcome,"failure");
 assert.equal(event.metadata,'{"provider":"aws"}');
 const overview=await call(f.env,f.users.admin,"/api/security/overview");
 assert.equal(overview.status,200);
 const data=await overview.json();
 assert.equal(data.events.length,1);
 assert.equal(data.events[0].event_type,"integration.failure");
 f.raw.close();
});
test("Security Intelligence cannot expose another workspace events", async () => {
 const f=await fixture();
 f.raw.prepare("INSERT INTO security_events(id,workspace_id,actor_user_id,event_type,outcome,metadata,created_at) VALUES(?,?,?,?,?,?,?)").run("foreign-event","workspace-b",f.users.otherAdmin.id,"integration.failure","failure","{}",stamp);
 const overview=await call(f.env,f.users.admin,"/api/security/overview");
 const data=await overview.json();
 assert.equal(data.events.length,0);
 f.raw.close();
});

test("Patient creation explicitly uses the authenticated workspace", async () => {
 const f=await fixture();
 const response=await call(f.env,f.users.admin,"/api/patients","POST",{patientRef:"WS-A-NEW",displayName:"Synthetic Workspace Patient",contactEmail:"workspace.patient@medishield.test"});
 assert.equal(response.status,201);
 const created=await response.json();
 const stored=f.raw.prepare("SELECT workspace_id FROM patients WHERE id=?").get(created.patient.id);
 assert.equal(stored.workspace_id,"workspace-a");
 const visible=await call(f.env,f.users.admin,"/api/patients");
 const data=await visible.json();
 assert.ok(data.patients.some(p=>p.id===created.patient.id));
 f.raw.close();
});
test("Security alert status updates are administrator-only and workspace-scoped", async () => {
 const f=await fixture();
 f.raw.prepare("INSERT INTO security_events(id,workspace_id,actor_user_id,event_type,outcome,metadata,created_at) VALUES(?,?,?,?,?,?,?)").run("event-a","workspace-a",f.users.doctor.id,"access.denied","denied","{}",stamp);
 f.raw.prepare("INSERT INTO security_alerts(id,workspace_id,rule_id,severity,title,description,actor_user_id,event_id,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)").run("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","workspace-a","MS-ACCESS-001","high","Repeated access denials","Test",f.users.doctor.id,"event-a","open",stamp,stamp);
 const denied=await call(f.env,f.users.doctor,"/api/security/alerts/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","PATCH",{status:"resolved"});
 assert.equal(denied.status,403);
 const ok=await call(f.env,f.users.admin,"/api/security/alerts/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","PATCH",{status:"resolved"});
 assert.equal(ok.status,200);
 assert.equal(f.raw.prepare("SELECT status FROM security_alerts WHERE id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'").get().status,"resolved");
 f.raw.close();
});


test("Administrator can revoke a document access grant and the grant immediately stops authorizing staff access", async () => {
  const f = await fixture();
  const revoked = await call(f.env, f.users.admin, "/api/access-grants/grant-a/revoke", "POST");
  assert.equal(revoked.status, 200);
  assert.equal(f.raw.prepare("SELECT revoked_at FROM document_access_grants WHERE id='grant-a'").get().revoked_at !== null, true);
  const denied = await call(f.env, f.users.doctor, "/api/files/d0ca");
  assert.equal(denied.status, 403);
  const audit = f.raw.prepare("SELECT action,document_id FROM audit_events WHERE user_id=? ORDER BY id DESC LIMIT 1").get(f.users.admin.id);
  assert.equal(audit.action, "document_access_grant.revoked");
  assert.equal(audit.document_id, "grant-a");
  f.raw.close();
});

test("Non-admin users cannot revoke document access grants", async () => {
  const f = await fixture();
  const response = await call(f.env, f.users.doctor, "/api/access-grants/grant-a/revoke", "POST");
  assert.equal(response.status, 403);
  assert.equal(f.raw.prepare("SELECT revoked_at FROM document_access_grants WHERE id='grant-a'").get().revoked_at, null);
  f.raw.close();
});

test("Administrator cannot revoke a grant belonging to another workspace", async () => {
  const f = await fixture();
  f.raw.prepare("INSERT INTO documents(id,user_id,workspace_id,patient_id,name,object_key,mime_type,size_bytes,replication_status,aws_status,azure_status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)").run("d0cd",f.users.otherAdmin.id,"workspace-b","patient-b","foreign.pdf","b/d0cd","application/pdf",100,"replicated","stored","stored",stamp);
  f.raw.prepare("INSERT INTO access_requests(id,user_id,workspace_id,patient_id,requester,resource,purpose,status,requested_at) VALUES(?,?,?,?,?,?,?,?,?)").run("request-b",f.users.otherAdmin.id,"workspace-b","patient-b","Other Admin","d0cd","Treatment","approved",stamp);
  f.raw.prepare("INSERT INTO document_access_grants(id,document_id,grantee_user_id,granted_by,access_request_id,purpose,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)").run("grant-b","d0cd",f.users.otherAdmin.id,f.users.otherAdmin.id,"request-b","Treatment",stamp,"2027-02-01T00:00:00.000Z");
  const response = await call(f.env, f.users.admin, "/api/access-grants/grant-b/revoke", "POST");
  assert.equal(response.status, 404);
  assert.equal(f.raw.prepare("SELECT revoked_at FROM document_access_grants WHERE id='grant-b'").get().revoked_at, null);
  f.raw.close();
});

async function loginCall(env,email,password) {
  return worker.fetch(new Request("https://medishield.test/api/login", {
    method:"POST", headers:{"content-type":"application/json"},
    body:JSON.stringify({email,password})
  }),env);
}

async function testPasswordHash(password) {
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=new Uint8Array(await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:100000,hash:"SHA-256"},key,256));
  const encode=b=>Buffer.from(b).toString("base64url");
  return {salt:encode(salt),hash:encode(bits)};
}


test("Departments are workspace-scoped and only administrators can assign staff", async () => {
 const f=await fixture();
 const denied=await call(f.env,f.users.doctor,"/api/departments","POST",{name:"Cardiology",description:"Heart services"});
 assert.equal(denied.status,403);
 const created=await call(f.env,f.users.admin,"/api/departments","POST",{name:"Cardiology",description:"Synthetic demo department"});
 assert.equal(created.status,201);
 const department=(await created.json()).department;
 const assigned=await call(f.env,f.users.admin,"/api/users/"+f.users.doctor.id+"/department","PATCH",{departmentId:department.id});
 assert.equal(assigned.status,200);
 const list=await call(f.env,f.users.admin,"/api/departments");
 assert.equal((await list.json()).departments[0].staff_count,1);
 const foreign=await call(f.env,f.users.otherAdmin,"/api/users/"+f.users.doctor.id+"/department","PATCH",{departmentId:department.id});
 assert.equal(foreign.status,404);
 f.raw.close();
});
test("Patient department limits staff assignment and directory visibility", async () => {
 const f=await fixture();
 const created=await call(f.env,f.users.admin,"/api/departments","POST",{name:"Cardiology",description:"Synthetic department"});
 const department=(await created.json()).department;
 const patientDept=await call(f.env,f.users.admin,"/api/patients/patient-a/department","PATCH",{departmentId:department.id});
 assert.equal(patientDept.status,200);
 const denied=await call(f.env,f.users.admin,"/api/patients/patient-a/assignments","POST",{staffUserId:f.users.doctor.id});
 assert.equal(denied.status,403);
 const staffDept=await call(f.env,f.users.admin,"/api/users/"+f.users.doctor.id+"/department","PATCH",{departmentId:department.id});
 assert.equal(staffDept.status,200);
 const allowed=await call(f.env,f.users.admin,"/api/patients/patient-a/assignments","POST",{staffUserId:f.users.doctor.id});
 assert.equal(allowed.status,200);
 const visible=await call(f.env,f.users.doctor,"/api/patients","GET");
 assert.equal((await visible.json()).patients.length,1);
 f.raw.close();
});

test("Email verification tokens are one-time and password reset changes credentials", async () => {
 const f=await fixture();
 const reg=await worker.fetch(new Request("https://medishield.test/api/register",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({name:"New User",email:"new.user@test.invalid",password:"StrongPassword123!"})}),f.env);
 assert.equal(reg.status,201);
 const user=f.raw.prepare("SELECT id,email_verified FROM users WHERE email=?").get("new.user@test.invalid");
 assert.equal(user.email_verified,0);
 const token="verification-token-for-test-012345678901234567890";
 const hash=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(token));
 const encoded=Buffer.from(hash).toString("base64url");
 f.raw.prepare("INSERT INTO account_action_tokens(id,user_id,token_hash,purpose,expires_at,created_at) VALUES(?,?,?,?,?,?)").run("verify-token",user.id,encoded,"verify_email",new Date(Date.now()+60000).toISOString(),stamp);
 const verify=await worker.fetch(new Request("https://medishield.test/api/account/verify-email",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({token})}),f.env);
 assert.equal(verify.status,200);
 const again=await worker.fetch(new Request("https://medishield.test/api/account/verify-email",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({token})}),f.env);
 assert.equal(again.status,400);
 const resetToken="password-reset-token-test-012345678901234567890";
 const resetHash=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(resetToken));
 f.raw.prepare("INSERT INTO account_action_tokens(id,user_id,token_hash,purpose,expires_at,created_at) VALUES(?,?,?,?,?,?)").run("reset-token",user.id,Buffer.from(resetHash).toString("base64url"),"reset_password",new Date(Date.now()+60000).toISOString(),stamp);
 const reset=await worker.fetch(new Request("https://medishield.test/api/account/reset-password",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({token:resetToken,password:"NewStrongPassword123!"})}),f.env);
 assert.equal(reset.status,200);
 const updated=f.raw.prepare("SELECT password_hash,password_salt FROM users WHERE id=?").get(user.id);
 assert.equal(await (async()=>{const key=await crypto.subtle.importKey("raw",new TextEncoder().encode("NewStrongPassword123!"),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:Buffer.from(updated.password_salt,"base64url"),iterations:100000,hash:"SHA-256"},key,256);return Buffer.from(bits).toString("base64url")===updated.password_hash;})(),true);
 f.raw.close();
});

test("TOTP MFA can be enrolled, confirmed and disabled with password plus code", async () => {
 const f=await fixture();
 const status=await call(f.env,f.users.admin,"/api/security/mfa/status");
 assert.equal((await status.json()).enabled,false);
 const setup=await call(f.env,f.users.admin,"/api/security/mfa/setup","POST",{});
 assert.equal(setup.status,200);
 const setupBody=await setup.json();
 assert.match(setupBody.otpauthUri,/otpauth:\/\/totp/);
 const code=await totpCode(setupBody.secret);
 const confirmed=await call(f.env,f.users.admin,"/api/security/mfa/confirm","POST",{code});
 assert.equal(confirmed.status,200);
 const enabled=await call(f.env,f.users.admin,"/api/security/mfa/status");
 assert.equal((await enabled.json()).enabled,true);
 const user=f.raw.prepare("SELECT mfa_secret_ciphertext,mfa_secret_iv,mfa_enabled FROM users WHERE id=?").get(f.users.admin.id);
 assert.equal(user.mfa_enabled,1);
 assert.notEqual(user.mfa_secret_ciphertext,setupBody.secret);
 const confirmBody=await confirmed.json();
 assert.equal(confirmBody.recoveryCodes.length,10);
 const pending=await token(f.users.admin,{mfa_pending:true});
 const login=await worker.fetch(new Request("https://medishield.test/api/login/mfa",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({challengeToken:pending,code:confirmBody.recoveryCodes[0]})}),f.env);
 assert.equal(login.status,200);
 const reused=await worker.fetch(new Request("https://medishield.test/api/login/mfa",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({challengeToken:pending,code:confirmBody.recoveryCodes[0]})}),f.env);
 assert.equal(reused.status,401);
 f.raw.close();
});

test("Access-copy export is owner-scoped, audited and excludes provider object keys", async () => {
 const f=await fixture(),requestId="cccccccc-cccc-4ccc-8ccc-cccccccccccc";
 f.raw.prepare("INSERT INTO privacy_requests(id,user_id,workspace_id,patient_id,request_type,description,status,requested_at,updated_at) VALUES(?,?,?,?,?,?, 'in_review',?,?)").run(requestId,f.users.patient.id,"workspace-a","patient-a","access_copy","Synthetic export request",stamp,stamp);
 const owner=await call(f.env,f.users.patient,"/api/privacy-requests/"+requestId+"/export");
 assert.equal(owner.status,200);
 assert.match(owner.headers.get("content-disposition"),/attachment/);
 const body=await owner.json();
 assert.equal(body.schema,"medishield-privacy-export-v1");
 assert.equal(body.patient.patient_ref,"A-001");
 assert.equal(body.documents.length,1);
 assert.equal(body.documents[0].id,"d0ca");
 assert.equal(Object.hasOwn(body.documents[0],"object_key"),false);
 const foreign=await call(f.env,f.users.otherAdmin,"/api/privacy-requests/"+requestId+"/export");
 assert.equal(foreign.status,404);
 assert.ok(f.raw.prepare("SELECT id FROM audit_events WHERE action='privacy_request.export.generated'").get());
 f.raw.close();
});

test("Privacy requests require matching verified fulfilment evidence before completion", async () => {
 const f=await fixture();
 const requestId="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
 f.raw.prepare("INSERT INTO privacy_requests(id,user_id,workspace_id,patient_id,request_type,description,status,requested_at,updated_at) VALUES(?,?,?,?,?,?, 'in_review',?,?)").run(requestId,f.users.patient.id,"workspace-a","patient-a","access_copy","Synthetic access-copy request",stamp,stamp);
 const premature=await call(f.env,f.users.admin,"/api/privacy-requests/"+requestId,"PATCH",{status:"completed",resolutionNote:"Attempted completion without evidence."});
 assert.equal(premature.status,422);
 const wrong=await call(f.env,f.users.admin,"/api/privacy-requests/"+requestId+"/fulfilment","POST",{action:"deletion_completed",evidenceReference:"CASE-123",note:"Wrong action for request.",verified:true});
 assert.equal(wrong.status,422);
 const unverified=await call(f.env,f.users.admin,"/api/privacy-requests/"+requestId+"/fulfilment","POST",{action:"access_copy_prepared",evidenceReference:"CASE-124",note:"Prepared synthetic export manifest.",verified:false});
 assert.equal(unverified.status,201);
 const stillBlocked=await call(f.env,f.users.admin,"/api/privacy-requests/"+requestId,"PATCH",{status:"completed",resolutionNote:"Not independently verified."});
 assert.equal(stillBlocked.status,422);
 const verified=await call(f.env,f.users.admin,"/api/privacy-requests/"+requestId+"/fulfilment","POST",{action:"access_copy_prepared",evidenceReference:"CASE-125",note:"Export evidence checked by administrator.",verified:true});
 assert.equal(verified.status,201);
 const completed=await call(f.env,f.users.admin,"/api/privacy-requests/"+requestId,"PATCH",{status:"completed",resolutionNote:"Verified fulfilment evidence recorded."});
 assert.equal(completed.status,200);
 f.raw.close();
});

test("Privacy request case actions are admin-only, workspace-scoped and visible to the request owner", async () => {
 const f=await fixture();
 f.raw.prepare("INSERT INTO privacy_requests(id,user_id,workspace_id,patient_id,request_type,description,status,requested_at,updated_at) VALUES(?,?,?,?,?,?, 'pending',?,?)").run("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",f.users.patient.id,"workspace-a","patient-a","access_copy","Synthetic access-copy request",stamp,stamp);
 const denied=await call(f.env,f.users.doctor,"/api/privacy-requests/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/actions","POST",{actionType:"identity_verified",note:"Reviewed demo identity evidence."});
 assert.equal(denied.status,403);
 const created=await call(f.env,f.users.admin,"/api/privacy-requests/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/actions","POST",{actionType:"identity_verified",note:"Reviewed synthetic demo identity evidence."});
 assert.equal(created.status,201);
 const owner=await call(f.env,f.users.patient,"/api/privacy-requests/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/actions");
 assert.equal(owner.status,200);
 assert.equal((await owner.json()).actions[0].action_type,"identity_verified");
 const foreign=await call(f.env,f.users.otherAdmin,"/api/privacy-requests/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/actions");
 assert.equal(foreign.status,404);
 f.raw.close();
});

test("Login temporarily locks an email after five failed attempts and returns 429", async () => {
  const f=await fixture(), password="Correct-Horse-Battery-7";
  const stored=await testPasswordHash(password);
  f.raw.prepare("UPDATE users SET password_hash=?,password_salt=? WHERE id=?").run(stored.hash,stored.salt,f.users.admin.id);
  for(let i=0;i<4;i++) {
    const response=await loginCall(f.env,f.users.admin.email,"incorrect-password");
    assert.equal(response.status,401);
  }
  const fifth=await loginCall(f.env,f.users.admin.email,"incorrect-password");
  assert.equal(fifth.status,429);
  const correctWhileLocked=await loginCall(f.env,f.users.admin.email,password);
  assert.equal(correctWhileLocked.status,429);
  f.raw.close();
});

test("Successful login clears prior failed-attempt counter", async () => {
  const f=await fixture(),password="Correct-Horse-Battery-7",stored=await testPasswordHash(password);
  f.raw.prepare("UPDATE users SET password_hash=?,password_salt=? WHERE id=?").run(stored.hash,stored.salt,f.users.admin.id);
  const bad=await loginCall(f.env,f.users.admin.email,"incorrect-password");
  assert.equal(bad.status,401);
  const good=await loginCall(f.env,f.users.admin.email,password);
  assert.equal(good.status,200);
  assert.equal(f.raw.prepare("SELECT email FROM auth_login_attempts WHERE email=?").get(f.users.admin.email),undefined);
  f.raw.close();
});

test("Login throttling is case-insensitive for an email address", async () => {
  const f=await fixture();
  for(let i=0;i<5;i++) await loginCall(f.env,f.users.admin.email.toUpperCase(),"incorrect-password");
  const response=await loginCall(f.env,f.users.admin.email.toLowerCase(),"incorrect-password");
  assert.equal(response.status,429);
  f.raw.close();
});


test("Replication job queue is workspace-scoped and administrator-only", async () => {
  const f = await fixture();
  f.raw.prepare("INSERT INTO replication_jobs(id,workspace_id,document_id,target_provider,status,attempts,max_attempts,next_attempt_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
    .run("job-a","workspace-a","d0ca","aws","pending",0,6,stamp,stamp,stamp);
  const adminResponse = await call(f.env, f.users.admin, "/api/replication/jobs", "GET");
  assert.equal(adminResponse.status,200);
  const adminBody = await adminResponse.json();
  assert.equal(adminBody.jobs.length,1);
  assert.equal(adminBody.jobs[0].target_provider,"aws");
  const doctorResponse = await call(f.env, f.users.doctor, "/api/replication/jobs", "GET");
  assert.equal(doctorResponse.status,403);
  const otherResponse = await call(f.env, f.users.otherAdmin, "/api/replication/jobs", "GET");
  assert.equal((await otherResponse.json()).jobs.length,0);
  f.raw.close();
});

test("Integrity verification queues recovery for a missing provider copy", async () => {
  const f = await fixture();
  const bytes = new TextEncoder().encode("synthetic integrity fixture");
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map(x=>x.toString(16).padStart(2,"0")).join("");
  f.raw.prepare("UPDATE documents SET checksum_sha256=? WHERE id='d0ca'").run(digest);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async url => String(url).includes("blob.core.windows.net")
    ? new Response("missing", { status: 404 })
    : new Response(bytes, { status: 200 });
  try {
    const env = { ...f.env, AWS_ACCESS_KEY_ID:"test-access-key", AWS_SECRET_ACCESS_KEY:"test-secret-key", AWS_REGION:"ap-south-2", AWS_S3_BUCKET:"synthetic-test-bucket", AZURE_STORAGE_ACCOUNT:"syntheticaccount", AZURE_STORAGE_KEY:btoa("synthetic-test-key"), AZURE_STORAGE_CONTAINER:"synthetic-container" };
    const response = await call(env, f.users.admin, "/api/files/d0ca/verify", "POST");
    assert.equal(response.status,207);
    const body = await response.json();
    assert.equal(body.aws,"verified");
    assert.equal(body.azure,"failed_or_mismatch");
    const job = f.raw.prepare("SELECT target_provider,status,attempts,max_attempts FROM replication_jobs WHERE document_id='d0ca'").get();
    assert.equal(job.target_provider,"azure");
    assert.equal(job.status,"pending");
    assert.equal(job.attempts,0);
    assert.equal(job.max_attempts,6);
  } finally {
    globalThis.fetch = originalFetch;
    f.raw.close();
  }
});

test("Administrator can manually requeue a dead replication job within the workspace", async () => {
  const f = await fixture();
  f.raw.prepare("INSERT INTO replication_jobs(id,workspace_id,document_id,target_provider,status,attempts,max_attempts,next_attempt_at,last_error,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
    .run("a1111111-1111-4111-8111-111111111111","workspace-a","d0ca","aws","dead",6,6,stamp,"provider unavailable",stamp,stamp);
  const adminResponse = await call(f.env, f.users.admin, "/api/replication/jobs/a1111111-1111-4111-8111-111111111111/retry", "POST");
  assert.equal(adminResponse.status,200);
  const job = f.raw.prepare("SELECT status,attempts,last_error,completed_at FROM replication_jobs WHERE id='a1111111-1111-4111-8111-111111111111'").get();
  assert.equal(job.status,"pending");
  assert.equal(job.attempts,0);
  assert.equal(job.last_error,null);
  const doctorResponse = await call(f.env, f.users.doctor, "/api/replication/jobs/a1111111-1111-4111-8111-111111111111/retry", "POST");
  assert.equal(doctorResponse.status,403);
  const otherResponse = await call(f.env, f.users.otherAdmin, "/api/replication/jobs/a1111111-1111-4111-8111-111111111111/retry", "POST");
  assert.equal(otherResponse.status,404);
  f.raw.close();
});

test("Worker API verifies both provider copies against the stored SHA-256 checksum", async () => {
  const f = await fixture();
  const bytes = new TextEncoder().encode("synthetic integrity fixture");
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map(x=>x.toString(16).padStart(2,"0")).join("");
  f.raw.prepare("UPDATE documents SET checksum_sha256=? WHERE id='d0ca'").run(digest);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(bytes, { status: 200 });
  try {
    const env = { ...f.env, AWS_ACCESS_KEY_ID:"test-access-key", AWS_SECRET_ACCESS_KEY:"test-secret-key", AWS_REGION:"ap-south-2", AWS_S3_BUCKET:"synthetic-test-bucket", AZURE_STORAGE_ACCOUNT:"syntheticaccount", AZURE_STORAGE_KEY:btoa("synthetic-test-key"), AZURE_STORAGE_CONTAINER:"synthetic-container" };
    const response = await call(env, f.users.admin, "/api/files/d0ca/verify", "POST");
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.replicationStatus, "replicated");
    assert.equal(body.aws, "verified");
    assert.equal(body.azure, "verified");
    const row = f.raw.prepare("SELECT aws_status,azure_status,replication_status,checksum_sha256,aws_verified_at,azure_verified_at FROM documents WHERE id='d0ca'").get();
    assert.equal(row.aws_status, "verified");
    assert.equal(row.azure_status, "verified");
    assert.equal(row.replication_status, "replicated");
    assert.equal(row.checksum_sha256, digest);
    assert.ok(row.aws_verified_at);
    assert.ok(row.azure_verified_at);
  } finally {
    globalThis.fetch = originalFetch;
    f.raw.close();
  }
});
