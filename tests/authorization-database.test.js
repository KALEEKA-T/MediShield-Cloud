import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const migrations = ["0001_create_users.sql","0002_documents_and_audit.sql","0003_workspace_modules.sql","0004_role_based_access.sql","0005_patient_assignments.sql","0006_document_access_grants.sql","0007_document_patient_scope.sql"];
const now = "2026-12-31T12:00:00.000Z";

function setup() {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys=ON");
  for (const file of migrations) db.exec(readFileSync(resolve(root,"migrations",file),"utf8"));
  const addUser = db.prepare("INSERT INTO users(name,email,password_hash,password_salt,created_at,role,workspace_id) VALUES(?,?,?,?,?,?,?)");
  const user = (name,role,workspace) => Number(addUser.run(name,name.toLowerCase().replaceAll(" ",".")+"@test.invalid","hash","salt",now,role,workspace).lastInsertRowid);
  const adminA=user("Admin A","admin","a"), doctor=user("Doctor A","doctor","a"), nurse=user("Nurse A","nurse","a"), patient=user("Patient A","patient","a"), adminB=user("Admin B","admin","b"), patientB=user("Patient B","patient","b");
  const addPatient=db.prepare("INSERT INTO patients(id,user_id,workspace_id,patient_ref,display_name,contact_email,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)");
  addPatient.run("pa",adminA,"a","A-1","Synthetic A","patient.a@test.invalid",now,now);
  addPatient.run("pb",adminB,"b","B-1","Synthetic B","patient.b@test.invalid",now,now);
  const addDoc=db.prepare("INSERT INTO documents(id,user_id,workspace_id,patient_id,name,object_key,mime_type,size_bytes,replication_status,aws_status,azure_status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)");
  addDoc.run("da",adminA,"a","pa","a.pdf","a/da","application/pdf",100,"replicated","stored","stored",now);
  addDoc.run("db",adminB,"b","pb","b.pdf","b/db","application/pdf",100,"replicated","stored","stored",now);
  const assign=db.prepare("INSERT INTO patient_assignments(id,patient_id,staff_user_id,assigned_by,status,created_at) VALUES(?,?,?,?,?,?)");
  assign.run("ad","pa",doctor,adminA,"active",now); assign.run("an","pa",nurse,adminA,"active",now);
  const consent=db.prepare("INSERT INTO consents(id,user_id,workspace_id,patient_id,grantee,purpose,data_scope,status,granted_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)");
  consent.run("ca",adminA,"a","pa","Care team","Treatment","Synthetic docs","active",now,"2027-01-31T00:00:00.000Z");
  return {db,ids:{adminA,doctor,nurse,patient,adminB,patientB}};
}

function visible(db,{id,role,workspace,email}) {
  if(role==="admin") return db.prepare("SELECT id FROM documents WHERE workspace_id=? AND deleted_at IS NULL").all(workspace);
  if(role==="patient") return db.prepare("SELECT d.id FROM documents d JOIN patients p ON p.id=d.patient_id WHERE d.workspace_id=? AND d.deleted_at IS NULL AND lower(p.contact_email)=lower(?)").all(workspace,email);
  return db.prepare("SELECT DISTINCT d.id FROM documents d JOIN patient_assignments pa ON pa.patient_id=d.patient_id AND pa.staff_user_id=? AND pa.status='active' LEFT JOIN document_access_grants g ON g.document_id=d.id AND g.grantee_user_id=? AND g.revoked_at IS NULL AND g.expires_at>? JOIN consents c ON c.patient_id=d.patient_id AND c.workspace_id=d.workspace_id AND c.status='active' AND (c.expires_at IS NULL OR c.expires_at>?) AND (g.id IS NULL OR c.purpose=g.purpose) WHERE d.workspace_id=? AND d.deleted_at IS NULL AND (d.user_id=? OR g.id IS NOT NULL)").all(id,id,now,now,workspace,id);
}

test("all role and patient-scope migrations apply to an isolated database",()=>{const {db}=setup();assert.equal(db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name IN ('users','patients','documents','patient_assignments','document_access_grants')").get().n,5);db.close();});
test("administrator listing is workspace isolated",()=>{const {db,ids}=setup();assert.deepEqual(visible(db,{id:ids.adminA,role:"admin",workspace:"a"}).map(x=>x.id),["da"]);assert.deepEqual(visible(db,{id:ids.adminB,role:"admin",workspace:"b"}).map(x=>x.id),["db"]);db.close();});
test("patient listing is restricted to their matching patient identity",()=>{const {db,ids}=setup();assert.deepEqual(visible(db,{id:ids.patient,role:"patient",workspace:"a",email:"patient.a@test.invalid"}).map(x=>x.id),["da"]);assert.deepEqual(visible(db,{id:ids.patient,role:"patient",workspace:"a",email:"patient.b@test.invalid"}),[]);db.close();});
test("doctor and nurse require active assignment, a matching grant, and active consent",()=>{const {db,ids}=setup();db.prepare("INSERT INTO access_requests(id,user_id,workspace_id,patient_id,requester,resource,purpose,status,requested_at) VALUES('rd',?,?,?,?,?,? ,'approved',?)").run(ids.doctor,"a","pa","Doctor A","da","Treatment",now);db.prepare("INSERT INTO document_access_grants(id,document_id,grantee_user_id,granted_by,access_request_id,purpose,created_at,expires_at) VALUES('gd','da',?, ?,'rd','Treatment',?,?)").run(ids.doctor,ids.adminA,now,"2027-01-01T00:00:00.000Z");assert.deepEqual(visible(db,{id:ids.doctor,role:"doctor",workspace:"a"}).map(x=>x.id),["da"]);db.prepare("UPDATE consents SET status='revoked',revoked_at=? WHERE id='ca'").run(now);assert.deepEqual(visible(db,{id:ids.nurse,role:"nurse",workspace:"a"}),[]);db.close();});
test("unassigned staff cannot list patient documents",()=>{const {db,ids}=setup();db.prepare("UPDATE patient_assignments SET status='revoked' WHERE id='ad'").run();assert.deepEqual(visible(db,{id:ids.doctor,role:"doctor",workspace:"a"}),[]);db.close();});
test("grant purpose mismatch prevents staff document visibility",()=>{const {db,ids}=setup();db.prepare("INSERT INTO access_requests(id,user_id,workspace_id,patient_id,requester,resource,purpose,status,requested_at) VALUES('ra',?,?,?,?,?,?, 'approved',?)").run(ids.doctor,"a","pa","Doctor A","da","Research",now);db.prepare("INSERT INTO document_access_grants(id,document_id,grantee_user_id,granted_by,access_request_id,purpose,created_at,expires_at) VALUES('ga','da',?,?,'ra','Research',?,?)").run(ids.doctor,ids.adminA,now,"2027-01-01T00:00:00.000Z");assert.deepEqual(visible(db,{id:ids.doctor,role:"doctor",workspace:"a"}),[]);db.close();});
