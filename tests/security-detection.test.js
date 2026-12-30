import test from "node:test";
import assert from "node:assert/strict";
import { detectSecurityAlerts } from "../worker/security-detection.js";
const at="2026-12-30T12:00:00.000Z";
const event=(overrides={})=>({actor_user_id:7,event_type:"document.read",outcome:"denied",created_at:at,...overrides});
test("five denied actions within fifteen minutes create a high severity alert",()=>{
 const events=Array.from({length:4},(_,i)=>event({created_at:new Date(Date.parse(at)-i*60000).toISOString()}));
 const alerts=detectSecurityAlerts(events,event());
 assert.equal(alerts.length,1);assert.equal(alerts[0].rule_id,"MS-ACCESS-001");
});
test("denials by different actors do not combine",()=>{
 const events=Array.from({length:5},(_,i)=>event({actor_user_id:i+1}));
 assert.equal(detectSecurityAlerts(events,event()).length,0);
});
test("twenty successful downloads within fifteen minutes trigger an alert",()=>{
 const events=Array.from({length:19},(_,i)=>event({event_type:"document.download",outcome:"success",created_at:new Date(Date.parse(at)-i*1000).toISOString()}));
 assert.equal(detectSecurityAlerts(events,event({event_type:"document.download",outcome:"success"}))[0].rule_id,"MS-DATA-002");
});
test("old events do not trigger alerts",()=>{
 const events=Array.from({length:8},(_,i)=>event({created_at:new Date(Date.parse(at)-20*60000-i*1000).toISOString()}));
 assert.equal(detectSecurityAlerts(events,event()).length,0);
});
