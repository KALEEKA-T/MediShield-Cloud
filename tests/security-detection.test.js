import test from "node:test";
import assert from "node:assert/strict";
import {detectSecurityAlerts} from "../worker/security-detection.js";
const stamp="2026-12-31T12:00:00.000Z";
const event=(overrides={})=>({actor_user_id:9,event_type:"access.denied",outcome:"denied",created_at:stamp,...overrides});
test("five denied actions in fifteen minutes trigger MS-ACCESS-001",()=>{
 const events=Array.from({length:4},(_,i)=>event({created_at:new Date(Date.parse(stamp)-i*60000).toISOString()}));
 assert.equal(detectSecurityAlerts(events,event())[0]?.rule_id,"MS-ACCESS-001");
});
test("denied events from different actors do not combine",()=>{
 const events=Array.from({length:6},(_,i)=>event({actor_user_id:i+1}));
 assert.equal(detectSecurityAlerts(events,event()).length,0);
});
test("twenty successful downloads trigger MS-DATA-002",()=>{
 const events=Array.from({length:19},(_,i)=>event({event_type:"document.download",outcome:"success",created_at:new Date(Date.parse(stamp)-i*1000).toISOString()}));
 assert.equal(detectSecurityAlerts(events,event({event_type:"document.download",outcome:"success"}))[0]?.rule_id,"MS-DATA-002");
});
test("events outside the fifteen-minute window do not trigger alerts",()=>{
 const events=Array.from({length:8},(_,i)=>event({created_at:new Date(Date.parse(stamp)-20*60000-i*1000).toISOString()}));
 assert.equal(detectSecurityAlerts(events,event()).length,0);
});
