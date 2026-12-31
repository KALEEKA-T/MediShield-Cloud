const WINDOW_MS=15*60*1000;
export function detectSecurityAlerts(events,current){
 const recent=[...events,current].filter(e=>{const age=Date.parse(current.created_at)-Date.parse(e.created_at);return age>=0&&age<=WINDOW_MS;});
 const actor=recent.filter(e=>String(e.actor_user_id)===String(current.actor_user_id));
 const alerts=[];
 if(current.outcome==="denied"&&actor.filter(e=>e.outcome==="denied").length>=5)alerts.push({rule_id:"MS-ACCESS-001",severity:"high",title:"Repeated access denials",description:"At least five denied actions were recorded for this account within 15 minutes."});
 if(current.event_type==="document.download"&&actor.filter(e=>e.event_type==="document.download"&&e.outcome==="success").length>=20)alerts.push({rule_id:"MS-DATA-002",severity:"high",title:"High-volume document downloads",description:"At least twenty successful document downloads were recorded for this account within 15 minutes."});
 return alerts;
}
