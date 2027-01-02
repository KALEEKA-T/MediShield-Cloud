import { canReadDocument } from "./access-policy.js";
import { detectSecurityAlerts } from "./security-detection.js";
const enc = new TextEncoder();
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const b64u = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
const unb64u = value => Uint8Array.from(atob(value.replace(/-/g,"+").replace(/_/g,"/")), c => c.charCodeAt(0));
const hex = bytes => [...new Uint8Array(bytes)].map(b=>b.toString(16).padStart(2,"0")).join("");
const sha256 = async data => hex(await crypto.subtle.digest("SHA-256", data));
const hmac = async (key,data) => new Uint8Array(await crypto.subtle.sign("HMAC",key,typeof data==="string"?enc.encode(data):data));
const importHmac = raw => crypto.subtle.importKey("raw",raw,{name:"HMAC",hash:"SHA-256"},false,["sign"]);
const jsonError = (message,status=400) => json({message},status);
async function passwordHash(password,salt=crypto.getRandomValues(new Uint8Array(16))){
 const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
 const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:100000,hash:"SHA-256"},key,256);
 return {salt:b64u(salt),hash:b64u(bits)};
}
async function verifyPassword(password,salt,expected){
 const result=await passwordHash(password,unb64u(salt)),a=unb64u(result.hash),b=unb64u(expected);
 if(a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a[i]^b[i];return diff===0;
}

async function actionTokenHash(token){return b64u(new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(token))));}
async function sendAccountEmail(env,to,subject,html){
 if(!env.RESEND_API_KEY||!env.EMAIL_FROM)return false;
 const response=await fetch("https://api.resend.com/emails",{method:"POST",headers:{authorization:"Bearer "+env.RESEND_API_KEY,"content-type":"application/json"},body:JSON.stringify({from:env.EMAIL_FROM,to:[to],subject,html})});
 if(!response.ok){console.error("Account email provider rejected message",response.status);return false;}return true;
}
async function issueAccountToken(env,user,purpose){
 const raw=b64u(crypto.getRandomValues(new Uint8Array(32))),hash=await actionTokenHash(raw),created=now(),expires=new Date(Date.now()+30*60*1000).toISOString();
 await env.DB.prepare("UPDATE account_action_tokens SET used_at=? WHERE user_id=? AND purpose=? AND used_at IS NULL").bind(created,user.id,purpose).run();
 await env.DB.prepare("INSERT INTO account_action_tokens(id,user_id,token_hash,purpose,expires_at,created_at) VALUES(?,?,?,?,?,?)").bind(crypto.randomUUID(),user.id,hash,purpose,expires,created).run();
 return raw;
}
async function consumeAccountToken(env,raw,purpose){
 if(typeof raw!=="string"||raw.length<40||raw.length>100)return null;
 const hash=await actionTokenHash(raw),row=await env.DB.prepare("SELECT id,user_id,expires_at FROM account_action_tokens WHERE token_hash=? AND purpose=? AND used_at IS NULL").bind(hash,purpose).first();
 if(!row||Date.parse(row.expires_at)<=Date.now())return null;
 const result=await env.DB.prepare("UPDATE account_action_tokens SET used_at=? WHERE id=? AND used_at IS NULL").bind(now(),row.id).run();
 return result.meta.changes===1?row:null;
}
async function signToken(user,secret,extra={}){
 const head=b64u(enc.encode(JSON.stringify({alg:"HS256",typ:"JWT"})));
 const now=Math.floor(Date.now()/1000),payload=b64u(enc.encode(JSON.stringify({sub:String(user.id),email:user.email,name:user.name,role:user.role||"patient",workspace_id:user.workspace_id||"demo",iat:now,exp:now+3600,iss:"medishield-cloud",...extra})));
 const key=await importHmac(enc.encode(secret)),sig=await hmac(key,head+"."+payload);
 return head+"."+payload+"."+b64u(sig);
}
async function authenticate(request,env){
 const token=request.headers.get("authorization")?.replace(/^Bearer\s+/i,"");if(!token||!env.JWT_SECRET)return null;
 const parts=token.split(".");if(parts.length!==3)return null;
 try{const key=await crypto.subtle.importKey("raw",enc.encode(env.JWT_SECRET),{name:"HMAC",hash:"SHA-256"},false,["verify"]);
 const valid=await crypto.subtle.verify("HMAC",key,unb64u(parts[2]),enc.encode(parts[0]+"."+parts[1]));if(!valid)return null;
 const claims=JSON.parse(new TextDecoder().decode(unb64u(parts[1])));return claims.iss==="medishield-cloud"&&claims.exp>Date.now()/1000?claims:null;
 }catch{return null;}
}
function safeName(name){return String(name||"document").normalize("NFKC").replace(/[^a-zA-Z0-9._-]/g,"_").slice(0,120)||"document";}
function storageReady(env){return {aws:!!(env.AWS_ACCESS_KEY_ID&&env.AWS_SECRET_ACCESS_KEY&&env.AWS_REGION&&env.AWS_S3_BUCKET),azure:!!(env.AZURE_STORAGE_ACCOUNT&&env.AZURE_STORAGE_KEY&&env.AZURE_STORAGE_CONTAINER)};}
async function awsSign(env,method,key,body,contentType="application/octet-stream"){
 const region=env.AWS_REGION,bucket=env.AWS_S3_BUCKET,host=bucket+".s3."+region+".amazonaws.com",path="/"+key.split("/").map(encodeURIComponent).join("/");
 const url="https://"+host+path,now=new Date(),stamp=now.toISOString().replace(/[:-]|\.\d{3}/g,""),day=stamp.slice(0,8),payloadHash=await sha256(body||new Uint8Array());
 const headers={"host":host,"x-amz-content-sha256":payloadHash,"x-amz-date":stamp};if(method==="PUT"){headers["content-type"]=contentType;headers["x-amz-server-side-encryption"]="AES256";}
 const names=Object.keys(headers).sort(),canonicalHeaders=names.map(n=>n+":"+headers[n].trim()+"\n").join(""),signed=names.join(";"),canonical=[method,path,"",canonicalHeaders,signed,payloadHash].join("\n"),scope=day+"/"+region+"/s3/aws4_request";
 const toSign="AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+await sha256(enc.encode(canonical)),kDate=await hmac(await importHmac(enc.encode("AWS4"+env.AWS_SECRET_ACCESS_KEY)),day),kRegion=await hmac(await importHmac(kDate),region),kService=await hmac(await importHmac(kRegion),"s3"),kSigning=await hmac(await importHmac(kService),"aws4_request"),signature=hex(await hmac(await importHmac(kSigning),toSign));
 headers.authorization="AWS4-HMAC-SHA256 Credential="+env.AWS_ACCESS_KEY_ID+"/"+scope+", SignedHeaders="+signed+", Signature="+signature;
 return fetch(url,{method,headers,body:method==="PUT"?body:undefined});
}
function azureCanonicalResource(account,container,key){return "/"+account+"/"+container+"/"+key.split("/").map(encodeURIComponent).join("/");}
async function azureRequest(env,method,key,body,contentType="application/octet-stream"){
 const account=env.AZURE_STORAGE_ACCOUNT,container=env.AZURE_STORAGE_CONTAINER,host=account+".blob.core.windows.net",url="https://"+host+"/"+container+"/"+key.split("/").map(encodeURIComponent).join("/"),date=new Date().toUTCString(),version="2023-11-03",length=method==="PUT"?String(body.byteLength):"";
 const headers={"x-ms-date":date,"x-ms-version":version};if(method==="PUT"){headers["x-ms-blob-type"]="BlockBlob";headers["content-type"]=contentType;headers["content-length"]=length;}
 const canonicalHeaders=Object.keys(headers).filter(k=>k.startsWith("x-ms-")).sort().map(k=>k.toLowerCase()+":"+headers[k].trim()+"\n").join(""),stringToSign=[method,"","",length,"",method==="PUT"?contentType:"","","","","","","",canonicalHeaders+azureCanonicalResource(account,container,key)].join("\n"),keyBytes=Uint8Array.from(atob(env.AZURE_STORAGE_KEY),c=>c.charCodeAt(0)),signature=btoa(String.fromCharCode(...await hmac(await importHmac(keyBytes),stringToSign)));
 headers.authorization="SharedKey "+account+":"+signature;return fetch(url,{method,headers,body:method==="PUT"?body:undefined});
}
async function recordSecurityEvent(env,claims,eventType,outcome,resourceId=null,metadata={}) {
 const id=crypto.randomUUID(),createdAt=now();
 await env.DB.prepare("INSERT INTO security_events(id,workspace_id,actor_user_id,event_type,resource_id,source,outcome,metadata,created_at) VALUES(?,?,?,?,?,'application',?,?,?)").bind(id,claims.workspace_id,claims.sub,eventType,resourceId,outcome,JSON.stringify(metadata),createdAt).run();
 const since=new Date(Date.parse(createdAt)-15*60*1000).toISOString();
 const recent=await env.DB.prepare("SELECT actor_user_id,event_type,outcome,created_at FROM security_events WHERE workspace_id=? AND actor_user_id=? AND created_at>=? ORDER BY created_at DESC LIMIT 100").bind(claims.workspace_id,claims.sub,since).all();
 for(const alert of detectSecurityAlerts(recent.results||[],{actor_user_id:claims.sub,event_type:eventType,outcome,created_at:createdAt})) {
  const duplicate=await env.DB.prepare("SELECT id FROM security_alerts WHERE workspace_id=? AND rule_id=? AND actor_user_id=? AND status IN ('open','investigating') AND created_at>=? LIMIT 1").bind(claims.workspace_id,alert.rule_id,claims.sub,since).first();
  if(!duplicate) await env.DB.prepare("INSERT INTO security_alerts(id,workspace_id,rule_id,severity,title,description,actor_user_id,event_id,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?, 'open',?,?)").bind(crypto.randomUUID(),claims.workspace_id,alert.rule_id,alert.severity,alert.title,alert.description,claims.sub,id,createdAt,createdAt).run();
 }
 return id;
}
async function audit(env,userId,action,documentId,details={}){
 await env.DB.prepare("INSERT INTO audit_events(user_id,workspace_id,action,document_id,details,created_at) SELECT id,workspace_id,?,?,?,? FROM users WHERE id=?").bind(action,documentId,JSON.stringify(details),new Date().toISOString(),userId).run();
}
const now=()=>new Date().toISOString();
const clean=(v,max=500)=>String(v??"").trim().slice(0,max);

function base32Encode(bytes){const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let bits=0,value=0,out="";for(const byte of bytes){value=(value<<8)|byte;bits+=8;while(bits>=5){out+=alphabet[(value>>>(bits-5))&31];bits-=5;}}if(bits)out+=alphabet[(value<<(5-bits))&31];return out;}
function base32Decode(input){const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let bits=0,value=0,out=[];for(const ch of input.replace(/=+$/,"").toUpperCase()){const n=alphabet.indexOf(ch);if(n<0)throw Error("Invalid base32 secret");value=(value<<5)|n;bits+=5;if(bits>=8){out.push((value>>>(bits-8))&255);bits-=8;}}return new Uint8Array(out);}
async function mfaKey(env){const digest=await crypto.subtle.digest("SHA-256",enc.encode(env.JWT_SECRET+"|medishield-mfa-encryption-v1"));return crypto.subtle.importKey("raw",digest,{name:"AES-GCM"},false,["encrypt","decrypt"]);}
async function encryptMfaSecret(env,secret){const iv=crypto.getRandomValues(new Uint8Array(12)),key=await mfaKey(env),cipher=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,enc.encode(secret));return {ciphertext:b64u(new Uint8Array(cipher)),iv:b64u(iv)};}
async function decryptMfaSecret(env,row){const key=await mfaKey(env),plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64u(row.mfa_secret_iv)},key,unb64u(row.mfa_secret_ciphertext));return new TextDecoder().decode(plain);}
async function recoveryCodeHash(code){const digest=await crypto.subtle.digest("SHA-256",enc.encode(String(code).replace(/-/g,"").toUpperCase()));return b64u(new Uint8Array(digest));}
function generateRecoveryCode(){const bytes=crypto.getRandomValues(new Uint8Array(8));const raw=Array.from(bytes,x=>x.toString(16).padStart(2,"0")).join("").toUpperCase();return raw.slice(0,8)+"-"+raw.slice(8);}
async function verifyTotp(secret,code,at=Date.now()){if(!/^\d{6}$/.test(String(code)))return false;const key=await crypto.subtle.importKey("raw",base32Decode(secret),{name:"HMAC",hash:"SHA-1"},false,["sign"]);for(let drift=-1;drift<=1;drift++){const counter=Math.floor(at/30000)+drift,buf=new ArrayBuffer(8),view=new DataView(buf);view.setUint32(4,counter);const h=new Uint8Array(await crypto.subtle.sign("HMAC",key,buf)),offset=h[19]&15,binary=((h[offset]&127)<<24)|(h[offset+1]<<16)|(h[offset+2]<<8)|h[offset+3];if(String(binary%1000000).padStart(6,"0")===String(code))return true;}return false;}
async function handleApi(request,env,url){
 const method=request.method,path=url.pathname;
 if(path==="/api/health"&&method==="GET"){try{await env.DB.prepare("SELECT 1 AS ok").first();return json({ok:true,service:"medishield-api",database:"reachable"});}catch(e){console.error("Database health check failed",e);return json({ok:false,service:"medishield-api",database:"unavailable"},503);}}
 if(path==="/api/register"&&method==="POST"){
  try{const body=await request.json(),name=clean(body.name,80),email=clean(body.email,254).toLowerCase(),password=String(body.password||"");
   if(!name||! /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<10||password.length>128)return jsonError("Provide a name, valid email and password of 10–128 characters.");
   const existing=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();if(existing)return jsonError("An account with this email already exists.",409);
   const {salt,hash}=await passwordHash(password);const result=await env.DB.prepare("INSERT INTO users(name,email,password_hash,password_salt,created_at,email_verified) VALUES(?,?,?,?,?,0)").bind(name,email,hash,salt,now()).run();const user={id:result.meta.last_row_id,email};const actionToken=await issueAccountToken(env,user,"verify_email"),link=(env.APP_BASE_URL||"https://medishield-cloud.kaleekatiwari05.workers.dev")+"/?verify="+encodeURIComponent(actionToken);const sent=await sendAccountEmail(env,email,"Verify your MediShield email",`<p>Verify your email to activate your MediShield account:</p><p><a href="${link}">Verify email</a></p><p>This link expires in 30 minutes.</p>`);
   return json({message:sent?"Account created. Check your email to verify the address before signing in.":"Account created, but email delivery is not configured or failed. Ask the administrator to configure RESEND_API_KEY and EMAIL_FROM, then request a new verification email.",userId:user.id,emailVerificationSent:sent},201);
  }catch(e){console.error("Registration error",e);return jsonError("Unable to create account.",500);}
 }

 if(path==="/api/account/verify-email"&&method==="POST"){
  try{const b=await request.json(),row=await consumeAccountToken(env,b.token,"verify_email");if(!row)return jsonError("Verification link is invalid, expired or already used.",400);await env.DB.prepare("UPDATE users SET email_verified=1 WHERE id=?").bind(row.user_id).run();await audit(env,row.user_id,"account.email_verified",null,{});return json({message:"Email verified. You can now sign in."});}catch(e){console.error("Email verification failed",e);return jsonError("Unable to verify email.",500);}
 }
 if(path==="/api/account/resend-verification"&&method==="POST"){
  try{const b=await request.json(),email=clean(b.email,254).toLowerCase(),user=await env.DB.prepare("SELECT id,email,email_verified FROM users WHERE email=?").bind(email).first();if(user&&!user.email_verified){const token=await issueAccountToken(env,user,"verify_email"),link=(env.APP_BASE_URL||"https://medishield-cloud.kaleekatiwari05.workers.dev")+"/?verify="+encodeURIComponent(token);await sendAccountEmail(env,user.email,"Verify your MediShield email",`<p><a href="${link}">Verify email</a></p><p>This link expires in 30 minutes.</p>`);}return json({message:"If the account needs verification, a new link will be sent when email delivery is configured."});}catch(e){console.error("Resend verification failed",e);return jsonError("Unable to process request.",500);}
 }
 if(path==="/api/account/forgot-password"&&method==="POST"){
  try{const b=await request.json(),email=clean(b.email,254).toLowerCase(),user=await env.DB.prepare("SELECT id,email FROM users WHERE email=? AND email_verified=1").bind(email).first();if(user){const token=await issueAccountToken(env,user,"reset_password"),link=(env.APP_BASE_URL||"https://medishield-cloud.kaleekatiwari05.workers.dev")+"/?reset="+encodeURIComponent(token);await sendAccountEmail(env,user.email,"Reset your MediShield password",`<p>Use this one-time link to reset your password:</p><p><a href="${link}">Reset password</a></p><p>This link expires in 30 minutes. If you did not request this, ignore this email.</p>`);}return json({message:"If a verified account matches that address, password reset instructions will be sent when email delivery is configured."});}catch(e){console.error("Password recovery request failed",e);return jsonError("Unable to process request.",500);}
 }
 if(path==="/api/account/reset-password"&&method==="POST"){
  try{const b=await request.json(),password=String(b.password||"");if(password.length<10||password.length>128)return jsonError("Password must be 10–128 characters.");const row=await consumeAccountToken(env,b.token,"reset_password");if(!row)return jsonError("Reset link is invalid, expired or already used.",400);const result=await passwordHash(password);await env.DB.prepare("UPDATE users SET password_hash=?,password_salt=? WHERE id=?").bind(result.hash,result.salt,row.user_id).run();await env.DB.prepare("DELETE FROM auth_login_attempts WHERE email=(SELECT email FROM users WHERE id=?)").bind(row.user_id).run();await audit(env,row.user_id,"account.password_reset",null,{});return json({message:"Password reset. Sign in with your new password."});}catch(e){console.error("Password reset failed",e);return jsonError("Unable to reset password.",500);}
 }
 if(path==="/api/login"&&method==="POST"){
  try{const body=await request.json(),email=clean(body.email,254).toLowerCase(),password=String(body.password||"");if(!email||!password)return jsonError("Email and password are required.");
   const attempt=await env.DB.prepare("SELECT failed_count,window_started_at,locked_until FROM auth_login_attempts WHERE email=?").bind(email).first();
   const timestamp=Date.now(),windowMs=15*60*1000,lockMs=15*60*1000;
   if(attempt?.locked_until&&Date.parse(attempt.locked_until)>timestamp)return jsonError("Too many sign-in attempts. Try again after the temporary lock expires.",429);
   const user=await env.DB.prepare("SELECT id,name,email,role,workspace_id,password_hash,password_salt,mfa_enabled,email_verified FROM users WHERE email=?").bind(email).first();
   if(!user||!(await verifyPassword(password,user.password_salt,user.password_hash))){
    const inWindow=attempt&&timestamp-Date.parse(attempt.window_started_at)<windowMs;
    const failedCount=inWindow?Number(attempt.failed_count)+1:1;
    const windowStarted=inWindow?attempt.window_started_at:new Date(timestamp).toISOString();
    const lockedUntil=failedCount>=5?new Date(timestamp+lockMs).toISOString():null;
    await env.DB.prepare("INSERT INTO auth_login_attempts(email,failed_count,window_started_at,locked_until,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET failed_count=excluded.failed_count,window_started_at=excluded.window_started_at,locked_until=excluded.locked_until,updated_at=excluded.updated_at").bind(email,failedCount,windowStarted,lockedUntil,new Date(timestamp).toISOString()).run();
    return jsonError(lockedUntil?"Too many sign-in attempts. Try again after the temporary lock expires.":"Invalid email or password.",lockedUntil?429:401);
   }
   await env.DB.prepare("DELETE FROM auth_login_attempts WHERE email=?").bind(email).run();
   if(!user.email_verified)return jsonError("Please verify your email before signing in. Request a new verification email if needed.",403);
   if(user.mfa_enabled)return json({message:"Second factor required.",mfaRequired:true,challengeToken:await signToken(user,env.JWT_SECRET,{mfa_pending:true})},202);
   return json({message:"Login successful",token:await signToken(user,env.JWT_SECRET),user:{id:user.id,name:user.name,email:user.email,role:user.role||"patient"}});
  }catch(e){console.error("Login error",e);return jsonError("Unable to sign in.",500);}
 }

 if(path==="/api/login/mfa"&&method==="POST"){
  try{const b=await request.json(),pending=await authenticate(new Request(request.url,{headers:{authorization:"Bearer "+clean(b.challengeToken,3000)}}),env);if(!pending?.mfa_pending)return jsonError("A valid second-factor challenge is required.",401);
   const user=await env.DB.prepare("SELECT id,name,email,role,workspace_id,mfa_enabled,mfa_secret_ciphertext,mfa_secret_iv FROM users WHERE id=?").bind(pending.sub).first();if(!user?.mfa_enabled||!user.mfa_secret_ciphertext)return jsonError("MFA is not enabled for this account.",401);
   const secret=await decryptMfaSecret(env,user);let accepted=await verifyTotp(secret,b.code);if(!accepted&&typeof b.code==="string"&&/^[A-F0-9]{8}-[A-F0-9]{8}$/i.test(b.code)){const hash=await recoveryCodeHash(b.code),row=await env.DB.prepare("SELECT id FROM mfa_recovery_codes WHERE user_id=? AND code_hash=? AND used_at IS NULL").bind(user.id,hash).first();if(row){const used=await env.DB.prepare("UPDATE mfa_recovery_codes SET used_at=? WHERE id=? AND used_at IS NULL").bind(now(),row.id).run();accepted=used.meta.changes===1;}}if(!accepted)return jsonError("Invalid or already-used authentication code.",401);
   return json({message:"Login successful",token:await signToken(user,env.JWT_SECRET),user:{id:user.id,name:user.name,email:user.email,role:user.role||"patient"}});
  }catch(e){console.error("MFA login failed",e);return jsonError("Unable to verify second factor.",401);}
 }
 const claims=await authenticate(request,env);if(path.startsWith("/api/")&&!claims)return jsonError("Authentication required.",401);
 if(claims?.mfa_pending&&!(path==="/api/login/mfa"&&method==="POST"))return jsonError("Complete the second-factor challenge before accessing the workspace.",401);
 if(claims){const actor=await env.DB.prepare("SELECT id,name,email,role,workspace_id,created_at FROM users WHERE id=?").bind(claims.sub).first();if(!actor)return jsonError("Account not found.",401);claims.role=actor.role;claims.workspace_id=actor.workspace_id||"demo";claims.email=actor.email;}
 const role=claims?.role||"patient",isAdmin=role==="admin",isStaff=isAdmin||role==="doctor"||role==="nurse";
 const deny=()=>jsonError("Your role does not have permission to perform this action.",403);

 if(path==="/api/security/mfa/setup"&&method==="POST"){
  const existing=await env.DB.prepare("SELECT mfa_enabled FROM users WHERE id=?").bind(claims.sub).first();if(existing?.mfa_enabled)return jsonError("MFA is already enabled.",409);
  const secret=base32Encode(crypto.getRandomValues(new Uint8Array(20))),sealed=await encryptMfaSecret(env,secret);
  await env.DB.prepare("UPDATE users SET mfa_secret_ciphertext=?,mfa_secret_iv=? WHERE id=?").bind(sealed.ciphertext,sealed.iv,claims.sub).run();
  const actor=await env.DB.prepare("SELECT email FROM users WHERE id=?").bind(claims.sub).first(),issuer="MediShield";
  return json({secret,otpauthUri:"otpauth://totp/"+encodeURIComponent(issuer+":"+actor.email)+"?secret="+secret+"&issuer="+issuer+"&algorithm=SHA1&digits=6&period=30",message:"Add this account to an authenticator app, then confirm with a current six-digit code."});
 }
 if(path==="/api/security/mfa/confirm"&&method==="POST"){
  const row=await env.DB.prepare("SELECT mfa_secret_ciphertext,mfa_secret_iv,mfa_enabled FROM users WHERE id=?").bind(claims.sub).first();if(!row?.mfa_secret_ciphertext)return jsonError("Start MFA setup first.",409);if(row.mfa_enabled)return jsonError("MFA is already enabled.",409);
  const secret=await decryptMfaSecret(env,row);if(!await verifyTotp(secret,(await request.json()).code))return jsonError("Invalid authentication code.",401);
  await env.DB.prepare("UPDATE users SET mfa_enabled=1 WHERE id=?").bind(claims.sub).run();const recoveryCodes=Array.from({length:10},generateRecoveryCode);for(const code of recoveryCodes){await env.DB.prepare("INSERT INTO mfa_recovery_codes(id,user_id,code_hash,created_at) VALUES(?,?,?,?)").bind(crypto.randomUUID(),claims.sub,await recoveryCodeHash(code),now()).run();}await audit(env,claims.sub,"security.mfa.enabled",null,{method:"totp",recoveryCodesIssued:recoveryCodes.length});return json({message:"MFA enabled successfully. Save these recovery codes now; they will not be shown again.",recoveryCodes});
 }
 if(path==="/api/security/mfa/status"&&method==="GET"){const row=await env.DB.prepare("SELECT mfa_enabled FROM users WHERE id=?").bind(claims.sub).first();return json({enabled:!!row?.mfa_enabled,method:row?.mfa_enabled?"totp":null});}
 if(path==="/api/security/mfa/disable"&&method==="POST"){
  const row=await env.DB.prepare("SELECT password_hash,password_salt,mfa_enabled,mfa_secret_ciphertext,mfa_secret_iv FROM users WHERE id=?").bind(claims.sub).first(),b=await request.json();if(!row?.mfa_enabled)return jsonError("MFA is not enabled.",409);
  if(!await verifyPassword(String(b.password||""),row.password_salt,row.password_hash))return jsonError("Password verification failed.",401);
  if(!await verifyTotp(await decryptMfaSecret(env,row),b.code))return jsonError("Authentication code is invalid.",401);
  await env.DB.prepare("UPDATE users SET mfa_enabled=0,mfa_secret_ciphertext=NULL,mfa_secret_iv=NULL WHERE id=?").bind(claims.sub).run();await env.DB.prepare("DELETE FROM mfa_recovery_codes WHERE user_id=?").bind(claims.sub).run();await audit(env,claims.sub,"security.mfa.disabled",null,{});return json({message:"MFA disabled."});
 }
 if(path==="/api/me"&&method==="GET"){const user=await env.DB.prepare("SELECT id,name,email,role,workspace_id,created_at FROM users WHERE id=?").bind(claims.sub).first();return user?json({user}):jsonError("User not found.",404);}

 if(path==="/api/users/demo-seed"&&method==="POST"){if(!isAdmin)return deny();try{const demos=[{name:"Dr. Demo",email:"doctor.demo@medishield.test",role:"doctor"},{name:"Nurse Demo",email:"nurse.demo@medishield.test",role:"nurse"},{name:"Patient Demo One",email:"patient1.demo@medishield.test",role:"patient"},{name:"Patient Demo Two",email:"patient2.demo@medishield.test",role:"patient"}],created=[];for(const item of demos){const exists=await env.DB.prepare("SELECT id FROM users WHERE email=? AND workspace_id=?").bind(item.email,claims.workspace_id).first();if(exists){created.push({email:item.email,role:item.role,created:false});continue;}const password="Demo-"+b64u(crypto.getRandomValues(new Uint8Array(12)))+"!9",result=await passwordHash(password);await env.DB.prepare("INSERT INTO users(name,email,password_hash,password_salt,role,workspace_id,created_at) VALUES(?,?,?,?,?,?,?)").bind(item.name,item.email,result.hash,result.salt,item.role,claims.workspace_id,now()).run();created.push({name:item.name,email:item.email,role:item.role,password,created:true});await audit(env,claims.sub,"demo.user_created",null,{email:item.email,role:item.role});}
   const demoUsers=await env.DB.prepare("SELECT id,email,role FROM users WHERE workspace_id=? AND email IN ('doctor.demo@medishield.test','nurse.demo@medishield.test','patient1.demo@medishield.test','patient2.demo@medishield.test')").bind(claims.workspace_id).all(),byEmail=Object.fromEntries((demoUsers.results||[]).map(u=>[u.email,u]));
   const patientSeeds=[{ref:"MS-DEMO-001",name:"Aarav Mehta",email:"patient1.demo@medishield.test",purpose:"Primary care document access"},{ref:"MS-DEMO-002",name:"Anaya Rao",email:"patient2.demo@medishield.test",purpose:"Specialist consultation document access"}];
   for(const seed of patientSeeds){let patient=await env.DB.prepare("SELECT id FROM patients WHERE workspace_id=? AND patient_ref=?").bind(claims.workspace_id,seed.ref).first();if(!patient){const id=crypto.randomUUID(),t=now();await env.DB.prepare("INSERT INTO patients(id,user_id,workspace_id,patient_ref,display_name,contact_email,notes,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'active',?,?)").bind(id,claims.sub,claims.workspace_id,seed.ref,seed.name,seed.email,"Synthetic demo patient. Not a real person.",t,t).run();patient={id};await audit(env,claims.sub,"demo.patient_seeded",id,{patientRef:seed.ref});}
    for(const email of ["doctor.demo@medishield.test","nurse.demo@medishield.test"]){const staff=byEmail[email];if(staff){const exists=await env.DB.prepare("SELECT id FROM patient_assignments WHERE patient_id=? AND staff_user_id=?").bind(patient.id,staff.id).first();if(!exists)await env.DB.prepare("INSERT INTO patient_assignments(id,patient_id,staff_user_id,assigned_by,status,created_at) VALUES(?,?,?,?,'active',?)").bind(crypto.randomUUID(),patient.id,staff.id,claims.sub,now()).run();}}
    const consent=await env.DB.prepare("SELECT id FROM consents WHERE patient_id=? AND grantee='MediShield demo care team' AND purpose=?").bind(patient.id,seed.purpose).first();if(!consent)await env.DB.prepare("INSERT INTO consents(id,user_id,workspace_id,patient_id,grantee,purpose,data_scope,status,granted_at) VALUES(?,?,?,?,?,?,?,'active',?)").bind(crypto.randomUUID(),claims.sub,claims.workspace_id,patient.id,"MediShield demo care team",seed.purpose,"Synthetic demo documents and access workflow",now()).run();
   }
   return json({message:"Demo workspace prepared: role accounts, two synthetic patient records, staff assignments and example consent entries are ready. Upload a synthetic file to demonstrate real provider replication.",accounts:created});}catch(e){console.error("Demo account creation failed",e);return jsonError("Unable to create demo workspace.",500);}}
 if(path==="/api/users"&&method==="GET"){if(!isAdmin)return deny();const rows=await env.DB.prepare("SELECT id,name,email,role,department_id,created_at FROM users WHERE workspace_id=? ORDER BY created_at ASC").bind(claims.workspace_id).all();return json({users:rows.results||[]});} if(path==="/api/departments"&&method==="GET"){
  if(!isStaff)return deny();
  const rows=await env.DB.prepare("SELECT d.id,d.name,d.description,d.status,d.created_at,COUNT(u.id) AS staff_count FROM departments d LEFT JOIN users u ON u.department_id=d.id AND u.workspace_id=d.workspace_id WHERE d.workspace_id=? GROUP BY d.id ORDER BY d.name COLLATE NOCASE").bind(claims.workspace_id).all();
  return json({departments:rows.results||[]});
 }
 if(path==="/api/departments"&&method==="POST"){
  if(!isAdmin)return deny();
  try{const b=await request.json(),name=clean(b.name,80),description=clean(b.description,240);if(!name)return jsonError("Department name is required.");const id=crypto.randomUUID(),t=now();await env.DB.prepare("INSERT INTO departments(id,workspace_id,name,description,status,created_at) VALUES(?,?,?,?, 'active', ?)").bind(id,claims.workspace_id,name,description,t).run();await audit(env,claims.sub,"department.created",id,{name});return json({department:{id,name,description,status:"active",created_at:t},message:"Department created."},201);}catch(e){if(String(e).includes("UNIQUE"))return jsonError("A department with that name already exists in this workspace.",409);console.error(e);return jsonError("Unable to create department.",500);}
 }
 const userDepartmentMatch=path.match(new RegExp("^/api/users/([0-9]+)/department$"));
 if(userDepartmentMatch&&method==="PATCH"){
  if(!isAdmin)return deny();
  try{const targetId=Number(userDepartmentMatch[1]),b=await request.json(),departmentId=clean(b.departmentId,60)||null;
   const target=await env.DB.prepare("SELECT id,role,department_id FROM users WHERE id=? AND workspace_id=?").bind(targetId,claims.workspace_id).first();if(!target)return jsonError("User not found.",404);
   if(departmentId){const department=await env.DB.prepare("SELECT id FROM departments WHERE id=? AND workspace_id=? AND status='active'").bind(departmentId,claims.workspace_id).first();if(!department)return jsonError("Active department not found in this workspace.",404);}
   await env.DB.prepare("UPDATE users SET department_id=? WHERE id=? AND workspace_id=?").bind(departmentId,targetId,claims.workspace_id).run();await audit(env,claims.sub,"user.department_changed",String(targetId),{departmentId});return json({message:"Staff department assignment updated.",userId:targetId,departmentId});
  }catch(e){console.error(e);return jsonError("Unable to update department assignment.",500);}
 }

 if(path==="/api/users/demo-switch"&&method==="POST"){if(!isAdmin)return deny();try{const b=await request.json(),targetId=Number(b.userId),target=await env.DB.prepare("SELECT id,name,email,role,workspace_id FROM users WHERE id=? AND workspace_id=?").bind(targetId,claims.workspace_id).first();const allowedDemo=target&&target.email.endsWith("@medishield.test")&&["doctor","nurse","patient"].includes(target.role),returnToAdmin=target&&target.id===Number(claims.sub)&&target.role==="admin";if(!target||(!allowedDemo&&!returnToAdmin))return jsonError("Only the current administrator or seeded demo accounts can be selected.",404);await audit(env,claims.sub,"demo.role_switched",String(target.id),{role:target.role,email:target.email});return json({token:await signToken(target,env.JWT_SECRET),user:{id:target.id,name:target.name,email:target.email,role:target.role}});}catch(e){console.error("Demo role switch failed",e);return jsonError("Unable to switch demo role.",500);}}
 const userRoleMatch=path.match(/^\/api\/users\/(\d+)\/role$/);
 if(userRoleMatch&&method==="PATCH"){if(!isAdmin)return deny();try{const b=await request.json(),nextRole=clean(b.role,20),targetId=Number(userRoleMatch[1]);if(!["admin","doctor","nurse","patient"].includes(nextRole))return jsonError("Choose admin, doctor, nurse or patient.");if(targetId===Number(claims.sub)&&nextRole!=="admin")return jsonError("You cannot remove your own administrator role.");const target=await env.DB.prepare("SELECT id,role FROM users WHERE id=? AND workspace_id=?").bind(targetId,claims.workspace_id).first();if(!target)return jsonError("User not found.",404);if(target.role==="admin"&&nextRole!=="admin"){const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE workspace_id=? AND role='admin'").bind(claims.workspace_id).first();if((count?.n||0)<=1)return jsonError("The workspace must retain at least one administrator.",409);}await env.DB.prepare("UPDATE users SET role=? WHERE id=? AND workspace_id=?").bind(nextRole,targetId,claims.workspace_id).run();await audit(env,claims.sub,"user.role_changed",String(targetId),{role:nextRole});return json({message:"User role updated.",userId:targetId,role:nextRole});}catch(e){console.error(e);return jsonError("Unable to update role.");}}
 if(path==="/api/security/events"&&method==="POST"){
  if(!isStaff)return deny();
  try{const b=await request.json(),eventType=clean(b.eventType,60),outcome=clean(b.outcome,20),resourceId=clean(b.resourceId,80)||null;
   const allowed=["document.download","document.upload","document.delete","access.denied","auth.failed","consent.revoked","role.changed","integration.failure"];
   if(!allowed.includes(eventType)||!["success","denied","failure"].includes(outcome))return jsonError("Unsupported security event type or outcome.");
   const input=b.metadata&&typeof b.metadata==="object"&&!Array.isArray(b.metadata)?b.metadata:{},metadata={};
   for(const key of ["replicationStatus","provider","reasonCode"])if(typeof input[key]==="string")metadata[key]=clean(input[key],80);
   const eventId=await recordSecurityEvent(env,claims,eventType,outcome,resourceId,metadata);
   await audit(env,claims.sub,"security_event."+eventType,resourceId,{outcome,eventId});
   return json({eventId,message:"Security event recorded and evaluated."},201);
  }catch(e){console.error("Security event ingestion failed",e);return jsonError("Unable to record security event.",500);}
 }
 if(path==="/api/security/overview"&&method==="GET"){
  if(!isAdmin)return deny();
  const [events,alerts,counts]=await Promise.all([
   env.DB.prepare("SELECT e.id,e.event_type,e.outcome,e.resource_id,e.metadata,e.created_at,u.name AS actor_name FROM security_events e LEFT JOIN users u ON u.id=e.actor_user_id WHERE e.workspace_id=? ORDER BY e.created_at DESC LIMIT 100").bind(claims.workspace_id).all(),
   env.DB.prepare("SELECT a.id,a.rule_id,a.severity,a.title,a.description,a.status,a.created_at,a.updated_at,u.name AS actor_name FROM security_alerts a LEFT JOIN users u ON u.id=a.actor_user_id WHERE a.workspace_id=? ORDER BY a.created_at DESC LIMIT 100").bind(claims.workspace_id).all(),
   env.DB.prepare("SELECT COUNT(*) AS total,SUM(CASE WHEN status IN ('open','investigating') THEN 1 ELSE 0 END) AS active FROM security_alerts WHERE workspace_id=?").bind(claims.workspace_id).first()
  ]);
  return json({events:events.results||[],alerts:alerts.results||[],counts:{total:counts?.total||0,active:counts?.active||0},source:"MediShield application telemetry"});
 }
 const alertMatch=path.match(/^\/api\/security\/alerts\/([a-f0-9-]+)$/i);
 if(alertMatch&&method==="PATCH"){
  if(!isAdmin)return deny();
  let body;try{body=await request.json()}catch{return jsonError("Invalid request body.");}
  const status=clean(body.status,20);
  if(!["open","investigating","resolved","dismissed"].includes(status))return jsonError("Choose a valid alert status.");
  const result=await env.DB.prepare("UPDATE security_alerts SET status=?,updated_at=? WHERE id=? AND workspace_id=?").bind(status,now(),alertMatch[1],claims.workspace_id).run();
  if(!result.meta.changes)return jsonError("Security alert not found.",404);
  await audit(env,claims.sub,"security_alert."+status,alertMatch[1]);
  return json({message:"Security alert updated.",status});
 }
 if(path==="/api/storage/status"&&method==="GET"){const ready=storageReady(env);return json({providers:{aws:{configured:ready.aws,region:ready.aws?env.AWS_REGION:null,bucketConfigured:!!env.AWS_S3_BUCKET},azure:{configured:ready.azure,accountConfigured:!!env.AZURE_STORAGE_ACCOUNT,containerConfigured:!!env.AZURE_STORAGE_CONTAINER}},replicationMode:"dual-write"});}
 const retryJobMatch=path.match(/^\/api\/replication\/jobs\/([a-f0-9-]+)\/retry$/i);
 if(retryJobMatch&&method==="POST"){
  if(!isAdmin)return deny();
  const id=retryJobMatch[1],t=now();
  const job=await env.DB.prepare("SELECT j.id,j.document_id,j.status FROM replication_jobs j JOIN documents d ON d.id=j.document_id WHERE j.id=? AND j.workspace_id=? AND d.deleted_at IS NULL").bind(id,claims.workspace_id).first();
  if(!job)return jsonError("Replication job not found.",404);
  if(job.status==="processing")return jsonError("This job is already processing.",409);
  if(job.status==="completed")return jsonError("This job is already completed.",409);
  await env.DB.prepare("UPDATE replication_jobs SET status='pending',attempts=0,next_attempt_at=?,last_error=NULL,updated_at=?,completed_at=NULL WHERE id=? AND workspace_id=?").bind(t,t,id,claims.workspace_id).run();
  await audit(env,claims.sub,"replication.retry.manually_queued",job.document_id,{jobId:id});
  return json({message:"Replication job queued for the next scheduled recovery run.",jobId:id,nextAttemptAt:t});
 }
 if(path==="/api/replication/jobs"&&method==="GET"){
  if(!isAdmin)return deny();
  const rows=await env.DB.prepare("SELECT j.id,j.document_id,d.name AS document_name,j.target_provider,j.status,j.attempts,j.max_attempts,j.next_attempt_at,j.last_error,j.created_at,j.updated_at,j.completed_at FROM replication_jobs j JOIN documents d ON d.id=j.document_id WHERE j.workspace_id=? ORDER BY j.created_at DESC LIMIT 100").bind(claims.workspace_id).all();
  return json({jobs:rows.results||[]});
 }
 if(path==="/api/files"&&method==="GET"){let rows;if(isAdmin){rows=await env.DB.prepare("SELECT d.id,d.name,d.mime_type,d.size_bytes,d.replication_status,d.aws_status,d.azure_status,d.checksum_sha256,d.aws_verified_at,d.azure_verified_at,d.created_at,p.patient_ref,p.display_name AS patient_name FROM documents d LEFT JOIN patients p ON p.id=d.patient_id WHERE d.workspace_id=? AND d.deleted_at IS NULL ORDER BY d.created_at DESC").bind(claims.workspace_id).all();}else if(role==="patient"){rows=await env.DB.prepare("SELECT d.id,d.name,d.mime_type,d.size_bytes,d.replication_status,d.aws_status,d.azure_status,d.checksum_sha256,d.aws_verified_at,d.azure_verified_at,d.created_at,p.patient_ref,p.display_name AS patient_name FROM documents d JOIN patients p ON p.id=d.patient_id WHERE d.workspace_id=? AND d.deleted_at IS NULL AND lower(p.contact_email)=lower(?) ORDER BY d.created_at DESC").bind(claims.workspace_id,claims.email).all();}else{rows=await env.DB.prepare("SELECT DISTINCT d.id,d.name,d.mime_type,d.size_bytes,d.replication_status,d.aws_status,d.azure_status,d.checksum_sha256,d.aws_verified_at,d.azure_verified_at,d.created_at,p.patient_ref,p.display_name AS patient_name FROM documents d JOIN patients p ON p.id=d.patient_id JOIN patient_assignments pa ON pa.patient_id=d.patient_id AND pa.staff_user_id=? AND pa.status='active' JOIN users staff ON staff.id=pa.staff_user_id AND (p.department_id IS NULL OR p.department_id=staff.department_id) LEFT JOIN document_access_grants g ON g.document_id=d.id AND g.grantee_user_id=? AND g.revoked_at IS NULL AND g.expires_at>? JOIN consents c ON c.patient_id=d.patient_id AND c.workspace_id=d.workspace_id AND c.status='active' AND (c.expires_at IS NULL OR c.expires_at>?) AND (g.id IS NULL OR c.purpose=g.purpose) WHERE d.workspace_id=? AND d.deleted_at IS NULL AND (d.user_id=? OR g.id IS NOT NULL) ORDER BY d.created_at DESC").bind(claims.sub,claims.sub,now(),now(),claims.workspace_id,claims.sub).all();}return json({files:rows.results||[]});}
 const newVersionMatch=path.match(/^\/api\/files\/([a-f0-9-]+)\/versions$/i);
 if(newVersionMatch&&method==="POST"){
  if(!["admin","doctor"].includes(role))return deny();
  const documentId=newVersionMatch[1],doc=await env.DB.prepare("SELECT * FROM documents WHERE id=? AND workspace_id=? AND deleted_at IS NULL").bind(documentId,claims.workspace_id).first();
  if(!doc)return jsonError("Document not found.",404);
  if(role==="doctor"){const assigned=await env.DB.prepare("SELECT id FROM patient_assignments WHERE patient_id=? AND staff_user_id=? AND status='active'").bind(doc.patient_id,claims.sub).first();if(!assigned)return deny();}
  const ready=storageReady(env);if(!ready.aws||!ready.azure)return jsonError("Both storage providers must be configured before creating a new version.",503);
  try{const form=await request.formData(),file=form.get("file");if(!file||typeof file.arrayBuffer!=="function")return jsonError("Choose a file.");const name=safeName(file.name),mime=file.type||"application/octet-stream",size=file.size;if(size<1||size>20*1024*1024)return jsonError("File must be between 1 byte and 20 MB.");if(!["application/pdf","image/png","image/jpeg","text/plain"].includes(mime))return jsonError("Unsupported file type.");const bytes=new Uint8Array(await file.arrayBuffer()),checksum=await sha256(bytes),version=await env.DB.prepare("SELECT COALESCE(MAX(version_number),0)+1 AS next_version FROM document_versions WHERE document_id=?").bind(documentId).first(),objectKey=claims.sub+"/"+documentId+"/v"+version.next_version+"/"+name,[aws,azure]=await Promise.allSettled([awsSign(env,"PUT",objectKey,bytes,mime),azureRequest(env,"PUT",objectKey,bytes,mime)]),awsPut=aws.status==="fulfilled"&&aws.value.ok,azurePut=azure.status==="fulfilled"&&azure.value.ok,[awsRead,azureRead]=await Promise.allSettled([awsPut?awsSign(env,"GET",objectKey):Promise.resolve(null),azurePut?azureRequest(env,"GET",objectKey):Promise.resolve(null)]),verify=async x=>x.status==="fulfilled"&&x.value?.ok&&await sha256(new Uint8Array(await x.value.arrayBuffer()))===checksum,awsOk=await verify(awsRead),azureOk=await verify(azureRead),status=awsOk&&azureOk?"replicated":awsOk||azureOk?"partial":"failed";if(!awsOk&&!azureOk)return jsonError("Neither provider returned a checksum-matching version. The existing document remains unchanged.",502);
   await env.DB.prepare("INSERT INTO document_versions(id,document_id,workspace_id,version_number,name,object_key,mime_type,size_bytes,checksum_sha256,aws_status,azure_status,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),documentId,claims.workspace_id,version.next_version,name,objectKey,mime,size,checksum,awsOk?"verified":awsPut?"mismatch":"failed",azureOk?"verified":azurePut?"mismatch":"failed",claims.sub,now()).run();
   await env.DB.prepare("UPDATE documents SET name=?,object_key=?,mime_type=?,size_bytes=?,checksum_sha256=?,replication_status=?,aws_status=?,azure_status=?,aws_verified_at=?,azure_verified_at=? WHERE id=? AND workspace_id=?").bind(name,objectKey,mime,size,checksum,status,awsOk?"verified":awsPut?"mismatch":"failed",azureOk?"verified":azurePut?"mismatch":"failed",awsOk?now():null,azureOk?now():null,documentId,claims.workspace_id).run();
   await audit(env,claims.sub,"document.version.created",documentId,{version:version.next_version,checksumSha256:checksum,replicationStatus:status});return json({message:"New document version stored.",version:version.next_version,replicationStatus:status,checksumSha256:checksum},status==="replicated"?201:207);
  }catch(e){console.error("Document version upload failed",e);return jsonError("Unable to store new document version.",500);}
 }
 const versionMatch=path.match(/^\/api\/files\/([a-f0-9-]+)\/versions$/i);
 if(versionMatch&&method==="GET"){
  const id=versionMatch[1],doc=await env.DB.prepare("SELECT id,patient_id FROM documents WHERE id=? AND workspace_id=? AND deleted_at IS NULL").bind(id,claims.workspace_id).first();
  if(!doc)return jsonError("Document not found.",404);
  if(role!=="admin"){const patient=await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=? AND lower(contact_email)=lower(?)").bind(doc.patient_id,claims.workspace_id,claims.email).first();const staff=await env.DB.prepare("SELECT id FROM patient_assignments pa JOIN users u ON u.id=pa.staff_user_id JOIN patients p ON p.id=pa.patient_id WHERE pa.patient_id=? AND pa.staff_user_id=? AND pa.status='active' AND (p.department_id IS NULL OR p.department_id=u.department_id)").bind(doc.patient_id,claims.sub).first();if(!patient&&!staff)return deny();}
  const rows=await env.DB.prepare("SELECT v.id,v.version_number,v.name,v.mime_type,v.size_bytes,v.checksum_sha256,v.aws_status,v.azure_status,v.created_at,u.name AS created_by_name FROM document_versions v JOIN users u ON u.id=v.created_by WHERE v.document_id=? AND v.workspace_id=? ORDER BY v.version_number DESC").bind(id,claims.workspace_id).all();
  return json({versions:rows.results||[]});
 }
 if(path==="/api/files/upload"&&method==="POST"){if(!["admin","doctor"].includes(role))return deny();
  const ready=storageReady(env);if(!ready.aws||!ready.azure)return jsonError("Both AWS S3 and Azure Blob credentials must be configured before replicated uploads.",503);
  try{const form=await request.formData(),file=form.get("file");if(!file||typeof file.arrayBuffer!=="function")return jsonError("Choose a file to upload.");
   const name=safeName(file.name),mime=file.type||"application/octet-stream",size=file.size,patientId=clean(form.get("patientId"),60);if(!patientId)return jsonError("Select a patient record for this document.");const patient=role==="admin"?await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=? AND status='active'").bind(patientId,claims.workspace_id).first():await env.DB.prepare("SELECT p.id FROM patients p JOIN patient_assignments pa ON pa.patient_id=p.id JOIN users staff ON staff.id=pa.staff_user_id WHERE p.id=? AND p.workspace_id=? AND p.status='active' AND pa.staff_user_id=? AND pa.status='active' AND (p.department_id IS NULL OR p.department_id=staff.department_id)").bind(patientId,claims.workspace_id,claims.sub).first();if(!patient)return jsonError("Patient not found or not assigned to your account.",403);if(size<1||size>20*1024*1024)return jsonError("File must be between 1 byte and 20 MB.");
   if(!["application/pdf","image/png","image/jpeg","text/plain"].includes(mime))return jsonError("Only PDF, PNG, JPG and TXT files are supported.");
   const id=crypto.randomUUID(),objectKey=claims.sub+"/"+id+"/"+name,bytes=new Uint8Array(await file.arrayBuffer()),checksum=await sha256(bytes),[aws,azure]=await Promise.allSettled([awsSign(env,"PUT",objectKey,bytes,mime),azureRequest(env,"PUT",objectKey,bytes,mime)]);
   const awsPut=aws.status==="fulfilled"&&aws.value.ok,azurePut=azure.status==="fulfilled"&&azure.value.ok;
   const [awsRead,azureRead]=await Promise.allSettled([awsPut?awsSign(env,"GET",objectKey):Promise.resolve(null),azurePut?azureRequest(env,"GET",objectKey):Promise.resolve(null)]);
   const verify=async result=>{if(result.status!=="fulfilled"||!result.value?.ok)return false;return await sha256(new Uint8Array(await result.value.arrayBuffer()))===checksum;};
   const awsOk=await verify(awsRead),azureOk=await verify(azureRead),status=awsOk&&azureOk?"replicated":awsOk||azureOk?"partial":"failed",verifiedAt=now();
   await env.DB.prepare("INSERT INTO documents(id,user_id,patient_id,name,object_key,mime_type,size_bytes,replication_status,aws_status,azure_status,checksum_sha256,aws_verified_at,azure_verified_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)").bind(id,claims.sub,patientId,name,objectKey,mime,size,status,awsOk?"verified":awsPut?"mismatch":"failed",azureOk?"verified":azurePut?"mismatch":"failed",checksum,awsOk?verifiedAt:null,azureOk?verifiedAt:null,verifiedAt).run();
   await env.DB.prepare("INSERT INTO document_versions(id,document_id,workspace_id,version_number,name,object_key,mime_type,size_bytes,checksum_sha256,aws_status,azure_status,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),id,claims.workspace_id,1,name,objectKey,mime,size,checksum,awsOk?"verified":awsPut?"mismatch":"failed",azureOk?"verified":azurePut?"mismatch":"failed",claims.sub,verifiedAt).run();
   await audit(env,claims.sub,"upload",id,{name,size,mime,replicationStatus:status,checksumSha256:checksum,awsVerified:awsOk,azureVerified:azureOk});
   for(const [provider,verified] of [["aws",awsOk],["azure",azureOk]])if(!verified)await env.DB.prepare("INSERT INTO replication_jobs(id,workspace_id,document_id,target_provider,status,attempts,max_attempts,next_attempt_at,created_at,updated_at) VALUES(?,?,?,?,'pending',0,6,?,?,?) ON CONFLICT(document_id,target_provider) DO UPDATE SET status='pending',attempts=0,next_attempt_at=excluded.next_attempt_at,last_error=NULL,updated_at=excluded.updated_at,completed_at=NULL").bind(crypto.randomUUID(),claims.workspace_id,id,provider,now(),now(),now()).run();
   if(status==="failed")return jsonError("Neither provider returned a checksum-matching copy. Recovery has been queued for both providers.",502);
   return json({id,name,size,mime,checksumSha256:checksum,replicationStatus:status,aws:awsOk?"verified":awsPut?"mismatch":"failed",azure:azureOk?"verified":azurePut?"mismatch":"failed"},status==="replicated"?201:207);
  }catch(e){console.error("Upload error",e);return jsonError("Upload could not be completed.",500);}
 }
 const assignPatientMatch=path.match(/^\/api\/files\/([a-f0-9-]+)\/patient$/i);
 if(assignPatientMatch&&method==="PATCH"){
  if(!isAdmin)return deny();
  const documentId=assignPatientMatch[1];
  try{
   const body=await request.json(),patientId=clean(body.patientId,60);
   if(!patientId)return jsonError("Choose an active patient record.");
   const doc=await env.DB.prepare("SELECT id,patient_id FROM documents WHERE id=? AND workspace_id=? AND deleted_at IS NULL").bind(documentId,claims.workspace_id).first();
   if(!doc)return jsonError("Document not found.",404);
   const patient=await env.DB.prepare("SELECT id,patient_ref,display_name FROM patients WHERE id=? AND workspace_id=? AND status='active'").bind(patientId,claims.workspace_id).first();
   if(!patient)return jsonError("Active patient record not found in this workspace.",404);
   await env.DB.prepare("UPDATE documents SET patient_id=? WHERE id=? AND workspace_id=?").bind(patient.id,documentId,claims.workspace_id).run();
   await audit(env,claims.sub,"document.patient_assigned",documentId,{patientId:patient.id,patientRef:patient.patient_ref,previousPatientId:doc.patient_id||null});
   return json({message:"Document assigned to "+patient.patient_ref+".",documentId,patient:{id:patient.id,patient_ref:patient.patient_ref,display_name:patient.display_name}});
  }catch(e){console.error("Document patient assignment failed",e);return jsonError("Unable to assign document to patient.",500);}
 }
 const verifyMatch=path.match(/^\/api\/files\/([a-f0-9-]+)\/verify$/i);
 if(verifyMatch&&method==="POST"){
  if(!isAdmin)return deny();
  const id=verifyMatch[1],doc=await env.DB.prepare("SELECT * FROM documents WHERE id=? AND workspace_id=? AND deleted_at IS NULL").bind(id,claims.workspace_id).first();
  if(!doc)return jsonError("Document not found.",404);
  if(!doc.checksum_sha256)return jsonError("This document predates checksum verification. Re-upload a synthetic copy to establish an integrity baseline.",409);
  const ready=storageReady(env),checks=await Promise.allSettled([doc.aws_status!=="failed"&&ready.aws?awsSign(env,"GET",doc.object_key):Promise.resolve(null),doc.azure_status!=="failed"&&ready.azure?azureRequest(env,"GET",doc.object_key):Promise.resolve(null)]);
  const check=async result=>result.status==="fulfilled"&&result.value?.ok&&await sha256(new Uint8Array(await result.value.arrayBuffer()))===doc.checksum_sha256;
  const awsOk=await check(checks[0]),azureOk=await check(checks[1]),t=now(),status=awsOk&&azureOk?"replicated":awsOk||azureOk?"partial":"failed";
  await env.DB.prepare("UPDATE documents SET aws_status=?,azure_status=?,aws_verified_at=?,azure_verified_at=?,replication_status=? WHERE id=? AND workspace_id=?").bind(awsOk?"verified":checks[0].status==="fulfilled"&&checks[0].value?.ok?"mismatch":"failed",azureOk?"verified":checks[1].status==="fulfilled"&&checks[1].value?.ok?"mismatch":"failed",awsOk?t:null,azureOk?t:null,status,id,claims.workspace_id).run();
  for(const [provider,verified] of [["aws",awsOk],["azure",azureOk]])if(!verified)await env.DB.prepare("INSERT INTO replication_jobs(id,workspace_id,document_id,target_provider,status,attempts,max_attempts,next_attempt_at,created_at,updated_at) VALUES(?,?,?,?,'pending',0,6,?,?,?) ON CONFLICT(document_id,target_provider) DO UPDATE SET status='pending',attempts=0,next_attempt_at=excluded.next_attempt_at,last_error=NULL,updated_at=excluded.updated_at,completed_at=NULL").bind(crypto.randomUUID(),claims.workspace_id,id,provider,t,t,t).run();
  await audit(env,claims.sub,"document.integrity_checked",id,{awsVerified:awsOk,azureVerified:azureOk,replicationStatus:status,checksumSha256:doc.checksum_sha256,recoveryJobsQueued:[!awsOk?"aws":null,!azureOk?"azure":null].filter(Boolean)});
  return json({id,checksumSha256:doc.checksum_sha256,aws:awsOk?"verified":"failed_or_mismatch",azure:azureOk?"verified":"failed_or_mismatch",replicationStatus:status,verifiedAt:t},status==="replicated"?200:207);
 }
 const repairMatch=path.match(/^\/api\/files\/([a-f0-9-]+)\/repair$/i);
 if(repairMatch&&method==="POST"){
  if(!isAdmin)return deny();
  const id=repairMatch[1],doc=await env.DB.prepare("SELECT * FROM documents WHERE id=? AND workspace_id=? AND deleted_at IS NULL").bind(id,claims.workspace_id).first();
  if(!doc)return jsonError("Document not found.",404);
  if(!doc.checksum_sha256)return jsonError("A SHA-256 baseline is required before repair. Re-upload this document.",409);
  const ready=storageReady(env);
  const [awsSource,azureSource]=await Promise.allSettled([ready.aws?awsSign(env,"GET",doc.object_key):Promise.resolve(null),ready.azure?azureRequest(env,"GET",doc.object_key):Promise.resolve(null)]);
  const matches=async result=>result.status==="fulfilled"&&result.value?.ok&&await sha256(new Uint8Array(await result.value.arrayBuffer()))===doc.checksum_sha256;
  const awsHealthy=await matches(awsSource),azureHealthy=await matches(azureSource);
  if(!awsHealthy&&!azureHealthy)return jsonError("Repair stopped: neither provider contains a checksum-matching source copy.",409);
  const sourceBytes=awsHealthy?new Uint8Array(await awsSign(env,"GET",doc.object_key).then(r=>r.arrayBuffer())):new Uint8Array(await azureRequest(env,"GET",doc.object_key).then(r=>r.arrayBuffer()));
  const [awsPut,azurePut]=await Promise.allSettled([ready.aws?awsSign(env,"PUT",doc.object_key,sourceBytes,doc.mime_type):Promise.resolve(null),ready.azure?azureRequest(env,"PUT",doc.object_key,sourceBytes,doc.mime_type):Promise.resolve(null)]);
  const awsWritten=awsPut.status==="fulfilled"&&awsPut.value?.ok,azureWritten=azurePut.status==="fulfilled"&&azurePut.value?.ok;
  const [awsCheck,azureCheck]=await Promise.allSettled([awsWritten?awsSign(env,"GET",doc.object_key):Promise.resolve(null),azureWritten?azureRequest(env,"GET",doc.object_key):Promise.resolve(null)]);
  const awsOk=await matches(awsCheck),azureOk=await matches(azureCheck),t=now(),status=awsOk&&azureOk?"replicated":awsOk||azureOk?"partial":"failed";
  await env.DB.prepare("UPDATE documents SET aws_status=?,azure_status=?,aws_verified_at=?,azure_verified_at=?,replication_status=? WHERE id=? AND workspace_id=?").bind(awsOk?"verified":awsWritten?"mismatch":"failed",azureOk?"verified":azureWritten?"mismatch":"failed",awsOk?t:null,azureOk?t:null,status,id,claims.workspace_id).run();
  await audit(env,claims.sub,"document.repair_attempted",id,{source:awsHealthy?"aws":"azure",awsVerified:awsOk,azureVerified:azureOk,replicationStatus:status,checksumSha256:doc.checksum_sha256});
  return json({id,source:awsHealthy?"aws":"azure",aws:awsOk?"verified":"failed_or_mismatch",azure:azureOk?"verified":"failed_or_mismatch",replicationStatus:status,verifiedAt:t},status==="replicated"?200:207);
 }
 const fileMatch=path.match(/^\/api\/files\/([a-f0-9-]+)(?:\/(download))?$/i);
 if(fileMatch){const id=fileMatch[1],doc=await env.DB.prepare("SELECT * FROM documents WHERE id=? AND workspace_id=? AND deleted_at IS NULL").bind(id,claims.workspace_id).first();if(!doc)return jsonError("Document not found.",404);const isOwner=Number(doc.user_id)===Number(claims.sub);const patientOwner=role==="patient"&&!!await env.DB.prepare("SELECT 1 AS ok FROM patients WHERE id=? AND workspace_id=? AND lower(contact_email)=lower(?)").bind(doc.patient_id,claims.workspace_id,claims.email).first();const grant=method==="GET"?await env.DB.prepare("SELECT id,purpose FROM document_access_grants WHERE document_id=? AND grantee_user_id=? AND revoked_at IS NULL AND expires_at>?").bind(id,claims.sub,now()).first():null;const patientAssignment=role==="admin"||patientOwner?true:!!await env.DB.prepare("SELECT 1 AS ok FROM patient_assignments pa JOIN patients p ON p.id=pa.patient_id JOIN users staff ON staff.id=pa.staff_user_id WHERE pa.patient_id=? AND pa.staff_user_id=? AND pa.status='active' AND (p.department_id IS NULL OR p.department_id=staff.department_id)").bind(doc.patient_id,claims.sub).first();const activeConsent=patientOwner?true:!!await env.DB.prepare("SELECT 1 AS ok FROM consents WHERE patient_id=? AND workspace_id=? AND status='active' AND (expires_at IS NULL OR expires_at>?) AND (? IS NULL OR purpose=?) LIMIT 1").bind(doc.patient_id,claims.workspace_id,now(),grant?.purpose||null,grant?.purpose||null).first();if(method==="DELETE"&&(!isAdmin||!isOwner))return deny();if(method==="GET"&&!canReadDocument({role,isPatientOwner:patientOwner,isOwner,hasGrant:!!grant,isAssigned:patientAssignment,hasActiveConsent:activeConsent,grantPurposeMatchesConsent:!!grant&&activeConsent})){await recordSecurityEvent(env,claims,"access.denied","denied",id,{reasonCode:"document_read_forbidden"});return jsonError("Access denied: patient identity or the required ownership, assignment, consent and document grant checks were not satisfied.",403);}
  if(method==="GET"&&fileMatch[2]==="download"){let response;if(["stored","verified"].includes(doc.aws_status)&&storageReady(env).aws)response=await awsSign(env,"GET",doc.object_key);if((!response||!response.ok)&&["stored","verified"].includes(doc.azure_status)&&storageReady(env).azure)response=await azureRequest(env,"GET",doc.object_key);if(!response||!response.ok)return jsonError("Document is unavailable in configured storage providers.",502);
   await audit(env,claims.sub,"download",id,{name:doc.name});await recordSecurityEvent(env,claims,"document.download","success",id);return new Response(response.body,{headers:{"content-type":doc.mime_type,"content-disposition":'attachment; filename="'+doc.name.replace(/["\\]/g,"_")+'"',"cache-control":"no-store"}});
  }
  if(method==="DELETE"){const ready=storageReady(env);let awsOk=!["stored","verified"].includes(doc.aws_status),azureOk=!["stored","verified"].includes(doc.azure_status);if(["stored","verified"].includes(doc.aws_status)&&ready.aws){const r=await awsSign(env,"DELETE",doc.object_key);awsOk=r.ok;}if(["stored","verified"].includes(doc.azure_status)&&ready.azure){const r=await azureRequest(env,"DELETE",doc.object_key);azureOk=r.ok||r.status===404;}
   const status=awsOk&&azureOk?"deleted":"partial";await env.DB.prepare("UPDATE documents SET aws_status=?,azure_status=?,replication_status=?,deleted_at=? WHERE id=? AND user_id=?").bind(awsOk?"deleted":"stored",azureOk?"deleted":"stored",status==="deleted"?"deleted":"partial",status==="deleted"?now():null,id,claims.sub).run();await audit(env,claims.sub,"delete",id,{name:doc.name,awsDeleted:awsOk,azureDeleted:azureOk});await recordSecurityEvent(env,claims,"document.delete",status==="deleted"?"success":"failure",id,{replicationStatus:status});
   if(status!=="deleted")return json({message:"Deletion partially failed. The document remains listed for retry.",replicationStatus:"partial",awsDeleted:awsOk,azureDeleted:azureOk},207);return json({message:"Document deleted from both providers.",replicationStatus:"deleted"});
  }
 }
 if(path==="/api/audit"&&method==="GET"){if(!isStaff)return deny();const rows=isAdmin?await env.DB.prepare("SELECT ae.id,ae.action,ae.document_id,ae.details,ae.created_at,u.name AS actor_name,u.email AS actor_email FROM audit_events ae JOIN users u ON u.id=ae.user_id WHERE u.workspace_id=? ORDER BY ae.created_at DESC LIMIT 200").bind(claims.workspace_id).all():await env.DB.prepare("SELECT ae.id,ae.action,ae.document_id,ae.details,ae.created_at,u.name AS actor_name,u.email AS actor_email FROM audit_events ae JOIN users u ON u.id=ae.user_id WHERE ae.user_id=? ORDER BY ae.created_at DESC LIMIT 100").bind(claims.sub).all();return json({events:rows.results||[]});}

 // Patient directory: demo identifiers and contact metadata only; never store clinical notes here.
 if(path==="/api/patients"&&method==="GET"){
  const rows=role==="admin"?await env.DB.prepare("SELECT p.id,p.patient_ref,p.display_name,p.contact_email,p.notes,p.status,p.department_id,p.created_at,p.updated_at FROM patients p WHERE p.workspace_id=? ORDER BY p.created_at DESC").bind(claims.workspace_id).all():role==="patient"?await env.DB.prepare("SELECT p.id,p.patient_ref,p.display_name,p.contact_email,p.notes,p.status,p.department_id,p.created_at,p.updated_at FROM patients p WHERE p.workspace_id=? AND lower(p.contact_email)=lower(?) ORDER BY p.created_at DESC").bind(claims.workspace_id,claims.email).all():await env.DB.prepare("SELECT p.id,p.patient_ref,p.display_name,p.contact_email,p.notes,p.status,p.department_id,p.created_at,p.updated_at FROM patients p JOIN patient_assignments pa ON pa.patient_id=p.id JOIN users staff ON staff.id=pa.staff_user_id WHERE p.workspace_id=? AND pa.staff_user_id=? AND pa.status='active' AND (p.department_id IS NULL OR p.department_id=staff.department_id) ORDER BY p.created_at DESC").bind(claims.workspace_id,claims.sub).all();
  return json({patients:rows.results||[]});
 }
 if(path==="/api/patients"&&method==="POST"){if(!["admin","doctor"].includes(role))return deny();try{const b=await request.json(),patientRef=clean(b.patientRef,40),displayName=clean(b.displayName,100),email=clean(b.contactEmail,254),notes=clean(b.notes,500);if(!patientRef||!displayName)return jsonError("Patient reference and display name are required.");if(email&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return jsonError("Enter a valid contact email.");const id=crypto.randomUUID(),t=now();await env.DB.prepare("INSERT INTO patients(id,user_id,workspace_id,patient_ref,display_name,contact_email,notes,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'active',?,?)").bind(id,claims.sub,claims.workspace_id,patientRef,displayName,email||null,notes,t,t).run();await audit(env,claims.sub,"patient.created",id,{patientRef});return json({patient:{id,patient_ref:patientRef,display_name:displayName,contact_email:email,notes,status:"active",created_at:t,updated_at:t}},201);}catch(e){if(String(e).includes("UNIQUE"))return jsonError("That patient reference already exists in this workspace.",409);console.error(e);return jsonError("Unable to create patient.",500);}}
 const patientDepartmentMatch=path.match(/^\/api\/patients\/([a-z0-9-]+)\/department$/i);
 if(patientDepartmentMatch&&method==="PATCH"){
  if(!isAdmin)return deny();
  const patientId=patientDepartmentMatch[1],b=await request.json(),departmentId=b.departmentId?clean(b.departmentId,60):null;
  const patient=await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=?").bind(patientId,claims.workspace_id).first();
  if(!patient)return jsonError("Patient not found.",404);
  if(departmentId){const department=await env.DB.prepare("SELECT id FROM departments WHERE id=? AND workspace_id=? AND status='active'").bind(departmentId,claims.workspace_id).first();if(!department)return jsonError("Active department not found in this workspace.",404);}
  await env.DB.prepare("UPDATE patients SET department_id=?,updated_at=? WHERE id=? AND workspace_id=?").bind(departmentId,now(),patientId,claims.workspace_id).run();
  await audit(env,claims.sub,"patient.department_updated",patientId,{departmentId});
  return json({message:departmentId?"Patient department assigned.":"Patient department cleared.",departmentId});
 }
 const assignMatch=path.match(/^\/api\/patients\/([a-z0-9-]+)\/assignments$/i);
 if(assignMatch&&method==="POST"){if(!isAdmin)return deny();const patientId=assignMatch[1];try{const b=await request.json(),staffId=Number(b.staffUserId);if(!Number.isInteger(staffId))return jsonError("Choose a staff account.");const patient=await env.DB.prepare("SELECT id,department_id FROM patients WHERE id=? AND workspace_id=?").bind(patientId,claims.workspace_id).first();const staff=await env.DB.prepare("SELECT id,role,department_id FROM users WHERE id=? AND workspace_id=?").bind(staffId,claims.workspace_id).first();if(!patient)return jsonError("Patient not found.",404);if(!staff||!["doctor","nurse"].includes(staff.role))return jsonError("Only a doctor or nurse in this workspace can be assigned.");if(patient.department_id&&staff.department_id!==patient.department_id)return jsonError("Staff must belong to the patient department before assignment.",403);await env.DB.prepare("INSERT INTO patient_assignments(id,patient_id,staff_user_id,assigned_by,status,created_at) VALUES(?,?,?,?, 'active', ?) ON CONFLICT(patient_id,staff_user_id) DO UPDATE SET status='active',assigned_by=excluded.assigned_by,created_at=excluded.created_at").bind(crypto.randomUUID(),patientId,staffId,claims.sub,now()).run();await audit(env,claims.sub,"patient.assigned",patientId,{staffUserId:staffId,role:staff.role});return json({message:"Patient assigned to "+staff.role+"."});}catch(e){console.error(e);return jsonError("Unable to assign patient.");}}
 if(assignMatch&&method==="GET"){if(!isAdmin)return deny();const rows=await env.DB.prepare("SELECT pa.id,pa.staff_user_id,u.name,u.email,u.role,pa.status,pa.created_at FROM patient_assignments pa JOIN users u ON u.id=pa.staff_user_id WHERE pa.patient_id=? ORDER BY pa.created_at DESC").bind(assignMatch[1]).all();return json({assignments:rows.results||[]});}
 const patientMatch=path.match(/^\/api\/patients\/([a-f0-9-]+)$/i);if(patientMatch){const id=patientMatch[1],p=role==="admin"?await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=?").bind(id,claims.workspace_id).first():role==="patient"?await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=? AND lower(contact_email)=lower(?)").bind(id,claims.workspace_id,claims.email).first():await env.DB.prepare("SELECT p.id FROM patients p JOIN patient_assignments pa ON pa.patient_id=p.id JOIN users staff ON staff.id=pa.staff_user_id WHERE p.id=? AND p.workspace_id=? AND pa.staff_user_id=? AND pa.status='active' AND (p.department_id IS NULL OR p.department_id=staff.department_id)").bind(id,claims.workspace_id,claims.sub).first();if(!p)return jsonError("Patient not found.",404);if(method==="PATCH"){if(!["admin","doctor"].includes(role))return deny();try{const b=await request.json(),displayName=clean(b.displayName,100),email=clean(b.contactEmail,254),notes=clean(b.notes,500),status=b.status==="archived"?"archived":"active";if(!displayName)return jsonError("Display name is required.");if(email&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return jsonError("Enter a valid contact email.");await env.DB.prepare("UPDATE patients SET display_name=?,contact_email=?,notes=?,status=?,updated_at=? WHERE id=? AND workspace_id=?").bind(displayName,email||null,notes,status,now(),id,claims.workspace_id).run();await audit(env,claims.sub,"patient.updated",id,{status});return json({message:"Patient record updated."});}catch{return jsonError("Unable to update patient.");}}if(method==="DELETE"){if(!isAdmin)return deny();await env.DB.prepare("UPDATE patients SET status='archived',updated_at=? WHERE id=? AND workspace_id=?").bind(now(),id,claims.workspace_id).run();await audit(env,claims.sub,"patient.archived",id);return json({message:"Patient archived."});}}
 if(path==="/api/access-requests"&&method==="GET"){const rows=isAdmin?await env.DB.prepare("SELECT a.id,a.user_id,a.patient_id,p.patient_ref,a.requester,a.resource,a.purpose,a.status,a.requested_at,a.decided_at,g.id AS grant_id,g.expires_at AS grant_expires_at,g.revoked_at AS grant_revoked_at FROM access_requests a LEFT JOIN patients p ON p.id=a.patient_id LEFT JOIN document_access_grants g ON g.access_request_id=a.id WHERE a.workspace_id=? ORDER BY a.requested_at DESC").bind(claims.workspace_id).all():isStaff?await env.DB.prepare("SELECT a.id,a.user_id,a.patient_id,p.patient_ref,a.requester,a.resource,a.purpose,a.status,a.requested_at,a.decided_at,g.id AS grant_id,g.expires_at AS grant_expires_at,g.revoked_at AS grant_revoked_at FROM access_requests a LEFT JOIN patients p ON p.id=a.patient_id LEFT JOIN document_access_grants g ON g.access_request_id=a.id WHERE a.workspace_id=? AND (a.patient_id IS NULL OR EXISTS (SELECT 1 FROM patient_assignments pa JOIN patients p ON p.id=pa.patient_id JOIN users staff ON staff.id=pa.staff_user_id WHERE pa.patient_id=a.patient_id AND pa.staff_user_id=? AND pa.status='active' AND (p.department_id IS NULL OR p.department_id=staff.department_id))) ORDER BY a.requested_at DESC").bind(claims.workspace_id,claims.sub).all():await env.DB.prepare("SELECT a.id,a.user_id,a.patient_id,p.patient_ref,a.requester,a.resource,a.purpose,a.status,a.requested_at,a.decided_at,g.id AS grant_id,g.expires_at AS grant_expires_at,g.revoked_at AS grant_revoked_at FROM access_requests a LEFT JOIN patients p ON p.id=a.patient_id LEFT JOIN document_access_grants g ON g.access_request_id=a.id WHERE a.user_id=? AND a.workspace_id=? ORDER BY a.requested_at DESC").bind(claims.sub,claims.workspace_id).all();return json({requests:rows.results||[]});}
 if(path==="/api/access-requests"&&method==="POST"){try{const b=await request.json(),requester=clean(b.requester,100),resource=clean(b.resource,120),purpose=clean(b.purpose,500),patientId=clean(b.patientId,60);if(!requester||!resource||!purpose)return jsonError("Requester, resource and purpose are required.");if(patientId){const patient=role==="patient"?await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=? AND lower(contact_email)=lower(?)").bind(patientId,claims.workspace_id,claims.email).first():isStaff&&role!=="admin"?await env.DB.prepare("SELECT p.id FROM patients p JOIN patient_assignments pa ON pa.patient_id=p.id JOIN users staff ON staff.id=pa.staff_user_id WHERE p.id=? AND p.workspace_id=? AND pa.staff_user_id=? AND pa.status='active' AND (p.department_id IS NULL OR p.department_id=staff.department_id)").bind(patientId,claims.workspace_id,claims.sub).first():await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=?").bind(patientId,claims.workspace_id).first();if(!patient)return jsonError("Patient not found or not assigned to your account.",404);}const id=crypto.randomUUID(),t=now();await env.DB.prepare("INSERT INTO access_requests(id,user_id,workspace_id,patient_id,requester,resource,purpose,status,requested_at) VALUES(?,?,?,?,?,?,?,'pending',?)").bind(id,claims.sub,claims.workspace_id,patientId||null,requester,resource,purpose,t).run();await audit(env,claims.sub,"access_request.created",id,{requester,resource});return json({request:{id,patient_id:patientId||null,requester,resource,purpose,status:"pending",requested_at:t}},201);}catch(e){console.error(e);return jsonError("Unable to create access request.");}}
 const accessMatch=path.match(/^\/api\/access-requests\/([a-f0-9-]+)$/i);if(accessMatch&&method==="PATCH"){const id=accessMatch[1];try{const b=await request.json(),status=b.status;if(!["approved","rejected","cancelled"].includes(status))return jsonError("Choose approved, rejected or cancelled.");if(status==="cancelled"){const result=await env.DB.prepare("UPDATE access_requests SET status='cancelled',decided_at=? WHERE id=? AND user_id=? AND workspace_id=? AND status='pending'").bind(now(),id,claims.sub,claims.workspace_id).run();if(!result.meta.changes)return jsonError("Your pending access request was not found.",404);}else{if(!["admin","doctor"].includes(role))return deny();const access=await env.DB.prepare("SELECT * FROM access_requests WHERE id=? AND workspace_id=? AND status='pending'").bind(id,claims.workspace_id).first();if(!access)return jsonError("Pending access request not found.",404);if(!isAdmin&&!access.patient_id)return jsonError("A doctor can only approve a request linked to an assigned patient.",403);if(!isAdmin&&!await env.DB.prepare("SELECT 1 AS ok FROM patient_assignments WHERE patient_id=? AND staff_user_id=? AND status='active'").bind(access.patient_id,claims.sub).first())return jsonError("Patient is not assigned to you.",403);if(status==="approved"){if(!access.patient_id)return jsonError("Access requests must be linked to a patient record.",422);const doc=await env.DB.prepare("SELECT id FROM documents WHERE id=? AND patient_id=? AND workspace_id=? AND deleted_at IS NULL").bind(access.resource,access.patient_id,claims.workspace_id).first();if(!doc)return jsonError("The document ID must belong to the patient linked to this request.",422);const expiresAt=new Date(Date.now()+8*60*60*1000).toISOString();await env.DB.prepare("INSERT INTO document_access_grants(id,document_id,grantee_user_id,granted_by,access_request_id,purpose,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(access_request_id) DO NOTHING").bind(crypto.randomUUID(),doc.id,access.user_id,claims.sub,id,access.purpose,now(),expiresAt).run();}const result=await env.DB.prepare("UPDATE access_requests SET status=?,decided_at=? WHERE id=? AND workspace_id=? AND status='pending'").bind(status,now(),id,claims.workspace_id).run();if(!result.meta.changes)return jsonError("Pending access request not found.",404);}await audit(env,claims.sub,"access_request."+status,id);return json({message:"Access request "+status+"."});}catch{return jsonError("Unable to update access request.");}}
 const grantRevokeMatch=path.match(/^\/api\/access-grants\/([a-z0-9-]+)\/revoke$/i);
  if(grantRevokeMatch&&method==="POST"){
    if(!isAdmin)return deny();
    const grantId=grantRevokeMatch[1],t=now();
    const result=await env.DB.prepare("UPDATE document_access_grants SET revoked_at=? WHERE id=? AND revoked_at IS NULL AND document_id IN (SELECT id FROM documents WHERE workspace_id=?)").bind(t,grantId,claims.workspace_id).run();
    if(!result.meta.changes)return jsonError("Active access grant not found in this workspace.",404);
    await audit(env,claims.sub,"document_access_grant.revoked",grantId);
    return json({message:"Document access grant revoked."});
  }
  if(path==="/api/consents"&&method==="GET"){const rows=isAdmin?await env.DB.prepare("SELECT c.id,c.patient_id,p.patient_ref,c.grantee,c.purpose,c.data_scope,CASE WHEN c.status='active' AND c.expires_at IS NOT NULL AND c.expires_at<=? THEN 'expired' ELSE c.status END AS status,c.granted_at,c.expires_at,c.revoked_at FROM consents c LEFT JOIN patients p ON p.id=c.patient_id WHERE c.workspace_id=? ORDER BY c.granted_at DESC").bind(now(),claims.workspace_id).all():role==="patient"?await env.DB.prepare("SELECT c.id,c.patient_id,p.patient_ref,c.grantee,c.purpose,c.data_scope,CASE WHEN c.status='active' AND c.expires_at IS NOT NULL AND c.expires_at<=? THEN 'expired' ELSE c.status END AS status,c.granted_at,c.expires_at,c.revoked_at FROM consents c JOIN patients p ON p.id=c.patient_id WHERE c.workspace_id=? AND lower(p.contact_email)=lower(?) ORDER BY c.granted_at DESC").bind(now(),claims.workspace_id,claims.email).all():await env.DB.prepare("SELECT c.id,c.patient_id,p.patient_ref,c.grantee,c.purpose,c.data_scope,CASE WHEN c.status='active' AND c.expires_at IS NOT NULL AND c.expires_at<=? THEN 'expired' ELSE c.status END AS status,c.granted_at,c.expires_at,c.revoked_at FROM consents c JOIN patients p ON p.id=c.patient_id JOIN patient_assignments pa ON pa.patient_id=p.id WHERE c.workspace_id=? AND pa.staff_user_id=? AND pa.status='active' ORDER BY c.granted_at DESC").bind(now(),claims.workspace_id,claims.sub).all();return json({consents:rows.results||[]});}
 if(path==="/api/consents"&&method==="POST"){if(!isAdmin)return deny();try{const b=await request.json(),grantee=clean(b.grantee,100),purpose=clean(b.purpose,500),scope=clean(b.dataScope,300),patientId=clean(b.patientId,60),expiresAt=clean(b.expiresAt,30);if(!grantee||!purpose||!scope)return jsonError("Recipient, purpose and data scope are required.");if(patientId&&!await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=?").bind(patientId,claims.workspace_id).first())return jsonError("Patient not found in this workspace.",404);if(expiresAt&&Number.isNaN(Date.parse(expiresAt)))return jsonError("Enter a valid expiry date.");if(expiresAt&&Date.parse(expiresAt)<=Date.now())return jsonError("Consent expiry must be in the future.");const id=crypto.randomUUID(),t=now();await env.DB.prepare("INSERT INTO consents(id,user_id,workspace_id,patient_id,grantee,purpose,data_scope,status,granted_at,expires_at) VALUES(?,?,?,?,?,?,?,'active',?,?)").bind(id,claims.sub,claims.workspace_id,patientId||null,grantee,purpose,scope,t,expiresAt||null).run();await audit(env,claims.sub,"consent.granted",id,{grantee,purpose});return json({message:"Consent recorded.",consent:{id,grantee,purpose,data_scope:scope,status:"active",granted_at:t,expires_at:expiresAt||null}},201);}catch(e){console.error(e);return jsonError("Unable to record consent.");}}
 const consentMatch=path.match(/^\/api\/consents\/([a-f0-9-]+)\/revoke$/i);if(consentMatch&&method==="POST"){if(!["admin","patient"].includes(role))return deny();const id=consentMatch[1],t=now();const result=isAdmin?await env.DB.prepare("UPDATE consents SET status='revoked',revoked_at=? WHERE id=? AND workspace_id=? AND status='active'").bind(t,id,claims.workspace_id).run():await env.DB.prepare("UPDATE consents SET status='revoked',revoked_at=? WHERE id=? AND workspace_id=? AND status='active' AND patient_id IN (SELECT id FROM patients WHERE workspace_id=? AND lower(contact_email)=lower(?))").bind(t,id,claims.workspace_id,claims.workspace_id,claims.email).run();if(!result.meta.changes)return jsonError("Active consent not found or not owned by your patient account.",404);await audit(env,claims.sub,"consent.revoked",id);return json({message:"Consent revoked."});}
 if(path==="/api/privacy-requests"&&method==="GET"){const rows=isAdmin?await env.DB.prepare("SELECT r.id,r.user_id,r.patient_id,p.patient_ref,r.request_type,r.description,r.status,r.requested_at,r.updated_at,r.resolution_note FROM privacy_requests r LEFT JOIN patients p ON p.id=r.patient_id WHERE r.workspace_id=? ORDER BY r.requested_at DESC").bind(claims.workspace_id).all():isStaff?await env.DB.prepare("SELECT r.id,r.user_id,r.patient_id,p.patient_ref,r.request_type,r.description,r.status,r.requested_at,r.updated_at,r.resolution_note FROM privacy_requests r LEFT JOIN patients p ON p.id=r.patient_id WHERE r.workspace_id=? AND (r.patient_id IS NULL OR EXISTS (SELECT 1 FROM patient_assignments pa WHERE pa.patient_id=r.patient_id AND pa.staff_user_id=? AND pa.status='active')) ORDER BY r.requested_at DESC").bind(claims.workspace_id,claims.sub).all():await env.DB.prepare("SELECT r.id,r.user_id,r.patient_id,p.patient_ref,r.request_type,r.description,r.status,r.requested_at,r.updated_at,r.resolution_note FROM privacy_requests r LEFT JOIN patients p ON p.id=r.patient_id WHERE r.user_id=? AND r.workspace_id=? ORDER BY r.requested_at DESC").bind(claims.sub,claims.workspace_id).all();return json({requests:rows.results||[]});}
 if(path==="/api/privacy-requests"&&method==="POST"){try{const b=await request.json(),type=clean(b.requestType,30),description=clean(b.description,1000),patientId=clean(b.patientId,60);if(!["access_copy","correction","deletion","portability"].includes(type)||!description)return jsonError("Choose a request type and provide a description.");if(patientId){const patient=role==="patient"?await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=? AND lower(contact_email)=lower(?)").bind(patientId,claims.workspace_id,claims.email).first():isStaff&&role!=="admin"?await env.DB.prepare("SELECT p.id FROM patients p JOIN patient_assignments pa ON pa.patient_id=p.id WHERE p.id=? AND p.workspace_id=? AND pa.staff_user_id=? AND pa.status='active'").bind(patientId,claims.workspace_id,claims.sub).first():await env.DB.prepare("SELECT id FROM patients WHERE id=? AND workspace_id=?").bind(patientId,claims.workspace_id).first();if(!patient)return jsonError("Patient not found or not assigned to your account.",404);}const id=crypto.randomUUID(),t=now();await env.DB.prepare("INSERT INTO privacy_requests(id,user_id,workspace_id,patient_id,request_type,description,status,requested_at,updated_at) VALUES(?,?,?,?,?,?,'pending',?,?)").bind(id,claims.sub,claims.workspace_id,patientId||null,type,description,t,t).run();await audit(env,claims.sub,"privacy_request.created",id,{requestType:type});return json({message:"Privacy request submitted.",request:{id,request_type:type,description,status:"pending",requested_at:t,updated_at:t}},201);}catch(e){console.error(e);return jsonError("Unable to submit privacy request.");}}
 const privacyMatch=path.match(/^\/api\/privacy-requests\/([a-f0-9-]+)$/i);if(privacyMatch&&method==="PATCH"){const id=privacyMatch[1];try{const b=await request.json(),status=clean(b.status,20),note=clean(b.resolutionNote,500);if(!["in_review","completed","rejected","cancelled"].includes(status))return jsonError("Choose a valid status.");if(status==="cancelled"){const result=await env.DB.prepare("UPDATE privacy_requests SET status='cancelled',updated_at=? WHERE id=? AND user_id=? AND workspace_id=? AND status IN ('pending','in_review')").bind(now(),id,claims.sub,claims.workspace_id).run();if(!result.meta.changes)return jsonError("Your open privacy request was not found.",404);}else{if(!isAdmin)return deny();if(status==="completed"){const request=await env.DB.prepare("SELECT request_type FROM privacy_requests WHERE id=? AND workspace_id=? AND status NOT IN ('completed','rejected','cancelled')").bind(id,claims.workspace_id).first();if(!request)return jsonError("Open privacy request not found.",404);const required={access_copy:"access_copy_prepared",correction:"correction_applied",deletion:"deletion_completed",portability:"portability_package_prepared"}[request.request_type];const evidence=await env.DB.prepare("SELECT id FROM privacy_fulfilments WHERE request_id=? AND workspace_id=? AND action=? AND verified=1 LIMIT 1").bind(id,claims.workspace_id,required).first();if(!evidence)return jsonError("A matching verified fulfilment evidence record is required before completion.",422);}const result=await env.DB.prepare("UPDATE privacy_requests SET status=?,resolution_note=?,updated_at=? WHERE id=? AND workspace_id=? AND status NOT IN ('completed','rejected','cancelled')").bind(status,note,now(),id,claims.workspace_id).run();if(!result.meta.changes)return jsonError("Open privacy request not found.",404);}await audit(env,claims.sub,"privacy_request."+status,id,{note});return json({message:"Privacy request updated."});}catch{return jsonError("Unable to update privacy request.");}}
 const privacyExportMatch=path.match(/^\/api\/privacy-requests\/([a-f0-9-]+)\/export$/i);
 if(privacyExportMatch&&method==="GET"){
  const requestId=privacyExportMatch[1],privacy=await env.DB.prepare("SELECT id,user_id,patient_id,request_type,status,requested_at,updated_at,description FROM privacy_requests WHERE id=? AND workspace_id=?").bind(requestId,claims.workspace_id).first();
  if(!privacy||!["access_copy","portability"].includes(privacy.request_type))return jsonError("Export is available only for access-copy or portability requests.",404);
  if(!isAdmin&&Number(privacy.user_id)!==Number(claims.sub))return jsonError("Privacy request not found.",404);
  let patient=null,consents=[],accessRequests=[],documents=[];
  if(privacy.patient_id){
   patient=await env.DB.prepare("SELECT patient_ref,display_name,contact_email,status,created_at,updated_at FROM patients WHERE id=? AND workspace_id=?").bind(privacy.patient_id,claims.workspace_id).first();
   if(!patient)return jsonError("Patient record not found.",404);
   consents=(await env.DB.prepare("SELECT grantee,purpose,data_scope,status,granted_at,expires_at,revoked_at FROM consents WHERE patient_id=? AND workspace_id=? ORDER BY granted_at").bind(privacy.patient_id,claims.workspace_id).all()).results||[];
   accessRequests=(await env.DB.prepare("SELECT requester,resource,purpose,status,requested_at,decided_at FROM access_requests WHERE patient_id=? AND workspace_id=? ORDER BY requested_at").bind(privacy.patient_id,claims.workspace_id).all()).results||[];
   documents=(await env.DB.prepare("SELECT id,name,mime_type,size_bytes,replication_status,aws_status,azure_status,checksum_sha256,created_at FROM documents WHERE patient_id=? AND workspace_id=? AND deleted_at IS NULL ORDER BY created_at").bind(privacy.patient_id,claims.workspace_id).all()).results||[];
  }
  const exportedAt=now();
  await audit(env,claims.sub,"privacy_request.export.generated",requestId,{patientId:privacy.patient_id,documentCount:documents.length});
  return new Response(JSON.stringify({schema:"medishield-privacy-export-v1",exportedAt,request:{id:privacy.id,type:privacy.request_type,status:privacy.status,requestedAt:privacy.requested_at,description:privacy.description},patient,consents,accessRequests,documents,limitations:["Document binary contents are not included; this export contains workspace metadata only.","Use the Cloud Vault's authenticated download workflow for document contents.","This prototype export is not a legally certified data portability package."]},null,2),{status:200,headers:{"content-type":"application/json; charset=utf-8","content-disposition":"attachment; filename=medishield-privacy-export-"+requestId+".json","cache-control":"no-store"}});
 }
 const privacyFulfilmentMatch=path.match(/^\/api\/privacy-requests\/([a-f0-9-]+)\/fulfilment$/i);
 if(privacyFulfilmentMatch&&method==="GET"){
  const requestId=privacyFulfilmentMatch[1],privacy=await env.DB.prepare("SELECT id,user_id FROM privacy_requests WHERE id=? AND workspace_id=?").bind(requestId,claims.workspace_id).first();
  if(!privacy||(!isAdmin&&Number(privacy.user_id)!==Number(claims.sub)))return jsonError("Privacy request not found.",404);
  const rows=await env.DB.prepare("SELECT f.id,f.action,f.evidence_reference,f.note,f.verified,f.created_at,u.name AS actor_name FROM privacy_fulfilments f JOIN users u ON u.id=f.actor_user_id WHERE f.request_id=? AND f.workspace_id=? ORDER BY f.created_at DESC").bind(requestId,claims.workspace_id).all();
  return json({fulfilments:rows.results||[]});
 }
 if(privacyFulfilmentMatch&&method==="POST"){
  if(!isAdmin)return deny();
  try{
   const requestId=privacyFulfilmentMatch[1],b=await request.json(),action=clean(b.action,40),evidenceReference=clean(b.evidenceReference,240),note=clean(b.note,1000),verified=b.verified===true;
   const expected={access_copy:"access_copy_prepared",correction:"correction_applied",deletion:"deletion_completed",portability:"portability_package_prepared"};
   const privacy=await env.DB.prepare("SELECT id,request_type,status FROM privacy_requests WHERE id=? AND workspace_id=?").bind(requestId,claims.workspace_id).first();
   if(!privacy||["completed","rejected","cancelled"].includes(privacy.status))return jsonError("Open privacy request not found.",404);
   if(!["access_copy_prepared","correction_applied","deletion_completed","portability_package_prepared","unable_to_fulfil"].includes(action)||!evidenceReference||!note)return jsonError("Provide a supported fulfilment action, evidence reference and note.");
   if(action!=="unable_to_fulfil"&&expected[privacy.request_type]!==action)return jsonError("Fulfilment action does not match the request type.",422);
   if(verified&&action==="unable_to_fulfil")return jsonError("An unable-to-fulfil outcome cannot be marked verified.",422);
   const id=crypto.randomUUID(),createdAt=now();
   await env.DB.prepare("INSERT INTO privacy_fulfilments(id,request_id,workspace_id,action,evidence_reference,note,verified,actor_user_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)").bind(id,requestId,claims.workspace_id,action,evidenceReference,note,verified?1:0,claims.sub,createdAt).run();
   await env.DB.prepare("INSERT INTO privacy_request_actions(id,request_id,workspace_id,actor_user_id,action_type,note,created_at) VALUES(?,?,?,?,?,?,?)").bind(crypto.randomUUID(),requestId,claims.workspace_id,claims.sub,"evidence_reviewed",action+": "+note+" [Evidence: "+evidenceReference+"]",createdAt).run();
   await audit(env,claims.sub,"privacy_request.fulfilment."+action,requestId,{fulfilmentId:id,verified,evidenceReference});
   return json({message:"Fulfilment evidence recorded.",fulfilment:{id,action,evidence_reference:evidenceReference,note,verified,created_at:createdAt}},201);
  }catch(e){console.error("Privacy fulfilment evidence failed",e);return jsonError("Unable to record fulfilment evidence.",500);}
 }
 const privacyActionsMatch=path.match(/^\/api\/privacy-requests\/([a-f0-9-]+)\/actions$/i);
 if(privacyActionsMatch&&method==="GET"){
  const requestId=privacyActionsMatch[1];
  const privacy=await env.DB.prepare("SELECT id,user_id,patient_id FROM privacy_requests WHERE id=? AND workspace_id=?").bind(requestId,claims.workspace_id).first();
  if(!privacy)return jsonError("Privacy request not found.",404);
  if(!isAdmin&&!isStaff&&Number(privacy.user_id)!==Number(claims.sub))return jsonError("Privacy request not found.",404);
  if(isStaff&&!isAdmin&&privacy.patient_id&&!await env.DB.prepare("SELECT 1 AS ok FROM patient_assignments WHERE patient_id=? AND staff_user_id=? AND status='active'").bind(privacy.patient_id,claims.sub).first())return jsonError("Privacy request not found.",404);
  const rows=await env.DB.prepare("SELECT a.id,a.action_type,a.note,a.created_at,u.name AS actor_name,u.role AS actor_role FROM privacy_request_actions a JOIN users u ON u.id=a.actor_user_id WHERE a.request_id=? AND a.workspace_id=? ORDER BY a.created_at ASC").bind(requestId,claims.workspace_id).all();
  return json({actions:rows.results||[]});
 }
 if(privacyActionsMatch&&method==="POST"){
  if(!isAdmin)return deny();
  try{
   const requestId=privacyActionsMatch[1],b=await request.json(),actionType=clean(b.actionType,40),note=clean(b.note,500);
   if(!["identity_verified","evidence_reviewed","owner_assigned","provider_checked","case_note"].includes(actionType)||!note)return jsonError("Choose a supported action and provide a note.");
   const exists=await env.DB.prepare("SELECT id FROM privacy_requests WHERE id=? AND workspace_id=? AND status NOT IN ('completed','rejected','cancelled')").bind(requestId,claims.workspace_id).first();
   if(!exists)return jsonError("Open privacy request not found.",404);
   const id=crypto.randomUUID(),createdAt=now();
   await env.DB.prepare("INSERT INTO privacy_request_actions(id,request_id,workspace_id,actor_user_id,action_type,note,created_at) VALUES(?,?,?,?,?,?,?)").bind(id,requestId,claims.workspace_id,claims.sub,actionType,note,createdAt).run();
   await audit(env,claims.sub,"privacy_request.action."+actionType,requestId,{actionId:id});
   return json({message:"Case action recorded.",action:{id,action_type:actionType,note,created_at:createdAt}},201);
  }catch(e){console.error("Privacy request action failed",e);return jsonError("Unable to record case action.",500);}
 }
 if(path.startsWith("/api/"))return jsonError("API route not found.",404);
 return null;
}
async function processReplicationQueue(env){
 const t=now(),due=await env.DB.prepare("SELECT j.*,d.object_key,d.mime_type,d.checksum_sha256,d.aws_status,d.azure_status FROM replication_jobs j JOIN documents d ON d.id=j.document_id WHERE j.status='pending' AND j.next_attempt_at<=? AND d.deleted_at IS NULL ORDER BY j.next_attempt_at ASC LIMIT 10").bind(t).all();
 for(const job of due.results||[]){
  const claim=await env.DB.prepare("UPDATE replication_jobs SET status='processing',updated_at=? WHERE id=? AND status='pending'").bind(t,job.id).run();
  if(!claim.meta.changes)continue;
  try{
   if(!job.checksum_sha256)throw Error("Missing SHA-256 baseline");
   const ready=storageReady(env),sourceProvider=job.target_provider==="aws"?"azure":"aws";
   const sourceReady=sourceProvider==="aws"?ready.aws:ready.azure;
   if(!sourceReady)throw Error("Source provider credentials unavailable");
   const source=sourceProvider==="aws"?await awsSign(env,"GET",job.object_key):await azureRequest(env,"GET",job.object_key);
   if(!source.ok)throw Error("Source provider object unavailable");
   const bytes=new Uint8Array(await source.arrayBuffer());
   if(await sha256(bytes)!==job.checksum_sha256)throw Error("Source provider checksum mismatch");
   const targetReady=job.target_provider==="aws"?ready.aws:ready.azure;
   if(!targetReady)throw Error("Target provider credentials unavailable");
   const put=job.target_provider==="aws"?await awsSign(env,"PUT",job.object_key,bytes,job.mime_type):await azureRequest(env,"PUT",job.object_key,bytes,job.mime_type);
   if(!put.ok)throw Error("Target provider upload failed with HTTP "+put.status);
   const read=job.target_provider==="aws"?await awsSign(env,"GET",job.object_key):await azureRequest(env,"GET",job.object_key);
   if(!read.ok||await sha256(new Uint8Array(await read.arrayBuffer()))!==job.checksum_sha256)throw Error("Target provider read-back checksum mismatch");
   const verifiedAt=now(),providerColumn=job.target_provider==="aws"?"aws":"azure";
   await env.DB.prepare("UPDATE documents SET "+providerColumn+"_status='verified',"+providerColumn+"_verified_at=? WHERE id=?").bind(verifiedAt,job.document_id).run();
   const doc=await env.DB.prepare("SELECT aws_status,azure_status FROM documents WHERE id=?").bind(job.document_id).first();
   const replicated=["verified","stored"].includes(doc.aws_status)&&["verified","stored"].includes(doc.azure_status);
   await env.DB.prepare("UPDATE documents SET replication_status=? WHERE id=?").bind(replicated?"replicated":"partial",job.document_id).run();
   await env.DB.prepare("UPDATE replication_jobs SET status='completed',attempts=attempts+1,last_error=NULL,updated_at=?,completed_at=? WHERE id=?").bind(verifiedAt,verifiedAt,job.id).run();
   await env.DB.prepare("INSERT INTO audit_events(user_id,action,document_id,details,created_at) SELECT user_id,'replication.retry.succeeded',id,?,? FROM documents WHERE id=?").bind(JSON.stringify({provider:job.target_provider,attempt:job.attempts+1,checksumSha256:job.checksum_sha256}),verifiedAt,job.document_id).run();
  }catch(error){
   const attempts=job.attempts+1,dead=attempts>=job.max_attempts,next=new Date(Date.now()+Math.min(60,5*Math.pow(2,job.attempts))*60*1000).toISOString(),message=String(error?.message||"Provider retry failed").slice(0,300);
   await env.DB.prepare("UPDATE replication_jobs SET status=?,attempts=?,next_attempt_at=?,last_error=?,updated_at=? WHERE id=?").bind(dead?"dead":"pending",attempts,next,message,now(),job.id).run();
   await env.DB.prepare("UPDATE documents SET replication_status='partial' WHERE id=?").bind(job.document_id).run();
   await env.DB.prepare("INSERT INTO audit_events(user_id,action,document_id,details,created_at) SELECT user_id,'replication.retry.failed',id,?,? FROM documents WHERE id=?").bind(JSON.stringify({provider:job.target_provider,attempt:attempts,dead,lastError:message}),now(),job.document_id).run();
  }
 }
}
export default {async fetch(request,env){const url=new URL(request.url);try{const response=await handleApi(request,env,url);if(response)return response;}catch(e){console.error("Unhandled API error",e);return jsonError("Internal server error.",500);}return env.ASSETS.fetch(request);},async scheduled(controller,env,ctx){ctx.waitUntil(processReplicationQueue(env));}};
