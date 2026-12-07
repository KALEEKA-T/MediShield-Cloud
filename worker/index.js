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
async function signToken(user,secret){
 const head=b64u(enc.encode(JSON.stringify({alg:"HS256",typ:"JWT"})));
 const now=Math.floor(Date.now()/1000),payload=b64u(enc.encode(JSON.stringify({sub:String(user.id),email:user.email,name:user.name,iat:now,exp:now+3600,iss:"medishield-cloud"})));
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
 const region=env.AWS_REGION,bucket=env.AWS_S3_BUCKET,host=bucket+".s3."+region+".amazonaws.com";
 const path="/"+key.split("/").map(encodeURIComponent).join("/");
 const url="https://"+host+path,now=new Date(),stamp=now.toISOString().replace(/[:-]|\.\d{3}/g,""),day=stamp.slice(0,8);
 const payloadHash=await sha256(body||new Uint8Array()),headers={"host":host,"x-amz-content-sha256":payloadHash,"x-amz-date":stamp};
 if(method==="PUT"){headers["content-type"]=contentType;headers["x-amz-server-side-encryption"]="AES256";}
 const names=Object.keys(headers).sort(),canonicalHeaders=names.map(n=>n+":"+headers[n].trim()+"\n").join(""),signed=names.join(";");
 const canonical=[method,path,"",canonicalHeaders,signed,payloadHash].join("\n"),scope=day+"/"+region+"/s3/aws4_request";
 const toSign="AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+await sha256(enc.encode(canonical));
 const kDate=await hmac(await importHmac(enc.encode("AWS4"+env.AWS_SECRET_ACCESS_KEY)),day);
 const kRegion=await hmac(await importHmac(kDate),region),kService=await hmac(await importHmac(kRegion),"s3"),kSigning=await hmac(await importHmac(kService),"aws4_request");
 const signature=hex(await hmac(await importHmac(kSigning),toSign));
 headers.authorization="AWS4-HMAC-SHA256 Credential="+env.AWS_ACCESS_KEY_ID+"/"+scope+", SignedHeaders="+signed+", Signature="+signature;
 return fetch(url,{method,headers,body:method==="PUT"?body:undefined});
}
function azureCanonicalResource(account,container,key){return "/"+account+"/"+container+"/"+key.split("/").map(encodeURIComponent).join("/");}
async function azureRequest(env,method,key,body,contentType="application/octet-stream"){
 const account=env.AZURE_STORAGE_ACCOUNT,container=env.AZURE_STORAGE_CONTAINER,host=account+".blob.core.windows.net";
 const url="https://"+host+"/"+container+"/"+key.split("/").map(encodeURIComponent).join("/");
 const date=new Date().toUTCString(),version="2023-11-03",length=method==="PUT"?String(body.byteLength):"";
 const headers={"x-ms-date":date,"x-ms-version":version};
 if(method==="PUT"){headers["x-ms-blob-type"]="BlockBlob";headers["content-type"]=contentType;headers["content-length"]=length;}
 const canonicalHeaders=Object.keys(headers).filter(k=>k.startsWith("x-ms-")).sort().map(k=>k.toLowerCase()+":"+headers[k].trim()+"\n").join("");
 const stringToSign=[method,"","",length,"",method==="PUT"?contentType:"","","","","","","",canonicalHeaders+azureCanonicalResource(account,container,key)].join("\n");
 const keyBytes=Uint8Array.from(atob(env.AZURE_STORAGE_KEY),c=>c.charCodeAt(0));
 const signature=btoa(String.fromCharCode(...await hmac(await importHmac(keyBytes),stringToSign)));
 headers.authorization="SharedKey "+account+":"+signature;
 return fetch(url,{method,headers,body:method==="PUT"?body:undefined});
}
async function audit(env,userId,action,documentId,details={}){
 await env.DB.prepare("INSERT INTO audit_events(user_id,action,document_id,details,created_at) VALUES(?,?,?,?,?)")
 .bind(userId,action,documentId,JSON.stringify(details),new Date().toISOString()).run();
}
async function handleApi(request,env,url){
 const method=request.method,path=url.pathname;
 if(path==="/api/health"&&method==="GET")return json({ok:true,service:"medishield-api",database:"configured"});
 if(path==="/api/register"&&method==="POST"){
  try{const body=await request.json(),name=String(body.name||"").trim(),email=String(body.email||"").trim().toLowerCase(),password=String(body.password||"");
   if(!name||name.length>80||! /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>254||password.length<10||password.length>128)return jsonError("Provide a name, valid email and password of 10–128 characters.");
   const existing=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();if(existing)return jsonError("An account with this email already exists.",409);
   const {salt,hash}=await passwordHash(password);const result=await env.DB.prepare("INSERT INTO users(name,email,password_hash,password_salt,created_at) VALUES(?,?,?,?,?)").bind(name,email,hash,salt,new Date().toISOString()).run();
   return json({message:"Account created. You can now sign in.",userId:result.meta.last_row_id},201);
  }catch(e){console.error("Registration error",e);return jsonError("Unable to create account.",500);}
 }
 if(path==="/api/login"&&method==="POST"){
  try{const body=await request.json(),email=String(body.email||"").trim().toLowerCase(),password=String(body.password||"");if(!email||!password)return jsonError("Email and password are required.");
   const user=await env.DB.prepare("SELECT id,name,email,password_hash,password_salt FROM users WHERE email=?").bind(email).first();
   if(!user||!(await verifyPassword(password,user.password_salt,user.password_hash)))return jsonError("Invalid email or password.",401);
   return json({message:"Login successful",token:await signToken(user,env.JWT_SECRET),user:{id:user.id,name:user.name,email:user.email}});
  }catch(e){console.error("Login error",e);return jsonError("Unable to sign in.",500);}
 }
 const claims=await authenticate(request,env);
 if(path.startsWith("/api/")&&!claims)return jsonError("Authentication required.",401);
 if(path==="/api/me"&&method==="GET"){const user=await env.DB.prepare("SELECT id,name,email,created_at FROM users WHERE id=?").bind(claims.sub).first();return user?json({user}):jsonError("User not found.",404);}
 if(path==="/api/storage/status"&&method==="GET"){const ready=storageReady(env);return json({providers:{aws:{configured:ready.aws,region:ready.aws?env.AWS_REGION:null,bucketConfigured:!!env.AWS_S3_BUCKET},azure:{configured:ready.azure,accountConfigured:!!env.AZURE_STORAGE_ACCOUNT,containerConfigured:!!env.AZURE_STORAGE_CONTAINER}},replicationMode:"dual-write"});}
 if(path==="/api/files"&&method==="GET"){const rows=await env.DB.prepare("SELECT id,name,mime_type,size_bytes,replication_status,aws_status,azure_status,created_at FROM documents WHERE user_id=? AND deleted_at IS NULL ORDER BY created_at DESC").bind(claims.sub).all();return json({files:rows.results||[]});}
 if(path==="/api/files/upload"&&method==="POST"){
  const ready=storageReady(env);if(!ready.aws||!ready.azure)return jsonError("Both AWS S3 and Azure Blob credentials must be configured before replicated uploads.",503);
  try{const form=await request.formData(),file=form.get("file");if(!file||typeof file.arrayBuffer!=="function")return jsonError("Choose a file to upload.");
   const name=safeName(file.name),mime=file.type||"application/octet-stream",size=file.size;
   if(size<1||size>20*1024*1024)return jsonError("File must be between 1 byte and 20 MB.");
   if(!["application/pdf","image/png","image/jpeg","text/plain"].includes(mime))return jsonError("Only PDF, PNG, JPG and TXT files are supported.");
   const id=crypto.randomUUID(),objectKey=claims.sub+"/"+id+"/"+name,bytes=new Uint8Array(await file.arrayBuffer());
   const [aws,azure]=await Promise.allSettled([awsSign(env,"PUT",objectKey,bytes,mime),azureRequest(env,"PUT",objectKey,bytes,mime)]);
   const awsOk=aws.status==="fulfilled"&&aws.value.ok,azureOk=azure.status==="fulfilled"&&azure.value.ok;
   const status=awsOk&&azureOk?"replicated":awsOk||azureOk?"partial":"failed";
   await env.DB.prepare("INSERT INTO documents(id,user_id,name,object_key,mime_type,size_bytes,replication_status,aws_status,azure_status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
    .bind(id,claims.sub,name,objectKey,mime,size,status,awsOk?"stored":"failed",azureOk?"stored":"failed",new Date().toISOString()).run();
   await audit(env,claims.sub,"upload",id,{name,size,mime,replicationStatus:status});
   if(status==="failed")return jsonError("Upload failed in both cloud providers.",502);
   return json({id,name,size,mime,replicationStatus:status,aws:awsOk?"stored":"failed",azure:azureOk?"stored":"failed"},status==="replicated"?201:207);
  }catch(e){console.error("Upload error",e);return jsonError("Upload could not be completed.",500);}
 }
 const fileMatch=path.match(/^\/api\/files\/([a-f0-9-]+)(?:\/(download))?$/i);
 if(fileMatch){const id=fileMatch[1],doc=await env.DB.prepare("SELECT * FROM documents WHERE id=? AND user_id=? AND deleted_at IS NULL").bind(id,claims.sub).first();if(!doc)return jsonError("Document not found.",404);
  if(method==="GET"&&fileMatch[2]==="download"){
   let response;if(doc.aws_status==="stored"&&storageReady(env).aws)response=await awsSign(env,"GET",doc.object_key);
   if((!response||!response.ok)&&doc.azure_status==="stored"&&storageReady(env).azure)response=await azureRequest(env,"GET",doc.object_key);
   if(!response||!response.ok)return jsonError("Document is unavailable in configured storage providers.",502);
   await audit(env,claims.sub,"download",id,{name:doc.name});
   const headers=new Headers({"content-type":doc.mime_type,"content-disposition":'attachment; filename="'+doc.name.replace(/["\\]/g,"_")+'"',"cache-control":"no-store"});
   return new Response(response.body,{headers});
  }
  if(method==="DELETE"){
   const ready=storageReady(env);let awsOk=doc.aws_status!=="stored",azureOk=doc.azure_status!=="stored";
   if(doc.aws_status==="stored"&&ready.aws){const r=await awsSign(env,"DELETE",doc.object_key);awsOk=r.ok;}
   if(doc.azure_status==="stored"&&ready.azure){const r=await azureRequest(env,"DELETE",doc.object_key);azureOk=r.ok||r.status===404;}
   const status=awsOk&&azureOk?"deleted":"partial";
   await env.DB.prepare("UPDATE documents SET aws_status=?,azure_status=?,replication_status=?,deleted_at=? WHERE id=? AND user_id=?")
    .bind(awsOk?"deleted":"stored",azureOk?"deleted":"stored",status==="deleted"?"deleted":"partial",status==="deleted"?new Date().toISOString():null,id,claims.sub).run();
   await audit(env,claims.sub,"delete",id,{name:doc.name,awsDeleted:awsOk,azureDeleted:azureOk});
   if(status!=="deleted")return json({message:"Deletion partially failed. The document remains listed for retry.",replicationStatus:"partial",awsDeleted:awsOk,azureDeleted:azureOk},207);
   return json({message:"Document deleted from both providers.",replicationStatus:"deleted"});
  }
 }
 if(path==="/api/audit"&&method==="GET"){const rows=await env.DB.prepare("SELECT id,action,document_id,details,created_at FROM audit_events WHERE user_id=? ORDER BY created_at DESC LIMIT 100").bind(claims.sub).all();return json({events:rows.results||[]});}
 if(path.startsWith("/api/"))return jsonError("API route not found.",404);
 return null;
}
export default {async fetch(request,env){const url=new URL(request.url);try{const response=await handleApi(request,env,url);if(response)return response;}catch(e){console.error("Unhandled API error",e);return jsonError("Internal server error.",500);}return env.ASSETS.fetch(request);}};
