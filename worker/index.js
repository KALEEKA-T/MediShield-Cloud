const encoder = new TextEncoder();
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
const unb64u = (value) => Uint8Array.from(atob(value.replace(/-/g,"+").replace(/_/g,"/")), c => c.charCodeAt(0));
async function passwordHash(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name:"PBKDF2", salt, iterations:100000, hash:"SHA-256" }, key, 256);
  return { salt:b64u(salt), hash:b64u(bits) };
}
async function verifyPassword(password, salt, expected) {
  const result = await passwordHash(password, unb64u(salt));
  const a = unb64u(result.hash), b = unb64u(expected);
  if (a.length !== b.length) return false;
  let diff = 0; for (let i=0;i<a.length;i++) diff |= a[i]^b[i];
  return diff === 0;
}
async function signToken(user, secret) {
  const header = b64u(encoder.encode(JSON.stringify({alg:"HS256",typ:"JWT"})));
  const payload = b64u(encoder.encode(JSON.stringify({sub:String(user.id),email:user.email,iat:Math.floor(Date.now()/1000),exp:Math.floor(Date.now()/1000)+3600,iss:"medishield-cloud"})));
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(header+"."+payload));
  return header+"."+payload+"."+b64u(signature);
}
async function authenticate(request, env) {
  const token = request.headers.get("authorization")?.replace(/^Bearer\s+/i,"");
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const key = await crypto.subtle.importKey("raw", encoder.encode(env.JWT_SECRET), {name:"HMAC",hash:"SHA-256"}, false, ["verify"]);
    const valid = await crypto.subtle.verify("HMAC", key, unb64u(parts[2]), encoder.encode(parts[0]+"."+parts[1]));
    if (!valid) return null;
    const claims = JSON.parse(new TextDecoder().decode(unb64u(parts[1])));
    if (claims.iss !== "medishield-cloud" || claims.exp <= Date.now()/1000) return null;
    return claims;
  } catch { return null; }
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/health" && request.method === "GET") return json({ok:true,service:"medishield-api",database:"configured"});
    if (url.pathname === "/api/register" && request.method === "POST") {
      try {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!name || name.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || password.length < 10 || password.length > 128)
          return json({message:"Provide a name, valid email and password of 10–128 characters."},400);
        const existing = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
        if (existing) return json({message:"An account with this email already exists."},409);
        const {salt,hash} = await passwordHash(password);
        const result = await env.DB.prepare("INSERT INTO users (name,email,password_hash,password_salt,created_at) VALUES (?,?,?,?,?)").bind(name,email,hash,salt,new Date().toISOString()).run();
        return json({message:"Account created. You can now sign in.",userId:result.meta.last_row_id},201);
      } catch (error) { console.error("Registration error",error); return json({message:"Unable to create account."},500); }
    }
    if (url.pathname === "/api/login" && request.method === "POST") {
      try {
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!email || !password) return json({message:"Email and password are required."},400);
        const user = await env.DB.prepare("SELECT id,name,email,password_hash,password_salt FROM users WHERE email = ?").bind(email).first();
        if (!user || !(await verifyPassword(password,user.password_salt,user.password_hash))) return json({message:"Invalid email or password."},401);
        const token = await signToken(user,env.JWT_SECRET);
        return json({message:"Login successful",token,user:{id:user.id,name:user.name,email:user.email}});
      } catch (error) { console.error("Login error",error); return json({message:"Unable to sign in."},500); }
    }
    if (url.pathname === "/api/me" && request.method === "GET") {
      const claims = await authenticate(request,env);
      if (!claims) return json({message:"Authentication required."},401);
      const user = await env.DB.prepare("SELECT id,name,email,created_at FROM users WHERE id = ?").bind(claims.sub).first();
      return user ? json({user}) : json({message:"User not found."},404);
    }
    if (url.pathname.startsWith("/api/")) return json({message:"API route not found."},404);
    return env.ASSETS.fetch(request);
  }
};
