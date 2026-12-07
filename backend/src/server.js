require("dotenv").config();
const express=require("express"),mongoose=require("mongoose"),cors=require("cors"),helmet=require("helmet"),rateLimit=require("express-rate-limit");
async function start(){
 if(!process.env.JWT_SECRET||process.env.JWT_SECRET.length<32)throw new Error("JWT_SECRET must be set and contain at least 32 characters");
 if(!process.env.MONGODB_URI)throw new Error("MONGODB_URI is required");
 await mongoose.connect(process.env.MONGODB_URI);
 const app=express();app.disable("x-powered-by");app.use(helmet());
 const origins=(process.env.CLIENT_ORIGIN||"http://localhost:5173").split(",").map(x=>x.trim());
 app.use(cors({origin:origins}));app.use(express.json({limit:"32kb"}));
 app.use("/api/auth",rateLimit({windowMs:900000,limit:20,standardHeaders:true,legacyHeaders:false}));
 app.get("/api/health",(_q,s)=>s.json({status:"ok",service:"medishield-api"}));
 app.use("/api/auth",require("./routes/auth"));app.use("/api/files",require("./routes/files"));app.use("/api/audit",require("./routes/audit"));
 app.use((e,_q,s,_n)=>{if(e instanceof require("multer").MulterError)return s.status(400).json({error:"Upload rejected; check the 20 MB limit"});console.error("API error:",e.message);s.status(500).json({error:"Internal server error"});});
 const server=app.listen(Number(process.env.PORT||5000),()=>console.log("MediShield API listening"));
 const stop=async()=>{server.close();await mongoose.disconnect();process.exit(0)};process.on("SIGTERM",stop);process.on("SIGINT",stop);
}
start().catch(e=>{console.error("Startup failed:",e.message);process.exit(1)});
