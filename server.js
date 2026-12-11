'use strict';

// Orbit API: Node built-ins only. All authorization decisions happen here.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const scrypt = promisify(crypto.scrypt);

const ROOT = __dirname;
const DATA_DIR = process.env.ORBIT_DATA_DIR || path.join(ROOT, 'data');
const DATA_FILE = path.join(DATA_DIR, 'orbit.json');
const PORT = Number(process.env.PORT || 3000);
const SESSION_COOKIE = 'orbit_session';
const SESSION_MS = 7 * 24 * 60 * 60 * 1000;
const PASSWORD_RE = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z\d]).{10,}$/;
const MIME = { '.html':'text/html; charset=utf-8', '.css':'text/css; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.json':'application/json; charset=utf-8', '.svg':'image/svg+xml', '.png':'image/png', '.jpg':'image/jpeg', '.jpeg':'image/jpeg', '.webp':'image/webp' };
let db;
let persistChain = Promise.resolve();
let mongoClient;
let mongoCollection;
const loginAttempts = new Map();
const registerAttempts = new Map();

const id = () => crypto.randomUUID();
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
const token = () => crypto.randomBytes(32).toString('base64url');
const now = () => new Date().toISOString();
function publicUser(user) { return { id:user.id, username:user.username, name:user.name, createdAt:user.createdAt }; }
function readCookie(req, key) {
  const cookies = Object.fromEntries((req.headers.cookie || '').split(';').map(p => p.trim().split(/=(.*)/s).slice(0,2)).filter(p => p.length === 2));
  return cookies[key];
}
function send(res, status, body, headers={}) {
  res.writeHead(status, { 'Content-Type':'application/json; charset=utf-8', 'Cache-Control':'no-store', ...headers });
  res.end(JSON.stringify(body));
}
function fail(status, message) { const err = new Error(message); err.status = status; throw err; }
async function body(req) {
  let raw = '';
  for await (const chunk of req) { raw += chunk; if (raw.length > 6_000_000) fail(413, 'Request body is too large.'); }
  try { return raw ? JSON.parse(raw) : {}; } catch { fail(400, 'Invalid JSON body.'); }
}
async function persist() {
  const snapshot=JSON.stringify(db,null,2);
  const write=async()=>{
    if(mongoCollection){await mongoCollection.replaceOne({_id:'orbit-state'},{_id:'orbit-state',payload:JSON.parse(snapshot)},{upsert:true});return;}
    await fs.promises.mkdir(DATA_DIR,{recursive:true,mode:0o700});const temp=`${DATA_FILE}.${process.pid}.tmp`;await fs.promises.writeFile(temp,snapshot,{mode:0o600});await fs.promises.rename(temp,DATA_FILE);
  };
  const pending=persistChain.then(write);persistChain=pending.catch(()=>{});return pending;
}
async function load() {
  if(process.env.MONGODB_URI){
    const {MongoClient}=require('mongodb');
    mongoClient=new MongoClient(process.env.MONGODB_URI,{serverSelectionTimeoutMS:15000,maxPoolSize:5});
    await mongoClient.connect();
    mongoCollection=mongoClient.db(process.env.MONGODB_DB_NAME||'orbit').collection('appState');
    const stored=await mongoCollection.findOne({_id:'orbit-state'});
    db=stored?.payload||{users:[],workspaces:[],sessions:[]};
    if(!stored)await persist();
  }else{
    await fs.promises.mkdir(DATA_DIR, { recursive:true, mode:0o700 });
    try { db = JSON.parse(await fs.promises.readFile(DATA_FILE, 'utf8')); }
    catch (e) {
      if (e.code !== 'ENOENT') throw e;
      db = { users:[], workspaces:[], sessions:[] };
      await persist();
    }
  }
  db.users ||= []; db.workspaces ||= []; db.sessions ||= [];
  for(const ws of db.workspaces){for(const task of ws.tasks||[]){if(!Array.isArray(task.comments)){task.legacyCommentCount=Number(task.comments)||0;task.comments=[];}}}
  db.sessions = db.sessions.filter(s => s.expiresAt > Date.now());
  await persist();
}
function getWorkspacesFor(userId) { return db.workspaces.filter(w => w.memberIds.includes(userId)); }
function currentSession(req) {
  const raw = readCookie(req, SESSION_COOKIE);
  if (!raw) return null;
  return db.sessions.find(s => s.tokenHash === digest(raw) && s.expiresAt > Date.now()) || null;
}
function currentUser(req) { const session=currentSession(req);return session&&db.users.find(u=>u.id===session.userId)||null; }
function requireUser(req) { const user = currentUser(req); if (!user) fail(401, 'Sign in to continue.'); return user; }
function requireWorkspace(req,user) { const session=currentSession(req), workspaces=getWorkspacesFor(user.id), ws=workspaces.find(w=>w.id===session?.workspaceId)||workspaces[0]; if (!ws) fail(404, 'Create or join a workspace first.'); return ws; }
function isAdmin(ws, userId) { return ws.ownerId === userId || ws.adminIds.includes(userId); }
function requireAdmin(ws, user) { if (!isAdmin(ws, user.id)) fail(403, 'Workspace owner or admin access is required.'); }
function memberFor(ws, userId) {
  const user = db.users.find(u => u.id === userId);
  if (!user || !ws.memberIds.includes(userId)) return null;
  return { ...publicUser(user), role:userId===ws.ownerId?'Owner':ws.adminIds.includes(userId)?'Admin':'Member' };
}
function workspaceView(ws, user) {
  return { id:ws.id, name:ws.name, ownerId:ws.ownerId, adminIds:ws.adminIds, inviteCreatedAt:ws.inviteCreatedAt, background:ws.background, customBg:ws.customBg,
    members:ws.memberIds.map(mid=>memberFor(ws,mid)).filter(Boolean), tasks:ws.tasks,
    currentUser:publicUser(user), currentRole:user.id===ws.ownerId?'Owner':ws.adminIds.includes(user.id)?'Admin':'Member' };
}
function workspaceSummaries(userId) { return getWorkspacesFor(userId).map(w=>({id:w.id,name:w.name,ownerId:w.ownerId,currentRole:userId===w.ownerId?'Owner':w.adminIds.includes(userId)?'Admin':'Member',memberCount:w.memberIds.length})); }
function setSession(res, userId, workspaceId='') {
  const raw = token(), expiresAt = Date.now()+SESSION_MS;
  db.sessions.push({ tokenHash:digest(raw), userId, workspaceId, expiresAt });
  return persist().then(()=>res.setHeader('Set-Cookie', `${SESSION_COOKIE}=${raw}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(SESSION_MS/1000)}${process.env.NODE_ENV==='production'?'; Secure':''}`));
}
function clearSession(req,res) {
  const raw = readCookie(req, SESSION_COOKIE);
  if (raw) db.sessions = db.sessions.filter(s=>s.tokenHash!==digest(raw));
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${process.env.NODE_ENV==='production'?'; Secure':''}`);
}
function checkOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return;
  const host = req.headers.host;
  let parsed;
  try { parsed = new URL(origin); } catch { fail(403, 'Invalid request origin.'); }
  if (parsed.host !== host) fail(403, 'Cross-origin requests are not allowed.');
}
function csvCell(value) { return `"${String(value ?? '').replace(/"/g,'""')}"`; }
function toCsv(ws) {
  const cols=['Task','Description','Category','Created by','Assigned to','Status','Created at','Started at','Started by','Completed at','Completed by','Due date','Priority'];
  const rows=ws.tasks.map(t=>{ const creator=memberFor(ws,t.creatorId), assignee=memberFor(ws,t.owner), starter=memberFor(ws,t.startedBy), completer=memberFor(ws,t.completedBy); return [t.title,t.description,t.category,creator?.name||t.creatorName||'Former member',assignee?.name||t.ownerName||'Unassigned',t.status,t.createdAt,t.startedAt,starter?.name||t.startedByName||'',t.completedAt,completer?.name||t.completedByName||'',t.due,t.priority]; });
  return '\ufeff'+[cols,...rows].map(row=>row.map(csvCell).join(',')).join('\r\n');
}

async function route(req,res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = decodeURIComponent(url.pathname);
  const method = req.method;

  if (pathname.startsWith('/api/')) {
    if (!['GET','HEAD','OPTIONS'].includes(method)) checkOrigin(req);
    if (method === 'OPTIONS') { res.writeHead(204); return res.end(); }

    if (pathname === '/api/auth/register' && method === 'POST') {
      const ip=req.socket.remoteAddress||'unknown', rate=registerAttempts.get(ip)||{count:0,reset:Date.now()+60*60*1000};
      if(rate.reset<Date.now()){rate.count=0;rate.reset=Date.now()+60*60*1000;}
      if(rate.count>=12)fail(429,'Too many accounts were created from this connection. Try again later.');
      rate.count++;registerAttempts.set(ip,rate);
      const data=await body(req), username=String(data.username||'').trim().toLowerCase(), name=String(data.name||'').trim(), password=String(data.password||'');
      if (!/^[a-z0-9_]{3,24}$/.test(username)) fail(400,'Username must be 3–24 characters using letters, numbers or underscores.');
      if (!name || name.length>80) fail(400,'Enter a name under 80 characters.');
      if (password.length>256) fail(400,'Password must be 256 characters or fewer.');
      if (!PASSWORD_RE.test(password)) fail(400,'Password needs 10 characters, uppercase and lowercase letters, a number and a symbol.');
      if (db.users.some(u=>u.username===username)) fail(409,'That username is already taken.');
      let invitedWorkspace=null;
      if (data.invite) {
        invitedWorkspace=db.workspaces.find(w=>w.inviteHash===digest(String(data.invite)) && w.inviteExpiresAt>Date.now());
        if (!invitedWorkspace) fail(400,'This invite is invalid, expired or has been revoked. Ask a workspace admin for a new link.');
        if (invitedWorkspace.memberIds.length>=invitedWorkspace.memberLimit) fail(400,'This workspace is not accepting more members.');
      }
      const salt=crypto.randomBytes(16).toString('hex'), hash=(await scrypt(password,salt,64)).toString('hex');
      if (db.users.some(u=>u.username===username)) fail(409,'That username is already taken.');
      const user={id:id(),username,name,passwordHash:`${salt}:${hash}`,createdAt:now()}; db.users.push(user);
      if (invitedWorkspace) invitedWorkspace.memberIds.push(user.id);
      await setSession(res,user.id,invitedWorkspace?.id||'');if(invitedWorkspace)user.lastWorkspaceId=invitedWorkspace.id;await persist();
      return send(res,201,{ user:publicUser(user), joined:!!invitedWorkspace, workspace:invitedWorkspace?workspaceView(invitedWorkspace,user):null,workspaces:workspaceSummaries(user.id) });
    }
    if (pathname === '/api/auth/login' && method === 'POST') {
      const key=req.socket.remoteAddress||'unknown', attempts=loginAttempts.get(key)||{count:0,reset:Date.now()+15*60*1000};
      if(attempts.reset<Date.now()){attempts.count=0;attempts.reset=Date.now()+15*60*1000;}
      if(attempts.count>=12)fail(429,'Too many sign-in attempts. Try again in 15 minutes.');
      attempts.count++;loginAttempts.set(key,attempts);
      const data=await body(req), username=String(data.username||'').trim().toLowerCase(), password=String(data.password||'');
      if (password.length>256) fail(401,'Username or password is incorrect.');
      const user=db.users.find(u=>u.username===username);
      if (!user) fail(401,'Username or password is incorrect.');
      const [salt,expected]=user.passwordHash.split(':'), actual=await scrypt(password,salt,64);
      if (!crypto.timingSafeEqual(Buffer.from(expected,'hex'),actual)) fail(401,'Username or password is incorrect.');
      loginAttempts.delete(key);
      const ws=getWorkspacesFor(user.id).find(w=>w.id===user.lastWorkspaceId)||getWorkspacesFor(user.id)[0]||null;
      await setSession(res,user.id,ws?.id||'');
      return send(res,200,{user:publicUser(user),workspace:ws?workspaceView(ws,user):null,workspaces:workspaceSummaries(user.id)});
    }
    if (pathname === '/api/auth/logout' && method === 'POST') { clearSession(req,res); await persist(); return send(res,200,{ok:true}); }
    if (pathname === '/api/auth/me' && method === 'GET') {
      const session=currentSession(req),user=session&&db.users.find(u=>u.id===session.userId); if (!user) return send(res,200,{user:null,workspace:null,workspaces:[]});
      const workspaces=getWorkspacesFor(user.id),ws=workspaces.find(w=>w.id===session.workspaceId)||workspaces[0]||null;
      if(ws&&session.workspaceId!==ws.id){session.workspaceId=ws.id;user.lastWorkspaceId=ws.id;await persist();}
      return send(res,200,{user:publicUser(user),workspace:ws?workspaceView(ws,user):null,workspaces:workspaceSummaries(user.id)});
    }
    const inviteMatch=pathname.match(/^\/api\/invites\/([A-Za-z0-9_-]+)$/);
    if (inviteMatch && method === 'GET') {
      const ws=db.workspaces.find(w=>w.inviteHash===digest(inviteMatch[1])&&w.inviteExpiresAt>Date.now());
      if (!ws) fail(404,'This invite is invalid, expired or has been revoked.');
      return send(res,200,{workspaceName:ws.name,expiresAt:new Date(ws.inviteExpiresAt).toISOString()});
    }
    const acceptInviteMatch=pathname.match(/^\/api\/invites\/([A-Za-z0-9_-]+)\/accept$/);
    if (acceptInviteMatch && method === 'POST') {
      const user=requireUser(req),ws=db.workspaces.find(w=>w.inviteHash===digest(acceptInviteMatch[1])&&w.inviteExpiresAt>Date.now());
      if(!ws)fail(400,'This invite is invalid, expired or has been revoked.');
      if(!ws.memberIds.includes(user.id)){if(ws.memberIds.length>=ws.memberLimit)fail(400,'This workspace is not accepting more members.');ws.memberIds.push(user.id);}
      const session=currentSession(req);session.workspaceId=ws.id;user.lastWorkspaceId=ws.id;await persist();return send(res,200,{workspace:workspaceView(ws,user),workspaces:workspaceSummaries(user.id)});
    }
    if(pathname==='/api/workspaces'&&method==='GET'){
      const user=requireUser(req);return send(res,200,{workspaces:workspaceSummaries(user.id)});
    }
    if(pathname==='/api/workspace/select'&&method==='POST'){
      const user=requireUser(req),data=await body(req),ws=db.workspaces.find(w=>w.id===data.workspaceId&&w.memberIds.includes(user.id));
      if(!ws)fail(404,'You are not a member of that board.');const session=currentSession(req);session.workspaceId=ws.id;user.lastWorkspaceId=ws.id;await persist();return send(res,200,{workspace:workspaceView(ws,user),workspaces:workspaceSummaries(user.id)});
    }
    if (pathname === '/api/workspace' && method === 'POST') {
      const user=requireUser(req);
      const data=await body(req), name=String(data.name||'').trim(); if(!name||name.length>100)fail(400,'Workspace name is required and must be under 100 characters.');
      const ws={id:id(),name,ownerId:user.id,adminIds:[],memberIds:[user.id],memberLimit:100,inviteHash:'',inviteExpiresAt:0,inviteCreatedAt:'',background:'https://images.unsplash.com/photo-1498050108023-c5249f4df085?auto=format&fit=crop&w=2000&q=85',customBg:'',tasks:[]};
      db.workspaces.push(ws);const session=currentSession(req);session.workspaceId=ws.id;user.lastWorkspaceId=ws.id;await persist();return send(res,201,{workspace:workspaceView(ws,user),workspaces:workspaceSummaries(user.id)});
    }
    if (pathname === '/api/workspace' && method === 'GET') {
      const user=requireUser(req), ws=requireWorkspace(req,user); return send(res,200,{workspace:workspaceView(ws,user),workspaces:workspaceSummaries(user.id)});
    }
    if (pathname === '/api/workspace' && method === 'PATCH') {
      const user=requireUser(req), ws=requireWorkspace(req,user), data=await body(req); requireAdmin(ws,user);
      if (data.name !== undefined) { const name=String(data.name).trim(); if(!name||name.length>100)fail(400,'Workspace name is invalid.'); ws.name=name; }
      if (data.background !== undefined) { const b=String(data.background); if(!/^https:\/\//.test(b))fail(400,'Background URL must use HTTPS.'); ws.background=b; }
      if (data.customBg !== undefined) { const b=String(data.customBg); if (b && (!/^data:image\/(png|jpeg|webp);base64,/.test(b)||b.length>5_000_000)) fail(400,'Use a PNG, JPEG or WebP image under 3.75 MB.'); ws.customBg=b; }
      await persist(); return send(res,200,{workspace:workspaceView(ws,user)});
    }
    if (pathname === '/api/workspace/invite' && method === 'POST') {
      const user=requireUser(req),ws=requireWorkspace(req,user);requireAdmin(ws,user);
      const code=token();ws.inviteHash=digest(code);ws.inviteExpiresAt=Date.now()+30*24*60*60*1000;ws.inviteCreatedAt=now();await persist();return send(res,200,{inviteCode:code,expiresAt:new Date(ws.inviteExpiresAt).toISOString()});
    }
    if (pathname === '/api/workspace/invite/rotate' && method === 'POST') {
      const user=requireUser(req),ws=requireWorkspace(req,user);requireAdmin(ws,user);
      const code=token();ws.inviteHash=digest(code);ws.inviteExpiresAt=Date.now()+30*24*60*60*1000;ws.inviteCreatedAt=now();await persist();return send(res,200,{inviteCode:code,expiresAt:new Date(ws.inviteExpiresAt).toISOString()});
    }
    if (pathname === '/api/workspace/invite' && method === 'DELETE') {
      const user=requireUser(req),ws=requireWorkspace(req,user);requireAdmin(ws,user);ws.inviteHash='';ws.inviteExpiresAt=0;ws.inviteCreatedAt='';await persist();return send(res,200,{ok:true});
    }
    if (pathname === '/api/workspace/members' && method === 'PATCH') {
      const user=requireUser(req),ws=requireWorkspace(req,user);requireAdmin(ws,user);const data=await body(req),target=String(data.userId||''),role=data.role;
      if(target===ws.ownerId)fail(400,'The workspace owner role cannot be changed.');
      if(!ws.memberIds.includes(target)||!['Admin','Member'].includes(role))fail(400,'Invalid member or role.');
      ws.adminIds=ws.adminIds.filter(x=>x!==target);if(role==='Admin')ws.adminIds.push(target);await persist();return send(res,200,{workspace:workspaceView(ws,user)});
    }
    if (pathname === '/api/tasks' && method === 'POST') {
      const user=requireUser(req),ws=requireWorkspace(req,user),data=await body(req),title=String(data.title||'').trim();
      if(!title||title.length>200)fail(400,'Task title is required and must be under 200 characters.');
      const owner=String(data.owner||user.id);if(!ws.memberIds.includes(owner))fail(400,'Assignee must be a workspace member.');if(owner!==user.id&&!isAdmin(ws,user.id))fail(403,'Only admins can assign tasks to another person.');
      const status=['todo','doing','done'].includes(data.status)?data.status:'todo', created=now();
      const task={id:id(),title,description:String(data.description||'').slice(0,5000),category:String(data.category||'General').trim().slice(0,60)||'General',status,owner,ownerName:db.users.find(u=>u.id===owner)?.name||'',creatorId:user.id,creatorName:user.name,createdAt:created,startedAt:status==='todo'?'':created,startedBy:status==='todo'?'':user.id,startedByName:status==='todo'?'':user.name,completedAt:status==='done'?created:'',completedBy:status==='done'?user.id:'',completedByName:status==='done'?user.name:'',due:String(data.due||''),priority:['Low','Medium','High'].includes(data.priority)?data.priority:'Medium',comments:[],legacyCommentCount:0};
      ws.tasks.unshift(task);await persist();return send(res,201,{task});
    }
    const commentMatch=pathname.match(/^\/api\/tasks\/([a-f0-9-]+)\/comments(?:\/([a-f0-9-]+))?$/i);
    if(commentMatch&&method==='GET'){
      const user=requireUser(req),ws=requireWorkspace(req,user),task=ws.tasks.find(t=>t.id===commentMatch[1]);if(!task)fail(404,'Task not found.');return send(res,200,{comments:Array.isArray(task.comments)?task.comments:[]});
    }
    if(commentMatch&&method==='POST'&&!commentMatch[2]){
      const user=requireUser(req),ws=requireWorkspace(req,user),task=ws.tasks.find(t=>t.id===commentMatch[1]);if(!task)fail(404,'Task not found.');const data=await body(req),text=String(data.text||'').trim();if(!text||text.length>3000)fail(400,'Comment must be between 1 and 3000 characters.');task.comments=Array.isArray(task.comments)?task.comments:[];const comment={id:id(),authorId:user.id,authorName:user.name,text,createdAt:now()};task.comments.push(comment);await persist();return send(res,201,{comment});
    }
    if(commentMatch&&method==='DELETE'&&commentMatch[2]){
      const user=requireUser(req),ws=requireWorkspace(req,user),task=ws.tasks.find(t=>t.id===commentMatch[1]);if(!task)fail(404,'Task not found.');task.comments=Array.isArray(task.comments)?task.comments:[];const comment=task.comments.find(c=>c.id===commentMatch[2]);if(!comment)fail(404,'Comment not found.');if(comment.authorId!==user.id&&!isAdmin(ws,user.id))fail(403,'Only the comment author or an admin can delete this comment.');task.comments=task.comments.filter(c=>c.id!==comment.id);await persist();return send(res,200,{ok:true});
    }
    const taskMatch=pathname.match(/^\/api\/tasks\/([a-f0-9-]+)$/i);
    if (taskMatch && method === 'PATCH') {
      const user=requireUser(req),ws=requireWorkspace(req,user),task=ws.tasks.find(t=>t.id===taskMatch[1]);if(!task)fail(404,'Task not found.');const data=await body(req);
      const canEdit=isAdmin(ws,user.id)||task.creatorId===user.id||task.owner===user.id;if(!canEdit)fail(403,'Only the task creator, assignee or an admin can edit this task.');
      for(const field of ['title','description','category','due','priority'])if(data[field]!==undefined){
        const value=String(data[field]).trim();
        if(field==='title'&&(!value||value.length>200))fail(400,'Task title is required and must be under 200 characters.');
        if(field==='description'&&value.length>5000)fail(400,'Task description must be under 5000 characters.');
        if(field==='category'&&value.length>60)fail(400,'Task category must be under 60 characters.');
        if(field==='due'&&value&&!/^\d{4}-\d{2}-\d{2}$/.test(value))fail(400,'Due date must use YYYY-MM-DD.');
        if(field==='priority'&&!['Low','Medium','High'].includes(value))fail(400,'Invalid priority.');
        task[field]=value;
      }
      if(data.owner!==undefined){if(!isAdmin(ws,user.id))fail(403,'Only admins can reassign tasks.');if(!ws.memberIds.includes(data.owner))fail(400,'Assignee must be a workspace member.');task.owner=data.owner;task.ownerName=db.users.find(u=>u.id===data.owner)?.name||'';}
      if(data.status!==undefined){if(!['todo','doing','done'].includes(data.status))fail(400,'Invalid task status.');task.status=data.status;if((data.status==='doing'||data.status==='done')&&!task.startedAt){task.startedAt=now();task.startedBy=user.id;task.startedByName=user.name;}if(data.status==='done'&&!task.completedAt){task.completedAt=now();task.completedBy=user.id;task.completedByName=user.name;}if(data.status!=='done'){task.completedAt='';task.completedBy='';task.completedByName='';}}
      await persist();return send(res,200,{task});
    }
    if (taskMatch && method === 'DELETE') {
      const user=requireUser(req),ws=requireWorkspace(req,user),task=ws.tasks.find(t=>t.id===taskMatch[1]);if(!task)fail(404,'Task not found.');if(!isAdmin(ws,user.id)&&task.creatorId!==user.id)fail(403,'Only the task creator or an admin can delete this task.');ws.tasks=ws.tasks.filter(t=>t.id!==task.id);await persist();return send(res,200,{ok:true});
    }
    if (pathname === '/api/export.csv' && method === 'GET') {
      const user=requireUser(req),ws=requireWorkspace(req,user);requireAdmin(ws,user);res.writeHead(200,{'Content-Type':'text/csv; charset=utf-8','Content-Disposition':`attachment; filename="${ws.name.toLowerCase().replace(/[^a-z0-9]+/g,'-')}-tasks.csv"`,'Cache-Control':'no-store'});return res.end(toCsv(ws));
    }
    if (pathname === '/api/account' && method === 'DELETE') {
      const user=requireUser(req);
      for(const ws of [...getWorkspacesFor(user.id)]){
        if(ws.ownerId===user.id){const successor=ws.memberIds.find(mid=>mid!==user.id&&ws.adminIds.includes(mid))||ws.memberIds.find(mid=>mid!==user.id);if(successor){ws.ownerId=successor;ws.adminIds=ws.adminIds.filter(mid=>mid!==successor&&mid!==user.id);}else{db.workspaces=db.workspaces.filter(w=>w.id!==ws.id);continue;}}
        for(const task of ws.tasks){if(task.creatorId===user.id)task.creatorName=user.name;if(task.owner===user.id){task.ownerName=user.name;task.owner=null;}if(task.startedBy===user.id)task.startedByName=user.name;if(task.completedBy===user.id)task.completedByName=user.name;for(const comment of task.comments||[])if(comment.authorId===user.id)comment.authorName=user.name;}
        ws.memberIds=ws.memberIds.filter(x=>x!==user.id);ws.adminIds=ws.adminIds.filter(x=>x!==user.id);
      }
      db.users=db.users.filter(u=>u.id!==user.id);db.sessions=db.sessions.filter(s=>s.userId!==user.id);clearSession(req,res);await persist();return send(res,200,{ok:true});
    }
    return send(res,404,{error:'API route not found.'});
  }

  const requested=pathname==='/'?'index.html':pathname.slice(1), file=path.resolve(ROOT,requested);
  if (!['index.html','app.js','styles.css'].includes(requested) || !file.startsWith(ROOT+path.sep)) return send(res,404,{error:'Not found.'});
  try { const content=await fs.promises.readFile(file);res.writeHead(200,{'Content-Type':MIME[path.extname(file)]||'application/octet-stream','Cache-Control':path.extname(file)==='.html'?'no-cache':'public, max-age=3600'});res.end(content); }
  catch { send(res,404,{error:'Not found.'}); }
}

async function main() {
  await load();
  const server=http.createServer((req,res)=>{
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('X-Frame-Options','DENY');
    res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
    res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: https://images.unsplash.com; connect-src 'self'; base-uri 'self'; frame-ancestors 'none'");
    if(process.env.NODE_ENV==='production')res.setHeader('Strict-Transport-Security','max-age=31536000; includeSubDomains');
    route(req,res).catch(err=>{if(!res.headersSent)send(res,err.status||500,{error:err.status?err.message:'Internal server error.'});else res.destroy();if(!err.status)console.error(err);});
  });
  server.listen(PORT,'0.0.0.0',()=>console.log(`Orbit listening on port ${PORT} (${mongoCollection?'MongoDB':'JSON file'} storage)`));
  const shutdown=()=>{server.close(async()=>{if(mongoClient)await mongoClient.close();process.exit(0);});};
  process.once('SIGTERM',shutdown);process.once('SIGINT',shutdown);
}
main().catch(err=>{console.error(err);process.exit(1);});
