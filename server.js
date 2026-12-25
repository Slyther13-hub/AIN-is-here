const express = require('express');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { S3Client, PutObjectCommand, GetObjectCommand, ListObjectsV2Command } = require('@aws-sdk/client-s3');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', 'https://ain-is-here.onrender.com');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  
res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-admin-secret');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }

  next();
});
app.use(express.json({ limit: '2mb' }));
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });

const required = ['B2_KEY_ID','B2_APPLICATION_KEY','B2_BUCKET','B2_ENDPOINT','B2_PUBLIC_BASE_URL'];
for (const key of required) if (!process.env[key]) console.warn(`Missing environment variable: ${key}`);

const s3 = new S3Client({
  region: process.env.B2_REGION || 'us-east-005',
  endpoint: process.env.B2_ENDPOINT,
  credentials: { accessKeyId: process.env.B2_KEY_ID || '', secretAccessKey: process.env.B2_APPLICATION_KEY || '' },
  forcePathStyle: true
});
const bucket = process.env.B2_BUCKET;
const emailKey = email => crypto.createHash('sha256').update(String(email).trim().toLowerCase()).digest('hex');
const userKey = (role,email) => `users/${role}/${emailKey(email)}.json`;
async function readObject(key) {
  const out = await s3.send(new GetObjectCommand({Bucket:bucket,Key:key}));
  return JSON.parse(await out.Body.transformToString());
}
async function writeObject(key,data) {
  await s3.send(new PutObjectCommand({Bucket:bucket,Key:key,Body:JSON.stringify(data),ContentType:'application/json',CacheControl:'no-store'}));
}
async function recordActivity(user, action) {
  const activity = {
    id: crypto.randomUUID(),
    userId: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    action,
    timestamp: new Date().toISOString()
  };

  await writeObject( 
    `admin-activity/${activity.id}.json`,
    activity
  );
}
app.get('/api/admin/activity', async (req,res) => {
  try {
    const secret = process.env.ADMIN_SECRET || '';
    const supplied = req.headers['x-admin-secret'] || '';

    const secretBuffer = Buffer.from(secret);
const suppliedBuffer = Buffer.from(supplied);

if (!secret || !supplied ||
    secretBuffer.length !== suppliedBuffer.length ||
    !crypto.timingSafeEqual(secretBuffer, suppliedBuffer)) {
      return res.status(401).json({
        error:'Administrator access denied.'
      });
    }

    const activities = [];
    let continuationToken;

    do {
      const result = await s3.send(
        new ListObjectsV2Command({
          Bucket:bucket,
          Prefix:'admin-activity/',
          ContinuationToken:continuationToken
        })
      );

      for (const obj of (result.Contents || [])) {
        try {
          activities.push(await readObject(obj.Key));
        } catch(e) {
          console.warn('Unreadable activity record:',obj.Key);
        }
      }

      continuationToken = result.IsTruncated
        ? result.NextContinuationToken
        : undefined;

    } while (continuationToken);

    activities.sort((a,b) =>
      String(b.timestamp).localeCompare(String(a.timestamp))
    );

    res.json({
      totalSignups:activities.filter(a=>a.action==='signup').length,
      totalSignins:activities.filter(a=>a.action==='login').length,
      totalSignouts:activities.filter(a=>a.action==='logout').length,
      activities
    });

  } catch(e) {
    console.error(e);
    res.status(500).json({
      error:'Could not retrieve admin activity.'
    });
  }
});
function publicUser(u) {
  const { passwordHash, ...safe } = u;
  return safe;
}
app.get('/api/health', (_req,res) => res.json({ok:true,service:'AIN Backblaze API',testMode:process.env.AIN_TEST_MODE==='true'}));

app.post('/api/auth/signup', async (req,res) => {
  try {
    const {role,name,email,password,field,phone,experience,description,photo} = req.body || {};
    if (!['worker','customer'].includes(role)) return res.status(400).json({error:'Choose a valid account type.'});
    if (!name || !email || !password || String(password).length < 8 || !field)
      return res.status(400).json({error:'Name, email, field and a password of at least 8 characters are required.'});
    const normalized = String(email).trim().toLowerCase();
    const key = userKey(role,normalized);
    try { await readObject(key); return res.status(409).json({error:`A ${role} account already exists with this email. Please log in.`}); }
    catch (e) { if (e.name !== 'NoSuchKey' && e.$metadata?.httpStatusCode !== 404) throw e; }
    const user = {
      id: `${role}_${emailKey(normalized)}`, role, name:String(name).trim(), email:normalized,
      field:String(field), phone:String(phone||''), experience:String(experience||''),
      description:String(description||''), photo:String(photo||''), subscribed:false,
      passwordHash:await bcrypt.hash(String(password),12),
      createdAt:new Date().toISOString()
    };
    await writeObject(key,user);
    await recordActivity(user,'signup');
    res.status(201).json({user:publicUser(user)});
  } catch(e) { console.error(e); res.status(500).json({error:'Could not save your account to Backblaze. Check the server Backblaze settings.'}); }
});


app.post('/api/auth/login', async (req,res) => {
  try {
    const {role,email,password} = req.body || {};

    if (!['worker','customer'].includes(role) || !email || !password)
      return res.status(400).json({error:'Enter account type, email and password.'});

    if (!process.env.JWT_SECRET)
      throw new Error('JWT_SECRET is not configured.');

    let user;

    try {
      user = await readObject(userKey(role,email));
    } catch(e) {
      if(e.name==='NoSuchKey'||e.$metadata?.httpStatusCode===404)
        return res.status(401).json({error:`No ${role} account found for that email.`});
      throw e;
    }

    if (!await bcrypt.compare(String(password),user.passwordHash))
      return res.status(401).json({error:'Incorrect password.'});

    const token = jwt.sign(
      {sub:user.id, role:user.role},
      process.env.JWT_SECRET,
      {expiresIn:'7d'}
    );
await recordActivity(user,'login');
    res.json({token,user:publicUser(user)});

  } catch(e) {
    console.error(e);
    res.status(500).json({error:'Login could not be completed. Please try again.'});
  }
});


function requireAuth(req,res,next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7)
    : '';

  if (!token) {
    return res.status(401).json({
      error:'Authentication required. Please log in.'
    });
  }

  try {
    req.auth = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({
      error:'Invalid or expired login session. Please log in again.'
    });
  }
}
app.post('/api/auth/logout', requireAuth, async (req,res) => {
  try {
    const {email} = req.body || {};
    if (!email) {
      return res.status(400).json({error:'Email is required.'});
    }

    const user = await readObject(userKey(req.auth.role,email));

    if (user.id !== req.auth.sub) {
      return res.status(403).json({error:'Invalid account.'});
    }

    await recordActivity(user,'logout');

    res.json({message:'Logout recorded successfully.'});
  } catch(e) {
    console.error(e);
    res.status(500).json({error:'Could not record logout.'});
  }
});
app.post('/api/subscription', requireAuth, async (req,res) => {
  try {
    const {role,email,active} = req.body || {};
    if (!['worker','customer'].includes(role) || !email) return res.status(400).json({error:'Invalid account.'});
    const key=userKey(role,email), user=await readObject(key);
    user.subscribed=!!active; user.updatedAt=new Date().toISOString();
    await writeObject(key,user);
    res.json({user:publicUser(user)});
  } catch(e) { console.error(e); res.status(500).json({error:'Could not update subscription in Backblaze.'}); }
});

app.post('/api/upload', requireAuth, upload.single('file'), async (req,res) => {
  try {
    if (!req.file) return res.status(400).json({error:'Select an image to upload.'});
    if (!req.file.mimetype.startsWith('image/')) return res.status(400).json({error:'Only image files are allowed.'});
    const ext = (req.file.originalname.match(/\.(png|jpe?g|webp|gif)$/i)||[])[0] || '.img';
    const key=`uploads/${crypto.randomUUID()}${ext.toLowerCase()}`;
    await s3.send(new PutObjectCommand({Bucket:bucket,Key:key,Body:req.file.buffer,ContentType:req.file.mimetype}));
    res.json({key,url:`${process.env.B2_PUBLIC_BASE_URL.replace(/\/$/,'')}/${key}`});
  } catch(e) { console.error(e); res.status(500).json({error:'Image upload to Backblaze failed.'}); }
});

app.get('/api/workers', requireAuth, async (req,res) => {
  try {
    const field=String(req.query.field||'');
    const listed=await s3.send(new ListObjectsV2Command({Bucket:bucket,Prefix:'users/worker/'}));
    const workers=[];
    for (const obj of (listed.Contents||[])) {
      try { const u=await readObject(obj.Key); if((process.env.AIN_TEST_MODE==='true' || u.subscribed) && u.field===field) workers.push(publicUser(u)); }
      catch(e) { console.warn('Skipping unreadable worker record',obj.Key); }
    }
    res.json({workers});
  } catch(e) { console.error(e); res.status(500).json({error:'Could not retrieve workers from Backblaze.'}); }
});

function chatObjectKey(workerId, customerId) {
  return `chats/${workerId}/${customerId}.json`;
}

// Retrieve a customer's conversation with a worker.
app.get('/api/chats/:workerId/:customerId', requireAuth, async (req,res) => {
  try {
    const {workerId, customerId} = req.params;

    const isWorker = req.auth.role === 'worker' && req.auth.sub === workerId;
    const isCustomer = req.auth.role === 'customer' && req.auth.sub === customerId;

    if (!isWorker && !isCustomer) {
      return res.status(403).json({error:'You cannot access this conversation.'});
    }

    try {
      const chat = await readObject(chatObjectKey(workerId, customerId));
      return res.json({messages:chat.messages || []});
    } catch(e) {
      if (e.name === 'NoSuchKey' || e.$metadata?.httpStatusCode === 404) {
        return res.json({messages:[]});
      }
      throw e;
    }
  } catch(e) {
    console.error(e);
    res.status(500).json({error:'Could not load chat messages.'});
  }
});

// Save a message in the shared Backblaze conversation.
app.post('/api/chats/:workerId/:customerId', requireAuth, async (req,res) => {
  try {
    const {workerId, customerId} = req.params;
    const text = String(req.body?.text || '').trim();

    const isWorker = req.auth.role === 'worker' && req.auth.sub === workerId;
    const isCustomer = req.auth.role === 'customer' && req.auth.sub === customerId;

    if (!isWorker && !isCustomer) {
      return res.status(403).json({error:'You cannot send messages in this conversation.'});
    }

    if (!text || text.length > 1000) {
      return res.status(400).json({error:'Message must contain 1 to 1000 characters.'});
    }

    const key = chatObjectKey(workerId, customerId);
    let chat = {workerId, customerId, messages:[]};

    try {
      chat = await readObject(key);
    } catch(e) {
      if (e.name !== 'NoSuchKey' && e.$metadata?.httpStatusCode !== 404) throw e;
    }

    const sender = req.auth.role;
    const msg = {
      sender,
      receiver: sender === 'worker' ? 'customer' : 'worker',
      text,
      time: new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}),
      createdAt: Date.now()
    };

    chat.messages = chat.messages || [];
    chat.messages.push(msg);
    chat.updatedAt = new Date().toISOString();

    await writeObject(key, chat);

    res.status(201).json({message:msg});
  } catch(e) {
    console.error(e);
    res.status(500).json({error:'Could not save chat message.'});
  }
});

// List conversations belonging to the logged-in worker.
app.get('/api/chats', requireAuth, async (req,res) => {
  try {
    if (req.auth.role !== 'worker') {
      return res.status(403).json({error:'Only workers can view this inbox.'});
    }

    const prefix = `chats/${req.auth.sub}/`;
    const listed = await s3.send(new ListObjectsV2Command({
      Bucket:bucket,
      Prefix:prefix
    }));

    const conversations = [];

    for (const obj of (listed.Contents || [])) {
      try {
        const chat = await readObject(obj.Key);
        conversations.push({
          customerId:chat.customerId,
          messages:chat.messages || [],
          updatedAt:chat.updatedAt || ''
        });
      } catch(e) {
        console.warn('Skipping unreadable chat record', obj.Key);
      }
    }

    conversations.sort((a,b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
    res.json({conversations});
  } catch(e) {
    console.error(e);
    res.status(500).json({error:'Could not retrieve worker messages.'});
  }
});

app.get('/api/workers/:id', requireAuth, async (req,res) => {
  try {
    const listed=await s3.send(new ListObjectsV2Command({Bucket:bucket,Prefix:'users/worker/'}));
    for(const obj of (listed.Contents||[])) {
      const u=await readObject(obj.Key);
      if(u.id===req.params.id && (process.env.AIN_TEST_MODE==='true' || u.subscribed)) return res.json({worker:publicUser(u)});
    }
    res.status(404).json({error:'Worker profile not found.'});
  } catch(e) { console.error(e); res.status(500).json({error:'Could not load worker profile.'}); }
});

// Serve the AIN single-page app from the same Render service.
app.use(express.static(path.join(__dirname,'public')));

const port=process.env.PORT||10000;
app.listen(port,()=>console.log(`AIN API listening on ${port}`));
