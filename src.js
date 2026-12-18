
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type,Authorization,X-Upload-Id,X-Part-Number,Range",
  "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
  "Access-Control-Expose-Headers": "Content-Disposition,ETag,Accept-Ranges,Content-Length,Content-Range"
};

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { ...cors, "Content-Type": "application/json; charset=utf-8" }
  });

const enc = s => new TextEncoder().encode(String(s));

const hex = b =>
  Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, "0")).join("");

const b64u = b =>
  btoa(String.fromCharCode(...new Uint8Array(b)))
    .replaceAll("=", "")
    .replaceAll("+", "-")
    .replaceAll("/", "_");

const unb64u = s => {
  let v = String(s).replaceAll("-", "+").replaceAll("_", "/");
  v += "=".repeat((4 - v.length % 4) % 4);
  return Uint8Array.from(atob(v), c => c.charCodeAt(0));
};

const id = () => crypto.randomUUID();

async function sha256(data) {
  return hex(await crypto.subtle.digest("SHA-256", data));
}

async function hmac(key, data) {
  return new Uint8Array(
    await crypto.subtle.sign("HMAC", key, enc(data))
  );
}

async function hashPassword(pw, saltHex) {
  const salt = saltHex
    ? Uint8Array.from(
        saltHex.match(/.{1,2}/g),
        x => parseInt(x, 16)
      )
    : crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    enc(pw),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return {
    hash: b64u(bits),
    salt: Array.from(
      salt,
      x => x.toString(16).padStart(2, "0")
    ).join("")
  };
}


// تشفير الرسائل الخاصة أثناء التخزين (AES-GCM).
// مفتاح الخادم لا يُرسل إلى المتصفح أو إلى أي حساب.
async function messageCryptoKey(env) {
  const secret = String(env.MESSAGE_ENCRYPTION_KEY || env.JWT_SECRET || "");
  if (!secret) throw new Error("مفتاح تشفير الرسائل غير مضبوط");
  const raw = await crypto.subtle.digest("SHA-256", enc("WBF-private-messages-v1:" + secret));
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptPrivateMessage(env, value) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await messageCryptoKey(env);
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc(value));
  return "wbfenc:v1:" + b64u(iv) + ":" + b64u(encrypted);
}

async function decryptPrivateMessage(env, value) {
  const stored = String(value || "");
  if (!stored.startsWith("wbfenc:v1:")) return stored; // الرسائل القديمة تظل قابلة للقراءة.
  const parts = stored.split(":");
  if (parts.length !== 4) throw new Error("تعذر فك تشفير رسالة محفوظة");
  const key = await messageCryptoKey(env);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64u(parts[2]) }, key, unb64u(parts[3]));
  return new TextDecoder().decode(plain);
}

async function decryptPrivateRows(env, rows) {
  return Promise.all((rows || []).map(async row => ({
    ...row,
    body: row.recipient_id ? await decryptPrivateMessage(env, row.body) : row.body
  })));
}

async function migrateLegacyPrivateMessages(env) {
  const { results } = await env.DB.prepare(
    "SELECT id,body FROM messages WHERE recipient_id IS NOT NULL AND body NOT LIKE 'wbfenc:v1:%' LIMIT 40"
  ).all();
  for (const row of (results || [])) {
    const encrypted = await encryptPrivateMessage(env, String(row.body || ""));
    await env.DB.prepare(
      "UPDATE messages SET body=? WHERE id=? AND recipient_id IS NOT NULL AND body NOT LIKE 'wbfenc:v1:%'"
    ).bind(encrypted, row.id).run();
  }
}

async function sign(payload, secret) {
  const head = b64u(
    enc(JSON.stringify({ alg: "HS256", typ: "JWT" }))
  );

  const body = b64u(enc(JSON.stringify(payload)));
  const data = head + "." + body;

  const key = await crypto.subtle.importKey(
    "raw",
    enc(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return data + "." + b64u(
    await crypto.subtle.sign("HMAC", key, enc(data))
  );
}

async function verify(token, secret) {
  try {
    const [h, p, s] = token.split(".");
    if (!h || !p || !s) return null;

    const key = await crypto.subtle.importKey(
      "raw",
      enc(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      unb64u(s),
      enc(h + "." + p)
    );

    if (!valid) return null;

    const value = JSON.parse(
      new TextDecoder().decode(unb64u(p))
    );

    if (!value.exp || value.exp < Date.now() / 1000) {
      return null;
    }

    return value;
  } catch {
    return null;
  }
}

async function auth(req, env) {
  const token = (req.headers.get("Authorization") || "")
    .replace(/^Bearer\s+/i, "");
  const who = await verify(token, env.JWT_SECRET || "");
  if (!who) return null;
  if (who.role === "student" && who.sid) {
    const session = await env.DB.prepare(
      "SELECT id FROM login_sessions WHERE id=? AND user_id=? AND expires_at>?"
    ).bind(who.sid, who.sub, Math.floor(Date.now()/1000)).first();
    if (!session) return null;
  }
  return who;
}

async function userHasClass(env, user, classId) {
  if (!user) return false;
  if (user.role === "teacher") return teacherHasClass(env, { role: "teacher", sub: user.id || user.sub }, classId);
  return String(user.class_id) === String(classId);
}

async function teacherHasClass(env, who, classId) {
  if (!who || who.role !== "teacher") return false;
  const row = await env.DB.prepare(
    "SELECT 1 AS ok FROM teacher_classes WHERE teacher_id=? AND class_id=?"
  ).bind(who.sub, String(classId)).first();
  if (row) return true;
  const primary = await env.DB.prepare(
    "SELECT 1 AS ok FROM users WHERE id=? AND class_id=? AND role='teacher'"
  ).bind(who.sub, String(classId)).first();
  return !!primary;
}


// إعدادات Backblaze B2

const PART_SIZE = 8 * 1024 * 1024;
const MAX_FILE = 1024 * 1024 * 1024;

const B2_REGION = "eu-central-003";
const B2_ENDPOINT = "https://s3.eu-central-003.backblazeb2.com";
const B2_BUCKET = "wbf-files";

const b2Ready = env =>
  !!(String(env.B2_KEY_ID || "").trim() &&
     String(env.B2_APPLICATION_KEY || "").trim());


function encPath(value) {
  return String(value)
    .split("/")
    .map(x =>
      encodeURIComponent(x).replace(
        /[!'()*]/g,
        c => "%" + c.charCodeAt(0).toString(16).toUpperCase()
      )
    )
    .join("/");
}

function encQuery(params) {
  return [...params.entries()]
    .map(([k, v]) => [
      encodeURIComponent(k),
      encodeURIComponent(v)
    ])
    .sort((a, b) =>
      a[0] < b[0] ? -1 :
      a[0] > b[0] ? 1 :
      a[1] < b[1] ? -1 :
      a[1] > b[1] ? 1 : 0
    )
    .map(x => x[0] + "=" + x[1])
    .join("&");
}

async function s3(env, method, key, query = new URLSearchParams(), body = null, contentType = "", extraHeaders = {}) {
  const host = new URL(B2_ENDPOINT).host;

  const uri =
    "/" + encPath(B2_BUCKET) + "/" + encPath(key);

  const qs = encQuery(query);

  const url =
    B2_ENDPOINT + uri + (qs ? "?" + qs : "");

  const now = new Date()
    .toISOString()
    .replace(/[:-]|\.\d{3}/g, "");

  const date = now.slice(0, 8);

  const payloadHash = await sha256(
    body === null ? new Uint8Array() : body
  );

  const headers = {
    host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": now
  };

  if (contentType) {
    headers["content-type"] = contentType;
  }
  for (const [name, value] of Object.entries(extraHeaders || {})) {
    if (value) headers[String(name).toLowerCase()] = String(value).trim();
  }

  const names = Object.keys(headers).sort();

  const canonicalHeaders = names
    .map(n => n + ":" + String(headers[n]).trim() + "\n")
    .join("");

  const signedHeaders = names.join(";");

  const canonicalRequest = [
    method,
    uri,
    qs,
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join("\n");

  const scope =
    date + "/" + B2_REGION + "/s3/aws4_request";

  const toSign = [
    "AWS4-HMAC-SHA256",
    now,
    scope,
    await sha256(enc(canonicalRequest))
  ].join("\n");

  const algorithm = {
    name: "HMAC",
    hash: "SHA-256"
  };

  const keyDate = await crypto.subtle.importKey(
    "raw",
    enc("AWS4" + String(env.B2_APPLICATION_KEY || "").trim()),
    algorithm,
    false,
    ["sign"]
  );

  const kDate = await hmac(keyDate, date);

  const keyRegion = await crypto.subtle.importKey(
    "raw",
    kDate,
    algorithm,
    false,
    ["sign"]
  );

  const kRegion = await hmac(keyRegion, B2_REGION);

  const keyService = await crypto.subtle.importKey(
    "raw",
    kRegion,
    algorithm,
    false,
    ["sign"]
  );

  const kService = await hmac(keyService, "s3");

  const keySigning = await crypto.subtle.importKey(
    "raw",
    kService,
    algorithm,
    false,
    ["sign"]
  );

  const kSigning = await hmac(keySigning, "aws4_request");

  const finalKey = await crypto.subtle.importKey(
    "raw",
    kSigning,
    algorithm,
    false,
    ["sign"]
  );

  const signature = hex(
    await crypto.subtle.sign(
      "HMAC",
      finalKey,
      enc(toSign)
    )
  );

  const signed = {
    ...headers,
    authorization:
      "AWS4-HMAC-SHA256 Credential=" +
      String(env.B2_KEY_ID || "").trim() + "/" + scope +
      ", SignedHeaders=" + signedHeaders +
      ", Signature=" + signature
  };

  delete signed.host;

  return fetch(url, {
    method,
    headers: signed,
    body: body === null ? undefined : body
  });
}


function xmlValue(xml, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = xml.match(
    new RegExp("<" + escaped + ">([\\s\\S]*?)</" + escaped + ">")
  );

  return match ? match[1] : "";
}

const xmlEsc = value =>
  String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");

async function needB2(env) {
  if (!b2Ready(env)) {
    throw new Error(
      "إعدادات Backblaze B2 غير مكتملة في Secrets"
    );
  }
}


// المعالج الرئيسي

async function handle(req, env) {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: cors });
  }

  const u = new URL(req.url);
  const p = u.pathname;

  if (!env.DB) {
    return json({ error: "D1 binding DB is not configured" }, 503);
  }

  if (p === "/api/health") {
    return json({
      ok: true,
      service: "WBF API",
      configured: !!env.JWT_SECRET && !!env.ADMIN_PASSWORD,
      database: true,
      features: {
        accounts: true,
        profiles: true,
        teacher_multi_class: true,
        messages: true,
        private_message_encryption: true,
        contacts: true,
        blocks: true,
        exams: true,
        exam_attempt_limit: true,
        results: true,
        files: b2Ready(env),
        announcements: true,
        ai: !!env.AI
      }
    });
  }

  if (!env.JWT_SECRET) {
    return json({
      error: "JWT_SECRET secret is not configured"
    }, 503);
  }


  // تسجيل الدخول

  if (p === "/api/login" && req.method === "POST") {
    const b = await req.json();

    if (b.role === "admin") {
      if (
        !env.ADMIN_PASSWORD ||
        b.password !== env.ADMIN_PASSWORD
      ) {
        return json({
          error: "بيانات الإدارة غير صحيحة"
        }, 401);
      }

      const token = await sign({
        sub: "admin",
        role: "admin",
        exp: Date.now() / 1000 + 86400
      }, env.JWT_SECRET);

      return json({
        token,
        role: "admin",
        name: "WBF Maestro",
        account: {
          role: "admin",
          display_name: "WBF Maestro"
        }
      });
    }

    const user = await env.DB.prepare(
      "SELECT * FROM users WHERE username=? AND enabled=1"
    ).bind(String(b.username || "")).first();

    if (
      !user ||
      !["student", "teacher"].includes(b.role) ||
      user.role !== b.role ||
      (
        b.role === "student" &&
        user.class_id !== String(b.class_id || "")
      )
    ) {
      return json({
        error: "بيانات الدخول غير صحيحة"
      }, 401);
    }

    const stored = String(user.password_hash || "").split(":");

    if (stored.length !== 2) {
      return json({
        error: "بيانات الدخول غير صحيحة"
      }, 401);
    }

    const pass = await hashPassword(
      String(b.password || ""),
      stored[0]
    );

    if (pass.hash !== stored[1]) {
      return json({
        error: "بيانات الدخول غير صحيحة"
      }, 401);
    }

    let teacherClasses = user.role === "teacher"
      ? (await env.DB.prepare(
          "SELECT class_id FROM teacher_classes WHERE teacher_id=? ORDER BY class_id"
        ).bind(user.id).all()).results.map(x => x.class_id)
      : [user.class_id];
    if (user.role === "teacher" && !teacherClasses.length) teacherClasses = [user.class_id];

    let sessionId = null;
    let expiresAt = Math.floor(Date.now()/1000) + (user.role === "student" ? 30*86400 : 86400);
    if (user.role === "student") {
      await env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS login_sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
      ).run();
      await env.DB.prepare(
        "CREATE INDEX IF NOT EXISTS idx_login_sessions_user ON login_sessions(user_id)"
      ).run();
      sessionId = id();
      await env.DB.prepare(
        "INSERT INTO login_sessions(id,user_id,expires_at) VALUES(?,?,?)"
      ).bind(sessionId,user.id,expiresAt).run();
    }
    const token = await sign({
      sub: user.id,
      sid: sessionId,
      role: user.role,
      class_id: user.class_id,
      classes: teacherClasses,
      name: user.display_name,
      subject: user.subject || "",
      exp: expiresAt
    }, env.JWT_SECRET);

    return json({
      token,
      role: user.role,
      name: user.display_name,
      class_id: user.class_id,
      subject: user.subject || "",
      classes: teacherClasses,
      expires_at: expiresAt,
      account: {
        id: user.id,
        username: user.username,
        role: user.role,
        class_id: user.class_id,
        display_name: user.display_name,
        subject: user.subject || ""
      }
    });
  }


  // التحقق من تسجيل الدخول

  const who = await auth(req, env);

  if (!who) {
    return json({ error: "يلزم تسجيل الدخول" }, 401);
  }

  // WBF AI chat — authenticated, role-aware, and rate-limited.
  if (p === "/api/ai/chat" && req.method === "POST") {
    if (!env.AI || typeof env.AI.run !== "function") {
      return json({ error: "خدمة الذكاء الاصطناعي غير مفعّلة على الخادم بعد." }, 503);
    }
    const allowedRoles = ["student", "teacher", "admin"];
    if (!allowedRoles.includes(who.role)) return json({ error: "غير مسموح" }, 403);
    const body = await req.json();
    const incoming = Array.isArray(body.messages) ? body.messages.slice(-14) : [];
    if (!incoming.length || incoming.length > 14) {
      return json({ error: "المحادثة غير صالحة. أرسل رسالتك مرة أخرى." }, 400);
    }
    const messages = [];
    for (const item of incoming) {
      const role = item?.role;
      const content = String(item?.content || "").trim();
      if (!["user", "assistant"].includes(role) || !content || content.length > 5000) {
        return json({ error: "إحدى رسائل المحادثة غير صالحة أو طويلة جدًا." }, 400);
      }
      messages.push({ role, content });
    }
    if (messages[messages.length - 1].role !== "user") {
      return json({ error: "اكتب رسالة جديدة أولًا." }, 400);
    }

    await env.DB.prepare("CREATE TABLE IF NOT EXISTS ai_usage (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at INTEGER NOT NULL)").run();
    const since = Math.floor(Date.now() / 1000) - 3600;
    const used = await env.DB.prepare("SELECT COUNT(*) AS n FROM ai_usage WHERE user_id=? AND created_at>?").bind(who.sub, since).first();
    if (Number(used?.n || 0) >= 20) {
      return json({ error: "وصلت للحد المؤقت للمحادثات. جرّب مرة أخرى بعد قليل." }, 429);
    }
    await env.DB.prepare("INSERT INTO ai_usage(id,user_id,created_at) VALUES(?,?,?)").bind(id(), who.sub, Math.floor(Date.now() / 1000)).run();

    const roleGuide = who.role === "student"
      ? "أنت مساعد WBF التعليمي للطلاب. ساعد الطالب في فهم المنهج، شرح الدروس، حل المسائل خطوة بخطوة، ومراجعة الإجابات. لا تعطِ إجابة واثقة إذا لم تكن متأكدًا. لا تدّعِ أنك تعرف كتابًا أو صفحة بعينها ما لم يرسلها الطالب. اطلب منه إرسال نص السؤال أو صورة واضحة عند الحاجة. شجّعه على الفهم لا الحفظ الأعمى."
      : who.role === "teacher"
      ? "أنت مساعد WBF للمعلمين. ساعد في شرح المناهج، إعداد أمثلة وأسئلة تدريبية وخطط مراجعة، مع الدقة والوضوح. لا تختلق معلومات عن طلاب أو بيانات المنظومة."
      : "أنت مساعد WBF الإداري. ساعد في تنظيم العمل والأفكار وشرح خصائص المنظومة. لا تدّعِ الوصول إلى بيانات أو سجلات غير موجودة في المحادثة.";
    const systemPrompt = roleGuide + " تحدث بالعربية المصرية البسيطة عندما يناسب السياق. كن ودودًا وخفيف الظل دون مبالغة، ونظّم الإجابة بعناوين ونقاط عند الحاجة. اشرح المصطلحات ببساطة، واسأل سؤالًا واحدًا فقط إذا كانت هناك معلومة أساسية ناقصة. إذا كان السؤال دراسيًا، ابدأ من مستوى الطالب وبيّن خطوات الحل. لا تطلب كلمات مرور أو بيانات شخصية. إذا لم تعرف الإجابة فقل ذلك بوضوح.";
    try {
      const model = "@cf/meta/llama-3.1-8b-instruct-fast";
      const input = {
        messages: [{ role: "system", content: systemPrompt }, ...messages],
        max_tokens: 1000,
        temperature: 0.55
      };

      // Streaming is opt-in so older clients keep receiving the original JSON response.
      if (body.stream === true) {
        const stream = await env.AI.run(model, { ...input, stream: true });
        if (!stream || typeof stream.getReader !== "function") {
          throw new Error("خدمة البث المباشر لم تُرجع تدفقًا صالحًا.");
        }
        return new Response(stream, {
          headers: {
            ...cors,
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no"
          }
        });
      }

      const result = await env.AI.run(model, input);
      const answer = String(result?.response || result?.choices?.[0]?.message?.content || "").trim();
      if (!answer) return json({ error: "المساعد لم يُرجع إجابة. جرّب صياغة السؤال مرة أخرى." }, 502);
      return json({ answer });
    } catch (error) {
      console.error("WBF AI inference failed:", error);
      const detail = String(error?.message || "خطأ غير معروف").slice(0, 180);
      return json({ error: "تعذر تشغيل WBF AI: " + detail }, 502);
    }
  }



  if (p === "/api/session" && req.method === "GET") {
    if (who.role !== "student") return json({ error: "غير مسموح" }, 403);
    const user = await env.DB.prepare(
      "SELECT id,username,display_name,role,class_id,subject FROM users WHERE id=? AND enabled=1"
    ).bind(who.sub).first();
    if (!user) return json({ error: "الحساب غير متاح" }, 401);
    return json({ account: user, expires_at: who.exp });
  }

  if (p === "/api/logout" && req.method === "POST") {
    if (who.role === "student" && who.sid) {
      await env.DB.prepare("DELETE FROM login_sessions WHERE id=? AND user_id=?").bind(who.sid,who.sub).run();
    }
    return json({ ok: true });
  }

  const revokeStudentSessions = p.match(/^\/api\/users\/([^/]+)\/sessions$/);
  if (revokeStudentSessions && req.method === "DELETE") {
    if (who.role !== "admin") return json({ error: "غير مسموح" }, 403);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS login_sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    await env.DB.prepare(
      "DELETE FROM login_sessions WHERE user_id=? AND user_id IN (SELECT id FROM users WHERE role='student')"
    ).bind(revokeStudentSessions[1]).run();
    return json({ ok: true });
  }

  // إحصائيات لوحة قيادة الإدارة

  if (p === "/api/admin/stats" && req.method === "GET") {
    if (who.role !== "admin") return json({ error: "غير مسموح" }, 403);
    const students = await env.DB.prepare("SELECT COUNT(*) AS count FROM users WHERE role='student' AND enabled=1").first();
    const scores = await env.DB.prepare("SELECT COUNT(*) AS attempts, SUM(CASE WHEN total>0 AND score*1.0/total>=0.9 THEN 1 ELSE 0 END) AS above90, SUM(CASE WHEN total>0 AND score>=total THEN 1 ELSE 0 END) AS full_marks, AVG(CASE WHEN total>0 THEN score*100.0/total END) AS average_percent FROM results").first();
    const preferred = await env.DB.prepare("SELECT preferred_subject AS subject, COUNT(*) AS count FROM student_profiles WHERE TRIM(COALESCE(preferred_subject,''))<>'' GROUP BY preferred_subject ORDER BY count DESC LIMIT 1").first();
    const active = await env.DB.prepare("SELECT u.id,u.display_name,u.username, (SELECT COUNT(*) FROM messages m WHERE m.sender_id=u.id) + (SELECT COUNT(*) FROM announcement_authors a WHERE a.sender_id=u.id) AS activity FROM users u WHERE u.enabled=1 ORDER BY activity DESC,u.display_name LIMIT 1").first();
    const activeCount = await env.DB.prepare("SELECT COUNT(*) AS count FROM users WHERE role='student' AND enabled=1").first();
    const avg = Number(scores?.average_percent || 0);
    const level = !Number(scores?.attempts) ? "لا توجد نتائج كافية بعد" : avg>=85 ? "ممتاز" : avg>=70 ? "جيد جدًا" : avg>=50 ? "متوسط" : "يحتاج إلى متابعة";
    return json({
      students: Number(students?.count || 0),
      attempts: Number(scores?.attempts || 0),
      above90: Number(scores?.above90 || 0),
      fullMarks: Number(scores?.full_marks || 0),
      averagePercent: Math.round(avg*10)/10,
      academicLevel: level,
      preferredSubject: preferred?.subject || "لا توجد بيانات",
      preferredSubjectCount: Number(preferred?.count || 0),
      mostActive: active ? { name: active.display_name, username: active.username, activity: Number(active.activity || 0) } : null
    });
  }

  // المستخدمون

  if (p === "/api/users" && req.method === "GET") {
    if (who.role !== "admin") {
      return json({ error: "غير مسموح" }, 403);
    }

    const { results } = await env.DB.prepare(
      "SELECT u.id,u.username,u.display_name,u.role,u.class_id,u.subject,u.enabled,u.created_at,p.phone,p.age,p.birthday,p.preferred_subject,p.future_track,p.bio,(SELECT GROUP_CONCAT(tc.class_id, ',') FROM teacher_classes tc WHERE tc.teacher_id=u.id) AS teacher_classes FROM users u LEFT JOIN student_profiles p ON p.user_id=u.id ORDER BY u.class_id,u.role,u.display_name"
    ).all();

    return json({ users: results });
  }

  if (p === "/api/users" && req.method === "POST") {
    if (who.role !== "admin") {
      return json({ error: "غير مسموح" }, 403);
    }

    const b = await req.json();

    if (
      !["11", "12", "13"].includes(String(b.class_id)) ||
      !["student", "teacher"].includes(b.role) ||
      !String(b.username || "").trim() ||
      !String(b.display_name || "").trim() ||
      String(b.password || "").length < 4
    ) {
      return json({
        error: "راجع الحقول؛ كلمة السر 4 أحرف على الأقل"
      }, 400);
    }

    const { hash, salt } = await hashPassword(b.password);

    try {
      const newUserId = id();
      await env.DB.prepare(
        "INSERT INTO users(id,username,display_name,password_hash,role,class_id,subject) VALUES(?,?,?,?,?,?,?)"
      ).bind(
        newUserId,
        String(b.username).trim(),
        String(b.display_name).trim(),
        salt + ":" + hash,
        b.role,
        String(b.class_id),
        String(b.subject || "")
      ).run();

      if (b.role === "teacher") {
        const classes = Array.isArray(b.class_ids)
          ? [...new Set(b.class_ids.map(String).filter(x => ["11","12","13"].includes(x)))]
          : [String(b.class_id)];
        if (!classes.includes(String(b.class_id))) classes.unshift(String(b.class_id));
        for (const cls of classes) {
          await env.DB.prepare(
            "INSERT OR IGNORE INTO teacher_classes(teacher_id,class_id) VALUES(?,?)"
          ).bind(newUserId, cls).run();
        }
      }

      return json({ ok: true, id: newUserId });
    } catch {
      return json({
        error: "اسم المستخدم موجود بالفعل"
      }, 409);
    }
  }

  if (p.startsWith("/api/users/") && req.method === "DELETE") {
    if (who.role !== "admin") {
      return json({ error: "غير مسموح" }, 403);
    }

    await env.DB.prepare(
      "DELETE FROM users WHERE id=?"
    ).bind(p.split("/").pop()).run();

    return json({ ok: true });
  }


  // صور الإعلانات

  const announcementImageRoute = p.match(/^\/api\/announcements\/([^/]+)\/image$/);
  if (announcementImageRoute && req.method === "GET") {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS announcement_images (id TEXT PRIMARY KEY, announcement_id TEXT, object_key TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, owner_id TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    const row = await env.DB.prepare("SELECT ai.object_key,ai.mime,a.class_id FROM announcement_images ai JOIN announcements a ON a.id=ai.announcement_id WHERE a.id=?").bind(announcementImageRoute[1]).first();
    if (!row) return json({ error: "الصورة غير موجودة" }, 404);
    const allowed = row.class_id === "all" || row.class_id === who.class_id || who.role === "admin" || (who.role === "teacher" && await teacherHasClass(env,who,row.class_id));
    if (!allowed) return json({ error: "غير مسموح" }, 403);
    await needB2(env);
    const image = await s3(env,"GET",row.object_key);
    if (!image.ok) return json({ error: "تعذر تحميل صورة الإعلان" }, 502);
    return new Response(image.body,{status:200,headers:{...cors,"Content-Type":row.mime,"Cache-Control":"private, max-age=600"}});
  }

  if (p === "/api/announcements/image" && req.method === "POST") {
    if (who.role !== "admin") return json({error:"نشر الإعلانات المصوّرة والبوسترات متاح لمايسترو فقط"},403);
    await needB2(env);
    const mime = String(req.headers.get("Content-Type") || "").split(";")[0].toLowerCase();
    const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : "";
    if (!ext) return json({error:"الصورة يجب أن تكون JPG أو PNG أو WEBP"},400);
    const body = await req.arrayBuffer();
    if (!body.byteLength || body.byteLength > 5*1024*1024) return json({error:"حجم الصورة يجب ألا يتجاوز 5 ميجابايت"},400);
    const bytes = new Uint8Array(body);
    const valid = mime === "image/jpeg"
      ? bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff
      : mime === "image/png"
        ? bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47
        : bytes.length >= 12 && String.fromCharCode(...bytes.slice(0,4)) === "RIFF" && String.fromCharCode(...bytes.slice(8,12)) === "WEBP";
    if (!valid) return json({error:"محتوى الصورة غير صالح"},400);
    const imageId=id(), objectKey="announcements/"+imageId+"."+ext;
    const stored=await s3(env,"PUT",objectKey,new URLSearchParams(),body,mime);
    if (!stored.ok) {
      const storageDetail = (await stored.text()).slice(0, 250);
      return json({error:"فشل رفع الصورة إلى التخزين (HTTP " + stored.status + "): " + storageDetail},502);
    }
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS announcement_images (id TEXT PRIMARY KEY, announcement_id TEXT, object_key TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, owner_id TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    await env.DB.prepare("INSERT INTO announcement_images(id,announcement_id,object_key,mime,size,owner_id) VALUES(?,NULL,?,?,?,?)").bind(imageId,objectKey,mime,body.byteLength,who.sub).run();
    return json({ok:true,image_id:imageId});
  }

  // الإعلانات

  if (p === "/api/announcements" && req.method === "GET") {
    const requestedClass = String(u.searchParams.get("class_id") || "");
    const cls = who.role === "admin"
      ? (requestedClass || "all")
      : (who.role === "teacher"
          ? (requestedClass || who.class_id)
          : who.class_id);

    if (who.role === "teacher" && cls !== "all" && !(await teacherHasClass(env, who, cls))) {
      return json({ error: "غير مسموح لهذا الفصل" }, 403);
    }

    if (
      who.role !== "admin" &&
      !["student", "teacher"].includes(who.role)
    ) {
      return json({ error: "غير مسموح" }, 403);
    }

    await env.DB.prepare("CREATE TABLE IF NOT EXISTS announcement_images (id TEXT PRIMARY KEY, announcement_id TEXT, object_key TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, owner_id TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    let q;

    if (cls === "all") {
      q = await env.DB.prepare(
        "SELECT a.*,aa.sender_id AS sender_id,u.display_name AS sender_name,u.username AS sender_username,aa.sender_role,ai.id AS image_id FROM announcements a LEFT JOIN (SELECT announcement_id,MAX(sender_id) AS sender_id,MAX(sender_role) AS sender_role FROM announcement_authors GROUP BY announcement_id) aa ON aa.announcement_id=a.id LEFT JOIN users u ON u.id=aa.sender_id LEFT JOIN (SELECT announcement_id,MIN(id) AS id FROM announcement_images GROUP BY announcement_id) ai ON ai.announcement_id=a.id ORDER BY a.created_at DESC LIMIT 100"
      ).all();
    } else {
      q = await env.DB.prepare(
        "SELECT a.*,aa.sender_id AS sender_id,u.display_name AS sender_name,u.username AS sender_username,aa.sender_role,ai.id AS image_id FROM announcements a LEFT JOIN (SELECT announcement_id,MAX(sender_id) AS sender_id,MAX(sender_role) AS sender_role FROM announcement_authors GROUP BY announcement_id) aa ON aa.announcement_id=a.id LEFT JOIN users u ON u.id=aa.sender_id LEFT JOIN (SELECT announcement_id,MIN(id) AS id FROM announcement_images GROUP BY announcement_id) ai ON ai.announcement_id=a.id WHERE a.class_id=? OR a.class_id='all' ORDER BY a.created_at DESC LIMIT 100"
      ).bind(cls).all();
    }

    const visibleAnnouncements = q.results.filter(a => who.role === "admin" || !a.image_id || a.sender_role === "admin");
    return json({ announcements: visibleAnnouncements.map(a => ({...a,image_url:a.image_id ? `/api/announcements/${a.id}/image` : null})) });
  }

  if (p === "/api/announcements" && req.method === "POST") {
    if (who.role === "student") return json({ error: "نشر الإعلانات متاح للمعلمين ومايسترو فقط" }, 403);
    if (!["admin", "teacher"].includes(who.role)) {
      return json({ error: "غير مسموح" }, 403);
    }

    const b = await req.json();
    if (b.image_id && who.role !== "admin") {
      return json({ error: "نشر الإعلانات المصوّرة والبوسترات متاح لمايسترو فقط" }, 403);
    }
    const cls = String(b.class_id || "all");
    const hasText = String(b.title || "").trim() || String(b.body || "").trim();
    if (
      !["11", "12", "13", "all"].includes(cls) ||
      (!hasText && !String(b.image_id || "").trim()) ||
      (who.role === "teacher" && cls !== "all" && !(await teacherHasClass(env, who, cls)))
    ) {
      return json({ error: "أكمل الإعلان واختر نطاقًا مسموحًا" }, 400);
    }

    let pendingImage = null;
    if (b.image_id) {
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS announcement_images (id TEXT PRIMARY KEY, announcement_id TEXT, object_key TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, owner_id TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
      pendingImage = await env.DB.prepare("SELECT id FROM announcement_images WHERE id=? AND owner_id=? AND announcement_id IS NULL").bind(String(b.image_id),who.sub).first();
      if (!pendingImage) return json({error:"صورة الإعلان غير صالحة أو لا تخص حسابك"},403);
    }

    const announcementId = id();
    await env.DB.prepare(
      "INSERT INTO announcements(id,class_id,title,body) VALUES(?,?,?,?)"
    ).bind(
      announcementId,
      cls,
      String(b.title || "").trim(),
      String(b.body || "").trim()
    ).run();

    await env.DB.prepare(
      "INSERT OR REPLACE INTO announcement_authors(announcement_id,sender_id,sender_role) VALUES(?,?,?)"
    ).bind(announcementId, who.sub, who.role).run();

    if (pendingImage) {
      await env.DB.prepare("UPDATE announcement_images SET announcement_id=? WHERE id=? AND owner_id=?").bind(announcementId,pendingImage.id,who.sub).run();
    }

    return json({ ok: true, id: announcementId });
  }

  const announcementId = p.startsWith("/api/announcements/") ? p.slice("/api/announcements/".length) : "";
  if (announcementId && !announcementId.includes("/") && req.method === "DELETE") {
    const idToDelete = decodeURIComponent(announcementId);
    const announcement = await env.DB.prepare(
      "SELECT id FROM announcements WHERE id=?"
    ).bind(idToDelete).first();
    if (!announcement) return json({ error: "الإعلان غير موجود" }, 404);
    if (who.role !== "admin") {
      const ownAnnouncement = await env.DB.prepare(
        "SELECT 1 AS ok FROM announcement_authors WHERE announcement_id=? AND sender_id=? LIMIT 1"
      ).bind(idToDelete, who.sub).first();
      if (!ownAnnouncement) return json({ error: "يمكنك حذف إعلاناتك فقط" }, 403);
    }
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS announcement_images (id TEXT PRIMARY KEY, announcement_id TEXT, object_key TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, owner_id TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    const images = await env.DB.prepare("SELECT object_key FROM announcement_images WHERE announcement_id=?").bind(idToDelete).all();
    if (b2Ready(env)) {
      for (const image of (images.results || [])) {
        try { await s3(env, "DELETE", image.object_key); } catch {}
      }
    }
    await env.DB.prepare("DELETE FROM announcement_images WHERE announcement_id=?").bind(idToDelete).run();
    await env.DB.prepare("DELETE FROM announcement_authors WHERE announcement_id=?").bind(idToDelete).run();
    const result = await env.DB.prepare("DELETE FROM announcements WHERE id=?").bind(idToDelete).run();
    if (!(result.meta?.changes || 0)) return json({ error: "تعذر حذف الإعلان؛ لم يتم العثور على السجل" }, 404);
    return json({ ok: true, changes: result.meta.changes });
  }



  // Educational YouTube video library
  if (p === "/api/videos" && req.method === "POST") {
    if (who.role !== "admin") return json({error:"إضافة الفيديوهات متاحة لمايسترو فقط"},403);
    await needB2(env);
    const form = await req.formData();
    const subject = String(form.get("subject") || "").trim();
    const title = String(form.get("title") || "").trim();
    const description = String(form.get("description") || "").trim();
    const videoUrl = String(form.get("video_url") || "").trim();
    const image = form.get("thumbnail");
    let parsed;
    try { parsed = new URL(videoUrl); } catch { return json({error:"رابط YouTube غير صالح"},400); }
    const host = parsed.hostname.toLowerCase().replace(/^www\./,"");
    if (!["youtube.com","m.youtube.com","youtu.be"].includes(host) || !["/watch","/shorts","/live","/"].some(x=>parsed.pathname===x || parsed.pathname.startsWith(x+"/"))) return json({error:"أدخل رابط فيديو من YouTube"},400);
    if (!subject || !title || !description || !(image instanceof File)) return json({error:"أكمل المادة والعنوان والوصف والصورة المصغرة"},400);
    const mime = String(image.type || "").toLowerCase();
    const ext = mime === "image/jpeg" ? "jpg" : mime === "image/png" ? "png" : mime === "image/webp" ? "webp" : "";
    if (!ext || image.size < 1 || image.size > 5*1024*1024) return json({error:"الصورة يجب أن تكون JPG أو PNG أو WEBP ولا تتجاوز 5 ميجابايت"},400);
    const bytes = new Uint8Array(await image.arrayBuffer());
    const valid = mime === "image/jpeg" ? bytes[0]===0xff && bytes[1]===0xd8 && bytes[2]===0xff : mime === "image/png" ? bytes[0]===0x89 && bytes[1]===0x50 && bytes[2]===0x4e && bytes[3]===0x47 : bytes.length>=12 && String.fromCharCode(...bytes.slice(0,4))==="RIFF" && String.fromCharCode(...bytes.slice(8,12))==="WEBP";
    if (!valid) return json({error:"محتوى الصورة غير صالح"},400);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS videos (id TEXT PRIMARY KEY, subject TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL, video_url TEXT NOT NULL, object_key TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    const videoId=id(), objectKey="videos/"+videoId+"."+ext;
    const stored=await s3(env,"PUT",objectKey,new URLSearchParams(),bytes,mime);
    if (!stored.ok) return json({error:"فشل رفع الصورة المصغرة إلى التخزين"},502);
    await env.DB.prepare("INSERT INTO videos(id,subject,title,description,video_url,object_key,mime,size) VALUES(?,?,?,?,?,?,?,?)").bind(videoId,subject,title,description,videoUrl,objectKey,mime,bytes.byteLength).run();
    return json({ok:true,video_id:videoId});
  }
  if (p === "/api/videos" && req.method === "GET") {
    if (!["admin","teacher","student"].includes(who.role)) return json({error:"غير مسموح"},403);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS videos (id TEXT PRIMARY KEY, subject TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL, video_url TEXT NOT NULL, object_key TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    const {results}=await env.DB.prepare("SELECT id,subject,title,description,video_url,mime,created_at FROM videos ORDER BY created_at DESC").all();
    return json({videos:results.map(v=>({...v,thumbnail_url:"/api/videos/"+v.id+"/thumbnail"}))});
  }
  const videoThumb = p.match(/^\/api\/videos\/([^/]+)\/thumbnail$/);
  if (videoThumb && req.method === "GET") {
    await needB2(env);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS videos (id TEXT PRIMARY KEY, subject TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL, video_url TEXT NOT NULL, object_key TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    const v=await env.DB.prepare("SELECT object_key,mime FROM videos WHERE id=?").bind(videoThumb[1]).first();
    if (!v) return json({error:"الصورة غير موجودة"},404);
    const image=await s3(env,"GET",v.object_key);
    if (!image.ok) return json({error:"تعذر تحميل الصورة المصغرة"},502);
    return new Response(image.body,{status:200,headers:{...cors,"Content-Type":v.mime,"Cache-Control":"private, max-age=600"}});
  }
  const videoDelete = p.match(/^\/api\/videos\/([^/]+)$/);
  if (videoDelete && req.method === "DELETE") {
    if (who.role !== "admin") return json({error:"غير مسموح"},403);
    await needB2(env);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS videos (id TEXT PRIMARY KEY, subject TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL, video_url TEXT NOT NULL, object_key TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    const v=await env.DB.prepare("SELECT * FROM videos WHERE id=?").bind(videoDelete[1]).first();
    if (!v) return json({error:"الفيديو غير موجود"},404);
    const deleted=await s3(env,"DELETE",v.object_key);
    if (!deleted.ok && deleted.status!==404) return json({error:"تعذر حذف الصورة من التخزين"},502);
    await env.DB.prepare("DELETE FROM videos WHERE id=?").bind(v.id).run();
    return json({ok:true});
  }

  // بدء رفع الملف

  if (p === "/api/files/init" && req.method === "POST") {
    if (!["admin", "teacher"].includes(who.role)) {
      return json({ error: "غير مسموح" }, 403);
    }

    await needB2(env);

    const b = await req.json();
    const cls = String(b.class_id || "");
    const size = Number(b.size);
    const targets = Array.isArray(b.target_classes)
      ? [...new Set(b.target_classes.map(String).filter(x => ["11", "12", "13"].includes(x)))]
      : (cls === "all" ? [] : [cls]);

    if (
      !["11", "12", "13", "all"].includes(cls) ||
      (who.role === "teacher" && (cls === "all" || !(await teacherHasClass(env, who, cls)))) ||
      (who.role === "teacher" && who.subject && String(b.subject || "").trim() !== String(who.subject).trim()) ||
      !String(b.subject || "").trim() ||
      !String(b.title || "").trim() ||
      !Number.isSafeInteger(size) ||
      size < 1 ||
      size > MAX_FILE ||
      String(b.mime) !== "application/pdf"
    ) {
      return json({
        error: "بيانات الملف غير صحيحة أو تجاوز 1 جيجابايت"
      }, 400);
    }

    const fileId = id();
    const objectKey = (cls === "all" ? "library" : cls) + "/" + fileId + ".pdf";

    const r = await s3(
      env,
      "POST",
      objectKey,
      new URLSearchParams([["uploads", ""]]),
      null,
      "application/pdf"
    );

    const xml = await r.text();

    if (!r.ok) {
      return json({
        error: "فشل بدء الرفع إلى B2: " + xml.slice(0, 250)
      }, 502);
    }

    const multipartId = xmlValue(xml, "UploadId");

    if (!multipartId) {
      return json({
        error: "لم يرجع B2 رقم عملية الرفع"
      }, 502);
    }

    const uploadId = id();

    await env.DB.prepare(
      "INSERT INTO uploads(id,class_id,subject,category,title,object_key,multipart_id,size,mime) VALUES(?,?,?,?,?,?,?,?,?)"
    ).bind(
      uploadId,
      cls,
      String(b.subject).trim(),
      String(b.category || "أخرى"),
      String(b.title).trim(),
      objectKey,
      multipartId,
      size,
      "application/pdf"
    ).run();

    await env.DB.prepare("CREATE TABLE IF NOT EXISTS upload_authors (upload_id TEXT PRIMARY KEY, uploader_id TEXT NOT NULL, uploader_role TEXT NOT NULL)").run();
    await env.DB.prepare("INSERT OR REPLACE INTO upload_authors(upload_id,uploader_id,uploader_role) VALUES(?,?,?)").bind(uploadId,who.sub,who.role).run();

    if (cls === "all") {
      for (const target of targets) {
        await env.DB.prepare(
          "INSERT OR IGNORE INTO upload_targets(upload_id,class_id) VALUES(?,?)"
        ).bind(uploadId, target).run();
      }
    }

    return json({
      upload_id: uploadId,
      part_size: PART_SIZE
    });
  }


  // رفع جزء من الملف

  if (p === "/api/files/part" && req.method === "PUT") {
    if (!["admin", "teacher"].includes(who.role)) {
      return json({ error: "غير مسموح" }, 403);
    }

    await needB2(env);

    const uploadId =
      req.headers.get("X-Upload-Id") || "";

    const num = Number(
      req.headers.get("X-Part-Number")
    );

    if (
      !Number.isInteger(num) ||
      num < 1 ||
      num > Math.ceil(MAX_FILE / PART_SIZE)
    ) {
      return json({
        error: "رقم الجزء غير صحيح"
      }, 400);
    }

    const up = await env.DB.prepare(
      "SELECT * FROM uploads WHERE id=?"
    ).bind(uploadId).first();

    if (!up) {
      return json({
        error: "عملية الرفع غير موجودة"
      }, 404);
    }
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS upload_authors (upload_id TEXT PRIMARY KEY, uploader_id TEXT NOT NULL, uploader_role TEXT NOT NULL)").run();
    const uploadOwner = await env.DB.prepare("SELECT uploader_id FROM upload_authors WHERE upload_id=?").bind(uploadId).first();
    if ((uploadOwner && uploadOwner.uploader_id !== who.sub) || (!uploadOwner && who.role !== "admin")) {
      return json({ error: "لا يمكنك استكمال عملية رفع لا تخص حسابك" }, 403);
    }
    if (who.role === "teacher" && !(await teacherHasClass(env, who, up.class_id))) {
      return json({ error: "لم تعد تملك صلاحية هذا الفصل" }, 403);
    }

    const body = await req.arrayBuffer();

    const expected = Math.min(
      PART_SIZE,
      up.size - (num - 1) * PART_SIZE
    );

    if (
      !body.byteLength ||
      body.byteLength !== expected
    ) {
      return json({
        error: "حجم الجزء غير صحيح"
      }, 400);
    }

    const r = await s3(
      env,
      "PUT",
      up.object_key,
      new URLSearchParams([
        ["partNumber", String(num)],
        ["uploadId", up.multipart_id]
      ]),
      body,
      "application/octet-stream"
    );

    const txt = await r.text();

    if (!r.ok) {
      return json({
        error: "فشل رفع الجزء إلى B2: " + txt.slice(0, 250)
      }, 502);
    }

    return json({
      ok: true,
      etag: r.headers.get("ETag") || xmlValue(txt, "ETag")
    });
  }


  // إنهاء رفع الملف

  if (p === "/api/files/complete" && req.method === "POST") {
    if (!["admin", "teacher"].includes(who.role)) {
      return json({ error: "غير مسموح" }, 403);
    }

    await needB2(env);

    const b = await req.json();

    const up = await env.DB.prepare(
      "SELECT * FROM uploads WHERE id=?"
    ).bind(String(b.upload_id || "")).first();

    if (!up) {
      return json({
        error: "عملية الرفع غير موجودة"
      }, 404);
    }
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS upload_authors (upload_id TEXT PRIMARY KEY, uploader_id TEXT NOT NULL, uploader_role TEXT NOT NULL)").run();
    const uploadOwner = await env.DB.prepare("SELECT uploader_id FROM upload_authors WHERE upload_id=?").bind(up.id).first();
    if ((uploadOwner && uploadOwner.uploader_id !== who.sub) || (!uploadOwner && who.role !== "admin")) {
      return json({ error: "لا يمكنك اعتماد عملية رفع لا تخص حسابك" }, 403);
    }
    if (who.role === "teacher" && !(await teacherHasClass(env, who, up.class_id))) {
      return json({ error: "لم تعد تملك صلاحية هذا الفصل" }, 403);
    }

    const expected = Math.ceil(up.size / PART_SIZE);
    const parts = Array.isArray(b.parts) ? b.parts : [];

    if (
      parts.length !== expected ||
      parts.some((x, i) =>
        Number(x.part_number) !== i + 1 ||
        !String(x.etag || "").trim()
      )
    ) {
      return json({
        error: "قائمة أجزاء الملف غير مكتملة"
      }, 400);
    }

    const xml =
      "<CompleteMultipartUpload>" +
      parts.map(x =>
        "<Part><PartNumber>" +
        Number(x.part_number) +
        "</PartNumber><ETag>" +
        xmlEsc(x.etag) +
        "</ETag></Part>"
      ).join("") +
      "</CompleteMultipartUpload>";

    const r = await s3(
      env,
      "POST",
      up.object_key,
      new URLSearchParams([["uploadId", up.multipart_id]]),
      enc(xml),
      "application/xml"
    );

    const txt = await r.text();

    if (!r.ok || /<Error[\s>]/i.test(txt)) {
      return json({
        error: "فشل إنهاء الرفع في B2: " + txt.slice(0, 300)
      }, 502);
    }

    await env.DB.prepare(
      "INSERT INTO files(id,class_id,subject,category,title,object_key,size,mime) VALUES(?,?,?,?,?,?,?,?)"
    ).bind(
      up.id,
      up.class_id,
      up.subject,
      up.category,
      up.title,
      up.object_key,
      up.size,
      up.mime
    ).run();

    if (up.class_id === "all") {
      await env.DB.prepare(
        "INSERT INTO file_targets(file_id,class_id) SELECT upload_id,class_id FROM upload_targets WHERE upload_id=?"
      ).bind(up.id).run();
      await env.DB.prepare(
        "DELETE FROM upload_targets WHERE upload_id=?"
      ).bind(up.id).run();
    }

    await env.DB.prepare(
      "DELETE FROM uploads WHERE id=?"
    ).bind(up.id).run();
    await env.DB.prepare("DELETE FROM upload_authors WHERE upload_id=?").bind(up.id).run();

    return json({
      ok: true,
      file_id: up.id
    });
  }


  // قائمة الملفات

  if (p === "/api/files" && req.method === "GET") {
    const cls = String(
      u.searchParams.get("class_id") || who.class_id || ""
    );

    if (
      who.role !== "admin" &&
      cls !== who.class_id &&
      !(who.role === "teacher" && await teacherHasClass(env,who,cls))
    ) {
      return json({ error: "غير مسموح" }, 403);
    }

    if (cls === "all" && who.role === "admin") {
      const { results } = await env.DB.prepare(
        "SELECT files.id,files.class_id,files.subject,files.category,files.title,files.size,files.mime,files.created_at,(SELECT GROUP_CONCAT(class_id, ',') FROM file_targets WHERE file_id=files.id) AS target_classes FROM files ORDER BY files.created_at DESC"
      ).all();
      return json({ files: results });
    }
    if (!["11", "12", "13"].includes(cls)) {
      return json({ error: "حدد الفصل" }, 400);
    }

    const { results } = await env.DB.prepare(
      "SELECT DISTINCT f.id, f.class_id, f.subject, f.category, f.title, f.size, f.mime, f.created_at, (SELECT GROUP_CONCAT(class_id, ',') FROM file_targets WHERE file_id=f.id) AS target_classes FROM files f LEFT JOIN file_targets t ON t.file_id=f.id WHERE f.class_id=? OR (f.class_id='all' AND t.class_id=?) ORDER BY f.created_at DESC"
    ).bind(cls, cls).all();

    return json({ files: results });
  }


  // تعيين ملف مركزي إلى الفصول
  const fileAssign = p.match(/^\/api\/files\/([^/]+)\/assign$/);
  if (fileAssign && req.method === "POST") {
    if (who.role !== "admin") return json({ error: "غير مسموح" }, 403);
    const b = await req.json();
    const targets = Array.isArray(b.target_classes)
      ? [...new Set(b.target_classes.map(String).filter(x => ["11", "12", "13"].includes(x)))]
      : [];
    const f = await env.DB.prepare("SELECT * FROM files WHERE id=?").bind(fileAssign[1]).first();
    if (!f) return json({ error: "الملف غير موجود" }, 404);
    await env.DB.prepare("UPDATE files SET class_id='all' WHERE id=?").bind(f.id).run();
    await env.DB.prepare("DELETE FROM file_targets WHERE file_id=?").bind(f.id).run();
    for (const cls of targets) {
      await env.DB.prepare("INSERT INTO file_targets(file_id,class_id) VALUES(?,?)").bind(f.id, cls).run();
    }
    return json({ ok: true, target_classes: targets });
  }

  // تحميل ملف

  const fileDownload = p.match(
    /^\/api\/files\/([^/]+)\/download$/
  );

  if (fileDownload && req.method === "GET") {
    await needB2(env);

    const f = await env.DB.prepare(
      "SELECT * FROM files WHERE id=?"
    ).bind(fileDownload[1]).first();

    let assigned = false;
    if (f && f.class_id === "all" && who.role !== "admin") {
      const target = await env.DB.prepare(
        "SELECT 1 AS ok FROM file_targets WHERE file_id=? AND class_id=?"
      ).bind(f.id, who.class_id).first();
      assigned = !!target;
    }
    if (
      !f ||
      (who.role !== "admin" && f.class_id !== who.class_id && !assigned &&
        !(who.role === "teacher" && await teacherHasClass(env,who,f.class_id)))
    ) {
      return json({ error: "الملف غير موجود" }, 404);
    }

    const rangeHeader = req.headers.get("Range");
    const r = await s3(env, "GET", f.object_key, new URLSearchParams(), null, "", rangeHeader ? { range: rangeHeader } : {});

    if (!r.ok) {
      return json({
        error: "تعذر تحميل الملف من التخزين"
      }, 502);
    }

    const responseHeaders = {
      ...cors,
      "Content-Type": "application/pdf",
      "Content-Disposition": "inline; filename*=UTF-8''" + encodeURIComponent(f.title + ".pdf"),
      "Cache-Control": "private, max-age=300",
      "Accept-Ranges": "bytes"
    };
    for (const name of ["content-length", "content-range"]) {
      const value = r.headers.get(name);
      if (value) responseHeaders[name] = value;
    }
    return new Response(r.body, {
      status: r.status === 206 ? 206 : 200,
      headers: responseHeaders
    });
  }


  // حذف ملف

  const fileDelete = p.match(
    /^\/api\/files\/([^/]+)$/
  );

  if (fileDelete && req.method === "DELETE") {
    if (who.role !== "admin") {
      return json({ error: "غير مسموح" }, 403);
    }

    await needB2(env);

    const f = await env.DB.prepare(
      "SELECT * FROM files WHERE id=?"
    ).bind(fileDelete[1]).first();

    if (!f) {
      return json({
        error: "الملف غير موجود"
      }, 404);
    }

    const r = await s3(
      env,
      "DELETE",
      f.object_key
    );

    if (!r.ok && r.status !== 404) {
      return json({
        error: "تعذر حذف الملف من التخزين"
      }, 502);
    }

    await env.DB.prepare(
      "DELETE FROM file_targets WHERE file_id=?"
    ).bind(f.id).run();
    await env.DB.prepare(
      "DELETE FROM files WHERE id=?"
    ).bind(f.id).run();

    return json({ ok: true });
  }
  
  
  // تفاصيل الامتحان

  if (
    /^\/api\/exams\/[^/]+$/.test(p) &&
    req.method === "GET"
  ) {
    const examId = p.split("/")[3];

    const ex = await env.DB.prepare(
      "SELECT * FROM exams WHERE id=?"
    ).bind(examId).first();

    if (
      !ex ||
      (
        who.role !== "admin" &&
        ex.class_id !== who.class_id
      )
    ) {
      return json({
        error: "الامتحان غير متاح"
      }, 404);
    }

    let qs = JSON.parse(ex.questions_json);

    if (who.role === "student") {
      qs = qs.map(({ correct, ...q }) => q);
    }

    return json({
      exam: {
        id: ex.id,
        title: ex.title,
        subject: ex.subject,
        questions: qs
      }
    });
  }
  

  // حذف جميع الامتحانات من جميع المستخدمين — صلاحية الإدارة فقط
  if (p === "/api/exams/clear" && req.method === "DELETE") {
    if (who.role !== "admin") {
      return json({ error: "هذه الصلاحية لقائد المنظومة فقط" }, 403);
    }

    const examCount = await env.DB.prepare("SELECT COUNT(*) AS total FROM exams").first();
    const resultCount = await env.DB.prepare("SELECT COUNT(*) AS total FROM results").first();

    // حذف المحاولات أولاً إذا كان جدولها موجوداً في قاعدة البيانات.
    const attemptsTable = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type='table' AND name='exam_attempts'"
    ).first();
    let deletedAttempts = 0;
    if (attemptsTable) {
      const attempts = await env.DB.prepare("DELETE FROM exam_attempts").run();
      deletedAttempts = attempts.meta?.changes ?? 0;
    }

    const resultsDeleted = await env.DB.prepare("DELETE FROM results").run();
    const examsDeleted = await env.DB.prepare("DELETE FROM exams").run();

    return json({
      ok: true,
      deleted_exams: examsDeleted.meta?.changes ?? examCount?.total ?? 0,
      deleted_results: resultsDeleted.meta?.changes ?? resultCount?.total ?? 0,
      deleted_attempts: deletedAttempts,
      scope: "all_users"
    });
  }

  // قائمة الامتحانات

  if (p === "/api/exams" && req.method === "GET") {
    const cls = who.role === "admin"
      ? String(u.searchParams.get("class_id") || "")
      : (who.role === "teacher" && u.searchParams.get("class_id")
          ? String(u.searchParams.get("class_id"))
          : who.class_id);

    if (!["11", "12", "13"].includes(cls)) {
      return json({ error: "حدد الفصل" }, 400);
    }
    if (who.role === "teacher" && !(await teacherHasClass(env, who, cls))) {
      return json({ error: "غير مسموح لهذا الفصل" }, 403);
    }

    const { results } = await env.DB.prepare(
      "SELECT id,class_id,subject,title,teacher_id,created_at FROM exams WHERE class_id=? ORDER BY created_at DESC"
    ).bind(cls).all();

    return json({ exams: results });
  }
  
  
  // إنشاء امتحان

  if (p === "/api/exams" && req.method === "POST") {
    if (who.role !== "teacher") {
      return json({
        error: "إنشاء الامتحان للمدرسين فقط"
      }, 403);
    }

    const b = await req.json();

    if (
      !String(b.title || "").trim() ||
      !Array.isArray(b.questions) ||
      !b.questions.length ||
      b.questions.length > 50
    ) {
      return json({
        error: "امتحان من 1 إلى 50 سؤالًا"
      }, 400);
    }

    const examClass = String(b.class_id || who.class_id);
    if (!(await teacherHasClass(env, who, examClass))) {
      return json({ error: "غير مسموح بإنشاء امتحان لهذا الفصل" }, 403);
    }

    const exam = id();

    await env.DB.prepare(
      "INSERT INTO exams(id,class_id,subject,title,teacher_id,questions_json) VALUES(?,?,?,?,?,?)"
    ).bind(
      exam,
      examClass,
      who.subject || "",
      String(b.title).trim(),
      who.sub,
      JSON.stringify(b.questions)
    ).run();

    return json({
      ok: true,
      id: exam
    });
  }
  
  
  // تسليم الامتحان

  if (
    /^\/api\/exams\/[^/]+\/submit$/.test(p) &&
    req.method === "POST"
  ) {
    if (who.role !== "student") {
      return json({
        error: "الطلاب فقط"
      }, 403);
    }

    const examId = p.split("/")[3];

    const exam = await env.DB.prepare(
      "SELECT * FROM exams WHERE id=? AND class_id=?"
    ).bind(examId, who.class_id).first();

    if (!exam) {
      return json({
        error: "الامتحان غير موجود"
      }, 404);
    }

    const answers = await req.json();
    const qs = JSON.parse(exam.questions_json);

    let score = 0;

    qs.forEach((q, i) => {
      if (Number(answers[i]) === Number(q.correct)) {
        score++;
      }
    });

    const attemptId = id();
    try {
      await env.DB.prepare(
        "INSERT INTO exam_attempts(id,exam_id,student_id,answers_json,score,total) VALUES(?,?,?,?,?,?)"
      ).bind(
        attemptId,
        examId,
        who.sub,
        JSON.stringify(answers),
        score,
        qs.length
      ).run();
    } catch {
      return json({ error: "لقد أديت هذا الامتحان من قبل، ولا يمكن إعادته" }, 409);
    }

    await env.DB.prepare(
      "INSERT INTO results(id,exam_id,student_id,score,total,answers_json) VALUES(?,?,?,?,?,?)"
    ).bind(
      attemptId,
      examId,
      who.sub,
      score,
      qs.length,
      JSON.stringify(answers)
    ).run();

    return json({
      score,
      total: qs.length
    });
  }
  
  
  // النتائج

  if (p === "/api/results" && req.method === "GET") {
    if (who.role === "student") {
      const { results } = await env.DB.prepare(
        "SELECT results.score,results.total,results.created_at,exams.title,exams.subject FROM results JOIN exams ON exams.id=results.exam_id WHERE student_id=? ORDER BY results.created_at DESC"
      ).bind(who.sub).all();

      return json({ results });
    }

    if (who.role === "admin") {
      const cls = String(
        u.searchParams.get("class_id") || ""
      );

      if (!["11", "12", "13"].includes(cls)) {
        return json({ error: "حدد الفصل" }, 400);
      }

      const { results } = await env.DB.prepare(
        "SELECT results.id,results.exam_id,results.student_id,results.score,results.total,results.answers_json,results.created_at,users.display_name,exams.title AS exam_title FROM results JOIN users ON users.id=results.student_id JOIN exams ON exams.id=results.exam_id WHERE exams.class_id=? ORDER BY results.created_at DESC"
      ).bind(cls).all();

      return json({ results });
    }

    if (who.role === "teacher") {
      const { results } = await env.DB.prepare(
        "SELECT results.id,results.exam_id,results.student_id,results.score,results.total,results.answers_json,results.created_at,users.display_name,exams.title AS exam_title FROM results JOIN users ON users.id=results.student_id JOIN exams ON exams.id=results.exam_id WHERE exams.teacher_id=? ORDER BY results.created_at DESC"
      ).bind(who.sub).all();

      return json({ results });
    }

    return json({ error: "غير مسموح" }, 403);
  }


  // الملف الشخصي للطالب

  if (p === "/api/profile" && req.method === "GET") {
    if (who.role !== "student") return json({ error: "غير مسموح" }, 403);
    const profile = await env.DB.prepare(
      "SELECT phone,age,birthday,preferred_subject,future_track,bio,updated_at FROM student_profiles WHERE user_id=?"
    ).bind(who.sub).first();
    return json({ profile: profile || { phone:"",age:"",birthday:"",preferred_subject:"",future_track:"",bio:"" } });
  }

  if (p === "/api/profile" && req.method === "POST") {
    if (who.role !== "student") return json({ error: "غير مسموح" }, 403);
    const b = await req.json();
    await env.DB.prepare(
      "INSERT INTO student_profiles(user_id,phone,age,birthday,preferred_subject,future_track,bio,updated_at) VALUES(?,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET phone=excluded.phone,age=excluded.age,birthday=excluded.birthday,preferred_subject=excluded.preferred_subject,future_track=excluded.future_track,bio=excluded.bio,updated_at=CURRENT_TIMESTAMP"
    ).bind(who.sub,String(b.phone||"").slice(0,30),String(b.age||"").slice(0,10),String(b.birthday||"").slice(0,20),String(b.preferred_subject||"").slice(0,80),String(b.future_track||"").slice(0,80),String(b.bio||"").slice(0,1000)).run();
    return json({ ok:true });
  }

  // البحث عن المستخدمين داخل الفصل

  if (p === "/api/people" && req.method === "GET") {
    if (!["student","teacher"].includes(who.role)) return json({ error:"غير مسموح" },403);
    const term = String(u.searchParams.get("q")||"").trim().slice(0,40);
    const peopleClass = who.role === "teacher" && u.searchParams.get("class_id")
      ? String(u.searchParams.get("class_id"))
      : who.class_id;
    if (who.role === "teacher" && !(await teacherHasClass(env,who,peopleClass))) {
      return json({ error:"غير مسموح لهذا الفصل" },403);
    }
    if (term.length < 2) return json({ users:[] });
    const { results } = await env.DB.prepare(
      "SELECT id,username,role,class_id FROM users WHERE enabled=1 AND id<>? AND (class_id=? OR (role='teacher' AND EXISTS (SELECT 1 FROM teacher_classes tc WHERE tc.teacher_id=users.id AND tc.class_id=?))) AND username LIKE ? ORDER BY username LIMIT 20"
    ).bind(who.sub,peopleClass,peopleClass,"%"+term+"%").all();
    return json({ users:results });
  }

  // جهات الاتصال الخاصة بكل حساب
  if (p === "/api/contacts" || p.startsWith("/api/contacts/")) {
    if (!["student", "teacher"].includes(who.role)) return json({ error:"غير مسموح" },403);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS contacts (owner_id TEXT NOT NULL, contact_id TEXT NOT NULL, display_name TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(owner_id,contact_id))").run();
    if (p === "/api/contacts" && req.method === "GET") {
      const cls = u.searchParams.get("class_id");
      if (who.role === "teacher" && cls && !(await teacherHasClass(env,who,String(cls)))) return json({error:"غير مسموح لهذا الفصل"},403);
      const {results}=await env.DB.prepare(
        "SELECT c.contact_id AS id,u.username,u.display_name AS account_name,c.display_name AS contact_name,u.role,u.class_id,c.created_at FROM contacts c JOIN users u ON u.id=c.contact_id WHERE c.owner_id=? AND u.enabled=1 AND (? IS NULL OR u.class_id=?) ORDER BY c.display_name COLLATE NOCASE"
      ).bind(who.sub,who.role === "teacher" && cls ? String(cls) : null,who.role === "teacher" && cls ? String(cls) : null).all();
      return json({contacts:results});
    }
    if (p === "/api/contacts" && req.method === "POST") {
      const b=await req.json(), username=String(b.username||"").trim(), label=String(b.display_name||"").trim().slice(0,60);
      const cls=who.role === "teacher" ? String(b.class_id||who.class_id) : String(who.class_id);
      if (who.role === "teacher" && !(await teacherHasClass(env,who,cls))) return json({error:"غير مسموح لهذا الفصل"},403);
      if (username.length<2 || !label) return json({error:"اكتب اسم المستخدم والاسم الذي تريد حفظه"},400);
      const target=await env.DB.prepare("SELECT id,username,display_name,role,class_id FROM users WHERE username=? COLLATE NOCASE AND enabled=1").bind(username).first();
      if (!target || target.id===who.sub || !(await userHasClass(env,target,cls))) return json({error:"لم نعثر على حساب بهذا الاسم في الفصل المحدد"},404);
      await env.DB.prepare("INSERT INTO contacts(owner_id,contact_id,display_name) VALUES(?,?,?) ON CONFLICT(owner_id,contact_id) DO UPDATE SET display_name=excluded.display_name").bind(who.sub,target.id,label).run();
      return json({ok:true,contact:{id:target.id,username:target.username,display_name:target.display_name,contact_name:label,role:target.role,class_id:target.class_id}});
    }
    const contactRoute=p.match(/^\/api\/contacts\/([^/]+)$/);
    if (contactRoute && req.method === "PUT") {
      const b=await req.json(),label=String(b.display_name||"").trim().slice(0,60);
      if(!label)return json({error:"اكتب الاسم الجديد"},400);
      const result=await env.DB.prepare("UPDATE contacts SET display_name=? WHERE owner_id=? AND contact_id=?").bind(label,who.sub,contactRoute[1]).run();
      if(!(result.meta?.changes))return json({error:"جهة الاتصال غير موجودة"},404);
      return json({ok:true});
    }
    if (contactRoute && req.method === "DELETE") {
      await env.DB.prepare("DELETE FROM contacts WHERE owner_id=? AND contact_id=?").bind(who.sub,contactRoute[1]).run();
      return json({ok:true});
    }
  }

  // حظر المستخدمين

  if (p === "/api/blocks" && req.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT b.blocked_id,u.username,u.display_name FROM user_blocks b JOIN users u ON u.id=b.blocked_id WHERE b.blocker_id=?"
    ).bind(who.sub).all();
    return json({ blocks:results });
  }

  if (p === "/api/blocks" && req.method === "POST") {
    const b = await req.json();
    const target = String(b.user_id||"");
    if (!target || target===who.sub) return json({ error:"مستخدم غير صالح" },400);
    const user = await env.DB.prepare("SELECT id FROM users WHERE id=? AND enabled=1").bind(target).first();
    if (!user) return json({ error:"المستخدم غير موجود" },404);
    await env.DB.prepare("INSERT OR IGNORE INTO user_blocks(blocker_id,blocked_id) VALUES(?,?)").bind(who.sub,target).run();
    return json({ ok:true });
  }

  const unblock = p.match(/^\/api\/blocks\/([^/]+)$/);
  if (unblock && req.method === "DELETE") {
    await env.DB.prepare("DELETE FROM user_blocks WHERE blocker_id=? AND blocked_id=?").bind(who.sub,unblock[1]).run();
    return json({ ok:true });
  }

  // الرسائل

  if (p === "/api/messages" && req.method === "GET") {
    await migrateLegacyPrivateMessages(env);
    if (who.role === "admin") {
      const cls = String(
        u.searchParams.get("class_id") || ""
      );

      if (!["11", "12", "13"].includes(cls)) {
        return json({ error: "حدد الفصل" }, 400);
      }

      await env.DB.prepare("CREATE TABLE IF NOT EXISTS message_deletions (message_id TEXT NOT NULL, user_id TEXT NOT NULL, deleted_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(message_id,user_id))").run();
      const { results } = await env.DB.prepare(
        "SELECT m.*,COALESCE(u.display_name,'الإدارة') AS sender_name,COALESCE(u.username,'admin') AS sender_username FROM messages m LEFT JOIN users u ON u.id=m.sender_id WHERE m.class_id=? AND m.recipient_id IS NULL AND NOT EXISTS (SELECT 1 FROM message_deletions md WHERE md.message_id=m.id AND md.user_id=?) ORDER BY m.created_at DESC"
      ).bind(cls,who.sub).all();

      return json({ messages: await decryptPrivateRows(env,results) });
    }

    if (!["student", "teacher"].includes(who.role)) {
      return json({ error: "غير مسموح" }, 403);
    }

    const messageClass = who.role === "teacher" && u.searchParams.get("class_id")
      ? String(u.searchParams.get("class_id"))
      : who.class_id;
    if (who.role === "teacher" && !(await teacherHasClass(env, who, messageClass))) {
      return json({ error:"غير مسموح لهذا الفصل" },403);
    }
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS message_deletions (message_id TEXT NOT NULL, user_id TEXT NOT NULL, deleted_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(message_id,user_id))").run();
    const peerId=String(u.searchParams.get("with")||"");
    if(peerId){
      const peer=await env.DB.prepare("SELECT id,class_id FROM users WHERE id=? AND enabled=1").bind(peerId).first();
      if(!peer || peer.id===who.sub || !(await userHasClass(env,peer,messageClass))) return json({error:"جهة الاتصال غير متاحة في هذا الفصل"},404);
      const {results}=await env.DB.prepare(
        "SELECT m.*,CASE WHEN m.sender_id='admin' THEN 'إدارة WBF' ELSE u.display_name END AS sender_name,CASE WHEN m.sender_id='admin' THEN 'admin' ELSE u.username END AS sender_username FROM messages m LEFT JOIN users u ON u.id=m.sender_id WHERE m.class_id=? AND ((m.sender_id=? AND m.recipient_id=?) OR (m.sender_id=? AND m.recipient_id=?)) AND NOT EXISTS (SELECT 1 FROM message_deletions md WHERE md.message_id=m.id AND md.user_id=?) AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE (b.blocker_id=m.sender_id AND b.blocked_id=?) OR (b.blocker_id=? AND b.blocked_id=m.sender_id)) ORDER BY m.created_at ASC"
      ).bind(messageClass,who.sub,peerId,peerId,who.sub,who.sub,who.sub,who.sub).all();
      return json({messages:await decryptPrivateRows(env,results)});
    }
    const { results } = await env.DB.prepare(
      "SELECT m.*,u.display_name AS sender_name,u.username AS sender_username FROM messages m LEFT JOIN users u ON u.id=m.sender_id WHERE m.class_id=? AND (m.sender_id=? OR m.recipient_id=? OR m.recipient_id IS NULL) AND NOT EXISTS (SELECT 1 FROM message_deletions md WHERE md.message_id=m.id AND md.user_id=?) AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE (b.blocker_id=m.sender_id AND b.blocked_id=?) OR (b.blocker_id=? AND b.blocked_id=m.sender_id)) ORDER BY m.created_at DESC"
    ).bind(messageClass,who.sub,who.sub,who.sub,who.sub,who.sub).all();

    return json({ messages: results });
  }

  if (p === "/api/messages/clear" && req.method === "DELETE") {
    if (who.role !== "admin") return json({ error: "هذه الصلاحية لقائد المنظومة فقط" }, 403);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS message_deletions (message_id TEXT NOT NULL, user_id TEXT NOT NULL, deleted_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(message_id,user_id))").run();
    const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM messages").first();
    await env.DB.prepare("DELETE FROM message_deletions").run();
    const deleted = await env.DB.prepare("DELETE FROM messages").run();
    return json({ ok: true, deleted: deleted.meta?.changes ?? count?.total ?? 0, scope: "all_users" });
  }

  const messageDelete = p.match(/^\/api\/messages\/([^/]+)$/);
  if (messageDelete && req.method === "DELETE") {
    const message = await env.DB.prepare("SELECT id,sender_id,recipient_id,class_id FROM messages WHERE id=?").bind(messageDelete[1]).first();
    if (!message) return json({ error: "الرسالة غير موجودة" }, 404);
    const ownsMessage = message.sender_id === who.sub ||
      message.recipient_id === who.sub ||
      (message.recipient_id === null && ["student","teacher"].includes(who.role) && (message.class_id === who.class_id || (who.role === "teacher" && await teacherHasClass(env,who,message.class_id))));
    if (!ownsMessage) {
      return json({ error: "يمكنك إخفاء الرسائل التي تخصك فقط" }, 403);
    }
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS message_deletions (message_id TEXT NOT NULL, user_id TEXT NOT NULL, deleted_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(message_id,user_id))").run();
    await env.DB.prepare("INSERT OR IGNORE INTO message_deletions(message_id,user_id) VALUES(?,?)").bind(message.id,who.sub).run();
    return json({ ok: true, hidden_for_you: true });
  }

  if (p === "/api/messages" && req.method === "POST") {
    const b = await req.json();

    if (!String(b.body || "").trim()) {
      return json({
        error: "اكتب الرسالة"
      }, 400);
    }

    if (who.role === "admin") {
      const adminClass = String(b.class_id || "");
      const adminRecipient = b.recipient_id ? String(b.recipient_id) : null;
      if (!["11", "12", "13"].includes(adminClass)) {
        return json({ error: "حدد الفصل" }, 400);
      }
      if (adminRecipient) {
        const recipient = await env.DB.prepare(
          "SELECT id,class_id FROM users WHERE id=? AND enabled=1"
        ).bind(adminRecipient).first();
        if (!recipient || recipient.class_id !== adminClass) {
          return json({ error:"المستلم غير موجود في هذا الفصل" },404);
        }
      }

      const adminBody = adminRecipient
        ? await encryptPrivateMessage(env, String(b.body).trim())
        : String(b.body).trim();
      await env.DB.prepare(
        "INSERT INTO messages(id,class_id,sender_id,recipient_id,body) VALUES(?,?,?,?,?)"
      ).bind(id(),adminClass,"admin",adminRecipient,adminBody).run();

      return json({ ok: true });
    }

    if (!["student", "teacher"].includes(who.role)) {
      return json({ error: "غير مسموح" }, 403);
    }

    const recipientId = b.recipient_id ? String(b.recipient_id) : null;
    const messageClass = String(b.class_id || who.class_id);
    if (who.role === "teacher" && !(await teacherHasClass(env, who, messageClass))) {
      return json({ error:"غير مسموح لهذا الفصل" },403);
    }
    if (who.role === "student" && messageClass !== who.class_id) {
      return json({ error:"غير مسموح" },403);
    }
    if (recipientId) {
      const recipient = await env.DB.prepare(
        "SELECT id,class_id FROM users WHERE id=? AND enabled=1"
      ).bind(recipientId).first();
      if (!recipient || !(await userHasClass(env,recipient,messageClass))) {
        return json({ error:"المستلم غير موجود في هذا الفصل" },404);
      }
      const blocked = await env.DB.prepare(
        "SELECT 1 AS blocked FROM user_blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)"
      ).bind(recipientId,who.sub,who.sub,recipientId).first();
      if (blocked) return json({ error:"لا يمكن إرسال الرسالة بسبب إعدادات الحظر" },403);
    }

    const messageBody = recipientId
      ? await encryptPrivateMessage(env, String(b.body).trim())
      : String(b.body).trim();
    await env.DB.prepare(
      "INSERT INTO messages(id,class_id,sender_id,recipient_id,body) VALUES(?,?,?,?,?)"
    ).bind(
      id(),
      messageClass,
      who.sub,
      recipientId,
      messageBody
    ).run();

    return json({ ok: true });
  }


  return json({
    error: "Not found"
  }, 404);
}


export default {
  async fetch(req, env) {
    try {
      return await handle(req, env);
    } catch (e) {
      return json({
        error: e?.message || "Server error"
      }, 500);
    }
  }
};