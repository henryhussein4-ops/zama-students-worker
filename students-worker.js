/* =====================================================================
   ZAMA FOR STUDENTS — dedicated satellite worker (students-worker.js)
   World Of Discoveries · Zambia

   The brain behind the student experience:
   · Student profile + Academic Digital Twin (mastery, confidence, memory)
   · Forgetting-curve engine (spaced review: 1/3/7/14/30 days)
   · Diagnostic assessments with real marking
   · Quiz engine (ECZ style or classroom style) with twin updates
   · Roadmap engine (exam date -> weekly plan -> today's focus)
   · Micro-lessons + weekly reports (parent-friendly mode)
   · Bucket House: Zambian past-paper library hooks
   · Free rotation: gemini -> groq -> cerebras -> openrouter
     Premium: deepseek first, then the free chain

   AUTH: verifies idTokens from the MAIN Zama Firebase project.
   DATA: lives in its OWN dedicated Firebase Realtime Database.

   Cloudflare secrets:
     MAIN_FIREBASE_WEB_API_KEY   (falls back to FIREBASE_WEB_API_KEY)
     STUDENTS_DB_URL             (falls back to FIREBASE_DB_URL)
     STUDENTS_CLIENT_EMAIL       (falls back to FIREBASE_CLIENT_EMAIL)
     STUDENTS_PRIVATE_KEY        (falls back to FIREBASE_PRIVATE_KEY)
     GEMINI_KEYS, GROQ_KEYS, CEREBRAS_KEYS, OPENROUTER_KEYS  (comma pools)
     DEEPSEEK_KEY_1, DEEPSEEK_KEY_2                          (premium)
   ===================================================================== */

const ADMIN_UID = "QCC1EdzpJtRLdlcHymD0TPhSWLz2";

const DEFAULT_CFG = {
  enabled: true,
  freeDailyRequests: 60,
  premiumDailyRequests: 300,
  maxQuizQuestions: 15,
  diagnosticQuestionsPerSubject: 4,
  lessonMaxTokens: 1500,
  quizMaxTokens: 3200,
  diagMaxTokens: 3600,
  roadmapMaxTokens: 2000,
  reportMaxTokens: 900,
  reviewIntervalsDays: [1, 3, 7, 14, 30],
  freeProviders: ["gemini", "groq", "cerebras", "openrouter"],
  premiumProviders: ["deepseek", "gemini", "groq", "cerebras", "openrouter"],
  models: {
    gemini: "gemini-3.5-flash",
    groq: "openai/gpt-oss-120b",
    cerebras: "gpt-oss-120b",
    openrouter: "meta-llama/llama-3.3-70b-instruct:free",
    deepseek: "deepseek-chat"
  },
  subjects: ["Mathematics", "English", "Science", "Biology", "Chemistry", "Physics", "Geography", "History", "Civic Education", "Commerce", "Accounts", "Computer Studies", "Religious Education", "Agriculture"],
  bucketTopChunks: 2,
  teacherVoice: "You are Teacher Zamah, a warm, honest Zambian teacher. Use clear simple English, local examples (maize farming, load shedding, football, markets), and never invent facts."
};

const ENDPOINTS = {
  gemini: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
  groq: "https://api.groq.com/openai/v1/chat/completions",
  cerebras: "https://api.cerebras.ai/v1/chat/completions",
  openrouter: "https://openrouter.ai/api/v1/chat/completions",
  deepseek: "https://api.deepseek.com/chat/completions"
};

/* ---------------------------- tiny utils ---------------------------- */
const nowMs = () => Date.now();
const dayKey = () => new Date().toISOString().slice(0, 10);
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization"
};
function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: Object.assign({ "Content-Type": "application/json" }, CORS)
  });
}
function friendly(msg, status) { return json({ ok: false, error: msg }, status || 200); }
function splitKeys(v) { return String(v || "").split(",").map(x => x.trim()).filter(Boolean); }
function clamp(n, a, b) { return Math.max(a, Math.min(b, n)); }
async function fetchWithTimeout(url, opts, ms) {
  const c = new AbortController();
  const t = setTimeout(() => c.abort(), ms || 15000);
  try { return await fetch(url, Object.assign({}, opts || {}, { signal: c.signal })); }
  catch (e) { return null; }
  finally { clearTimeout(t); }
}
function b64url(buf) {
  let s = typeof buf === "string" ? btoa(buf) : btoa(String.fromCharCode(...new Uint8Array(buf)));
  return s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/* ------------------------- env resolution --------------------------- */
function envMainApiKey(env) { return env.MAIN_FIREBASE_WEB_API_KEY || env.FIREBASE_WEB_API_KEY; }
function envDbUrl(env) { return (env.STUDENTS_DB_URL || env.FIREBASE_DB_URL || "").replace(/\/$/, ""); }
function envSvcEmail(env) { return env.STUDENTS_CLIENT_EMAIL || env.FIREBASE_CLIENT_EMAIL; }
function envSvcKey(env) { return env.STUDENTS_PRIVATE_KEY || env.FIREBASE_PRIVATE_KEY; }

/* ------------------- Firebase service-account token ------------------ */
let FB_TOKEN = { token: null, exp: 0 };
async function getFirebaseToken(env) {
  if (FB_TOKEN.token && nowMs() < FB_TOKEN.exp - 60000) return FB_TOKEN.token;
  const pem = String(envSvcKey(env) || "").replace(/\\n/g, "\n");
  const der = atob(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));
  const bytes = new Uint8Array(der.length);
  for (let i = 0; i < der.length; i++) bytes[i] = der.charCodeAt(i);
  const key = await crypto.subtle.importKey("pkcs8", bytes.buffer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const iat = Math.floor(nowMs() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = b64url(JSON.stringify({
    iss: envSvcEmail(env), scope: "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email",
    aud: "https://oauth2.googleapis.com/token", iat, exp: iat + 3600
  }));
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(header + "." + claims));
  const jwt = header + "." + claims + "." + b64url(sig);
  const res = await fetchWithTimeout("https://oauth2.googleapis.com/token", {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + encodeURIComponent(jwt)
  }, 10000);
  if (!res || !res.ok) throw new Error("firebase token failed");
  const d = await res.json();
  FB_TOKEN = { token: d.access_token, exp: nowMs() + (d.expires_in || 3600) * 1000 };
  return FB_TOKEN.token;
}
async function fbGet(env, path, extra) {
  const token = await getFirebaseToken(env);
  const res = await fetchWithTimeout(envDbUrl(env) + "/" + path + ".json?access_token=" + token + (extra ? "&" + extra : ""), {}, 8000);
  if (!res || !res.ok) return null;
  return await res.json();
}
async function fbSet(env, path, data) {
  const token = await getFirebaseToken(env);
  const res = await fetchWithTimeout(envDbUrl(env) + "/" + path + ".json?access_token=" + token, {
    method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data)
  }, 8000);
  return !!(res && res.ok);
}
async function fbUpdate(env, path, data) {
  const token = await getFirebaseToken(env);
  const res = await fetchWithTimeout(envDbUrl(env) + "/" + path + ".json?access_token=" + token, {
    method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data)
  }, 8000);
  return !!(res && res.ok);
}

/* --------------------------- auth (main app) ------------------------- */
const VERIFY_CACHE = new Map();
async function verifyUser(env, idToken) {
  if (!idToken) return null;
  const hit = VERIFY_CACHE.get(idToken);
  if (hit && nowMs() - hit.at < 5 * 60 * 1000) return { uid: hit.uid, email: hit.email };
  const res = await fetchWithTimeout(
    "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + envMainApiKey(env),
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken }) }, 8000);
  if (!res) return null;
  try {
    const d = await res.json();
    if (d.users && d.users[0]) {
      const out = { uid: d.users[0].localId, email: d.users[0].email || "" };
      if (VERIFY_CACHE.size > 300) VERIFY_CACHE.clear();
      VERIFY_CACHE.set(idToken, { uid: out.uid, email: out.email, at: nowMs() });
      return out;
    }
  } catch (e) {}
  return null;
}

/* ------------------------------ config ------------------------------- */
let CFG_CACHE = { at: 0, data: null };
async function loadCfg(env) {
  if (CFG_CACHE.data && nowMs() - CFG_CACHE.at < 20000) return CFG_CACHE.data;
  const remote = await fbGet(env, "studentsConfig");
  const merged = Object.assign({}, DEFAULT_CFG, remote || {});
  merged.models = Object.assign({}, DEFAULT_CFG.models, (remote && remote.models) || {});
  CFG_CACHE = { at: nowMs(), data: merged };
  return merged;
}

/* ------------------------------ AI calls ----------------------------- */
function providerKeys(env, p) {
  if (p === "deepseek") return splitKeys(env.DEEPSEEK_KEY_1).concat(splitKeys(env.DEEPSEEK_KEY_2));
  return splitKeys(env[p.toUpperCase() + "_KEYS"]);
}
const DEAD = new Map();
function keyDead(p, k) { const d = DEAD.get(p + ":" + k); return d && nowMs() - d < 10 * 60000; }
function markDead(p, k) { DEAD.set(p + ":" + k, nowMs()); }
async function callLLM(env, cfg, messages, maxTokens, premium, wantJson) {
  const order = premium ? cfg.premiumProviders : cfg.freeProviders;
  const t0 = nowMs();
  let lastErr = "no providers";
  for (const p of order) {
    const keys = providerKeys(env, p);
    const model = cfg.models[p];
    if (!keys.length || !model || !ENDPOINTS[p]) continue;
    for (const key of keys) {
      if (keyDead(p, key)) continue;
      if (nowMs() - t0 > 30000) return { ok: false, error: "All AI providers are slow right now. Please try again shortly." };
      const c = new AbortController();
      const tm = setTimeout(() => c.abort(), 25000);
      try {
        const res = await fetch(ENDPOINTS[p], {
          method: "POST", signal: c.signal,
          headers: { "Content-Type": "application/json", "Authorization": "Bearer " + key },
          body: JSON.stringify(Object.assign(
            { model, messages, max_tokens: maxTokens || 900, temperature: 0.6 },
            (wantJson && p !== "openrouter") ? { response_format: { type: "json_object" } } : {}
          ))
        });
        clearTimeout(tm);
        if (res.status === 429 || res.status === 401 || res.status === 403) { markDead(p, key); lastErr = "provider " + p + " limited"; continue; }
        if (!res.ok) { lastErr = p + " error " + res.status; continue; }
        const d = await res.json();
        const text = d.choices && d.choices[0] && d.choices[0].message && d.choices[0].message.content;
        if (text) return { ok: true, text: String(text), provider: p, finish: d.choices[0].finish_reason || "" };
        lastErr = p + " empty";
      } catch (e) { clearTimeout(tm); lastErr = p + " timeout"; }
    }
  }
  return { ok: false, error: lastErr };
}
function repairTruncated(t) {
  // A response cut mid-way still holds complete items - trim to the last
  // complete object and close every bracket that was left open.
  const i = t.lastIndexOf("},");
  if (i === -1) return null;
  let head = t.slice(0, i + 1);
  let o = 0, a = 0, inStr = false, escp = false;
  for (const ch of head) {
    if (escp) { escp = false; continue; }
    if (ch === "\\") { escp = true; continue; }
    if (ch === '"') { inStr = !inStr; continue; }
    if (inStr) continue;
    if (ch === "{") o++; else if (ch === "}") o--;
    else if (ch === "[") a++; else if (ch === "]") a--;
  }
  return head + "]".repeat(Math.max(0, a)) + "}".repeat(Math.max(0, o));
}
function jsonOut(text) {
  let t = String(text || "").trim().replace(/^```(?:json)?\n?/i, "").replace(/```\s*$/, "").trim();
  try { return JSON.parse(t); } catch (e) {}
  const m = t.match(/\{[\s\S]*\}/);
  if (m) {
    try { return JSON.parse(m[0]); } catch (e) {}
    const r = repairTruncated(m[0]);
    if (r) { try { return JSON.parse(r); } catch (e) {} }
  }
  const r2 = repairTruncated(t);
  if (r2) { try { return JSON.parse(r2); } catch (e) {} }
  return null;
}
// Complete a long text answer that got cut off at the token limit, then
// stitch the halves together. Up to two continuations - protects free keys.
async function callText(env, cfg, messages, maxTokens, premium) {
  let r = await callLLM(env, cfg, messages, maxTokens, premium);
  if (!r.ok) return r;
  let full = r.text;
  let loops = 0;
  while (r.finish === "length" && loops < 2) {
    loops++;
    const cont = await callLLM(env, cfg, messages.concat([
      { role: "assistant", content: full.slice(-1500) },
      { role: "user", content: "Continue exactly where you stopped. Do not repeat anything, do not restart - just carry on to the end." }
    ]), maxTokens, premium);
    if (!cont.ok || !cont.text) break;
    full += cont.text;
    r = cont;
  }
  return { ok: true, text: full, provider: r.provider };
}
async function callJSON(env, cfg, sys, user, maxTokens, premium) {
  const messages = [
    { role: "system", content: sys + "\nReply with STRICT JSON only. No markdown, no commentary, no code fences." },
    { role: "user", content: user }
  ];
  let r = await callLLM(env, cfg, messages, maxTokens, premium, true);
  if (!r.ok) return r;
  let obj = jsonOut(r.text);
  if (!obj && r.finish !== "length") {
    r = await callLLM(env, cfg, messages.concat([
      { role: "assistant", content: r.text.slice(0, 1500) },
      { role: "user", content: "That was not valid JSON. Output ONLY the JSON object, nothing else." }
    ]), maxTokens, premium, true);
    if (!r.ok) return r;
    obj = jsonOut(r.text);
  }
  if (!obj) return { ok: false, error: "The AI answer was not usable. Please try again." };
  return { ok: true, data: obj, provider: r.provider };
}

/* --------------------------- usage budget ---------------------------- */
async function checkBudget(env, cfg, uid, profile) {
  const u = (await fbGet(env, "students/" + uid + "/usage")) || {};
  const today = dayKey();
  if (u.day !== today) { u.day = today; u.count = 0; }
  const cap = (profile && profile.plan === "premium") ? cfg.premiumDailyRequests : cfg.freeDailyRequests;
  if (uid !== ADMIN_UID && u.count >= cap) {
    return { ok: false, msg: "Today's free learning limit is finished. It resets tomorrow — or upgrade for more." };
  }
  u.count = (u.count || 0) + 1;
  await fbSet(env, "students/" + uid + "/usage", u);
  return { ok: true };
}

/* =========================== DIGITAL TWIN ============================ */
function blankTwin() {
  return { subjects: {}, memory: {}, streak: { days: 0, last: "" }, updatedAt: nowMs() };
}
async function getTwin(env, uid) {
  return (await fbGet(env, "students/" + uid + "/twin")) || blankTwin();
}
function touchStreak(twin) {
  const today = dayKey();
  if (twin.streak.last === today) return;
  const y = new Date(nowMs() - 86400000).toISOString().slice(0, 10);
  twin.streak.days = twin.streak.last === y ? (twin.streak.days || 0) + 1 : 1;
  twin.streak.last = today;
}
function topicKey(subject, topic) {
  return (subject + "__" + topic).toLowerCase().replace(/[^a-z0-9]+/g, "_").slice(0, 80);
}
function updateMastery(twin, subject, pct, selfRating) {
  const s = twin.subjects[subject] || { mastery: 50, confidence: 50, attempts: 0 };
  s.mastery = Math.round(s.mastery + 0.35 * (pct - s.mastery));
  s.attempts = (s.attempts || 0) + 1;
  if (typeof selfRating === "number") {
    // Confidence Meter: how well self-belief matches real results
    const gap = clamp(100 - Math.abs(selfRating - pct), 0, 100);
    s.confidence = Math.round((s.confidence || 50) + 0.4 * (gap - (s.confidence || 50)));
  }
  twin.subjects[subject] = s;
}
function reviewMemory(cfg, twin, subject, topic, quality) {
  // Forgetting-curve engine: SM-2-lite over 1/3/7/14/30 days
  const k = topicKey(subject, topic);
  const it = twin.memory[k] || { subject, topic, strength: 0, lapses: 0 };
  const iv = cfg.reviewIntervalsDays || [1, 3, 7, 14, 30];
  if (quality >= 3) it.strength = clamp((it.strength || 0) + 1, 0, 5);
  else { it.strength = clamp((it.strength || 0) - 2, 0, 5); it.lapses = (it.lapses || 0) + 1; }
  const days = iv[clamp(it.strength, 0, iv.length - 1)];
  it.lastSeen = nowMs();
  it.nextReview = nowMs() + days * 86400000;
  twin.memory[k] = it;
}
function dueReviews(twin, limit) {
  const now = nowMs();
  return Object.values(twin.memory || {})
    .filter(it => it.nextReview && it.nextReview <= now)
    .sort((a, b) => (a.nextReview - b.nextReview))
    .slice(0, limit || 5);
}
function heatColor(it) {
  if (!it.nextReview) return "yellow";
  const now = nowMs();
  if (it.nextReview <= now) return "red";
  if (it.nextReview - now < 2 * 86400000) return "yellow";
  return "green";
}

/* ============================ BUCKET HOUSE =========================== */
async function bucketSearch(env, subject, grade, type, limit) {
  const idx = (await fbGet(env, "bucket/index")) || {};
  const want = String(subject || "").toLowerCase();
  const g = String(grade || "");
  const t = String(type || "").toLowerCase();
  const out = [];
  for (const id of Object.keys(idx)) {
    const it = idx[id];
    if (!it) continue;
    if (want && String(it.subject || "").toLowerCase().indexOf(want) === -1) continue;
    if (g && String(it.grade || "") !== g) continue;
    if (t && String(it.type || "").toLowerCase().indexOf(t) === -1) continue;
    out.push(Object.assign({ id }, it));
    if (out.length >= (limit || 8)) break;
  }
  return out;
}
async function bucketStyleSample(env, cfg, subject, grade, type) {
  const hits = await bucketSearch(env, subject, grade, type, 2);
  let sample = "";
  for (const h of hits) {
    const chunks = await fbGet(env, "bucket/docs/" + h.id + "/c");
    if (chunks && chunks.length) {
      sample += "\n--- From " + (h.title || h.type || "paper") + " (" + (h.year || "") + ") ---\n" +
        chunks.slice(0, cfg.bucketTopChunks).join("\n").slice(0, 2600);
    }
  }
  return sample;
}

/* ============================= HANDLERS ============================== */
async function hProfileSave(env, cfg, uid, body) {
  const p = {
    name: String(body.name || "").slice(0, 60),
    grade: String(body.grade || "").slice(0, 12),
    subjects: Array.isArray(body.subjects) ? body.subjects.slice(0, 12).map(x => String(x).slice(0, 40)) : [],
    careerGoal: String(body.careerGoal || "").slice(0, 120),
    examDate: String(body.examDate || "").slice(0, 10),
    studyHoursPerDay: clamp(Number(body.studyHoursPerDay || 2), 0, 12),
    language: String(body.language || "English").slice(0, 20),
    plan: undefined
  };
  const existing = (await fbGet(env, "students/" + uid + "/profile")) || {};
  p.plan = existing.plan || "free"; // plan is set by admin, never by the client
  p.updatedAt = nowMs();
  await fbSet(env, "students/" + uid + "/profile", p);
  return json({ ok: true, profile: p });
}
async function hProfileGet(env, cfg, uid) {
  const profile = await fbGet(env, "students/" + uid + "/profile");
  const twin = await getTwin(env, uid);
  const heat = Object.values(twin.memory || {}).map(it => ({ subject: it.subject, topic: it.topic, color: heatColor(it), strength: it.strength || 0 }));
  return json({ ok: true, profile, twin: { subjects: twin.subjects, streak: twin.streak, heat, dueNow: dueReviews(twin, 20).length } });
}

async function hDiagnosticStart(env, cfg, uid, profile, body) {
  const subjects = (Array.isArray(body.subjects) && body.subjects.length ? body.subjects : (profile && profile.subjects) || []).slice(0, 5);
  if (!subjects.length) return friendly("Save the student's subjects first, then start the diagnostic.");
  const n = cfg.diagnosticQuestionsPerSubject;
  const r = await callJSON(env, cfg, cfg.teacherVoice,
    "Create a short diagnostic for a Grade " + ((profile && profile.grade) || "9") + " Zambian student.\n" +
    "Subjects: " + subjects.join(", ") + ". Exactly " + n + " questions per subject following the Zambian curriculum.\n" +
    'JSON shape: {"questions":[{"id":"q1","subject":"Mathematics","topic":"Fractions","type":"mcq","question":"...","options":["A ...","B ...","C ...","D ..."],"answer":"B"}]}\n' +
    'For type "short" omit options and put a model answer in "answer". Mix roughly half mcq, half short. Topics must be real syllabus topics.',
    cfg.diagMaxTokens, profile && profile.plan === "premium");
  if (!r.ok) return friendly(r.error);
  const qs = Array.isArray(r.data.questions) ? r.data.questions.slice(0, subjects.length * n) : [];
  if (!qs.length) return friendly("The diagnostic came back empty. Please try again.");
  const id = "diag_" + nowMs();
  await fbSet(env, "students/" + uid + "/assessments/" + id, { id, kind: "diagnostic", createdAt: nowMs(), questions: qs, done: false });
  const publicQs = qs.map(q => ({ id: q.id, subject: q.subject, topic: q.topic, type: q.type, question: q.question, options: q.options || null }));
  return json({ ok: true, assessmentId: id, questions: publicQs });
}

async function markAnswers(env, cfg, qs, answers, premium) {
  const results = [];
  const toLLM = [];
  for (const q of qs) {
    const given = String((answers && answers[q.id]) || "").trim();
    if (q.type === "mcq") {
      const want = String(q.answer || "").trim().charAt(0).toUpperCase();
      const got = given.charAt(0).toUpperCase();
      results.push({ id: q.id, subject: q.subject, topic: q.topic, correct: !!got && got === want, given, expected: q.answer });
    } else {
      toLLM.push({ id: q.id, subject: q.subject, topic: q.topic, question: q.question, model: q.answer, given });
    }
  }
  if (toLLM.length) {
    const r = await callJSON(env, cfg, cfg.teacherVoice,
      "Mark these short answers fairly (Zambian school standard). Accept correct ideas in different words.\n" +
      JSON.stringify(toLLM.map(x => ({ id: x.id, question: x.question, modelAnswer: x.model, studentAnswer: x.given }))) +
      '\nJSON shape: {"marks":[{"id":"q1","correct":true,"note":"one short honest sentence"}]}',
      900, premium);
    const marks = (r.ok && Array.isArray(r.data.marks)) ? r.data.marks : [];
    for (const x of toLLM) {
      const m = marks.find(k => k.id === x.id);
      results.push({ id: x.id, subject: x.subject, topic: x.topic, correct: !!(m && m.correct), given: x.given, expected: x.model, note: (m && m.note) || "" });
    }
  }
  return results;
}

async function hDiagnosticSubmit(env, cfg, uid, profile, body) {
  const a = await fbGet(env, "students/" + uid + "/assessments/" + String(body.assessmentId || ""));
  if (!a || !a.questions) return friendly("That diagnostic was not found.");
  const results = await markAnswers(env, cfg, a.questions, body.answers || {}, profile && profile.plan === "premium");
  const twin = await getTwin(env, uid);
  touchStreak(twin);
  const perSubject = {};
  for (const r of results) {
    perSubject[r.subject] = perSubject[r.subject] || { right: 0, total: 0 };
    perSubject[r.subject].total++;
    if (r.correct) perSubject[r.subject].right++;
    reviewMemory(cfg, twin, r.subject, r.topic, r.correct ? 4 : 1);
  }
  const summary = {};
  for (const s of Object.keys(perSubject)) {
    const pct = Math.round(100 * perSubject[s].right / perSubject[s].total);
    summary[s] = pct;
    updateMastery(twin, s, pct, null);
  }
  twin.updatedAt = nowMs();
  await fbSet(env, "students/" + uid + "/twin", twin);
  await fbUpdate(env, "students/" + uid + "/assessments/" + a.id, { done: true, results, summary, finishedAt: nowMs() });
  return json({ ok: true, summary, results, twin: { subjects: twin.subjects } });
}

async function hQuizGenerate(env, cfg, uid, profile, body) {
  const subject = String(body.subject || "").slice(0, 40);
  if (!subject) return friendly("Tell me the subject for the quiz.");
  const topic = String(body.topic || "").slice(0, 80);
  const count = clamp(Number(body.count || 8), 3, cfg.maxQuizQuestions);
  const style = body.style === "ecz" ? "ecz" : "classroom";
  const grade = (profile && profile.grade) || "9";
  let styleNote = "classroom test style";
  let sample = "";
  if (style === "ecz") {
    sample = await bucketStyleSample(env, cfg, subject, grade, "ecz");
    styleNote = "authentic ECZ examination style" + (sample ? " - copy the wording style, structure and mark allocation of these REAL paper extracts (but write completely fresh questions):" + sample : "");
  }
  const r = await callJSON(env, cfg, cfg.teacherVoice,
    "Create " + count + " " + subject + " questions for a Grade " + grade + " Zambian student" +
    (topic ? " on the topic: " + topic : "") + ", in " + styleNote + "\n" +
    'JSON shape: {"questions":[{"id":"q1","topic":"...","type":"mcq","question":"...","options":["A ...","B ...","C ...","D ..."],"answer":"A","marks":1}]}\n' +
    'Mix mcq and "short" types. For short, omit options and give a model answer. Real syllabus topics only.',
    cfg.quizMaxTokens, profile && profile.plan === "premium");
  if (!r.ok) return friendly(r.error);
  const qs = (Array.isArray(r.data.questions) ? r.data.questions : []).slice(0, count)
    .map((q, i) => Object.assign(q, { id: q.id || ("q" + (i + 1)), subject }));
  if (!qs.length) return friendly("The quiz came back empty. Please try again.");
  const id = "quiz_" + nowMs();
  await fbSet(env, "students/" + uid + "/assessments/" + id, { id, kind: "quiz", subject, topic, style, createdAt: nowMs(), questions: qs, done: false });
  return json({ ok: true, assessmentId: id, subject, topic, style, groundedInBucket: !!sample,
    questions: qs.map(q => ({ id: q.id, topic: q.topic, type: q.type, question: q.question, options: q.options || null, marks: q.marks || 1 })) });
}

async function hQuizSubmit(env, cfg, uid, profile, body) {
  const a = await fbGet(env, "students/" + uid + "/assessments/" + String(body.assessmentId || ""));
  if (!a || !a.questions) return friendly("That quiz was not found.");
  const results = await markAnswers(env, cfg, a.questions, body.answers || {}, profile && profile.plan === "premium");
  const twin = await getTwin(env, uid);
  touchStreak(twin);
  let right = 0;
  const weakTopics = [];
  for (const r of results) {
    if (r.correct) right++;
    else if (r.topic && weakTopics.indexOf(r.topic) === -1) weakTopics.push(r.topic);
    reviewMemory(cfg, twin, a.subject, r.topic || a.topic || a.subject, r.correct ? 4 : 1);
  }
  const pct = Math.round(100 * right / results.length);
  updateMastery(twin, a.subject, pct, typeof body.selfRating === "number" ? clamp(body.selfRating, 0, 100) : undefined);
  twin.updatedAt = nowMs();
  await fbSet(env, "students/" + uid + "/twin", twin);
  await fbUpdate(env, "students/" + uid + "/assessments/" + a.id, { done: true, results, score: pct, finishedAt: nowMs() });
  const s = twin.subjects[a.subject] || {};
  let insight = "";
  if (typeof s.confidence === "number" && s.confidence < 45 && pct >= 65)
    insight = "You know this work better than you believe - your answers were right more often than your confidence suggests.";
  else if (weakTopics.length)
    insight = "Focus next on: " + weakTopics.slice(0, 3).join(", ") + ". I have scheduled these for review before you forget them.";
  return json({ ok: true, score: pct, results, weakTopics, insight, twin: { subjects: twin.subjects } });
}

async function hReviewDue(env, cfg, uid) {
  const twin = await getTwin(env, uid);
  const due = dueReviews(twin, 10).map(it => ({ subject: it.subject, topic: it.topic, strength: it.strength, lapses: it.lapses || 0 }));
  const heat = Object.values(twin.memory || {}).map(it => ({ subject: it.subject, topic: it.topic, color: heatColor(it) }));
  return json({ ok: true, due, heat });
}
async function hReviewDone(env, cfg, uid, body) {
  const twin = await getTwin(env, uid);
  touchStreak(twin);
  reviewMemory(cfg, twin, String(body.subject || ""), String(body.topic || ""), clamp(Number(body.quality || 3), 0, 5));
  twin.updatedAt = nowMs();
  await fbSet(env, "students/" + uid + "/twin", twin);
  const k = topicKey(String(body.subject || ""), String(body.topic || ""));
  const it = twin.memory[k];
  return json({ ok: true, nextReview: it ? it.nextReview : null, strength: it ? it.strength : 0 });
}

async function hRoadmapGenerate(env, cfg, uid, profile, body) {
  if (!profile) return friendly("Save the student profile first.");
  const twin = await getTwin(env, uid);
  const weak = Object.keys(twin.subjects || {})
    .map(s => ({ s, m: twin.subjects[s].mastery }))
    .sort((a, b) => a.m - b.m).slice(0, 4).map(x => x.s + " (" + x.m + "%)");
  const examDate = String(body.examDate || profile.examDate || "");
  const weeksLeft = examDate ? clamp(Math.ceil((new Date(examDate).getTime() - nowMs()) / (7 * 86400000)), 1, 26) : 12;
  const r = await callJSON(env, cfg, cfg.teacherVoice,
    "Build a " + weeksLeft + "-week study roadmap for a Grade " + (profile.grade || "9") + " Zambian student.\n" +
    "Subjects: " + (profile.subjects || []).join(", ") + ". Weakest right now: " + (weak.join("; ") || "unknown - balance all subjects") + ".\n" +
    "Study time: about " + (profile.studyHoursPerDay || 2) + " hours per day. " + (examDate ? "Exams start " + examDate + "." : "") + "\n" +
    'JSON shape: {"weeks":[{"week":1,"focus":["Mathematics: Quadratic Equations","Biology: Cell Structure"],"goal":"one sentence"}]}\n' +
    "Put the weakest topics earliest, revision of everything in the final two weeks.",
    cfg.roadmapMaxTokens, profile.plan === "premium");
  if (!r.ok) return friendly(r.error);
  const weeks = Array.isArray(r.data.weeks) ? r.data.weeks.slice(0, weeksLeft) : [];
  if (!weeks.length) return friendly("The roadmap came back empty. Please try again.");
  const roadmap = { generatedAt: nowMs(), examDate, weeks };
  await fbSet(env, "students/" + uid + "/roadmap", roadmap);
  return json({ ok: true, roadmap });
}
async function hRoadmapGet(env, cfg, uid) {
  return json({ ok: true, roadmap: await fbGet(env, "students/" + uid + "/roadmap") });
}

async function hToday(env, cfg, uid, profile) {
  const twin = await getTwin(env, uid);
  const roadmap = await fbGet(env, "students/" + uid + "/roadmap");
  let focus = [], goal = "", weekNo = null;
  if (roadmap && roadmap.weeks && roadmap.weeks.length) {
    const w = clamp(Math.floor((nowMs() - roadmap.generatedAt) / (7 * 86400000)), 0, roadmap.weeks.length - 1);
    weekNo = roadmap.weeks[w].week || (w + 1);
    focus = roadmap.weeks[w].focus || [];
    goal = roadmap.weeks[w].goal || "";
  }
  const due = dueReviews(twin, 5).map(it => ({ subject: it.subject, topic: it.topic, strength: it.strength }));
  const weakest = Object.keys(twin.subjects || {})
    .map(s => ({ subject: s, mastery: twin.subjects[s].mastery }))
    .sort((a, b) => a.mastery - b.mastery)[0] || null;
  return json({
    ok: true, weekNo, focus, goal, dueReviews: due, weakest,
    streak: twin.streak,
    suggestion: due.length
      ? "Start with " + due.length + " quick review" + (due.length === 1 ? "" : "s") + " before new work - " + due.map(d => d.topic).slice(0, 3).join(", ") + "."
      : (focus.length ? "Today's focus: " + focus[0] + "." : "Take a short diagnostic so I can plan your learning.")
  });
}

async function hLesson(env, cfg, uid, profile, body) {
  const subject = String(body.subject || "").slice(0, 40);
  const topic = String(body.topic || "").slice(0, 80);
  if (!subject || !topic) return friendly("Tell me the subject and topic for the lesson.");
  const r = await callText(env, cfg, [
    { role: "system", content: cfg.teacherVoice },
    { role: "user", content: "Teach a Grade " + ((profile && profile.grade) || "9") + " Zambian student the topic \"" + topic + "\" in " + subject +
      ". A focused micro-lesson: a clear explanation with ONE local Zambian example, then 2 quick check questions with their answers at the end. Finish completely - never stop mid-sentence. Use LaTeX for any math (inline \\( ... \\), display $$ ... $$)." }
  ], cfg.lessonMaxTokens, profile && profile.plan === "premium");
  if (!r.ok) return friendly(r.error);
  return json({ ok: true, lesson: r.text, subject, topic });
}

async function hReport(env, cfg, uid, profile, body) {
  const twin = await getTwin(env, uid);
  const subj = Object.keys(twin.subjects || {}).map(s =>
    s + ": mastery " + twin.subjects[s].mastery + "%" +
    (typeof twin.subjects[s].confidence === "number" ? ", confidence " + twin.subjects[s].confidence + "%" : ""));
  if (!subj.length) return friendly("There is no learning data yet. A diagnostic or a quiz creates the first report.");
  const red = Object.values(twin.memory || {}).filter(it => heatColor(it) === "red").map(it => it.topic).slice(0, 6);
  const parent = body.parentMode === true;
  const r = await callText(env, cfg, [
    { role: "system", content: cfg.teacherVoice },
    { role: "user", content: (parent
      ? "Write a short progress report FOR A PARENT with limited time. Very simple words, no percentages jargon - explain what the child is good at, what needs help, and ONE practical thing the parent can do this week."
      : "Write a short honest progress report for the student. Encourage, but be truthful about weak areas and what to do next.") +
      "\nData: " + subj.join("; ") + ". Topics almost forgotten: " + (red.join(", ") || "none") +
      ". Study streak: " + ((twin.streak && twin.streak.days) || 0) + " days." }
  ], cfg.reportMaxTokens, profile && profile.plan === "premium");
  if (!r.ok) return friendly(r.error);
  return json({ ok: true, report: r.text, parentMode: parent });
}

async function hEvent(env, cfg, uid, body) {
  const ev = { type: String(body.type || "study").slice(0, 30), minutes: clamp(Number(body.minutes || 0), 0, 600), at: nowMs(), note: String(body.note || "").slice(0, 140) };
  const list = (await fbGet(env, "students/" + uid + "/events")) || [];
  list.push(ev);
  await fbSet(env, "students/" + uid + "/events", list.slice(-120));
  const twin = await getTwin(env, uid);
  touchStreak(twin);
  await fbUpdate(env, "students/" + uid + "/twin", { streak: twin.streak, updatedAt: nowMs() });
  return json({ ok: true, streak: twin.streak });
}

/* --------------------------- Bucket admin ---------------------------- */
async function hBucketSave(env, cfg, uid, body) {
  if (uid !== ADMIN_UID) return json({ error: "admin only" }, 403);
  const text = String(body.text || "");
  if (text.length < 60) return friendly("That document is too short to store.");
  const id = "b" + nowMs();
  const chunk = 1400;
  const chunks = [];
  for (let i = 0; i < text.length && chunks.length < 80; i += chunk) chunks.push(text.slice(i, i + chunk));
  await fbSet(env, "bucket/docs/" + id, { c: chunks });
  await fbSet(env, "bucket/index/" + id, {
    title: String(body.title || "").slice(0, 100),
    subject: String(body.subject || "").slice(0, 40),
    grade: String(body.grade || "").slice(0, 12),
    type: String(body.type || "ecz").slice(0, 20),
    year: String(body.year || "").slice(0, 8),
    chars: text.length, createdAt: nowMs()
  });
  return json({ ok: true, id, sections: chunks.length });
}
async function hConfigGet(env, cfg, uid) {
  if (uid !== ADMIN_UID) return json({ error: "admin only" }, 403);
  const remote = (await fbGet(env, "studentsConfig")) || {};
  return json({ ok: true, config: remote, defaults: DEFAULT_CFG, effective: cfg });
}
async function hConfigSave(env, cfg, uid, body) {
  if (uid !== ADMIN_UID) return json({ error: "admin only" }, 403);
  const patch = body.config;
  if (!patch || typeof patch !== "object") return friendly("Send config as an object.");
  delete patch.idToken;
  const ok = await fbUpdate(env, "studentsConfig", patch);
  CFG_CACHE = { at: 0, data: null };
  return ok ? json({ ok: true }) : friendly("Couldn't save the config.");
}
async function hBucketList(env, cfg, uid, body) {
  return json({ ok: true, papers: await bucketSearch(env, body.subject, body.grade, body.type, 30) });
}

/* ================================ ROUTER ============================= */
export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, "") || "/";
    if (path === "/health") return json({ ok: true, service: "zama-students", time: new Date().toISOString() });
    if (request.method !== "POST") return friendly("POST only.", 405);

    let body = {};
    try { body = await request.json(); } catch (e) { return friendly("Bad JSON body.", 400); }

    let cfg;
    try { cfg = await loadCfg(env); } catch (e) { return friendly("Students database is not reachable. Check the STUDENTS_DB secrets.", 500); }
    if (cfg.enabled === false) return friendly("Zama for Students is paused for maintenance. Please come back shortly.");

    const user = await verifyUser(env, body.idToken);
    if (!user) return json({ error: "Please sign in again." }, 401);
    const uid = user.uid;

    try {
      const profile = await fbGet(env, "students/" + uid + "/profile");

      // free endpoints (no budget): profile, today, reviews, roadmap read, events, bucket list
      switch (path) {
        case "/student/profile/get": return await hProfileGet(env, cfg, uid);
        case "/student/profile/save": return await hProfileSave(env, cfg, uid, body);
        case "/student/today": return await hToday(env, cfg, uid, profile);
        case "/student/review/due": return await hReviewDue(env, cfg, uid);
        case "/student/review/done": return await hReviewDone(env, cfg, uid, body);
        case "/student/roadmap/get": return await hRoadmapGet(env, cfg, uid);
        case "/student/event": return await hEvent(env, cfg, uid, body);
        case "/bucket/list": return await hBucketList(env, cfg, uid, body);
        case "/bucket/save": return await hBucketSave(env, cfg, uid, body);
        case "/config/get": return await hConfigGet(env, cfg, uid);
        case "/config/save": return await hConfigSave(env, cfg, uid, body);
      }

      // AI endpoints: budget applies
      const b = await checkBudget(env, cfg, uid, profile);
      if (!b.ok) return friendly(b.msg);

      switch (path) {
        case "/student/diagnostic/start": return await hDiagnosticStart(env, cfg, uid, profile, body);
        case "/student/diagnostic/submit": return await hDiagnosticSubmit(env, cfg, uid, profile, body);
        case "/student/quiz/generate": return await hQuizGenerate(env, cfg, uid, profile, body);
        case "/student/quiz/submit": return await hQuizSubmit(env, cfg, uid, profile, body);
        case "/student/roadmap/generate": return await hRoadmapGenerate(env, cfg, uid, profile, body);
        case "/student/lesson": return await hLesson(env, cfg, uid, profile, body);
        case "/student/report": return await hReport(env, cfg, uid, profile, body);
      }
      return friendly("Unknown endpoint: " + path, 404);
    } catch (e) {
      return friendly("Something went wrong on the students service. Please try again.", 500);
    }
  }
};
