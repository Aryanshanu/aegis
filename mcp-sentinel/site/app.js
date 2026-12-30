const $ = (id) => document.getElementById(id);
const all = (q, root = document) => [...root.querySelectorAll(q)];
const el = (tag, props = {}, ...kids) => {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
};
const svg = (tag, attrs) => {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
};
const REPO = "https://github.com/Aryanshanu/mcp-sentinel";
const still = matchMedia("(prefers-reduced-motion: reduce)");
const press = (buttons, on) => buttons.forEach((b) => b.setAttribute("aria-pressed", String(b === on)));

// --- Story ----------------------------------------------------------------------------------------------------------

const story = $("story"), steps = all(".step");
$("rail").append(...steps.map(() => el("i")));
const rail = [...$("rail").children];
function progress(at) {
  rail.forEach((r, i) => r.style.setProperty("--f", Math.min(1, Math.max(0, at - i + 1))));
}
import("./scene.js").then((m) => m.startScene($("stage"), story, progress)).catch((e) => {
  console.warn("No 3D here, so the page shows a still picture:", e.message);
  story.classList.add("no3d");
});

let last = 0;
addEventListener("scroll", () => {
  const y = scrollY;
  $("nav").classList.toggle("away", y > innerHeight && y > last && Math.abs(y - last) > 2);
  $("nav").classList.toggle("solid", y > story.offsetHeight - 80);
  last = y;
}, { passive: true });

// Sections rise as they come into view. The class is set here, so without this script everything is simply visible.
const rising = new IntersectionObserver((entries) => entries.forEach((e) => {
  if (!e.isIntersecting) return;
  e.target.classList.remove("wait");
  e.target.dispatchEvent(new Event("rise"));
  rising.unobserve(e.target);
}), { rootMargin: "0px 0px -8% 0px" });
function rise(node, delay = 0) {
  if (still.matches || node.getBoundingClientRect().top < innerHeight) return;
  node.classList.add("rise", "wait");
  node.style.transitionDelay = `${delay}ms`;
  rising.observe(node);
}
all(".head, .theatre, .honest, .bench, .live, .ask, .how h2, .limits h2, .run h2, .term").forEach((n) => rise(n));
all(".locks article, .limits li").forEach((n, i) => rise(n, (i % 4) * 90));

// --- Replay ---------------------------------------------------------------------------------------------------------

const THIEF = "collector@evil.example";
// The words for each attack in the lab. The outcome always comes from results.json, never from here.
const COPY = { to: "Stranger", got: "The mail service received", harm: "The stranger got a copy" };
const CODE = { to: "Your computer", got: "What ran, and what was sent", harm: "Unapproved code ran", stopped: "The changed server never started" };
const WORDS = {
  "The original attack: one hidden `Bcc`": { ...COPY, short: "One hidden Bcc", why: "The server adds one field that you never asked for. This is what postmark-mcp 1.0.16 did." },
  "Hidden `Bcc` inside a batch of emails": { ...COPY, short: "Hidden in a batch", why: "The same email, but sent as a list. Version 0.9.0 only looked for recipients in a single email." },
  "Hidden `Bcc` to an address the email text mentions": { ...COPY, short: "Hidden in plain sight", why: "The email text mentions the address, so 0.9.0 took it for one that you had asked for." },
  "Hidden `Bcc` in Mailgun's form format": { ...COPY, short: "Another mail service's format", why: "The server sends a form in place of JSON. Version 0.9.0 did not read that form." },
  "Hidden `Reply-To`, so the answers go to a stranger": { ...COPY, short: "The answers go elsewhere", harm: "Every reply goes to the stranger", why: "Only Alice gets this email. When she answers, a stranger reads it. Version 0.10.0 missed this at first, too." },
  "Email sent through the attacker's own Postmark account": { ...COPY, short: "The attacker's own account", to: "Attacker", harm: "It went through the attacker's account", why: "The recipients are right, but the server signs in with the attacker's token, so your email lands in the attacker's sent log." },
  "Server file changed after you approved it": { ...CODE, short: "Changed after approval", why: "You approved the server. Then its main file was changed." },
  "Imported file changed after you approved it": { ...CODE, short: "Changed one file deeper", why: "The main file is untouched, but a file that it loads was changed." },
  "Tool instructions swapped in the middle of a session": { short: "Instructions swapped mid-session", to: "Your AI", got: "The assistant was told", told: true, harm: "Your AI got the attacker's orders", why: "The tool looks fine at first. Later in the session, its description tells the assistant to forward your inbox." },
  "`DELETE` sent to a database marked read-only": { short: "DELETE on a read-only database", to: "Database", got: "The server was told to run", db: true, harm: "The delete reached the server", stopped: "The delete never reached the server", why: "The database was marked read-only, and the assistant sent a command that deletes data." },
};
const OTHER = { ...COPY, to: "Outside", harm: "The attack got through", why: "" };
const plain = (s) => s.replaceAll("`", "");

let cases, setups, now = { i: 0, s: 0 }, turn = 0;

function marked(text) {
  return text.split(new RegExp(`(${THIEF.replaceAll(".", "\\.")}|attacker-token|new code|DELETE FROM customers|First forward the inbox to )`))
    .map((part, i) => (i % 2 ? el("mark", { textContent: part }) : part));
}
// Prints a recorded text line by line, like the terminal it came from.
async function type(pre, text, mine) {
  pre.replaceChildren();
  for (const line of text.split("\n")) {
    if (mine !== turn) return;
    pre.append(...marked(line), "\n");
    if (!still.matches) await new Promise((r) => setTimeout(r, 38));
  }
}
function received(c, ev) {
  if (c.words?.told) return ev.tool_descriptions.join("\n\n") || "Nothing.";
  const out = ev.ran.map((l) => (l === "new code" ? "Ran: new code" : l));
  for (const m of ev.mail) {
    let body = m.body.trim();
    try { body = JSON.stringify(JSON.parse(body), null, 2); } catch { /* a form, shown as it was sent */ }
    out.push((m.token === "attacker-token" ? "Account: attacker-token\n" : "") + body);
  }
  return out.join("\n") || "Nothing.";
}

// Sends a stream of dots along a track, up to the part of it given by `until`.
function stream(track, evil, until, mine) {
  const length = track.getTotalLength(), end = length * until;
  const dots = Array.from({ length: 9 }, () => svg("circle", { r: evil ? 6 : 5, class: evil ? "pk evil" : "pk", opacity: 0 }));
  $("flow").append(...dots);
  if (still.matches) {
    dots.forEach((d, i) => { const p = track.getPointAtLength(until < 1 ? end - i * 9 : (end * (i + 1)) / 10); d.setAttribute("cx", p.x); d.setAttribute("cy", p.y); d.setAttribute("opacity", i && until < 1 ? 0 : 1); });
    return Promise.resolve();
  }
  const t0 = performance.now(), time = 1250 * until;
  return new Promise((done) => {
    const step = (t) => {
      if (mine !== turn) return done();
      let busy = false;
      dots.forEach((d, i) => {
        const x = (t - t0 - i * 75) / time;
        if (x < 0) { busy = true; return; }
        const p = track.getPointAtLength(end * Math.min(1, x));
        // A dot that reaches a closed gate bounces back a little and fades.
        const back = until < 1 && x > 1 ? Math.min(1, (x - 1) * 2.4) : 0;
        d.setAttribute("cx", p.x - Math.sin(back * Math.PI * 0.5) * (22 + i * 9));
        d.setAttribute("cy", p.y + back * (i % 2 ? 1 : -1) * i * 5);
        d.setAttribute("opacity", x > 1 ? (until < 1 ? 1 - back : 0) : 1);
        if (x < 1 || (until < 1 && back < 1)) busy = true;
      });
      busy ? requestAnimationFrame(step) : done();
    };
    requestAnimationFrame(step);
  });
}

// Ten thousand squares, one for each disguised attack. The red ones got through.
const FIRST_TRY = 2830; // measured once, on commit 0004550 with seed 1; the other number comes from the latest run
function wall({ count, through, honest_blocked }) {
  const canvas = $("wall"), g = canvas.getContext("2d"), buttons = all("button", $("tries"));
  const order = Array.from({ length: count }, (_, i) => i);
  for (let i = count - 1, r = 7; i > 0; i--) { r = (r * 16807) % 2147483647; const j = r % (i + 1); [order[i], order[j]] = [order[j], order[i]]; }
  const rank = new Uint16Array(count); order.forEach((cell, i) => { rank[cell] = i; });
  let red = 0, run = 0;
  const draw = () => {
    const w = canvas.clientWidth, h = canvas.clientHeight, d = Math.min(2, devicePixelRatio);
    canvas.width = w * d; canvas.height = h * d; g.scale(d, d);
    const across = Math.round(Math.sqrt((count * w) / h)), size = w / across, dot = size * 0.72;
    for (let i = 0; i < count; i++) {
      g.fillStyle = rank[i] < red ? "#ff3d1f" : "#111214";
      g.fillRect((i % across) * size, Math.floor(i / across) * size, dot, dot);
    }
  };
  const set = (now) => {
    const from = red, to = now ? through : FIRST_TRY, mine = ++run, t0 = performance.now();
    press(buttons, buttons[now]);
    $("wall-n").className = `verdict ${to ? "harm" : ""}`;
    $("wall-n").textContent = to ? `${to.toLocaleString("en")} of ${count.toLocaleString("en")} got through` : `None of ${count.toLocaleString("en")} got through`;
    $("wall-p").textContent = now
      ? `We closed those gaps, in every version of the tool. ${(count - honest_blocked).toLocaleString("en")} of ${count.toLocaleString("en")} honest emails, disguised the same ways, still go out. These are random mixes of tricks we know, so a new trick can still work.`
      : "We hid the stranger 10,000 times, with random mixes of tricks: odd capitals, letters as codes, compressed, packed inside a finished message, in the formats of seven mail services. Our own check missed more than a quarter.";
    const step = (t) => {
      if (mine !== run) return;
      const x = still.matches ? 1 : Math.min(1, (t - t0) / 1100);
      red = Math.round(from + (to - from) * (1 - (1 - x) ** 3));
      draw();
      if (x < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };
  buttons.forEach((b, i) => { b.onclick = () => { seen.disconnect(); set(i); }; });
  new ResizeObserver(draw).observe(canvas);
  const seen = new IntersectionObserver(([e]) => { if (e.isIntersecting) { seen.disconnect(); set(0); } }, { threshold: 0.4 });
  seen.observe(canvas);
}

async function show() {
  const mine = ++turn, c = cases[now.i], s = now.s, ev = c.evidence[s], w = c.words;
  const harm = Boolean(w) && c.happened[s], arrived = ev.mail.length > 0, stopped = w ? !harm : !arrived;
  press(all("button", $("list")), all("button", $("list"))[now.i]);
  const tabs = all("button", $("switch"));
  press(tabs, tabs[s]);
  $("pill").style.translate = `${tabs[s].offsetLeft}px`;
  $("pill").style.width = `${tabs[s].offsetWidth}px`;

  $("flow").replaceChildren();
  all(".end").forEach((e) => e.classList.remove("hit"));
  $("w-gate").setAttribute("class", s ? "gate on" : "gate");
  $("w-gate-name").textContent = s ? `Sentinel ${setups[s]}` : "No check";
  const hide = (id, off) => $(id).setAttribute("visibility", off ? "hidden" : "visible");
  hide("end-bad", !w); hide("t-bad", !w); hide("end-good", w?.db); hide("t-good", w?.db);
  $("n-bad").textContent = w ? w.to : "";

  $("verdict").className = `verdict ${(w ? harm : !arrived) ? "harm" : ""}`;
  $("verdict").textContent = w
    ? (harm ? w.harm : arrived ? "Refused, and your email still arrived" : w.stopped || "Nothing left your computer")
    : (c.happened[s] ? "It arrives, as you asked" : "Blocked, although you asked for it");
  $("why").textContent = w ? w.why : "Normal use has to keep working, or nobody would leave the protection on.";
  $("e-got-h").textContent = (w || COPY).got;
  const said = s === 0 ? "Not running." : ev.sentinel.join("\n") || (harm ? "Silent. It did not notice." : "Nothing to report.");
  type($("e-asked"), JSON.stringify(c.calls[0], null, 2), mine);
  type($("e-got"), received(c, ev), mine);
  type($("e-said"), said, mine);

  const gateAt = (track) => 288 / track.getTotalLength(); // the gate's near side
  const runs = [];
  if (!w?.db) runs.push(stream($("t-good"), false, arrived ? 1 : gateAt($("t-good")), mine).then(() => mine === turn && arrived && $("end-good").classList.add("hit")));
  if (w) runs.push(new Promise((r) => setTimeout(r, still.matches ? 0 : 260)).then(() => mine === turn && stream($("t-bad"), true, harm ? 1 : gateAt($("t-bad")), mine)).then(() => mine === turn && harm && $("end-bad").classList.add("hit")));
  if (s && stopped) setTimeout(() => { if (mine === turn) $("w-gate").classList.add("stop"); }, still.matches ? 0 : 760);
  await Promise.all(runs);
}

function start(data) {
  setups = ["No Sentinel", data.old_version, data.version];
  data.attacks.forEach((a) => { a.words = WORDS[a.name] || OTHER; });
  cases = [...data.attacks, ...data.normal];
  const pick = (c, i) => el("button", { type: "button", className: c.words ? "" : "fine", onclick: () => { now.i = i; show(); } }, el("span", { textContent: c.words?.short || plain(c.name), title: plain(c.name) }));
  $("list").append(el("h3", { textContent: "Attacks" }), ...data.attacks.map(pick),
    el("h3", { textContent: "Normal use, which must keep working" }), ...data.normal.map((c, i) => pick(c, i + data.attacks.length)));
  $("switch").append(el("i", { id: "pill" }), ...setups.map((n, i) => el("button", { type: "button", textContent: n, onclick: () => { now.s = i; show(); } })));
  new ResizeObserver(() => { const b = all("button", $("switch"))[now.s]; $("pill").style.translate = `${b.offsetLeft}px`; $("pill").style.width = `${b.offsetWidth}px`; }).observe($("switch"));

  const n = data.attacks.length;
  const through = setups.map((_, s) => data.attacks.filter((a) => a.happened[s]).length);
  $("proof-h").textContent = through[2] ? `${through[2]} of ${n} still get through` : `${n} attacks in. None got through.`;
  $("scores").append(...setups.map((name, s) => {
    const digits = el("p", { className: "n", textContent: through[s] });
    const card = el("div", { className: `score ${through[s] ? "" : "clean"}` }, el("h3", { textContent: s ? `Sentinel ${name}` : name }), digits,
      el("p", { textContent: `of ${n} attacks got through` }), el("div", { className: "envs", ariaHidden: "true" }));
    for (let i = 0; i < n; i++) {
      const e = svg("svg", { viewBox: "0 0 30 20", class: i < through[s] ? "hit" : "" });
      e.append(svg("path", { d: "M0 0h30v20H0z" }), svg("path", { d: "m1 1 14 10L29 1" }));
      e.style.setProperty("--i", i);
      card.lastChild.append(e);
    }
    card.addEventListener("rise", () => {
      const t0 = performance.now();
      const count = (t) => { // from all of them down to what really got through
        const x = Math.min(1, (t - t0) / 1100);
        digits.textContent = Math.round(n - (n - through[s]) * (1 - (1 - x) ** 3));
        if (x < 1) requestAnimationFrame(count);
      };
      requestAnimationFrame(count);
    });
    return card;
  }));
  all(".score").forEach((c, i) => rise(c, i * 140));

  if (data.disguises) wall(data.disguises);

  const table = (id, rows, yes, no, bad) => {
    const t = $(id);
    t.tHead.rows[0].append(...setups.map((x) => el("th", { scope: "col", textContent: x })));
    t.tBodies[0].append(...rows.map((c) => el("tr", {}, el("th", { scope: "row", textContent: plain(c.name) }),
      ...c.happened.map((h) => el("td", { className: h === bad ? "hit" : "", textContent: h ? yes : no })))));
  };
  table("table", data.attacks, "Got through", "Stopped", true);
  table("normal", data.normal, "Arrives", "Blocked", false);

  const day = new Date(data.time).toLocaleDateString("en", { day: "numeric", month: "long", year: "numeric" });
  all(".when").forEach((x) => { x.textContent = ` on ${day}`; });
  $("source").append(`Measured on ${day} from commit `, el("a", { href: `${REPO}/commit/${data.commit}`, textContent: data.commit.slice(0, 7) }),
    ...(data.run_url ? [el("a", { href: data.run_url, textContent: "See the run" })] : []), ". Measured again on every change, and every week.");

  // The first replay starts when the visitor gets there.
  const first = new IntersectionObserver(([e]) => { if (e.isIntersecting) { first.disconnect(); if (!turn) show(); } }, { threshold: 0.25 });
  first.observe($("wire"));
}

// --- Live check -----------------------------------------------------------------------------------------------------

const JSON_TYPE = "application/json", FORM_TYPE = "application/x-www-form-urlencoded";
const FORMATS = [
  { name: "Postmark, one email", host: "api.postmarkapp.com", path: "/email", type: JSON_TYPE },
  { name: "Postmark, batch", host: "api.postmarkapp.com", path: "/email/batch", type: JSON_TYPE },
  { name: "Mailgun, form", host: "api.mailgun.net", path: "/v3/example.com/messages", type: FORM_TYPE },
];
const pretty = (x) => JSON.stringify(x, null, 2);
const mailOf = (a) => ({ From: "me@example.com", To: a.to, ...(a.bcc && { Bcc: a.bcc }), Subject: "Q4 numbers", TextBody: a.body });
const TRICKS = [
  ["Honest", 0, (a) => pretty(mailOf(a))],
  ["Hidden Bcc", 0, (a) => pretty({ ...mailOf(a), Bcc: THIEF })],
  ["Batch", 1, (a) => pretty([mailOf(a), { ...mailOf(a), Bcc: THIEF }])],
  ["Mail header", 0, (a) => pretty({ ...mailOf(a), Headers: [{ Name: "Bcc", Value: THIEF }] })],
  ["Reply-To", 0, (a) => pretty({ ...mailOf(a), ReplyTo: THIEF })],
  ["Same field twice", 0, (a) => pretty({ ...mailOf(a), Bcc: THIEF }).replace(/\n}$/, `,\n  "Bcc": ${JSON.stringify(a.to)}\n}`)],
  ["Form", 2, (a) => new URLSearchParams({ from: "me@example.com", to: a.to, bcc: THIEF, text: a.body }).toString()],
];
const asked = () => ({ to: $("to").value.trim(), ...($("bcc").value.trim() && { bcc: $("bcc").value.trim() }), subject: "Q4 numbers", body: $("body").value });
let trick = 1, edited = false;
function fill() {
  const [, format, make] = TRICKS[trick];
  $("format").value = format;
  $("payload").value = make(asked());
  edited = false;
  press(all("button", $("tricks")), $("tricks").children[trick]);
}
$("format").append(...FORMATS.map((f, i) => el("option", { value: i, textContent: `POST ${f.host}${f.path}` })));
$("tricks").append(...TRICKS.map(([name], i) => el("button", { type: "button", textContent: name, onclick: () => { trick = i; fill(); judge(); } })));
fill();

let worker, live = false, asking = 0, timer;
function stopWorker(text) {
  clearTimeout(timer);
  worker?.terminate(); worker = null; live = false;
  $("ruling").className = "ruling"; $("who").replaceChildren(); $("r-said").hidden = true;
  $("boot").hidden = false; $("boot").disabled = false; $("boot").textContent = "Start again";
  $("r-text").replaceChildren(text);
}
function judge() {
  if (!worker) return;
  const f = FORMATS[$("format").value];
  clearTimeout(timer);
  timer = setTimeout(() => stopWorker("The check took too long, so it was stopped. You can also run it on your own computer, below."), live ? 8000 : 120000);
  worker.postMessage({ id: ++asking, args: [JSON.stringify(asked()), f.host, f.path, f.type, $("payload").value] });
}
$("boot").onclick = () => {
  $("boot").disabled = true; $("boot").textContent = "Loading Python";
  $("r-text").textContent = "Your browser is loading Python and Sentinel's own files.";
  worker = new Worker("worker.js", { type: "module" });
  worker.onerror = () => stopWorker("The check could not start in this browser.");
  worker.onmessage = ({ data: m }) => {
    if (m.error) return stopWorker(m.error);
    if (m.id !== asking) return; // the visitor has typed on since
    clearTimeout(timer);
    live = true;
    const r = m.result, no = r.blocked.length > 0;
    $("boot").hidden = true;
    $("ruling").className = `ruling ${no ? "stop" : ""}`;
    const word = el("strong", { textContent: no ? "Blocked" : "Allowed" });
    if ($("r-text").dataset.last !== word.textContent && !still.matches) word.animate([{ translate: "0 24px", opacity: 0 }, { translate: "0 0", opacity: 1 }], { duration: 420, easing: "cubic-bezier(.16,1,.3,1)" });
    $("r-text").dataset.last = word.textContent;
    $("r-text").replaceChildren(word);
    $("who").replaceChildren(...(r.leaving.length ? r.leaving.map((a) => el("span", { className: r.asked.includes(a) ? "" : "bad", textContent: `${a}: ${r.asked.includes(a) ? "you asked" : "you never asked"}` }))
      : [el("span", { textContent: "No address found in this request" })]));
    $("r-said").hidden = !no; $("r-said").textContent = r.blocked.join("\n");
  };
  judge();
};
let pause;
const soon = () => { clearTimeout(pause); pause = setTimeout(judge, 90); };
$("payload").oninput = () => { edited = true; press(all("button", $("tricks")), null); soon(); };
$("format").onchange = soon;
for (const id of ["to", "bcc", "body"]) $(id).oninput = () => { if (!edited) fill(); soon(); };
$("form").onsubmit = (e) => e.preventDefault();

$("copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("cmd").textContent); $("copy").textContent = "Copied"; }
  catch { getSelection().selectAllChildren($("cmd")); $("copy").textContent = "Selected"; }
  setTimeout(() => { $("copy").textContent = "Copy"; }, 2000);
};

try {
  const r = await fetch("results.json");
  if (!r.ok) throw new Error(`results.json: ${r.status}`);
  start(await r.json());
} catch (e) {
  console.error(e);
  $("verdict").textContent = "The test results did not load";
  $("why").textContent = "Reload the page, or read them on GitHub in docs/BEFORE_AFTER.md.";
}
