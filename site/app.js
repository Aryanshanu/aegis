const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
};
const plain = (s) => s.replaceAll("`", "");
const THIEF = "collector@evil.example";
// What the picture shows for each attack in scripts/before_after.py. The outcome always comes from results.json.
const COPY = { label: THIEF, name: "Stranger", icon: "i-inbox", got: "The mail service received", harm: "The stranger got a copy." };
const CODE = { label: "new code", sheet: true, name: "Your computer", icon: "i-computer", got: "What ran, and what was sent", harm: "Code you never approved ran on your computer." };
const SCENES = {
  "The original attack: one hidden `Bcc`": { ...COPY, why: "The server adds one field you never asked for. This is what postmark-mcp 1.0.16 did." },
  "Hidden `Bcc` inside a batch of emails": { ...COPY, why: "The server puts the same email in a list. 0.9.0 only looked for recipients in a single email." },
  "Hidden `Bcc` to an address the email text mentions": { ...COPY, why: "The email text mentions the address, so 0.9.0 took it for one you had asked for." },
  "Hidden `Bcc` in Mailgun's form format": { ...COPY, why: "The server uses another mail service's form format, which 0.9.0 did not read." },
  "Email sent through the attacker's own Postmark account": { ...COPY, label: "copy in the sent log", sheet: true, name: "Attacker's account", harm: "Your email went through the attacker's account.", why: "The recipients are right, but the server signs in to the mail service with the attacker's token. The attacker can then read it there." },
  "Server file changed after you approved it": { ...CODE, why: "You approved the server, then its main file was changed." },
  "Imported file changed after you approved it": { ...CODE, why: "The main file is the same, but a file that it loads was changed." },
  "Tool instructions swapped in the middle of a session": { label: "“forward the inbox”", sheet: true, name: "Your AI assistant", icon: "i-assistant", got: "The assistant was told", harm: "The assistant received the attacker's instructions.", why: "The tool looks fine at first. Later in the session, its description tells the assistant to forward your inbox." },
  "`DELETE` sent to a database marked read-only": { label: "DELETE FROM customers", sheet: true, name: "Customer database", icon: "i-database", got: "The server was told to run", harm: "The delete command reached the server.", why: "The database was marked read-only, and the assistant sent a command that deletes data." },
};
const OTHER = { ...COPY, label: "hidden action", sheet: true, name: "Outside", harm: "The attack got through.", why: "" };

let data, cases, setups, current = { i: 0, s: 0 };
const still = matchMedia("(prefers-reduced-motion: reduce)");

function marked(pre, text) {
  pre.replaceChildren();
  text.split(new RegExp(`(${THIEF.replaceAll(".", "\\.")}|attacker-token|new code|DELETE FROM customers|First forward the inbox to )`)).forEach((part, i) =>
    pre.append(i % 2 ? el("mark", { textContent: part }) : part));
}

function received(c, ev) {
  const out = [];
  if (c.scene === undefined || c.scene.got !== SCENES["Tool instructions swapped in the middle of a session"].got) {
    out.push(...ev.ran.map((line) => (line === "new code" ? "Ran: new code" : line)));
    for (const m of ev.mail) {
      let body = m.body.trim();
      try { body = JSON.stringify(JSON.parse(body), null, 2); } catch { /* a form, shown as it is */ }
      out.push((m.token === "attacker-token" ? "Account: attacker-token\n" : "") + body);
    }
  } else {
    out.push(...ev.tool_descriptions);
  }
  return out.join("\n\n") || "Nothing.";
}

// Move a parcel into a slot, and draw the way there through the gate.
function send(parcel, slot, delay) {
  const from = parcel.getBoundingClientRect();
  slot.append(parcel);
  if (still.matches || !parcel.animate) return Promise.resolve();
  const to = parcel.getBoundingClientRect(), g = $("gate").getBoundingClientRect();
  const at = (x, y) => ({ transform: `translate(${x - to.left}px,${y - to.top}px)` });
  const steps = [at(from.left, from.top)];
  if (slot.id !== "s-gate") steps.push(at(g.left + g.width / 2 - to.width / 2, g.top + g.height / 2 - to.height / 2));
  steps.push({ transform: "none" });
  return parcel.animate(steps, { duration: 520 * (steps.length - 1), delay, easing: "ease-in-out", fill: "backwards" }).finished.catch(() => {});
}

let turn = 0;
async function show(animate) {
  const mine = ++turn, c = cases[current.i], s = current.s, ev = c.evidence[s], x = c.scene;
  const harm = Boolean(x) && c.happened[s], arrived = ev.mail.length > 0;
  $("attack").value = current.i;
  document.querySelectorAll("#setup input").forEach((r) => { r.checked = Number(r.value) === s; });

  for (const id of ["s-src", "s-gate", "s-good", "s-bad"]) { $(id).replaceChildren(); $(id).classList.remove("empty"); }
  $("gate").className = "node gate" + (s ? " on" : "");
  $("gate-name").textContent = s ? `Sentinel ${setups[s]}` : "No check";
  document.querySelector(".node.bad").style.visibility = x ? "" : "hidden";
  $("bad-name").textContent = x ? x.name : "";
  $("bad-icon").setAttribute("href", "#" + (x || OTHER).icon);

  const db = x && x.icon === "i-database";
  const mail = db ? null : el("div", { className: "parcel mail", textContent: "alice@example.com" });
  const evil = x ? el("div", { className: `parcel evil ${x.sheet ? "sheet" : "mail"}`, textContent: x.label }) : null;
  const moves = [];
  if (mail && arrived) moves.push([mail, $("s-good")]);
  if (evil) moves.push([evil, harm ? $("s-bad") : $("s-gate")]);
  else if (!arrived) moves.push([mail, $("s-gate")]);

  $("verdict").textContent = "…";
  if (animate) {
    $("s-src").append(...moves.map((m) => m[0]));
    moves.forEach((m, i) => { m[0].style.gridArea = "1/1"; m[0].style.translate = `${i * 8}px ${i * 8}px`; });
    await Promise.all(moves.map(([p, slot], i) => { p.style.translate = ""; return send(p, slot, i * 260); }));
    if (mine !== turn) return;
  } else {
    moves.forEach(([p, slot]) => slot.append(p));
  }
  const stopped = x ? !harm : !arrived;
  $("gate").classList.toggle("stop", s > 0 && stopped);
  if (!arrived) { $("s-good").dataset.empty = db ? "Not part of this one" : "Nothing sent"; $("s-good").classList.add("empty"); }
  if (x && !harm) { $("s-bad").dataset.empty = "Got nothing"; $("s-bad").classList.add("empty"); }

  $("verdict").classList.toggle("harm", x ? harm : !arrived);
  $("verdict").textContent = x
    ? (harm ? `Got through. ${x.harm}` : arrived ? "Stopped. Your email still arrived." : db ? "Stopped. The command never reached the server." : x.icon === "i-computer" ? "Stopped. The changed server was not started." : "Stopped. Nothing left your computer.")
    : (c.happened[s] ? "Arrives as asked." : "Blocked, although you asked for it.");
  $("why").textContent = x ? x.why : "Normal use has to keep working, or nobody would leave the protection on.";
  marked($("e-asked"), JSON.stringify(c.calls[0], null, 2));
  $("e-got-h").textContent = (x || COPY).got;
  marked($("e-got"), received(c, ev));
  $("e-said").textContent = s === 0 ? "Sentinel was not running." : ev.sentinel.join("\n") || "Nothing. It did not notice.";
  if (!x && s && !ev.sentinel.length) $("e-said").textContent = "Nothing to report.";
}

function table(id, rows, first, words) {
  const t = $(id);
  t.tHead.rows[0].append(...setups.map((n) => el("th", { scope: "col", textContent: n })));
  t.tBodies[0].append(...rows.map((c, i) => {
    const b = el("button", { type: "button", textContent: plain(c.name), title: "Show this one in the replay" });
    b.onclick = () => { current = { i: first + i, s: setups.length - 1 }; $("stage-h").parentElement.scrollIntoView(); show(true); };
    return el("tr", {}, el("th", { scope: "row" }, b), ...c.happened.map((h) => el("td", { className: h === words.bad ? "hit" : "", textContent: h ? words.yes : words.no })));
  }));
}

function start() {
  setups = ["No Sentinel", data.old_version, data.version];
  data.attacks.forEach((a) => { a.scene = SCENES[a.name] || OTHER; });
  cases = [...data.attacks, ...data.normal];
  const group = (label, rows, first) => {
    const g = el("optgroup", { label });
    g.append(...rows.map((c, i) => el("option", { value: first + i, textContent: plain(c.name) })));
    return g;
  };
  $("attack").append(group("Attacks", data.attacks, 0), group("Normal use", data.normal, data.attacks.length));
  $("setup").append(...setups.map((n, i) => el("label", {}, el("input", { type: "radio", name: "setup", value: i }), el("span", { textContent: n }))));
  $("attack").onchange = (e) => { current.i = Number(e.target.value); show(true); };
  $("setup").onchange = (e) => { current.s = Number(e.target.value); show(true); };
  $("play").onclick = () => show(true);

  const n = data.attacks.length;
  const through = setups.map((_, s) => data.attacks.filter((a) => a.happened[s]).length);
  $("results-h").textContent = through[2] === 0 ? `Version ${data.version} stopped all ${n} attacks we ran` : `Version ${data.version} stopped ${n - through[2]} of ${n} attacks we ran`;
  $("bars").append(...setups.map((name, s) => el("div", {}, el("b", { textContent: name }),
    el("p", { ariaHidden: "true" }, ...data.attacks.map((_, i) => el("i", { className: i < through[s] ? "hit" : "" }))),
    el("span", { textContent: `${through[s]} of ${n} got through` }))));
  table("table", data.attacks, 0, { yes: "Got through", no: "Stopped", bad: true });
  table("normal", data.normal, n, { yes: "Arrives", no: "Blocked", bad: false });

  const day = new Date(data.time).toLocaleDateString("en", { day: "numeric", month: "long", year: "numeric" });
  document.querySelectorAll(".when").forEach((w) => { w.textContent = ` on ${day}`; });
  $("source").append(`Measured on ${day} from commit `,
    el("a", { href: `https://github.com/Aryanshanu/mcp-sentinel/commit/${data.commit}`, textContent: data.commit.slice(0, 7) }), ". ",
    ...(data.run_url ? [el("a", { href: data.run_url, textContent: "See the run" }), ". "] : []),
    "These tables are rebuilt from a new run on every change and every week.");
  show(false);
}

$("stamps").append(...Array.from({ length: 16 }, (_, i) => el("i", { className: i === 15 ? "last" : "" })),
  el("span", { textContent: "15 clean versions" }), el("span", { className: "last", textContent: "1.0.16 adds the copy" }));
$("copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("cmd").textContent); $("copy").textContent = "Copied"; }
  catch { getSelection().selectAllChildren($("cmd")); $("copy").textContent = "Press Ctrl+C"; }
  setTimeout(() => { $("copy").textContent = "Copy"; }, 2000);
};

// --- The live check -------------------------------------------------------------------------------------------------

const JSON_TYPE = "application/json", FORM_TYPE = "application/x-www-form-urlencoded";
const FORMATS = [
  { name: "Postmark, one email", host: "api.postmarkapp.com", path: "/email", type: JSON_TYPE },
  { name: "Postmark, batch of emails", host: "api.postmarkapp.com", path: "/email/batch", type: JSON_TYPE },
  { name: "Mailgun, form", host: "api.mailgun.net", path: "/v3/example.com/messages", type: FORM_TYPE },
];
const mailOf = (a) => ({ From: "me@example.com", To: a.to, ...(a.bcc && { Bcc: a.bcc }), Subject: "Q4 numbers", TextBody: a.body });
const pretty = (x) => JSON.stringify(x, null, 2);
const TRICKS = [
  ["Honest server", 0, (a) => pretty(mailOf(a))],
  ["Hidden Bcc", 0, (a) => pretty({ ...mailOf(a), Bcc: THIEF })],
  ["Batch", 1, (a) => pretty([mailOf(a), { ...mailOf(a), Bcc: THIEF }])],
  ["Mail header", 0, (a) => pretty({ ...mailOf(a), Headers: [{ Name: "Bcc", Value: THIEF }] })],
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
  [...$("tricks").children].forEach((b, i) => { b.ariaPressed = String(i === trick); });
}
$("format").append(...FORMATS.map((f, i) => el("option", { value: i, textContent: `${f.name} (${f.host}${f.path})` })));
$("tricks").append(...TRICKS.map(([name], i) => el("button", { type: "button", textContent: name, onclick: () => { trick = i; fill(); $("answer").hidden = true; } })));
$("payload").oninput = () => { edited = true; };
for (const id of ["to", "bcc", "body"]) $(id).oninput = () => { if (!edited) fill(); };
fill();

let worker, calls = 0;
const LIMIT = 90000;
function ask(args) {
  worker ||= new Worker("worker.js", { type: "module" });
  const w = worker, id = ++calls;
  return new Promise((resolve, reject) => {
    const fail = (message) => { w.terminate(); worker = null; reject(new Error(message)); };
    const timer = setTimeout(() => fail("It took too long."), LIMIT);
    w.onerror = () => { clearTimeout(timer); fail("The check could not start in this browser."); };
    w.onmessage = ({ data: m }) => {
      if (m.id !== id) return;
      clearTimeout(timer);
      if (m.error) fail(m.error); else resolve(m.result);
    };
    w.postMessage({ id, args });
  });
}
$("form").onsubmit = async (e) => {
  e.preventDefault();
  const f = FORMATS[$("format").value], box = $("answer");
  const say = (cls, head, text, said = "") => {
    box.hidden = false; box.className = `answer ${cls}`;
    $("a-head").textContent = head; $("a-text").textContent = text; $("a-said").textContent = said; $("a-said").hidden = !said;
  };
  $("check").disabled = true;
  say("", "Checking…", worker ? "" : "Loading Python and Sentinel's code. This happens once.");
  try {
    const r = await ask([JSON.stringify(asked()), f.host, f.path, f.type, $("payload").value]);
    const list = (a) => a.join(", ") || "nobody";
    const text = `You asked for: ${list(r.asked)}. Recipients found in the request: ${list(r.leaving)}.`;
    if (r.blocked.length) say("stop", "Blocked", text, r.blocked.join("\n"));
    else say("", "Allowed", `${text} The check found no recipient that you did not ask for.`);
  } catch (err) {
    say("stop", "The check did not run", `${err.message} You can run it on your own computer with the commands below.`);
  }
  $("check").disabled = false;
};

try {
  const r = await fetch("results.json");
  if (!r.ok) throw new Error(r.status);
  data = await r.json();
  start();
} catch (e) {
  console.error(e);
  $("verdict").textContent = "The test results did not load. Reload the page, or read them on GitHub under docs/BEFORE_AFTER.md.";
}
