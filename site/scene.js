// The 3D story at the top of the page. One scroll position drives everything, so scrolling back plays it in reverse.
import * as THREE from "./three/three.module.js";

const RED = 0xff3d1f, INK = 0x111214, GROUND = 0xe4e6ea;
const W = 2.4, H = 1.56, D = 0.05;
const clamp = (x) => Math.min(1, Math.max(0, x));
const ease = (x) => x * x * x * (x * (6 * x - 15) + 10);
const mix = (a, b, t) => a + (b - a) * t;

// Each row is one step of the story. Between rows, every number is blended.
//  cam: camera position   look: where it points   pair: x and turn of the email   gap: how far the copy sits behind it
//  slide: how far the copy sticks out sideways   past: the 15 clean versions   gate: Sentinel   evil: size of the copy
const KEYS = [
  { cam: [0, 0.5, 8.2], look: [0, 0.05, 0], x: -0.6, turn: -0.5, gap: 0.55, slide: 0.62, past: 0, gate: 0, evil: 1 },
  { cam: [0, 0.0, 6.2], look: [0, 0, 0], x: 0, turn: 0, gap: 0.12, slide: 0, past: 0, gate: 0, evil: 1 },
  { cam: [0, 0.7, 7.6], look: [0, 0, 0], x: -0.95, turn: -0.98, gap: 1.6, slide: 0, past: 0, gate: 0, evil: 1 },
  { cam: [3.7, 2.5, 7.4], look: [0.2, 0.0, -2.6], x: 0, turn: 0, gap: 0.3, slide: 0.3, past: 1, gate: 0, evil: 1 },
  { cam: [3.6, 1.5, 9.6], look: [0, 0.2, 0], x: -1.15, turn: 0.95, gap: 0.42, slide: 0.32, past: 0, gate: 1, evil: 1 },
  { cam: [3.6, 1.5, 9.6], look: [0, 0.2, 0], x: 1.05, turn: 0.95, gap: 0.1, slide: 0, past: 0, gate: 1, evil: 0 },
];

function face(address, evil) {
  const c = document.createElement("canvas");
  c.width = 1200; c.height = 780;
  const g = c.getContext("2d");
  g.fillStyle = evil ? "#ff3d1f" : "#ffffff";
  g.fillRect(0, 0, 1200, 780);
  const ink = evil ? "#3d0a00" : "#111214";
  g.strokeStyle = evil ? "#c92a0f" : "#d3d6dc"; g.lineWidth = 5;
  g.beginPath(); g.moveTo(0, 0); g.lineTo(600, 420); g.lineTo(1200, 0); g.stroke();
  g.fillStyle = ink;
  g.font = "500 40px Geist, sans-serif"; g.fillText(evil ? "Bcc" : "To", 76, 596);
  g.font = "620 74px Geist, sans-serif"; g.fillText(address, 76, 684);
  const t = new THREE.CanvasTexture(c);
  t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8;
  t.repeat.set(1 / W, 1 / H); t.offset.set(0.5, 0.5); // extruded shapes use their own x and y as texture coordinates
  return t;
}

function paper() {
  const s = new THREE.Shape(), x = W / 2, y = H / 2, r = 0.05;
  s.moveTo(-x + r, -y); s.lineTo(x - r, -y); s.quadraticCurveTo(x, -y, x, -y + r); s.lineTo(x, y - r); s.quadraticCurveTo(x, y, x - r, y);
  s.lineTo(-x + r, y); s.quadraticCurveTo(-x, y, -x, y - r); s.lineTo(-x, -y + r); s.quadraticCurveTo(-x, -y, -x + r, -y);
  const g = new THREE.ExtrudeGeometry(s, { depth: D, bevelEnabled: true, bevelSize: 0.008, bevelThickness: 0.008, bevelSegments: 2 });
  g.translate(0, 0, -D / 2);
  return g;
}

export async function startScene(canvas, story, onProgress) {
  await document.fonts.load("620 74px Geist").catch(() => {});
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true });
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFShadowMap;
  const scene = new THREE.Scene();
  scene.background = new THREE.Color(GROUND);
  scene.fog = new THREE.Fog(GROUND, 10, 24);
  const camera = new THREE.PerspectiveCamera(34, 1, 0.1, 60);

  scene.add(new THREE.HemisphereLight(0xffffff, 0xc4c9d4, 1.8));
  const sun = new THREE.DirectionalLight(0xffffff, 2.3);
  sun.position.set(-4, 8, 6); sun.castShadow = true;
  sun.shadow.mapSize.set(1024, 1024); sun.shadow.radius = 7; sun.shadow.bias = -0.0006;
  Object.assign(sun.shadow.camera, { left: -8, right: 8, top: 7, bottom: -7, near: 1, far: 30 });
  const fill = new THREE.DirectionalLight(0xffffff, 1.3); // keeps letters bright when they turn to the right
  fill.position.set(6, 3, 5);
  scene.add(sun, fill);

  const floor = new THREE.Mesh(new THREE.PlaneGeometry(80, 80), new THREE.ShadowMaterial({ opacity: 0.17 }));
  floor.rotation.x = -Math.PI / 2; floor.position.y = -1.5; floor.receiveShadow = true;
  scene.add(floor);

  const world = new THREE.Group(); // moved sideways or up, to leave room for the text
  scene.add(world);
  const geometry = paper();
  const letter = (address, evil) => {
    const m = new THREE.Mesh(geometry, [new THREE.MeshStandardMaterial({ map: face(address, evil), roughness: 0.72 }),
      new THREE.MeshStandardMaterial({ color: evil ? 0xd92d12 : 0xeceef1, roughness: 0.8 })]);
    m.castShadow = m.receiveShadow = true;
    return m;
  };
  const good = letter("alice@example.com", false), evil = letter("collector@evil.example", true);
  const pair = new THREE.Group();
  pair.add(good, evil);
  world.add(pair);

  const past = Array.from({ length: 15 }, (_, i) => {
    const m = new THREE.Mesh(geometry, good.material);
    m.castShadow = true; m.position.set(0, 0, -0.75 * (i + 1));
    world.add(m);
    return m;
  });

  const gate = new THREE.Group();
  const dark = new THREE.MeshStandardMaterial({ color: INK, roughness: 0.32, metalness: 0.25 });
  for (const [w, h, d, x, y, z] of [[0.3, 3.5, 0.3, 0, 0.25, -1.65], [0.3, 3.5, 0.3, 0, 0.25, 1.65], [0.3, 0.3, 3.6, 0, 2.0, 0]]) {
    const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), dark);
    m.position.set(x, y, z); m.castShadow = true;
    gate.add(m);
  }
  const beam = new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.9 });
  const scan = new THREE.Mesh(new THREE.BoxGeometry(0.05, 0.05, 3.0), beam);
  const veilMat = new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.2, side: THREE.DoubleSide, depthWrite: false });
  const veil = new THREE.Mesh(new THREE.PlaneGeometry(3.0, 3.35), veilMat);
  veil.rotation.y = Math.PI / 2; veil.position.y = 0.18;
  gate.add(scan, veil);
  world.add(gate);

  let wide = true;
  function resize() {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    renderer.setPixelRatio(Math.min(devicePixelRatio, w < 700 ? 1.6 : 1.75));
    renderer.setSize(w, h, false);
    wide = w > 700;
    camera.aspect = w / h;
    camera.fov = wide ? Math.max(34, 34 * Math.min(1.35, 1.55 / camera.aspect)) : 52;
    // Shift the picture, not the objects, so that the perspective stays the same beside or above the text.
    camera.setViewOffset(w, h, wide ? -w * 0.225 : 0, wide ? 0 : h * 0.2, w, h);
    camera.updateProjectionMatrix();
    draw(performance.now());
  }

  const red = new THREE.Color(RED), white = new THREE.Color(0xffffff), paint = new THREE.Color();
  let shown = 0, visible = true;
  const target = () => clamp(-story.getBoundingClientRect().top / (story.offsetHeight - innerHeight)) * (KEYS.length - 1);

  function draw(now) {
    const i = Math.min(KEYS.length - 2, Math.floor(shown)), a = KEYS[i], b = KEYS[i + 1];
    const t = ease(clamp((shown - i - 0.12) / 0.76)); // rest a little at every step
    const k = (name) => mix(a[name], b[name], t), v = (name, j) => mix(a[name][j], b[name][j], t);
    const s = still.matches ? 0 : now / 1000;

    camera.position.set(v("cam", 0), v("cam", 1), v("cam", 2) * (wide ? 1 : 1.12));
    camera.lookAt(v("look", 0), v("look", 1), v("look", 2));

    const hero = clamp(1 - shown * 2), breathe = Math.sin(s * 1.1);
    pair.position.set(k("x"), breathe * 0.05, 0);
    pair.rotation.set(Math.sin(s * 0.7) * 0.02, k("turn") + Math.sin(s * 0.5) * 0.035, Math.sin(s * 0.6) * 0.015);
    const peek = still.matches ? 1 : 0.5 - 0.5 * Math.cos(Math.min(s, 1e9) * 0.9);
    evil.position.set(k("slide") * mix(1, 0.35 + peek * 1.1, hero), k("slide") * 0.55, -k("gap"));
    evil.rotation.z = -0.09 * k("slide");
    const size = k("evil");
    evil.visible = size > 0.01;
    evil.scale.setScalar(Math.max(size, 0.001));
    evil.position.y -= (1 - size) * 2.2; // refused: it drops
    evil.rotation.x = (1 - size) * 1.6;

    past.forEach((m, n) => {
      const p = ease(clamp(k("past") * 2.1 - n * 0.075));
      m.visible = p > 0.01; m.scale.setScalar(Math.max(p, 0.001)); m.position.y = (1 - p) * -1.2;
    });

    const g = k("gate");
    gate.visible = g > 0.01;
    gate.position.y = mix(5.2, 0, ease(clamp(g * 1.15)));
    // Red while the copy waits at the gate, white once it is gone.
    const alarm = clamp(1 - Math.abs(shown - 4) * 2.4);
    paint.copy(white).lerp(red, alarm);
    beam.color.copy(paint); veilMat.color.copy(paint);
    veilMat.opacity = 0.16 + alarm * (0.3 + 0.12 * Math.sin(s * 6));
    scan.position.y = 0.18 + Math.sin(s * 1.7) * 1.55;
    renderer.render(scene, camera);
  }

  function frame(now) {
    if (!visible) return;
    const goal = still.matches ? Math.round(target()) : target();
    const moved = Math.abs(goal - shown) > 0.0005;
    shown = still.matches ? goal : shown + (goal - shown) * 0.11;
    onProgress(shown);
    if (moved || !still.matches) draw(now);
    requestAnimationFrame(frame);
  }
  shown = target();
  new ResizeObserver(resize).observe(canvas);
  const seen = new IntersectionObserver(([e]) => {
    const was = visible; visible = e.isIntersecting;
    if (visible && !was) requestAnimationFrame(frame);
  });
  seen.observe(story);
  resize();
  requestAnimationFrame(frame);
}
