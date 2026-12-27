// Python in a worker, so that nothing a visitor types can freeze the page.
import { loadPyodide } from "./pyodide/pyodide.mjs";

const text = async (url) => {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.text();
};

const ready = (async () => {
  const py = await loadPyodide();
  py.FS.mkdirTree("/app/sentinel");
  for (const f of ["__init__.py", "invariants.py", "payloads.py", "redact.py"]) {
    py.FS.writeFile(`/app/sentinel/${f}`, await text(`./sentinel/${f}`));
  }
  py.FS.writeFile("/app/live.py", await text("./live.py"));
  py.runPython("import sys; sys.path.insert(0, '/app')");
  return py.pyimport("live").check;
})();

onmessage = async ({ data }) => {
  try {
    const check = await ready;
    postMessage({ id: data.id, result: JSON.parse(check(...data.args)) });
  } catch (e) {
    postMessage({ id: data.id, error: String(e.message || e).trim().split("\n").pop() });
  }
};
