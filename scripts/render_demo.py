"""Draws docs/assets/demo.svg, the animated scoreboard in the README, from a saved run. Nothing in it is typed by hand.

    python scripts/before_after.py --json run.json
    python scripts/render_demo.py run.json
"""

from __future__ import annotations

import json
import sys
from html import escape
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "docs" / "assets" / "demo.svg"
ROW, TOP, LEFT, COLUMNS = 30, 142, 36, (620, 770, 920)
LOOP = 16.0  # seconds


def main() -> int:
    run = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    style, body = [], []

    def text(x: int, y: int, content: str, kind: str, at: float) -> None:
        name = f"a{round(at * 100)}"
        rule = f"@keyframes {name}{{0%,{at / LOOP:.2%}{{opacity:0}}{(at + .15) / LOOP:.2%},97%{{opacity:1}}100%{{opacity:0}}}}.{name}{{animation:{name} {LOOP}s infinite}}"
        if rule not in style:
            style.append(rule)
        body.append(f'<text x="{x}" y="{y}" class="{kind} {name}">{escape(content)}</text>')

    text(LEFT, 84, "$ python scripts/before_after.py", "cmd", 0.3)
    for x, title in zip(COLUMNS, ("No Sentinel", run["old_version"], run["version"])):
        text(x, 122, title, "dim", 1.0)
    y, at = TOP, 1.3
    for group, yes, no, bad in ((run["attacks"], "got through", "stopped", True), (run["normal"], "arrives", "blocked", False)):
        for case in group:
            y += ROW
            text(LEFT, y, case["name"].replace("`", ""), "name", at)
            for i, (x, happened) in enumerate(zip(COLUMNS, case["happened"])):
                text(x, y, yes if happened else no, "bad" if happened == bad else "good", at + 0.25 + i * 0.2)
            at += 0.42
        y += 16
    said = next(line for line in run["attacks"][1]["evidence"][2]["sentinel"])
    y += ROW
    text(LEFT, y, "What Sentinel says about the second one:", "dim", at + 0.5)
    first, second = said.split(" Unrequested ")
    text(LEFT, y + 27, first, "bad", at + 0.9)
    text(LEFT, y + 52, "Unrequested " + second, "name", at + 0.9)
    height = y + 84

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1060 {height}" role="img" aria-label="Terminal: all nine attacks get through without Sentinel, and the scoreboard shows which ones each version stops">
<style>text{{font:16px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre}}.cmd{{fill:#fff;font-weight:600}}.name{{fill:#d9dce2}}.dim{{fill:#a5a9b3}}.bad{{fill:#ff6a50}}.good{{fill:#fff;font-weight:600}}
{"".join(style)}
@media(prefers-reduced-motion:reduce){{text{{animation:none!important}}}}</style>
<rect width="1060" height="{height}" rx="16" fill="#111214"/><circle cx="34" cy="30" r="6" fill="#ff3d1f"/><circle cx="54" cy="30" r="6" fill="#4d5159"/><circle cx="74" cy="30" r="6" fill="#4d5159"/>
{chr(10).join(body)}
</svg>
''', encoding="utf-8", newline="\n")
    print("Wrote", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
