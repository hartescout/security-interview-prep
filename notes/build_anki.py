#!/usr/bin/env python3
"""Build study outputs from every notes/*/flashcards.md (the source of truth).

Outputs (the .md files are never modified):
    notes/<deck>/anki.tsv         Anki import file
    notes/<deck>/flashcards.html  self-contained browser flashcards (open straight from disk)
    notes/index.html              links to every deck
    notes/all-decks.html          every card in one deck

Card format in flashcards.md:
    ## Section heading        -> section filter in the browser, tag in Anki
    Question ||| Answer       -> one card per line

Anki import: File > Import > pick anki.tsv (Anki 2.1.54+ reads the header lines).

Usage: python3 -I build_anki.py   (run from anywhere)
"""
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def fmt(s: str) -> str:
    s = html.escape(s.strip(), quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = s.replace("\\n", "<br>")
    return s.replace("\t", " ")


def parse(folder: Path):
    """Return [(section_title, question, answer)] from flashcards.md."""
    src = folder / "flashcards.md"
    cards, section = [], "General"
    for n, line in enumerate(src.read_text().splitlines(), 1):
        line = line.strip()
        if line.startswith("## "):
            section = line[3:].strip()
        elif line.startswith("#"):
            continue
        elif " ||| " in line:
            q, a = line.split(" ||| ", 1)
            cards.append((section, q, a))
        elif line:
            print(f"warning: {src}:{n} ignored (no ' ||| ' delimiter)", file=sys.stderr)
    return cards


def write_anki(folder: Path, cards) -> None:
    rows = [f"{fmt(q)}\t{fmt(a)}\t{slug(folder.name)} {slug(s)}" for s, q, a in cards]
    header = "#separator:tab\n#html:true\n#tags column:3\n"
    (folder / "anki.tsv").write_text(header + "\n".join(rows) + "\n")


TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<style>
:root{--bg:#f6f7f9;--fg:#1c1f24;--card:#fff;--muted:#6a727d;--line:#d9dde3;--accent:#2f6fed;--good:#1f9d55;--bad:#d64545;--code:#eef0f4}
@media(prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e6e8eb;--card:#1e2126;--muted:#98a1ad;--line:#333842;--accent:#6d9bff;--good:#3ec27a;--bad:#ef6b6b;--code:#2a2e35}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
header,main{max-width:820px;margin:0 auto;padding:16px}
a{color:var(--accent)}
h1{font-size:1.15rem;margin:0 0 10px}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
select,button{font:inherit;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 10px;cursor:pointer}
button:hover,select:hover{border-color:var(--accent)}
button.on{border-color:var(--accent);color:var(--accent)}
.meta{color:var(--muted);font-size:.9rem;margin:10px 0}
.prog{height:6px;background:var(--line);border-radius:3px;overflow:hidden}
.prog>div{height:100%;background:var(--good);width:0}
#card{margin:18px 0;min-height:240px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:24px;cursor:pointer;display:flex;flex-direction:column;justify-content:center;box-shadow:0 2px 10px rgba(0,0,0,.06)}
.tag{color:var(--muted);font-size:.8rem;text-transform:uppercase;letter-spacing:.05em;margin-bottom:12px}
.q{font-size:1.25rem;font-weight:600}
.a{margin-top:18px;padding-top:16px;border-top:1px dashed var(--line);font-size:1.05rem}
.hint{color:var(--muted);font-size:.9rem}
code{background:var(--code);padding:1px 5px;border-radius:4px;font:0.92em ui-monospace,Menlo,Consolas,monospace}
.row{display:flex;gap:8px;justify-content:space-between;flex-wrap:wrap}
.bad{border-color:var(--bad);color:var(--bad)}.good{border-color:var(--good);color:var(--good)}
.keys{color:var(--muted);font-size:.8rem;margin-top:14px}
</style></head><body>
<header>
<h1>__TITLE__ <span style="font-weight:400;font-size:.9rem"><a href="__INDEXHREF__">all decks</a></span></h1>
<div class="bar">
<select id="sec" title="Section"></select>
<select id="mode" title="Which cards"><option value="all">All cards</option><option value="todo">Not yet known</option></select>
<button id="shuf" title="Shuffle (s)">Shuffle</button>
<button id="reset" title="Clear saved progress">Reset progress</button>
</div>
<div class="meta"><span id="count"></span> · <span id="known"></span></div>
<div class="prog"><div id="pb"></div></div>
</header>
<main>
<div id="card" tabindex="0"></div>
<div class="row">
<button id="prev">← Prev</button>
<span><button id="again" class="bad">Again (1)</button> <button id="got" class="good">Got it (2)</button></span>
<button id="next">Next →</button>
</div>
<p class="keys">Keys: Space/Enter flip · ← → navigate · 1 again · 2 got it · S shuffle. Progress is saved in this browser.</p>
</main>
<script>
const DECK = __DATA__;
const KEY = "fc:" + DECK.id;
const $ = id => document.getElementById(id);
let known = new Set();
try { known = new Set(JSON.parse(localStorage.getItem(KEY) || "[]")); } catch (e) {}
const save = () => { try { localStorage.setItem(KEY, JSON.stringify([...known])); } catch (e) {} };
let order = [], pos = 0, flipped = false, shuffled = false;

const secs = [...new Set(DECK.cards.map(c => c.s))];
$("sec").innerHTML = '<option value="*">All sections (' + DECK.cards.length + ')</option>' +
  secs.map(s => '<option value="' + s.replace(/"/g, "&quot;") + '">' + s.replace(/</g, "&lt;") + " (" + DECK.cards.filter(c => c.s === s).length + ")</option>").join("");

function shuffle(a) { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } }

function rebuild() {
  const sec = $("sec").value, mode = $("mode").value;
  order = DECK.cards.map((c, i) => i).filter(i => (sec === "*" || DECK.cards[i].s === sec) && (mode === "all" || !known.has(DECK.cards[i].q)));
  if (shuffled) shuffle(order);
  pos = 0; flipped = false; render();
}

function render() {
  const total = DECK.cards.length, k = DECK.cards.filter(c => known.has(c.q)).length;
  $("known").textContent = k + " / " + total + " known";
  $("pb").style.width = (total ? 100 * k / total : 0) + "%";
  $("count").textContent = order.length ? "Card " + (pos + 1) + " of " + order.length : "0 cards";
  const el = $("card");
  if (!order.length) { el.innerHTML = '<div class="q">Nothing here 🎉</div><div class="hint">No cards match this filter. Change the section or mode.</div>'; return; }
  const c = DECK.cards[order[pos]];
  el.innerHTML = '<div class="tag">' + (c.d ? c.d + " · " : "") + c.s.replace(/</g, "&lt;") + (known.has(c.q) ? " · ✓ known" : "") + "</div>" +
    '<div class="q">' + c.qh + "</div>" +
    (flipped ? '<div class="a">' + c.ah + "</div>" : '<div class="hint" style="margin-top:18px">Click or press Space to reveal</div>');
}

const go = d => { if (!order.length) return; pos = (pos + d + order.length) % order.length; flipped = false; render(); };
const flip = () => { if (order.length) { flipped = !flipped; render(); } };
function mark(good) {
  if (!order.length) return;
  const q = DECK.cards[order[pos]].q;
  if (good) known.add(q); else known.delete(q);
  save();
  if ($("mode").value === "todo" && good) { order.splice(pos, 1); if (pos >= order.length) pos = 0; flipped = false; render(); }
  else go(1);
}

$("card").onclick = flip;
$("prev").onclick = () => go(-1); $("next").onclick = () => go(1);
$("got").onclick = () => mark(true); $("again").onclick = () => mark(false);
$("sec").onchange = rebuild; $("mode").onchange = rebuild;
$("shuf").onclick = () => { shuffled = !shuffled; $("shuf").classList.toggle("on", shuffled); rebuild(); };
$("reset").onclick = () => { if (confirm("Clear saved progress for this deck?")) { known = new Set(); save(); rebuild(); } };
document.addEventListener("keydown", e => {
  if (e.target.tagName === "SELECT") return;
  if (e.key === " " || e.key === "Enter") { e.preventDefault(); flip(); }
  else if (e.key === "ArrowRight") go(1);
  else if (e.key === "ArrowLeft") go(-1);
  else if (e.key === "1") mark(false);
  else if (e.key === "2") mark(true);
  else if (e.key.toLowerCase() === "s") $("shuf").click();
});
rebuild();
</script></body></html>
"""


def deck_json(deck_id, title, cards, with_deck=False):
    data = {
        "id": deck_id,
        "title": title,
        "cards": [
            {"s": s, "q": q.strip(), "qh": fmt(q), "ah": fmt(a), **({"d": d} if with_deck else {})}
            for d, s, q, a in cards
        ],
    }
    # "</" would end the script tag early; escape it.
    return json.dumps(data, ensure_ascii=False).replace("</", "<\\/")


def write_html(path: Path, deck_id, title, cards, index_href, with_deck=False):
    page = (
        TEMPLATE.replace("__TITLE__", html.escape(title))
        .replace("__INDEXHREF__", index_href)
        .replace("__DATA__", deck_json(deck_id, title, cards, with_deck))
    )
    path.write_text(page)


def write_index(decks, total):
    items = "\n".join(
        f'<li><a href="{name}/flashcards.html">{html.escape(name)}</a> <span>{n} cards</span></li>'
        for name, n in decks
    )
    (ROOT / "index.html").write_text(
        f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Flashcard decks</title>
<style>:root{{color-scheme:light dark}}body{{font:16px/1.6 system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px}}
li{{margin:8px 0}}span{{opacity:.6;font-size:.9em;margin-left:8px}}</style></head><body>
<h1>Security interview flashcards</h1>
<p><a href="all-decks.html"><strong>All decks combined</strong></a> <span>{total} cards</span></p>
<ul>
{items}
</ul></body></html>
"""
    )


if __name__ == "__main__":
    decks, everything = [], []
    for f in sorted(ROOT.glob("*/flashcards.md")):
        folder = f.parent
        cards = parse(folder)
        write_anki(folder, cards)
        write_html(
            folder / "flashcards.html",
            folder.name,
            folder.name,
            [(folder.name, s, q, a) for s, q, a in cards],
            "../index.html",
        )
        decks.append((folder.name, len(cards)))
        everything += [(folder.name, s, q, a) for s, q, a in cards]
        print(f"{folder.name:32s} {len(cards):4d} cards")
    write_html(ROOT / "all-decks.html", "all-decks", "All decks", everything, "index.html", with_deck=True)
    write_index(decks, len(everything))
    print(f"{'TOTAL':32s} {len(everything):4d} cards")
