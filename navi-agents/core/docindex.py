"""Documentation index — every brief, README and guide the Ensemble ships, as searchable text, so an
MCP client (or the console) can hold a conversation with the documentation.

Sources (all inside the repo; nothing is fetched):
  brief    web/hounds/<id>.html        the one-pager for each specialist
  readme   agents/<id>/README.md       each specialist's README
  guide    docs/*/index.html, docs/security-brief/*.html (newest), the specialist tour
  doc      README.md, INSTALL.md, BYO_MODEL.md, HOUNDS-MCP.md, CONTRIBUTING.md, *_SPEC.md,
           MCP_IMPROVEMENT_LOG.md, SBOM.md (this folder) and the repo-root README.md

Each document is split into sections at its headings (h1–h4 / #–####). Text is extracted with the
stdlib HTML parser (scripts, styles, nav and print buttons dropped). The index is rebuilt for a file
only when its mtime changes, so it is always current and costs a stat() per file per call.

Doc ids are stable names from the index ("brief:cisakev", "readme:argos", "guide:data-guide",
"doc:INSTALL"); callers never pass a path, so nothing outside these files can be read.
"""
import html
import math
import os
import re
import threading
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(ROOT)
_LOCK = threading.Lock()
_CACHE = {}                        # path -> (mtime, doc)
_TOKEN = re.compile(r"[a-z0-9]+(?:[._][a-z0-9]+)*")          # hyphens split: post-quantum → post, quantum
_STOP = set("a an and are as at be by can do does for from has have how i if in into is it its of on "
            "or so that the their them then there these this to was what when where which who why will "
            "with you your my we our not no".split())
_SKIP_TAGS = {"script", "style", "noscript", "svg", "button", "nav", "template"}
_HEAD = {"h1": 1, "h2": 2, "h3": 3, "h4": 4}
_BLOCK = {"p", "li", "div", "tr", "br", "section", "article", "table", "ul", "ol", "dd", "dt", "pre",
          "blockquote", "figcaption", "summary", "details", "header", "footer"}


class _Html(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.sections = "", []
        self._skip, self._in_title, self._head = 0, False, None
        self._cur = {"heading": "", "level": 0, "anchor": "", "text": []}

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP_TAGS:
            self._skip += 1
            return
        if tag == "title":
            self._in_title = True
        elif tag in _HEAD and not self._skip:
            self._flush()
            self._head = {"heading": [], "level": _HEAD[tag], "anchor": dict(attrs).get("id") or ""}
        elif tag in _BLOCK and not self._skip:
            self._cur["text"].append("\n")
        elif tag == "td" and not self._skip:
            self._cur["text"].append(" · ")

    def handle_endtag(self, tag):
        if tag in _SKIP_TAGS:
            self._skip = max(0, self._skip - 1)
        elif tag == "title":
            self._in_title = False
        elif tag in _HEAD and self._head is not None:
            h = " ".join("".join(self._head["heading"]).split())
            self._cur = {"heading": h, "level": self._head["level"], "anchor": self._head["anchor"], "text": []}
            self._head = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data
            return
        if self._skip:
            return
        if self._head is not None:
            self._head["heading"].append(data)
        else:
            self._cur["text"].append(data)

    def _flush(self):
        t = _clean("".join(self._cur["text"]))
        if t or self._cur["heading"]:
            self.sections.append({"heading": self._cur["heading"], "level": self._cur["level"],
                                  "anchor": self._cur["anchor"], "text": t})

    def close(self):
        super().close()
        self._flush()


def _clean(t):
    t = re.sub(r"[ \t\r\f\v]+", " ", t)
    t = re.sub(r" *\n[ \n]*", "\n", t)
    return t.strip()


def _md_sections(text):
    out, cur = [], {"heading": "", "level": 0, "anchor": "", "text": []}
    fence = False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            fence = not fence
        m = None if fence else re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            if cur["heading"] or "".join(cur["text"]).strip():
                out.append(dict(cur, text=_clean("\n".join(cur["text"]))))
            h = m.group(2).strip().strip("#").strip()
            cur = {"heading": h, "level": len(m.group(1)),
                   "anchor": re.sub(r"[^a-z0-9]+", "-", h.lower()).strip("-"), "text": []}
        else:
            cur["text"].append(line)
    if cur["heading"] or "".join(cur["text"]).strip():
        out.append(dict(cur, text=_clean("\n".join(cur["text"]))))
    return out


def _agent_names():
    try:
        from . import discovery
        return {r["id"]: r["meta"] for r in discovery.discover()}
    except Exception:
        return {}


def _sources():
    """[(doc_id, kind, path, agent)] — every file the index covers, in a stable order."""
    out = []
    hd = os.path.join(ROOT, "web", "hounds")
    if os.path.isdir(hd):
        for f in sorted(os.listdir(hd)):
            if f.endswith(".html"):
                out.append(("brief:" + f[:-5], "brief", os.path.join(hd, f), f[:-5]))
    ad = os.path.join(ROOT, "agents")
    if os.path.isdir(ad):
        for a in sorted(os.listdir(ad)):
            p = os.path.join(ad, a, "README.md")
            if os.path.isfile(p) and not a.startswith("_"):
                out.append(("readme:" + a, "readme", p, a))
    dd = os.path.join(ROOT, "docs")
    if os.path.isdir(dd):
        for g in sorted(os.listdir(dd)):
            p = os.path.join(dd, g, "index.html")
            if os.path.isfile(p):
                out.append(("guide:" + g, "guide", p, None))
        sb = os.path.join(dd, "security-brief")
        if os.path.isdir(sb):
            cur = [f for f in os.listdir(sb) if f.endswith(".html") and not re.search(r"\d{4}-\d{2}-\d{2}", f)]
            for f in sorted(cur)[:1]:
                out.append(("guide:security-brief", "guide", os.path.join(sb, f), None))
    for f in sorted(os.listdir(ROOT)):
        if f.endswith(".md") and f not in ("CHANGELOG.md", "RENAME_REPORT.md"):
            out.append(("doc:" + f[:-3], "doc", os.path.join(ROOT, f), None))
    rr = os.path.join(REPO, "README.md")
    if os.path.isfile(rr):
        out.append(("doc:repo-README", "doc", rr, None))
    return out


def _load(doc_id, kind, path, agent):
    with open(path, encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    if path.endswith(".html"):
        p = _Html()
        p.feed(raw)
        p.close()
        title = " ".join(html.unescape(p.title).split()) or doc_id
        secs = p.sections
    else:
        secs = _md_sections(raw)
        title = next((s["heading"] for s in secs if s["level"] == 1), "") or os.path.basename(path)
    # fold tiny heading-only sections into the next one, number them
    merged = []
    for s in secs:
        if merged and not merged[-1]["text"] and merged[-1]["level"] and s["level"] > merged[-1]["level"]:
            merged[-1]["text"] = s["heading"] + "\n" + s["text"] if s["heading"] else s["text"]
            continue
        merged.append(dict(s))
    for i, s in enumerate(merged):
        s["n"] = i
        s["tokens"] = _tokens(s["heading"] + " " + s["heading"] + " " + s["text"])
    rel = os.path.relpath(path, REPO)
    text_len = sum(len(s["text"]) for s in merged)
    return {"id": doc_id, "kind": kind, "agent": agent, "title": title, "path": rel,
            "url": ("/" + os.path.relpath(path, ROOT).replace(os.sep, "/")) if path.startswith(ROOT) else None,
            "sections": merged, "chars": text_len}


def _tokens(t):
    return [w for w in _TOKEN.findall(t.lower()) if w not in _STOP]


def index():
    """{doc_id: doc} — rebuilt per file when its mtime changes."""
    docs = {}
    with _LOCK:
        seen = set()
        for doc_id, kind, path, agent in _sources():
            seen.add(path)
            try:
                mt = os.path.getmtime(path)
            except OSError:
                continue
            hit = _CACHE.get(path)
            if not hit or hit[0] != mt:
                try:
                    hit = (mt, _load(doc_id, kind, path, agent))
                except Exception as _e:
                    from .errors import swallowed
                    swallowed(_e)
                    continue
                _CACHE[path] = hit
            docs[doc_id] = hit[1]
        for p in [p for p in _CACHE if p not in seen]:
            _CACHE.pop(p, None)
    return docs


def listing(agent=None, kind=None):
    names = _agent_names()
    out = []
    for d in index().values():
        if agent and d["agent"] != agent:
            continue
        if kind and d["kind"] != kind:
            continue
        m = names.get(d["agent"] or "") or {}
        out.append({"doc": d["id"], "kind": d["kind"], "agent": d["agent"],
                    "specialist": m.get("name") if m else None, "codename": (m.get("codename") or None) if m else None,
                    "title": d["title"], "path": d["path"], "url": d["url"], "chars": d["chars"],
                    "sections": [s["heading"] for s in d["sections"] if s["heading"]][:40]})
    order = {"brief": 0, "readme": 1, "guide": 2, "doc": 3}
    out.sort(key=lambda x: (order.get(x["kind"], 9), x["doc"]))
    return out


def for_agent(agent):
    return [x for x in listing(agent=agent)]


def read(doc_id, section=None, max_chars=60000):
    """One document as text (sections joined with their headings), or one section — `section` is a
    section number or a heading (case-insensitive substring). Over max_chars the text is cut and says
    so, with the section list to read the rest by section."""
    d = index().get(doc_id)
    if d is None:
        return None
    secs = d["sections"]
    if section not in (None, ""):
        pick = None
        if isinstance(section, int) or (isinstance(section, str) and section.isdigit()):
            i = int(section)
            pick = [s for s in secs if s["n"] == i]
        else:
            q = str(section).lower()
            pick = [s for s in secs if q in (s["heading"] or "").lower()][:3]
        secs = pick or []
    parts = []
    for s in secs:
        h = ("#" * max(1, s["level"]) + " " + s["heading"] + "\n") if s["heading"] else ""
        parts.append(h + s["text"])
    text = "\n\n".join(parts)
    cut = len(text) > max_chars
    return {"doc": d["id"], "kind": d["kind"], "agent": d["agent"], "title": d["title"], "path": d["path"],
            "url": d["url"], "text": text[:max_chars], "chars": len(text), "truncated": cut or None,
            "sections": [{"n": s["n"], "heading": s["heading"], "chars": len(s["text"])}
                         for s in d["sections"] if s["heading"]],
            "matched_sections": len(secs) if section not in (None, "") else None}


def _aliases():
    """{agent id: [phrases]} — name, codename and id, so 'attack paths' / 'Fenrir' / 'attackpath'
    in a question favour that specialist's own docs."""
    out = {}
    for aid, m in _agent_names().items():
        ph = {aid.replace("_", " "), aid}
        for k in ("name", "codename"):
            v = (m.get(k) or "").strip().lower()
            if v:
                ph.add(" ".join(_TOKEN.findall(v)))
        out[aid] = [p for p in ph if len(p) >= 3]
    return out


def search(query, agent=None, kind=None, limit=8):
    """Rank sections by BM25 over headings (counted twice) + text, boosted when the question names a
    specialist (its name, codename or id); return the best with snippets."""
    q = _tokens(query or "")
    if not q:
        return []
    qtext = " " + " ".join(_TOKEN.findall((query or "").lower())) + " "
    named = set()
    if agent is None:
        for aid, phrases in _aliases().items():
            for ph in phrases:
                if " %s " % ph in qtext or (ph.endswith("s") and " %s " % ph[:-1] in qtext) \
                        or " %ss " % ph in qtext:
                    named.add(aid)
    docs = [d for d in index().values() if (not agent or d["agent"] == agent) and (not kind or d["kind"] == kind)]
    secs = [(d, s) for d in docs for s in d["sections"] if s["tokens"]]
    if not secs:
        return []
    n = len(secs)
    avg = sum(len(s["tokens"]) for _, s in secs) / n
    df = {}
    for t in set(q):
        df[t] = sum(1 for _, s in secs if t in s["tokens"])
    k1, b = 1.4, 0.75
    scored = []
    for d, s in secs:
        tf = {}
        for w in s["tokens"]:
            if w in df:
                tf[w] = tf.get(w, 0) + 1
        if not tf:
            continue
        L = len(s["tokens"])
        sc = 0.0
        for t, f in tf.items():
            idf = math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
            sc += idf * f * (k1 + 1) / (f + k1 * (1 - b + b * L / avg))
        if " ".join(q) in " ".join(s["tokens"]):
            sc *= 1.3                                       # the phrase itself
        if d["kind"] == "brief" and agent is None:
            sc *= 1.1                                       # briefs are the plain-language answer
        if named and d["agent"] in named:
            sc *= 1.8                                       # the question named this specialist
        scored.append((sc, d, s))
    scored.sort(key=lambda x: -x[0])
    names = _agent_names()
    out = []
    for sc, d, s in scored[:max(1, min(25, int(limit or 8)))]:
        m = names.get(d["agent"] or "") or {}
        out.append({"doc": d["id"], "kind": d["kind"], "agent": d["agent"],
                    "specialist": m.get("name") if m else None, "title": d["title"],
                    "section": s["n"], "heading": s["heading"], "score": round(sc, 2),
                    "snippet": _snippet(s["text"], q), "url": d["url"]})
    return out


def _snippet(text, q, width=420):
    low = text.lower()
    pos = min([p for p in (low.find(t) for t in q) if p >= 0] or [0])
    start = max(0, pos - width // 3)
    s = text[start:start + width].replace("\n", " ")
    return ("…" if start else "") + s + ("…" if start + width < len(text) else "")
