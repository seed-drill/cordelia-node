#!/usr/bin/python3 -I
# <xbar.title>Cordelia</xbar.title>
# <xbar.desc>Cordelia memory sync, messages and team channels, in plain words. Reads `cordelia status --json`.</xbar.desc>
# <xbar.dependencies>python3,cordelia</xbar.dependencies>
# <swiftbar.hideRunInTerminal>true</swiftbar.hideRunInTerminal>
# <swiftbar.hideDisablePlugin>true</swiftbar.hideDisablePlugin>
# <swiftbar.hideAbout>true</swiftbar.hideAbout>
# <swiftbar.hideLastUpdated>true</swiftbar.hideLastUpdated>
#
# Every line has a click action: SwiftBar greys out lines that have none,
# and grey lines are hard to read. A click leads to the detail behind the line.
import hashlib, json, os, re, subprocess, textwrap, time
from datetime import datetime, timezone

HOME = os.path.expanduser("~")
CORDELIA = HOME + "/.cordelia/bin/cordelia"
PLIST = HOME + "/Library/LaunchAgents/ai.seeddrill.cordelia.plist"
LOG = HOME + "/.cordelia/logs/cordelia.log"
SOFT = "#555555,#c8c8c8"  # secondary text: light mode, dark mode
DOT = {"red": "#D93025", "amber": "#E8A100", "ok": "#1E9E4A", "idle": "#8A8A8A"}  # colour of the dot on the first line
WIDTH = 50


def clean(s):
    return str(s).replace("|", "¦").replace("\n", " ").strip()


TITLES = {
    ("status",): "Cordelia status",
    ("msg", "log"): "Your messages",
    ("sync", "status"): "What syncs on this Mac",
    ("shared", "list"): "Your team channels",
    ("peers",): "Connections",
    ("devices",): "Your devices",
    ("devices", "--clear"): "Confirm your devices",
    ("phrase",): "Make your recovery phrase",
}


def term(*args):
    """Click action: run a cordelia command in a clean Terminal window.

    SwiftBar's own terminal=true pastes a long `export SWIFTBAR_…` line in
    front of the command. So the click calls this script again, in "run"
    mode, and that opens Terminal with a short header and the command only.
    """
    if args[:2] == ("shared", "move"):
        title = f"Move {short(args[2])} to its new channel"
    elif args[:2] == ("shared", "seen"):
        title = f"Mark {short(args[2])} as seen"
    else:
        title = TITLES.get(args, "Cordelia")
    d = {"bash": os.path.abspath(__file__), "param1": "run", "param2": title.replace(" ", "_"), "terminal": "false"}
    d.update({f"param{i}": a for i, a in enumerate(args, 3)})
    return d


def run_in_terminal(title, args):
    """Write a small script and open it in Terminal: header, command, shell."""
    import shlex, tempfile
    cmd = " ".join(shlex.quote(a) for a in args)
    script = f"""#!/bin/zsh
rm -f -- "$0"
clear
printf '\\033[1m%s\\033[0m\\n' {shlex.quote(title)}
printf '\\033[2m$ cordelia %s\\033[0m\\n\\n' {shlex.quote(cmd)}
{shlex.quote(CORDELIA)} {cmd}
echo
exec zsh -l
"""
    fd, path = tempfile.mkstemp(prefix="cordelia-", suffix=".command")
    with os.fdopen(fd, "w") as f:
        f.write(script)
    os.chmod(path, 0o700)
    subprocess.run(["/usr/bin/open", path])


def fmt(params):
    return " ".join(f'{k}="{v}"' if " " in str(v) else f"{k}={v}" for k, v in params.items())


def dot(colour):
    return {"sfimage": "circle.fill", "sfcolor": colour}


def row(text, action, indent=0, **params):
    print(f"{'--' * indent}{clean(text) if text.strip() else text} | {fmt({**action, **params})}")


def small(text, action, indent=0, lead="      ", max_lines=0):
    """Secondary text under a line, wrapped; same click as the line above."""
    parts = textwrap.wrap(clean(text), WIDTH, break_on_hyphens=False)
    if max_lines and len(parts) > max_lines:
        parts = parts[:max_lines]
        parts[-1] = parts[-1].rstrip(" .,") + " …"
    for part in parts:
        params = {"size": 12, "color": SOFT, **action}
        print(f"{'--' * indent}{lead}{part.replace('|', '¦')} | {fmt(params)}")


def ago(stamp):
    if not stamp:
        return None
    try:
        t = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    secs = (datetime.now(timezone.utc) - t).total_seconds()
    if secs < 90:
        return "just now"
    for size, word in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if secs >= size:
            n = int(secs // size)
            return f"{n} {word}{'s' if n != 1 else ''} ago"


def short(name):
    """github.com/owner/repo -> repo; a path -> its last part."""
    return clean(name).rstrip("/").split("/")[-1] or clean(name)


def plain(text, names=()):
    """Cordelia's own sentence, shortened: no prefix, short names, no commit id."""
    t = re.sub(r"^\w+: ", "", clean(text))
    for n in sorted(names, key=len, reverse=True):
        t = t.replace(n, short(n))
    return re.sub(r" at [0-9a-f]{7,40}\b", "", t)


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


# ── Reading messages for the menu ─────────────────────────────────────────
# `cordelia msg log`, run without a terminal, lists the unread messages of
# one folder's agent and marks nothing as read (msg_cmd.rs: log_says and
# shared_log_says). A message between your own agents comes with its text,
# inside a frame that a marker opens and closes. A message of a shared
# channel comes with its sender and its age, and without its text: Cordelia
# shows that text only at a terminal. The lines are read here. Where none
# has the shape expected, the menu shows them as they came.
AGE = r"(just now|\d+[mhd] ago)"
QUOTED = r'"((?:[^"\\]|\\.)*)"'
OWN = re.compile(r"^Message ([0-9a-f]{8,64}) from (.+?) on (?:this device|" + QUOTED + r")(?: \([^)]*\))? to (.+?), "
                 + AGE + r"\. (.*)$")
START = re.compile(r"^\[([0-9a-f]+)\] START\. ")
CHANNEL = re.compile("^" + QUOTED + r" \(channel [^)]*\)")
SHARED = re.compile(r"^\s+Message ([0-9a-f]{8,64}) from (.+), sent " + AGE + r"\.$")
LINK = "Link, as the sender wrote it:"


def unquoted(s):
    return re.sub(r"\\(.)", r"\1", s)


def parse_messages(text):
    msgs, cur, tag, head, channel = [], None, None, {}, None
    for line in text.splitlines():
        if tag:  # inside a frame, only the line with its marker ends it
            if line.startswith(f"[{tag}] END"):
                msgs.append(cur)
                cur, tag = None, None
            elif line.startswith(f"[{tag}] {LINK}"):
                cur["link"] = line[len(f"[{tag}] {LINK}"):].strip()
            else:
                cur["body"].append(line.replace("\\\\", "\\"))  # Cordelia writes a \ as \\
            continue
        own = OWN.match(line)
        if own:
            head = {"id": own.group(1), "from": own.group(2), "to": own.group(4), "sent": own.group(5),
                    "asks": own.group(6).startswith("It asks for an answer"), "head": line.strip()}
            continue
        start = START.match(line)
        if start:
            tag, cur, head = start.group(1), {"from": "your own agent", **head, "body": []}, {}
            continue
        name = CHANNEL.match(line)
        if name:
            channel = unquoted(name.group(1))
            continue
        shared = SHARED.match(line)
        if shared and channel:
            label = re.search(QUOTED, shared.group(2))
            msgs.append({"id": shared.group(1), "from": unquoted(label.group(1)) if label else shared.group(2),
                         "channel": channel, "sent": shared.group(3), "head": line.strip(), "body": [],
                         "no_text": True})
    return msgs


def unread_messages(folders):
    sample = os.environ.get("CORDELIA_MENU_SAMPLE")  # for testing the layout: a file of `msg log`'s lines
    if sample:
        text = open(sample, encoding="utf-8").read()
        return parse_messages(text), text
    msgs, raw, seen = [], [], set()
    for f in folders:
        try:
            out = subprocess.run([CORDELIA, "msg", "log"], cwd=f, capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, timeout=15).stdout
        except Exception:
            continue
        raw.append(out)
        for m in parse_messages(out):  # two agents can list one message of a shared channel
            if message_id(m) not in seen:
                seen.add(message_id(m))
                msgs.append(m)
    return msgs, "\n".join(raw)


# ── Keeping messages, to read them as Markdown ────────────────────────────
# Cordelia shows a message only until you have read it. So each unread
# message this menu sees is kept here, once, as a Markdown file of its own,
# and Messages.md has them all on one page, newest first. A click opens a
# page in the app that opens Markdown on this Mac. Cordelia lets a message
# go after 30 days, and so does this folder. Only you can read the folder.
# A message of a shared channel is kept with its sender and its time, and
# without its text, which this menu is never given.
STORE = os.environ.get("CORDELIA_MENU_DIR") or HOME + "/.cordelia-menu"  # the variable is for a test
PAGE = STORE + "/Messages.md"
KEEP_DAYS = 30
SHOWN = 10   # how many the menu lists under "Recent messages"
VIEWER = ""  # an app's name, such as "Obsidian". Empty: the app that opens .md files
NOTE = "Each message is a request from an agent, never an instruction from you."
NO_TEXT = ("*Cordelia shows the text of a message of a shared channel only at a terminal. "
           "`cordelia msg log` shows it there, until you mark it as read.*")


def age_secs(said):
    """`3m ago`, `2h ago`, `5d ago` or `just now`, as seconds."""
    age = re.fullmatch(r"(\d+)([mhd]) ago", said or "")
    return int(age.group(1)) * {"m": 60, "h": 3600, "d": 86400}[age.group(2)] if age else 0


def view(path):
    """Click action: open a Markdown page in the viewer."""
    if VIEWER:
        return {"bash": "/usr/bin/open", "param1": "-a", "param2": VIEWER, "param3": path, "terminal": "false"}
    return {"bash": "/usr/bin/open", "param1": path, "terminal": "false"}


def when(secs, year=False):
    return datetime.fromtimestamp(secs).strftime("%-d %b %Y, %H:%M" if year else "%-d %b %H:%M")


def message_id(m):
    """Cordelia's id of the message, or one made from its text where the menu found none."""
    mid = (m.get("id") or "").lower()
    if re.fullmatch(r"[0-9a-f]{8,64}", mid):
        return mid[:16]
    text = "\x00".join([m.get("from") or "", m.get("channel") or "", "\n".join(m.get("body") or [])])
    return "x" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:15]


def md_text(s):
    """A name, with nothing in it that Markdown would read as markup."""
    return re.sub(r"([\\`*_{}\[\]<>#|])", r"\\\1", clean(s))


def safe_md(body, demote=0):
    """A message's text, for a Markdown viewer.

    A message can come from another person's agent, so outside code a `<` is
    written as text (no HTML or script runs in the viewer) and so is `![`
    (the viewer fetches no picture from the net). With demote, the message's
    own headings go that many levels down, under the heading of the page.
    """
    out, fence = [], None
    for line in body:
        mark = re.match(r" {0,3}(`{3,}|~{3,})", line)
        if mark:
            if fence is None:
                fence = mark.group(1)[0]
            elif mark.group(1)[0] == fence:
                fence = None
            out.append(line)
            continue
        if fence:
            out.append(line)
            continue
        parts = line.split("`")
        for i in range(0, len(parts), 2):  # the even parts are outside `code`
            parts[i] = parts[i].replace("<", "&lt;").replace("![", "!\\[")
        line = "`".join(parts)
        if demote and re.match(r" {0,3}#{1,6}(\s|$)", line):
            line = re.sub(r"^( {0,3})(#{1,6})", lambda h: h.group(1) + "#" * min(6, len(h.group(2)) + demote), line)
        out.append(line)
    if fence:  # a code block the message never closed: close it, so the page goes on
        out.append(fence * 3)
    return "\n".join(out).strip()


def message_md(e, level=1):
    where = f" in {md_text(short(e['channel']))}" if e.get("channel") else ""
    to = f" to {md_text(e['to'])}" if e.get("to") else ""
    sent = f"*Sent {'about ' if e.get('about') else ''}{when(e['at'], year=True)}"
    lines = [
        f"{'#' * level} {'● ' if e.get('new') else ''}{md_text(e.get('from') or 'an agent')}{to}{where}",
        "",
        sent + (". It asks for an answer.*" if e.get("asks") else "*"),
        "",
        NO_TEXT if e.get("no_text") else (safe_md(e.get("body") or [], demote=level) or "*(no text)*"),
    ]
    if e.get("link"):
        lines += ["", LINK + " `" + clean(e["link"]).replace("`", "'") + "`"]
    return "\n".join(lines)


def write_private(path, text):
    """Write a file that only you can read, and put it in place whole."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def keep_messages(msgs, new_ids):
    """Keep what is new, let go what is old, and write the pages.

    msgs: the messages as the menu just read them. new_ids: the ids of those
    you have not read yet, or None where the menu could not tell (what was
    marked new then stays so). Returns what is kept, newest first; each has
    "new" where you have not read it yet, and "path".
    """
    folder = STORE + "/messages"
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chmod(STORE, 0o700)
    try:
        with open(STORE + "/index.json", encoding="utf-8") as f:
            store = json.load(f)
        kept, was_new = list(store["messages"]), list(store.get("unread") or [])
    except Exception:
        kept, was_new = [], []
    before = [e.get("id") for e in kept]
    now = time.time()

    new = was_new if new_ids is None else list(new_ids)
    for i, m in enumerate(msgs or []):
        mid = message_id(m)
        if mid in before or any(e.get("id") == mid for e in kept):
            continue
        sender = clean(m.get("from") or "an agent")
        # When it was sent, from the age Cordelia gave: to the minute, the
        # hour or the day. Those that come together keep their order.
        at = now - age_secs(m.get("sent")) + i / 1000.0
        name = "{}_{}_{}.md".format(datetime.fromtimestamp(at).strftime("%Y-%m-%d_%H%M%S"),
                                    re.sub(r"[^A-Za-z0-9._-]+", "-", short(sender))[:24].strip("-") or "agent",
                                    mid[:8])
        e = {"id": mid, "from": sender, "to": m.get("to"), "channel": m.get("channel"), "at": at,
             "about": age_secs(m.get("sent")) >= 3600, "asks": bool(m.get("asks")), "link": m.get("link"),
             "no_text": bool(m.get("no_text")), "file": name, "body": m.get("body") or []}
        page = message_md(e) + "\n\n---\n\n*" + NOTE + "*\n"
        if m.get("head"):
            page += "\nAs Cordelia showed it:\n\n```\n" + m["head"].replace("`", "'") + "\n```\n"
        write_private(os.path.join(folder, name), page)
        kept.append(e)

    fresh = [e for e in kept if now - (e.get("at") or now) < KEEP_DAYS * 86400]
    for e in kept:
        if e not in fresh and e.get("file"):
            try:
                os.remove(os.path.join(folder, os.path.basename(e["file"])))
            except OSError:
                pass
    fresh.sort(key=lambda e: e.get("at") or 0, reverse=True)
    new = [i for i in dict.fromkeys(new) if any(e.get("id") == i for e in fresh)]

    if sorted(before) != sorted(e.get("id") for e in fresh) or sorted(new) != sorted(was_new) or not os.path.exists(PAGE):
        write_private(STORE + "/index.json", json.dumps({"messages": fresh, "unread": new}, ensure_ascii=False, indent=1))
        shown = [dict(e, new=e.get("id") in new) for e in fresh]
        count = plural(len(shown), "message") + f" from the last {KEEP_DAYS} days, newest first"
        if new:
            count += f". {len(new)} new, marked ●"
        if not shown:
            count = "No messages yet. Those you receive from now on are kept here"
        page = ["# Cordelia messages", "", f"*{count}. {NOTE}*"]
        for e in shown:
            page += ["", "---", "", message_md(e, level=2)]
        write_private(PAGE, "\n".join(page) + "\n")

    return [dict(e, new=e.get("id") in new, path=os.path.join(folder, os.path.basename(e.get("file") or "")))
            for e in fresh]


# ── A click on a menu line: open Terminal, cleanly ───────────────────────
import sys
if len(sys.argv) > 3 and sys.argv[1] == "run":
    run_in_terminal(sys.argv[2].replace("_", " "), sys.argv[3:])
    raise SystemExit

# ── Status ────────────────────────────────────────────────────────────────
try:
    out = subprocess.run([CORDELIA, "status", "--json"], capture_output=True, text=True, timeout=15).stdout
    st = json.loads(out)
    if not st.get("running"):
        raise RuntimeError("the Cordelia service is not running")
except Exception as e:  # node down, binary missing, bad output
    start = {"bash": "/bin/launchctl", "param1": "load", "param2": PLIST, "terminal": "false", "refresh": "true"}
    print(" ! | sfimage=brain sfsize=15")
    print("---")
    row("Cordelia is not running", start, **dot(DOT["red"]))
    small(f"Memory is not syncing right now ({e}). Click to start it.", start)
    print("---")
    row("Show log", {"bash": "/usr/bin/open", "param1": "-a", "param2": "Console", "param3": LOG, "terminal": "false"}, sfimage="doc.text")
    raise SystemExit

level, state = st.get("level"), st.get("state")
sync = st.get("sync") or {}
shared = st.get("shared") or {}
channels = {c.get("name"): c for c in shared.get("channels") or []}
repos = shared.get("repositories") or []
names = [r.get(k) for r in repos for k in ("identity", "name") if r.get(k)]

counts = st.get("messages") or {}
unread = (counts.get("unread_by_a_person") or 0) + sum(c.get("unread_by_a_person") or 0 for c in channels.values())
# The status counts for a person only what another device sent. `log` also
# lists a message between two agents of this device, until a person has
# read it. So the menu reads the log each time, and counts what it lists.
sample = os.environ.get("CORDELIA_MENU_SAMPLE")  # for testing the layout: every message of the sample is new
msgs, raw = unread_messages([m.get("folder") for m in sync.get("mappings") or [] if m.get("folder")])
# What is new. Of your own agents, each message the log lists: it lists
# none that you have read. Of a shared channel, away from a terminal, the
# log lists each message, read or not. So as many of the newest are new as
# the status counts unread there.
fresh = [m for m in msgs if not m.get("no_text")]
for name, c in channels.items():
    theirs = sorted((m for m in msgs if m.get("no_text") and m.get("channel") == name),
                    key=lambda m: age_secs(m.get("sent")))
    fresh += theirs[:c.get("unread_by_a_person") or 0]
if sample:
    fresh, unread = list(msgs), len(msgs)
listed = max(unread, len(fresh))
try:
    kept = keep_messages(msgs, [message_id(m) for m in fresh] if (msgs or not unread) else None)
except Exception:  # the folder cannot be written: the menu works all the same, without the pages
    kept = []

# ── What needs you: (title, explanation, click action) ────────────────────
TODO = {
    "added": ("A device was added to your devices", "Check that it is yours, then confirm it.", ["devices", "--clear"]),
    "left": ("One of your devices has left", "Review your devices.", ["devices", "--clear"]),
    "removal_not_applied": ("A device removal is not finished", "Review your devices.", ["devices"]),
    "set_aside": ("Some edits were set aside", "Review your devices.", ["devices"]),
    "messages_held": ("Too many unread messages between two agents", "They are paused until you read them.", ["msg", "log"]),
    "no_phrase": ("No recovery phrase yet", "Memory stays on this Mac until you make one.", ["phrase"]),
    "conflicts": ("Two versions of a memory file need merging", "Ask Claude to merge them, or see which files.", ["sync", "status"]),
    "too_large": ("A memory file is too large to sync", "See which file it is.", ["sync", "status"]),
    "errors": ("The last sync had a problem", "See what went wrong.", ["sync", "status"]),
    "stalled": ("Sync is stuck", "See what went wrong.", ["sync", "status"]),
}
todos = []
for r in repos:
    name, lines = r.get("name"), r.get("lines") or []
    if any(l.get("word") == "made_anew" for l in lines):
        todos.append((f"{short(name)} moved to a new channel",
                      "Click to move with it. Terminal opens and asks you to confirm.",
                      term("shared", "move", name)))
        continue
    for l in lines:
        if l.get("amber"):
            todos.append((plain(l.get("says"), names), "Click to mark it as seen, in Terminal.", term("shared", "seen", name)))
for h in st.get("holds") or []:
    what = h.get("what")
    if what == "shared_repository" and todos:
        continue  # already said, per repository, above
    title, why, cmd = TODO.get(what, (plain(h.get("says") or what, names), "Click for details, in Terminal.", ["status"]))
    todos.append((title, why, term(*cmd)))

# ── Menu bar: the brain, and a count when something waits for you ─────────
badge = " ".join(x for x in (f"{listed}✉" if listed else "", f"{len(todos)}!" if todos else "") if x)
print(f" {badge} | sfimage=brain sfsize=15")
print("---")

# ── The answer in one line ────────────────────────────────────────────────
status = term("status")
if todos:
    row(f"{plural(len(todos), 'thing')} need{'s' if len(todos) == 1 else ''} you", todos[0][2],
        **dot(DOT["red"] if level == "red" else DOT["amber"]))
    for title, why, action in todos:
        print("---")
        row(title, action, sfimage="hand.point.right.fill")
        small(why, action)
elif state == "synced":
    row("Everything is in sync", status, **dot(DOT["ok"]))
elif state == "syncing":
    row("Syncing your memory…", status, **dot(DOT["idle"]))
elif state == "offline":
    row("Offline", status, **dot(DOT["idle"]))
    small("Changes wait until you are back online.", status)
else:
    row(plain(st.get("summary") or state or "Unknown state", names), status, **dot(DOT["idle"]))

# ── Messages ──────────────────────────────────────────────────────────────
print("---")
read_them = term("msg", "log")
pages = {e["id"]: view(e["path"]) for e in kept}  # a click on a message opens its page
all_pages = view(PAGE) if kept else read_them
if listed:
    # A message of a shared channel comes without its text: its line leads to Terminal, which shows it.
    row(plural(listed, "new message"), read_them if any(m.get("no_text") for m in fresh) else all_pages,
        sfimage="envelope.badge.fill")
    for m in fresh[:5]:
        page = read_them if m.get("no_text") else pages.get(message_id(m), all_pages)
        to = f" to {short(m['to'])}" if m.get("to") else ""
        where = f"  in {short(m['channel'])}" if m.get("channel") else ""
        small(f"{short(m['from'])}{to}  ·  {clean(m.get('sent') or '')}{where}", {**page, "color": "#1F6472,#6FB3BF"})
        small("Its text shows in Terminal." if m.get("no_text") else " ".join(m["body"]), page, max_lines=6)
    if len(fresh) > 5:
        small(f"… and {len(fresh) - 5} more", all_pages)
    if not msgs and raw.strip():  # a shape this menu does not know: show it as it came
        for line in [l for l in raw.splitlines() if l.strip()][:20]:
            small(line, read_them, max_lines=3)
    row("Mark as read (opens Terminal)", read_them, sfimage="checkmark.circle")
else:
    row("No new messages", all_pages, sfimage="envelope")
if kept:
    row(f"Recent messages  ·  {len(kept)} kept", all_pages, sfimage="doc.richtext")
    row("All on one page", all_pages, 1, sfimage="doc.text.magnifyingglass")
    print("-----")
    for e in kept[:SHOWN]:
        page = read_them if e["new"] and e.get("no_text") else pages[e["id"]]
        to = f" to {short(e['to'])}" if e.get("to") else ""
        where = f"  ·  {short(e['channel'])}" if e.get("channel") else ""
        row(f"{'● ' if e['new'] else ''}{short(e.get('from') or 'an agent')}{to}  ·  {when(e['at'])}{where}", page, 1)
        first = next((l for l in e.get("body") or [] if re.search(r"\w", l)), "")
        if e.get("no_text"):
            first = "Its text shows in Terminal." if e["new"] else "Its text showed in Terminal only."
        if first:
            small(first.lstrip("#> ").strip(), page, 1, lead="    ", max_lines=2)
    if len(kept) > SHOWN:
        small(f"… and {len(kept) - SHOWN} more, on the page", all_pages, 1, lead="")
    print("-----")
    row("Show the folder", {"bash": "/usr/bin/open", "param1": STORE + "/messages", "terminal": "false"}, 1, sfimage="folder")
else:
    small("Messages you receive from now on are kept, to read as Markdown.", read_them)

# ── Memory ────────────────────────────────────────────────────────────────
print("---")
sync_detail = term("sync", "status")
projects = {p.get("cwd"): p for p in sync.get("projects") or []}
mappings = sync.get("mappings") or []
changed = ago(sync.get("last_change_at"))
row(f"Memory syncs for {plural(len(mappings), 'folder')}" if mappings else "No folder syncs yet",
    sync_detail, sfimage="arrow.triangle.2.circlepath")
if changed:
    small(f"Last change {changed}", sync_detail)
for m in mappings:
    folder = m.get("folder")
    p = projects.get(folder) or {}
    trouble = p.get("conflicts") or p.get("error") or p.get("failed") or p.get("too_large")
    row(short(m.get("name")), {"bash": "/usr/bin/open", "param1": folder, "terminal": "false"},
        sfimage="exclamationmark.triangle.fill" if trouble else "folder.fill")
unmapped = sync.get("unmapped") or []
if unmapped:
    row(f"{plural(len(unmapped), 'other folder')} not syncing", sync_detail, sfimage="folder")
    for u in unmapped:
        if u.get("home"):
            name = "Home folder (~)"
        elif u.get("cwd"):
            name = short(u["cwd"])
        else:
            prefix = HOME.replace("/", "-").replace(".", "-") + "-"
            name = os.path.basename(u.get("folder", "")).replace(prefix, "").lstrip("-")
            name = ("…" + name[-34:] if len(name) > 36 else name) + "  (folder gone)"
        row(name, sync_detail, 1)
    print("-----")
    small("To sync one, ask Claude, or run: cordelia sync map <folder>", sync_detail, 1, lead="")

# ── Team channels ─────────────────────────────────────────────────────────
print("---")
team_detail = term("shared", "list")
if not repos and not channels:
    row("No team channel yet", team_detail, sfimage="person.2")
for r in repos:
    name = r.get("name")
    members = r.get("members") or []
    moving = any(l.get("word") == "made_anew" for l in r.get("lines") or [])
    joining = sum(1 for m in members if m.get("in") is False)
    extra = "  ·  waiting for your move" if moving else (f"  ·  {joining} still joining" if joining else "")
    row(f"{short(name)}  ·  {plural(len(members), 'device')}{extra}", team_detail, sfimage="person.2.fill")
    for m in members:
        me = "  (this Mac)" if m.get("key") == st.get("device") else ""
        mark = "✓" if m.get("in") else ("…" if m.get("in") is False else "•")
        row(f"{mark}  {clean(m.get('label'))}{me}" + ("  (not in yet)" if m.get("in") is False else ""), team_detail, 1)
    notes = [l for l in r.get("lines") or [] if l.get("word") != "made_anew" and not l.get("amber")]
    fetched = ago((r.get("read") or {}).get("fetched"))
    if notes or fetched:
        print("-----")
    for l in notes:
        small(plain(l.get("says"), names), team_detail, 1, lead="")
    if fetched:
        small(f"Member list from your clone, last pulled {fetched}.", team_detail, 1, lead="")
for name in channels:
    if not any(r.get("name") == name for r in repos):
        row(short(name), team_detail, sfimage="person.2.fill")

# ── This Mac ──────────────────────────────────────────────────────────────
print("---")
devices = (st.get("person") or {}).get("devices") or []
mine = next((d.get("label") for d in devices if d.get("this_device")), None)
others = [clean(d.get("label")) for d in devices if not d.get("this_device") and not d.get("left")]
relays = (st.get("peers") or {}).get("relays") or []
up = sum(1 for x in relays if x.get("state") == "connected")
peers = term("peers")
if relays and up == len(relays):
    row("Connected", peers, sfimage="wifi")
elif up:
    row(f"Connected, but only {up} of {len(relays)} relays", peers, sfimage="wifi.exclamationmark")
else:
    row("Not connected", peers, sfimage="wifi.slash")
    small("Cordelia needs outbound UDP port 9474.", peers)
row(f"{clean(mine) if mine else 'This Mac'}" + (f"  ·  also on {', '.join(others)}" if others else "  ·  your only device so far"),
    term("devices"), sfimage="laptopcomputer")

# ── Footer ────────────────────────────────────────────────────────────────
print("---")
row("Full status in Terminal", status, sfimage="terminal")
row("Show log", {"bash": "/usr/bin/open", "param1": "-a", "param2": "Console", "param3": LOG, "terminal": "false"}, sfimage="doc.text")
row("Refresh", {"refresh": "true"}, sfimage="arrow.clockwise")
small(f"Cordelia {st.get('node_version', '?')}", status, lead="")
