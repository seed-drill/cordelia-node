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
import json, os, re, subprocess, textwrap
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
# `cordelia msg log`, run without a terminal, prints the unread messages of
# one folder's agent and marks nothing as read. Its text is parsed here; if
# its shape is not the one expected, the text is shown as it came.
HEAD = re.compile(r'^Message \w+ in (?:the shared channel "([^"]+)"|.*?), sent ([^,:]+)')
START = re.compile(r"^\[(\w+)\] START\.?(.*)$")
SENDER = re.compile(r'from \(([^)]*)\)\s*(?:"([^"]+)")?')


def parse_messages(text):
    msgs, cur, tag, meta = [], None, None, {}
    for line in text.splitlines():
        h = HEAD.match(line)
        if h and tag is None:
            meta = {"channel": h.group(1), "sent": h.group(2).strip()}
            continue
        s = START.match(line)
        if s and tag is None:
            tag = s.group(1)
            who = SENDER.search(s.group(2))
            cur = {"from": (who.group(2) or who.group(1)) if who else "your own agent",
                   "body": [], **meta}
            meta = {}
            continue
        if tag and line.startswith(f"[{tag}] END"):
            msgs.append(cur)
            cur, tag = None, None
            continue
        if tag:
            cur["body"].append(line)
    return msgs


def unread_messages(folders):
    sample = os.environ.get("CORDELIA_MENU_SAMPLE")  # for testing the layout
    if sample:
        text = open(sample, encoding="utf-8").read()
        return parse_messages(text), text
    msgs, raw = [], []
    for f in folders:
        try:
            out = subprocess.run([CORDELIA, "msg", "log"], cwd=f, capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, timeout=15).stdout
        except Exception:
            continue
        raw.append(out)
        msgs += parse_messages(out)
    return msgs, "\n".join(raw)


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

unread = (st.get("messages") or {}).get("unread_by_a_person") or 0
unread += sum(c.get("unread_by_a_person") or 0 for c in channels.values())
if os.environ.get("CORDELIA_MENU_SAMPLE"):
    unread = unread or 2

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
badge = " ".join(x for x in (f"{unread}✉" if unread else "", f"{len(todos)}!" if todos else "") if x)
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
if unread:
    folders = [m.get("folder") for m in sync.get("mappings") or [] if m.get("folder")]
    msgs, raw = unread_messages(folders)
    row(plural(unread, "new message"), read_them, sfimage="envelope.badge.fill")
    for m in msgs[:5]:
        where = f"  in {short(m['channel'])}" if m.get("channel") else ""
        small(f"{clean(m['from'])}  ·  {clean(m.get('sent') or '')}{where}", {**read_them, "color": "#1F6472,#6FB3BF"})
        small(" ".join(m["body"]), read_them, max_lines=6)
    if len(msgs) > 5:
        small(f"… and {len(msgs) - 5} more", read_them)
    if not msgs and raw.strip():  # a shape this menu does not know: show it as it came
        for line in [l for l in raw.splitlines() if l.strip()][:20]:
            small(line, read_them, max_lines=3)
    row("Mark as read (opens Terminal)", read_them, sfimage="checkmark.circle")
else:
    row("No new messages", read_them, sfimage="envelope")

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
