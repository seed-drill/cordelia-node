#!/bin/sh
# Tests of install.sh: what it does about a node that is already running,
# the line it ends with, and its exit code.
#
# Nothing is downloaded and no service is touched. The script runs in a
# home directory of the test's own, with stand-ins first on PATH for curl,
# the service managers and uname, and a stand-in binary that says which
# version it is and which version the node is running.
#
# Usage: sh scripts/test-install.sh

set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

NEW="0.9.0-test.2"
OLD="0.9.0-test.1"
FAILED=0

# ── Stand-ins ───────────────────────────────────────────────────────

STUBS="$WORK/stubs"
mkdir -p "$STUBS"

# The binary that the release would hold. What the node is running is the
# contents of $HOME/.fake/node_version: no such file, and no node answers;
# an empty one, and the node is from before nodes said their version. Its
# `status` has the fields of the real one's, in the real one's order, with
# the objects that a running node's has.
#
# It answers for the service's node only where it is asked as the service
# runs. Asked with a setting for another node, it answers as that other
# node would: running, on the version installed.
cat > "$WORK/cordelia" << 'BINARY'
#!/bin/sh
if [ -f "$HOME/.fake/binary_does_not_run" ]; then
    echo "cannot execute binary file" >&2
    exit 126
fi
case "$1" in
    --version) echo "cordelia @NEW@" ;;
    init)
        [ -f "$HOME/.fake/init_fails" ] && exit 7
        # Where it is told to, as the real one does. Its configuration
        # file is made as an earlier version made it: open to others.
        mkdir -p "${CORDELIA_DATA_DIR:-$HOME/.cordelia}"
        touch "${CORDELIA_DATA_DIR:-$HOME/.cordelia}/identity.key"
        touch "${CORDELIA_DATA_DIR:-$HOME/.cordelia}/config.toml"
        chmod 664 "${CORDELIA_DATA_DIR:-$HOME/.cordelia}/config.toml"
        # As the real one: run by a script it says nothing, and run by a
        # person it says how the node is started.
        case " $* " in
            *" --non-interactive "*) ;;
            *) echo 'Made this device'"'"'s key and database in ~/.cordelia. Run `cordelia start` to begin.' ;;
        esac
        ;;
    status)
        if [ -n "${CORDELIA_CONFIG:-}${CORDELIA_HTTP_PORT:-}${CORDELIA_P2P_PORT:-}${CORDELIA_BIND_ADDRESS:-}" ] \
            || [ "${CORDELIA_DATA_DIR:-}" != "$HOME/.cordelia" ]; then
            echo '{ "state": "ok", "summary": "another node", "version": "@NEW@", "running": true,'
            echo '  "node_version": "@NEW@" }'
            exit 0
        fi
        # A node that says nothing the first few times it is asked.
        if [ -f "$HOME/.fake/late" ]; then
            left=$(cat "$HOME/.fake/late")
            if [ "$left" -gt 0 ]; then
                echo $((left - 1)) > "$HOME/.fake/late"
                echo '{ "state": "stopped", "summary": "", "version": "@NEW@", "running": false }'
                exit 0
            fi
        fi
        # A node that takes some asking before it says the new version.
        if [ -f "$HOME/.fake/slow" ] && [ -f "$HOME/.fake/restarted" ]; then
            asked=$(cat "$HOME/.fake/slow")
            if [ "$asked" -lt 3 ]; then
                echo $((asked + 1)) > "$HOME/.fake/slow"
                echo '{ "state": "stopped", "summary": "", "version": "@NEW@", "running": false }'
                exit 0
            fi
        fi
        # A node that runs and is too busy to answer in time.
        if [ -f "$HOME/.fake/busy" ]; then
            echo '{ "state": "busy", "summary": "memory: the node is busy", "version": "@NEW@",'
            echo '  "running": null, "slow": true }'
            exit 0
        fi
        # A node of a version before the socket, until it is restarted: it
        # runs, and the command installed cannot ask it anything.
        if [ -f "$HOME/.fake/no_socket" ] && [ ! -f "$HOME/.fake/restarted" ]; then
            echo '{ "state": "attention", "summary": "memory: the node was not asked.",'
            echo '  "version": "@NEW@", "running": true,'
            echo '  "not_asked": "The running node does not listen on its socket" }'
            exit 0
        fi
        # A node that has just started: it holds its data directory's lock,
        # and has no socket the first few times it is asked.
        if [ -f "$HOME/.fake/socket_late" ] && [ -f "$HOME/.fake/node_version" ]; then
            left=$(cat "$HOME/.fake/socket_late")
            if [ "$left" -gt 0 ]; then
                echo $((left - 1)) > "$HOME/.fake/socket_late"
                echo '{ "state": "attention", "summary": "", "version": "@NEW@", "running": true,'
                echo '  "not_asked": "The running node does not listen on its socket" }'
                exit 0
            fi
        fi
        if [ ! -f "$HOME/.fake/node_version" ]; then
            echo '{ "state": "stopped", "summary": "", "version": "@NEW@", "running": false }'
        elif [ -s "$HOME/.fake/node_version" ]; then
            echo '{ "state": "ok", "summary": "2 relays", "version": "@NEW@", "running": true,'
            echo '  "device": "cordelia_pk1example", "role": "personal",'
            echo "  \"node_version\": \"$(cat "$HOME/.fake/node_version")\", \"uptime_secs\": 12,"
            echo '  "peers": { "hot": 2, "warm": 0 }, "outbox_waiting": 0,'
            echo '  "sync": { "enabled": true, "projects": [ { "project": "running", "mapped": true } ] } }'
        else
            echo '{ "state": "ok", "summary": "", "version": "@NEW@", "running": true,'
            echo '  "node_version": null, "uptime_secs": null }'
        fi
        ;;
esac
BINARY
sed "s/@NEW@/$NEW/g" "$WORK/cordelia" > "$WORK/cordelia.release"

{ sha256sum "$WORK/cordelia.release" 2>/dev/null || shasum -a 256 "$WORK/cordelia.release"; } \
    | awk '{print $1}' > "$WORK/cordelia.release.sha256"

# curl: the binary, or its checksum, by the URL's ending.
cat > "$STUBS/curl" << 'STUB'
#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift ;;
        -*) ;;
        *)  url="$1" ;;
    esac
    shift
done
case "$url" in
    *.sha256) cp "${FAKE_SUM:-$FAKE_RELEASE.sha256}" "$out" ;;
    *)        cp "$FAKE_RELEASE" "$out" ;;
esac
STUB

# A restart, as either service manager does it: the node then runs the
# version installed, unless the test says that the restart does not take.
cat > "$STUBS/restarted" << 'STUB'
#!/bin/sh
echo restart >> "$HOME/.fake/calls"
[ -f "$HOME/.fake/restart_command_fails" ] && exit 1
touch "$HOME/.fake/restarted"
if [ ! -f "$HOME/.fake/restart_does_not_take" ]; then
    "$HOME/.cordelia/bin/cordelia" --version | awk '{print $2}' > "$HOME/.fake/node_version"
fi
STUB

# A first start, as either service manager does it: the service then
# runs, and its node the version installed, unless the test says that the
# start fails, or that it does not take.
cat > "$STUBS/started" << 'STUB'
#!/bin/sh
echo start >> "$HOME/.fake/calls"
if [ -f "$HOME/.fake/start_fails" ]; then
    echo "Job for cordelia.service failed because the control process exited with error code." >&2
    exit 1
fi
echo active > "$HOME/.fake/service"
if [ ! -f "$HOME/.fake/start_does_not_take" ]; then
    "$HOME/.cordelia/bin/cordelia" --version | awk '{print $2}' > "$HOME/.fake/node_version"
fi
STUB

# Each service manager answers only on its own system: called on the
# other, it says so in the calls, and fails.
cat > "$STUBS/systemctl" << 'STUB'
#!/bin/sh
[ "${FAKE_OS:-Linux}" = Linux ] || { echo wrong-manager >> "$HOME/.fake/calls"; exit 1; }
case "$*" in
    *is-active*)
        if [ -f "$HOME/.fake/service" ]; then
            cat "$HOME/.fake/service"
        else
            echo inactive; exit 3
        fi
        ;;
    # A user session answers, unless the test says that none does.
    *show-environment*) [ ! -f "$HOME/.fake/no_user_session" ] ;;
    *daemon-reload*) echo daemon-reload >> "$HOME/.fake/calls" ;;
    *"enable --now cordelia"*) started ;;
    *restart*)       restarted ;;
esac
STUB

# launchctl: bootout takes the agent out, unless the test says that it is
# gone already (it then fails, as launchctl does); bootstrap loads it from
# the plist, which must be there, and starts the node: a restart where a
# bootout came before it, and a first start where none did. A bootstrap fails
# while the job booted out is still going (as many times as
# $HOME/.fake/still_going says), or always where the test says so.
cat > "$STUBS/launchctl" << 'STUB'
#!/bin/sh
[ "${FAKE_OS:-Linux}" = Darwin ] || { echo wrong-manager >> "$HOME/.fake/calls"; exit 1; }
case "$1" in
    # Asked for a label, it says that job, or fails with 113 where it is
    # not loaded. Asked for no label, it lists every job: the menu bar
    # app's too, where the test says that it runs, whose label holds the
    # node's.
    list)
        if [ -n "${2:-}" ]; then
            if [ "$2" = ai.seeddrill.cordelia ] && [ -f "$HOME/.fake/service" ]; then
                printf '{\n\t"Label" = "ai.seeddrill.cordelia";\n\t"PID" = 123;\n};\n'
            else
                echo "Could not find service \"$2\" in domain for port" >&2
                exit 113
            fi
        else
            printf 'PID\tStatus\tLabel\n'
            if [ -f "$HOME/.fake/menu_bar_app" ]; then
                printf '456\t0\tapplication.ai.seeddrill.cordelia.menubar.1234.5678\n'
            fi
            if [ -f "$HOME/.fake/service" ]; then
                printf '123\t0\tai.seeddrill.cordelia\n'
            fi
        fi
        ;;
    kickstart) echo "kickstart $2 $3" >> "$HOME/.fake/calls"; restarted ;;
    # The job is in this login's GUI domain where it is loaded, unless the
    # test says that it was loaded in another. Over ssh it may be loaded in
    # the GUI domain alone, where `list` does not see it.
    print)
        echo "print $2" >> "$HOME/.fake/calls"
        if [ -f "$HOME/.fake/job_elsewhere" ] \
            || { [ ! -f "$HOME/.fake/service" ] && [ ! -f "$HOME/.fake/job_in_gui_only" ]; }; then
            echo "Could not find service \"ai.seeddrill.cordelia\" in domain for user gui: $(id -u)" >&2
            exit 113
        fi
        echo "state = running"
        ;;
    bootout)
        echo "bootout $2" >> "$HOME/.fake/calls"
        if [ -f "$HOME/.fake/job_gone" ]; then
            echo "Boot-out failed: 3: No such process" >&2
            exit 3
        fi
        # The job is gone, and its node with it.
        rm -f "$HOME/.fake/node_version"
        ;;
    bootstrap)
        echo "bootstrap $2 $3" >> "$HOME/.fake/calls"
        [ -f "$3" ] || { echo "Bootstrap failed: 2: No such file or directory" >&2; exit 2; }
        # A job that is loaded already is not bootstrapped again.
        [ ! -f "$HOME/.fake/job_in_gui_only" ] || { echo "Bootstrap failed: 5: Input/output error" >&2; exit 5; }
        # The code is the file's contents, 5 where it is empty.
        if [ -f "$HOME/.fake/bootstrap_fails" ]; then
            code=$(cat "$HOME/.fake/bootstrap_fails"); code=${code:-5}
            case "$code" in
                119) why="Service is disabled" ;;
                125) why="Domain does not support specified action" ;;
                *)   why="Input/output error" ;;
            esac
            echo "Bootstrap failed: $code: $why" >&2
            exit "$code"
        fi
        if [ -f "$HOME/.fake/still_going" ]; then
            left=$(cat "$HOME/.fake/still_going")
            if [ "$left" -gt 0 ]; then
                echo $((left - 1)) > "$HOME/.fake/still_going"
                echo "Bootstrap failed: 5: Input/output error" >&2
                exit 5
            fi
        fi
        if grep -q '^bootout ' "$HOME/.fake/calls"; then restarted; else started; fi
        ;;
esac
exit 0
STUB

# osascript: what macOS says of the agent's plist as a login item. The
# Nth call answers line N of $HOME/.fake/login_item, or its last line;
# with no such file it fails, as on a macOS before 13. With
# $HOME/.fake/login_item_hangs it answers nothing for a minute, as
# background task management can hang. Each call is written down apart
# from the calls, on a line: its language, whether its script asks
# statusForLegacyURL, and its last argument. It is no service manager,
# but it is macOS's alone.
cat > "$STUBS/osascript" << 'STUB'
#!/bin/sh
[ "${FAKE_OS:-Linux}" = Darwin ] || { echo wrong-manager >> "$HOME/.fake/calls"; exit 1; }
case "$*" in *statusForLegacyURL*) asks=asks ;; *) asks=other ;; esac
for last; do :; done
printf '%s %s %s\n' "$2" "$asks" "$last" >> "$HOME/.fake/osascript"
[ -f "$HOME/.fake/login_item_hangs" ] && exec /bin/sleep 60
[ -f "$HOME/.fake/login_item" ] || { echo "execution error: SMAppService is not defined" >&2; exit 1; }
n=$(wc -l < "$HOME/.fake/osascript" | tr -d ' ')
answer=$(sed -n "${n}p" "$HOME/.fake/login_item")
[ -n "$answer" ] || answer=$(tail -n 1 "$HOME/.fake/login_item")
printf '%s\n' "$answer"
STUB

# sleep: as it is, unless the test counts the waits; then each is a call,
# and takes no time.
cat > "$STUBS/sleep" << 'STUB'
#!/bin/sh
if [ -f "$HOME/.fake/count_sleeps" ]; then
    echo "sleep $*" >> "$HOME/.fake/calls"
    exit 0
fi
PATH=$(printf '%s' "$PATH" | sed 's|^[^:]*:||')
exec sleep "$@"
STUB

# loginctl: the user lingers, unless the test says that they do not.
cat > "$STUBS/loginctl" << 'STUB'
#!/bin/sh
if [ -f "$HOME/.fake/no_linger" ]; then echo "Linger=no"; else echo "Linger=yes"; fi
STUB

cat > "$STUBS/uname" << 'STUB'
#!/bin/sh
case "$1" in
    -s) echo "${FAKE_OS:-Linux}" ;;
    -m) echo "x86_64" ;;
esac
STUB

chmod +x "$STUBS"/*

# ── One run ─────────────────────────────────────────────────────────

# run <name> [VAR=value...]: a new home, set up by `setup`, then the script.
# again <name> [VAR=value...]: the script once more in the home of the run
# before. Each leaves OUT (what it printed), LAST (its last line), CODE,
# TOOK (its seconds) and HOME_DIR.
CASES=0
run() {
    HOME_DIR="$WORK/home-$1"
    mkdir -p "$HOME_DIR/.fake"
    ( HOME="$HOME_DIR"; setup )
    again "$@"
}

again() {
    CASES=$((CASES + 1))
    name="$1"; shift
    : > "$HOME_DIR/.fake/calls"
    began=$(date +%s)
    set +e
    # None of the settings of whoever runs the test reach the script.
    env -u CORDELIA_NO_RESTART -u CORDELIA_CONFIG -u CORDELIA_DATA_DIR \
        -u CORDELIA_HTTP_PORT -u CORDELIA_P2P_PORT -u CORDELIA_BIND_ADDRESS \
        -u CORDELIA_LOGIN_ITEM_WAIT_SECS -u CORDELIA_NO_START -u SUDO_USER \
        HOME="$HOME_DIR" PATH="$STUBS:$PATH" SHELL=/bin/sh \
        FAKE_RELEASE="$WORK/cordelia.release" \
        CORDELIA_VERSION="v$NEW" CORDELIA_RESTART_WAIT_SECS=2 CORDELIA_ANSWER_WAIT_SECS=1 \
        "$@" sh "$HERE/install.sh" > "$HOME_DIR/.fake/out" 2>&1
    CODE=$?
    set -e
    TOOK=$(($(date +%s) - began))
    # From the file, not from a variable: a blank line after the line for
    # a program must show as the last line.
    OUT=$(cat "$HOME_DIR/.fake/out")
    LAST=$(tail -n 1 "$HOME_DIR/.fake/out")
}

restarts() {
    grep -c '^restart$' "$HOME_DIR/.fake/calls" || true
}

check() {
    what="$1"; got="$2"; want="$3"
    if [ "$got" != "$want" ]; then
        echo "FAILED: $name: $what"
        echo "    got:  $got"
        echo "    want: $want"
        FAILED=1
    fi
}

has() {
    case "$OUT" in
        *"$1"*) ;;
        *) echo "FAILED: $name: says \"$1\""; FAILED=1 ;;
    esac
}

# Who may read, write and enter what is at $1, as `ls -l` shows it.
mode_of() {
    ls -ld "$1" | cut -c1-10
}

# The data directory is its owner's alone, and so is the configuration
# file in it.
private() {
    check "the data directory's mode" "$(mode_of "$HOME_DIR/.cordelia")" "drwx------"
    check "the configuration file's mode" \
        "$(mode_of "$HOME_DIR/.cordelia/config.toml")" "-rw-------"
}

has_not() {
    case "$OUT" in
        *"$1"*) echo "FAILED: $name: must not say \"$1\""; FAILED=1 ;;
    esac
}

# The closing words of a first install, in their order, and nothing
# after them but the line for a program: where the node was not started
# ($1 is then the one command that starts it as the service), that
# command; the three ways on for a machine that follows no recovery
# phrase, each with its command, and the two commands of memory sync;
# then, since this run added Cordelia to PATH, to open a new terminal.
# The line for a program says what runs ($2: none where it is not given),
# and what became of a restart or start ($3: not-needed where not given).
# Nothing that the script printed says `cordelia start`, or names pairing.
first_install_says() {
    if [ -n "$1" ]; then
        steps="Next steps:
  $1
                        # run the node as a background service
Then one of these three:"
    else
        steps="Next steps, one of these three:"
    fi
    want=$(cat << WORDS
$steps
  cordelia phrase       # this is your first machine: make a phrase here
  cordelia id           # another machine has the phrase: add this one from it.
                        #   Give this key to cordelia add-device there; it
                        #   prints the cordelia accept to run here
  cordelia recover      # every device that has the phrase is lost: recover
                        #   here with it. Do not make a new phrase first
Then:
  cordelia sync claude  # turn on memory sync: lists what it found
  cordelia sync map <folder>
                        # sync Claude Code's memory for that folder

Open a new terminal first if 'cordelia' is not found.

cordelia-install: installed=$NEW running=${2:-none} restart=${3:-not-needed}
WORDS
)
    check "the closing words" \
        "$(sed -n '/^Next steps/,$p' "$HOME_DIR/.fake/out")" "$want"
    has_not "cordelia start"
    has_not "to pair"
}

expect() {
    check "the last line" "$LAST" "cordelia-install: $1"
    check "the exit code" "$CODE" "$2"
    check "restarts" "$(restarts)" "$3"
    check "calls to the other system's service manager" \
        "$(grep -c '^wrong-manager$' "$HOME_DIR/.fake/calls" || true)" 0
}

# ── The cases ───────────────────────────────────────────────────────

# A first install starts the node as the service: the unit is read, then
# enabled and started. The closing words then name no command to start it.
setup() { :; }
run "a-first-install"
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
check "the unit is read, then enabled and started" \
    "$(tr '\n' ' ' < "$HOME_DIR/.fake/calls")" "daemon-reload start "
has "The script now starts the node as a background service.
The node runs as a background service."
first_install_says "" "$NEW"
has_not "enable-linger"
private
has_not "could be read, written or entered by others"

# Run again, it finds the node that it started, on this version: an
# upgrade's end, with nothing started or restarted.
again "a-first-install-run-again"
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
check "nothing is started again" "$(grep -c '^start$' "$HOME_DIR/.fake/calls" || true)" 0
has_not "Next steps"
has_not "starts the node"

# Told not to, a first install starts nothing, and the next steps name the
# command that does. Only 1 asks it.
setup() { :; }
run "a-first-install-told-not-to-start" CORDELIA_NO_START=1
expect "installed=$NEW running=none restart=not-needed" 0 0
check "calls to the service manager that change anything" \
    "$(grep -v '^daemon-reload$' "$HOME_DIR/.fake/calls" || true)" ""
has "The script did not start the node, as you asked."
first_install_says "systemctl --user enable --now cordelia"

setup() { :; }
run "a-zero-does-not-ask-for-the-node-not-to-start" CORDELIA_NO_START=0
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
first_install_says "" "$NEW"

# A start that the service manager refuses: what it said, that the service
# did not start, and the command that starts it. The install stands.
setup() { touch "$HOME/.fake/start_fails"; }
run "a-first-install-whose-start-fails"
expect "installed=$NEW running=none restart=failed" 3 0
has "  Job for cordelia.service failed because the control process exited with error code.
The service did not start. To start it, run the first of the next steps."
first_install_says "systemctl --user enable --now cordelia" none failed

# A service that starts, with a node that does not answer within the wait:
# said, with where to look. The last line has a node of no known version,
# and a restart needed, with exit 3, as for an upgrade.
setup() { touch "$HOME/.fake/start_does_not_take"; }
run "a-first-install-whose-node-does-not-answer"
expect "installed=$NEW running=unknown restart=needed" 3 0
has "The service started, and the node does not answer yet. It may still be starting.
To see how it is, run:
  cordelia status
  journalctl --user -u cordelia -n 50"
first_install_says "" unknown needed

# A node that runs and does not say its version yet: the script waits for
# it, and does not take it for one of a version before the socket.
setup() { echo 2 > "$HOME/.fake/socket_late"; }
run "a-first-install-whose-node-has-no-socket-at-first" CORDELIA_ANSWER_WAIT_SECS=5
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
has "The node runs as a background service."

# CORDELIA_NO_RESTART=1 asks to leave a node as it is. It does not stop a
# first start, nor the exit 3 of a node started that does not answer.
setup() { :; }
run "a-first-install-asked-not-to-restart" CORDELIA_NO_RESTART=1
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
check "the node is started" "$(grep -c '^start$' "$HOME_DIR/.fake/calls")" 1
setup() { touch "$HOME/.fake/start_does_not_take"; }
run "a-first-install-asked-not-to-restart-whose-node-does-not-answer" CORDELIA_NO_RESTART=1
expect "installed=$NEW running=unknown restart=needed" 3 0

# Run under sudo, the script refuses before it does anything: the files
# and the service would be another user's.
setup() { :; }
run "a-run-under-sudo" SUDO_USER=someone
check "the exit code" "$CODE" 1
check "what it says" "$OUT" "Run this script as yourself, without sudo."
check "nothing is installed" "$([ -e "$HOME_DIR/.cordelia" ] && echo there || echo none)" none
check "calls to the service manager" "$(cat "$HOME_DIR/.fake/calls")" ""

# A later run with no node running starts nothing: a person may have
# stopped the node on purpose. The next steps name the command, as before.
setup() { mkdir -p "$HOME/.cordelia"; touch "$HOME/.cordelia/identity.key"; }
run "an-upgrade-of-a-node-stopped-on-purpose"
expect "installed=$NEW running=none restart=not-needed" 0 0
check "nothing is started" "$(grep -c '^start$' "$HOME_DIR/.fake/calls" || true)" 0
has "Next steps:
  systemctl --user enable --now cordelia"
has_not "starts the node"

service() { echo "${1:-active}" > "$HOME/.fake/service"; }

setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-running-node-is-restarted"
expect "installed=$NEW running=$NEW restart=done" 0 1
# An upgrade ends as it did: with what became of the node, and no steps.
has "The node was restarted and is running $NEW."
has_not "Next steps:"
check "the unit is read again before the restart" \
    "$(tr '\n' ' ' < "$HOME_DIR/.fake/calls")" "daemon-reload restart "

setup() {
    service; touch "$HOME/.fake/restart_does_not_take"
    echo "$OLD" > "$HOME/.fake/node_version"
}
run "a-restart-that-does-not-take"
expect "installed=$NEW running=$OLD restart=failed" 3 1

setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-node-left-as-it-is-when-asked" CORDELIA_NO_RESTART=1
expect "installed=$NEW running=$OLD restart=needed" 0 0

setup() { service; echo "$NEW" > "$HOME/.fake/node_version"; }
run "a-node-already-on-this-version"
expect "installed=$NEW running=$NEW restart=not-needed" 0 0

setup() { echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-node-that-is-not-the-service"
expect "installed=$NEW running=$OLD restart=needed" 3 0

setup() { echo "$NEW" > "$HOME/.fake/node_version"; }
run "a-node-that-is-not-the-service-on-this-version"
expect "installed=$NEW running=$NEW restart=not-needed" 0 0

setup() { service; : > "$HOME/.fake/node_version"; }
run "a-node-from-before-nodes-said-their-version"
expect "installed=$NEW running=$NEW restart=done" 0 1

# The update from a version whose API was on a port: the command installed
# asks on a socket, which that node does not have.
setup() { service; touch "$HOME/.fake/no_socket"; }
run "a-node-from-before-the-socket"
expect "installed=$NEW running=$NEW restart=done" 0 1

setup() {
    service; touch "$HOME/.fake/restart_does_not_take"
    : > "$HOME/.fake/node_version"
}
run "a-node-of-no-known-version-that-does-not-restart"
expect "installed=$NEW running=unknown restart=failed" 3 1

# On a Mac the agent is booted out, then bootstrapped from the plist just
# written, and not kickstarted.
PLIST_OF() { echo "$1/Library/LaunchAgents/ai.seeddrill.cordelia.plist"; }
MAC_RESTART() {
    echo "launchctl bootout gui/$(id -u)/ai.seeddrill.cordelia; launchctl bootstrap gui/$(id -u) \"$(PLIST_OF "$1")\" || (sleep 30; launchctl bootstrap gui/$(id -u) \"$(PLIST_OF "$1")\")"
}
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-running-node-on-a-mac" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=done" 0 1
check "the agent is booted out, then bootstrapped from its plist" \
    "$(tr '\n' ' ' < "$HOME_DIR/.fake/calls")" \
    "print gui/$(id -u)/ai.seeddrill.cordelia bootout gui/$(id -u)/ai.seeddrill.cordelia bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR") restart "
check "the plist bootstrapped names the binary installed" \
    "$(grep -c "<string>$HOME_DIR/.cordelia/bin/cordelia</string>" "$(PLIST_OF "$HOME_DIR")")" 1
has "The node was restarted and is running $NEW."

# A job that is gone by the time it is booted out: the bootout fails, and
# the bootstrap loads it all the same.
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; touch "$HOME/.fake/job_gone"; }
run "a-mac-agent-that-is-gone-already" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=done" 0 1
check "the bootstrap after the bootout that failed" \
    "$(tr '\n' ' ' < "$HOME_DIR/.fake/calls")" \
    "print gui/$(id -u)/ai.seeddrill.cordelia bootout gui/$(id -u)/ai.seeddrill.cordelia bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR") restart "
has_not "Boot-out failed"

# A bootstrap that fails while the job booted out is still going is tried
# again, a second later, and the restart is done.
setup() {
    service; echo "$OLD" > "$HOME/.fake/node_version"
    echo 1 > "$HOME/.fake/still_going"; touch "$HOME/.fake/count_sleeps"
}
run "a-mac-agent-that-is-still-going-once" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=done" 0 1
check "the bootstrap is tried again after a second" \
    "$(grep -v '^sleep 10\{0,1\}$' "$HOME_DIR/.fake/calls" | tr '\n' ' ')" \
    "print gui/$(id -u)/ai.seeddrill.cordelia bootout gui/$(id -u)/ai.seeddrill.cordelia bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR") bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR") restart "
check "the waits before the second bootstrap" \
    "$(sed -n '4,5p' "$HOME_DIR/.fake/calls" | tr '\n' ' ')" \
    "sleep 1 bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR") "
has_not "Bootstrap failed"

# One that still fails after the wait has failed for good: it is tried for
# 30 seconds, a second apart, and no longer; what launchctl said is
# printed, and the two commands to run by hand, on one line.
setup() {
    service; echo "$OLD" > "$HOME/.fake/node_version"
    touch "$HOME/.fake/bootstrap_fails" "$HOME/.fake/count_sleeps"
}
run "a-mac-agent-that-does-not-bootstrap" FAKE_OS=Darwin
# The bootout took: no node answers, as on a Mac.
expect "installed=$NEW running=unknown restart=failed" 3 0
has "The agent was booted out and is not loaded again: the node is not running."
check "bootouts" "$(grep -c '^bootout ' "$HOME_DIR/.fake/calls")" 1
check "bootstraps, over 30 seconds" "$(grep -c '^bootstrap ' "$HOME_DIR/.fake/calls")" 31
check "waits between them" "$(grep -c '^sleep 1$' "$HOME_DIR/.fake/calls")" 30
has "The restart command failed."
has "  Bootstrap failed: 5: Input/output error"
check "the two commands, on a line of their own" \
    "$(grep -cFx "  $(MAC_RESTART "$HOME_DIR")" "$HOME_DIR/.fake/out")" 1

# The wait is the one given, where one is.
setup() {
    service; echo "$OLD" > "$HOME/.fake/node_version"
    touch "$HOME/.fake/bootstrap_fails" "$HOME/.fake/count_sleeps"
}
run "a-mac-agent-that-does-not-bootstrap-in-a-wait-given" FAKE_OS=Darwin CORDELIA_BOOTSTRAP_WAIT_SECS=2
expect "installed=$NEW running=unknown restart=failed" 3 0
check "bootstraps, over 2 seconds" "$(grep -c '^bootstrap ' "$HOME_DIR/.fake/calls")" 3

# A bootstrap refused for a reason no wait changes is not tried again: a
# service that is disabled (119), a domain with no GUI login (125). Where
# the bootout did not take, nothing is said of a node that is not running.
setup() {
    service; echo "$OLD" > "$HOME/.fake/node_version"
    echo 119 > "$HOME/.fake/bootstrap_fails"; touch "$HOME/.fake/count_sleeps"
}
run "a-mac-agent-that-is-disabled" FAKE_OS=Darwin
expect "installed=$NEW running=unknown restart=failed" 3 0
check "bootstraps" "$(grep -c '^bootstrap ' "$HOME_DIR/.fake/calls")" 1
check "waits" "$(grep -c '^sleep 1$' "$HOME_DIR/.fake/calls")" 0
has "  Bootstrap failed: 119: Service is disabled"
has "The agent was booted out and is not loaded again: the node is not running."

setup() {
    service; echo "$OLD" > "$HOME/.fake/node_version"; touch "$HOME/.fake/job_gone"
    echo 125 > "$HOME/.fake/bootstrap_fails"; touch "$HOME/.fake/count_sleeps"
}
run "a-mac-domain-with-no-gui-login" FAKE_OS=Darwin
expect "installed=$NEW running=$OLD restart=failed" 3 0
check "bootstraps" "$(grep -c '^bootstrap ' "$HOME_DIR/.fake/calls")" 1
check "waits" "$(grep -c '^sleep 1$' "$HOME_DIR/.fake/calls")" 0
has "  Bootstrap failed: 125: Domain does not support specified action"
has_not "The agent was booted out"

# A job that is loaded, but not in this login's GUI domain (it was loaded
# over ssh, say): nothing is booted out or bootstrapped, the restart is
# needed, and the words say where the job is and what to do.
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; touch "$HOME/.fake/job_elsewhere"; }
run "a-mac-agent-in-another-domain" FAKE_OS=Darwin
expect "installed=$NEW running=$OLD restart=needed" 3 0
check "the calls: the domain asked, and nothing changed" \
    "$(tr '\n' ' ' < "$HOME_DIR/.fake/calls")" "print gui/$(id -u)/ai.seeddrill.cordelia "
check "what is said" "$(sed -n '/^The service is loaded, but not/,/^or run this installer/p' "$HOME_DIR/.fake/out")" \
"The service is loaded, but not in the GUI domain of this login
(gui/$(id -u)), where the restart acts: it was started from another
session, such as over ssh. Nothing was restarted. In the session that
started it, run:
  launchctl unload \"$(PLIST_OF "$HOME_DIR")\"; launchctl load \"$(PLIST_OF "$HOME_DIR")\"
or run this installer from a terminal of this Mac's own login."
has_not "A node is running: restarting it"

# Where the node is left as it is, or does not answer, the restart that
# is named is the same two commands.
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-mac-node-left-as-it-is-when-asked" FAKE_OS=Darwin CORDELIA_NO_RESTART=1
expect "installed=$NEW running=$OLD restart=needed" 0 0
check "the two commands, on a line of their own" \
    "$(grep -cFx "  $(MAC_RESTART "$HOME_DIR")" "$HOME_DIR/.fake/out")" 1
check "calls to launchctl that change anything" "$(cat "$HOME_DIR/.fake/calls")" ""

# The line printed, pasted into a shell as it is: the bootstrap that fails
# while the job booted out is still going is tried once more, 30 seconds
# later, and the node runs. One that fails for good is tried twice, and
# the line ends. A home whose name has a space is one path.
pasted() {
    sed -n 's/^  \(launchctl bootout .*\)$/\1/p' "$HOME_DIR/.fake/out" > "$HOME_DIR/.fake/line"
    : > "$HOME_DIR/.fake/calls"
    touch "$HOME_DIR/.fake/count_sleeps"
    set +e
    env HOME="$HOME_DIR" PATH="$STUBS:$PATH" FAKE_OS=Darwin sh -c "$(cat "$HOME_DIR/.fake/line")" \
        > /dev/null 2>&1
    PASTED=$?
    set -e
}
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-mac-restart-pasted" FAKE_OS=Darwin CORDELIA_NO_RESTART=1
echo 1 > "$HOME_DIR/.fake/still_going"
pasted
check "the line pasted ends well" "$PASTED" 0
check "the calls of the line pasted" "$(tr '\n' ' ' < "$HOME_DIR/.fake/calls")" \
    "bootout gui/$(id -u)/ai.seeddrill.cordelia bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR") sleep 30 bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR") restart "
check "the node runs" "$(cat "$HOME_DIR/.fake/node_version")" "$NEW"
touch "$HOME_DIR/.fake/bootstrap_fails"
pasted
check "the line pasted ends, failed" "$PASTED" 5
check "the calls of the line pasted that fails" "$(grep -c '^bootstrap ' "$HOME_DIR/.fake/calls")" 2

setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-mac-home with a space" FAKE_OS=Darwin CORDELIA_NO_RESTART=1
expect "installed=$NEW running=$OLD restart=needed" 0 0
pasted
check "the line pasted in a home with a space ends well" "$PASTED" 0
check "the plist bootstrapped in a home with a space" \
    "$(grep -c "^bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR")\$" "$HOME_DIR/.fake/calls")" 1

setup() { service; }
run "a-mac-node-that-does-not-answer" FAKE_OS=Darwin
expect "installed=$NEW running=unknown restart=needed" 3 0
has "If it stays on the previous version: $(MAC_RESTART "$HOME_DIR")"
check "calls to launchctl that change anything" "$(cat "$HOME_DIR/.fake/calls")" ""

# The menu bar app runs, and the node's job is not loaded. launchd's
# whole list then has one line with the node's label in it, the app's
# (application.ai.seeddrill.cordelia.menubar.<n>.<n>). That is no node:
# nothing is said of a service or restarted, on an upgrade or at a first
# install.
menu_bar_app_only() {
    check "the list has only the menu bar app's line with the label" \
        "$(env HOME="$HOME_DIR" FAKE_OS=Darwin "$STUBS/launchctl" list | grep -c ai.seeddrill.cordelia)" 1
    check "the label itself is not loaded" \
        "$(env HOME="$HOME_DIR" FAKE_OS=Darwin "$STUBS/launchctl" list ai.seeddrill.cordelia >/dev/null 2>&1 && echo 0 || echo $?)" 113
    has_not "The service is running"
    check "calls to launchctl that change anything" "$(cat "$HOME_DIR/.fake/calls")" ""
}
setup() {
    mkdir -p "$HOME/.cordelia"; touch "$HOME/.cordelia/identity.key"
    touch "$HOME/.fake/menu_bar_app"
}
run "a-mac-upgrade-beside-the-menu-bar-app" FAKE_OS=Darwin
expect "installed=$NEW running=none restart=not-needed" 0 0
menu_bar_app_only

# At a first install the app's line is no node either: the node is
# started, once, and nothing is booted out.
setup() { touch "$HOME/.fake/menu_bar_app"; }
run "a-first-install-on-a-mac-beside-the-menu-bar-app" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
has_not "The service is running"
check "the agent is looked for, then bootstrapped from its plist" "$(tr '\n' ' ' < "$HOME_DIR/.fake/calls")" \
    "print gui/$(id -u)/ai.seeddrill.cordelia bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR") start "
first_install_says "" "$NEW"

# Both run: the node is found by its label, and restarted.
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; touch "$HOME/.fake/menu_bar_app"; }
run "a-running-node-on-a-mac-beside-the-menu-bar-app" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=done" 0 1

# What the first ten leave open.


# A binary that does not run here takes nobody's place.
setup() {
    service; echo "$OLD" > "$HOME/.fake/node_version"
    mkdir -p "$HOME/.cordelia/bin"; echo "the one before" > "$HOME/.cordelia/bin/cordelia"
    touch "$HOME/.fake/binary_does_not_run"
}
run "a-binary-that-does-not-run"
check "the exit code" "$CODE" 1
check "restarts" "$(restarts)" 0
check "the binary in place" "$(cat "$HOME_DIR/.cordelia/bin/cordelia")" "the one before"
check "the last line" "$LAST" "Error: the downloaded binary does not run on this machine. Nothing was changed."
has "  cannot execute binary file"
check "the new binary beside it" "$(ls "$HOME_DIR/.cordelia/bin")" "cordelia"

# The node is asked as the service runs, whatever the shell carries.
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-shell-with-settings-for-another-node" CORDELIA_CONFIG=/elsewhere/config.toml \
    CORDELIA_DATA_DIR=/elsewhere CORDELIA_HTTP_PORT=9999
expect "installed=$NEW running=$NEW restart=done" 0 1
for setting in CORDELIA_CONFIG=/elsewhere/config.toml CORDELIA_HTTP_PORT=9999 \
    CORDELIA_P2P_PORT=9998 CORDELIA_BIND_ADDRESS=::1; do
    setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
    run "a-shell-with-${setting%%=*}" "$setting"
    expect "installed=$NEW running=$NEW restart=done" 0 1
done

# A first install sets the node up where the service will look for it.
setup() { :; }
run "a-first-install-in-a-shell-with-settings" CORDELIA_DATA_DIR="$WORK/elsewhere"
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
first_install_says "" "$NEW"
check "the key is where the service looks" \
    "$(ls "$HOME_DIR/.cordelia/identity.key" 2>/dev/null)" "$HOME_DIR/.cordelia/identity.key"

# The restart command itself fails: said as that, and at once.
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; touch "$HOME/.fake/restart_command_fails"; }
run "a-restart-command-that-fails"
expect "installed=$NEW running=$OLD restart=failed" 3 1
has "The restart command failed."

# A node that says the new version only after some asking.
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; echo 0 > "$HOME/.fake/slow"; }
run "a-node-that-takes-a-while-to-come-up" CORDELIA_RESTART_WAIT_SECS=20
expect "installed=$NEW running=$NEW restart=done" 0 1

# A service that is running with a node that does not answer is left alone.
setup() { service; }
run "a-node-that-does-not-answer"
expect "installed=$NEW running=unknown restart=needed" 3 0
has "it may still be"

# Nor is one that says it is busy restarted: it is waited for, as one that
# says nothing is, though the command says of it that it took the connection.
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; : > "$HOME/.fake/busy"; }
run "a-node-that-is-busy"
expect "installed=$NEW running=unknown restart=needed" 3 0
has "it may still be"

# One that answers late, and is on this version already, is not restarted.
setup() { service; echo "$NEW" > "$HOME/.fake/node_version"; echo 2 > "$HOME/.fake/late"; }
run "a-node-on-this-version-that-answers-late" CORDELIA_ANSWER_WAIT_SECS=5
expect "installed=$NEW running=$NEW restart=not-needed" 0 0

# A wait for an answer that is no number is the default, and the script ends.
setup() { service; }
run "a-wait-that-is-no-number" CORDELIA_ANSWER_WAIT_SECS=soon
expect "installed=$NEW running=unknown restart=needed" 3 0

setup() { service; }
run "a-wait-that-is-too-long-a-number" CORDELIA_ANSWER_WAIT_SECS=99999999999999999999
expect "installed=$NEW running=unknown restart=needed" 3 0

# A unit that is starting has a node, or is about to.
setup() { service activating; }
run "a-unit-that-is-starting"
expect "installed=$NEW running=unknown restart=needed" 3 0

# On an upgrade: a first install would start it.
setup() { service failed; mkdir -p "$HOME/.cordelia"; touch "$HOME/.cordelia/identity.key"; }
run "a-unit-that-failed"
expect "installed=$NEW running=none restart=not-needed" 0 0

# Only 1 asks for the node to be left.
setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-zero-does-not-ask-for-the-node-to-be-left" CORDELIA_NO_RESTART=0
expect "installed=$NEW running=$NEW restart=done" 0 1

setup() { echo "$OLD" > "$HOME/.fake/node_version"; }
run "a-node-that-is-not-the-service-left-when-asked" CORDELIA_NO_RESTART=1
expect "installed=$NEW running=$OLD restart=needed" 0 0

setup() { service; echo "$NEW" > "$HOME/.fake/node_version"; }
run "a-node-on-this-version-left-when-asked" CORDELIA_NO_RESTART=1
expect "installed=$NEW running=$NEW restart=not-needed" 0 0

# What a node says its version is reaches the last line as a version only.
setup() { service; printf '%s' '0.9.0\\ntest;rm' > "$HOME/.fake/node_version"; }
run "a-version-with-other-characters" CORDELIA_NO_RESTART=1
expect "installed=$NEW running=0.9.0ntestrm restart=needed" 0 0

# The version before is kept once, and a second run leaves that copy.
setup() {
    mkdir -p "$HOME/.cordelia/bin"; echo "the one before" > "$HOME/.cordelia/bin/cordelia"
    touch "$HOME/.cordelia/identity.key"
}
run "the-version-before-is-kept"
expect "installed=$NEW running=none restart=not-needed" 0 0
# A later run with no node running ends as it did.
has "  cordelia status       # whether all is well"
has_not "Then one of these three:"
check "the copy kept" "$(cat "$HOME_DIR/.cordelia/bin/cordelia.prev")" "the one before"
again "the-version-before-is-kept-at-a-second-run"
expect "installed=$NEW running=none restart=not-needed" 0 0
check "the copy kept after a second run" "$(cat "$HOME_DIR/.cordelia/bin/cordelia.prev")" "the one before"
# The first run added Cordelia to PATH in the shell's file, and this
# shell's PATH still lacks it: the closing words say so again.
has "Open a new terminal first if 'cordelia' is not found."

# Where this shell's PATH has the directory already, nothing is said of
# a new terminal.
setup() { :; }
run "a-first-install-with-cordelia-on-path" \
    PATH="$WORK/home-a-first-install-with-cordelia-on-path/.cordelia/bin:$STUBS:$PATH"
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
has "Next steps, one of these three:"
has_not "Open a new terminal"
has_not "to PATH in"

# A user who does not linger is told, after the start, that the node runs
# only while they are logged in, with the one command that changes it.
setup() { touch "$HOME/.fake/no_linger"; }
run "a-first-install-of-a-user-who-does-not-linger"
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
has "The node runs as a background service.
The node runs only while you are logged in. To start it with the machine, and
to keep it running after you log out, run:
  sudo loginctl enable-linger $(whoami)"

# A data directory that an earlier run left open to others, and the
# configuration file in it, are set to their owner's alone: with a node
# that is running, and with none.
setup() {
    mkdir -p "$HOME/.cordelia/bin"; echo "the one before" > "$HOME/.cordelia/bin/cordelia"
    touch "$HOME/.cordelia/identity.key" "$HOME/.cordelia/config.toml"
    chmod 775 "$HOME/.cordelia"; chmod 664 "$HOME/.cordelia/config.toml"
}
run "a-data-directory-that-was-open-to-others"
expect "installed=$NEW running=none restart=not-needed" 0 0
private
has "/.cordelia could be read, written or entered by others than its owner and its group: setting it to its owner's alone (mode 700)."
check "the key's mode is left as it was" \
    "$(mode_of "$HOME_DIR/.cordelia/identity.key")" "$(mode_of "$HOME_DIR/.fake/calls")"

setup() {
    service; echo "$OLD" > "$HOME/.fake/node_version"
    mkdir -p "$HOME/.cordelia"; touch "$HOME/.cordelia/identity.key" "$HOME/.cordelia/config.toml"
    chmod 775 "$HOME/.cordelia"; chmod 664 "$HOME/.cordelia/config.toml"
}
run "an-upgrade-of-a-data-directory-that-was-open-to-others"
expect "installed=$NEW running=$NEW restart=done" 0 1
private

# A data directory shared with its group on purpose, and open to nobody
# else, is left as it is, and so is the configuration file in it: nothing
# is set, and nothing is said. A first install's own is made private.
setup() {
    mkdir -p "$HOME/.cordelia/bin"; echo "the one before" > "$HOME/.cordelia/bin/cordelia"
    touch "$HOME/.cordelia/identity.key" "$HOME/.cordelia/config.toml"
    chmod 750 "$HOME/.cordelia"; chmod 640 "$HOME/.cordelia/config.toml"
}
run "a-data-directory-shared-with-its-group"
expect "installed=$NEW running=none restart=not-needed" 0 0
check "the data directory's mode" "$(mode_of "$HOME_DIR/.cordelia")" "drwxr-x---"
check "the configuration file's mode" \
    "$(mode_of "$HOME_DIR/.cordelia/config.toml")" "-rw-r-----"
has_not "could be read, written or entered by others"

# A data directory that is a symbolic link to one shared with its group
# is read where the link leads, as the node reads it: it is left as it is,
# and nothing is said. So is one whose others have only the sticky bit.
setup() {
    mkdir -p "$HOME/shared/bin"; echo "the one before" > "$HOME/shared/bin/cordelia"
    touch "$HOME/shared/identity.key" "$HOME/shared/config.toml"
    chmod 750 "$HOME/shared"; chmod 640 "$HOME/shared/config.toml"
    ln -s "$HOME/shared" "$HOME/.cordelia"
}
run "a-data-directory-that-is-a-link-to-one-shared-with-its-group"
expect "installed=$NEW running=none restart=not-needed" 0 0
check "the mode of the directory the link leads to" "$(mode_of "$HOME_DIR/shared")" "drwxr-x---"
check "the configuration file's mode" "$(mode_of "$HOME_DIR/shared/config.toml")" "-rw-r-----"
has_not "could be read, written or entered by others"

setup() {
    mkdir -p "$HOME/.cordelia/bin"; echo "the one before" > "$HOME/.cordelia/bin/cordelia"
    touch "$HOME/.cordelia/identity.key" "$HOME/.cordelia/config.toml"
    chmod 1750 "$HOME/.cordelia"; chmod 640 "$HOME/.cordelia/config.toml"
}
run "a-data-directory-whose-others-have-only-the-sticky-bit"
expect "installed=$NEW running=none restart=not-needed" 0 0
check "the data directory's mode" "$(mode_of "$HOME_DIR/.cordelia")" "drwxr-x--T"
has_not "could be read, written or entered by others"

# A configuration file that is a link is kept elsewhere: no mode is set
# through the link, and the data directory is set as it always is.
setup() {
    mkdir -p "$HOME/.cordelia"; touch "$HOME/.cordelia/identity.key" "$HOME/kept-elsewhere.toml"
    chmod 775 "$HOME/.cordelia"; chmod 664 "$HOME/kept-elsewhere.toml"
    ln -s "$HOME/kept-elsewhere.toml" "$HOME/.cordelia/config.toml"
}
run "a-configuration-file-that-is-a-link"
expect "installed=$NEW running=none restart=not-needed" 0 0
check "the data directory's mode" "$(mode_of "$HOME_DIR/.cordelia")" "drwx------"
check "the mode of the file that the link leads to" \
    "$(mode_of "$HOME_DIR/kept-elsewhere.toml")" "-rw-rw-r--"
check "the configuration file is still a link" \
    "$(mode_of "$HOME_DIR/.cordelia/config.toml" | cut -c1)" "l"

# A machine with no service manager that the script can use: Linux with
# no systemd user session. The next steps name the command that runs the
# node by hand, on a line of its own, and say that it runs until that
# terminal is closed. The command that starts the service cannot work
# there, and is not named.
setup() { touch "$HOME/.fake/no_user_session"; }
run "a-first-install-with-no-systemd-user-session"
expect "installed=$NEW running=none restart=not-needed" 0 0
check "the first of the next steps" \
    "$(sed -n '/^Next steps:/,/^Then one of these three:/p' "$HOME_DIR/.fake/out")" \
    "Next steps:
  cordelia start
                        # run the node yourself: you have no systemd user session here.
                        # It runs until you close that terminal
Then one of these three:"
has "You have no systemd user session here, so the service cannot start."
has "Then one of these three:"
check "nothing is started" "$(cat "$HOME_DIR/.fake/calls")" ""
has_not "starts the node"
has "  cordelia sync claude  # turn on memory sync: lists what it found"
has_not "systemctl --user enable --now cordelia"

# A first install whose set-up fails says so, and is no success.
setup() { touch "$HOME/.fake/init_fails"; }
run "a-set-up-that-fails"
check "the exit code" "$CODE" 1
check "the last line" "$LAST" "Error: cordelia init failed. The binary is installed; the node is not set up."

# A download that is not the one its checksum names, or that has none, is
# not installed: another file's, an empty file, and a page of an error.
setup() { :; }
echo "0000000000000000000000000000000000000000000000000000000000000000" > "$WORK/sum-of-another"
: > "$WORK/sum-empty"
echo "<html>Not Found</html>" > "$WORK/sum-a-page"
for sum in sum-of-another sum-empty sum-a-page; do
    run "a-download-with-$sum" FAKE_SUM="$WORK/$sum"
    check "the exit code" "$CODE" 1
    has "Error: checksum mismatch. Nothing was changed."
    check "what was installed" "$(ls "$HOME_DIR/.cordelia" 2>/dev/null)" ""
done

# The tools of this machine, but those that work out a checksum. openssl
# does it alone. With none of them nothing is installed. A link that leads
# nowhere is no tool: the shell goes on to the next of that name.
mkdir "$WORK/tools" "$WORK/openssl"
IFS_WAS="$IFS"; IFS=:
for dir in $PATH; do
    for tool in "$dir"/*; do
        case "${tool##*/}" in
            sha256sum | shasum | openssl | '*') ;;
            *) [ ! -e "$tool" ] || [ -e "$WORK/tools/${tool##*/}" ] \
                || ln -s "$tool" "$WORK/tools/${tool##*/}" ;;
        esac
    done
done
IFS="$IFS_WAS"
if openssl=$(command -v openssl); then
    ln -s "$openssl" "$WORK/openssl/openssl"
    run "a-machine-with-openssl-alone" PATH="$STUBS:$WORK/openssl:$WORK/tools"
    expect "installed=$NEW running=$NEW restart=not-needed" 0 0
    run "openssl-alone-and-another-checksum" PATH="$STUBS:$WORK/openssl:$WORK/tools" \
        FAKE_SUM="$WORK/sum-of-another"
    check "the exit code" "$CODE" 1
    has "Error: checksum mismatch. Nothing was changed."
fi
# A tool that fails says nothing, and an empty file says the same.
mkdir "$WORK/fails"
printf '#!/bin/sh\nexit 1\n' > "$WORK/fails/sha256sum"; chmod +x "$WORK/fails/sha256sum"
run "a-hash-tool-that-fails-and-an-empty-checksum" \
    PATH="$STUBS:$WORK/fails:$WORK/tools" FAKE_SUM="$WORK/sum-empty"
check "the exit code" "$CODE" 1
check "what was installed" "$(ls "$HOME_DIR/.cordelia" 2>/dev/null)" ""
run "a-machine-that-can-check-nothing" PATH="$STUBS:$WORK/tools"
check "the exit code" "$CODE" 1
has "Error: the download could not be checked. Nothing was changed."
check "what was installed" "$(ls "$HOME_DIR/.cordelia" 2>/dev/null)" ""

# On a Mac a first install bootstraps the agent from its plist, in this
# login's GUI domain, and boots nothing out.
setup() { :; }
run "a-first-install-on-a-mac" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
first_install_says "" "$NEW"
check "the agent is looked for, then bootstrapped from its plist" "$(tr '\n' ' ' < "$HOME_DIR/.fake/calls")" \
    "print gui/$(id -u)/ai.seeddrill.cordelia bootstrap gui/$(id -u) $(PLIST_OF "$HOME_DIR") start "
has "The node runs as a background service."

setup() { :; }
run "a-first-install-on-a-mac-told-not-to-start" FAKE_OS=Darwin CORDELIA_NO_START=1
expect "installed=$NEW running=none restart=not-needed" 0 0
first_install_says "launchctl load \"$(PLIST_OF "$HOME_DIR")\""
check "calls to launchctl that change anything" "$(cat "$HOME_DIR/.fake/calls")" ""

# A bootstrap refused, as where this login has no GUI domain (over ssh, with
# nobody logged in at the Mac): tried once, what launchctl said, and the
# command to run from the Mac's own login.
setup() { echo 125 > "$HOME/.fake/bootstrap_fails"; }
run "a-first-install-on-a-mac-whose-bootstrap-fails" FAKE_OS=Darwin
expect "installed=$NEW running=none restart=failed" 3 0
check "bootstraps" "$(grep -c '^bootstrap ' "$HOME_DIR/.fake/calls")" 1
has "  Bootstrap failed: 125: Domain does not support specified action
The service did not start. To start it, run the first of the next steps, from a terminal of this Mac's own login."
first_install_says "launchctl load \"$(PLIST_OF "$HOME_DIR")\"" none failed

# Refused for another reason: the login is not the cause, and not named.
setup() { echo 5 > "$HOME/.fake/bootstrap_fails"; }
run "a-first-install-on-a-mac-whose-bootstrap-fails-otherwise" FAKE_OS=Darwin
expect "installed=$NEW running=none restart=failed" 3 0
has "  Bootstrap failed: 5: Input/output error
The service did not start. To start it, run the first of the next steps."
has_not "own login"

# Over ssh, with the agent loaded already in the GUI domain of the Mac's
# login: launchctl list does not see it there, and the node is not up yet.
# It is not bootstrapped again, which would fail. The node is waited for.
setup() { touch "$HOME/.fake/job_in_gui_only"; echo "$NEW" > "$HOME/.fake/node_version"; echo 1 > "$HOME/.fake/late"; }
run "a-first-install-over-ssh-on-a-mac-whose-agent-is-loaded" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
check "nothing is bootstrapped" "$(grep -c '^bootstrap ' "$HOME_DIR/.fake/calls" || true)" 0
has "The service is loaded already, in this Mac's own login.
The node runs as a background service."
first_install_says "" "$NEW"

# A home whose name has a space: the start command quotes the plist's path.
setup() { :; }
run "a-first-install-on-a-mac-home with a space" FAKE_OS=Darwin CORDELIA_NO_START=1
first_install_says "launchctl load \"$(PLIST_OF "$HOME_DIR")\""

setup() { mkdir -p "$HOME/.cordelia"; touch "$HOME/.cordelia/identity.key"; }
run "an-upgrade-on-a-mac-of-a-node-stopped-on-purpose" FAKE_OS=Darwin
expect "installed=$NEW running=none restart=not-needed" 0 0
check "calls to launchctl that change anything" "$(cat "$HOME_DIR/.fake/calls")" ""
# The service's own commands are not listed: the next steps say the one
# to run.
has_not "  Stop:"

# A Mac where Login Items has the node switched off, from an earlier
# install under the same label (issue #89): the node runs now, and will
# not start at the next login. The script says so, with the one step to
# switch it on, before the line for a program, and the install stands.
SWITCHED_OFF="macOS has cordelia switched off in Login Items, so the node will not start when you log in.
Run this command to open Login Items:
  open \"x-apple.systempreferences:com.apple.LoginItems-Settings.extension\"
Then switch on cordelia there.
It is the one in lower case, with the black icon."
switched_off_said() {
    check "what is said of Login Items" \
        "$(grep -A 4 '^macOS has cordelia switched off' "$HOME_DIR/.fake/out")" "$SWITCHED_OFF"
}
asked_once() {
    check "the plist that macOS is asked of" \
        "$(cat "$HOME_DIR/.fake/osascript")" "JavaScript asks $(PLIST_OF "$HOME_DIR")"
}
# The one that stops osascript after its wait writes nowhere: an answer
# that comes at once is not held for the wait (10 seconds).
not_held() {
    check "the script waits for osascript alone" "$([ "$TOOK" -lt 8 ] && echo yes)" yes
}
setup() {
    service; echo "$OLD" > "$HOME/.fake/node_version"; echo 2 > "$HOME/.fake/login_item"
}
run "a-mac-node-switched-off-in-login-items" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=done" 0 1
switched_off_said
asked_once
not_held
has "The node was restarted and is running $NEW."

setup() { echo 2 > "$HOME/.fake/login_item"; }
run "a-first-install-on-a-mac-switched-off-in-login-items" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
switched_off_said
asked_once
not_held
first_install_says "" "$NEW"
# The bootstrap starts the node with the switch off. What is said of Login
# Items comes after the start, so that it is not read as a reason why the
# start failed.
check "the words of the start, then of Login Items" \
    "$(grep -e '^The script now starts the node' -e '^The node runs as' -e '^macOS has cordelia switched off' "$HOME_DIR/.fake/out")" \
    "The script now starts the node as a background service.
The node runs as a background service.
macOS has cordelia switched off in Login Items, so the node will not start when you log in."

# Every other answer says nothing: enabled, not registered, one that is
# no status, and none at all (a macOS before 13, or the default of the
# cases above). On Linux macOS is not asked.
for status in 1 0 "2 or so" ""; do
    setup() { service; echo "$OLD" > "$HOME/.fake/node_version"; }
    run "a-mac-whose-login-item-says-${status:-nothing}" FAKE_OS=Darwin
    [ -n "$status" ] && printf '%s\n' "$status" > "$HOME_DIR/.fake/login_item"
    again "a-mac-whose-login-item-says-${status:-nothing}-again" FAKE_OS=Darwin
    expect "installed=$NEW running=$NEW restart=not-needed" 0 0
    has_not "Login Items"
    check "macOS is asked" "$(wc -l < "$HOME_DIR/.fake/osascript" | tr -d ' ')" 2
done

# Not found (3), as macOS can say for a moment just after the plist is
# bootstrapped: asked again, half a second apart, while it says so, for
# up to 3 seconds. One that says 3 then 2 is switched off; one that says
# 3 throughout says nothing.
setup() { printf '3\n3\n2\n' > "$HOME/.fake/login_item"; }
run "a-mac-login-item-not-found-at-first" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
switched_off_said
check "macOS is asked until it finds it" "$(wc -l < "$HOME_DIR/.fake/osascript" | tr -d ' ')" 3

setup() { echo 3 > "$HOME/.fake/login_item"; }
run "a-mac-login-item-never-found" FAKE_OS=Darwin
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
has_not "Login Items"
check "macOS is asked for 3 seconds" "$(wc -l < "$HOME_DIR/.fake/osascript" | tr -d ' ')" 7
check "the waits between" "$([ "$TOOK" -ge 3 ] && echo yes)" yes

# An osascript that hangs is stopped after the wait, the install goes on,
# and nothing is said of Login Items.
setup() { touch "$HOME/.fake/login_item_hangs"; }
run "a-mac-whose-osascript-hangs" FAKE_OS=Darwin CORDELIA_LOGIN_ITEM_WAIT_SECS=1
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
has_not "Login Items"
asked_once
check "osascript is stopped after its wait" "$([ "$TOOK" -lt 30 ] && echo yes)" yes

# Whatever the shell carries.
setup() { echo 2 > "$HOME/.fake/login_item"; }
run "a-first-install-on-linux-asks-nothing-of-login-items" PLIST_FILE=/elsewhere.plist
expect "installed=$NEW running=$NEW restart=not-needed" 0 0
has_not "Login Items"

if [ "$FAILED" -ne 0 ]; then
    exit 1
fi
echo "install.sh: $CASES cases pass"
