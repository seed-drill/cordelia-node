#!/bin/sh
# Cordelia install script
# Usage: curl -fsSL https://github.com/seed-drill/cordelia-node/releases/latest/download/install.sh | sh
#        Pre-release: CORDELIA_VERSION=v0.2.0-alpha.31 sh install.sh
#
# Detects platform/architecture, downloads binary from GitHub Releases,
# verifies SHA-256 checksum, installs to ~/.cordelia/bin/, sets up
# system service (launchctl on macOS, systemd on Linux).
#
# Run on a machine whose node is running as that service, it restarts the
# node on the version it installed, and waits until the node says so.
# CORDELIA_NO_RESTART=1 leaves the node as it is.
#
# A first install also starts the node as that service, and waits until it
# answers. CORDELIA_NO_START=1 sets it up and starts nothing. A later run
# starts no node that is not running: a person may have stopped it. Run
# under sudo, the script refuses: it sets the node up for its own user.
#
# Where the install completes, the last line it prints is for a program:
#   cordelia-install: installed=<version> running=<version|none|unknown> restart=<done|not-needed|needed|failed>
# running: the version of the node on this machine; none where no node is
# there; unknown where one is there and does not say (it does not answer,
# or is of a version that this one's command cannot ask).
# restart, at a first install: not-needed where the node was started and
# answers, or was not started (CORDELIA_NO_START=1, or no service manager
# here); failed where the service manager refused to start it; needed
# where the service started and the node did not answer in the wait.
# It exits 0 where the node that is running, if one is, is the version
# installed, or was left as it is because that was asked, or where a first
# install started nothing; 3 where a node is on another version, or does
# not answer, when it ends, or where a first start failed; and otherwise
# (1, or the code of the step that failed) where the install did not
# complete: what it printed then says why, and has no such line.
#
# Spec: seed-drill/specs/operations.md §1

set -eu

REPO="seed-drill/cordelia-node"
INSTALL_DIR="$HOME/.cordelia/bin"
DATA_DIR="$HOME/.cordelia"
VERSION="${CORDELIA_VERSION:-latest}"
# A count of seconds from the environment, or the default where it is none.
seconds_or() {
    case "$1" in
        ''|*[!0-9]*|??????*) echo "$2" ;;
        *)           echo "$1" ;;
    esac
}
# How long to wait for a restarted node to say that it is the new version,
# and for a node whose service is running to answer at all.
RESTART_WAIT_SECS=$(seconds_or "${CORDELIA_RESTART_WAIT_SECS:-}" 60)
ANSWER_WAIT_SECS=$(seconds_or "${CORDELIA_ANSWER_WAIT_SECS:-}" 10)
# On macOS, how long a bootstrap of the agent is tried again, a second
# apart, while the job that was booted out has not finished going. The
# node stops within 30 seconds of being told to (NODE_STOP_TIMEOUT_SECS),
# and launchd kills a job that has not exited 20 seconds after it was told
# to stop (its default ExitTimeOut): a job still there after 30 seconds
# does not go by waiting.
BOOTSTRAP_WAIT_SECS=$(seconds_or "${CORDELIA_BOOTSTRAP_WAIT_SECS:-}" 30)
# On macOS, how long to wait for macOS to say what it has of the agent as
# a login item. The call goes to background task management, which can
# hang, and macOS has no timeout(1). An answer comes in well under a
# second: one that has not come in 10 seconds is taken as none.
LOGIN_ITEM_WAIT_SECS=$(seconds_or "${CORDELIA_LOGIN_ITEM_WAIT_SECS:-}" 10)
# CORDELIA_NO_START=1: a first install sets the node up and does not start
# it (start_first_node). CORDELIA_NO_RESTART=1: an upgrade leaves a node
# that is running as it is (settle_running_node).

# ── Platform detection ──────────────────────────────────────────────

detect_platform() {
    OS="$(uname -s)"
    ARCH="$(uname -m)"

    case "$OS" in
        Darwin) PLATFORM="darwin" ;;
        Linux)  PLATFORM="linux" ;;
        *)
            echo "Error: unsupported OS: $OS"
            echo "Cordelia supports macOS and Linux. Windows users: install via WSL2."
            exit 1
            ;;
    esac

    case "$ARCH" in
        x86_64|amd64)   ARCH="amd64" ;;
        aarch64|arm64)  ARCH="arm64" ;;
        *)
            echo "Error: unsupported architecture: $ARCH"
            exit 1
            ;;
    esac

    BINARY="cordelia-${PLATFORM}-${ARCH}"
}

# ── Download ────────────────────────────────────────────────────────

resolve_version() {
    if [ "$VERSION" = "latest" ]; then
        VERSION=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
            | grep '"tag_name"' | head -1 | cut -d'"' -f4) || true
        if [ -z "$VERSION" ]; then
            echo "Error: could not determine the latest release of ${REPO}."
            echo "  If only pre-releases exist, pin one: CORDELIA_VERSION=v0.2.0-alpha.31 sh install.sh"
            echo "  Releases: https://github.com/${REPO}/releases"
            exit 1
        fi
    fi
}

download_binary() {
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    BINARY_URL="${BASE_URL}/${BINARY}"
    CHECKSUM_URL="${BASE_URL}/${BINARY}.sha256"

    echo "Downloading ${BINARY}..."
    TMPDIR=$(mktemp -d)
    # Also the new binary where it was put beside the old one and did not
    # take its place.
    trap 'rm -rf "$TMPDIR"; rm -f "${INSTALL_DIR}/cordelia.new"' EXIT

    if ! curl -fsSL -o "${TMPDIR}/cordelia" "$BINARY_URL"; then
        echo "Error: download failed: ${BINARY_URL}"
        exit 1
    fi
    if ! curl -fsSL -o "${TMPDIR}/checksum.sha256" "$CHECKSUM_URL"; then
        echo "Error: download failed: ${CHECKSUM_URL}"
        exit 1
    fi

    # No check, no install: what is not a SHA-256 (an empty file, a page
    # that says an error) matches nothing, and a machine that cannot work
    # one out stops here.
    EXPECTED=$(awk '{print $1; exit}' "${TMPDIR}/checksum.sha256")
    if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL=$(sha256sum "${TMPDIR}/cordelia" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        ACTUAL=$(shasum -a 256 "${TMPDIR}/cordelia" | awk '{print $1}')
    elif command -v openssl >/dev/null 2>&1; then
        ACTUAL=$(openssl dgst -sha256 "${TMPDIR}/cordelia" | awk '{print $NF}')
    else
        echo "Error: the download could not be checked. Nothing was changed."
        echo "  Install sha256sum, shasum or openssl. Then run this again."
        exit 1
    fi

    if ! printf '%s\n' "$EXPECTED" | grep -Eq '^[0-9a-f]{64}$' \
        || [ "$EXPECTED" != "$ACTUAL" ]; then
        echo "Error: checksum mismatch. Nothing was changed."
        echo "  expected: ${EXPECTED}"
        echo "  actual:   ${ACTUAL}"
        exit 1
    fi
}

# ── Install ─────────────────────────────────────────────────────────

# Whether others than its owner and its group may read, write or enter
# what is at $1: everyone else's r, w or x. Where $1 is a symbolic link,
# what it leads to is read, as the node reads it. The sticky bit alone
# (T in the last place) lets nobody in.
open_to_others() {
    others=$(ls -ldL "$1" | cut -c8-10)
    case "$others" in
        r??|?w?|??x|??t) return 0 ;;
        *) return 1 ;;
    esac
}

# The data directory holds the device's key, the database and the node's
# socket. One that this run makes is its owner's alone (mode 700), and
# so is the configuration file in it (mode 600), but one that is a
# symbolic link: that file is kept elsewhere, and no mode is set through
# the link. One that was there before is set so only where others than
# its owner and its group may read, write or enter it, as the node does
# when it starts, and the script says so: a directory shared with its
# group on purpose is left as it is. Where a mode cannot be set, the
# script says so and goes on.
MADE_DATA_DIR=""
private_data_dir() {
    if [ ! -d "$DATA_DIR" ]; then
        mkdir -p "$DATA_DIR"
        MADE_DATA_DIR=yes
    elif [ -z "$MADE_DATA_DIR" ]; then
        open_to_others "$DATA_DIR" || return 0
        echo "${DATA_DIR} could be read, written or entered by others than its owner and its group: setting it to its owner's alone (mode 700)."
    fi
    chmod 700 "$DATA_DIR" 2>/dev/null \
        || echo "Warning: could not set ${DATA_DIR} to mode 700."
    if [ -f "${DATA_DIR}/config.toml" ] && [ ! -L "${DATA_DIR}/config.toml" ]; then
        chmod 600 "${DATA_DIR}/config.toml" 2>/dev/null \
            || echo "Warning: could not set ${DATA_DIR}/config.toml to mode 600."
    fi
}

install_binary() {
    private_data_dir
    mkdir -p "$INSTALL_DIR"

    # Put the new binary beside the old one, then rename it into place: a
    # running node keeps its old file, and a plain copy over it would fail
    # ("Text file busy").
    cp "${TMPDIR}/cordelia" "${INSTALL_DIR}/cordelia.new"
    chmod +x "${INSTALL_DIR}/cordelia.new"

    # It has to run here before it takes the place of one that does.
    INSTALLED=$("${INSTALL_DIR}/cordelia.new" --version 2>"${TMPDIR}/version.err" \
        | awk '{print $2; exit}') || true
    INSTALLED=$(printf '%s' "$INSTALLED" | tr -cd '0-9A-Za-z.+-') || true
    if [ -z "$INSTALLED" ]; then
        # What the system said of it, where it said anything. (The new
        # binary goes as the script ends.)
        sed 's/^/  /' "${TMPDIR}/version.err" 2>/dev/null || true
        echo "Error: the downloaded binary does not run on this machine. Nothing was changed."
        exit 1
    fi

    # Keep the version before for rollback (§10.4), unless it is this one:
    # a second run of the same version leaves the earlier copy alone.
    if [ -f "${INSTALL_DIR}/cordelia" ] \
        && ! cmp -s "${INSTALL_DIR}/cordelia" "${INSTALL_DIR}/cordelia.new"; then
        cp "${INSTALL_DIR}/cordelia" "${INSTALL_DIR}/cordelia.prev"
        echo "Previous version backed up to cordelia.prev"
    fi

    mv -f "${INSTALL_DIR}/cordelia.new" "${INSTALL_DIR}/cordelia"
    echo "Installed to ${INSTALL_DIR}/cordelia"
}

# Whether the node is running as a service now, which makes this an upgrade.
# A unit that is starting counts: it has a node, or is about to. On macOS
# launchd is asked for the label itself. It answers 0 where the job is
# loaded, and 113 where it is not. The whole list is not searched: the
# label of the menu bar app holds this one
# (application.ai.seeddrill.cordelia.menubar.<n>.<n>).
service_running() {
    case "$PLATFORM" in
        linux)
            UNIT_STATE=$(systemctl --user is-active cordelia 2>/dev/null) || true
            [ "$UNIT_STATE" = active ] || [ "$UNIT_STATE" = activating ]
            ;;
        darwin) launchctl list ai.seeddrill.cordelia >/dev/null 2>&1 ;;
        *)      return 1 ;;
    esac
}

# The command just installed, run as the service runs it: with the
# service's data directory, and none of the settings that the shell this
# script runs in may carry for another node.
as_the_service() {
    (
        unset CORDELIA_CONFIG CORDELIA_HTTP_PORT CORDELIA_P2P_PORT CORDELIA_BIND_ADDRESS
        CORDELIA_DATA_DIR="$DATA_DIR"
        export CORDELIA_DATA_DIR
        "${INSTALL_DIR}/cordelia" "$@"
    )
}

# What the command says of the node on this machine, on one line.
node_status() {
    as_the_service status --json 2>/dev/null | tr -d ' \n\t' || true
}

# Whether a node answers on this machine, however it was started.
node_answers() {
    node_status | grep -q '"running":true'
}

# The version of the node that answers on this machine. Nothing where no
# node answers, or where the node is of a version that this one's command
# cannot ask, or has not made its socket yet.
running_version() {
    node_status | sed -n 's/.*"node_version":"\([^"]*\)".*/\1/p' | tr -cd '0-9A-Za-z.+-'
}

# Whether the service is in the domain that its restart acts on. On macOS
# that is this login's GUI domain: `launchctl list` (service_running) sees
# a job loaded in the caller's own domain, which over ssh is another one,
# and a job there is not booted out from here, nor a second one
# bootstrapped beside it.
service_here() {
    case "$PLATFORM" in
        darwin) launchctl print "$AGENT_TARGET" >/dev/null 2>&1 ;;
        *)      return 0 ;;
    esac
}

restart_service() {
    case "$PLATFORM" in
        linux)  systemctl --user daemon-reload && systemctl --user restart cordelia ;;
        darwin) restart_agent ;;
        *)      return 1 ;;
    esac
}

# On macOS the agent is booted out and bootstrapped again from the plist
# this script has just written. It is not kickstarted: a kickstart starts
# the job as it was loaded, with the launch constraint macOS attached to it
# then, and never reads the plist again; launchd may then refuse to start
# a new binary that is signed ad hoc ("Unable to get updated LWCR", exit
# 78), every ten seconds, and the node stays down. A job loaded afresh has
# no such constraint.
#
# A bootout that fails is let go: the job is gone already, and there is
# nothing to take out; or it is still there, and the bootstrap says so. A
# bootstrap that fails is tried again, a second apart, for
# BOOTSTRAP_WAIT_SECS: the job booted out may not have finished going.
# Two codes that no wait changes end it at once: 119, the service is
# disabled, and 125, the domain does not support the action (no GUI
# login). Others are tried again, since launchctl gives the same code (5,
# 37) for a job still going as for some that will not pass. One that
# still fails then has failed for good: what launchctl said is printed,
# and where the bootout took, that the node is not running.
restart_agent() {
    booted_out=""
    launchctl bootout "$AGENT_TARGET" 2>/dev/null && booted_out=yes
    waited=0
    while :; do
        launchctl bootstrap "$AGENT_DOMAIN" "$PLIST_FILE" 2>"${TMPDIR}/bootstrap.err" && return 0
        case "$?" in
            119|125) break ;;
        esac
        [ "$waited" -ge "$BOOTSTRAP_WAIT_SECS" ] && break
        sleep 1
        waited=$((waited + 1))
    done
    sed 's/^/  /' "${TMPDIR}/bootstrap.err" 2>/dev/null || true
    if [ -n "$booted_out" ]; then
        echo "The agent was booted out and is not loaded again: the node is not running."
    fi
    return 1
}

# Wait, for so many tries a second apart, until the node answers.
wait_for_answer() {
    waited=0
    until node_answers; do
        if [ "$waited" -ge "$ANSWER_WAIT_SECS" ]; then
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

# Wait, as long, until a node that was just started says its version. For
# a moment as it starts it holds the lock on its data directory and has no
# socket: the command then says that it runs, and no version (decision
# 2026-12-23 (socket), rule 7).
wait_for_version() {
    waited=0
    while :; do
        RUNNING=$(running_version)
        if [ -n "$RUNNING" ]; then
            return 0
        fi
        if [ "$waited" -ge "$ANSWER_WAIT_SECS" ]; then
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

# Wait, for so many tries a second apart, until the node that answers is
# the version just installed.
wait_for_installed() {
    waited=0
    while :; do
        RUNNING=$(running_version)
        if [ "$RUNNING" = "$INSTALLED" ]; then
            return 0
        fi
        if [ "$waited" -ge "$RESTART_WAIT_SECS" ]; then
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

# Bring a node that is already running onto the version just installed,
# and set THERE (a node is on this machine), RUNNING (the version it says)
# and RESTART to what was found and done.
settle_running_node() {
    RUNNING=""
    RESTART="not-needed"
    THERE=""

    if service_running; then
        THERE=yes
        RUNNING=$(running_version)
        if [ "$RUNNING" = "$INSTALLED" ]; then
            return
        fi
        if [ "${CORDELIA_NO_RESTART:-}" = 1 ]; then
            RESTART="needed"
            echo "The node was left as it is, as asked. To switch it to this version:"
            echo "  ${RESTART_CMD}"
            return
        fi
        # A node that does not answer may be in the middle of starting: it
        # is given time, and is not restarted while it says nothing.
        if ! wait_for_answer; then
            RESTART="needed"
            echo "The service is running and the node does not answer: it may still be"
            echo "starting. Look before restarting it:"
            echo "  cordelia status"
            echo "  ${LOGS_CMD}"
            echo "If it stays on the previous version: ${RESTART_CMD}"
            return
        fi
        RUNNING=$(running_version)
        if [ "$RUNNING" = "$INSTALLED" ]; then
            return
        fi
        if ! service_here; then
            RESTART="needed"
            echo "The service is loaded, but not in the GUI domain of this login"
            echo "(${AGENT_DOMAIN}), where the restart acts: it was started from another"
            echo "session, such as over ssh. Nothing was restarted. In the session that"
            echo "started it, run:"
            echo "  launchctl unload \"${PLIST_FILE}\"; launchctl load \"${PLIST_FILE}\""
            echo "or run this installer from a terminal of this Mac's own login."
            return
        fi
        echo "A node is running: restarting it on ${INSTALLED}..."
        if ! restart_service; then
            RESTART="failed"
            RUNNING=$(running_version)
            echo "The restart command failed. The node may not be running now. Look"
            echo "before running it again:"
            echo "  cordelia status"
            echo "  ${LOGS_CMD}"
            echo "  ${RESTART_CMD}"
        elif wait_for_installed; then
            RESTART="done"
            echo "The node was restarted and is running ${INSTALLED}."
        else
            RESTART="failed"
            echo "The node was restarted and does not yet say that it is ${INSTALLED}."
            echo "It may still be starting. Look before restarting it again:"
            echo "  cordelia status"
            echo "  ${LOGS_CMD}"
        fi
        if [ "$RESTART" = failed ] && [ -f "${INSTALL_DIR}/cordelia.prev" ]; then
            echo "The version before is kept as ${INSTALL_DIR}/cordelia.prev"
        fi
        return
    fi

    if node_answers; then
        # A node that was not started as the service this script sets up.
        THERE=yes
        RUNNING=$(running_version)
        if [ "$RUNNING" != "$INSTALLED" ]; then
            RESTART="needed"
            echo "A node is running here that was not started as the service, on another"
            echo "version. Stop it and start it again to switch it to this one."
        fi
    fi
}

# The line for a program, and the exit code that goes with it.
finish() {
    if [ -z "$THERE" ]; then
        SHOWN="none"
    elif [ -z "$RUNNING" ]; then
        SHOWN="unknown"
    else
        SHOWN="$RUNNING"
    fi
    printf 'cordelia-install: installed=%s running=%s restart=%s\n' "$INSTALLED" "$SHOWN" "$RESTART"
    # CORDELIA_NO_RESTART=1 asks to leave a node as it is. A node that a
    # first install started is not one of those.
    case "$RESTART" in
        failed) exit 3 ;;
        needed) [ "${CORDELIA_NO_RESTART:-}" = 1 ] && [ -z "$STARTED" ] || exit 3 ;;
    esac
}

# ── Login Items on macOS ────────────────────────────────────────────

# What macOS says of the agent's plist as an item that runs in the
# background: SMAppService.statusForLegacyPlist(at:), whose Objective-C
# name is statusForLegacyURL:, from macOS 13. It needs no root. It prints
# 0 (not registered), 1 (enabled), 2 (requires approval: switched off in
# Login Items) or 3 (not found). On an older macOS it prints nothing.
# The plist's path is given as an argument, never in the script's text.
#
# osascript is stopped after LOGIN_ITEM_WAIT_SECS, and then nothing is
# printed. The one that stops it writes nowhere, so the $(...) that reads
# this waits for osascript alone. Stopped once osascript ends, it stops
# its own sleep.
login_item_status() {
    osascript -l JavaScript -e '
function run(argv) {
    ObjC.import("ServiceManagement");
    return $.SMAppService.statusForLegacyURL($.NSURL.fileURLWithPath(argv[0]));
}' "$PLIST_FILE" 2>/dev/null &
    asking=$!
    (
        trap 'kill "${sleeping:-}" 2>/dev/null; exit 0' TERM
        sleep "$LOGIN_ITEM_WAIT_SECS" &
        sleeping=$!
        wait "$sleeping"
        kill "$asking"
    ) > /dev/null 2>&1 &
    stopping=$!
    wait "$asking" || true
    kill "$stopping" 2>/dev/null || true
}

# A status that login_item_status printed, without its spaces.
login_item_answer() {
    printf '%s' "$1" | tr -d ' \t\n'
}

# What macOS says of the agent. Right after the plist is written and
# bootstrapped, macOS can say 3 (not found) for under half a second: while
# it says 3, it is asked again, half a second apart, for up to 3 seconds.
login_item_settled() {
    status=$(login_item_status)
    tries=0
    while [ "$(login_item_answer "$status")" = 3 ] && [ "$tries" -lt 6 ]; do
        sleep 0.5
        tries=$((tries + 1))
        status=$(login_item_status)
    done
    printf '%s' "$status"
}

# Whether a status is "requires approval": that, and nothing else, is
# said.
login_item_off() {
    [ "$(login_item_answer "$1")" = 2 ]
}

# A switch left off in Login Items is kept for the same label, across
# installs (issue #89). The node then runs now, as it was started by hand
# or by this script, and does not start at the next login. Nothing else
# says so, so this script does, with the one step that switches it on.
login_item_says() {
    [ "$PLATFORM" = darwin ] || return 0
    login_item_off "$(login_item_settled)" || return 0
    echo ""
    echo "macOS has cordelia switched off in Login Items, so the node will not start when you log in."
    echo "Run this command to open Login Items:"
    echo "  open \"x-apple.systempreferences:com.apple.LoginItems-Settings.extension\""
    echo "Then switch on cordelia there."
    echo "It is the one in lower case, with the black icon."
}

# ── PATH setup ──────────────────────────────────────────────────────

# NOT_ON_PATH is set where the directory is not on this shell's PATH: a
# terminal opened before its line was added to a shell's file does not
# find `cordelia`, and the closing words say so.
setup_path() {
    NOT_ON_PATH=""
    CORDELIA_BIN="$INSTALL_DIR"
    PATH_LINE="export PATH=\"${CORDELIA_BIN}:\$PATH\""

    # Check if already in PATH
    case ":$PATH:" in
        *":${CORDELIA_BIN}:"*) return ;;
    esac
    NOT_ON_PATH=yes

    # Detect shell and RC file
    SHELL_NAME=$(basename "${SHELL:-/bin/sh}")
    case "$SHELL_NAME" in
        zsh)  RC_FILE="$HOME/.zshrc" ;;
        bash) RC_FILE="$HOME/.bashrc" ;;
        *)    RC_FILE="$HOME/.profile" ;;
    esac

    if [ -f "$RC_FILE" ] && grep -q "\.cordelia/bin" "$RC_FILE" 2>/dev/null; then
        return
    fi

    echo "" >> "$RC_FILE"
    echo "# Cordelia" >> "$RC_FILE"
    echo "$PATH_LINE" >> "$RC_FILE"
    echo "Added ${CORDELIA_BIN} to PATH in ${RC_FILE}"
}

# ── System service ──────────────────────────────────────────────────

install_service() {
    case "$PLATFORM" in
        darwin) install_launchctl ;;
        linux)  install_systemd ;;
    esac
}

install_launchctl() {
    PLIST_DIR="$HOME/Library/LaunchAgents"
    PLIST_FILE="${PLIST_DIR}/ai.seeddrill.cordelia.plist"

    mkdir -p "$PLIST_DIR"
    mkdir -p "${DATA_DIR}/logs"

    cat > "$PLIST_FILE" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>ai.seeddrill.cordelia</string>
    <key>ProgramArguments</key>
    <array>
        <string>${INSTALL_DIR}/cordelia</string>
        <string>start</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${DATA_DIR}/logs/cordelia.log</string>
    <key>StandardErrorPath</key>
    <string>${DATA_DIR}/logs/cordelia.log</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>CORDELIA_DATA_DIR</key>
        <string>${DATA_DIR}</string>
    </dict>
</dict>
</plist>
PLIST

    AGENT_DOMAIN="gui/$(id -u)"
    AGENT_TARGET="${AGENT_DOMAIN}/ai.seeddrill.cordelia"
    CAN_START=yes
    START_CMD="launchctl load \"${PLIST_FILE}\""
    START_SAYS="                        # run the node as a background service"
    # Two commands, on one line a person can paste. The bootstrap runs
    # whether or not the bootout found the job, and where it fails it is
    # tried once more 30 seconds later: a bootout can return before the
    # job has gone, and after 30 seconds it has (BOOTSTRAP_WAIT_SECS). The
    # plist's path is quoted, for a home whose name has a space.
    RESTART_CMD="launchctl bootout ${AGENT_TARGET}; launchctl bootstrap ${AGENT_DOMAIN} \"${PLIST_FILE}\" || (sleep 30; launchctl bootstrap ${AGENT_DOMAIN} \"${PLIST_FILE}\")"
    LOGS_CMD="tail -n 50 ${DATA_DIR}/logs/cordelia.log"
}

# Whether a systemd user session answers on this machine. Only then can
# the node be started as the service that this script writes: in a
# container, or at a login that has no such session, none answers.
systemd_user_answers() {
    systemctl --user show-environment >/dev/null 2>&1
}

install_systemd() {
    SERVICE_DIR="$HOME/.config/systemd/user"
    SERVICE_FILE="${SERVICE_DIR}/cordelia.service"

    mkdir -p "$SERVICE_DIR"

    cat > "$SERVICE_FILE" << SERVICE
[Unit]
Description=Cordelia: your agent's memory on every machine you use
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/cordelia start
Restart=on-failure
RestartSec=5
Environment=CORDELIA_DATA_DIR=${DATA_DIR}

[Install]
WantedBy=default.target
SERVICE

    CAN_START=yes
    START_CMD="systemctl --user enable --now cordelia"
    START_SAYS="                        # run the node as a background service"
    RESTART_CMD="systemctl --user daemon-reload && systemctl --user restart cordelia"
    LOGS_CMD="journalctl --user -u cordelia -n 50"

    # With no service manager that the script can use, the node is run by
    # hand: the closing words name that command, and not one that cannot
    # work here. The service's file is written all the same.
    if ! systemd_user_answers; then
        CAN_START=""
        START_CMD="cordelia start"
        START_SAYS="                        # run the node yourself: you have no systemd user session here.
                        # It runs until you close that terminal"
        echo "systemd user service written: ${SERVICE_FILE}"
        echo "  You have no systemd user session here, so the service cannot start."
        return
    fi

    # A user who does not linger has no user services after logout
    # (linger_says).
    NO_LINGER=""
    if command -v loginctl >/dev/null 2>&1; then
        if ! loginctl show-user "$(whoami)" 2>/dev/null | grep -q "Linger=yes"; then
            NO_LINGER=yes
        fi
    fi
}

# On Linux, where the user does not linger, the node stops at logout. It
# also does not start where the system starts with no user session: in WSL2,
# a slow start of WSL can leave none (issue #458). Said
# after the start, with the one command that keeps it running.
NO_LINGER=""
linger_says() {
    [ -n "$NO_LINGER" ] || return 0
    echo "The node runs only while you are logged in. To start it with the machine, and"
    echo "to keep it running after you log out, run:"
    echo "  sudo loginctl enable-linger $(whoami)"
}

# ── The first start ─────────────────────────────────────────────────

# Start the service that install_service wrote, as a person would with
# START_CMD. What the service manager said, where it refused, is printed.
# START_WHERE says where to run START_CMD from instead: only where
# launchctl answers 125, since this session has no GUI login (as over ssh
# with nobody logged in at the Mac).
START_WHERE=""
start_service() {
    case "$PLATFORM" in
        linux)
            systemctl --user daemon-reload 2>"${TMPDIR}/start.err" \
                && systemctl --user enable --now cordelia 2>"${TMPDIR}/start.err"
            ;;
        darwin)
            code=0
            launchctl bootstrap "$AGENT_DOMAIN" "$PLIST_FILE" 2>"${TMPDIR}/start.err" || code=$?
            if [ "$code" = 125 ]; then
                START_WHERE=", from a terminal of this Mac's own login"
            fi
            [ "$code" = 0 ]
            ;;
        *) return 1 ;;
    esac || {
        sed 's/^/  /' "${TMPDIR}/start.err" 2>/dev/null || true
        return 1
    }
}

# A first install starts the node as the service, so that the one command
# that installs Cordelia also runs it (R1 gate 8: one command, and on a
# Mac the node starts at login). Only a first install does. A later run
# leaves a node that is not running as it is, since a person may have
# stopped it on purpose. So does a run after a first install that did not
# finish: init made the key, so it is a later run. Its next steps name the
# command that starts the node.
#
# Nothing is started where CORDELIA_NO_START=1, or where no service
# manager can be used: Linux with no systemd user session, as in a
# container or WSL2 without systemd. Nor where settle_running_node found a
# node. It sees the service's own job, and a node on this data directory,
# which `cordelia status` finds. It does not see a node of another user or
# data directory, or a relay in a container. Such a node does not stop
# this one: the API has no port to share (decision 2026-12-23 (socket)).
#
# A start that the service manager refuses ends restart=failed. A node
# that does not answer within ANSWER_WAIT_SECS ends restart=needed. Both
# exit 3, as for an upgrade (finish). The install stands either way.
STARTED=""
start_first_node() {
    [ -n "$FIRST_INSTALL" ] && [ -z "$THERE" ] && [ -n "$CAN_START" ] || return 0
    if [ "${CORDELIA_NO_START:-}" = 1 ]; then
        echo "The script did not start the node, as you asked."
        return 0
    fi
    # Over ssh, launchctl list asks the domain of the ssh session. The job
    # may be loaded in the GUI domain of the Mac's login already, from an
    # earlier install. A second bootstrap there would fail, so none is made.
    if [ "$PLATFORM" = darwin ] && service_here; then
        echo "The service is loaded already, in this Mac's own login."
    else
        echo "The script now starts the node as a background service."
        if ! start_service; then
            RESTART="failed"
            echo "The service did not start. To start it, run the first of the next steps${START_WHERE}."
            return 0
        fi
    fi
    STARTED=yes
    THERE=yes
    if wait_for_version; then
        echo "The node runs as a background service."
    else
        RESTART="needed"
        echo "The service started, and the node does not answer yet. It may still be starting."
        echo "To see how it is, run:"
        echo "  cordelia status"
        echo "  ${LOGS_CMD}"
    fi
}

# ── Init ────────────────────────────────────────────────────────────

# A machine with no key yet is set up here: that makes this a first
# install. `--non-interactive` has init say nothing when it works: the
# script then starts the node itself (start_first_node), or its closing
# words name the one command that does. A first install that stops after
# this step, before the start, leaves the key: run again, it is a later
# run, and starts nothing.
maybe_init() {
    FIRST_INSTALL=""
    if [ ! -f "${DATA_DIR}/identity.key" ]; then
        FIRST_INSTALL=yes
        export PATH="${INSTALL_DIR}:$PATH"
        if ! as_the_service init --non-interactive; then
            echo "Error: cordelia init failed. The binary is installed; the node is not set up."
            exit 1
        fi
    fi
}

# What a first install ends with, in this order: where no node runs here,
# the one command that starts it, as the service or, where no service
# manager can be used, by hand; the three ways on for a machine that
# follows no recovery phrase, each with its command; and the two commands
# that turn memory sync on and say what syncs.
first_steps() {
    if [ -z "$THERE" ]; then
        echo "Next steps:"
        echo "  ${START_CMD}"
        echo "${START_SAYS}"
        echo "Then one of these three:"
    else
        echo "Next steps, one of these three:"
    fi
    echo "  cordelia phrase       # this is your first machine: make a phrase here"
    echo "  cordelia id           # another machine has the phrase: add this one from it."
    echo "                        #   Give this key to cordelia add-device there; it"
    echo "                        #   prints the cordelia accept to run here"
    echo "  cordelia recover      # every device that has the phrase is lost: recover"
    echo "                        #   here with it. Do not make a new phrase first"
    echo "Then:"
    echo "  cordelia sync claude  # turn on memory sync: lists what it found"
    echo "  cordelia sync map <folder>"
    echo "                        # sync Claude Code's memory for that folder"
}

# What a later run ends with, where no node is running here.
next_steps() {
    echo "Next steps:"
    echo "  ${START_CMD}"
    echo "${START_SAYS}"
    echo "  cordelia status       # whether all is well"
    echo "  cordelia id           # this device's key, to pair another device"
    echo "  cordelia sync claude  # turn on memory sync: lists what it found"
    echo "  cordelia sync map <folder>"
    echo "                        # sync Claude Code's memory for that folder"
}

# ── Main ────────────────────────────────────────────────────────────

main() {
    # Under sudo, the files and the service would be another user's.
    [ -z "${SUDO_USER:-}" ] || { echo "Run this script as yourself, without sudo." >&2; exit 1; }
    echo "Cordelia installer"
    echo ""

    detect_platform
    resolve_version
    download_binary
    install_binary
    setup_path
    install_service
    maybe_init
    # Again, now that a first install has its configuration file.
    private_data_dir

    # The script ends with what is left to do, and the line for a program.
    # A node that was here before the script ends it as it did: with what
    # became of it, and no steps.
    settle_running_node
    start_first_node
    linger_says
    login_item_says
    if [ -n "$THERE" ] && [ -z "$STARTED" ]; then
        echo ""
        finish
        return
    fi
    echo ""
    if [ -n "$FIRST_INSTALL" ]; then
        first_steps
    else
        next_steps
    fi
    if [ -n "$NOT_ON_PATH" ]; then
        echo ""
        echo "Open a new terminal first if 'cordelia' is not found."
    fi
    echo ""
    finish
}

main "$@"
