//! The command line: what `cordelia` takes and says in its help, as clap
//! reads it. Moved out of `main.rs` whole; `main.rs` acts on it.

use clap::Parser;

use crate::{msg_cmd, recover_cmd};

/// What the program is, in one line: the head of `cordelia --help`, and
/// what `cordelia` with no command prints.
pub(crate) const ABOUT: &str =
    "Keeps your AI agent's memory in step across your machines, end to end encrypted";

#[derive(Parser)]
#[command(name = "cordelia", version, about = ABOUT)]
pub(crate) struct Cli {
    /// Path to config file (accepted before or after the subcommand)
    #[arg(
        long,
        global = true,
        env = "CORDELIA_CONFIG",
        default_value = "~/.cordelia/config.toml"
    )]
    pub(crate) config: String,

    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(clap::Subcommand)]
pub(crate) enum Commands {
    /// Create this device's key and database
    ///
    /// Run it once on each machine. The install script does this for you.
    /// If you run it again, it keeps the key and the database that are
    /// there.
    ///
    /// Then start the node with `cordelia start`.
    Init {
        /// The name at the start of this device's entity ID (default: your
        /// user name)
        #[arg(long)]
        name: Option<String>,

        /// For a script that starts the node itself, such as the install
        /// script. Print nothing when it works
        #[arg(long)]
        non_interactive: bool,

        /// Write the configuration file again.
        /// Keeps this device's key and its database
        #[arg(long)]
        force: bool,

        /// Give this device a new key
        ///
        /// The device leaves your other devices and then has no recovery
        /// phrase. It keeps its memory folders and their mappings, and what
        /// you set up with `cordelia secret`. You then add it as a new device.
        ///
        /// Run it in a terminal: it asks you to type yes.
        #[arg(long, conflicts_with_all = ["name", "force"])]
        new_key: bool,
    },
    /// Show this device and the state of its memory sync
    ///
    /// With no flag it prints one line for each area when all is well:
    /// whether the node is running, memory sync, your devices, and each
    /// repository this device follows. It shows more when something waits
    /// or is wrong. -v shows the rest.
    Status {
        /// Print one short line for a status bar, such as Claude Code's
        /// status line
        #[arg(long, conflicts_with = "json")]
        line: bool,
        /// Print the whole state as JSON, for panels, scripts and agents
        #[arg(long)]
        json: bool,
        /// Print an icon, a tooltip and a class as JSON, for Waybar and the
        /// Omarchy bar
        #[arg(long, conflicts_with_all = ["line", "json"])]
        waybar: bool,
        /// Also show this device's key, storage and settings, its peers,
        /// and every line of each repository it follows, with the
        /// fingerprint words of its channel and of each key on its list
        #[arg(short = 'v', long)]
        verbose: bool,
    },
    /// Give the whole menu for a bar, as JSON
    ///
    /// It holds each row, how it stands, and what a click does. A bar draws
    /// it and works nothing out. It holds no message's text. It answers
    /// within 1.5 seconds, also where the node is busy or stopped.
    Menu {
        /// Print the menu as JSON. There is no other form yet
        #[arg(long, required = true)]
        json: bool,
    },
    /// Run the node on this device
    ///
    /// The node does the syncing, and runs until you stop it. The install
    /// script sets it up as a service, so you rarely run this yourself.
    /// Run `cordelia init` first.
    Start,
    /// Stop the node daemon
    Stop,
    /// List the peers the running node is connected to
    Peers {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// List the names this device holds, or a relay's channels
    Channels,
    /// Show what this node stores and has seen (counts only)
    Stats {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Print this device's key
    ///
    /// To add this device, give the key to `cordelia add-device` on a
    /// device that has your recovery phrase.
    #[command(alias = "pubkey")]
    Id {
        /// Print, on a second line, the six words of the key's
        /// fingerprint: what the person you share a channel with reads
        /// back to you, by another way than the one the key came by
        #[arg(long)]
        words: bool,
    },
    /// Make your recovery phrase on this device
    ///
    /// Run it once, on one device, in a terminal. It shows twelve words,
    /// once, each with its number. Write them down in order. Then type
    /// them back from what you wrote. No device stores the words.
    ///
    /// Keep the twelve words safe.
    ///
    /// - If you lose them, you can still add a device, but you can never
    ///   remove one or recover.
    ///
    /// - Anyone who gets a copy can read your memory, even after you
    ///   remove devices, and you would not know.
    ///
    /// If you already have a phrase and have lost every device, do not
    /// make a new one. Run `cordelia recover` instead.
    ///
    /// On a device that already has a phrase, this replaces it. The
    /// device starts again alone, and leaves any other devices it was
    /// with. The command says so first, and asks you to type yes.
    Phrase {
        /// A name for this device, such as "laptop" (default: the
        /// machine's name)
        #[arg(long)]
        name: Option<String>,
    },
    /// Add another machine to your devices
    ///
    /// Run it in a terminal, on a device that has your recovery phrase.
    /// It says what it will do and asks you to type yes. You do not type
    /// the phrase.
    ///
    /// The new machine can then read all your memory.
    ///
    /// The command prints a `cordelia accept` command. Run that on the
    /// new machine within the hour.
    ///
    /// Each of your devices then shows amber until you confirm the new
    /// one there with `cordelia devices --clear`.
    ///
    /// If the machine is already one of your devices, this hands it the
    /// last change again and adds nothing.
    AddDevice {
        /// The new machine's key. Run `cordelia id` there to print it
        key: String,
        /// A name for the new machine, such as "desktop"
        #[arg(long)]
        name: Option<String>,
    },
    /// Join this device to your other devices
    ///
    /// Run it in a terminal, on the new machine. `cordelia add-device`
    /// on the other device prints the whole command, with the key. Run
    /// it within the hour.
    ///
    /// The command says what it will do and asks you to type yes. What
    /// it does depends on this device:
    ///
    /// - A device with no phrase joins your devices, and starts syncing
    ///   the folders it maps.
    ///
    /// - A device that is already one of several takes only what the
    ///   other device hands it under the phrase it already has. It joins
    ///   nothing new.
    ///
    /// - A device that is alone under a phrase of its own leaves that
    ///   phrase and joins. Run `cordelia sync off` first, or the command
    ///   refuses.
    ///
    /// Then the command asks the relays for what the other device handed
    /// over. If nothing arrives within a minute, the command ends and the
    /// node goes on asking for the rest of the hour. `cordelia status`
    /// shows what happened.
    ///
    /// With `--channel <name>` it is another command: it takes one shared
    /// channel that another person's device hands this one with `cordelia
    /// share`, and files it under that name on every device of yours. It
    /// never joins devices.
    Accept {
        /// The key of the device that added this one. `add-device` prints
        /// it there. With `--channel`, the key of the other person's
        /// device, as `cordelia share` prints it there
        key: String,
        /// Take a shared channel from that key, and file it under this name
        #[arg(long, value_name = "NAME")]
        channel: Option<String>,
    },
    /// Hand a shared channel to another person's device
    ///
    /// Run it in a terminal. Give the whole key, as `cordelia id` prints it
    /// there. Before its yes it shows the six words of that key: have the
    /// other person read you the words that `cordelia id --words` prints
    /// there, by another way than the one the key came by.
    Share {
        /// The name you file the shared channel under
        name: String,
        /// The other device's key
        key: String,
        /// The channel's four words, where two shared channels of yours
        /// have one name
        #[arg(long, value_name = "FOUR WORDS")]
        words: Option<String>,
    },
    /// Give another person's device a label your devices show it by in
    /// shared channels, or take it away with --none
    ///
    /// Run it in a terminal.
    Label {
        /// The device's key
        key: String,
        /// The label: 1 to 64 bytes of text
        #[arg(required_unless_present = "none", conflicts_with = "none")]
        label: Option<String>,
        /// No label for that key
        #[arg(long)]
        none: bool,
    },
    /// Show the agent of this folder the messages of a shared channel, on
    /// every device of yours, or follow the repository you are in
    ///
    /// Run it in a terminal, in the folder. It says what it will do and
    /// asks you to type yes.
    ///
    /// With a name, the agent of this folder is shown a count of what
    /// waits in that shared channel, can read it, and can write there with
    /// `cordelia msg send --channel <name>`. What was written there before
    /// is in `cordelia msg log` only.
    ///
    /// With no name, in a clone of a git repository, this device follows
    /// the repository. It reads the list in `.cordelia/members`, as your
    /// own git last fetched it.
    ///
    /// - If you hold the channel the list names, the agent of this folder
    ///   is subscribed to it.
    ///
    /// - If you do not, and your key is on the list, a member's device
    ///   hands you the channel once it reads the list. `cordelia status`
    ///   shows how it goes.
    ///
    /// - If your key is not on the list, add it with a pull request, then
    ///   run this again.
    ///
    /// With `--new`, it makes the repository's channel, for a list that
    /// names none yet. It prints the lines to add to `.cordelia/members` in
    /// a pull request.
    Subscribe {
        /// The name you file the shared channel under. Leave it out to
        /// follow the repository you are in
        name: Option<String>,
        /// The channel's four words, where two shared channels of yours
        /// have one name
        // A conflict lifts a `requires` in clap: `--new` conflicts with the
        // name, so `--words` is refused beside it in its own right.
        #[arg(
            long,
            value_name = "FOUR WORDS",
            requires = "name",
            conflicts_with_all = ["new", "remote"]
        )]
        words: Option<String>,
        /// Make the repository's channel, where its list names none yet
        #[arg(long, conflicts_with = "name")]
        new: bool,
        /// The remote of your clone that names the repository, where its
        /// remotes name more than one
        #[arg(long, value_name = "REMOTE", conflicts_with = "name")]
        remote: Option<String>,
    },
    /// Stop showing an agent a shared channel, on every device of yours
    ///
    /// In the folder, or from anywhere with --agent.
    ///
    /// With no name, in a clone of a repository this device follows, it
    /// stops this device following it: its list is read no more here. It
    /// unsubscribes no agent and drops no channel, and `cordelia subscribe`
    /// in the clone follows it again.
    Unsubscribe {
        /// The name you file the shared channel under; none in a clone, to
        /// stop following its repository
        name: Option<String>,
        /// The agent, as `cordelia sync status` names it, in place of this
        /// folder's
        #[arg(long, requires = "name")]
        agent: Option<String>,
        /// The channel's four words, where two shared channels of yours
        /// have one name
        #[arg(long, value_name = "FOUR WORDS", requires = "name")]
        words: Option<String>,
    },
    /// Channels shared between people: messages between your agents and
    /// other people's agents, never memory
    Shared {
        #[command(subcommand)]
        what: SharedCommand,
    },
    /// Remove one of your devices
    ///
    /// Run it in a terminal, on a device that you still have. It asks
    /// for the recovery phrase.
    ///
    /// The command shows the device it will remove and every device that
    /// will remain. It asks whether each device added since the last
    /// change stays. Then it asks you to type yes, and then for the
    /// phrase.
    ///
    /// Keep this machine on until the command says you can close it.
    /// Where a relay that is not known to hold the change cannot be
    /// reached, or refuses it, the command says so and ends with status 3,
    /// without saying that you can. Any status other than 0, 1 and 2 means
    /// that the change is made: do not make it again.
    ///
    /// You cannot remove the device you are on. Remove it from another
    /// one.
    ///
    /// If this device does not know the key, removing it refuses that
    /// key for good: none of your devices can add it again. The command
    /// says so, and asks you to type `refuse`.
    RemoveDevice {
        /// The key of the device to remove, as `cordelia devices` or
        /// `cordelia id` shows it
        key: String,
    },
    /// Give the devices that stay a new secret
    ///
    /// Run it in a terminal. It asks for the recovery phrase.
    ///
    /// You name no device to remove. The command asks whether each
    /// device added since the last change stays. Then it asks you to type
    /// yes, and then for the phrase.
    ///
    /// Run it once you have added your devices. They are then all in a
    /// list that you have checked.
    ///
    /// Keep this machine on until the command says you can close it.
    /// Where a relay that is not known to hold the change cannot be
    /// reached, or refuses it, the command says so and ends with status 3,
    /// without saying that you can. Any status other than 0, 1 and 2 means
    /// that the change is made: do not make it again.
    Renew,
    /// Join changes that were made apart, with your recovery phrase.
    /// Run it on a device that keeps a change made apart. Asks at a
    /// terminal.
    ///
    /// Keep this machine on until the command says you can close it.
    /// Where a relay that is not known to hold the change cannot be
    /// reached, or refuses it, the command says so and ends with status 3,
    /// without saying that you can. Any status other than 0, 1 and 2 means
    /// that the change is made: do not make it again.
    Settle,
    /// Recover on a new machine when you have no device you trust
    ///
    /// Run it in a terminal, on a machine that has no recovery phrase
    /// yet. It asks for your recovery phrase. Do not make a new phrase
    /// first: this command refuses a machine that has one.
    ///
    /// If you still have a device that you trust, do not recover. Remove
    /// the lost device from it with `cordelia remove-device`. That stops
    /// no other device.
    ///
    /// A recovery stops every other device until you add each one again.
    /// It brings back only what the relays still have: a relay is a
    /// cache, not a backup.
    ///
    /// The command asks for the phrase and shows every device. For each
    /// one you type `have`, `lost` or `hands` (it may be in someone
    /// else's hands). Then the command shows the change it will make and
    /// asks you to type yes.
    ///
    /// After the look the command waits for every relay to hold the
    /// change. Where one that is not known to hold it cannot be reached,
    /// or refuses it, the command says so and ends with status 3. Any
    /// status other than 0, 1 and 2 means that the recovery is made: do
    /// not run it again. Keep this machine on.
    Recover {
        /// A name for this machine, such as "laptop" (default: the
        /// machine's name)
        #[arg(long)]
        name: Option<String>,
    },
    /// After a recovery is made: say what the look found, and what is
    /// still to send. It is what `recover` goes on to, in a process that
    /// never held the phrase.
    #[command(hide = true)]
    RecoverMade {
        /// The change's number
        number: u64,
        /// The device that was recovered from, where its word that it
        /// had sent what it carried is not among what was read
        #[arg(long)]
        cut_short: Option<String>,
        /// With `--cut-short`: how the personal channel of the change
        /// that was recovered from was read at the relays
        #[arg(long, value_enum, default_value_t = recover_cmd::ChannelRead::Whole)]
        channel_read: recover_cmd::ChannelRead,
        /// With `--cut-short`: the relays that its carried word names,
        /// where this recovery read none of them, as they are shown
        #[arg(long)]
        carried_to: Option<String>,
        /// With `--carried-to`: how many relays that is
        #[arg(long, default_value_t = 1)]
        carried_relays: u64,
    },
    /// After a change is made: say what is still missing, until this
    /// machine may be closed. It is what `remove-device`, `renew` and
    /// `settle` go on to, in a process that never held the phrase.
    #[command(hide = true)]
    ChangeMade {
        /// The change's number
        number: u64,
        /// Its change entry, in hex: a device that moves from it ends the
        /// wait with status 3 (decision 2026-10-24 (removal), rule 9)
        #[arg(long)]
        entry: Option<String>,
    },
    /// List your devices and what each relay has
    ///
    /// It is the one place to look. It lists:
    ///
    /// - every device of the last change, and whether it has applied that
    ///   change and sent what it had;
    ///
    /// - every device added since, and which device added it;
    ///
    /// - every removed key;
    ///
    /// - the names that no device lists yet since the last change, and
    ///   what this device still has to send;
    ///
    /// - for each relay, whether it has the last change.
    ///
    /// Each device is shown with the first four words of its key's
    /// fingerprint. Two devices can have the same label, and the words
    /// tell them apart.
    Devices {
        /// Go through what this device has to tell you, such as a device
        /// that was added
        ///
        /// It asks about each notice, and clears those you answer yes to.
        /// Clearing changes only what this device shows. Run it in a
        /// terminal.
        #[arg(long)]
        clear: bool,
    },
    /// Sync an agent's memory across your devices
    Sync {
        #[command(subcommand)]
        what: SyncCommand,
    },
    /// List the versions of memory files that sync replaced or removed on
    /// this device: with no argument, how much is kept and for which agents
    #[command(args_conflicts_with_subcommands = true)]
    History {
        /// An agent's name, or the folder it works in
        of: Option<String>,
        /// Only files that were removed and are still absent
        #[arg(long)]
        removed: bool,
        /// Only versions kept since a time (2026-10-03T09:00:00Z), or in
        /// the last while (30m, 2h, 3d)
        #[arg(long)]
        since: Option<String>,
        #[command(subcommand)]
        what: Option<HistoryCommand>,
    },
    /// Put kept versions of memory files back, by id (see `cordelia history`)
    Restore {
        /// The ids of the versions, each restored by itself in this order
        ids: Vec<String>,
    },
    /// Secrets that your agents use by name: a trial, off by default
    ///
    /// A secret is a name for a value in a vault of yours, an OpenBao
    /// server. An agent gives the name, and Cordelia gives the value to the
    /// program that needs it. Cordelia keeps the name and where the value
    /// is, and never the value. Your other devices get the name too. Each
    /// needs its own login to the vault.
    ///
    /// To turn secrets on, put `enabled = true` under `[secrets]` in the
    /// configuration, name your vault there, and restart the node. Then log
    /// in to the vault.
    Secret {
        #[command(subcommand)]
        what: SecretCommand,
    },
    /// Messages between your agents on your devices
    ///
    /// An agent sends another agent of yours a short request, and reads
    /// the requests sent to it. Each message is a request from an agent,
    /// never an instruction from you. Messages go only between your own
    /// devices, through the relays, end to end encrypted.
    ///
    /// An agent is the name of a folder you map with `cordelia sync map`.
    /// Each command acts as the agent of the folder it runs in: Claude
    /// Code's project directory where it is set, or the directory it runs
    /// in.
    Msg {
        #[command(subcommand)]
        what: MsgCommand,
    },
}

#[derive(clap::Subcommand)]
pub(crate) enum MsgCommand {
    /// What waits for this folder's agent: for an agent's hook
    ///
    /// It prints nothing when nothing waits. It says when the node is not
    /// running, and prints nothing on any other error. It prints a
    /// message's line, with the first line of its text, once, and after
    /// that only counts it.
    #[command(after_long_help = msg_cmd::SUMMARY_HELP)]
    Summary {
        /// The folder whose agent's messages you want
        ///
        /// Use it when your session runs in one folder and the agent's
        /// messages are for another: give that one. In your hook:
        ///
        /// "command": "cordelia msg summary --folder ~/notes"
        ///
        /// Put that hook in the settings of the project your session runs
        /// in (its .claude/settings.json), not in ~/.claude/settings.json,
        /// which every session of yours reads.
        #[arg(long, value_name = "DIR")]
        folder: Option<String>,
    },
    /// Print one message, between two lines that say whose it is
    ///
    /// It marks the message read by this folder's agent, on every device
    /// of yours.
    Read {
        /// 8 to 32 hex characters of the message's id, as `summary` shows
        /// it
        #[arg(
            required_unless_present = "next_shared",
            conflicts_with = "next_shared"
        )]
        id: Option<String>,
        /// The oldest unread message of a shared channel this folder's
        /// agent subscribes to
        #[arg(long)]
        next_shared: bool,
        /// Read as the agent of this folder, not of the one you run in:
        /// give the folder you gave `msg summary --folder`
        #[arg(long, value_name = "DIR")]
        folder: Option<String>,
        /// Also show the thread, and how many messages are here: in that
        /// thread, for a shared channel; between the two agents, with the
        /// four words of the device that sent it, for your own agents
        #[arg(short = 'v', long)]
        verbose: bool,
    },
    /// Send a message, as this folder's agent: its text on standard input
    ///
    /// Give one of --to, --all and --reply, or --channel. A message is at
    /// most 512 bytes: put the rest in the issue or pull request that --re
    /// names. The first line of a message to one of your agents is its
    /// subject. The summary shows only its first 80 characters.
    Send {
        /// A shared channel this folder's agent subscribes to: the only
        /// way into one. Other people's agents read it
        #[arg(long, value_name = "NAME")]
        channel: Option<String>,
        /// The channel's four words, where two shared channels of yours
        /// have one name
        #[arg(long, value_name = "FOUR WORDS", requires = "channel")]
        words: Option<String>,
        /// The name of one of your agents, as `cordelia sync status` lists
        /// it
        #[arg(long)]
        to: Option<String>,
        /// Every one of your agents
        #[arg(long)]
        all: bool,
        /// Answer the message with this id: it goes to the agent that sent
        /// it
        #[arg(long, value_name = "ID")]
        reply: Option<String>,
        /// Say that the message asks for an answer
        #[arg(long)]
        ask: bool,
        /// A link to an issue or a pull request: owner/repo#number
        #[arg(long, value_name = "OWNER/REPO#N")]
        re: Option<String>,
        /// Send as the agent of this folder, not of the one you run in:
        /// give the folder you gave `msg summary --folder`
        #[arg(long, value_name = "DIR")]
        folder: Option<String>,
    },
    /// For a person at a terminal
    ///
    /// It shows only the messages you have not read yet, on this device or
    /// another, and says how many others you have read, and where. At a
    /// terminal it shows those of every agent of yours on this device,
    /// with on which devices an agent read each, and asks whether to mark
    /// them read by you: that ends any hold between the agents they are
    /// between, here and on your other devices. A device of yours on an
    /// older version does not hear of it. Where there is nothing new, it
    /// says so and asks nothing. Anywhere else it shows only those of this
    /// folder's agent, and marks nothing.
    ///
    /// With --read, at a terminal, it shows only the messages you have read
    /// that this device still has. It asks nothing and marks nothing. This
    /// is not a full history: a message goes after 30 days, or sooner, when
    /// its device sends 64 more. A message from a device that is no longer
    /// one of yours is not shown again.
    Log {
        /// Only your own agents' messages sent since a time
        /// (2026-10-03T09:00:00Z), or in the last while (30m, 2h, 3d); a
        /// shared channel's are all shown
        #[arg(long)]
        since: Option<String>,
        /// Show the messages that you have read, and only those
        #[arg(long)]
        read: bool,
        /// At a terminal too, show the lines an agent sees around each
        /// message. Also list the messages from this device that may not have
        /// reached an agent, where the log counts any
        #[arg(short = 'v', long)]
        verbose: bool,
        /// For a person's display, such as a menu. It prints every message
        /// that you have not read, as JSON, and marks nothing. With --read
        /// it prints those that you have read. It needs `cordelia msg
        /// display on`. An agent must not use it
        #[arg(long, conflicts_with_all = ["since", "verbose"])]
        json: bool,
    },
    /// For a person's display: mark one message as read by you
    ///
    /// It is the same mark as a yes at `cordelia msg log`. A message
    /// between your own agents is then read on all your devices. One of a
    /// shared channel is read on this device only. A mark can end a pause
    /// between agents. It needs `cordelia msg display on`.
    ///
    /// An agent must not use it.
    Mark {
        /// The `mark` that `cordelia msg log --json` gives with the
        /// message, whole
        value: String,
    },
    /// For a person: let a menu show you your messages and mark them as
    /// read
    ///
    /// It is off on each device until you turn it on there. Run `cordelia
    /// msg display on` at a terminal, and type yes. `off` needs no
    /// terminal. With neither, it says whether the display is on.
    ///
    /// While it is on, any program that you run can read your messages
    /// with `cordelia msg log --json`. With `--read` it gets those that you
    /// have read, for up to 30 days. It can mark one with `cordelia msg
    /// mark`. `cordelia msg log` says how many were marked so.
    ///
    /// An agent must not use it.
    Display {
        #[arg(value_parser = ["on", "off"])]
        state: Option<String>,
    },
    /// For a person at a terminal: how many messages may wait unread
    /// between two agents
    ///
    /// Sending between two agents of yours stops when as many of their
    /// messages as the usual hold wait for you to read them with
    /// `cordelia msg log`: 50, or `[messages] hold` in the configuration.
    /// Give another number for a while, from 1 to 64, or any: then only
    /// the hourly limits stop them. It holds on every device of yours, and
    /// the latest you set decides. `cordelia status` says each one. With
    /// --all it is for one agent's messages to every agent.
    ///
    /// cordelia msg allow notes work 20 --for 2h
    #[command(
        override_usage = "cordelia msg allow <a> <b> (<n> | any) [--for <time>]\n       \
                                cordelia msg allow <a> --all (<n> | any) [--for <time>]"
    )]
    Allow {
        /// Two names, or one with --all, then a number from 1 to 64, or any
        #[arg(num_args = 0.., allow_negative_numbers = true, value_name = "A B N")]
        words: Vec<String>,
        /// The pair of the first name and every agent
        #[arg(long)]
        all: bool,
        /// For how long: 30m, 8h, 2d, from 1m to 7d (8h where none is
        /// given)
        #[arg(long = "for", value_name = "TIME")]
        for_time: Option<String>,
    },
}

/// `cordelia secret` (decision 2026-12-22 (secrets)).
#[derive(clap::Subcommand)]
pub(crate) enum SecretCommand {
    /// Log in to a vault that your configuration names
    ///
    /// Run it in a terminal. It shows where the login goes and asks for a
    /// yes. Then the vault's own program, `bao`, asks for a token, and
    /// nothing that you type is shown. After a second yes, Cordelia keeps
    /// the token in a file of its own, and uses it at that address only.
    ///
    /// Make a token for this device alone, as an orphan, with a life and
    /// with a policy that reads only the paths its secrets need:
    ///
    /// bao write auth/token/create-orphan policies=<policy> ttl=<life>
    /// explicit_max_ttl=<most>
    ///
    /// Cordelia never renews a token, so `ttl` is its life, and
    /// `explicit_max_ttl` is the most that anybody can make of it. Without
    /// `policies`, a token can do all that its maker can. Do not make a
    /// periodic token: a thief who renews one has it for ever. Do not use a
    /// child of your own login: it ends when that login ends.
    Login {
        /// The vault's name, from `[secrets.vaults.<vault>]`
        vault: String,
    },
    /// Give a value in a vault a name that your agents use
    ///
    /// Run it in a terminal. It reads the value once, says how long it is,
    /// and keeps nothing of it. Where the value is not there, it says why
    /// and adds nothing. If the name is there already, it shows where the
    /// name points now and asks for a yes. Your other devices get the name,
    /// and where the value is.
    Add {
        /// The name: small letters, digits, `-`, `_` and `.`, with a letter
        /// first
        name: String,
        /// The vault, from `[secrets.vaults.<vault>]`
        #[arg(long)]
        vault: String,
        /// The mount of the vault that the value is in, of KV version 2
        #[arg(long, default_value = "secret")]
        mount: String,
        /// The path in that mount, without `data/`
        #[arg(long)]
        path: String,
        /// The field at that path
        #[arg(long)]
        field: String,
    },
    /// List the names, and where each value is. Never a value
    List,
    /// Say yes to a name that now points somewhere else
    ///
    /// Run it in a terminal. Where another device changes the place that a
    /// name points to, no agent on this device gets the secret until you say
    /// yes here. It shows the place before and the place now, and the device
    /// that this one first saw the new place from. If you did not make the
    /// change, answer no. It is for this device only.
    ///
    /// It is the same where a name was in a vault, and Cordelia keeps its value
    /// itself now.
    ///
    /// A name that never ran on this device, and was not added on it, waits
    /// for no yes.
    Accept {
        /// The name, as `cordelia secret list` shows it
        name: String,
    },
    /// Print the names in one line, for the start of an agent's session
    ///
    /// It is for Claude Code's SessionStart hook: `cordelia secret login`
    /// shows the command to add. It prints nothing where there are no names,
    /// where secrets are off, or where the node does not answer at once. It
    /// never prints a value.
    Names {
        /// The line for the start of a session
        #[arg(long, required = true)]
        session: bool,
    },
    /// Have Cordelia keep a secret's value itself, with no vault
    ///
    /// Set this device up first: cordelia secret setup. Then run this in a terminal, and
    /// paste the value: one line of at most 4,000 bytes. Nothing that you type is shown.
    /// Cordelia has the only copy of it, so keep the value where you got it from, too.
    ///
    /// A value of several lines comes from a file or a pipe:
    ///
    /// cordelia secret set deploy-token < <file>
    ///
    /// From there, a value of one line loses the line end behind it, and one of several
    /// lines is kept as it is. A value has 4,096 bytes at most. An agent can set a new
    /// name so. Only a person, at a terminal, can put a value in the place of another.
    ///
    /// Whoever sets a value has seen it. Set a secret yourself, so that your agent does
    /// not see it.
    Set {
        /// The name: small letters, digits, `-`, `_` and `.`, with a letter
        /// first
        name: String,
    },
    /// Remove a secret's name from all your devices
    ///
    /// Run it in a terminal: it asks for a yes. An agent asks its person to
    /// run it.
    ///
    /// If the name points to a vault, the vault keeps the value. If Cordelia keeps
    /// the value itself, it has the only copy, and nobody can get it back.
    ///
    /// This device then does not look for the value in memory files and messages
    /// any more. So this is the way out where the value is a common word that
    /// stops your messages. A file that it stopped waits for `cordelia secret
    /// clear`. It works with secrets off too.
    ///
    /// Each other device that used the value goes on looking for it there, for
    /// 30 days. To end that too, run the same command there.
    Rm {
        /// The name, as `cordelia secret list` shows it
        name: String,
    },
    /// Let a memory file sync that a secret stops
    ///
    /// Run it in a terminal. Cordelia does not sync a memory file that has
    /// the value of a secret in it which this device used in the last 30
    /// days. It knows a value of fewer than 24 bytes only until the node
    /// restarts. The file stays as it is here, and your other devices keep its
    /// last version. `cordelia sync status` names each such file.
    ///
    /// Write the secret's name in the place of the value, and the file syncs
    /// again. Where Cordelia does not know the value any more, run this command
    /// too: it cannot see that the value is out of the file.
    ///
    /// Where the text only looks like the secret, this command lets the file
    /// go. Cordelia does not look for that value in it again, until the secret
    /// gets a new value. For a value of fewer than 24 bytes, that is until
    /// the node restarts. It is for this device only.
    ///
    /// Cordelia finds the value also in base64, in hex, URL encoded, in JSON,
    /// and with other spaces and line ends in it. It does not find a
    /// value that was cut or changed, one line of a value of several lines,
    /// or most encodings inside another one. It does not find a value that did
    /// not run on this device. A file with a very long check does not sync
    /// either: split it into smaller files.
    ///
    /// It works with secrets off too.
    Clear {
        /// The path of the file, as `cordelia sync status` shows it
        file: std::path::PathBuf,
    },
    /// Show what to do at your vaults after you removed a device
    ///
    /// A device that you removed can still have a login to a vault. End every
    /// login of it, and change every value that its login could read. To help
    /// you, this shows the logins and the names that Cordelia knows of.
    ///
    /// On the device where you removed it, it then asks if all of that is
    /// done. If you say yes, that device reminds you of it no more. Cordelia
    /// cannot see your vaults, so it goes by what you say.
    ///
    /// It works with secrets off too.
    Removed,
    /// Set this device up to open the secrets that Cordelia keeps itself
    ///
    /// You need this to use secrets with no vault. Run it in a terminal, once on each device
    /// that is to use them. It asks for your recovery phrase.
    ///
    /// The chip of this machine, its TPM, then keeps what opens your secrets. A copy of the
    /// disk opens none of them without that chip. A program that you run can open them, as it
    /// can read anything of yours.
    ///
    /// It needs Linux with systemd 256 or later, and a chip. It does not work on a Mac yet, in
    /// WSL2, or on Ubuntu 24.04. There an agent can use a vault: cordelia secret login.
    ///
    /// Run it again where the chip was cleared, or where a secret has no copy for this device.
    Setup,
    /// The short process that has the seed of this device as an opener of secrets
    ///
    /// Cordelia starts it itself, asks it by a pipe, and reads its answer by a pipe
    /// (decision 2026-12-22 (native lock), rule 2).
    #[command(hide = true)]
    Seed,
    /// Run a program with secrets in its environment, by their names
    ///
    /// cordelia secret run --env GH_TOKEN=github-token -- gh pr list
    ///
    /// The program gets each value in the variable that you name. Where it
    /// prints a value, you see the secret's name in its place. So you do for
    /// the value in base64, in hex, URL encoded or in JSON, and for each
    /// line of 16 bytes or more of a value of several lines. Cordelia prints
    /// one line first: each secret with its vault, or with the day it was set
    /// and the device, and the program.
    ///
    /// This protects against accident. It does not protect against an agent
    /// that means to show a value, or that was told to: the agent chooses
    /// the program, and a program can change a value and print it, or send
    /// it anywhere. So never allow `cordelia secret run *` in an agent's
    /// permissions. Allow each whole line, with its program.
    ///
    /// Not found in the output: a value of fewer than 8 bytes, a value that
    /// was cut or changed, a line that is cut in two, a line in base64 or
    /// hex by itself, and a line under 16 bytes. Nor is hex with spaces in
    /// it, or a value that the shell quotes (`export -p`, `set -x`). An
    /// ordinary line that is in the value too is hidden. What a program
    /// writes to `/dev/tty` itself is not looked at.
    ///
    /// Give a key a field of its own in the vault. Where the value is a
    /// whole JSON key file, one field of it is not found, nor is the file
    /// printed in another layout.
    ///
    /// The run ends when its program ends, with its exit code. What another
    /// program that it left behind writes later is lost.
    #[command(override_usage = "cordelia secret run --env <VAR>=<NAME>... -- <PROGRAM> [ARGS]...")]
    Run {
        /// A variable, and the name of the secret whose value it gets. Give
        /// it once for each
        #[arg(long = "env", value_name = "VAR=NAME", required = true)]
        env: Vec<String>,
        /// The program, and its arguments
        #[arg(last = true, required = true, value_name = "PROGRAM")]
        program: Vec<std::ffi::OsString>,
    },
    /// End this device's login to a vault, and remove it
    ///
    /// It ends the login at the vault and removes its files here. Where it
    /// does not see the login end, it says so and how to end it there. It
    /// works with secrets off too.
    Logout {
        /// The vault's name
        vault: String,
    },
}

#[derive(clap::Subcommand)]
pub(crate) enum SharedCommand {
    /// Make a shared channel, at one or two of your relays known by their
    /// keys
    ///
    /// Run it in a terminal. With no --relay it lives at your first two
    /// relays that have a key in your configuration.
    New {
        /// The name you file it under
        name: String,
        /// A relay of yours, as your configuration names it (host:port).
        /// Give it once for each, at most twice
        #[arg(long = "relay", value_name = "RELAY")]
        relays: Vec<String>,
    },
    /// List the shared channels, their keys and their relays, and the
    /// repositories this device follows
    List {
        /// Also list each channel's keys, those refused for room among them
        #[arg(long)]
        keys: bool,
        /// Also show the fingerprint words of each repository's channel and
        /// of each key on its list
        #[arg(short = 'v', long)]
        verbose: bool,
    },
    /// Clear the notices of a repository's channel on this device
    ///
    /// Run it in a terminal once you have read them in cordelia status. It
    /// clears the devices new on the list and a new channel line, and says
    /// each line. A key
    /// you left out that the list names again stays shown: if you brought
    /// it back on purpose, clear it with its label. A key no longer on the
    /// list stays shown until the list names the channel made anew without
    /// it. It asks no yes.
    Seen {
        /// The channel's name, as cordelia status shows it
        name: String,
        /// The label of a key you left out and brought back on purpose: its
        /// notice alone is cleared
        label: Option<String>,
    },
    /// File a shared channel under another name, on every device of yours
    Rename {
        name: String,
        new_name: String,
        /// The channel's four words, where two shared channels of yours
        /// have one name
        #[arg(long, value_name = "FOUR WORDS")]
        words: Option<String>,
    },
    /// Reset a shared channel: make a new channel, and choose who stays,
    /// device by device
    ///
    /// It is what `cordelia renew` does for your own channels. Run it in a
    /// terminal. It lists every device this device knows in the channel,
    /// those refused for lack of room among them, and asks of each whether
    /// it stays. Those who stay move with `cordelia shared move` on one of
    /// their devices.
    ///
    /// It prints the new channel line, which names the devices it left
    /// out. If the channel is a repository's, put that line in place of the
    /// old one in `.cordelia/members`, in a pull request.
    // `anew`, its name before, stays a hidden alias, working as before. It
    // goes only once no version in use lacks `reset` (decision 2026-11-11
    // (plain words) §3).
    #[command(name = "reset", alias = "anew")]
    Anew {
        name: String,
        /// A relay of yours for the new channel, as your configuration
        /// names it (host:port); with none, the old channel's
        #[arg(long = "relay", value_name = "RELAY")]
        relays: Vec<String>,
        /// The channel's four fingerprint words, to tell apart two shared
        /// channels of yours with one name
        #[arg(long, value_name = "FOUR WORDS")]
        words: Option<String>,
    },
    /// Move to a channel made anew, in the old one's place
    ///
    /// Run it in a terminal, on a device the new channel is sealed to.
    Move {
        name: String,
        /// The new channel's four words, or its full ID, where it was made
        /// anew twice
        #[arg(long, value_name = "CHANNEL")]
        to: Option<String>,
        /// The channel's four words, where two shared channels of yours
        /// have one name
        #[arg(long, value_name = "FOUR WORDS")]
        words: Option<String>,
    },
    /// Go on writing in a channel paused by an offer to move
    ///
    /// Run it in a terminal. The keys the offer leaves out read what is
    /// written there.
    Stay {
        name: String,
        /// The channel's four words, where two shared channels of yours
        /// have one name
        #[arg(long, value_name = "FOUR WORDS")]
        words: Option<String>,
    },
    /// Stop holding a shared channel, on every device of yours
    ///
    /// Run it in a terminal. Its other members are not told.
    Drop {
        name: String,
        /// The channel's four words, where two shared channels of yours
        /// have one name
        #[arg(long, value_name = "FOUR WORDS")]
        words: Option<String>,
    },
}

#[derive(clap::Subcommand)]
pub(crate) enum HistoryCommand {
    /// Print one kept version
    Show {
        /// The version's id
        id: String,
    },
    /// Remove kept versions from this device, with every other kept
    /// version here that holds the same text
    Drop {
        /// An agent's name, or the folder it works in
        of: Option<String>,
        /// One file of it
        file: Option<String>,
        /// Everything kept on this device
        #[arg(long)]
        all: bool,
    },
}

#[derive(clap::Subcommand)]
pub(crate) enum SyncCommand {
    /// Turn on sync for Claude Code's memory
    ///
    /// Nothing syncs until you map a folder with `cordelia sync map`.
    /// Only mapped folders sync. The command lists the memory folders it
    /// found. If you run it again, it keeps your settings and says so.
    Claude {
        /// The directory where Claude Code keeps its files (default:
        /// ~/.claude)
        #[arg(long)]
        dir: Option<String>,
        /// No more: only mapped folders sync. It is refused, and says
        /// what to do instead.
        #[arg(long, hide = true)]
        all: bool,
        /// Sync only the folders you map. That is always so: the flag
        /// changes nothing
        #[arg(long, conflicts_with = "all")]
        mapped_only: bool,
        /// No more: there is nothing left to exclude. It is refused, and
        /// says what to do instead.
        #[arg(long, hide = true)]
        exclude: Vec<String>,
        /// Stop syncing home memory on this device. It unmaps the home
        /// directory
        #[arg(long)]
        no_home: bool,
        /// Go back to the default Claude Code directory, ~/.claude. Mapped
        /// folders stay mapped
        #[arg(long)]
        reset: bool,
    },
    /// Sync a folder's memory under a name
    ///
    /// Your devices share a folder by its name. Map the same name on
    /// each device, and Claude's memory for it stays in step.
    ///
    /// - A git project gets its name from its remote
    ///   (github.com/owner/repo). You need not give one.
    ///
    /// - Any other folder needs a name.
    ///
    /// - Your home directory needs `--home`. Its name is `~` unless you
    ///   give one.
    ///
    /// Claude Code keeps one memory per repository. So mapping any folder
    /// of a repository maps the whole repository.
    Map {
        /// The folder you run Claude Code in
        folder: String,
        /// The name to sync under (default: the folder's git remote, or
        /// `~` for the home directory)
        name: Option<String>,
        /// Sync home memory. Use it when the folder is your home
        /// directory itself
        #[arg(long)]
        home: bool,
    },
    /// Stop syncing a folder from this device
    ///
    /// Its files stay where they are.
    Unmap {
        /// The folder, or the name it syncs under
        folder: String,
    },
    /// Say what never syncs on this device
    ///
    /// `cordelia sync map` then refuses it, whoever runs it. A folder that is
    /// mapped already stops at once, and the status is red. It stays mapped,
    /// and goes on from there once it is off the list.
    ///
    /// Give one or more of these:
    ///
    /// - a folder, as ~/folder or /folder. It stands for every folder in
    ///   it too.
    ///
    /// - a name, as github.com/owner/repo or github.com/owner. It stands
    ///   for every name under it too, and for each folder whose git
    ///   repository has such a remote.
    ///
    /// - `~`, which is home memory alone.
    ///
    /// A `*` at the end stands for any ending: '~/client*'. Put it in
    /// quotes. Upper and lower case do not count, also on Linux.
    ///
    /// With none of them, it shows the list.
    ///
    /// The list is for the folders on this device. Your other devices go on.
    /// `cordelia sync carry` and a recovery still bring in a name that no
    /// folder here has, and send it on.
    ///
    /// A copy or a local clone of a folder is a folder of its own. Put it on
    /// the list too. So is a folder that you gave another name.
    ///
    /// Start a session in the folder that must not sync, so that what it
    /// learns is kept there. A session that begins elsewhere keeps its
    /// memory where it began. Where two folders share one Claude Code
    /// folder, only the 20 newest sessions there show it.
    Never {
        /// A folder or a name
        #[arg(value_name = "FOLDER_OR_NAME")]
        what: Vec<String>,
        /// Take these off the list. It maps nothing. Run it in a terminal:
        /// it asks you to type yes
        #[arg(long, requires = "what")]
        not: bool,
        /// Empty the list, also where this version cannot read it. Run it
        /// in a terminal: it asks you to type yes
        #[arg(long, conflicts_with_all = ["what", "not"])]
        clear: bool,
    },
    /// Bring in what a change left behind at the relays
    ///
    /// After a change, such as a removal, your devices move to a new
    /// secret. This brings in what was left under an earlier one: the
    /// last edits of a device that never came back, or a name that no
    /// device syncs any more.
    ///
    /// With no flag it brings in what your devices that were not removed
    /// wrote. It reads each secret that this device left in the last 90
    /// days.
    ///
    /// What a removed device wrote comes in only with `--from`, in a
    /// terminal, with the recovery phrase.
    Carry {
        /// The name to bring in (default: every name this device has)
        name: Option<String>,
        /// Bring in what a removed device wrote under one name
        ///
        /// Name the device by its label, by the first six words of its
        /// key's fingerprint, or by its key. Put a label or the words in
        /// quotes. Give `--from` once for each device.
        ///
        /// With no device after it, it lists the removed keys that wrote
        /// there and brings in nothing. With a device, it asks for the
        /// recovery phrase.
        ///
        /// With no name, it lists the names that a removed device had, and
        /// brings in nothing.
        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "",
            value_name = "LABEL_OR_SIX_WORDS"
        )]
        from: Vec<String>,
        /// Read, for one name, what was written under secrets that this
        /// device never had
        ///
        /// A device never had a secret if it was off through two changes
        /// or more, or was added after a change. This brings in what your
        /// devices that were not removed wrote under those secrets. It
        /// asks for the recovery phrase.
        #[arg(long)]
        phrase: bool,
    },
    /// Turn sync off on this device
    ///
    /// Files that have already synced stay where they are. When you turn
    /// sync on again, what you changed or deleted here meanwhile goes to
    /// your other devices.
    ///
    /// To change a folder on this machine only, unmap it (`cordelia sync
    /// unmap <folder>`): then nothing you do to it is sent. If you map it
    /// again, what you deleted comes back, and what you changed or added
    /// goes to your other devices (a changed file as a conflict copy).
    Off,
    /// Show what syncs on this device and on your others
    ///
    /// It lists:
    ///
    /// - each folder that syncs, and its name;
    ///
    /// - the memory folders found on this machine that do not sync;
    ///
    /// - the names that your other devices sync and this one does not;
    ///
    /// - what never syncs on this device (`cordelia sync never`).
    Status,
    /// Sync home-folder memory on this device, or not: `on` maps the home
    /// directory, and `off` unmaps it
    Home {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// No more: there is nothing left to exclude. It is refused, and says
    /// what to do instead.
    #[command(hide = true)]
    Exclude { project: String },
    /// No more: there is nothing left to exclude. It is refused, and says
    /// what to do instead.
    #[command(hide = true)]
    Include { project: String },
}
