# To do

Small fixes and improvements that came up while using modgudr. Larger plans live in
`future-plans.md`.

## `agent-setup`: domain presets for GitHub and Maven

GitHub now redirects release downloads to `release-assets.githubusercontent.com`. A developer who
allows `github.com` expects downloads to work, but they fail until someone finds the second host.
The `readable` skill hit this when uv fetched a spaCy model.

Presets would name every host that one service needs. For example, `--allow-preset github` would
add `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com` and
`release-assets.githubusercontent.com`. A `maven` preset would add `repo.maven.apache.org` and
`repo1.maven.org`.

## The uv cache inside the sandbox

The sandbox cannot write to `~/.cache/uv`, and it must not: the developer runs uv from that cache
outside the sandbox, so an agent that could write there could plant code that the developer later
runs. `modgudr agent run claude` now sets `UV_CACHE_DIR` to a cache that only agents use. What is
left is that `modgudr doctor --agent claude` should report when that variable is missing.

## Know which Claude Code session is calling

The lookup is built for macOS: `packages/broker/src/modgudr/broker/agent_session.py`. It calls the
Security framework from Python through ctypes, so it needs no Swift helper. What is left is the
audit record of `agent.sock` calls (step 5 below), `modgudr doctor`, and Linux. The start directory
is the one the Claude Code process is in when the broker first sees it.

### What the broker knows today

The broker checks the peer's uid when a client connects (`peer_uid` in
`packages/broker/src/modgudr/broker/server.py`), so it knows the caller runs as the developer's
user. It does not know which agent session the caller belongs to.

`modgudr agent run claude` makes up a session id (`s-` and 12 hex characters) and puts it in
`MODGUDR_SESSION`. The client copies that value into the request's `client.session` field, and the
broker writes it to the audit log. `modgudr audit tail --session` filters on it. The protocol
already says the `client` object is for audit only, never for authorisation, and that is right,
because the value is whatever the client claims:

- A command in one session can set `MODGUDR_SESSION` to another session's id, or drop it.
- Claude Code's own `CLAUDE_CODE_SESSION_ID` is no better. It is a label, not a secret: it is also
  the transcript file name under `~/.claude/projects/`, so any process running as the same user
  can read it. A session started with `--fork-session` may also keep its parent's id, so two live
  sessions can share one.

So the audit log can say which session a call claimed to come from, but not which one it came from.

### Let the connection be the identity

The kernel knows which process is on the other end of a Unix socket, and the client cannot change
that. The broker can ask for the peer's pid as well as its uid, and derive the session from it:

1. When a client connects, read the peer pid: `LOCAL_PEERPID` at `SOL_LOCAL` on macOS, the pid in
   `SO_PEERCRED` on Linux (the broker already reads that struct and drops the pid). Read it once,
   when the connection is accepted, and keep that value for the whole call.
2. The broker walks up the peer's parent chain to the top. The outermost process in the chain
   that is Claude Code is the session. The sandbox wrapper, the shell and any script in between
   are just links in the chain.
3. The broker recognises Claude Code by its code signature, never by its name. On macOS the
   running process must be signed with the identifier `com.anthropic.claude-code` and Anthropic's
   team id. Linux has no such signature, so there the broker compares the process's executable
   with the directory where Claude Code is installed.
4. Nothing registers a session. The first time the broker meets a Claude Code process, it makes up
   a session id and remembers it under that process's pid and start time. It does not matter how
   the developer started Claude Code: plain `claude`, `claude --resume` or `modgudr agent run`.
5. The broker ignores the session the client sends for this purpose. The audit record gets the
   session the broker derived, plus the claimed one when they differ, so a mismatch is visible.
6. When the Claude Code process exits, the broker forgets the session.

An earlier version of this plan let `agent run` register the session over the human socket. That
left every Claude Code started as plain `claude` without a session, which is how it is normally
started. A registration is also a claim that someone can send. A signature is checked by the
system.

Only after this works should anything decide access per session, for example approvals that last
for one session, or a `modgudr agent stop <session>` that cancels that session's calls.

### Details to get right

- **The peer pid follows the socket's last user.** On macOS `LOCAL_PEERPID` names the process that
  last used the peer's end of the socket, not the one that connected. When a child inherits the
  socket and writes on it, the broker sees the child's pid from then on. That is why step 1 reads
  the pid once, at accept. On Linux `SO_PEERCRED` is fixed when the client connects.
- **Pid reuse.** A pid can be recycled between the connect and the lookup. Compare process start
  times, and read them again after the walk. On Linux 6.5 and later, `SO_PEERPIDFD` gives a pidfd
  that cannot point at a recycled process. On macOS `LOCAL_PEERTOKEN` gives the peer's audit
  token, which holds the pid and a pid version. The process table reports the same pid version,
  so a recycled pid shows as a mismatch.
- **Exec changes the pid version.** Exec keeps the pid, the start time and the unique id, and
  gives the process a new pid version. The pid version is therefore a check on the peer only. The
  broker remembers a session's Claude Code process by pid and start time, which `agent run` does
  not change when it replaces itself with `claude`.
- **A peer that has exited.** The three socket options then fail with `Socket is not connected`,
  and the pid is gone from the process table. That call gets no session. A normal client is still
  there, because closing the connection cancels the call.
- **Reading the process table.** On macOS the parent pid and start time come from `sysctl`
  (`KERN_PROC_PID`) or `proc_pidinfo`. On Linux they come from `/proc/<pid>/stat`. The broker
  should do this itself and never call `ps`. The process table must be injectable, so tests can
  fake a chain the same way they fake `peer_uid` today.
- **Unique ids are a stronger link, from a private call.** `proc_pidinfo` with flavor 17
  (`PROC_PIDUNIQIDENTIFIERINFO`) gives each process a unique id, its parent's unique id and its
  pid version. A walk that checks that each parent's unique id is the one its child recorded
  cannot be fooled by a recycled parent pid. The flavor is missing from the public SDK headers,
  so the broker must work without it. Start time, from the public `PROC_PIDTBSDINFO`, is the
  check it can rely on.
- **Never match on the process name.** The walk looks for a code signature, not for a process
  called `claude`. The native Claude Code binary is named after its version, so its process name
  is something like `2.1.332`. Any process can also call itself `claude`.
- **Checking the signature is native code.** macOS checks the code of a running process through
  the Security framework, given its pid or audit token. Python has no binding for that, so the
  check belongs in the small Swift helper that Touch ID needs as well. The broker asks once for
  each Claude Code process and remembers the answer with the session.
- **Only the native install is signed as Claude Code.** An install through npm runs as `node`,
  and its signature is Node's. Such a session has no derived session (fail closed), and
  `modgudr doctor --agent claude` should say so.
- **The install directory on Linux.** Comparing the executable's path is only worth something
  when the agent cannot write there. The sandbox must not allow writes to the directory where
  Claude Code is installed, and `doctor` should check that.
- **Broken chains.** A process that daemonises, or whose parent exits first, is reparented to
  `launchd` or `init` and loses its link to the session. That call gets no session (fail closed),
  not a guess. On macOS such a process has parent pid 1 but still records the unique id of the
  process that started it, so the unique-id check stops there too.
- **A caller with no Claude Code above it.** That is the developer's own terminal or script. Its
  calls have no session, which is correct. On `human.sock` it is also the sign that a command
  comes from the developer and not from inside an agent session.
- **MCP servers and hooks.** Claude Code starts these as children too, so the same walk finds the
  session for them.
- **The developer's `!` commands.** Claude Code starts them from a shell under the same `claude`
  process as the agent's Bash commands, so they get the same session, although they run outside
  the sandbox.
- **Agents started inside a session.** A `claude -p` that the agent starts puts a second Claude
  Code process in the chain. The broker takes the outermost one, so the inner agent's calls
  belong to the same session.
- **An agent can start a session of its own.** A Claude Code process that the agent starts and
  detaches from its tree is reparented to `launchd`. It is then the outermost one in its own
  chain, and so a new session. That session is separate from the one that started it. The broker
  should record when and in which directory each session began, so that the developer can spot a
  session they did not start.
- **A SessionStart hook can add a label.** A hook is a child of `claude` like every Bash command,
  so the broker cannot tell what the hook sends from what the agent sends. The hook can still
  report Claude Code's own session id, and it runs again after `/clear` and `--resume`. The broker
  would store it for the session the caller belongs to, as a label that links the audit to the
  transcript.

### Measured

A probe on macOS 27.2 with Claude Code 2.1.332 (2026-11-26) confirmed the points above:

- `LOCAL_PEERPID` and `LOCAL_PEERTOKEN` named the connecting process, and the token's pid version
  equalled the one in the process table.
- After a grandchild wrote on the inherited socket, both options named the grandchild.
- Across exec the pid, the start time and the unique id stayed, and the pid version changed.
- The chain of a command was command, `zsh`, then the `claude` process. The sandbox wrapper added
  no link. Every link matched on unique id up to a daemonised `tmux`, whose parent pid was 1.
- `codesign` on the installed binary reported the identifier `com.anthropic.claude-code`, a team
  id and the hardened runtime.

### Not known yet

- Whether the signature check works on the running process as described. Only the binary on disk
  was checked, with `codesign`.
- Whether Claude Code can start several sessions from one process, for example from its daemon
  for background or remote sessions. If it can, one Claude Code process is not one session. The
  probe ran in a session that a terminal started.
- How the desktop app and the IDE extensions start Claude Code, and whether that process carries
  the same signature.

### Why not a token per session

A token minted per session (by `agent run` or a SessionStart hook through `CLAUDE_ENV_FILE`) is
weaker. The model can run `echo $TOKEN`, which puts the value in the transcript where other
sessions can read it. Several bug reports also say the env file is not re-read after `/resume` or
`/clear`. A token kept inside a stdio MCP server's process, never in the Bash environment, avoids
the first problem, but the peer pid needs no secret at all.

### The limit

None of this stops a determined process running as the same user. It can attach a debugger to
the `claude` process, or start a child under it. Peer pids stop mix-ups and casual impersonation.
A hard boundary needs a separate OS user or container per session.

The easiest way in is a file, not a debugger. A session that can write into another session's
working directory can leave a script or a test there. When the other session runs it, the code is
a descendant of that session and gets its identity. Peer pids therefore separate two sessions only
as far as the directories they can write are separate. One clone or worktree per session keeps
them apart.

The signature says that a process is Claude Code. It does not say who started it. Any process of
the developer's can start the real Claude Code and so become a session of its own, but it cannot
enter a session that already exists that way.
