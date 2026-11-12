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
   `SO_PEERCRED` on Linux (the broker already reads that struct and drops the pid).
2. Before `agent run` replaces itself with `claude` (exec keeps the pid), it registers the session
   with the broker over the human socket: the session id, its own pid and that process's start
   time. `agent run` runs in the developer's terminal, outside the sandbox, so the registration
   comes from the developer, not from the agent.
3. The broker walks up the peer's parent chain until it finds a registered pid whose start time
   matches. That is the session. The sandbox wrapper, the shell and any script in between are
   just links in the chain.
4. The broker ignores the session the client sends for this purpose. The audit record gets the
   session the broker derived, plus the claimed one when they differ, so a mismatch is visible.
5. When the `claude` process exits, the broker forgets the registration.

Only after this works should anything decide access per session, for example approvals that last
for one session, or a `modgudr agent stop <session>` that cancels that session's calls.

### Details to get right

- **Pid reuse.** A pid can be recycled between the connect and the lookup. Compare process start
  times, and read them again after the walk. On Linux 6.5 and later, `SO_PEERPIDFD` gives a pidfd
  that cannot point at a recycled process.
- **Reading the process table.** On macOS the parent pid and start time come from `sysctl`
  (`KERN_PROC_PID`) or `proc_pidinfo`. On Linux they come from `/proc/<pid>/stat`. The broker
  should do this itself and never call `ps`. The process table must be injectable, so tests can
  fake a chain the same way they fake `peer_uid` today.
- **Broken chains.** A process that daemonises, or whose parent exits first, is reparented to
  `launchd` or `init` and loses its link to the session. That call gets no session (fail closed),
  not a guess.
- **Claude Code started without `agent run`.** There is no registration, so its calls have no
  derived session. `modgudr doctor --agent claude` could say so.
- **MCP servers and hooks.** Claude Code starts these as children too, so the same walk finds the
  session for them.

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
