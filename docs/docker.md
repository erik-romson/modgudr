# Docker for agents

Control of the Docker daemon is control of your Mac: a container can mount any path. So the agent's
sandbox never gets the daemon's socket. The broker instead serves its own `docker.sock`, speaks the
Docker Engine API on it, and passes on only what your policy allows:

- images that a profile lists, always by digest;
- `docker build` for the build names that a profile lists, through the classic builder;
- no mounts, no privileges, no host namespaces;
- an internal network, with egress only to the hosts the profile names;
- each Claude Code session sees and touches only its own containers;
- everything the session made is removed when it ends;
- every request is audited.

`docker.sock` is beside `agent.sock` (`~/Library/Caches/modgudr/run/docker.sock`), mode 0600. It
exists only when the company file has a `docker:` section. This version runs on macOS only: on
another platform a broker with `docker:` in its policy does not start. The broker starts without
Docker running; requests then get 502.

## Enable it

### 1. The company file

The company file's `docker:` section switches the front on and sets the ceiling that every profile
must fit.

```yaml
# 00-company.yaml (root-owned)
docker:
  registries: [docker.io, container-registry.oracle.com, registry.example.com]
  deniedHosts: ["*.prod.example.com", login.example.com]
  deniedCidrs: [203.0.113.0/24]
  allowedPrivateCidrs: []
  maxContainers: 6
  memory: 4GiB
  cpus: 2
  publishLan: false
  egressToTargets: false
  forwarderImage: docker.io/library/python:3.13-alpine@sha256:<64 hex>
  builds: {maxContext: 512MiB, timeoutMinutes: 30, maxImages: 4}
```

| Key | Meaning |
| --- | --- |
| `registries` | required, not empty: profile images must come from these |
| `deniedHosts` | no egress entry may match; `*.` covers subdomains |
| `deniedCidrs` | IPv4 ranges that no egress connection may reach, whatever name led there |
| `allowedPrivateCidrs` | private IPv4 ranges that egress may reach, each inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `100.64.0.0/10` |
| `maxContainers` | required: containers per agent session, in any state |
| `memory`, `cpus` | required: the most per container, and the default when a create gives none |
| `publishLan` | default `false`: whether a profile may say `publish: lan` |
| `egressToTargets` | default `false`: whether egress may name the host of a modgudr target |
| `forwarderImage` | required, with a digest: runs the broker's forwarder containers and needs `python3` |
| `builds` | without it, every build is refused. `maxContext` (the largest build context), `timeoutMinutes` (the longest build) and `maxImages` (build names that a session may hold, over all its profiles) are all required |

### 2. Your own file

A `5x-*.yaml` file names the daemon, registry credentials and scopes. Exactly one file sets
`docker.daemon`.

```yaml
# 55-docker.yaml
docker:
  daemon: ~/.docker/run/docker.sock
  registries:
    registry.example.com: {username: ci-reader, secret: "bws:2f1c8a3e-5d47-4b0e-8f21-7c9a64d0e5b3"}
scopes:
  shop:
    paths: [~/projects/shop]
    docker:
      profiles:
        oracle:
          images: [docker.io/gvenzl/oracle-free:23-slim@sha256:<64 hex>]
          memory: 3GiB
        phone:
          images:
            - registry.example.com/team/server:1.4@sha256:<64 hex>
            - registry.example.com/team/relay:2@sha256:<64 hex>
          egress: ["api.example.com:443"]
          ports: [8080, 9443]
          publish: loopback
          sealed: false
          builds: ["phone-server:local", "phone-relay:local"]
```

A **scope**'s `paths` are the directories Claude Code is started in. The match is exact, on the real
path: a subdirectory or a parent does not count. Two scopes cannot list one directory.

A **registry** without an entry is pulled anonymously. A registry with an entry gets its secret from
the broker's store, so a pull from it is refused while the store is locked. Like every secret it
needs a destination pin that names the registry (a pin without a port means 443; for Docker Hub the
pin is `docker.io`):

    modgudr-hosts: registry.example.com

A secret in another store than the configured one stops the broker's start. A client's own registry
credential is never passed on.

### 3. Apply it

1. `modgudr-broker lint`, then restart the broker.
2. `modgudr agent-setup claude` and install the managed settings as it prints. They let the sandbox
   reach `docker.sock`, deny writes to every `.modgudr/` directory, and set `DOCKER_HOST`,
   `DOCKER_BUILDKIT=0` and `TESTCONTAINERS_RYUK_DISABLED=true`.
3. Start a new Claude Code session in a directory that has profiles, and run `docker version`.

`modgudr doctor` fails when `docker.sock` is missing. `modgudr doctor --agent claude` starts its
probe session in a new temporary directory, where no profile applies. Its `docker.sock` line is OK
when `_ping` answers 200, or 403 `modgudr: no Docker profiles apply to ...`: the broker answered
through the sandbox and recognised the session. Any other answer is FAIL.

## Profiles

A profile says which images a session may run, and what their containers get.

| Key | Default | Meaning |
| --- | --- | --- |
| `images` | required | at least one, each with a digest |
| `egress` | `[]` | `host:port` entries: a DNS name, no IP address, no wildcard |
| `ports` | `[]` | fixed host ports (1024 to 65535) a create may ask for; a port that Docker chooses is always allowed |
| `publish` | `loopback` | `loopback` or `lan` |
| `sealed` | `false` | nothing but the image's own process runs: no `Env`, command, entrypoint or healthcheck at create, no exec, no attach with stdin |
| `memory`, `cpus` | the ceiling's | at most the ceiling's |
| `builds` | `[]` | the build names that `docker build -t` may use, each as `name:tag`; needs the ceiling's `builds`, and a `sealed` profile may not have it |

Any other key is refused. The client may name an image by tag or by digest; the daemon always gets
the profile's digest. When two profiles list one image, choose with
`--label modgudr.profile=<name>`. Within one scope `modgudr-broker lint` refuses that.

## The project file

A project can bring its own profiles in `<start dir>/.modgudr/docker.yaml`. It holds `profiles:`
only, with the same keys:

```yaml
# .modgudr/docker.yaml
profiles:
  db:
    images: [docker.io/library/postgres:17-alpine@sha256:<64 hex>]
    memory: 1GiB
```

Its profiles apply only after you approve the exact bytes, and replace a scope's profile of the same
name whole. Approve in your own terminal; an agent session cannot:

    modgudr trust ~/projects/shop                      # the state, the diff and the next command
    modgudr trust ~/projects/shop --approve <sha256>
    modgudr trust ~/projects/shop --revoke

While the file is not approved, has changed, or an approved file is gone, **every** Docker request
from that directory is refused, `docker version` included, and the scope's profiles do not apply.
After you remove an approved file for good, run `modgudr trust DIR --revoke`; the scope's profiles
apply again. Revoking while the file is still there makes it a new, unapproved file.

The file must be a regular file of at most 64 KiB with one hard link, in a real directory (no
symlinks), both owned by you and not group- or world-writable. A file over the ceiling cannot be
approved. A directory with no scope and no project file has no profiles, and every request from it
is refused.

## Networks and egress

Containers of one session and one profile share an internal network and reach each other by
container name. Containers of different profiles do not share a network, even in one session.

For each egress entry the workload connects to the name and port as usual. A forwarder of the broker
takes the connection and looks the name up at every connect. IPv4 only. These addresses are refused:

- loopback, link-local, multicast and the other reserved ranges (`0.0.0.0/8`, `127.0.0.0/8`,
  `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`) and the profile's own networks, always;
- the ceiling's `deniedCidrs`;
- the private ranges, unless `allowedPrivateCidrs` covers the address. A name behind a VPN and
  `host.docker.internal` need this. Whatever listens inside such a range on that port is then
  reachable;
- the addresses of the `deniedHosts` names without a wildcard and, unless `egressToTargets`, of the
  targets' hosts.

**A wildcard is a check on names only**, in `deniedHosts` and in a target host (`*.azmk8s.io`, added
for `kubectl` targets; checked unless `egressToTargets`). No egress entry may name a host under it,
but an allowed name that resolves to an address of that domain is refused only when `deniedCidrs`
lists the address.

The forwarder that dials out logs each connection and why it refused one. Read it in your own
terminal: `docker ps -a --filter label=modgudr.role=exit`, then `docker logs`.

A changed profile (a newly approved project file) gets new forwarders at the next create, and the
open egress connections of its running containers end then.

## Builds

`docker build -t phone-server:local --target server .` works for a build name that a profile lists in
`builds`. The Docker CLI must use the classic builder: the managed settings set `DOCKER_BUILDKIT=0`,
and a client that asks for BuildKit gets 403. A build name is not the name or tag of one of the
profile's images.

The broker reads the Dockerfile and the build context itself and gives the daemon a new Dockerfile
and a new tar. The daemon never gets what the client sent.

**The Dockerfile.** Accepted: `FROM` (an image of the profile, by the name that `images` lists, or an
earlier stage), `ARG`, `LABEL`, `COPY` (with `--from` and `--chown`), `RUN`, `CMD`, `ENTRYPOINT`,
`HEALTHCHECK` (with its own flags), `ENV`, `USER`, `WORKDIR`, `EXPOSE`, `VOLUME` and `STOPSIGNAL`. A
`# syntax=docker/dockerfile:1` line is allowed, other parser directives are not. Refused: `ADD`
(use `COPY`), `ONBUILD`, `SHELL`, `MAINTAINER`, a heredoc in `COPY` or `RUN`, a variable in `FROM` or
`--from`, a `LABEL` whose key starts with `modgudr.`, and a build argument that no `ARG` declares
(also the `HTTP_PROXY` ones that the CLI adds when its config has `proxies`). A refusal names the
line.

**The build context.** It holds files, folders and symbolic links, and no more than `maxContext`
bytes; add large folders to `.dockerignore`. Hard links, devices and FIFOs are refused, and the
message names the path. `.dockerignore` at the root of the context applies.

**What `RUN` can reach.** Only the profile's `egress` list, through the same forwarders as its
containers, and nothing else: there is no `--network`, and `host`, `bridge` and another profile's
network are refused. A `RUN` that downloads from a host that the profile does not list fails.

**Images and cache end with the session.** A built image has no tag on the daemon; the broker keeps
the name and finds the image again for `docker run`, `docker image inspect` and `docker rmi`. It and
the cache go when the Claude Code session ends. The cache is not shared between sessions, so the first
build of each session is slow. A session builds one image at a time: a second build gets 409.

**What looks different.**

- A name belongs to the session, so the last build of that name, by any sub-agent, wins. `docker run`
  starts the newest image of the name.
- `docker ps` shows a built image by its id, and the build output shows base images by id.
- `docker rmi -f` is refused; repeat it without `-f`. `docker run $(docker build -q ...)` is refused
  too, because the id that `-q` prints is not a name.
- Your own `docker image prune` removes built images. Their names then give 404 until the next build.
- `!` commands in Claude Code use the front too, so they build and run under the same rules.
- `docker compose` still does not work.

### Recipe: a Dockerfile for the sandbox

1. Find the sites that the Dockerfile needs from the base image itself, not by a guess. The
   package sources of the base image are in its files, for example
   `docker run --rm docker.io/library/eclipse-temurin:25-jdk cat /etc/apt/sources.list.d/ubuntu.sources`.
   Add each host, with `:443`, to the profile's `egress`.
2. Pin each base image with its digest. This prints it:

       docker buildx imagetools inspect docker.io/library/eclipse-temurin:25-jdk

   Put the `Digest:` line in the profile's `images`, and write the image in `FROM` as the profile
   lists it.

## Published ports

`-p 8080:8080` needs `8080` in the profile's `ports`; `-p 8080` (Docker chooses the host port) does
not. TCP only. A binding without a host address is published on `127.0.0.1`, or on `0.0.0.0` with
`publish: lan`. A binding that names `127.0.0.1` stays there.

**A published port is open to every other container on the same Docker daemon**, also one of another
profile when `allowedPrivateCidrs` covers its address. Do not publish what must not be reached from
there.

A stopped container keeps its host port until it is removed. The `publish` filter of `docker ps`
finds nothing.

## What is refused, and why

The allowed requests are `_ping`, `version`, `info`; for containers create, list, inspect, start,
stop, kill, wait, resize, logs, attach, exec and remove; for exec start, inspect and resize; and
image pull, image inspect and the image list, for listed images only; `POST /build` and
`DELETE /images/{name}` for the profile's build names. Everything else gets 403, among them
`cp` (the archive endpoint), networks, volumes, events, restart, rename, update, pause, top and
stats. So `docker cp` and `docker compose` do not work.

A create is refused when its body asks for more than this. The message names the keys.

| Asked for | Why it is refused |
| --- | --- |
| bind mounts, `--mount`, `--volumes-from` | files of the host or of another container |
| `--privileged`, `--cap-add`, devices, `--security-opt`, `--sysctl`, `--runtime` | a way out of the container |
| host or another container's PID, IPC, UTS, user or cgroup namespace | the same |
| `--network` other than the default, `--add-host`, DNS settings, `--link` | a way around the egress rules |
| `-P`, a fixed port that is not listed, `0.0.0.0` without `publish: lan`, UDP | publishing beyond the profile |
| `--restart`, resource settings other than memory, swap and CPUs | a container that outlives or outgrows the ceiling |
| memory, swap or CPUs over the limit | the ceiling |
| labels starting `modgudr.` other than `modgudr.profile` | the broker's labels say who owns what |
| any key the broker does not know | unknown is refused |

Anonymous volumes and `--tmpfs` are allowed, and go with the container.

Other limits:

- A container or exec of another session does not exist (404). Its name is still taken.
- A broker restart forgets exec ids. The containers stay.
- `docker ps` refuses the filters `before` and `since`; `kill` takes the signals HUP, INT, QUIT,
  KILL, TERM, USR1 and USR2.
- `docker image inspect --platform` is refused, and an image id is not a listed name (404).
- `docker images` shows the profiles' names of the images that the daemon has. It can filter by an
  exact name, without wildcards.
- Detach keys (`--detach-keys`, or `detachKeys` in a client's config) are refused for exec.
- Two profiles named `x` and `x-out` in one session clash on a network name; the second gets 502.

The audit holds one record for each request, with exec command lines but never `Env` values, stream
contents or registry credentials. The agent can run anything inside its own containers; `sealed`
closes that for profiles whose egress is sensitive.

## What the agent cannot do under the sandbox

- **No loopback.** A sandboxed command cannot connect to `127.0.0.1`, so the agent cannot use a
  published port. The port is for your own tools and a phone.
- **No `adb`.** The adb server listens on `127.0.0.1:5037`.

## Recipes

### A database script, tried on a local Oracle (the agent does it all)

With the `oracle` profile above:

    docker run -d --name dryrun -e ORACLE_RANDOM_PASSWORD=yes docker.io/gvenzl/oracle-free:23-slim
    docker logs dryrun                                    # wait for DATABASE IS READY TO USE!
    docker exec -i dryrun sqlplus -s / as sysdba < script.sql
    docker rm -f dryrun

Files reach a container through stdin, as here: there are no mounts and no `docker cp`.

### Integration tests with Testcontainers (you run them)

The tests connect from the JVM to a published port on `127.0.0.1`, which the sandbox blocks. Run
them in your own terminal against Docker Desktop, as without modgudr.

### A server and a relay for a phone on USB (the agent starts them, you connect the phone)

With the `phone` profile above, the agent runs:

    docker run -d --name server -p 8080:8080 registry.example.com/team/server:1.4
    docker run -d --name relay -p 9443:9443 registry.example.com/team/relay:2

You run, once per session and for each port, in your own terminal:

    adb reverse tcp:8080 tcp:8080
    adb reverse tcp:9443 tcp:9443

An iPhone has no `adb reverse` and needs the Mac's network address: `publish: lan` in the profile
and `publishLan: true` in the company file.

## Client compatibility

### Testcontainers

Only the PostgreSQL module (Testcontainers for Java 2.0.5) was run through `docker.sock`, without
the sandbox. The rest is read from the libraries' sources and was not tried.

| Testcontainers feature | Through `docker.sock` |
| --- | --- |
| Ryuk | must be off: it needs the daemon's socket mounted. The managed settings set `TESTCONTAINERS_RYUK_DISABLED=true` |
| `Wait.forListeningPort()` (the default wait of `GenericContainer` with exposed ports) and `execInContainer` | fail with 400: docker-java starts an exec without `Upgrade: tcp` when there is no stdin. Waits on a log message or HTTP do not use exec |
| More than 30 s between two Docker calls | the next POST can fail: the broker closes an idle connection after 30 s, and docker-java does not repeat a POST |
| Cleanup at JVM exit | containers are removed; `POST /networks/prune` is refused, which prints a stack trace and does not change the exit code |
| Modules that copy files (`archive`): Kafka, LocalStack, Redpanda, Elasticsearch, MySQL with a config override | refused |
| `Network.newNetwork()` | refused: it creates a network |

### Other clients

| Client | Sends | Answer |
| --- | --- | --- |
| docker-py, `exec_create` and `exec_run` | the key `Container` in the exec create body | 403 |
| Older Docker CLIs, `docker exec -d` | `Detach: true` in the exec create body | 403 |
| A client that attaches without `Connection: Upgrade` and `Upgrade: tcp` | the old form of attach and exec start | 400 |

What these clients send is recalled from their sources and was not tried.
