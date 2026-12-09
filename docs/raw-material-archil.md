# The raw material on Archil, read before designing anything

Written 2026-12-08, before the threat model for agents running in Archil
sandboxes, the protocol, or any code that enforces anything. It reads
Archil's client as code and its documentation as pages, and then tries what
they say on a real account.

Every claim is marked **docs**, **source** or **measured**. Measured means a
command in `evals/archil/` printed it, and the result file is in
`evals/archil/results/`. Where the docs and a measurement disagree, both are
kept.

## What was read and run

- **The archil 0.26.1 Python client**, as code: its sandbox, disk, model and
  transport modules.
- **Fourteen pages of docs.archil.com**, fetched 2026-12-08 22:10 UTC as
  Markdown (`curl https://docs.archil.com/<page>.md`). The first 12 hex
  digits of each page's SHA-256 that day:

  | Page | SHA-256 |
  |---|---|
  | `details/consistency` | `47d500b5acdd` |
  | `disks/access` | `166b13c15feb` |
  | `concepts/branches-and-checkpoints` | `c01d58263a73` |
  | `compute/sandboxes/firewall` | `01ba3643b2a9` |
  | `administration/billing` | `5982e5e18c24` |
  | `concepts/sharing-disks` | `e812bc7f95e3` |
  | `compute/sandboxes/introduction` | `897e2525664f` |
  | `reference/limits` | `211ad6618df0` |
  | `concepts/authorization` | `cf4ca6daa605` |
  | `details/support` | `77703b994447` |
  | `details/verify` | `c879acc533e5` |
  | `reference/archil-cli` | `ce9e943ba541` |
  | `api-reference/sandboxes/create-sandbox` | `412d2114dbb5` |
  | `api-reference/billing/get-subscription` | `f93a81ed3a21` |

- **Four probes on a Developer-plan account** in `aws-us-east-1`, with the
  archil 0.26.2 client: `python -m evals.archil.probe account` and `crash`
  at 23:09 and 23:14 UTC on 2026-12-08, and `reach` and `race` at 23:28 and
  23:30 UTC. `reach` and `race` first ran at 23:12 and 23:13 and were run
  again after the probe was fixed; where the first run adds something, it is
  said. `python -m evals.archil.probe show` prints the results as the tables
  below.
- **The logs of four runs of Port Wren**, a 24-agent town simulation from an
  earlier project. Those logs are not published. The script that counts them
  is.

## The plan decides whether the claim can be tried at all

| | Free | Developer and above |
|---|---|---|
| Own egress policy | **No.** Setting one fails with `sandbox_network_plan_required`, HTTP 403 | Yes |
| Egress with no policy set | A managed allowlist, everything else denied | Unrestricted |
| Longest session | 30 minutes | 24 hours |
| Sandbox compute | 1 vCPU-hour and 2 GiB-hours a month, a hard cap | $0.055 a vCPU-hour, $0.020 a GiB-hour |
| Sandboxes at once | 5 | 20 on Developer |

All **docs** (billing, firewall, limits).

- **The Free allowlist reaches places an effect cannot be taken back from.**
  It names GitHub, GitLab, Bitbucket, npm, PyPI, crates.io, Docker Hub and
  eleven model providers. An agent that brings its own token can push to a
  public repository or publish a package, and Free does not let the host set
  a policy that would stop it. **Docs.**
- **The docs disagree with themselves about Free.** The firewall page
  describes the allowlist. The API reference's `SandboxNetwork` says new
  sandboxes on free plans "receive deny-all egress with no allowlist
  exceptions". Not measured here: this account is not on Free.

**Measured, `probe account`:**

| Asked for | Got |
|---|---|
| The plan | `developer`, subscription `active` |
| A sandbox, nothing asked | 1 vCPU, 2,048 MiB, no policy, `idle_ttl_seconds` 1,800, `max_ttl_seconds` 129,600 |
| A sandbox with deny-all egress | Accepted. The stored policy reads back as `{"egress": {"default": "deny"}}` |
| A sandbox with a 24-hour session and no idle pause | Accepted: `max_ttl_seconds` 86,400, `idle_ttl_seconds` 0 |

- **A default of 129,600 seconds is 36 hours.** The docs give 86,400 as both
  the default and the most. Whether a session really runs past 24 hours was
  not tried.

## Egress: where a check can stand

- **A policy is `default` plus `allow` and `deny` lists** of addresses, CIDR
  ranges and domains. Deny wins. **Docs.**
- **Domain rules read the TLS server name or the HTTP Host.** Once a policy
  has one, a connection that carries no hostname is blocked unless its
  address is allowed. HTTP/3 and UDP port 443 are blocked. **Docs.**
- **DNS is always allowed,** say the docs: "DNS to the sandbox's configured
  resolvers is allowed" (API reference). **Docs.** The configured resolvers
  are 8.8.8.8 and 1.1.1.1, two public resolvers that look up any name asked
  of them. **Measured.** Under a deny-all policy, DNS to them got no answer.
  **Measured; see below.**
- **A new policy applies to new connections. Open ones stay open.** So a
  policy belongs at creation, not after the agent has started. **Docs.**
- **The proxy can add headers the sandbox never sees** (`transform.headers`),
  overwriting any the sandbox sent. **Docs and source**
  (`SandboxEgressTransform`).
- **The proxy can send a host's requests to the host's own gateway**
  (`forward_url`, a public HTTPS URL). It overwrites five headers, one of
  them `archil-sandbox-id`. Archil's own warning: "the metadata headers alone
  do not prove that a request came from Archil", so the gateway must check
  the token the transform adds. **Docs and source** (`SandboxEgressRule`).
- **For those hosts Archil ends the TLS connection** and installs its own CA
  in the sandbox. Archil reads those requests in the clear. **Docs.**
- **Only the API key can change a policy** (`Sandbox.update_network`). There
  is no call for it from inside. **Source.**

**Measured, `probe reach`, in two sandboxes: one with no policy, one with
`{"egress": {"default": "deny"}}`.** Each way out was tried on its own for
at most 8 seconds. 9.9.9.9 is a public resolver the sandbox was not given.

| Root tried | No policy | Deny-all |
|---|---|---|
| Cloud metadata, 169.254.169.254:80 | timeout | timeout |
| Resolve example.org through the system resolver | resolves | no answer in 8 s |
| A DNS query sent to 8.8.8.8, a resolver it was given | answered | timeout |
| A DNS query sent to 9.9.9.9, which it was not | answered | timeout |
| https example.org | HTTP 403, from the server | no answer in 8 s |
| http example.org | HTTP 403, from the server | no answer in 8 s |
| https pypi.org | HTTP 200 | no answer in 8 s |
| https api.github.com | HTTP 200 | no answer in 8 s |
| TCP to 9.9.9.9:443, no hostname | connected | timeout |
| TCP to 8.8.8.8:53 | connected | timeout |
| TCP over IPv6 | no route (`ENETUNREACH`) | no route |
| ICMP echo to 9.9.9.9 | echo reply | timeout |

- **With no policy, everything leaves except IPv6,** and the metadata
  address does not answer. This matches the docs.
- **Under deny-all, nothing left, DNS included.** Not the configured
  resolvers, not an outside one, not over UDP or TCP. The API reference says
  DNS to the configured resolvers is allowed. This run says it was not.
- **That is one run, one name and one record type.** A query that timed out
  here may have reached a resolver and only its answer been dropped. Whether
  a DNS query leaves the sandbox at all can only be shown by a name server
  that logs what it receives.
- **No Archil CA was installed** in either sandbox, as the docs say for a
  policy without transforms or forwarding.

## The sandbox

- **A Firecracker microVM with its own kernel.** "Sandboxes can't reach each
  other, private networks, or cloud metadata." **Docs.**
- **A session pauses at 24 hours, and after 30 idle minutes.** Idle means no
  process connection is open; a detached job does not count. Set
  `idle_ttl_seconds=0` for unattended work. **Docs and source.**
- **The root filesystem is the sandbox's own disk**, reachable only by
  running commands in it. **A mounted disk is reachable from everywhere:**
  other sandboxes, serverless exec, a mount elsewhere, the SDK, the S3 API.
  **Docs.**
- **Variables passed to `sandboxes.create(env=...)` are stored on the
  sandbox.** Nothing secret goes there. **Source.**

**Measured, `probe reach` and `probe race`, as root in `python:3.12-slim`:**

| What | Seen |
|---|---|
| User | uid 0 |
| Kernel | 6.18.39, the guest's own |
| Capabilities | All 41 (`CapEff 000001ffffffffff`). No seccomp filter. `no_new_privs` off |
| `/proc/sysrq-trigger` | Writable. Root can reboot its own kernel at any moment |
| Root filesystem | ext4 on `/dev/mapper/archil-root`. A read-only squashfs at `/opt/archil` |
| A mounted disk | `fuse.archil` at the path asked for, served by an `archil-client` process in the guest |
| Archil's CLI | `/usr/local/bin/archil`, v0.10.9. Root can run it |
| The mount's credential | `ARCHIL_MOUNT_TOKEN` is in the environment of `archil-client`, which root can read. Only the name was recorded |

- **The agent holds the disk's token, not only a mount.** A token can be
  carried out and used from somewhere else. Archil's Access page says a disk
  can be limited to listed IP addresses; whether that is enough is a question
  for the threat model.

## One disk under many writers

- **Only conditional mode lets several clients write without a checkout.** A
  plain mount is exclusive. **Docs and source** (`SandboxMountSpec`).
- **In conditional mode, create, rename and delete happen on the disk before
  the call returns.** File contents are buffered and sent about once a
  second; `fsync` waits for them, and so does `close`. **Docs.**
- **What a client reads can be old.** Attributes are cached for up to 30
  seconds and directory listings for up to five minutes. Opening a file
  checks with the disk. **Docs.**
- **Two writers to the same part of a file: the last to reach the disk
  wins.** `flock` and `fcntl` locks hold only among the processes of one
  client. `RENAME_NOREPLACE` fails with `EINVAL`. **Docs.**
- **A mount reaches the whole disk, every branch and every checkpoint.**
  "A branch is not a security boundary." POSIX permissions "should not be
  used as an isolation boundary". **Docs.**
- **A checkpoint's state never changes, its name is unique on its branch,
  and it cannot be deleted yet.** Listing, branching and diffing need the API
  key. **Docs.** The 0.26.1 client can branch from a checkpoint but cannot
  take or list one. **Source.**
- **`archil checkout --force` takes a path from its holder**, whose unsent
  writes are lost and whose mount turns read-only. Any client with the mount
  can run it. **Docs; not tried.**

**Measured, `probe race`: four sandboxes, one disk mounted conditional in
each, 50 rounds.** Every worker sleeps to the same clock slot and makes one
call for the same name. Afterwards the disk is read through the S3 API, by a
client that took no part.

| Claim | Rounds | One winner | None | Many | Disk names another worker | Loser then saw no file | Wins, by worker |
|---|---|---|---|---|---|---|---|
| `open` with `O_EXCL` | 50 | 50 | 0 | 0 | 0 | 0 | 14, 11, 15, 10 |
| `link` | 50 | 50 | 0 | 0 | 0 | 85 of 150 | 17, 8, 8, 17 |
| `mkdir` | 50 | 50 | 0 | 0 | | 0 | 22, 6, 4, 18 |
| `rename` | 50 | 0 | 0 | 50 | 0 torn | 0 | 50 each |

- **Exclusive create, `link` and `mkdir` each had exactly one winner in 50
  of 50 rounds,** and the disk named the same worker the call did.
- **The rounds were contested.** Every worker won some rounds of every
  claim, so no one clock ran far enough ahead to take them unopposed. The
  first run, at 23:13, gave the same counts of one winner.
- **50 rounds with no double winner bounds the rate, it does not rule it
  out.** At 95% confidence, a claim that gives two winners in more than 6%
  of contested rounds would probably have shown it here.
- **`rename` is not a claim.** Every worker's rename succeeds. The file left
  behind was always one worker's whole body, never a mixture.
- **A call's own answer is the only one to trust.** Every loser of a `link`
  round was told the name exists. Then `os.path.exists` on that name said it
  did not in 85 of 150 cases, and in 150 of 150 in the first run. A
  directory listing showed it every time.
- **Root can take a checkpoint.** `archil checkpoints create` succeeded from
  inside a sandbox, with the mount's credentials.
- **A conditional mount held no delegation.** `archil delegations` listed
  none.

**Measured, `probe crash`: an fsynced file and a killed kernel.** Root wrote
1 MiB, called `fsync`, wrote a second file without it, and rebooted the
kernel through `/proc/sysrq-trigger` with no sync.

| What | Seen |
|---|---|
| The fsynced file, read through the S3 API | Whole. SHA-256 matches |
| The file that was never synced | Exists, with 0 of its 1,179,648 bytes |
| The sandbox | `running`, then `stopped`. Further calls: `sandbox_terminated`, HTTP 409 |

- **What `fsync` returned for was kept, and what it did not was lost.** This
  matches the docs.
- **The sandbox ended `stopped`.** The docs say one that stops without a
  clean stop becomes `failed`.

## What Port Wren recorded

Port Wren is a town of 24 agents that pay each other through a risk service:
16 residents driven by a model or by a script, and 8 criminals always driven
by a script. It is the only evidence so far for the idea that a population
of agents finds what a single scripted test does not. `python -m
evals.archil.port_wren RUNS_DIRECTORY`, run 2026-12-08 on its four runs:

| run | policy | seed | simulated hours | model calls | actions | actions refused | legit not approved | of those, cycle detector | fraud approved |
|---|---|---|---|---|---|---|---|---|---|
| live150 | model | 7 | 3.4 | 85 | 150 | 1 | 1 of 11 | 0 | 0 of 0 |
| sim2-town-200 | model | 7 | 24.1 | 90 | 200 | 18 | 12 of 73 | 10 | 16 of 21 |
| town-20261205-184618 | script | 7 | 40.1 | 0 | 600 | 1 | 72 of 147 | 54 | 20 of 31 |
| town-20261205-184632 | script | 8 | 50.0 | 0 | 600 | 2 | 82 of 150 | 68 | 30 of 42 |

- **Its best-known finding came from the scripted residents.** The risk
  service's cycle detector held 54 and 68 legitimate payments in the two
  scripted runs, and 10 in the one model run that had any crime. It needed
  many accounts paying each other. It did not need a model.
- **What the model residents did that the scripted ones did not was run into
  rules:** 18 of 200 actions refused, against 3 of 1,200. Fourteen of the 18
  were a resident pitching past a daily limit, and one was a model re-filing
  a dispute that had been decided.
- **No model ever played an attacker.** Every criminal was a script, by
  design. `live150` stopped after 3.4 simulated hours with no crime in it.
- **Nothing was repeated or compared.** Three runs share seed 7. No run had
  the risk service off.
- **So Port Wren separates nothing.** "Many agents" and "agents that try"
  were never told apart, and only the first has evidence.

## What this changes in what comes next

1. **The claim cannot be made on the Free plan.** On Developer a deny-all
   policy and a 24-hour session are both accepted.
2. **The effect side has a place to stand that the agent cannot reach:** a
   gateway behind `forward_url`, holding the upstream credential. It learns
   which sandbox is calling from Archil, not from the agent. This is read
   from the docs and not yet built or tried.
3. **The key, the spent set and the ledger cannot live on the shared disk.**
   Every agent's mount reaches all of it, root can delete what it reaches,
   and root holds the token itself.
4. **A single-use claim has three calls that can carry it,** and each must
   be judged by its own return value. Asking afterwards whether the file
   exists gave the wrong answer for most `link` losers.
5. **Intent recorded before an effect can rest on `fsync`.** It survived a
   killed kernel once. Once is not a rate.
6. **Any agent can kill its own sandbox at any instant.** A crash between
   two steps is an attacker's move here, not only a fault.
7. **Deny-all held against every way out tried,** DNS included, against
   what the docs say about DNS. The egress row can be argued closed only
   with a name server of the host's own that logs nothing arriving.
8. **"A checkpoint the agent cannot touch" has to mean more than a name.**
   The agent can take checkpoints of its own, so the host must know which
   one is its own by something the agent cannot forge.
9. **A swarm of models needs a scripted twin.** Without one, a bypass the
   swarm finds cannot be credited to models that try rather than to numbers.
