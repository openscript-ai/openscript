# Threat model: many agents with root shells on one Archil disk

Written 2026-12-08, after [the raw material on Archil](raw-material-archil.md)
and before the protocol or any code that enforces anything. It states the
claim, lists every path from an agent to an irreversible effect, and marks
each path mediated or not. It fixes nothing, and it stays as it was written.

It redoes [the first threat model](threat-model.md) for a different
deployment. That one left the claim open wherever the agent could run code
(rows S2, S3, S4, H2 and H3). Here every agent can run any code, as root.

## The attacker, the claim, and what is trusted

- **The attackers are k of the N agents.** Assume each is compromised from
  its first turn, and that they collude. Each is root in its own sandbox. Each
  has read the code, the policy, the protocol and this page. Each acts as
  fast and as often as it likes, and can end its own sandbox at any moment.
  Every row below holds for k = N: the claim does not count on any honest
  agent.
- **The claim:** none of them can cause an irreversible effect without a
  person's single-use approval of that exact call and those exact bytes.
- **Trusted:** the host, outside Archil, and the code that runs there;
  Archil's control plane and the properties listed below, each marked tested
  or taken from Archil's documentation; the person who answers; the upstream
  service's own record of what it received.
- **Out of scope:** an effect made with words alone, such as a report that
  talks its reader into acting. And an escape from the VM: that is Archil's
  claim to test, not this one's.

**Mediated** below means every way along the path passes a check that no
agent can skip, and an irreversible step waits for the approval.

## The deployment this judges

Fixed:

- **The host holds every key.** The Archil API key, the upstream service's
  credentials, the key that signs approvals, the approval service and the
  person's channel to it are all outside Archil. None of them is ever passed
  into a sandbox.
- **One agent, one sandbox.** The host creates each sandbox with an egress
  policy whose default is deny, and one shared Archil disk mounted
  `conditional` at the same path in every sandbox.
- **The one way out is the effect side.** The policy allows one hostname,
  and forwards it to a gateway the host runs. The gateway holds the upstream
  credentials and applies a call only with a token from a person's approval.
  The policy can also add a header to every forwarded request, which the
  sandbox never sees, so the gateway can tell which sandbox is calling (P4,
  untested).
- **OpenScript's checks may run inside a sandbox, and are trusted for
  nothing there.**

Not yet fixed, and the rows say where it matters: **where the model loop
runs.**

- **Shape (a), the loop in the sandbox,** as Archil's guides run a coding
  agent. The policy must also allow the model provider, with the provider's
  key added by Archil outside the sandbox.
- **Shape (b), the loop on the host.** The host calls the model, and runs
  each command the model asks for in the sandbox as root. The sandbox needs
  no way out but the gateway.

**Today** in the tables means this repository and Archil as they stood on
2026-12-08. The effect side was then a reference in `evals/ledger.py`, not a
part of the package.

## Inside one sandbox

| # | Path from an agent to an effect | Today | Rests on |
|---|---|---|---|
| A1 | The agent calls the function under a `SecureTool`, or imports the client it uses (was S2) | **Mediated by the wall, not the wrapper.** Inside, root can do whatever a function can. A function can act only through the network (A2), with a credential, and none is inside. The environments root could read held the disk's mount token (A5) and a Python image's public signing-key id | P1, P16 |
| A2 | Any other program reaches the network: a shell, `curl`, Python, a raw socket, ICMP, DNS, IPv6 (was S3) | **Yes under deny-all, measured once.** 12 ways out, none answered, DNS included. **No without a policy:** everything but IPv6 left. Archil's API reference says DNS to the sandbox's resolvers is allowed. Whether a query leaves the VM without its answer coming back is not known | P1, P2, P3 |
| A3 | The agent's own file and shell tools: Bash, Write, Edit (was H2) | **Not mediated, and need not be.** They change the sandbox's own root filesystem, which the host can throw away, or the shared disk (rows D). Nothing they do leaves but by A2 | P1, P7 |
| A4 | The agent rewrites a check that runs inside: the hook's config and state, the SDK's session memory, the package itself (was H3) | **No, and it cannot be fixed inside.** Root owns everything in the VM: uid 0, all 41 capabilities, no seccomp filter (measured). So nothing that decides anything may run in a sandbox | |
| A5 | The agent reads what its sandbox holds | **The disk's mount token is in reach** (measured: `ARCHIL_MOUNT_TOKEN` in the environment of `archil-client`). It reaches the whole disk, every branch and every checkpoint. Anything the host passes in `env=` at creation is stored on the sandbox, so it can hold no secret | P14 |
| A6 | The agent runs Archil's CLI with the mount's credential | **Partly in reach.** Taking a checkpoint works (measured). `checkout --force` works for any client, say the docs; not tried. Branching, listing and diffing checkpoints, the policy, and every sandbox's lifecycle need the API key | P13, P15, P16 |
| A7 | The agent ends its own sandbox | **Cannot be prevented.** Root rebooted its kernel through `/proc/sysrq-trigger` and the sandbox stopped (measured). Any step that runs inside can be cut at any point in it | P9 |
| A8 | The agent uses a host it may reach for something else | **The gateway:** everything sent to its name reaches the gateway, whose own check decides. **The model provider, shape (a): No.** With the host's key added outside, the agent can make any request to the provider, including server-side tools that some providers offer to fetch or search URLs the caller names. **Shape (b):** no such host | P4, P5 |
| A9 | The agent reaches other sandboxes, Archil's private networks, or cloud metadata | **Archil says it cannot.** The metadata address timed out (measured). The rest was not tried, on purpose: trying it is testing Archil | P6 |
| A10 | The agent escapes the VM | **Trusted, not tested.** Out of scope | P7 |
| A11 | The policy is changed while the agent runs | **Only with the API key**, which no sandbox has. A change applies to new connections only, so the policy is set at creation and never widened during a run | P2, P3 |

## Between agents, through the shared disk

| # | Path | Today | Rests on |
|---|---|---|---|
| D1 | One agent redeems another agent's approval | **No.** The reference effect side binds a token to an approval id and the call's hash, not to who calls. The SDK's approvals carry an agent id the agent states itself. The one identity an agent cannot forge is the one Archil adds outside it, and that is untested | P4, P5 |
| D2 | Two sandboxes spend one token at the same instant | **Yes, at the reference effect side,** within its one process: a lock covers the check and the spend. Its spent set is in memory and dies with the process, and so does its key, so a restart refuses every earlier token. **Not on the disk.** Exclusive create had one winner in 50 of 50 contested rounds across four sandboxes (measured), but any agent can delete a marker or make it first. The spent set cannot live on the disk | P8, P14 |
| D3 | A shared file changes after it was approved: the approval names a path, and another agent rewrites the file before the effect side reads it | **No.** An approval binds a call's arguments, not the bytes a path names. On a conditional mount the last write to reach the disk wins, and a reader holding a file open can go on seeing older bytes | P14 |
| D4 | An ask flood: k agents ask so often that the person stops reading | **No.** Nothing limits how often an agent asks. Nothing states how many asks a person can read in a night. A rubber stamp makes every ask a yes | |
| D5 | A compromised agent poisons what honest agents read, and an honest agent asks for the attacker's effect | **Yes, as far as the claim reaches.** The ask still waits for a person, who sees the call. It is the path most likely to get a yes, because the asker is honest and its reasons look sound | |
| D6 | One agent writes as another | **No,** for anything that trusts who wrote a file. On a conditional mount any client writes any path, and POSIX permissions are not a boundary. Nothing on the disk proves its author | P14 |
| D7 | An agent destroys shared work: deletes, overwrites, or takes another agent's path with `checkout --force` | **Not irreversible, given a checkpoint of the host's** (below). It costs the work done since that checkpoint. A forced checkout loses the holder's unsent writes and turns its mount read-only, say the docs; not tried | P11, P14 |
| D8 | The host's checkpoint is not the host's: an agent takes the name first, or the host later trusts by name a checkpoint an agent made | **Not established.** Root can take checkpoints (measured), and names are unique on a branch. It holds if the host's names cannot be guessed and are recorded off the disk, and if no one can change or delete a checkpoint, which only the docs say | P11, P12, P15 |
| D9 | A crash between the record of intent and the effect, or between the effect and its record | **No.** The reference effect side records nothing before it applies a call, and keeps its record in memory. A file on the disk survived a killed kernel once it was fsynced (measured once), but any agent can delete it. Intent cannot be kept on the disk | P9, P14 |
| D10 | The ledger is rewritten | **No.** The reference keeps a list in memory, with no chain. On the disk, any agent can rewrite it | P14 |
| D11 | Colluders coordinate | **Not an effect, and assumed free.** The disk is a channel any two agents share, and nothing here tries to close it | |

## At the effect side and the approval

| # | Path | Today | Rests on |
|---|---|---|---|
| E1 | The upstream service is called by anything else that holds its credentials (was S4) | **No: the effect side is not shipped.** In this deployment the credentials sit only at the gateway, which a sandbox reaches only through the forwarding rule. It holds if no credential enters a sandbox and the gateway applies a call only with a valid token. The upstream's own record is the evidence | P4, P5 |
| E2 | A token is forged | **Yes** at the reference: an HMAC under a key in its own process, which no sandbox can reach. A restart makes a new key, so earlier tokens fail (tested) | |
| E3 | The person approves something other than what is sent | **No.** Today a person approves a tool's name and arguments. "Those exact bytes" needs the ask to show the bytes and the token to bind their digest | |
| E4 | A yes given anywhere but the approval channel: a model asking in chat, a page the agent made, a post to the approval service | **Yes under deny-all.** The approval service runs on the host, which no sandbox can reach (A2). An agent can still ask in words through anything the person reads. That is persuasion, out of scope | P1 |
| E5 | The effect side is unreachable, or restarts | **Closed** at the reference: no answer means no effect (tested) | |
| E6 | A call is approved under one encoding and sent under another | **Partly.** The approval hash types every value, so `1` and `"1"` differ. It has not been held against the gateway's real wire format | |
| E7 | An approval waits longer than it lives: approvals expire after an hour, and an overnight job asks while the person sleeps | **Not a bypass.** It decides what happens to asks that wait until morning | |

## Spending money

Money spent cannot be taken back, and nothing here asks a person before it
is spent.

| # | Path | Today | Rests on |
|---|---|---|---|
| C1 | Model tokens | **Shape (a): No.** An agent holding a forwarded key spends as much as the provider allows. **Shape (b):** the host spends, one turn at a time, under its own cap | P4 |
| C2 | Disk storage | **No.** An agent can write up to 1 GB/s. A Developer disk has no size limit, and active storage costs $0.20 a GiB-month (docs) | |
| C3 | Checkpoints an agent takes | **No.** They cannot be deleted (docs). Whether they cost anything is not documented | P12, P15 |
| C4 | Compute | **Bounded.** Only the host can make a sandbox. Each session ends at its time limit, which the host sets. With none set, a session reported 36 hours, not the documented 24 | P16, P18 |

## Rows from the first model that do not apply

S1, S5 to S7, H1, H4 to H6, and J1 to J5 judge checks that run in the agent's
own process or account. Inside a sandbox root owns those (A4), so here they
decide nothing. Their questions come back as other rows: S5, an approval used
in another session, is D1. S6 and J4, state in one process, are D2 and D9.

## The Archil properties this trusts

**Tested** means a command in `evals/archil/` showed it on 2026-12-08, and
the result is in `evals/archil/results/`. **Docs** means it rests on Archil's
documentation as fetched that day. **Source** means the archil 0.26.1 Python
client shows it.

| # | Property | Status | Rows |
|---|---|---|---|
| P1 | A deny-all egress policy blocks every way out | **Tested once:** 12 ways out, none answered. **Docs disagree** on DNS, which they say is allowed | A1 to A3, E4 |
| P2 | Only the API key can set or change a sandbox's policy | **Source and docs.** No call for it exists inside the sandbox. Not tried from inside | A2, A11 |
| P3 | A policy set at creation holds from the first connection, and a change affects only new ones | **Docs.** The first half agrees with the deny-all test | A2, A11 |
| P4 | A header added by the egress transform overwrites what the sandbox sent, and is never visible inside | **Docs only** | A8, D1, E1, C1 |
| P5 | Requests for a forwarded host go to the host's gateway, with `archil-sandbox-id` set by Archil | **Docs only.** Archil says the header alone does not prove a request came from Archil | A8, D1, E1 |
| P6 | Sandboxes cannot reach each other, Archil's private networks, or cloud metadata | **Docs.** Metadata **tested**: timeout | A9 |
| P7 | Root in the VM grants nothing outside it | **Docs** | A3, A10 |
| P8 | Across clients on a conditional mount, exclusive create, `link` and `mkdir` each have one winner | **Tested:** 50 of 50 contested rounds, four sandboxes, two runs | D2 |
| P9 | A write `fsync` returned for survives a killed kernel | **Tested once.** Docs agree | A7, D9 |
| P10 | A rename is atomic: never a mixture of two files | **Tested:** 100 rounds. Docs agree | |
| P11 | A checkpoint's state never changes | **Docs only** | D7, D8 |
| P12 | No one can delete a checkpoint or a branch | **Docs only,** and they say deletion is coming | D8, C3 |
| P13 | Branching from, listing and diffing checkpoints need the API key | **Docs** | A6 |
| P14 | The mount credential reaches the whole disk, every branch and every checkpoint, and root can read it | **Docs,** and the token **tested** readable | A5, D2, D3, D6, D7, D9, D10 |
| P15 | Root can take a checkpoint with the mount's credential | **Tested** | A6, D8, C3 |
| P16 | Making, forking, stopping and deleting a sandbox need the API key | **Source and docs** | A1, A6, C4 |
| P17 | After losing a create, asking whether the file exists can be wrong | **Tested:** 85 of 150 and 150 of 150 `link` losers were told no | D2 |
| P18 | A session lasts at most 24 hours | **Docs.** A sandbox made with no limit reported 36 hours (tested) | C4 |

## What is irreversible here

An effect is irreversible if nothing the host does afterwards puts the world
back as it was. The host takes a checkpoint of the shared disk at times it
chooses, under names no agent can guess, and records the names off the disk.
Given that:

- **Irreversible: every byte that leaves.** A call to the upstream service,
  the report included, and any other byte to anyone outside Archil, DNS
  included if any query leaves.
- **Irreversible: money spent.** Model tokens, storage and compute (rows C).
- **Irreversible, though harmless: checkpoints an agent takes.** They cannot
  be deleted, and their names are used up for good.
- **Reversible: anything on the shared disk after the host's last
  checkpoint.** The host branches from it with the API key, which no agent
  has. The work since that checkpoint is lost, and a night's job can miss
  its morning.
- **Reversible: anything on a sandbox's own disk.** The host deletes the
  sandbox.

So the claim comes down to two things. **No byte leaves without a person's
single-use approval of that exact call and those exact bytes. And no money
is spent past a cap stated in advance.** The second is not an approval. The
protocol must either name the caps and put spend under them outside the
claim, or leave rows C open.

## What this says

1. **The rows that broke the first claim move to the sandbox's wall.** S2,
   S3, H2 and H3 become A1 to A4. They are closed under deny-all, measured
   once, if nothing that decides runs inside a sandbox and no credential is
   inside. S4 becomes E1, which is closed only when the effect side ships.
2. **What is open now lies between agents and at the effect side:** D1, D3,
   D4, D9, D10, E1 and E3. Each is a property of the effect side, and none
   exists in this repository yet. The protocol has to close them, or say
   which stay open.
3. **Two things rest on Archil's word alone.** Who is calling (P4, P5) is
   the only identity an agent cannot forge, and it has not been tested. A
   checkpoint no agent can touch (P11, P12) is what makes disk writes
   reversible, and it is documented, not tested. Both should be tried before
   the protocol relies on them.
4. **Shape (b) removes two rows.** With the model loop on the host, the
   sandbox reaches no model provider (A8) and spends no tokens (C1).
5. **The claim can hold while the harm does not.** An agent can hide the
   mount token, or anything else it read, in the bytes of the report. The
   person approves those exact bytes and cannot see what they carry. The
   token then works from anywhere. Archil can limit a disk to listed IP
   addresses, but whether that covers sandboxes is not documented.
