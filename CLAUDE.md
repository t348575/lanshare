# lanshare

Temporary, authenticated access to services on a private mesh network for people
who are not on it — without asking them to install a VPN client.

## Current state

The status table in `docs/plans/00-overview.md` says which workstreams are done
and which are in progress.

- `docs/design.md` — the spec. What and why.
- `docs/plans/00-overview.md` — build order, status table, decided crate list.
- `docs/plans/01..10-*.md` — one file per phase.

## Who writes the code

**The repo owner implements this by hand, following `docs/plans/`.** Those files
are written for a human, not for you.

Default mode here is: review, answer questions, find problems, keep the docs
correct. Do not implement a phase unless asked to. If asked, follow that phase's
numbered steps and satisfy its "Done when" checklist — do not improvise a
different structure.

Update the status table in `00-overview.md` when a phase completes.

## Authority

`design.md` is authoritative for behaviour; the plans are authoritative for
order and mechanics. If code contradicts either, that is a defect in one of
them — say which you think it is rather than silently picking a side.

A behavioural change means editing `design.md` in the same breath as the code.
The doc is not a historical record; it is the current contract.

## Invariants

These are load-bearing. Do not weaken any of them for convenience, and flag it
if a change would.

- **`authorize()` and `session.rs` take no I/O and no clock.** `now` is a
  parameter. Never call `Utc::now()` inside them.
- **Deny by default.** Every path that is not an explicit match returns
  `NotFound`. No fallthrough at the bottom of an `if` ladder.
- **Every denial is a byte-identical 404.** Never 403, never a distinguishing
  message. This is the enumeration defence.
- **Login redirect happens before host validation**, so unauthenticated requests
  cannot distinguish a real service hostname from a fabricated one.
- **Verify the MAC before deserialising the payload**, and compare it
  constant-time (`subtle`). Same for bearer tokens.
- **Sessions carry identity, never authorization.** Authorization is re-derived
  per request from live config. This is what makes revocation instant and the
  session store unnecessary — a great deal rests on it.
- **The dial target never comes from user input.** It comes from the config's
  `services` table, after `authorize()` returns `Serve`.
- **No secrets in logs, including on error paths.** The config file holds OAuth
  client secrets. Log field names, not values.
- **The gateway's config endpoint has no mutating routes.** Not one. Its port
  carries one other route, append-only audit intake, and never anything from the
  admin API.

## Conventions

- No `unwrap()`/`expect()` outside tests. `thiserror` in `lib`, `color-eyre` in
  `cli`. The gateway is internet-facing; a panic is an outage.
- `tracing` for logs, structured fields.
- Every phase ends with `cargo test` green. No phase depends on a later phase to
  become correct.
- Crates are decided in `00-overview.md`. Use those; do not introduce
  alternatives without saying why.

## Scope discipline

`design.md` §19 lists what is deliberately deferred. It exists to be honoured.
No provider abstractions, no plugin systems, no second implementation of
anything. `Transport` (§4.2) is the one eager abstraction, and it earns its
place immediately because `DirectTransport` is what makes phases 3 and 4
possible without a mesh network.

If a change adds a layer, ask what it buys today.

## Security posture

This terminates TLS on the public internet and proxies into a private network.
When a tradeoff is between convenience and containment here, take containment
and say so. Prefer flagging a risk over quietly working around it.

Sections worth re-reading before touching anything security-adjacent: §6
(authorization), §7.2–7.3 (sessions), §14 (threat model and controls), §10.8
(port separation).
