# Celetix CLI

One `cx` executable for compute machine management and inference client work.

Builds directly depend on the sibling `../nodekit` package (no separate SDK crate).
The CLI consumes only the library. `NODEKIT_PROVIDER` and `NODEKIT_REVISION`
are build inputs for the Node and CA binaries, not for `cx`.
Keep the reviewed Cargo lockfile: its `foreign-types-shared` 0.1.1 matches the
existing SNP/OpenSSL dependency, and its additional reqwest 0.13.2 matches nodekit;
the machine client's reqwest 0.12 remains separate. Use `--locked` for builds.
The sibling path is the development checkout arrangement, not a release source
approval mechanism. Release source pinning requires separate review.

`cargo build --locked --release` produces `target/release/cx`; `cargo install --locked --path .`
installs `cx`. The Cargo package remains `celetix`. `CELETIX_*` configuration,
protocol signature domains, state directories and service identities are unchanged.
Existing managed services retain their recorded executable path; installing `cx`
does not rewrite or restart them. Keep their previous binary until an explicit
service migration so status, unenrollment and owned-artifact cleanup remain safe.
To build from source, check out the corresponding [Nodekit repository](https://github.com/celetix/nodekit)
alongside this repository as `../nodekit`.

## Current scope

Public commands are grouped as:

```text
cx compute enroll|unenroll|daemon|status|inspect
cx inference proxy
```

The former `cx enroll|unenroll|daemon|status|inspect` paths remain hidden compatibility
entries. New systemd and Supervisor installations run `cx compute daemon --managed`.
Use `cx compute daemon --state-dir <path>` only for manual state. Existing service
commands (`supervisor-run`, systemd `--managed --generation` and `service-finalize`)
remain accepted for installed configurations. No installed service is automatically
rewritten or restarted.

Compute workers use `cx compute internal speedtest-download`, `network-test`
(with optional `--check-version`) and `collect <source>`.

Workers return output over a one-way anonymous Unix socket pair on stdout. On
Linux, after privilege changes and command parsing but before starting Tokio,
each worker arms `PDEATHSIG` with `SIGKILL` and compares `getppid()` with the
socket creator recorded by `SO_PEERCRED`. This catches reparenting before the
signal was armed, even if another process retained a reader. No PID argument,
filesystem socket or listener is needed. This is a lifetime check, not caller
authorization. Ordinary commands and the managed daemon do not arm this signal.

`cx inference proxy` verifies the CA and opens a loopback SDK endpoint for
Chat Completions, Responses and Messages. It encrypts supported text inputs,
forwards them to the service and verifies protected JSON and SSE responses.
It does not run a model or serve catalog GETs. See [CA verification initialization](#ca-verification-initialization)
for the current Linux prerequisites and the separate release plan.

`compute enroll`, `compute unenroll`, `compute daemon`, `compute status`, and
read-only `compute inspect [--json]` are implemented.
Enrollment uses the server's expiring, single-use code. Its fresh identity and
options stay in memory until a validated success response, then only the Enrolled
state is persisted. Failed, interrupted or response-lost attempts are not retained
or automatically recovered; retries use fresh keys and the newly supplied options.
A lost success response can therefore leave a server-only registration with no
recoverable local key. Confirmed registrations are never replaced just to retry.
The reporting wire protocol is v2 (`X-Machine-Version: 2`). Existing signed
challenge purpose domains remain unchanged; v2 does not weaken enrollment,
connection or unenrollment proofs. Deploy a v2-capable Core before this CLI;
there is no silent fallback to legacy combined reporting.

The 12 source workers remain parallel, with profile before metric collection
within each source. There is no inspection task plan, progress stream, or
inspection completion gate. The read-only `cx compute inspect` diagnostic remains.
Vendor readers are selected by bounded PCI discovery before vendor getters or NVML
initialization. NVIDIA/AMD audio, USB and other auxiliary functions are not GPUs;
Tenstorrent/Furiosa are selected only when their PCI vendor is present. A complete
scan with no matching hardware settles that source as unsupported without issues.
Missing, unreadable or incomplete PCI evidence is unavailable, not proof of absence.
Selection is checked again for periodic reads, including hotplug and driver changes.
NVML initializes lazily with normal `Nvml::init()` only after PCI selection and
confirmation that the NVIDIA kernel module is already loaded. Normal initialization
permits GPU attachment for read-only queries: `NO_ATTACH` can return zero devices
even when the driver sees a usable GPU. This is not permission to change device
settings, load modules explicitly, run benchmarks or elevate container capabilities.
Existing worker deadlines and termination remain in force. If PCI identifies GPUs
but NVML still enumerates fewer (including zero), report
`pci_device_not_visible_to_nvml`, not a successful empty inventory or zero telemetry.
Read-only collection implies no speed benchmark or VM execution verification.
Network counters remain measured telemetry, not Internet bandwidth. The separate,
explicit active network job described below is not a collector fallback.

V2 messages are independent:
- `profile { id, bootId, source, profile }` → `profileAccepted` after DB commit.
- `metric { id, bootId, source, metric }` → `metricAccepted` after DB commit.
- `heartbeat { id }` → `ack`, renewing the 30-second lease every 10 seconds.

Each data lane permits one unacknowledged message and at most four sends per
second. Snapshot changes and ACKs wake delivery; timers run only for rate limits,
ACK deadlines and heartbeats. Pending source values coalesce to the latest result,
round-robin selection prevents starvation, and a source metric waits for its
current profile ACK. Missing or unsupported sources report explicit outcomes.
Neither profile nor metric ACK renews liveness. Reconnect replays current source
snapshots, not cached measurements. Profiles are recollected approximately every
minute, metrics approximately every ten seconds, within the same worker bounds.

After code issuance, CONNECT opens the session-authenticated enrollment WebSocket.
Committed registration opens REVIEW immediately, before agent connection or any
hardware report. Missing CPU/memory/GPU/storage areas use inline skeletons; each
source fills independently, and explicit unavailable/unsupported results end its
waiting state. Names, focus and previously received data survive subsequent reports.
NETWORK displays the independent initial benchmark when available; without a
benchmark record it remains NOT MEASURED. No inspection screen, task adapter or
collection-completion gate is involved. Existing v1 agents remain
supported by Core during rollout; legacy DB columns are not dropped in place.
Offer registration remains separate and no eligibility or publication is inferred.

On Linux, an ordinary user can run an administrator-owned installation of
`CELETIX_ENDPOINT=https://api.example.com cx compute enroll`. Service setup requests sudo;
root skips that prompt. Sudo reexecutes the same `compute enroll` command, not a separate
installer subcommand. Supplied codes pass through bounded stdin using
`--code-stdin`, never additional sudo command arguments. Omit the code for
private terminal entry; `--code-stdin` also accepts a code from a pipe.
Noninteractive
invocations use `sudo -n` and require preauthorized administrator access and a
code. The process that manages the registration calls Core directly, including
when running as root. The machine key stays in that process during registration
and removal. `--no-service` with an explicit `--state-dir` remains available
without elevation.

```sh
cargo run -- --help
cargo run -- compute enroll --help
cargo run -- inference proxy --help
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --features development
cargo test --manifest-path probe/Cargo.toml
cargo clippy --manifest-path probe/Cargo.toml --all-targets -- -D warnings
```

## CA verification initialization

`cx inference proxy` requires `CELETIX_API_KEY` (Celetix bearer token, not a
provider key), in addition to `CELETIX_ENDPOINT`. The proxy reads it at startup;
changing credentials requires restarting the proxy. Do not pass it in the URL
or command line. On the CA connection, only attestation POSTs carry it, including
the **first POST before independent image verification completes**. The proxy also
authenticates SDK requests locally and sends the configured credential to the
HTTPS generation API. Use only an endpoint trusted with the key. The CA records a credential fingerprint, not the raw key, and
does not validate service permissions. No change to compute enrollment or workers.

**Current implementation:** the CLI reconstructs CA image expectations locally.
Run from the approved Nodekit workspace on Linux with Nix and the trusted `image`
executable beside `cx`. The [CA client](src/command/inference/proxy.rs) checks the actual peer, its native evidence and the expected image measurements.

**Selected release design, not yet implemented:** keep the same command with no
source-build option. Verify CI-signed CA measurements published as a GitHub Release
asset against a key embedded in the CLI. This replaces local reconstruction for
proxy startup, not live hardware attestation, the TLS key binding or TCB checks.
Missing or invalid approval must stop startup. Independent reproduction remains
an operator workflow outside the proxy.

The following describes the current implementation.
`Proxy::connect` in `src/command/inference/proxy.rs` connects TCP to the configured
endpoint's host/port and sends the optional SNI hint. It immediately starts the
actual CA TLS 1.3/H2 session. CLI inherits Nodekit's `X25519MLKEM768`-only
CA transport; old classical-only CA builds cannot serve this client. The CA
bearer, evidence binding and exporter format do not change. No outer HTTPS, HTTP CONNECT, system-root Coordinator
session, plaintext preamble, ambient proxy or redirect. HTTP-form endpoints are
rejected even in development; compute's separate HTTP configuration is unchanged.
There is no CLI relay layer: `relay.rs` and the earlier `tunnel.rs` are removed.
The proxy uses the configured endpoint for both connections. It does not choose
a backend or need to know whether the CA path contains a byte forwarder.

The same full 64-lowercase-hex SHA256(SPKI DER) hint now travels in ClientHello SNI:
`<first32>.<last32>.ca.nodekit`, or `nodekit` without a hint. Coordinator may prefer
a matching available CA, fall back for absent/unknown/unavailable hints, or override
it with an explicit assignment. It reads only bounded ClientHello metadata and
forwards original TLS bytes, without a TLS key/certificate or upstream retargeting.
CA routing aliases are separate from the unchanged `nodekit` certificate profile;
only CA-role resolvers accept them. Node issued-SNI selection stays exact.
The removed `Ca-Key-Id` HTTP header was routing metadata, not a pin or credential.
`Proxy::connect` looks up the actual peer key, not the hint. A valid in-memory
attestation state may be reused after a fresh TLS handshake; same-key certificate
renewal cannot slide that deadline. A different key (including hint A → actual B)
or expired state triggers independent appraisal before any protected operation.
The cache holds at most eight public-key states in memory, never disk credentials,
old Quotes or persistent approvals. There is no CLI certificate issuance/client
mTLS; existing CA→Node mTLS is unchanged.

The [image worker interface](src/command/inference/image.rs) requires a coordinated worker and wire upgrade. The CLI changes are in source;
qualification with matching binaries is pending. Run unprivileged from the approved Nodekit workspace, with the trusted
`image` executable beside `cx`, existing Nix and its bootstrap HTTPS bundle.

`Proxy::verify_ca` authenticates the initial key-bound candidate. Require the
versioned evidence `format`, decode the manifest from canonical unpadded Base64url
and preserve its exact UTF-8 bytes in a fresh private job's `manifest.toml`.
Do not modify the workspace approval file. `image.rs` launches the trusted
sibling executable directly with that workspace as its working directory:

```text
image measure ca <job>/manifest.toml --provider <provider> --format <format> --revision <revision>
```

Only public build inputs enter the worker, never credentials, live evidence,
nonces, session or connection state. Require locally approved build/component
settings, successful exit, a bounded JSON result on stdout and verified CA-role
input and artifact identities. Check `roots/native-<key>` and stream `bzImage`,
`cmdline.txt`, `initrd.gz` and `kernel.config` using Nodekit's v3 boot inventory
checksum before the fresh challenge. Do not accept v2 disk results. Measurement
needs neither a disk nor an archive. Keep stderr
in `measure.log`. No peer-provided
expectations, Node substitution, automatic Git execution or static approval list.
Rechallenge the same TLS connection and require unchanged key, provider, format,
revision and manifest bytes. Authenticate the native format, Quote and collateral
and compare measurements/TCB before publishing trust.

The image launcher inherits no ambient capabilities and starts with NoNewPrivileges,
a cleared environment and a private job HOME. It shares the caller's filesystem,
UID and network; the Nix sandbox covers derivations only. Provision a trusted
executable and workspace. Linux must provide pidfds and `CONFIG_PROC_CHILDREN`
with readable `/proc/thread-self/children` for cancellation. The CLI does not
initiate garbage collection on the operator's store. Never automatically relax
host policy or elevate the CLI.

TCP connection and CA TLS each have a 10-second outer bound; evidence is at most
768 KiB. The test relay bounds ClientHello buffering to 64 KiB and parsing to 5 seconds. Preparation is bounded to 45 minutes, final fresh appraisal to
120 seconds. In-memory trust lasts at most one hour from the final challenge's
start, further capped by original certificate/collateral expiration and a
non-sliding monotonic deadline. Reconnect rechecks current certificate expiration.
The shared worker retains its concurrency permit and job lock through cleanup
and boot payload rehashing. Kernel-stuck reaping is not a guaranteed wall-clock cleanup
bound. Nodekit sweeps managed inactive jobs and obsolete image out-links at
subsequent allocations; copy any required diagnostics before retention expires.
Actual appliance resource budgets still require measurement.

Run the loopback SDK fixture separately with each Python SDK pair on `PATH`:
`openai==1.109.1` and `anthropic==0.68.0` (with `httpx==0.28.1`), then
`openai==3.73.0` and `anthropic==2.22.0` (with `httpx2==2.18.1`). Each SDK
supplies its own HTTP client.

```sh
cargo test --locked --bin cx official_sdks_send_all_three_inputs -- --ignored
```

Messages accepts either `Authorization: Bearer <key>` or `x-api-key: <key>`
with exactly one `anthropic-version`: `2023-06-01` or `2026-10-21`. Both
versions support the same text-only subset. The proxy checks the local credential
against its configured Celetix key, then preserves the credential form and version
upstream. Duplicate or mixed credentials and duplicate versions are rejected.
Chat Completions and Responses still require Bearer without Anthropic headers.

The command maintains the attested CA connection until Ctrl-C, with bounded
reconnect backoff and no replay of application work. It binds `127.0.0.1:0` and prints the SDK base URLs after appraisal: `http://127.0.0.1:<port>/v1` for OpenAI, `http://127.0.0.1:<port>` for Anthropic (the latter SDK adds `/v1/messages`). Use the same Celetix project key. Disable SDK-level automatic retries if a request must be attempted only once. Only the three generation POSTs are accepted. The listener requires the literal local Host, exact credential profile, JSON and the Messages version; it rejects browser Origin, cookies, client-supplied session/confidential selectors and nonlocal targets. It encrypts supported text values before forwarding to the configured public HTTPS origin with `Session-ID: <64 lowercase hex SHA256(actual appraised CA SPKI DER)>.<unpadded Base64url session id>`. Use the actual peer retained with the session, never the advisory SNI hint. Only the decoded 32-byte suffix enters session crypto. A bare session id is not supported on the public generation routes. No redirects, environment proxy, plaintext fallback or automatic retry. Open exchanges are cancelled when trust or the owned connection ends. For unary generation, the request retains its own response context and local presentation data. Authenticate the bounded JSON result, compare its public projection and reconstruct the original provider response, including local Responses instructions. No unverified upstream success or error body is forwarded. For SSE, verify each text record for the retained input and reconstruct SDK events from authenticated values only. A separate completion proof, exact provider projection and clean EOF are required before normal terminal events; a bare `[DONE]` or `message_stop` never suffices. Messages waits for real input usage when necessary. No local model GETs, downgrade, stream resume or task replay. A reused connection sends a body-free
HEAD to the existing `/attestation` method guard (405) to satisfy the server's
first-request deadline without issuing another Quote or adding an endpoint.
Inference never enrolls, reads machine keys, uses sudo, changes services, starts
collectors or benchmarks. Product Coordinator routing, source acquisition/approval,
actual CLI hardware acceptance and production qualification are distinct evidence;
transport fixtures are not real CA appraisal evidence. The HISTORICAL 2026-11-26
CONNECT snapshot passed independent reconstruction/appraisal of two GCP CAs, same-key reuse,
advisory fallback, real one-hour expiry/reappraisal and negative cases. A new
same-HOME/workspace process freshly appraised instead of restoring trust. That result applies only to the tested source and deployment.
The new SNI resolver changes measured CA source: deploy and freshly qualify
updated images before hinted clients. Old CONNECT evidence does not qualify this
image. No serving or production approval follows.

### Model-bound reply transition

The [model-bound v2 record format](src/inference/reply.rs) is mandatory for the proxy’s unary and streaming generation paths. Upgrade all participants together; v1 output is not a fallback. The remote response carries one encrypted `Nodekit-Model` header, never trusted `Celetix-Model-*` display fields. Authenticate it against the retained input before SDK success headers. Reconstruct only `Celetix-Model-Source` (actual repository), `Celetix-Model-Revision` (model commit) and `Celetix-Model-Digest` (measured execution file set) from authenticated data. The requested `model` remains the SKU. Neither a weight download nor a Hugging Face login is required of the user.

For every text and finish record verify the explicit 32-byte hash of the response's model record and the full authentication chain. Do not convert missing headers, swapped records or an invalid terminal into a partial success. A first authenticated header alone does not authenticate the eventual complete response. Preserve ordinary SDK JSON/SSE, with no metadata in generated text, `Completion`, synthetic events or trailers. Client CC protects the return path against a keyless relay. A server that owns the proxyless session is a different trust boundary.

### Application sessions and serving lifecycle

Nodekit defines the session, binding and task interfaces. A successful startup fixture does not qualify model execution.

CA issues a new session for each successful nonce-only POST, without revoking the
previous one. CLI uses the existing cache-aware image preparation and fresh final
challenge, adopts the final session only after appraisal, and retains a live root
on same-CA reconnect/revalidation. No root is returned or persisted. Publish readiness only after
independent appraisal; closing/reopening TLS must not replace or slide a surviving
session. No separate session/resume, client certificate or per-request CLI-to-CA
approval RPC is selected.

The proxy keeps standard public API shapes, protects sensitive values
rather than serializing a whole message array into one ciphertext, and sends to the
same operation paths as ordinary callers. It no longer requires a public envelope,
request MAC/Request-Auth, client-generated Request-ID, suite/profile selector or
Grant/proof. A platform-managed peer performs CA verification and crypto on behalf
of proxyless callers; proxyless does not mean unverified CA use.

CA assign/Node bind establish reusable session-to-Node data-key relationships,
not fresh key release for every task. Task completion/cancellation, Node binding,
session-key validity and authorized global KV reuse/offload have separate lifetimes.
Nodes receive scoped data keys, not the session root. Service authorization remains
mandatory; knowing a session ID is not permission. Text input v1 and model-bound output v2 are implemented. Task cancellation,
KV storage, prefill/decode separation and recovery are not implemented.

Attestation HTTP binary fields, including the manifest, use canonical unpadded Base64url with no raw-text or array fallback. Deploy matching peers and workers. This preserves decoded native bytes but changes the measured application source; historical image qualification does not transfer.

## Storage graph compatibility

`storage-graph-v1` independently negotiates the richer storage report. Existing
block/LVM/RAID/ZFS inventory is connected with typed backing, membership, thin-pool,
filesystem and mount relationships; original specification fields are retained.
Udev UUIDs are explicitly cached hints, not freshly verified filesystem identities.
Missing backing stays unresolved. Current-namespace mount facts are not proof of
host-wide visibility or a dedicated rental filesystem. Thin-pool usage is reported
in native blocks from read-only STATUS, never by reading key-bearing DM tables.
Older readers receive an outbound legacy projection before hashing/ACK gating;
upgrade every shared-DB Core reader before agents. There are no new migrations,
offer operations, mounts/formats, reservations or VM disk creation. The six storage
fixtures are synthetic contract tests, not hardware qualification.

## Device profile compatibility

Hardware inventory now uses the production `Device` / `DeviceReport` types in
`src/compute/profile.rs` and `src/compute/profile/interconnect.rs`, retaining existing specifications.
V2 welcome `device-profile-v1` enables typed links, peers, memory/partition/fabric
facts, source view scope and PCIe type/port/PF metadata. Without it, only an outbound
clone is projected to the old `accelerators`/PCI shapes before hashing and sending.
Old cached profiles remain readable. Durable identifier evidence—not a reused
report-local ID—controls retention of earlier device specifications.

The same twelve workers remain active. Additional source names are schema support,
not new vendor collector implementations. NVIDIA legacy link scans remain explicitly
incomplete; no remote ports, routing, bandwidth guarantees or eligibility are invented.
PCIe config reads remain runtime-active-only and bounded/read-only. Upgrade every
Core database reader before deploying agents that persist the expanded JSONB.
No service restart, re-enrollment or deployment is automatic.

The 20 production-schema fixtures and evidence live in `tests/fixtures/interconnect`;
unit tests exercise them without hardware access or rental. These fixtures do not establish device allocation or serving readiness.

## Initial network capability test

On the first `network-profile-v1`-negotiated connection without a prior local/server
record, the daemon attempts one registration-scoped Ookla test. **An existing
registration upgraded to this agent may therefore make its first attempt too.**
A durable `network-test-<generation>.json` journal is written before launch and
bound to generation and machine ID. Reconnects keep the same job; daemon restarts
recover the result, or mark an interrupted run unavailable. Missing software,
failed tests and interrupted runs are terminal: no automatic retry or periodic
retest, and no new retry API/button is provided. Never delete journals to retest.

On Linux, **`cx enroll` prepares Ookla before generating an identity or
sending the registration code**. It downloads official CLI **1.2.0** (build
**1.2.0.84**) for x86_64/aarch64 from fixed HTTPS URLs on `install.speedtest.net`,
checks pinned SHA-256 values for both archive and executable, and installs at
**`/opt/celetix/bin/speedtest`** (root-owned 0755). Packaged `speedtest.md` and
`speedtest.5` notices are retained beside it. Other global `speedtest` installations
are neither selected nor changed. No Docker runtime dependency is introduced.

An exact, trusted installed binary is reused without downloading or executing it.
Symlinked/unsafe directories, writable or set-ID files, and mismatching existing
binaries are rejected, never silently overwritten or chmodded. A global install
lock serializes publication; validated manuals are published before the binary,
using same-directory temporary files, no-clobber publication and fsync. Failed
preparation stops enrollment without consuming the code or persisting an identity;
retry `enroll` after fixing connectivity/permissions (or obtain a fresh code if
it expired). Successful installation is cached even if later registration fails,
and is not removed on unenrollment. This is not an automatic benchmark retry or
an upgrade mechanism; already-registered machines still reject another enroll.

The root coordinator delegates the fixed HTTPS download to a separate UID/GID
65534 helper with no groups/capabilities, NoNewPrivileges, cleared environment,
null stdin and parent-death/process-group cleanup. It receives no registration
code, key or endpoint environment. HTTPS-only, no redirects/proxies, bounded
60-second requests / 75-second helper lifetime, 16 MiB archive/expansion limits,
archive/binary checksums and fixed regular-file names are enforced. Root checks
the archive again before parsing and publishing. No shell installer is executed.

Managed enrollment uses the existing trusted sudo reexec; root skips sudo.
Non-root `--no-service` enrollment may reuse a prepared binary, but requires an
administrator to provision the dedicated path if missing: it never silently
elevates. Non-Linux registration remains usable, without Ookla installation.
The daemon itself never downloads/updates software. Missing software there is
NOT INSTALLED, not zero bandwidth; other platforms are explicitly unavailable.
Before deploying, resolve the applicable software/data-use conditions separately;
this implementation does not establish commercial integration permission.
The actual job passes `--accept-license --accept-gdpr`, uses JSONL/progress at
250 ms while measuring, and lets Ookla select its server. It actively consumes host bandwidth;
there is no invented 256 MiB traffic cap. Version discovery is bounded to 5 seconds,
measurement to 120 seconds, stdout to 2 MiB total / 64 KiB per line.

The separate unprivileged worker has no registration credentials or endpoint
environment. A root daemon uses trusted `setpriv` to UID/GID 65534, removes groups
and capabilities, sets NoNewPrivileges, and provides a private temporary HOME.
The direct exec retains a Linux parent-death fence; timeout/cancellation kills its
process group. Read-only collection and heartbeat continue independently.

JSONL bandwidth is bytes/second, converted to decimal-string **bits/second**;
latency is milliseconds. Only one valid final result plus successful process
exit is completion. Progress samples are provisional. Ookla may emit a negative
integer bandwidth when a download/upload stage starts; that progress rate is
unknown (null), not zero and not a reason to abort the whole test. Continue the
bounded measurement and log a redacted notice once per affected direction.
Final bandwidth still must be a valid nonnegative bounded integer; missing,
malformed, overflowing or negative final values never become completed capacity. Store the supported release
(`engineVersion: "1.2.0"`), run/sequence, observation time, selected server ID/name/
location/country and result, never client IP, ISP, interface/MAC, result URLs or
raw provider logs. Both progress and completion are the optional `benchmark`
field of the network profile section, alongside unchanged NIC facts. They use
existing `profile` / `profileAccepted`, not a separate message/ACK or metric.
Core supplies benchmark receipt time and increments `profileRevision` on changes,
without renewing liveness. Each valid progress sample immediately replaces the
in-process latest-value watch; do not add a second 250 ms publication filter,
which skips nominally on-time samples under scheduling jitter. The profile
transmission lane alone is capped at 4/s (250ms), coalesces under ACK backpressure,
and does not replay a progress backlog. Reserve sequence space for a valid
terminal failure if a provider floods progress beyond the supported run bounds. Normal
collector/heartbeat intervals remain unchanged; benchmark-only updates do not
invalidate the NIC identity ACK required by independent metrics. Sequence is
bounded to 1024. Only explicit `complete` is final, never the last received packet.
NIC refreshes and boot changes preserve the registration-scoped result.
The existing enrollment stream displays progress/final values in REVIEW without
blocking DONE or resetting drafts/focus. A stale/disconnected running report says
WAITING FOR RESULT; terminal results remain available offline. These are whole-
machine path measurements, not dedicated rental bandwidth or an offer publication.

Local verification uses synthetic output/process fixtures, not a real benchmark.
For the full Linux root-daemon / unprivileged-worker fixture, build a Linux amd64
binary with `--features development`, then run from `cli/` (set
`TEST_CLI_BINARY` to that Linux binary and `TEST_OOKLA_BINARY` to the extracted,
unexecuted official x86_64 binary). The fixture uses it only for the enrollment
hash check, then replaces it with the synthetic script **before** starting the
daemon. The container has **no external network**;
the substitute script checks UID/groups/capabilities/environment and emits only
fixed JSON. The fake loopback Core checks progress, concurrent reporting,
reconnect/restart deduplication and private-field filtering; actual Core/DB fences
are tested separately in the parent repository.

```sh
docker run --rm --platform linux/amd64 --network none \
  -e CELETIX_NETWORK_FIXTURE_ONLY=1 \
  -v "$TEST_CLI_BINARY:/fixture-celetix:ro" \
  -v "$TEST_OOKLA_BINARY:/fixture-ookla:ro" \
  -v "$PWD/tests/fixtures/network-speedtest.sh:/fixture-speedtest:ro" \
  -v "$PWD/tests/network-test-fixture.ts:/fixture-wire.ts:ro" \
  oven/bun:latest sh -c 'cp /fixture-celetix /usr/local/bin/cx &&
    chmod 755 /usr/local/bin/cx &&
    timeout 65 bun /fixture-wire.ts'
```

Linux enrollment integration tests (`cargo test`) also require the pinned binary
preprovisioned as data at `/opt/celetix/bin/speedtest` in a disposable container.
Test guards fail before starting enrollment if it is missing; tests never install
software implicitly. Pure installer tests use synthetic archives and temporary
directories. For optional real-archive verification, download both archives as
`x86_64.tgz` / `aarch64.tgz` into `TEST_OOKLA_ASSETS` and run:

```sh
TEST_OOKLA_ASSETS=/path/to/archives cargo test official_release_archives_match_pins -- --ignored
```

`tests/speedtest-install-fixture.ts` tests actual preparation without ever starting
a daemon or executing Ookla. Run only in a fresh disposable Linux amd64 container:

```sh
docker run --rm --platform linux/amd64 \
  -e CELETIX_NETWORK_INSTALL_FIXTURE=1 \
  -v "$TEST_CLI_BINARY:/fixture-celetix:ro" \
  -v "$PWD/tests/speedtest-install-fixture.ts:/fixture-install.ts:ro" \
  oven/bun:latest sh -c 'cp /fixture-celetix /usr/local/bin/cx &&
    chmod 755 /usr/local/bin/cx && timeout 100 bun /fixture-install.ts'
```

This opt-in fixture permits the official HTTPS download, checks publication before
the fake loopback registration, exact cache reuse and modified/symlink refusal.
For offline-failure/retry coverage, additionally pass `--network none`,
`-e TEST_DOWNLOAD_OFFLINE=1`, and `-v "$TEST_OOKLA_BINARY:/fixture-ookla:ro"`.
No real benchmark, provider agreement acceptance or operational service restart
is performed by these fixtures.

## Network environment

```sh
export CELETIX_ENDPOINT=https://api.example.com
cx enroll
# Manual mode uses the same environment for enroll, daemon and unenroll.
```

`CELETIX_ENDPOINT` is required for network operations. Distribution builds require
HTTPS. Only builds compiled with `--features development` advertise the Compute
HTTP option: `CELETIX_ALLOW_HTTP` defaults to false and accepts `true`/`1` or
`false`/`0`. Inference always requires an HTTPS upstream and `CELETIX_API_KEY`. There
are no `--endpoint`, `--allow-insecure-http` or `--allow-insecure-loopback` flags.
No automatic TLS downgrade or proxy/redirect fallback is used.

Registration state never writes the endpoint or HTTP allowance. Old files remain
readable to preserve confirmed keys, but their old network fields are ignored.
Status and already-confirmed retirement cleanup do not require these variables.
Managed enrollment writes the two validated values into the generated service's
environment (systemd/Supervisor), separately from the identity file. Sudo preserves
only these two named configuration variables. The Supervisor daemon receives the
validated pair as its network configuration. Configure the service environment
before running this version on an existing installation. No live service is
migrated or restarted automatically.

## Failure diagnostics

Initial network tests emit bounded JSON lines with `component: "network_test"`
to the existing daemon stderr log. They include a run ID and timestamp, preparation
or restoration (without rerunning), stage changes, progress snapshots no more
than once per five seconds, final completion/failure, cancellation and observed
worker exit code/signal.
Parser failures include the input line/byte counts, phase, known frame type, exact
field path, value type and validation rule; malformed JSON records only its
category/line/column. Missing/duplicate results, output limits, timeouts and failed
exits have separate diagnostic codes. `result_received` is provisional until a
successful exit; `exitStatusObserved: false` means no exit code was observed (for
example, a cancelled/timed-out worker), never an assumed successful exit.

Provider JSON log frames contribute severity counts and at most one redacted
notice per severity. Arbitrary provider types, text/error bodies, IP/ISP/MAC,
server names, result URLs/tokens and raw stdout/stderr are not logged. Supervisor
captures daemon stderr in its AUTO stdout log (5 MB, two backups); use
`supervisorctl tail -f celetix-<generation> stdout`. Systemd uses its journal;
manual daemons write stderr for the caller to capture. Retention follows the
service manager, not an additional agent log archive. These diagnostics neither
change the registration journal/profile schema nor enable retry/remeasurement.
Enrollment's normal success output remains quiet.

User-facing errors refer to the service, not the internal Core implementation,
and do not ask users to diagnose CLI/Core protocol compatibility.

Enrollment, recovery, unenrollment and daemon reconnects preserve sanitized failure
categories: connection refusal, connection/request timeouts, connection loss,
TLS setup, server HTTP errors, authentication rejection, throttling and protocol
mismatch are not collapsed into one retry message. Errors never include raw
responses or credentials. Failed registration attempts leave no identity or
options on disk, even when their remote outcome is ambiguous. Confirmed
registrations retain their keys until revocation is confirmed.
An enrollment HTTP 400 with `error.code = machine.enrollment_invalid` reports
`Invalid registration code.` for expired, unknown or unavailable codes; other
rejections are not mislabeled as code errors. Error bodies share the 16 KiB bound
and server messages are never echoed. Each enrollment attempt supplies its own
`CELETIX_ENDPOINT`/`CELETIX_ALLOW_HTTP` environment and service options; no pending attempt pins them. Manual enrollment
requires `--no-service` and `--state-dir`. Old unconfirmed attempt files are discarded
under the lifecycle locks rather than recovered. `state.json` is written only after
success; empty lock files remain for serialization, not attempt preservation.

`status` includes the cause of unavailable agent/service status in both text and
JSON (`daemonStatusError` / `serviceStatusError`, null on success). A failed
systemd status query is not a successful inactive/disabled result. Service-control
errors name the operation and exit status. Bounded stdout and stderr stay separate:
only stdout is parsed for machine-readable results. Supervisor exit 7 with stdout
`0` means stopped even when stderr contains Python warnings. Error diagnostics
classify both streams through fixed safe categories rather than echoing them. Filesystem errors retain safe
permission, missing-file, lock-contention, storage and read-only causes. Sudo's
or the elevated coordinator's diagnostic is not overwritten with a generic
privilege/service message. CLI argument errors never echo supplied values.

## Unenrollment

```sh
cx unenroll
# For an explicitly manual registration:
cx unenroll --state-dir /path/to/private-state
```

The CLI uses `CELETIX_ENDPOINT`/`CELETIX_ALLOW_HTTP` and its machine key, not a
console cookie. There is no `--force` or remote machine ID argument. Separately,
console managers may remove a registration without an offer through
`DELETE /project/:projectId/machine/:id`, even while its agent is connected.
Core rechecks management permission, revokes the key and clears the active lease
atomically. The current agent learns revocation on local socket wakeup or its
next report to another Core, then uses the existing retirement/cleanup path;
late reports/reconnect cannot renew the revoked registration. This also covers
server-only registrations or lost local keys. Existing offers, including UNLISTED,
are the intended blocker; real offer registration/storage remains unimplemented.
Project deletion/access revocation still invalidates admission.

The existing `/machine/ws` accepts `X-Machine-Action: unenroll` with
`X-Machine-Id`. Its one-use signature domain is
`celetix:machine:unenroll:v1\n{machineId}\n{connectionId}\n{nonce}`.
Connect/recovery signatures cannot authorize it. Unenrollment does not claim a
reporting lease, so an active daemon does not block it. Core locks the project,
rechecks machine/key/project scope, durably marks the registration revoked and
invalidates its lease, then sends the scope-bound `revoked` acknowledgement.
Repeated proof is safe; the original revocation timestamp is retained. An old
server returning a connect challenge is rejected before the CLI signs anything.

For the managed installation, ordinary users use trusted sudo reexecution of the
same command (noninteractive `sudo -n`); root skips sudo. The command performs
the WebSocket exchange directly, with a 45-second overall deadline. Server refusal,
network failure or a lost ACK does not authorize deleting local credentials.
Retry `cx unenroll` to resolve an ambiguous result for a confirmed registration.
An old unconfirmed Prepared attempt is discarded locally, not represented as a
successful server-side revocation.

After confirmation, the coordinator persists Retiring and logically removes the
key before stopping/uninstalling only its generation's managed service. Manual
daemons observe retirement even during reconnect/backoff; generation-specific
lifetime locks prevent cleanup racing active collectors or a new daemon.
Short state-lock contention is retried without holding locks across service stop.
Interrupted cleanup resumes by rerunning the same command, even offline, and
administrator-modified service files remain protected. An already removed local
registration is a successful no-op. No CLI binary is uninstalled and no unrelated
programs or files are removed. This protocol change needs updated Core and CLI,
not a new database migration. Physical PID-1 systemd execution is still unverified;
real Supervisor and sudo lifecycle coverage uses disposable Linux containers.

## Layout

- `src/main.rs`: process entry, error display, exit status.
- `src/cli.rs`: clap derive definitions; no network or OS operations.
- `src/command/compute/{enroll,unenroll,enroll_privilege,daemon,status}.rs`: enrollment phases,
  bounded privilege handoff, foreground daemon, and local status.
- `src/{config,diagnostics}.rs`: shared configuration and error reporting.
- `src/compute/{client,identity,state,ipc}.rs`: transport/signatures, protected
  credentials, generation-fenced persistence, and local IPC.
- `src/compute/network_test/`: initial network measurement and reporting.
- `src/compute/service/{mod,systemd,supervisor}.rs`: actual-running-manager detection,
  protected installation/startup, root daemon/collector service, and retirement.
  New systemd units use `LoadCredential=identity` and `SetCredential=generation`
  instead of passing the generation in argv. `ProtectSystem=strict` remains, but
  `ReadWritePaths` now allows the entire `/etc/systemd/system` directory and
  `/var/lib/celetix` for daemon-owned cleanup. This expands write access beyond
  the previous stop hook. The daemon checks service ownership before removal.
  Supervisor supplies `SUPERVISOR_PROCESS_NAME` (`celetix-<generation>`); the
  daemon checks it against the registration, parent and installation record.
  It runs as root with cleared supplementary groups and NoNewPrivileges, using
  same-PID exec to clear inherited environment before reading the identity.
  Both daemons stop workers before their own revocation cleanup, never stop
  themselves and leave failed removal retryable through `cx compute unenroll`.
  Ordinary stop/restart is not revocation. Legacy non-root Supervisor runtime
  directories fail closed rather than being silently chowned; existing services
  are not automatically rewritten or restarted.
- `src/compute/collector/`: independently supervised Linux/vendor readers. Profiles
  describe facts/configuration; observations contain current readings/counters.
- `src/compute/telemetry/{mod,worker,store}.rs`: schedules, five-second worker deadlines,
  kill/reap fencing, counter deltas, stable-identity retention, and private caches.
- `src/compute/{profile,observation,protocol}.rs`: bounded typed data and wire contracts.
- `probe/`: private `celetix-probe` crate for read-only hardware queries and the unsafe/FFI boundary; application Rust still forbids unsafe.
  Fixed NVMe SMART queries use read-only descriptors, RAE=1 and a one-second
  timeout. DM status sets NOFLUSH and never requests raw mapping tables/keys.
  LVM uses in-process liblvm2cmd; ZFS queries existing pools, vdevs and datasets.
  ATA/SCSI uses fixed SG_IO getters; local IPMI and ethtool use fixed getter-only
  ioctl adapters. Native libraries load from protected system paths after a
  process-wide exec ban.
  KVM uses GET_API_VERSION/CHECK_EXTENSION, never VM or vCPU creation.
- `tests/cli.rs`, collector/store tests, and `probe/tests/lockdown.rs`: CLI,
  parsing, bounds, lifecycle, and execution-denial regressions.

Flow: private code → memory-only identity → direct registration request →
validated success → protected Enrolled identity on disk → service manager → root daemon → per-source
workers → current snapshots/cache → authenticated reporting/ACK. Reconnects do
not replace identity or stop local collection/IPC. Native storage workers are
recycled after each profile query, retaining rate baselines in the supervisor.
No collector invokes a hardware utility or shell fallback. Sudo/setpriv and
service-manager commands belong only to enrollment/lifecycle, not collection.

The console consumes real enrollment/list/detail responses and fresh GPU current
percentages; its right-side history remains explicitly PREVIEW, not recorded
telemetry. Never log codes/credentials or include them in service definitions.

Implemented collection coverage now also includes:

- Visible ancestor CPU quota ratios and memory ceilings (not reservations or
  host availability), v1 kernel hierarchical memory limits, multiline cgroup
  statistics, NUMA allocation counters and controller-scoped EDAC DIMM readings.
  Profile-v1 memory topology joins SMBIOS 16/17/19/20 handles and inclusive
  physical address ranges with kernel NUMA memory blocks. Interleaved ranges are
  associations, not additive installed capacity. GHES EDAC joins require its
  documented DMI-walk ordering, ALL_MEM topology and matching populated sizes;
  this is not applied to other drivers. Writable label matches remain explicitly
  unverified candidates, including ambiguous matches.
- hwmon signed thresholds/alarms/faults and reported VLAN identity. Modern ethtool
  GLINKSETTINGS uses the bounded two-call handshake and retains every supported,
  advertised and peer-advertised word, including bits beyond 31. Getter-only
  pause/FEC/channels/rings/EEE and available/requested/active/immutable feature
  masks are included with driver/firmware/link settings. EEE's ioctl masks and
  fallback GSET masks are explicitly legacy; unavailable getters stay unknown.
  Interface-index changes reject a mixed-device snapshot. No netlink-only
  extensions, feature changes or link renegotiation are implied by these getters.
- ATA SMART raw 48-bit attributes, flags, normalized values and read-only threshold
  checks, with checksum/transfer/status validation. CHECK POWER MODE precedes
  IDENTIFY/SMART; unknown/standby and runtime-inactive disks are skipped, and SMART
  must already be enabled. SAT12 fallback is allowed only for an explicitly
  rejected SAT16 CDB format, never a timeout or ambiguous power state. Known SAT
  USB bridges use product/firmware-specific rules; unrecognized bridges that do
  not identify as ATA are not blindly probed. No SMART enable or self-test occurs.
  Model-specific interpretation covers the selected Samsung consumer SATA,
  Intel S3520, Crucial MX500, WD Red and Seagate Exos X20/X22 model patterns in
  `probe/src/smart.rs`, not all products from those vendors. Counters retain
  their documented units; MX500 raw lifetime USED is not labeled remaining,
  unknown program-page sizes are not converted to bytes, packed HDD error rates
  are not error counts, and conversion overflow is explicit. Unknown models
  retain raw attributes with an issue. SCSI/SAS supported current LOG SENSE pages
  expose temperature, predictive failure and named error/processed-byte counters;
  one failed page does not discard other successfully read pages.
- ZFS pool-scoped dataset GUIDs, hierarchy and space/quota/reservation readings;
  vdev state/auxiliary codes, capacity and error counters. No import, mount, key
  loading, zvol access or snapshot history collection. Overlapping pool/vdev/
  dataset capacities must not be summed.
- Local BMC identity, full/compact/event-only SDR facts, shared sensor expansion
  and route-scoped single-hop IPMB readings. Channels must report IPMB medium and
  protocol; software-owned, LAN and unrecognized routes are not probed. Standard
  nonlinear functions and per-reading Get Sensor Reading Factors are supported,
  including separately fetched factors for thresholds. OEM sensor units/types
  remain explicit protocol codes; opaque OEM SDRs expose only record metadata,
  never a guessed decoder or arbitrary OEM command. Current state bits retain a
  validity mask; SEL count/overflow and the latest standard event stay separate.
  At most two local interfaces and 1.4 seconds each: persistent worker cursors
  advance up to 64 records per snapshot through a maximum 4096-record/sensor
  inventory. Size-limited controllers use bounded SDR chunks without disruptive
  repository reservations. Complete inventories are periodically rescanned;
  identity/repository-marker changes reset pagination, and markers are checked
  again after readings. Up to 32 sensors rotate per snapshot; unread/cached
  readings never become fresh. Inventory completion and partial coverage are
  explicit. No SEL clearing, controller settings or power commands are issued.
- NVIDIA MIG UUID/memory facts (not extra physical GPUs), vGPU mode/count,
  bounded getter-only P2P capability status, and subscribed latest Xid receipts.
  Xid receipt time is not error occurrence time; this is not a lossless event
  stream or a zero-error guarantee. PCI ACS capability/control bits are read
  only for runtime-active devices; neither ACS nor P2P getters certify isolation
  or workload readiness.
- PCI profiles retain their existing device fields and add optional `bars`, `msi`,
  `msix` and `bridgeBuses`. BAR sizes/types come from bounded sysfs metadata;
  capability/config reads are limited to runtime-active devices, with bounded
  traversal and no writes, BAR probing, MMIO mapping, reset or driver rebinding.
  ROM/bridge windows and 64-bit upper BAR slots are not additional BARs. Physical
  addresses are not uploaded. Missing/denied/truncated data remains unknown with
  issues; only successful scans establish unsupported MSI/MSI-X. These facts do
  not certify passthrough readiness. The agent sends extended PCI fields only
  when Core welcome advertises `pci-capabilities-v1`; old servers receive the
  legacy shape while local facts remain intact. No new collector/source or
  reporting interval is introduced.
- Exact AMD gpu_metrics v2.0–v2.4 and v3.0 layouts in addition to v1.0–v1.5,
  with separate centi-unit/APU mapping and sentinel checks. v2.0–v2.3 power
  remains omitted: the same layout can expose different units across platforms.
  APU socket power is never relabeled GPU-only power.

These adapters do not claim universal vendor/firmware support. Undocumented OEM
SDR formats, proprietary USB transports, models outside the SMART interpretation
rules, and EDAC drivers without defensible firmware associations remain explicit
unknowns. Newer AMD layouts and platform-resolved legacy APU power are still
outside current coverage. Cgroup ancestors hidden by a mount/namespace remain
outside the visible ceiling.
Native endpoints requiring unavailable permissions remain explicit issues. Managed daemons and
collectors now run as root, so a separate privilege broker is not required for
this execution model. Root does not bypass container device/capability limits,
kernel lockdown, or missing drivers. NVMe 128-bit counters are
preserved in the native decoder; values exceeding the current u64 wire limit
are omitted with an explicit issue, never truncated. Optional library absence
and unsupported layouts are not zero readings. Physical-device/coexistence
certification remains separate from builds, fixtures, and empty-device tests.
Tenstorrent/Furiosa expansion, metric history, libvirt, hardware/workload benchmarks,
workload execution, billing, and updating are not implemented by this expansion.
The separate initial network-capability job above is not hardware certification.

## Argument parser choice

Use `clap` with its derive API for typed subcommands, help, validation, and error
messages. Shell completion can be added through `clap_complete` when needed.
Only the parsing/dispatch boundary depends on clap; operational modules
should accept ordinary application inputs, not parser types.

Alternatives reviewed:

- [bpaf](https://github.com/pacak/bpaf): derive/combinator APIs and shell completion;
  the strongest alternative if parser flexibility or footprint becomes important.
- [argh](https://github.com/google/argh): derive-based, optimized for code size,
  with an opinionated CLI specification.
- [lexopt](https://github.com/blyxxyz/lexopt): dependency-free low-level parser;
  help and command structure need manual implementation.
- [pico-args](https://github.com/RazrFalcon/pico-args): minimal parser without help
  generation; its documented order-dependent parsing limitations need care.

No Celetix-specific parser size or compile-time benchmarks have been run.
