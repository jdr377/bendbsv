# Native wallet UI alpha — master prompt for bsv-c8yt.4.3

You are the integration lead for **bsv-c8yt.4.3**. Build the development alpha of the BendBSV desktop wallet in **C with GTK 4**. Use the ten lanes below to divide the work. This document is the shared acceptance brief. Give each worker the common rules, the frozen interface, and its assigned lane. Own the final integration and acceptance run.

Deliver a native GTK application on Windows and Linux. On Linux it launches the existing Linux C wallet directly. On Windows a native Windows executable launches the existing Linux C wallet through a configured WSL2 distribution. Both platform builds must be exercised. A Windows port of the wallet runtime and a public installer are follow-up work.

## Launch the agents from the wallet-kit

Use `E:/bendbsv-wallet` as the project for the lead and a wallet-kit worktree for each implementation agent. The lead reads this brief from `E:/bendbsv/planning/NATIVE-WALLET-UI-ALPHA.md`. Beads are tracked in `E:/bendbsv`, so from a wallet-kit worktree use `bd -C E:/bendbsv show <lane-bead>`. Coordinate bead writes through the lead.

Lead prompt to paste into the wallet-kit session:

> Lead bsv-c8yt.4.3. Read E:/bendbsv/planning/NATIVE-WALLET-UI-ALPHA.md and follow the Integration lead lane. Freeze the operator contract and post the file ownership map. Give each worker a wallet-kit worktree, its child bead ID and lane, and the common acceptance brief. Own the final cross-platform integration run.

Worker prompt to reuse for each lane:

> Take <lane-bead> in this wallet-kit worktree. Read E:/bendbsv/planning/NATIVE-WALLET-UI-ALPHA.md and run bd -C E:/bendbsv show <lane-bead>. Implement your assigned lane using the lead's file ownership map and operator contract. Return your commit, executed checks with results, and any remaining limitation.

## Git boundary and review handoff

- The clean wallet-kit base for every lane is `99434ab0cd2e4aed1858e415c8bc599009b6e6e3`. Start the integration branch `codex/native-wallet-ui-alpha` at that commit. Base early worker worktrees on that pin. Later workers may build on a specific, recorded integration commit after the contract lands.
- Start each worktree clean. Each worker uses its own branch and makes small, reviewable commits with the lane bead ID in the message. Check the staged files before committing. Keep generated binaries, private profiles, local logs, tool downloads, and unrelated changes out of commits.
- The lead reviews each incoming diff, confirms it touches the assigned paths, and lands its commits on the integration branch while preserving the lane boundaries. Re-run the combined gates at the integration tip. Leave promotion to `main` for the user's review.
- Hand off the exact integration tip, the clean base, the commit(s) for each bead, the gate results, and any unresolved checks. Inspect build or dependency changes, child process launches, file access, approval routing, and all newly added network calls in the full-range diff.

From the integrated wallet-kit worktree, run:

```powershell
$alphaBase = '99434ab0cd2e4aed1858e415c8bc599009b6e6e3'
git status --short
git log --reverse --oneline "$alphaBase..HEAD"
git diff --check "$alphaBase..HEAD"
git diff --stat "$alphaBase..HEAD"
git diff "$alphaBase..HEAD"
```

## What agents must not do

- **Do not change Bend or its exports.** Leave `.bend` files, laws, proofs, generated C/JS bindings, shared protocol fixtures, and the verifier alone. Do not add a second Bitcoin implementation in GTK, host glue, or test helpers. Use the existing Bend-backed runtime for selection, fees, transaction building, signing, SPV, and wallet state transitions.
- **Do not move custody into the GUI.** Do not read or write `identity.key`, wallet snapshots, or header archive files from the GUI. Do not pass private keys or seeds through child argv, operator messages, widgets, settings, logs, clipboard, diagnostics, screenshots, or fixtures. Keep credentials and raw wallet payloads out of diagnostics. Native profile setup owns key generation and storage.
- **Do not expose operator authority to websites.** Do not add approval endpoints to loopback HTTP, bridge the operator pipes into the public BRC-100 route, or turn an origin supplied by a webpage into a trusted operator identity. Do not match origins by prefix or strip scheme or port before a decision. Display untrusted strings as text.
- **Do not sign or grant by default.** Opening a profile, refreshing, reconnecting, and retrying after a lost response must never approve, sign, or publish a new action. Do not accept a guessed or previously displayed ticket, substitute another draft, auto-retry a mutation, or enable a stale confirmation button. Keep retries of already committed transactions in the existing outbox.
- **Do not build a fragile launcher.** Do not invoke a shell with merged command strings, parse human-readable terminal output as the GUI protocol, kill an existing wallet to resolve a collision, or launch a second writer on the same profile. Do not silently pick another WSL distro, wallet, or network after startup failure.
- **Do not block or fabricate.** Do not perform blocking I/O on GTK's main thread or retain unbounded history pages, logs, or child output. Do not use floating point for satoshis, fill missing amounts with zero, or present an outbox acknowledgement as a block confirmation. Do not expose an inert button as a completed feature.
- **Do not test with live funds or a real profile.** Use fresh temporary profiles, fixture transactions, and a controlled broadcaster for development and acceptance. Do not connect tests to the user's wallet, browser profile, or configured mainnet broadcaster. Leave `scripts/verify.ps1` for the user.
- **Do not bypass a failing gate.** Do not weaken assertions, mute unexpected failures, disable warnings globally, or claim that a mock, screenshot, or WSLg run passes native Windows integration. Report the exact check that failed and the remaining limitation.
- **Do not edit another lane or the shared branch.** Keep changes in the assigned wallet-kit worktree. Do not reformat unrelated files, change shared interfaces without the lead, reset another agent's work, force-push, or close the parent bead from a worker lane.

## Read before editing

- Read [BendBSV contributor rules](../AGENTS.md) and [the wallet architecture](./WALLET-ARCHITECTURE.md). Read the wallet-kit's own contributor instructions if present.
- Run `bd show bsv-c8yt.4.3` in the BendBSV checkout. The bead covers exact dApp origin grants and revocation, decisions on the exact native review, and inspection of delivery state. This brief adds the development dashboard, profile setup, and a direct send flow.
- In the wallet-kit checkout, start with `native-c/README.md`, `native-c/CMakeLists.txt`, `wallet_endpoint.c`, `wallet_actions.c`, `wallet_state.c`, `wallet_chain.c`, `wallet_outbox.c`, and `test/test_native_wallet_client.mjs`. The terminal commands are the observable baseline. The WalletClient integration uses the pinned `ts-stack` client.
- Put UI implementation under `native-c/ui/` in the wallet-kit, with a separate CMake project and GTK dependency. Keep any required host glue in `native-c/`. Keep Bend sources, proofs, shared C/JS exports, wire conformance fixtures, and existing wallet state formats untouched. Preserve the existing native CLI and BRC-5/BRC-100 behavior.
- Use an installed Bend release prefix for native integration. Run the focused native and WalletClient gates below. Leave `scripts/verify.ps1` for the user.

## The alpha a developer should be able to use

| Surface | Required behavior |
| --- | --- |
| Overview | Show confirmed and pending balance in integer sats from the active wallet, the profile and network, and the last successful update. Show spendable balance only when the native wallet supplies it. Distinguish a real zero from unavailable data. Label pending funds explicitly. |
| Refresh | Fetch a fresh wallet snapshot and request an existing native reconciliation pass when configured. Show activity, when data was last obtained, and any refresh error while retaining the last good data for the same profile. A button press coalesces with an active refresh. Show header tip and sync state when available. |
| Transaction history | Show paged wallet-local activity with status, known time, full TXID on demand, and known amounts or fees. Give the list a stable order, with filters for status and TXID, and an inline detail panel. Show reconciliation and reorg updates on the next snapshot. Label gaps, unknown fields, and any retained-history limits. A status row may exist before it has a TXID. |
| Connections | Show live connection requests and saved grants. Display the exact scheme, host, and port supplied by the wallet. Support approve, deny, and revoke through the wallet's existing authorization path. Show the exact origin in confirmation. Include the full origin in details and copy even when the row has limited width. |
| Reviews | Make pending native reviews visible from the main window. Show the origin or local source, action type, outputs and amounts, exact fee and change when supplied, and the delivery effect. Cover import, draft, signing, and held-batch publication if the wallet emits those reviews. Render every output or batch item for inspection. Approve and reject bind to the exact live native ticket. Surface expiry, revocation, and stale review results. |
| Outbox | Show held, queued, submitted or unproven, retrying, and confirmed or conflicted states as supplied by the wallet, with attempt count, next retry, and last error when available. Keep publication acknowledgement and canonical confirmation distinct. The existing outbox owns retry and ordering. |
| Profile setup | Create an isolated developer profile through native `init` and open an existing compatible native profile. Show which wallet and network are active. Confirm before creating a profile and report an existing profile or runtime collision without overwriting either. Expose a receive address or script only if the native runtime can supply it. Seed import/export and recovery UX are outside this alpha. |
| Send | Provide a direct local P2PKH send flow with destination and integer sats. Obtain fees, change, and the exact draft from the existing native transaction path. Present a separate review, then surface the native signing and outbox result. Use the available canonical address-to-script path. If there is no such native path, support explicitly labeled P2PKH locking-script input for the initial dev flow and record the address-entry gap on the bead. |
| Debug and logs | Show runtime, wallet and bridge versions where available, backend connection, configured capabilities, native header tip, and last refresh or reconciliation. Show a bounded log view with filter, pause, clear display, copy, and explicit export of redacted diagnostics. Keep wallet secrets, request bodies, raw transactions, and local credentials out of the log and export. |

The history is for the local wallet's retained activity. Project existing state and observations in the C host. Where a field is unavailable, render an explicit empty value such as **Unknown**, and record the projection gap. Support fixture mode and live runtime mode from the same UI components. Label fixture mode persistently.

## Layout and interaction

- Use one main window. Place connection status, profile, and **Refresh** at the top. Put balance and pending review counts directly below. Make activity the main panel, with nearby access to connections, reviews, and outbox. Give logs and diagnostics one click from the main window. Use dialogs for confirmations that need an explicit decision.
- Start at 1280×800 and support down to 720×540 logical pixels. At wide widths show list and detail side by side. At narrow widths stack them with scrolling. Primary actions must stay reachable at both sizes and at 150% scaling. Wrap exact review data and long origins where needed. A full TXID, script, or origin should be copyable from its detail view.
- Use flat surfaces, thin separators, GTK's default UI font, and dense readable rows. Use a monospace font for TXIDs and logs. Give status labels text as well as color. Keep keyboard focus visible, use a predictable tab order, supply accessible names, and make cancellation the safe initial action for a signing or grant confirmation.

| Color | Use |
| --- | --- |
| `#1c1515` | Window background and base surface |
| `#700c0c` | Primary action and selected highlight with light text |
| `#5a0303` | Pressed or secondary accent surface with light text |
| `#727070` | Higher-emphasis borders and separators |
| `#615f5f` | Muted separators and panel outlines |
| `#f2eded` and `#c9bfbf` | Primary and secondary text |

## Freeze the native operator interface first

The existing `wallet_endpoint` is the authority for keys, wallet state, approved origins, native reviews, and delivery. The GUI presents state and sends explicit operator decisions. Its only access is through a proposed versioned **operator mode** on the managed wallet process. The public loopback BRC-5 endpoint remains the dApp interface. Operator operations must be unreachable over it.

1. Start the wallet using structured argv and inherited stdin/stdout pipes. Use GIO async subprocess and stream APIs. On Windows, pass the configured distribution and absolute Linux executable to `wsl.exe -d <distro> --exec <executable> ...` without a shell. Test the launch with the actual Windows build and WSL2. Require explicit profile and executable configuration. The operator channel trusts the local OS account and configured executable. Handle an unavailable distro, missing worker, already-open profile, and port collision as actionable startup failures.
2. Publish a short protocol document, a typed C client header, and deterministic exchange fixtures before feature integration. Use bounded newline-delimited UTF-8 JSON on the pipes with an explicit protocol version and request IDs. Reserve stdout for protocol messages and redact stderr before display. Document maximum frame length, collection sizes, deadlines, EOF, error codes, and restart semantics. Reject oversized, partial, malformed, and unsupported-version messages cleanly. Encode satoshi amounts as decimal strings on the wire and check conversion to integer values. Use upstream JSON tooling and GTK text APIs for untrusted text.
3. Cover capability handshake, snapshot, history pagination, refresh, pending origins and reviews, grant/revoke/deny, approve/reject, local send draft/review, delivery inspection, and shutdown. Agree on required fields, stable IDs, and errors before agents wire widgets. Tie snapshots to the live runtime instance and reject older responses after profile switch or reconnect. Until the interface is frozen, use the agreed fixtures to build view code.
4. Preserve backend authorization checks. An operator decision includes the exact origin or ticket supplied by the live wallet. The wallet rechecks the review, grant, and existing state transition at the point of action. Duplicate, expired, revoked, or superseded decisions must leave wallet state consistent. If approval succeeds but the response is lost, fetch native state before offering further action. Automatically retry reads only.
5. Route direct send through the existing native draft, reservation, Bend evaluation, signing, and outbox operations. Give GUI actions a dedicated local operator path. Never synthesize a dApp origin, simulate clicking through the terminal, create a second transaction builder, write a wallet snapshot, or read key files from the GUI.
6. Start one wallet process per selected profile and show any ownership conflict. Confirm shutdown behavior while an approval is pending, a send is being committed, or outbox work is queued. Clean up the managed child and GIO resources on exit. Keep the GUI paint and input loop independent of disk scans, child reads, and network requests.

Use the endpoint's existing transaction review fixture and wallet acceptance semantics where applicable. Host projection and fixture additions can live in the wallet-kit. Any dependency that requires new Bend behavior belongs in a separately scoped bead.

## Ten lanes with one integration owner

The integration lead owns the interface document, shared headers, root build registration, CI definition, and merge order. Workers use separate branches and working directories. Give each worker an explicit file scope. Avoid simultaneous ownership of headers, the client adapter, fixtures, and the application shell. Require each worker to return a small commit, actual test commands and results, and any unresolved limitation.

| Agent | Bead | Owns | Acceptance before handoff |
| --- | --- | --- | --- |
| 1. Integration lead | `bsv-c8yt.4.3.1` | Interface freeze, CMake/CI registration, composition, bead updates, final verification | Publishes the ownership map and fixture handshake. Builds both targets and runs the final matrix. |
| 2. Native operator bridge | `bsv-c8yt.4.3.2` | Operator parser, native projection, and narrow C runtime glue | Real endpoint can perform every implemented operator action while servicing an awaiting dApp. Existing terminal behavior still works. No admin methods appear on loopback. |
| 3. Process client | `bsv-c8yt.4.3.3` | GTK/GIO transport and Linux/Windows launch, lifecycle, cancellation | Works with the fake child and the real native child. Handles deadline, truncation, disconnect, stderr flood, and profile switch without freezing or orphaning processes. |
| 4. Shell and theme | `bsv-c8yt.4.3.4` | Layout, styles, view registration, accessibility | Review indicators stay visible, focus order works, and controls fit at the required sizes and scaling. Supplies screenshots for both sizes. |
| 5. Overview and refresh | `bsv-c8yt.4.3.5` | Balance, freshness, tip health, refresh state | Shows confirmed/pending/zero/unavailable correctly. Duplicate clicks coalesce, and stale or failed responses preserve the correct profile's view. |
| 6. Activity | `bsv-c8yt.4.3.6` | History model, page/filter state, detail panel | Exact TXIDs are copyable. Large fixtures page correctly and stale rows update after a modeled reorg. Missing fields remain visibly unknown. |
| 7. dApp controls | `bsv-c8yt.4.3.7` | Connections, origin grants, review details, outbox | Similar origins are distinguishable. Wrong, revoked, expired, and duplicate tickets cannot become an approval. Review and delivery each show the native result. |
| 8. Profile and send | `bsv-c8yt.4.3.8` | Setup, open, local-send entry and shared review handoff | Create and reopen an isolated profile. Draft, reject and release reservations, then approve a fixture-funded payment and observe durable queue/delivery state. |
| 9. Diagnostics | `bsv-c8yt.4.3.9` | Debug panel, bounded log UI, support export | Simulated secrets and control characters are handled without disclosure or markup injection. Retention and export sizes are bounded. |
| 10. Verification | `bsv-c8yt.4.3.10` | Shared scripted fixture runner, host end-to-end scenarios, lint and sanitizer setup | Provides repeatable pass/fail reports, covers both launch paths, and documents setup for each target. |

Sequence the work in three passes. First, agents 1–3 and 10 prove a handshake and one native read across both launch paths. Agents 4–9 can work against the agreed fixture contract in parallel. Then land the view slices and connect the read paths. Lastly, wire the mutation path, use real WalletClient requests, and run the cross-platform and negative cases. Keep one owner for each shared file and record changes to the frozen interface before rebasing dependent work.

## Verification and release gate

**Builds.** Deliver `linux-dev` and `windows-dev` CMake configure/build/test presets in the UI project. Use GTK 4, GIO, and a declared JSON dependency. Use the native UCRT64 toolchain on Windows. Document a clean Linux install and the tested distro, compiler, GTK version, and WSL prerequisites. The lead chooses the minimum GTK version after both build spikes and keeps API usage within that version. Document how the Windows UI finds GTK DLLs and how each platform activates the development profile. [GTK Windows setup](https://www.gtk.org/docs/installations/windows/) · [GIO subprocess API](https://docs.gtk.org/gio/class.Subprocess.html)

Run these from `native-c/ui/`. Both OS rows are required to close the bead.

| Target | Required build and fixture execution |
| --- | --- |
| Linux | `cmake --preset linux-dev`, `cmake --build --preset linux-dev`, `ctest --preset linux-dev --output-on-failure` |
| Windows | `cmake --preset windows-dev`, `cmake --build --preset windows-dev`, `ctest --preset windows-dev --output-on-failure` |

**Lint and memory.** Deliver a single documented lint entry point. Check clang-format, compiler warnings as errors, and clang-tidy with `clang-analyzer-*` enabled for new C code. Use `-Wall -Wextra -Wpedantic -Werror -Wformat=2` with the supported GCC/Clang toolchains. Run Linux AddressSanitizer and UndefinedBehaviorSanitizer on the app and protocol fixtures and document the command. Run GUI fixture smoke with GLib warnings fatal. Keep suppressions narrow, justified, and outside third-party sources. `git diff --check` must pass.

**Product and integration checks.** Use isolated temporary profiles, deterministic headers and funding fixtures, and a controllable broadcaster. Use the existing native WalletClient test as the regression baseline. Extend it or add a companion test that drives the operator interface while the real WalletClient drives dApp requests. Execute it with the C wallet on both target configurations. Use automatic assertions for protocol/state and record visible GTK checks per target.

| Scenario | Required evidence |
| --- | --- |
| Startup and fault handling | Missing backend, wrong bridge version, malformed or over-limit message, stalled refresh, disconnect, restart, simultaneous profile launch, and close while work is pending. Verify the UI remains interactive and recovers without an implicit mutation. |
| Wallet data | Confirmed vs pending, true zero vs unavailable, old snapshots after reconnect, 1,000 activity rows, and native reconciliation across a reorg. Check bounded paging and log retention. |
| Exact dApp approval | The real WalletClient sees rejection before grant, authentication after the exact grant, and denial after revoke. Test distinct origins that differ only by scheme or port. Verify desktop decline, wrong or stale review identity, and approval of the exact outputs and fee. |
| Send and delivery | Use fixture funding to draft and reject one send, then draft and approve one. Verify no publication before approval, expected transaction bytes at the controlled broadcaster, distinct acknowledgement and confirmation, retry after failure, and retained outbox state after restart. |
| Main-window usability | Capture both 1280×800 and 720×540 screenshots. Check narrow layout, long strings, keyboard-only operation, and 150% scaling on each OS. Screenshots use fixture data. |
| Secret handling | Seed fixture logs with recognizable fake secrets and control characters. Assert the GTK model and exported support bundle exclude those values. Inspect the production path for child argv, stderr handling, clipboard/export allowlists, and profile directory boundaries. |

Keep the CI and development alpha off live funds. Successful fixtures, an OS build, and an OS integration run are separate evidence. Record OS gaps explicitly. The lead updates `bsv-c8yt.4.3` with the implementation commits, command results, screenshots, and remaining limitations. Close the bead only when each required check has passed or the user has explicitly accepted a scope change.
