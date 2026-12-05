# Fork patch inventory

This inventory covers the runewarp/h3 fork stack for [runewarp/runewarp #259](https://github.com/runewarp/runewarp/issues/259). [#369](https://github.com/runewarp/runewarp/issues/369) rebased the WebTransport layers from [#255](https://github.com/runewarp/runewarp/issues/255) (following [#253](https://github.com/runewarp/runewarp/issues/253) and [#254](https://github.com/runewarp/runewarp/issues/254)) onto the parser-hardening layers. [#374](https://github.com/runewarp/runewarp/issues/374) then re-cut the bundled WebTransport PRs #1, #3 and #4 into single-purpose layers with the same net tree. [#375](https://github.com/runewarp/runewarp/issues/375) then closed four residual parser gaps in four more layers. It changes only the fork. Tunnel authentication, the event GET gate, Visitor framing, handler capacity, placement and withdrawal remain consumer responsibilities. No Runewarp integration, upstream PR, crate publication or release is included.

## Layer ownership

Each branch's PR targets the branch above it. None is ever merged.

| Branch | Head | PR | Purpose |
| --- | --- | --- | --- |
| `master` | `84856726b074ce7711b8c2c610bfdecf22a22e55` | — | Unchanged `hyperium/h3` mirror. Includes upstream [#393](https://github.com/hyperium/h3/pull/393), [#394](https://github.com/hyperium/h3/pull/394), [#395](https://github.com/hyperium/h3/pull/395) and [#370](https://github.com/hyperium/h3/pull/370). Never merge fork layers here |
| `adopted/wt-session-id-test` | `9b5064431e0b07b691525cd24ed0e5012285cc8b` | #13 | Adopted: full CONNECT stream ID round-trip test |
| `adopted/wt-draft-negotiation` | `adb2b7bba705fa4f61742d712af948b46407fb3d` | #14 | Adopted: draft 02–16 negotiation and its end-to-end Quinn tests (2 commits) |
| `adopted/wt-session-close` | `d93b58fb76ea9328468807e1a3acc2e73693c75b` | #15 | Adopted: close/drain capsules and session lifecycle |
| `adopted/wt-close-wait-client-fin` | `585641c205a626758b23358f30d8dba35925e159` | #16 | Adopted: `closed()` waits for the peer's CONNECT FIN |
| `adopted/wt-close-immediate-fin` | `7aa7caa46b62699fb1dbb05ab77298122a5f214e` | #17 | Adopted: immediate FIN, no CONNECT grease |
| `runewarp/wt-session-id-fin-test` | `05f2915e1528001f86a05cff9a0f11ac5b90339b` | #18 | Local regression: session four and independent FINs after an ordinary request |
| `runewarp/wt-wake-credit-waiters` | `ac25afe56b85ef87a750dcb8ea2729ec3bd4264c` | #19 | Local fix: wake credit-blocked opens on session close |
| `runewarp/wt-release-cancelled-waiters` | `71cc2a903dbe15906083a12e689bf76d8a435ca9` | #20 | Local fix: release cancelled waiters' wakers |
| `runewarp/wt-bound-capsule-wakeups` | `71b9c6751cca47beda38237358184781d78fc657` | #21 | Review fix: capsule bytes wake only CONNECT readers |
| `runewarp/wt-reject-post-close-data` | `9d1cbae2da8916f56f6fc73d98690c80b828e376` | #22 | Review fix: reject CONNECT data after CLOSE |
| `adopted/frame-length-ceiling` | `4b9f761f556b89fd0cc5829979a2104e40230ef0` | #7 | hyperium/h3 #377 1/3 (#366's commit): declared-length ceiling for buffered frames, incremental unknown-frame skips |
| `adopted/header-default-limit` | `97f3d4e1fc3b96b958d71c88cdc16ac5deb82852` | #8 | #377 2/3: 64 KiB decoded default, non-panicking HeaderMap conversion, `http` floor 1.1 |
| `adopted/refused-frame-poisoning` | `cbcdfe9ff8ad84f11d4f2704e19f11e0977e0551` | #9 | #377 3/3: refused decoder latches, one 431 path, request ceiling built inside `create_resolver` |
| `adopted/control-frame-oversize-test` | `c81eb27f3241e4b50cc05c624f3b39560b1d039f` | #10 | Local regression: an oversized control frame closes the connection from its header |
| `adopted/qpack-amplification-tests` | `7766b70bc4fe6cfa7b2f403a464cd861e3955fbc` | #11 | hyperium/h3 #378 regression tests |
| `runewarp/server-initiated-streams` | `9d6d02635820e71cd07847924db1b6145f5a45dc` | #2 | Generic negotiated client bidi dispatch |
| `runewarp/h3-wt-client-settings` | `b3302b459f77458afbb1ef6bb0a3d706664ccdc1` | #23 | Core client prerequisites: advertised SETTINGS, session caps, CONNECT grease control |
| `runewarp/wt-client-sessions` | `1ff65ac0e19908b8cca7b2a620aba6283dd3b413` | #24 | Bounded client sessions and server stream validation |
| `runewarp/wt-client-connect-framing` | `e4e9d8871b0b08ad77b3fe9049708be0b10ea1a8` | #25 | Client review fix: ignore framing fields on successful CONNECT |
| `runewarp/wt-client-draft02-offers` | `0538c03cbb7bc5cdd5a9a31b41e54147b27bc512` | #26 | Client review fix: draft02 offers and legacy replies |
| `runewarp/h3-server-uni-headers` | `832d39854c6b3f876319c461b3b647dd6b6ef015` | #27 | Core Server prerequisites: buffered uni header parsing, Server extension controls |
| `runewarp/wt-detached-server` | `6c16fad9bbb85ab8bc41a77b9ba318778586ead5` | #28 | Detached Server admission, lifecycle and stream opening |
| `runewarp/wt-docs-and-example` | `c90131ea967bbc8edfbc6fede1290eb7a6fa03ac` | #29 | API guide, root README entry, rewritten example, client doc links |
| `runewarp/wt-evict-pending-streams` | `affa4a1ce83fbbf4427183e2b3c6674c5f02dcc3` | #30 | Server review fix: explicit pending-classifier eviction |
| `runewarp/wt-incomplete-request-errors` | `2aac90fad227ee69344094d148fd0b2595ebf7c4` | #31 | Server review fix: `H3_REQUEST_INCOMPLETE` before WT identification |
| `runewarp/wt-example-request-budget` | `d5324742cbf274642e49071402e9ba62c7394e76` | #32 | Example review fix: bounded request admission |
| `runewarp/h3-frame-unexpected-after-trailers` | `a5176869fcb3331d5943d1e8c14eb3311df30b89` | #33 | #375 Gap 1: oversized HEADERS after trailers closes with `H3_FRAME_UNEXPECTED` |
| `runewarp/h3-frame-len-u64` | `90c3e21620a81ab7b739f77b469a42399066438d` | #34 | #375 Gap 2: widen `PayloadLen` / `remaining_data` to `u64` and guard buffered frame lengths against 32-bit truncation |
| `runewarp/h3-stop-sending-decoded-431` | `c91039634a86eaffe21bdc27a60941cb6adf62a3` | #35 | #375 Gap 3: send `STOP_SENDING(H3_REQUEST_CANCELLED)` on decoded-size 431 refusal |
| `runewarp/wt-detached-ceiling-test` | `c1df4969838518930fc0f1fbb14e47f2d45ad38a` | #36 | #375 Gap 4: detached WebTransport Server regression with non-default `max_field_section_size` |
| `runewarp/parser-hardening-inventory` | Resolve this branch's head at pin time | #12 | This inventory and the readme's parser-hardening paragraph. Its head is the consumer pin target |

#7 now targets `runewarp/wt-reject-post-close-data`, and #2 targets #11 as before. The tables below cite these commits by their fork IDs; the zero-rewrite layers keep the IDs from #1 and #3.

### Phase 1 re-cut

[runewarp/runewarp#374](https://github.com/runewarp/runewarp/issues/374) split three bundled PRs without changing behaviour:

- #1 (`adopted/webtransport`, 11 commits) became #13–#22. No commit was rewritten; each branch points at an existing commit, and #14 keeps the draft-negotiation feature and its test commit together.
- #3 (`runewarp/webtransport-client`, 4 commits) became #23–#26. No commit was rewritten.
- #4 (`runewarp/webtransport`, 8 commits) became #27–#32. `832d398` and `6c16fad` are unchanged. `e0e0022`, `78637db`, `58530be` and `6cf4a98` were cherry-picked with their original author and date, minus their `PATCHES.md` edits, as `c90131e`, `affa4a1`, `2aac90f` and `d532474`; `6d317d1`'s readme correction is folded into `c90131e`. `5f7a796` touched only `PATCHES.md` and is absorbed here. All inventory edits now live only in this layer.
- `git diff runewarp-pin-fa4d4c3 runewarp/parser-hardening-inventory` touches only `PATCHES.md`, and `git diff 5f7a79635195100c14b3679327a6873cbe20e4e2 runewarp/wt-example-request-budget -- . ':(exclude)PATCHES.md'` is empty.

#1, #3 and #4 are superseded by these layers and close once the re-cut stack passes CI and review. Their branches stay on `origin` until then.

### Phase 2 residual parser gaps

[runewarp/runewarp#375](https://github.com/runewarp/runewarp/issues/375) closed the four residual gaps the parser-hardening review left, as #33–#36 on top of the Phase 1 re-cut stack. All commits are local, authored by David Cristofaro:

- Gap 1, #33 (`a517686`): #7's declared-length refusal made an oversized HEADERS after trailers surface as the per-message `HeaderTooBig`. `poll_recv_trailers` now maps that refusal to the `H3_FRAME_UNEXPECTED` connection error RFC 9114 section 4.1 requires.
- Gap 2, #34 (`2d58b8a`, `90c3e21`): `Frame::decode` and `FrameStream` no longer narrow lengths with `as usize`. `PayloadLen` and `remaining_data` are `u64`, `poll_data` clamps each chunk to `usize::MAX`, and a buffered frame longer than `usize` is refused as `TooLarge` with #7's ceiling capped at `usize::MAX`. The 32-bit overflow tests are `cfg(target_pointer_width = "32")` and run in CI's i686 job.
- Gap 3, #35 (`c910396`): a HEADERS frame under #7's buffer ceiling that decodes past `max_field_section_size` now stops sending with `H3_REQUEST_CANCELLED` beside its 431, matching #9's frame-too-large path instead of relying on the backend's drop.
- Gap 4, #36 (`c07ae21`, `c1df496`): test only. Over real Quinn, a detached WebTransport Server configured with a 2 MiB `max_field_section_size` accepts a request HEADERS frame larger than the 1 MiB default ceiling; with the default limit, the same frame gets 431 and `STOP_SENDING(H3_REQUEST_CANCELLED)`. This covers #9's `create_resolver` ceiling end to end.

Gaps 1–3 change code that #7–#11 adopted from [hyperium/h3 #377](https://github.com/hyperium/h3/pull/377) and #378, so all four stay fork-only until #377 settles upstream; a mirror update must reconcile them with whatever upstream lands.

### Pins and side branches

| Tag | Commit | Holds |
| --- | --- | --- |
| `runewarp-pin-df27106` | `df27106fb243baaf867d11441d11cf671ec9da7e` | Pre-restack `runewarp/webtransport` head, when the `runewarp/*` layers sat on `adopted/webtransport` `ea95c4b3eeed5e41b9ef39612a0091a69c0e37f2` |
| `runewarp-pin-fa4d4c3` | `fa4d4c3b200a2094944e17131b3a9e3043c4bba2` | Pre-re-cut head of this branch, the previous consumer pin target |

Side PRs, outside the layer table and not part of the pin target:

- #5 (`xenorune/quinn-send-stopped`, head `7b9ea7c1dc7e61ec20960344a112bfc9514bbd0e`, GitHub base `runewarp/webtransport`) exposes native Quinn send-completion observation. Its commits still descend from `runewarp-pin-df27106` (explaining the large diff against the diverged `runewarp/webtransport` base) and were not rebased. It raises `h3-quinn`'s `quinn` requirement to `0.11.9` and the `h3`/`h3-quinn` MSRV to `1.74.1`.
- #6 (`xenorune/h3-stream-get-ref`, head `a9163658068d046b76e1f703cc534403ddcaeec8`) exposes shared backend references through stream wrappers. It stacks on #5, so it also sits un-rebased on `runewarp-pin-df27106`.

Rebasing either onto this stack is separate work.

The separate client branch is a review split within the WebTransport layers, not a different carrier or pin target. All four original crate names and the lockfile are unchanged. The only manifest change is `h3`'s `http` requirement, raised from `1` to `1.1` for `HeaderMap::try_with_capacity` and `try_append`. There is no vendoring, namespace rewrite, disabled upstream suite, added unsafe code, browser CI or publishing workflow. Local patches below are authored by David Cristofaro with agent attribution supplied by the commit hook. None has been submitted upstream by this work.

## Adopted patches

### WebTransport

All six original commits are by trev `<me@trev.xyz>` in [spotdemo4/h3](https://github.com/spotdemo4/h3). Their original authorship and full source references are retained in commit messages. Fork commit IDs differ because the patches were adapted to the unchanged-manifest requirement and to upstream changes. These are fork adoptions, not fixes merged into `hyperium/h3` at the mirror base.

| Fork commit | Full source commit | Behavior and adoption choices |
| --- | --- | --- |
| `9b5064431e0b07b691525cd24ed0e5012285cc8b` | `spotdemo4/h3@fb114cfa21d79a668dcd99d4354302638dec1458` | Full CONNECT stream ID as the session ID. Upstream #394 now carries the fix, so this commit keeps only its extra round-trip test |
| `81aaa40b19ce39627ad2a8c4c3cd69da1644dbe9` | `spotdemo4/h3@9564e2eac819dcd72b7e578f38887425a8112776` | Advertise/negotiate draft groups 02, 07, 13 and 15, wait for peer SETTINGS, accept the later protocol token, expand SETTINGS storage and its header buffer |
| `adb2b7bba705fa4f61742d712af948b46407fb3d` | `spotdemo4/h3@96c4283ef733757db46ee7009a63a5965ee1d86d` | Client builder negotiation controls and Quinn tests; tests moved to `examples/tests`, using existing dependencies and full-test deadlines; browser CI and manifest changes omitted |
| `d93b58fb76ea9328468807e1a3acc2e73693c75b` | `spotdemo4/h3@2a7174a932cf091c4060fe6c73b0a0a86cbff79b` | Close/drain capsules, shared terminal state, stream guards, bounded close reasons, incremental unknown-capsule skipping; integration tests relocated to preserve manifests |
| `585641c205a626758b23358f30d8dba35925e159` | `spotdemo4/h3@b0ae8feb6431d4fe1906d7e9ee1ac344f54d5658` | Wait for the client's CONNECT end in `closed()`, with a caller-owned deadline; relocated regression test |
| `7aa7caa46b62699fb1dbb05ab77298122a5f214e` | `spotdemo4/h3@43d90ad60756ad6d2d5740d2482af6fdb3d35580` | Immediate FIN after CLOSE and no CONNECT grease; apply final behavior directly, omitting superseded delayed-FIN workaround `spotdemo4/h3@61646499204706437709876b5c3c18bbcd413a2c` and browser CI |

The adopted branch excludes unrelated stream-stopped/publishing branches and browser-interop CI. Its close implementation is extended by the local fixes below rather than treated as sufficient on its own.

### Parser hardening

Each commit keeps its original author and its source commit in a `cherry picked from` line, and records every adaptation in its message. Both upstream PRs are still open.

| Fork commit | Source and author | Behavior and adoption choices |
| --- | --- | --- |
| `7f3f0eacce51ddc5604451c952e879980c001211` | [hyperium/h3 #377](https://github.com/hyperium/h3/pull/377) `d1b6b8d950f17f1a078db7f945a0dd8df5d402ec`, also [#366](https://github.com/hyperium/h3/pull/366); disarray09 `<disarray09@tutamail.com>` | Refuse a buffered frame from its declared length over a 1 MiB ceiling, raised to an advertised larger `max_field_section_size`, before reading its payload; reserved HTTP/2 types fail from the type; unknown payloads are discarded as they arrive. Oversized request HEADERS is `HeaderTooBig`; on the control stream it is `H3_EXCESSIVE_LOAD`. #393's callers pass `u64::MAX` |
| `63a32cec5d8f537478c64c8c9e3b67d0d4bdfeee` | #377 `6702eb0a7bacfa9f8ebe9bce33827a70d1220627`; Jakob Povsic `<jakob.povsic@gmail.com>`, Claude Mythos 5.1 co-author | Default `max_field_section_size` 64 KiB; HeaderMap overflow becomes `HeaderError::TooManyFields` instead of a panic. Takes #378's `http` 1.1 floor; keeps #395's duplicate pseudo-header errors |
| `22ad1f4f4d8c852328d7b76e0c0d34b100d89a81` | #377 `e40e3f1ecb7db6a3678f815a7ee941a362700b73`; Jakob Povsic, Claude Mythos 5.1 co-author | Decoder latches after a refusal, so the declined payload is never parsed as frames; oversized request HEADERS takes the 431 path; `create_resolver` takes the raw bidi stream and builds `FrameStream::new_for_request` with the request ceiling, so the WebTransport accept paths share it |
| `7766b70bc4fe6cfa7b2f403a464cd861e3955fbc` | [hyperium/h3 #378](https://github.com/hyperium/h3/pull/378) `7ab9d00fb6d1b1a33aeccea59285de2932f90310`; Ryan McWhorter `<ryanmcwhorter@surgehq.ai>` | Three amplification/HeaderMap regression tests only. Production changes dropped as duplicates of #377; the `http` floor is in `63a32ce` |

## Original fork patches and review fixes

The functional starting point is [runewarp/runewarp #251](https://github.com/runewarp/runewarp/issues/251), commit `runewarp/runewarp@fb3b7c5b26ea96a61fb4d14b654750c23b0482d5`, authored by David Cristofaro with agent co-authorship in that repository. Its `scripts/prototype_webtransport/vendor.patch` and `src/prototype_webtransport` supply the carrier behavior. The fork ports the behavior into the real crate layout; its client/registry and detached Server APIs are original implementations. Each row is local-only at this branch, with no new upstream submission.

| Full fork commit | Layer | Reason and behavior |
| --- | --- | --- |
| `05f2915e1528001f86a05cff9a0f11ac5b90339b` | Adopted follow-up | Real Quinn regression for exact session four and independent FIN directions after an ordinary request |
| `ac25afe56b85ef87a750dcb8ea2729ec3bd4264c` | Adopted follow-up | Wake stream opens blocked on QUIC credit when the session terminates |
| `71cc2a903dbe15906083a12e689bf76d8a435ca9` | Adopted follow-up | Per-waiter registrations release cancelled tasks instead of retaining their wakers |
| `71b9c6751cca47beda38237358184781d78fc657` | Adopted review fix | Separate CONNECT readers from streams; per-waiter AtomicWaker updates are O(1); unknown capsules do not wake every idle stream |
| `9d1cbae2da8916f56f6fc73d98690c80b828e376` | Adopted review fix | Reject data following CLOSE in the same/later DATA frame and after local-first close, validating through peer FIN |
| `4b9f761f556b89fd0cc5829979a2104e40230ef0` | Hardening test fix | Adopted frame-stream tests poll once instead of awaiting without a deadline |
| `97f3d4e1fc3b96b958d71c88cdc16ac5deb82852` | Hardening test fix | Default-limit test matches the literal 64 KiB, not the constant it checks |
| `cbcdfe9ff8ad84f11d4f2704e19f11e0977e0551` | Hardening review fix | Restore `poll_recv_data`'s docs and trace span; the oversized HEADERS test asserts STOP_SENDING with `H3_REQUEST_CANCELLED` |
| `c81eb27f3241e4b50cc05c624f3b39560b1d039f` | Hardening regression | A control-stream SETTINGS header declaring twice the ceiling closes with `H3_EXCESSIVE_LOAD` without waiting for its payload |
| `90be073593ebe506475a22965205b8f572658ffa` | Generic dispatch | `Connection::server_initiated_streams` opt-in with bilateral SETTINGS predicate, bounded FIFO, reject newest, reset and stop on rejection/replacement/drop; ordinary H3 errors when not negotiated |
| `9d6d02635820e71cd07847924db1b6145f5a45dc` | Generic dispatch | Lifecycle/fairness tests, cancellation-safe receive, driver-loss cleanup and 32-item control/bidi budgets; no WT or Runewarp policy |
| `b3302b459f77458afbb1ef6bb0a3d706664ccdc1` | Client controls | Per-draft received SETTINGS caps, client max-session configuration, actual advertised SETTINGS snapshot, CONNECT grease control and focused core tests |
| `1ff65ac0e19908b8cca7b2a620aba6283dd3b413` | Client sessions | Owning driver and retained ordinary sender, negotiation and CONNECT validation, pending reservations, exact-ID registry, bounded independent prefix futures/queues, close lifecycle, driver/session-drop cleanup and public Quinn regressions |
| `e4e9d8871b0b08ad77b3fe9049708be0b10ea1a8` | Client review fix | Ignore Content-Length/Transfer-Encoding on successful CONNECT per RFC 9110 section 9.3.6; unchanged rejection of failed responses, tests for stream bytes and both close directions |
| `0538c03cbb7bc5cdd5a9a31b41e54147b27bc512` | Client review fix | Insert/validate the draft02 offer, require exactly one matching draft02 reply, ignore legacy reply headers for later groups, including duplicate values |
| `832d39854c6b3f876319c461b3b647dd6b6ef015` | Final Server prerequisites | Actual advertised Server SETTINGS and a bounded buffer inspection seam; fix uni varint parsing to consume buffered bytes before another read, independently decode type/ID widths and yield after 32 reads |
| `6c16fad9bbb85ab8bc41a77b9ba318778586ead5` | Detached Server | Independent ordinary driver, cloneable admission handle, session-specific opener carrying exact ID/state, generic session caps including in-flight response reservations, 400/429 without a session, mismatch rejection without H3_SETTINGS_ERROR, cancellation reset guards, bounded classification/routing, close/drain lifecycle and 20 public Quinn tests. Adapted on the restack to hand `create_resolver` the raw stream |
| `c90131ea967bbc8edfbc6fede1290eb7a6fa03ac` | Final-layer documentation | Full public API, ownership and explicit remaining parser risks; folds in the post-review correction that replaced obsolete future-detachment text with the implemented detached API. Re-cut from `e0e0022` and `6d317d1` without their `PATCHES.md` edits |
| `affa4a1ce83fbbf4427183e2b3c6674c5f02dcc3` | Server review fix | Explicit pending-classifier eviction, stage-appropriate rejection and timed GOAWAY cleanup regression |
| `2aac90fad227ee69344094d148fd0b2595ebf7c4` | Server review fix | H3_REQUEST_INCOMPLETE before WT identification; disabled/enabled WT wire regressions preserve identified WT errors |
| `d5324742cbf274642e49071402e9ba62c7394e76` | Server example review fix | Reserve one of 32 handler permits before spawn, reject excess without blocking intake, reap/abort tracked handlers; real Quinn saturation/recovery/WT progress test |

The final Server commit also corrects the inherited compatibility bidi resolver's exact-ID validation, rejects malformed/truncated prefixes without delivering them, fixes concurrent Quinn credit waiters by cloning an independent backend opener per open future for both bidi and uni, resets/stops abandoned partial bidi prefixes and resets partial uni prefixes. It retains the old arbitrary-ID method signatures only for compatibility, rejecting a supplied ID that differs from that session. The detached opener has no arbitrary-ID argument.

Additional final-layer fixes preserve valid H3 unknown frames before HEADERS by skipping their payload incrementally, release core request tracking for saturated raw streams so GOAWAY can finish, and stop unsupported WT uni streams in both detached drivers instead of retaining unconsumed queues. CONNECT capsule intake on the detached and compatibility Server paths is bounded per poll, with one retained transport DATA chunk, write/FIN reset guards and trailing-data validation after local-first close. Example/documentation changes in this branch explain ownership, deadlines, compatibility requirements and remaining security exposure. The documentation commit also repairs the client module's API links and adds the root README entry point. Since the re-cut, `PATCHES.md` changes only in this inventory layer.

Post-review fix at reviewed head `c06ae457b578cc95717501909ba46ea737642b6d` (re-cut as `c90131ea967bbc8edfbc6fede1290eb7a6fa03ac`; the eviction fix is `affa4a1ce83fbbf4427183e2b3c6674c5f02dcc3`): `ServerConnection::evict_pending_streams()` explicitly aborts all pending bidi classifiers, frees their slots/buffers/wakers and releases H3 request tracking. Applications call it after their prefix deadline or during shutdown, continue polling intake and retain a whole-connection deadline. It does not change GOAWAY automatically or evict returned resolvers, established sessions or validated queues. Unclassified ordinary/unknown streams use `H3_REQUEST_REJECTED`; already identified WT prefixes retain `WT_SESSION_GONE`. A timed Quinn regression covers silent partial types, skipped unknown payloads, incomplete WT IDs, both reset directions and GOAWAY completion. This is a generic cancellation mechanism with no runtime timer dependency.

Post-review request error correction: EOF before identifying WT signal `0x41`, including an empty ordinary request, incomplete type/length and skipped unknown payload, resets with `H3_REQUEST_INCOMPLETE` per RFC 9114 section 4.1. Once `0x41` is identified, missing/truncated/invalid session IDs retain `WT_SESSION_GONE`, including the inherited unnegotiated-WT behavior. Public wire regressions cover both disabled and enabled WT and subsequent ordinary request recovery.

Post-review documentation correction removes the obsolete claim that Server detachment is future work and points to the implemented detached API.

Post-review example correction uses an existing Tokio semaphore to reserve one of 32 per-connection handler permits before spawning a resolver task, including long-lived CONNECT handlers. Excess requests receive `H3_REQUEST_REJECTED` without blocking driver intake or spawning permit waiters. A task set reaps completed handlers and aborts outstanding handlers on driver loss/end. A real Quinn example regression saturates admission, verifies WT echo progress while full, releases a stalled resolver, verifies ordinary request recovery and observes connection-loss cleanup. Existing 10-second header, 30-second ordinary request and five-minute session deadlines remain example policy.

## Compatibility, bounds and cancellation

The generic client driver now requires `C::BidiStream: Send`. This is an accepted compatibility requirement of its independent boxed dispatch futures and applies even to a client not enabling the extension. Quinn satisfies it. Detached Server sessions require a splittable `quic::BidiStream` and a cloneable opener. Each backend opener clone must own independent pending-open state, as Quinn does; sharing one pending future behind a mutex would overwrite waiter wakers. The crate spawns no tasks.

Client defaults are 1 session, 32 raw queued streams, 32 incomplete prefixes and 32 validated queued streams per session. Server defaults are 1 active/reserved session, 32 raw accepts per poll, 32 incomplete classifiers and 32 queued validated bidi streams per session. Nonzero limits are configurable. Prefix, intake and delivery work yields in batches of at most 32. Prefixes decode at most two QUIC varints using an eight-byte scratch buffer. Server classification inspects at most two frame-header varints and incrementally skips unknown leading H3 frame payloads. It never buffers a peer-declared WT prefix length. Ordinary request headers are resolved by bounded/deadlined application tasks, outside the classifier. Saturation resets newest arrivals, including ordinary requests when all Server classifier slots are occupied.

Both peers' selected SETTINGS caps and the configured local cap constrain establishment. Server admission reserves under a mutex before awaiting response writes. Cancellation/drop releases weak registrations and queued streams; Server close/observed peer termination frees active-session capacity even with a terminated handle retained. The earlier client API retains its reservation while its session handle remains alive, so drop a closed client handle before replacement when at its cap. Neither side hardcodes an application one-session policy. Unknown/stale IDs are rejected, never buffered for a future session. Pending known CONNECTs may buffer streams within their queue bound.

Wrong/stale session IDs and invalid/truncated WT prefixes reset and stop bidi streams with `WT_SESSION_GONE`, `0x170d7b68`. Saturation uses `0x3994bd84`. Admission cancellation and CONNECT write/FIN cancellation use `H3_REQUEST_CANCELLED`. Session termination wakes open/stream waiters and causes delivered stream guards to reset/stop on their next poll or drop. A live delivered stream retains the backend's ordinary drop semantics, so consumers must explicitly reset/stop abandoned streams. Quinn dropping a live SendStream sends FIN; the opening futures therefore have explicit abort guards for partial prefixes. Received STOP_SENDING may be noticed only on the next write, the inherited limitation discussed in upstream #350. No application behavior should depend on exact cancellation codes.

CLOSE marks streams terminal immediately, writes capsule plus immediate FIN without CONNECT grease, and waits for peer FIN in `closed()`. Peer FIN may never arrive; callers own deadlines. Data after CLOSE, including after a local-first close, is H3_MESSAGE_ERROR; a previously sent FIN cannot be retracted, so local-first trailing-data tests verify the local malformed-capsule result. Capsule processing reads at most 32 chunks of at most 1024 bytes per poll plus one retained transport chunk. Unknown capsule payloads are skipped rather than accumulated. Incoming capsule bytes wake only CONNECT readers. QUIC windows still need finite configuration. Driver loss/drop terminates registrations and drains pending/queued streams.

GOAWAY keeps ordinary H3 request semantics and permits established session data to drain. It does not implement placement sealing or withdrawal policy. The compatibility `WebTransportSession::accept` owns the entire connection, including on rejection; its eventual drop closes H3. Use `server::new` and `Acceptor::accept` to retain ordinary requests after malformed, over-cap or incompatible CONNECTs. There is no promise that cancelling core h3's initial request-header send has stronger cleanup than that pre-existing API.

## Prototype profile and deviations

For Runewarp, pin Draft07 on both peers: SETTINGS max-sessions codepoint `0xc671706a`, Extended CONNECT token `webtransport`, WT bidi signal `0x41`, full CONNECT session ID and raw bidi data. Ordinary GET zero then CONNECT four remains session four, never one. The original `into_parts` experiment becomes `server::new` plus independent `Acceptor`, `Session` and `SessionOpener` ownership. This preserves ordinary GET/PUT and Server-opened streams without a per-stream client acceptance RTT.

The adopted groups also advertise/negotiate Draft02 for drafts 02–06, Draft07 for 07–11, Draft13 for 13–14 and Draft15 for 15–16. This is negotiation and the tested stream/close subset, not full conformance to every draft. Draft12 flow control is not implemented. Draft13's wire cap is one. Draft15's enable flag has no session count, so local `Limits` still bound it. Draft02 uses exactly one request offer `sec-webtransport-http3-draft02: 1` and response `sec-webtransport-http3-draft: draft02`; later groups ignore that legacy response header.

Unlike the prototype, generic multi-session admission, independent bounded prefix parsing and capsule processing live in the extension crate. No Tunnel gate, mTLS admission, authorization, Visitor metadata, capacity or withdrawal code is ported. The client accepts Server-opened bidi streams but does not expose client-opened WT streams. Server receipt is covered using raw valid client streams. Detached uni dispatch, application subprotocol negotiation, modern WT flow-control capsules and session datagram routing remain deferred. Both detached drivers reject completed unsupported WT uni streams; silent incomplete uni headers still use the underlying core/transport intake rather than a new bounded WT uni registry. The low-level Server opener retains uni opening for compatibility, not an end-to-end detached uni promise.

The prototype demonstrated raw H3 Datagrams using a retained QUIC handle and full session ID, with RFC 9297 quarter-ID encoding on the wire. This layer neither replaces that datagram codec nor exposes a detached session datagram router. Future same-session datagram integration and all Public QUIC association policy remain separate work. No browser interoperability test or production load/fairness benchmark is claimed.

## Security review and parser hardening

The parser-hardening layers adopt the open upstream proposals below as one ordered stack between `adopted/webtransport` and the `runewarp/*` layers, which were then rebased onto it. They are maintenance risks as well as fixes: upstream may land different versions, and a future mirror update must reconcile them.

| Upstream change | Source | Disposition |
| --- | --- | --- |
| [hyperium/h3 #366](https://github.com/hyperium/h3/pull/366) | Head `d1b6b8d950f17f1a078db7f945a0dd8df5d402ec`, disarray09, submitted by Sean McArthur; OPEN | Adopted through #377, which carries this commit unchanged, as `7f3f0ea` (PR #7) |
| [hyperium/h3 #377](https://github.com/hyperium/h3/pull/377) | Head `e40e3f1ecb7db6a3678f815a7ee941a362700b73`: `d1b6b8d`, then `6702eb0` and `e40e3f1` by Jakob Povsic; OPEN | Adopted, all three commits, as `7f3f0ea`, `63a32ce` and `22ad1f4` (PRs #7–#9). The upstream maintainer objects to the finite 64 KiB default, so upstream may diverge |
| [hyperium/h3 #378](https://github.com/hyperium/h3/pull/378) | Head `7ab9d00fb6d1b1a33aeccea59285de2932f90310`, Ryan McWhorter; OPEN | Tests and the `http` 1.1 floor only: tests as `7766b70` (PR #11), floor in `63a32ce`. Its production changes duplicate #377 and were dropped |
| [hyperium/h3 #393](https://github.com/hyperium/h3/pull/393) | Merged upstream as `b6c9650` | In `master`. Its trailing-payload check runs after #377's header-only checks |
| [hyperium/h3 #394](https://github.com/hyperium/h3/pull/394) | Merged upstream as `9eba1f4` | In `master`. Supersedes the adopted session-ID fix, so `9b50644` keeps only its round-trip test |
| [hyperium/h3 #395](https://github.com/hyperium/h3/pull/395) | Merged upstream as `8485672` | In `master`. `HeaderError` keeps its duplicate pseudo-header errors beside `TooManyFields` |
| [hyperium/h3 #370](https://github.com/hyperium/h3/pull/370) | Merged upstream as `4ec71f2` | In `master`. Adds `max_buffered_extension_streams`, default unlimited |

### Memory bounds

Per frame: a buffered frame (HEADERS, SETTINGS and other parsed types) is refused from its declared length, before its payload is read, when it exceeds the decoder ceiling. Request streams use `max(max_field_section_size, 1 MiB)`; the control stream uses 1 MiB. On the Server, a refused initial request HEADERS gets 431 and STOP_SENDING without closing the connection, as does one that decodes past `max_field_section_size`; a refused control frame closes it with `H3_EXCESSIVE_LOAD`; a HEADERS after trailers closes it with `H3_FRAME_UNEXPECTED` whatever its declared length. Declared lengths stay `u64` until checked, so a 32-bit target refuses a buffered frame longer than `usize` instead of truncating it. Unknown frame payloads are discarded as they arrive, and DATA streams. Decoded field sections default to 64 KiB, and HeaderMap overflow is an error, not a panic. The detached Server gets its request streams from `create_resolver`, so it uses the same configured ceiling. Its classifier separately skips leading unknown frames before core sees the stream, never buffering their payload; the two skips act at different stages.

Aggregate: nothing in h3 bounds total buffered memory per connection. The worst case is roughly the ceiling times concurrent request streams, plus the control stream and buffered extension streams. Finite QUIC stream counts and flow-control windows, a finite `max_field_section_size`, a finite `max_buffered_extension_streams`, deadlines and authenticated admission remain the consumer's aggregate controls. Documentation and the Server example set a 16 KiB decoded limit on both builders.

### Residual risks

- `max_buffered_extension_streams` defaults to unlimited.
- #377 and #378 are still open upstream, and the maintainer objects to the finite default. The #375 fixes (#33–#35) build on them and are fork-only.
- Malicious framing, fuzzing and full-process memory/fairness remain outside this validation. mTLS-authenticated input is not thereby safe.

[hyperium/h3 #374](https://github.com/hyperium/h3/pull/374), head `2929487acf19361a247f0bb942b155ce65dc9eb2`, by Patrick Gansterer, remains OPEN/unadopted. It fixes a distinct compatibility `accept_uni` wake handoff when another task polls bidi intake. The local buffered-varint correction does not claim to implement that handoff. Detached drivers intentionally do not expose uni acceptance. The older uni API retains that upstream limitation.

## Validation

On each of `runewarp/server-initiated-streams`, `runewarp/webtransport-client`, `runewarp/webtransport` and this branch after the restack: every rebased commit passes `cargo check --workspace --all-features --all-targets`; `perl -e 'alarm 900; exec @ARGV' cargo test --workspace --all-features` passes 316, 344, 366 and 366 tests respectively; `cargo fmt --all -- --check` and `bash ci/example_test.sh` pass. Workspace all-target/all-feature Clippy reports 25, 28, 30 and 30 warnings, the same counts and locations as the pre-restack layers; none is new on changed lines. On `runewarp/webtransport` and this branch, `cargo test -p examples --example webtransport_server` passes its request-budget regression. Native h3spec is not run locally; the fork CI Test jobs run `ci/h3spec.sh`.

After the Phase 1 re-cut, the code tree of this branch is identical to `runewarp-pin-fa4d4c3`. On `runewarp/wt-example-request-budget` and this branch, `cargo fmt --all -- --check`, `cargo test --workspace --all-features` (366 tests) and `bash ci/example_test.sh` pass, and Clippy's warnings are unchanged. Each of the four rewritten commits passes `cargo check --workspace --all-features --all-targets`.

After Phase 2 (#375), on this branch with `quinn` 0.11.12: `cargo fmt --all -- --check`, `cargo test --workspace --all-features` (371 tests) and `bash ci/example_test.sh` pass. Clippy reports 29 warning locations against 25 on #32; this layer adds none. The 4 new ones are all in #34's tests: 2 `unnecessary_fallible_conversions` on the deliberate `u128::try_from(len)` that keeps the tests independent of `PayloadLen`'s width, and 2 `op_ref` on byte comparisons in `h3/src/frame.rs`. For #34's 32-bit paths, the `h3` unit tests were cross-compiled for `i686-unknown-linux-gnu` and run under linux/386 emulation: 279 pass, including the three `cfg(target_pointer_width = "32")` tests. Four timing tests (`graceful_shutdown_closes_when_idle`, `get_timeout_client_recv_data`, `get_timeout_client_recv_response`, `post_timeout_server_recv_data`) fail the same way at #32 under the same emulation (272 pass there), so the emulator causes them; CI's native i686 job is authoritative.

`unfinished_request_types_keep_h3_errors_until_wt_is_identified` in `examples/tests/webtransport_server.rs` covers a truncated leading unknown frame (`0x21`, length 2, one payload byte, then FIN): the detached classifier resets it with `H3_REQUEST_INCOMPLETE`, with WT both disabled and enabled, under a five-second deadline.

Every new asynchronous test has an internal deadline. Focused tests cover GET-before-CONNECT IDs, bidirectional FIN/data, independent ordinary PUT, multi-session routing, stale/wrong/invalid/truncated prefixes, slow-prefix independence, 400/429 and draft/settings mismatch recovery, all draft groups, reservations under blocked response writes, cancellation release, close/drain from both peers, trailing DATA after CLOSE, peer-FIN deadlines, driver/connection loss, concurrent credit-blocked opens and cancellation/recovery, partial-prefix reset/stop, close-write/FIN cancellation, both dispatch saturation stages, unsupported uni rejection, and GOAWAY with session data plus saturation cleanup. No Docker or browser interop is used.
