# Developer testing checklist

## Run `20260923T173600Z`

Scope: first test suite for the V2 contracts — `src/v2/KSAllowanceHubV2.sol`, the `src/base/**`
building blocks and `src/verifiers/SessionAuthVerifier.sol`. New tests live under `test/base/**`,
`test/v2/**` and `test/verifiers/**`. `src/v1/**` and `test/v1/**` are out of scope and unchanged.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20260923T173600Z/FLOW-01` | Authorisation matrix: Permit2 signature rail vs delegated verifier, owner-called vs relayed, witness binding, caller pinning, entry-point discriminator byte, ignored high flag bits, malformed `authData` | `AUTH-01..09`, `AUTH-11..13` (+`-01b/-06b/-07b`), `EX-FUZZ`, `FU-FUZZ`, relayed-rail fuzz — `test/v2/Auth.t.sol`. `AUTH-10` forward half is `SV-10`; reverse half deliberately not written. | `forge test` — 146 passed, 0 failed (also 146 under CI's `--isolate`) |
| - [x] | - [ ] | `20260923T173600Z/FLOW-02` | Settlement: ERC721 leg, `TransferTokens` payload incl. native truncation, per-call router role gate, call ordering, `msgSender()` seen by routers, reentrancy lock | `SET-01..04`, `ROUTER-01..03`, `LOCK-01..04` — `test/v2/Settlement.t.sol` | `forge test` — 146 passed, 0 failed (also 146 under CI's `--isolate`) |
| - [x] | - [ ] | `20260923T173600Z/EDGE-01` | Guards: pause, deadline on all four guarded functions, native-spend boundary against a pre-funded hub, multicall whole-batch bound, payable/non-payable batching, no `receive` | `GUARD-01..08`, `MC-01..05`, `MC-FUZZ` — `test/v2/Guards.t.sol` | `forge test` — 146 passed, 0 failed (also 146 under CI's `--isolate`) |
| - [x] | - [ ] | `20260923T173600Z/FLOW-03` | Delegation, nonces, calls approval and validators: `delegateAuth` self/relayed/ERC-1271, `updateAuth` access rules incl. owner-with-signature, bitmap boundaries, validator ordering and index pairing | `DEL-*`, `UPD-*`, `NONCE-*`, `CALLS-*`, `VAL-01..04` — `test/v2/Delegation.t.sol` | `forge test` — 146 passed, 0 failed (also 146 under CI's `--isolate`) |
| - [x] | - [ ] | `20260923T173600Z/EDGE-02` | Permit forwarding: every payload-length branch incl. the silent fall-through, swallowed failures, uncaught `SliceOutOfBounds` | `PF-01..09`, `PF-FUZZ`, `PF-FUZZ-721`, `PF-FUZZ-P2` — `test/v2/Permits.t.sol` | `forge test` — 146 passed, 0 failed (also 146 under CI's `--isolate`) |
| - [x] | - [ ] | `20260923T173600Z/OBS-01` | Management: constructor wiring, EIP-712 domain, `supportsInterface`, role admin surface, all three rescue paths incl. native and the seeding they require | `MGMT-01..11` — `test/v2/Management.t.sol` | `forge test` — 146 passed, 0 failed (also 146 under CI's `--isolate`) |
| - [x] | - [ ] | `20260923T173600Z/FLOW-04` | `SessionAuthVerifier`: approval routes, hub-only gate, expiry, nonce replay, execute/fulfill discriminator, all four `KeyType` branches incl. P256 malleability | `SV-01`, `SV-03..11` (+`-10b`), `SV-KEY-*`, `SV-DOMAIN`, `SV-FUZZ-UPD/VER` — `test/verifiers/SessionAuthVerifier.t.sol`. `SV-02`/`SV-02b` cover the owner-calls-directly branch added mid-run; the earlier SV-02 (relayed, signed) was folded into `SV-FUZZ-UPD`. | `forge test` — 146 passed, 0 failed (also 146 under CI's `--isolate`) |
| - [x] | - [ ] | `20260923T173600Z/OBS-02` | EIP-712 oracle independence: hand-written type strings and typehashes for all twelve types, both Permit2 witness strings, `hash` vs `hashMemory` equivalence, array encoding | `T712-01..12`, `T712-DIFF`, `T712-ARRAY` — `test/v2/types/Eip712.t.sol`, `test/verifiers/types/Eip712.t.sol` | `forge test` — 146 passed, 0 failed (also 146 under CI's `--isolate`) |

Notes for the reviewer:

- **Oracle rule:** no production constant, type string, typehash or hashing helper appears on the
  expected side of any assertion, including inside the signing helpers. The `T712-*` rows are the
  single place production constants appear, and there they are the value under test. This is what
  makes a wrong EIP-712 type string visible; the mainnet fork alone does not, because Permit2
  derives its typehash from the string the hub hands it.
- Tests run against a mainnet fork at block 23,932,050 with the **real** Permit2.
- `test/libraries/PermitHash.sol` supplies the Permit2 constants the signing helpers need — its
  stub, its leaf typehash, its witness-free batch typehash — because those are Permit2's own spec
  and name no hub type. Its hashing functions stay unused: `hashWithWitness` takes the witness type
  string as a parameter, which reintroduces exactly that circularity.
- Two production bugs found during discovery were fixed by the author before implementation: the
  P256/WebAuthn `decodeBytes32` word index, and the `AuthFlags` byte mask that produced
  non-canonical bools. `SV-KEY-P256-*`, `SV-KEY-WEBAUTHN-*`, `AUTH-09` and `AUTH-12` are their
  regressions.
- An independent coverage-gap audit found one real semantic gap — `transferAndFulfill` on the
  owner-self-submitted Permit2 rail, where no witness binds the calls yet the calls nonce is still
  burned. Closed by `AUTH-01b`; hub branch coverage is now 100%.
- Two findings are deferred by the author and are **pinned, not blessed**: the calls nonce is burned
  before it is authenticated (`CALLS-01..03`), and session-key approvals cannot yet be revoked
  (`DEL-06`).
- This file is listed in `.gitignore`, so it will not appear in a diff or PR review.

## Run `20260924T000000Z`

Scope: migrating the suite to the `CallsForwarder` refactor and covering the behaviour it added.
`PermitForwarder`, `GuardedMulticall` and the `AuthFlags` type are gone; permits and verifier
updates now go through `CallsForwarder.forward`, `authFlags` is a `PackedBits`, delegation runs
through `updateDelegation`, and verifiers gained `initAuth`. `src/v1/**` and `test/v1/**` remain
out of scope and unchanged. 168 tests, up from 146.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20260924T000000Z/FWD-01` | `CallsForwarder.forward`: the six permit selectors relayed against real tokens and the real Permit2, both overloads; selector allowlist refusals; array-length guard; both `allowFailure` directions; empty batch | `PF-01..09`, `PF-FUZZ`, `FWD-17..19` — `test/v2/Permits.t.sol` | `forge test` — 168 passed, 0 failed (also 168 under CI's `--isolate`) |
| - [x] | - [ ] | `20260924T000000Z/FWD-02` | The `updateAuth` arm of the allowlist: relayed approval burns the verifier nonce and not the hub's; an empty signature is refused even when the owner sends the transaction; an undelegated verifier is still reachable; `initAuth` and `verifyAuth` are **not** forwardable | `FWD-13..16` — `test/v2/Permits.t.sol` | `forge test` — 168 passed, 0 failed |
| - [x] | - [ ] | `20260924T000000Z/FWD-03` | `forward`'s unguarded edges, each pinned as intended: relaying while paused, value stranded with no native-spend guard, and a relayed permit reentering `transferAndExecute` because there is no lock | `FWD-PAUSE-01`, `FWD-VALUE-01`, `FWD-REENTRY-01` — `test/v2/Permits.t.sol` | `forge test` — 168 passed, 0 failed |
| - [x] | - [ ] | `20260924T000000Z/DEL-01` | `initAuth` vs `updateAuth`: the direction word is ignored on the delegation path, both payload shapes resolve to one key hash, `onlyAllowanceHub` holds against relayer and owner alike, and the `data.length > 0` guard is exercised on all three legs | `DEL-10..15` — `test/v2/Delegation.t.sol` | `forge test` — 168 passed, 0 failed |
| - [x] | - [ ] | `20260924T000000Z/SV-01` | The owner arm of `SessionAuthVerifier.updateAuth`, pinned as author-confirmed: a signature from the owner is ignored, burns no nonce and is infinitely repeatable | `SV-UPD-01` — `test/verifiers/SessionAuthVerifier.t.sol` | `forge test` — 168 passed, 0 failed |
| - [x] | - [ ] | `20260924T000000Z/PB-01` | `PackedBits.pos`: positions 0/1/255, everything at or above 256 reading false, and the canonical-bool mask | `PB-01`, `PB-01b`, `PB-02` — `test/base/PackedBits.t.sol` | `forge test` — 168 passed, 0 failed |
| - [x] | - [ ] | `20260924T000000Z/E2E-01` | End to end: one `multicall` approving a session key through `forward` and spending on it via the verifier rail, plus bit 2 of `authFlags` alone selecting the signed caller through the hub's raw-assembly path | `MC-06`, `AUTH-12b` — `test/v2/Guards.t.sol`, `test/v2/Auth.t.sol` | `forge test` — 168 passed, 0 failed |

### Notes for this run

- Tests deleted rather than contorted, their premise having been removed: the whole `UPD-*` block
  and `DEL-07` (`test/v2/Delegation.t.sol`), `GUARD-08` (`test/v2/Guards.t.sol`), and all thirteen
  old length-dispatch `PF-*` cases (`test/v2/Permits.t.sol`).
- Two tests were passing while asserting nothing and were repaired: `DEL-08` delegated with empty
  `data`, so `initAuth` never ran on either leg, and `AuthVerifierMock` counted `initAuth` and
  `updateAuth` into one field, so `GUARD-02` could not tell them apart.
- Six mutations were run against the new assertions and all were caught: `initAuth` honouring the
  direction word (`DEL-10`), dropping the `data.length` guard (`DEL-13`), removing the `PackedBits`
  canonical mask (`PB-02`), `_signedCaller` reading bit 3 (`AUTH-12b`), `updateAuth` verifying the
  owner's signature (`SV-UPD-01`), and adding `initAuth` to the `forward` allowlist (`FWD-16`).
- **Open production concern, documentation only:** `forward` relays `updateAuth` to an arbitrary
  target with the hub as `msg.sender`. `SessionAuthVerifier` is safe because it trusts only
  `msg.sender == owner`, and `FWD-14` pins that, but any third-party verifier written to the old
  `IAuthVerifier` NatSpec would have been compromised. The interface doc has been corrected; the
  allowlist has not been narrowed.
- This file is no longer listed in `.gitignore`, so it now appears in diffs and PR review.

## Run `20260925T110339Z`

Scope: the `ownerCalls` addition to `KSAllowanceHubV2.transferAndFulfill` and the
`genericCalls` → `solverCalls` rename. `ownerCalls` is a tail the owner signs exactly and which
runs after the solver's route, for effects no validator can check on this chain. Three EIP-712
typehashes change with it: `FulfillmentWitness`, `FulfillmentApproval`, `CallsApproval`.
`transferAndExecute`, `src/v1/**` and `test/v1/**` are out of scope and unchanged.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20260925T110339Z/OWN-EXEC` | Execution order and results: the owner's tail runs after every solver call and observes what they produced; `results` is the solver's returns then the owner's | `OWN-01` `test_OWN_01_ownerCallsRunAfterSolverCalls`, `OWN-06` `test_OWN_06_resultsAreSolverThenOwner` — `test/v2/Delegation.t.sol`; ordering instrument `ObservingRouterMock`, results instrument `EchoRouterMock` — `test/v2/mocks/RouterMock.sol` | `forge test`, `forge test --isolate` — 176 passed. Non-vacuity: handing the two lists to the entry point the other way round fails both (`0x != 0xb2`; router at position 2 wrong) |
| - [x] | - [ ] | `20260925T110339Z/OWN-BIND` | Authorisation: `ownerCalls` is bound by the Permit2 witness and by the verifier's `FulfillmentApproval`, each with a control leg proving the refusal is about binding. `OWN-03` also carries validators, so it pins both words the verifier payload moved | `OWN-02` `test_OWN_02_witnessBindsOwnerCalls`, `OWN-03` `test_OWN_03_approvalBindsOwnerCalls`, `OWN-08` `test_OWN_08_callsApprovalDoesNotCoverOwnerCalls` — `test/v2/Delegation.t.sol` | `forge test`, `forge test --isolate` — 176 passed. Each case settles its control leg before the expected `InvalidSigner()` / `InvalidApprovalSignature()` |
| - [x] | - [ ] | `20260925T110339Z/OWN-GATE` | The router role gate and the settlement event both span the two lists; an empty owner tail reproduces the prior behaviour | `OWN-04` `test_OWN_04_ownerCallRouterMustBeWhitelisted`, `OWN-05` `test_OWN_05_emptyOwnerCallsIsThePriorBehaviour` — `test/v2/Delegation.t.sol`; `OWN-07` `test_OWN_07_eventCoversBothLists` — `test/v2/Settlement.t.sol` | `forge test`, `forge test --isolate` — 176 passed. Non-vacuity: swapping the two lists in `OWN-07` fails on the exact event payload |
| - [x] | - [ ] | `20260925T110339Z/OWN-712` | The three changed typehashes and struct hashes against hand-written literals, including `GenericCall` joining two `encodeType`s. Both struct-hash rows now pass a non-empty tail, so the new member is actually encoded | `T712-02`, `T712-02b`, `T712-03`, `test_T712_fulfillmentWitnessStructHash`, `test_T712_callsApprovalStructHash` — `test/v2/types/Eip712.t.sol`; `T712-12` — `test/verifiers/types/Eip712.t.sol` | `forge test`, `forge test --isolate` — 176 passed |
| - [x] | - [ ] | `20260925T110339Z/OWN-BASE` | Signature migration across the suite with every prior assertion preserved; the relayed-fulfillment fuzz domain extended to the new list, which is why `results.length` there is now the sum of the two | 16 `transferAndFulfill` / `_signFulfillmentOrder` / `lFulfillmentApproval` call sites — `test/v2/Auth.t.sol`, `test/v2/Delegation.t.sol`, `test/v2/Guards.t.sol`, `test/verifiers/SessionAuthVerifier.t.sol`, both `Eip712.t.sol`; `FU-FUZZ` `testFuzz_FU_FUZZ_ownerRail` — `test/v2/Auth.t.sol` | `forge build` clean (was 19 errors), `forge fmt test/`, `forge test`, `forge test --isolate` — 176 passed, 168 baseline preserved plus the 8 `OWN-*` |

Unresolved gate, pre-existing and not introduced by this run: `forge coverage` fails
stack-too-deep and `--ir-minimum` fails in the solar analyser on the `erc7201` builtin at
`src/base/MsgSender.sol:16`, at `HEAD` as well as with this diff. Closure for the rows above is
argued from the non-vacuity checks recorded in each, not from a coverage report.

## Run `20261002T032856Z`

Scope: reshaping the suite onto the v2 restructure. `src/base/**` moved under `src/v2/**`, the
verifier surface became `IOrderAuthenticator` / `OrderAuthenticatorBase` /
`SessionOrderAuthenticator` under `src/v2/authenticators/`, the witness and approval types gave way
to `ExecutionOrder` / `FulfillmentOrder` / `FulfillmentSolution` / `SolutionApproval`, two entry
points became four, and `authFlags` moved inside the signed order. The test files are reorganised to
mirror that shape rather than re-pointed in place. `test/v1/**` is frozen.

Standing item, out of scope by the user's instruction: the hub's size. At the `src/` state this run
was implemented against it is **no longer over EIP-170** — `forge build --sizes` reports
`KSAllowanceHubV2` at 22,505 runtime bytes with 2,071 to spare, under the `runs-500`
`compilation_restrictions` entry that `foundry.toml` pins for it. It deploys, so no test is shaped
around the limit, and none is shaped around the margin either.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261002T032856Z/MIG-01` | Reshape: every baseline assertion carried onto the new surface, files reorganised to mirror `src/`. `Auth.t.sol` split into `ExecuteOrder.t.sol` / `FulfillOrder.t.sol`; `test/verifiers/**` moved to `test/v2/authenticators/**`; `VerifierBase` became `AuthenticatorBase` and is now the base for every batch that reaches the delegated rail | every pre-existing case ID — `test/v2/**`, `test/base/**`. Retired with their premise and named in the report: `AUTH-05` (merged into `AUTH-04`), `AUTH-09` (inverted into `ORD-01`), `AUTH-12`, `AUTH-12b`, `CALLS-01..03`, `OWN-08`, `SV-12`, `T712-03`, `T712-11`, `T712-12` | `forge build` clean (was 31 errors), `forge fmt --check test/` clean, `forge test` and `forge test --isolate` — **188 passed, 0 failed**. Arithmetic, as verified against `git show HEAD:` by the final integrity review: 178 baseline, less **13** genuinely retired (39 test functions disappeared by name, but 26 of those are 1:1 renames onto the new surface), plus **23** genuinely new — 21 from the reshape and `ORD-03`, then `SV-06b` and `SV-07b`. `MGMT-12` belongs in the retired list above, subsumed by `DOM-01`; `CALLS-03` never had a function of its own and lived inside `CALLS-02`'s body |
| - [x] | - [ ] | `20261002T032856Z/ORD-01` | The signed order carries its own switches: `usePermit2Allowances` is covered by the signature on the delegated rail — the Permit2 witnesses do not carry it, so on those rails it is bound only through the emitted order hash — and the `relayer` pin is enforced by the hub's own gate, with the dead-address sentinel opening submission to anyone | `ORD-01` `test_ORD_01_usePermit2AllowancesIsSigned`, `ORD-02` `test_ORD_02_relayerPinningAndTheOpenSentinel`, plus `AUTH-04` `test_AUTH_04_witnessPinsTheNamedRelayer` — `test/v2/ExecuteOrder.t.sol` | `forge test`, `forge test --isolate` — 185 passed. Non-vacuity: submitting the order the key actually signed makes `ORD-01`'s third leg's `expectRevert` fail; transposing `UnauthorizedRelayer`'s two arguments fails `ORD-02` |
| - [x] | - [ ] | `20261002T032856Z/SOL-01` | Solution approval: one approval binds one order including its `ownerCalls`, the sentinel approver accepts any route with no signature, a malformed approval is refused rather than read as "nobody named", and replay is bounded by the order nonce | `SOL-01` `test_SOL_01_oneApprovalBindsOneOrder`, `SOL-02` `test_SOL_02_sentinelApproverAcceptsAnyRoute`, `SOL-03` `test_SOL_03_malformedApprovalSignature`, `SOL-04` `test_SOL_04_anAuthenticatedFulfillmentCannotSettleTwice` — `test/v2/FulfillOrder.t.sol` | `forge test`, `forge test --isolate` — 185 passed. Non-vacuity: giving `SOL-01`'s second order the same tail as the first makes its `expectRevert` fail |
| - [x] | - [ ] | `20261002T032856Z/GATE-01` | `fulfillOrderWithPermit2Signature` carries all four modifiers, one leg each behind a settling control; and the validators bracket that rail — the pre-hook before Permit2 moves anything, the post-hook between the solver's route and the owner's tail | `GATE-01` `test_GATE_01_fulfillPermit2CarriesTheFourModifiers` — `test/v2/Guards.t.sol`; `VAL-02` `test_VAL_02_hooksBracketThePermit2Rail` — `test/v2/FulfillOrder.t.sol` (`VAL-01` is the same bracket on the delegated rail) | `forge test`, `forge test --isolate` — 185 passed. Non-vacuity: a route that does not reenter fails `GATE-01`'s lock leg; expecting the post-hook to have run after the owner's tail fails `VAL-02` |
| - [x] | - [ ] | `20261002T032856Z/712-01` | Four new typehashes and both Permit2 witness type strings against hand-written literals, plus the referenced types shown to be in sorted order inside the production strings, and both order struct hashes against the literal encoding with `usePermit2Allowances` shown to move the hash | `T712-13`..`T712-17`, `test_T712_executionOrderStructHash`, `test_T712_fulfillmentOrderStructHash`, `test_T712_fulfillmentSolutionStructHash`, `test_T712_solutionApprovalStructHash`, `testFuzz_T712_DIFF_executionOrder`, `testFuzz_T712_DIFF_fulfillmentOrder` — `test/v2/types/Eip712.t.sol` | `forge test`, `forge test --isolate` — 185 passed. Non-vacuity: transposing two of the expected referenced-type names fails `T712-17` |
| - [x] | - [ ] | `20261002T032856Z/DOM-01` | Both signing domains publish a separator: each matches the domain written out from its own name, version and address, the two differ from each other, and each is rebuilt once the chain id moves. Subsumes the former `MGMT-12` and `SV-12` | `DOM-01` `test_DOM_01_bothDomainSeparators` — `test/v2/Management.t.sol`; the ERC-5267 field-by-field reads stay separate as `MGMT-02` and `SV-DOMAIN` | `forge test`, `forge test --isolate` — 185 passed |
| - [x] | - [ ] | `20261002T032856Z/FUZZ-01` | One successful fuzz property per entry point over a nontrivial domain, through one named struct per family. Every field is live: the pull rail and the submitter pin reach an assertion through the `orderHash` the settlement event now carries, and the nonce through the authenticator's or Permit2's bitmap | `ExecuteFuzz` — `testFuzz_EX_FUZZ_delegatedRail`, `testFuzz_EX_FUZZ_permit2Rail` (`test/v2/ExecuteOrder.t.sol`); `FulfillFuzz` — `testFuzz_FU_FUZZ_delegatedRail`, `testFuzz_FU_FUZZ_permit2Rail` (`test/v2/FulfillOrder.t.sol`) | `forge test`, `forge test --isolate` — 185 passed; all four also pass at 2,048 runs (`FOUNDRY_FUZZ_RUNS`), no counterexamples. Non-vacuity: building the expected order hash with `usePermit2Allowances` flipped fails `testFuzz_EX_FUZZ_permit2Rail` |

| - [x] | - [ ] | `20261002T032856Z/ORD-03` | The fulfillment rail's submitter pin: the named solver settles, a stranger is refused by the hub's own error naming both addresses and burns no Permit2 nonce, and the dead-address sentinel then opens that same order to that same stranger. Added after the plan was frozen — main-thread mutation verification found `UnauthorizedSolver` reachable but untested, the mirror of a site `ORD-02` already covered | `ORD-03` `test_ORD_03_solverPinningAndTheOpenSentinel` — `test/v2/FulfillOrder.t.sol` | `forge test`, `forge test --isolate` — 186 passed. Kills the pass's only surviving mutant: replacing the gate with `true` fails this row and nothing else. Non-vacuity: transposing `UnauthorizedSolver`'s two arguments fails it |

| - [x] | - [ ] | `20261002T032856Z/SV-06b` | Both session-key gates on the **fulfillment** authentication path: a key the owner never approved, and an expired key at the inclusive boundary. `authenticateFulfillment` duplicates `authenticateExecution` rather than sharing it, so `SV-06` and `SV-07` left this copy unconstrained — deleting either check here kept all 186 tests green. Found by the final integrity review, not by the five-leg mutation pass | `SV-06b` `test_SV_06b_unapprovedKeyRejectedOnTheFulfillmentPath`, `SV-07b` `test_SV_07b_expiryBoundaryOnTheFulfillmentPath` — `test/v2/authenticators/SessionOrderAuthenticator.sol` | `forge test`, `forge test --isolate` — 188 passed. Deleting both checks at once fails exactly these two tests and nothing else; each carries a settling control leg |

| - [x] | - [ ] | `20261002T032856Z/SOL-05` | The owner's fix to `FulfillmentSolution`: the route's own `deadline` is checked on both fulfill rails by a modifier, inclusively at the boundary and independently of the approver, and `solution.nonce` is burned — but inside the approval path, so a sentinel-approver route is spent not at all and stays replayable. Three baseline expectations moved with the fix: `SOL-01` and the delegated fuzz property asserted the hub burned no nonce, which is now false, and `AUTH-01b` needed a route nonce of its own | `SOL-05` `test_SOL_05_theRouteDeadlineIsEnforced`, `SOL-06` `test_SOL_06_theRouteNonceIsSpentOnlyUnderANamedApprover` — `test/v2/FulfillOrder.t.sol`; helper `HubBase._route` now hands out a live deadline and a fresh nonce per route | `forge test`, `forge test --isolate` — 190 passed. Mutation: deleting `checkDeadline(solution.deadline)` from both rails fails `SOL-05` alone; deleting the nonce burn fails `SOL-06`, `SOL-01` and the delegated fuzz property |

| - [x] | - [ ] | `20261002T032856Z/ORD-01b` | The asset source moved out of both signed orders and onto the two delegated entry points as a `bool` parameter; the Permit2-signature rails take none, because `permitWitnessTransferFrom` consults no allowance. One signed order now settles on either pull rail at the submitter's choice, bounded by the rest of the order, which is still signed. `ORD-01`'s old property — the flag is covered by the signature — is retired with its premise: the member no longer exists. The two `T712` legs that showed the bit moving the order hash go with it | `ORD-01` `test_ORD_01_theAssetSourceIsTheSubmittersArgument`, `ORD-01b` `test_ORD_01b_thePermit2SignatureRailConsultsNoAllowance` — `test/v2/ExecuteOrder.t.sol`; both order typehash literals in `test/base/V2TestBase.sol` and the two transcribed authenticator signatures in `ExecuteOrder.t.sol`/`Relay.t.sol` lost the `bool` | `forge test`, `forge test --isolate` — 191 passed. Mutation: forcing the source to Permit2 regardless of the argument fails 28 tests. Non-vacuity: `ORD-01b` revokes the plain allowance outright rather than asserting an infinite one went unchanged, which would have proved nothing |

| - [x] | - [ ] | `20261002T032856Z/MC-07` | Gas accounting moved from the four entry points to `multicall`, which reports one figure per entry as `uint256[] gasUsages`; the entry points return only their results. `CallsForwarder` implements `multicall` itself rather than inheriting Solady's, whose return type a Solidity override cannot change, over `Address.functionDelegateCall`; it is declared in `ICallsForwarder` alongside `forwardCalls`, which this run renamed from `forward`. Two baseline gas legs retired with their premise (`SET-03`, `EX-FUZZ`), and `MC-04`'s inner decode corrected: it read `(bytes[], uint256)` off a single-array return, which did not revert but took the array's length for the gas figure | `MC-07` `test_MC_07_gasIsMeasuredPerEntry`, plus the `MC-01` legs — `test/v2/Guards.t.sol` | `forge test`, `forge test --isolate` — 193 passed. Mutation: a constant per entry fails `MC-07`, and so does a running batch total, which an earlier version of this row's oracle did **not** catch. Non-vacuity: the two entries run in both orders, since a cumulative figure always names the second entry the dearer one; cold-storage cost falls on whichever entry runs first, so it works against the assertion in one arrangement |

### Notes for this run

Gas reporting then moved to `multicall`, per entry. Dropping Solady's `Multicallable` for an
`address(this).delegatecall` loop — the form `forward` already uses — cost nothing: the hub went from
22,560 to **22,381**, because four entry points stopped computing and returning a figure.
`Address.functionDelegateCall` was then adopted at the owner's direction: it bubbles a sub-call's
revert data exactly as the hand-written form did, and the one divergence — a **data-less** revert
surfacing as `Errors.FailedCall()` rather than empty — is the clearer error of the two.
`MC-FUZZ`'s expectation moved from `bytes('')` to that selector, which is the only baseline it
touched. It costs 103 bytes, leaving the hub at **22,484** with 2,092 spare. Suite: **193**.

The owner then moved `usePermit2Allowances` out of the signed orders and onto the delegated entry
points, the Permit2-signature rails taking no such argument. Authority: the owner's instruction, and
*"permit2 signature entrypoints do not need it"* for the asymmetry. This is the production-side
resolution of finding E1 — the flag is no longer in the emitted order hash, so there is nothing left
to flip. 51 delegated call sites, both order typehashes, both hand-written literal type strings and
two transcribed authenticator signatures moved with it. The hub measured 22,505 before and
**22,560** after: dropping a struct member did not shrink it.

The owner then fixed `FulfillmentSolution.nonce`/`.deadline` mid-run (finding E2 above). Authority
for the three realigned expectations: the owner's instruction *"fixed solution nonce and deadline"*
plus the live source. All three were assertions that the fields were **not** enforced, so each moved
to the new truth rather than being dropped; none was weakened. Suite: **190**.

Coverage: `forge coverage --ir-minimum --no-match-coverage 'script|test'` **runs again** — 87.10%
lines (412/473), 88.24% branches. Iteration 0 recorded it blocked in both modes, so the unresolved
coverage gate carried by the three earlier runs is closed here. Plain coverage stays blocked by
stack-too-deep inside `ks-common-sc`, a dependency limit. Every uncovered in-scope line is
reconciled in the run's scratch ledger: all but two files are `--ir-minimum` attribution artifacts
(declarations, `assembly` blocks, modifier bodies, constructor lines, inlined call sites), proved
for the most suspicious one — `KSAllowanceHubV2.sol:392` — by replacing it with `revert()` and
watching 43 tests fail.

Main-thread mutation pass, five legs: four killed, one survived and is now closed by `ORD-03`.
Counts recorded per row above were taken before `ORD-03` existed; the suite is **186** tests.

Dead code found while reconciling coverage, left for the owner to decide: the four `*Memory`
helpers in `src/v2/types/ERC20Transfer.sol` and `hash(AuthDelegation memory)` in
`src/v2/types/AuthDelegation.sol` have no caller anywhere in `src/`.

- **Reshape, not re-point.** The user licensed refactoring the files rather than mechanically
  updating them, so `Auth.t.sol` — organised around two entry points and two rails — was split into
  `ExecuteOrder.t.sol` and `FulfillOrder.t.sol`, which is where the four entry points' differences
  actually live. `test/verifiers/**` moved to `test/v2/authenticators/**` to keep the mirror of
  `src/`. The licence covered organisation only; every retired case is named below with the premise
  that is gone.
- **Oracle rule.** `test/base/V2TestBase.sol` gained hand-written literals for `ExecutionOrder`,
  `FulfillmentOrder`, `FulfillmentSolution` and `SolutionApproval`, and `AuthDelegation`'s first
  member was re-transcribed as `address authenticator`. The three deleted approval types' literals
  and builders went with them. No production type string, typehash or hashing helper appears on the
  expected side of any assertion outside the two `types/Eip712.t.sol` files, and the dispatch
  selectors the suite depends on — `initAuthentication`, `updateAuthentication`,
  `authenticateExecution`, `authenticateFulfillment`, `ksExecute`, and the `TransferTokens` topic —
  are all hand-written signature strings.
- **Cases retired, premise by premise.** `AUTH-05` (no `authFlags` for a submitter to mismatch;
  the surviving witness/relayer binding is `AUTH-04`), `AUTH-09` (its claim that the submitter picks
  the allowance rail is now false — `ORD-01` asserts the opposite and keeps both of its rails
  working), `AUTH-12` and `AUTH-12b` (`authFlags` and `_signedCaller` are gone), `CALLS-01..03`
  (the hub burns no nonce for a solution approval any more; the live halves are `SOL-02` and
  `SOL-04`), `OWN-08` (`SolutionApproval` covers `orderHash`, so the approval now *does* reach the
  tail — `SOL-01` asserts the new truth, `AUTH-07b` the approver binding), `SV-12` (subsumed by
  `DOM-01`), `T712-03`, `T712-11`, `T712-12` (`CallsApproval`, `ExecutionApproval` and
  `FulfillmentApproval` are deleted; `T712-16`, `T712-13` and `T712-14` replace them).
- **Baselines re-pointed with their claim intact but their error payload changed.**
  `DeadlineChecker.DeadlinePassed` gained `(uint256 currentTime, uint256 deadline)` in this diff, so
  four expectations moved from a bare selector to the full payload, which is a strengthening.
  `CALLS-04`'s expected error moved from `ECDSAInvalidSignatureLength` to
  `InvalidSolutionSignature`, because the hub now reaches `SignatureChecker`, which returns false
  rather than reverting. Both rest on `AUTH-DIFF-RESTRUCTURE` plus the staged `src/` diff.
- `SET-01` now asserts four topics and compares the third against the order hash rebuilt from the
  literals; `OWN-07` does the same for the fulfillment hash. The log picker and the hand-written
  `TransferTokens` topic moved into `HubBase` so the fuzz properties can share them.
- Eight non-vacuity checks were run by perturbing the **test** side only and confirming each case
  fails; all eight did. They are listed in the rows above.
- Coverage, corrected in the main thread after the implementation shard reported: plain
  `forge coverage` does still fail stack-too-deep in
  `lib/ks-common-sc/src/base/ManagementRescuable.sol`, but
  `forge coverage --ir-minimum --no-match-coverage 'script|test'` **succeeds** and is the command
  this run's numbers come from. The shard's report that `--ir-minimum` fails on
  `src/interfaces/ICREATE3Factory.sol` via `lib/ks-common-sc/script/Base.s.sol` does not reproduce
  once the script path is excluded. Closure for the rows above rests on the non-vacuity checks and
  the mutation pass, with the coverage report as corroboration.

## Run `20261006T083553Z`

Scope: no reshaping. Every case ID carries over and the suite's shape is unchanged; this run
re-verifies it against the `src/` and build changes below, and corrects two things recorded at run
`20261002T032856Z`. `src/v1/**` and `test/v1/**` remain frozen.

The standing size item moved. `optimizer_runs` for `src/v2/KSAllowanceHubV2.sol` is now **2000**,
not 500. At 2000 the hub was 24,628 runtime bytes — **52 over** EIP-170 — before the work in this
run, and is now **23,954** with **622** to spare. Every size figure here is of code alone:
`bytecode_hash` and `cbor_metadata` are off, so solc appends no metadata trailer, which is itself
worth 54 bytes. No test is shaped around any of these figures, and none is shaped around the
margin.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261006T083553Z/REG-01` | `multicall` is back on `address(this).delegatecall` with `LowLevelCall.bubbleRevert`, reversing the `Address.functionDelegateCall` note below. A sub-call's revert data still bubbles byte for byte; the one divergence is that a **data-less** revert bubbles empty rather than becoming `Errors.FailedCall()`, so `MC-FUZZ`'s expectation returns to `bytes('')` | `MC-03` `test_MC_03_subCallRevertBubbles`, `MC-FUZZ` `testFuzz_MC_FUZZ_valueNeedsAnAllPayableBatch` — `test/v2/Guards.t.sol`. The only baseline assertion this run touches | `forge test`, `forge test --isolate` — **193 passed, 0 failed**. Non-vacuity: `bytes('')` is strict rather than a wildcard — a throwaway probe confirmed it accepts an empty revert and rejects one carrying data (`WithData(1) != EvmError: Revert`), so the case still separates the two shapes |
| - [x] | - [ ] | `20261006T083553Z/OBS-01` | Twelve array digests are taken over the array's own data through Solady's `EfficientHashLib` instead of `keccak256(abi.encodePacked(...))`: the eight member-hash arrays and the four `address[] erc20Targets` in the witness libraries. `abi.encodePacked` pads array members to a word, so a word-sized member array already holds exactly those bytes — but the oracle, not that reasoning, is what establishes the digests are unchanged | `T712-DIFF` `testFuzz_T712_DIFF_*` (six properties), `T712-ARRAY` `test_T712_ARRAY_addressArrayEncoding` — `test/v2/types/Eip712.t.sol` | `forge test` — **28 passed** in the EIP-712 suite, 193 overall. Non-vacuity: the `T712-DIFF` properties compare production hashing against the hand-written literal encoding, so any digest change fails them; they were run against every variant below, accepted and rejected alike |
| - [x] | - [ ] | `20261006T083553Z/ALLOC-01` | Sixteen allocations no longer pay for zeroing they never used: eight via `EfficientHashLib.malloc`, three via `DynamicArrayLib.malloc` (`extractTargets` and `gasUsages`), and five `bytes[]` via `DynamicArrayLibExt.malloc`, a one-function library in `src/base/libraries/` holding the only hand-written assembly added here, since Solady has no `bytes[]` cast. The safety property is that **every slot is written before anything reads one**, checked per site: notably `forwardCalls` reverts on an unsupported selector rather than skipping, and `_executeCalls` covers both ranges of the fulfillment results array | no case ID changes — the whole suite is the check, since a slot left unwritten would surface as a corrupt digest, result or snapshot | `forge test`, `forge test --isolate` — **193 passed, 0 failed**. The eight remaining `new T[]` sites are struct arrays, left alone: `new T[](n)` also allocates and wires `n` struct pointers, so skipping that needs a custom allocator rather than a library call |
| - [x] | - [ ] | `20261006T083553Z/BUILD-01` | Behaviour-preserving `src/` changes re-verified with no test edits: the shared modifier bodies (`checkDeadline`, `checkDelegation`, `lock`'s acquire half) moved into internal functions, and `TransferTokens` moved to a single emit site ahead of an order's transfers. CI runs build, lint and test as three GitHub-hosted jobs on `foundry-toolchain` pinned to `v1.8.1` | no case ID changes | `forge test`, `forge test --isolate` — **193 passed**; `forge fmt --check` clean. CI green on the same tree at **forge 1.8.1**, 193 passed, which also clears the earlier red run: that was the unpinned toolchain drifting to 1.8.4 and failing the test build with `Variable _2 is 3 too deep in the stack`, not anything in `src/` |

### Notes for this run

**How gas was measured, and a warning about how it was measured before.** Only the 161
deterministic cases are read for gas here. Fuzz means are not comparable across builds: a control
that added an unused import — byte-identical contract, no semantic change — still moved 18 cases,
14 of them fuzz, by up to 1,813 gas, because the fuzzer's inputs vary with the compiled artifact and
different inputs mean different array lengths. Any gas figure in an earlier run section that rests
on a `*_FUZZ_*` mean should be re-measured before it is trusted.

**Correction to run `20261002T032856Z`, first item.** That run recorded
`Address.functionDelegateCall` as adopted at the owner's direction, on the grounds that a data-less
revert surfacing as `Errors.FailedCall()` is the clearer of the two errors, and recorded
`MC-FUZZ`'s expectation moving from `bytes('')` to that selector. The owner has reversed both. The
note stays in place because this file is append-only; `REG-01` above is the live statement.

**Correction to run `20261002T032856Z`, second item.** Fourteen `hashMemory` overloads and the four
`*Memory` converters were listed as dead code whose deletion would not shrink the hub. That remains
true, and they are now load-bearing for a second reason: the `T712-DIFF` properties that police
`OBS-01` and `ALLOC-01` hash through them.

**A behaviour change with no case pinning it.** `TransferTokens` now fires before any of an order's
transfers rather than after both legs, so a log consumer can attribute the `Transfer` events that
follow to an `orderHash` without buffering them, which `multicall` batching is what makes worth
having. Nothing in the suite reads the event's *position* in the log stream: the existing assertions
check its payload and that it is emitted once per order, and both hold at either position. Pinning
the order would be new coverage, not a carried baseline, and is not claimed here.

**One regression, named rather than rounded away.** `test_AUTH_03_witnessPinsTheCallList` costs 13
more gas than before this run. It is the residue of `malloc` being shared rather than inlined once
it gained call sites; every other deterministic case is unchanged or cheaper.

**Measured and rejected.** Each was verified against the `T712-DIFF` oracle first, so correctness
was never the reason:

- `optimizer_runs` above 2000. At 3000 the hub grows 194 bytes and
  `test_OWN_04_ownerCallRouterMustBeWhitelisted` costs **5.19%** more; 4000 and 6000 are worse
  again. The order paths move by −0.05% to −0.01%, so there is nothing to buy.
- `EfficientHashLib.free` on the hash arrays. Costs 100 bytes and returns ~34,600 gas of what
  `malloc` won: its guard only resets the free pointer when the buffer is still the top allocation,
  and the inner leaf hashes allocate above it during the loop, so it correctly declines to free
  while the guard is paid for on every call.
- Hand-writing the per-struct leaf hashes in place of `abi.encode`. Costs every rail between 1.4%
  and 3%, since an assembly block stops those small functions being inlined at call sites that run
  once per array member. The win in `OBS-01` is that an array hash runs once per array.
- `unchecked` on the 26 loop counters. Changes **nothing**: with metadata stripped the executable
  code is byte-identical, because `via_ir` already proves `i + 1` cannot overflow from `i < length`.

**These changes do not compose, so combinations were measured rather than summed.** `extractTargets`
and `gasUsages` each save bytes alone and cost 86 together; the five `bytes[]` sites regressed
fourteen order-path cases while inline and none once routed through one shared helper. In every
instance the cause was solc's inliner spending its budget differently, not the edited code: adding a
second `malloc` call site turned it from inlined into a shared function, and every caller then paid
a jump. Any further change here needs re-measuring as a whole.

## Run `20261006T134124Z`

Scope: no reshaping, no case ID changes. Two more allocation changes in `src/v2/types/**` and a
third measurement of the optimizer setting. `src/v1/**` and `test/v1/**` remain frozen.

The hub is **23,642** runtime bytes with **934** to spare, from 23,954 at the previous run. Code
alone, as before: no metadata trailer.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261006T134124Z/ALLOC-02` | The eight struct-array allocations drop `new` as well. A memory array of structs holds a pointer per element, and assigning a struct to an element builds a fresh struct and writes its pointer, so the bodies `new T[](n)` allocates and zeroes are discarded unread — the waste is per element, not merely the slot. Four private allocators hand back pointer slots: three in `ERC20TransferLib` for Permit2's shapes, one in `GenericCallLib` for `NativeTransfer`. They sit with their types rather than in `src/base/libraries/`, which must not import a Permit2 interface or a `src/v2` type | no case ID changes. `toPermitBatchTransferFrom` and `toSignatureTransferDetails` run on every Permit2 rail and `toAllowanceTransferDetails` on the delegated rail, so the whole suite is the check, against the **real Permit2** on the fork rather than a mock | `forge test`, `forge test --isolate` — **193 passed, 0 failed**; EIP-712 suite **28 passed**. 260 bytes freed and 57,252 gas off 63 of the 161 deterministic cases, none regressed. The premise was read off the optimised IR first: the element assignment compiles to `mstore(index_access(...), freshBody)`, a pointer write, not a copy into the pre-allocated body |
| - [x] | - [ ] | `20261006T134124Z/CD-01` | Three loops over a `calldata` array bound each element to a `memory` local, which copies the struct out of calldata per element to read two of its fields. They bind `calldata` now, as every other loop in `src/v2/types/**` already did | no case ID changes — `toPermitBatchTransferFrom`, `toSignatureTransferDetails` and `toAllowanceTransferDetails` in `src/v2/types/ERC20Transfer.sol`. The `*Memory` twins are untouched: their source is already memory, so the binding copies a pointer and not a struct | `forge test`, `forge test --isolate` — **193 passed, 0 failed**. 52 bytes freed and 15,741 gas net: the Permit2 rails drop 1,200 to 1,820 each, against 19 cases on the delegated and native paths costing 34 to 51 more |

### Notes for this run

**Why the struct arrays were passed over at the previous run, and why that was wrong.** They were
recorded as needing a custom allocator to wire `n` struct pointers. No wiring is needed: the
assignment writes its own pointer, so an allocator that returns bare slots is sufficient and the
pre-allocated bodies were never read. That made these the most wasteful of the allocations rather
than the hardest, and they were the largest single win of either run.

**The memory layout rule this turns on,** since it is not what the ABI encoding suggests. In memory
an element is stored inline only when it is a value type that fits a word: `uint256[]`, `bytes32[]`
and `address[]` are flattened, which is what lets `OBS-01` hash the data region in place and
`asAddressArray` cast for free. A struct is a reference type there and stored by pointer **even when
every field is static and its size is known at compile time**. Calldata and storage flatten such a
struct; memory does not. A probe confirmed it: for `uint256[]` and `bytes32[]` the slot holds the
value, while for a two-word static struct the slot holds a memory offset and the value is one hop
away. One consequence worth keeping: ABI-encoded bytes cannot be reinterpreted as a `T[] memory` of
structs, which is why `abi.decode` must walk the encoding, and why staying in `calldata` — `CD-01` —
costs nothing.

**The optimizer setting was measured a third time and still holds at 2000.** With 934 bytes spare
size is no longer the constraint, so this is a gas choice. At 3000 the deterministic cases cost
202,646 more gas and `OWN-04` 5.20% more, at 4000 500,357 and 5.17%, while the order paths move
between −0.05% and −0.01%. Three sweeps across three quite different states of `src/` have now
agreed, so 2000 reads as an optimum rather than an artifact of one of them. A 6000 leg reported an
implausible test count and wrote no snapshot; it was not pursued, 3000 and 4000 being decisive.

**`new T[](` no longer appears anywhere in `src/v2`.** Every allocation goes through an allocator
that leaves memory the code is about to overwrite alone: eight `EfficientHashLib.malloc`, three
`DynamicArrayLib.malloc`, five `DynamicArrayLibExt.malloc`, and the eight struct slots above.

## Run `20261006T172638Z`

Scope: no change to `src/**` or `test/**`. This run corrects the evidence recorded for the
optimizer setting at run `20261006T134124Z` and records which instrument to use for gas in this
repository. The hub is unchanged at **23,642** runtime bytes with **934** to spare, and the suite
unchanged at **193**.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261006T172638Z/MEAS-01` | The optimizer setting re-measured from the hub's own per-entry gas rather than from test totals. `multicall` returns `gasUsages`, taken inside the hub as `gasStart - gasleft()` around one delegatecall, so it cannot see mock deployment, harness framing or fuzz inputs. Against that, 500 to 2000 is worth 351 gas on a cold execution order and 84 on an empty `forwardCalls`; above 2000 the hub saves 39 gas at 3000 and 54 at 4000, and 6000 is identical to 4000. **2000 holds**, now because the remaining gain is 0.03% of an order against 194 to 495 bytes, not because higher settings cost gas | `MC-07` `test_MC_07_gasIsMeasuredPerEntry` — `test/v2/Guards.t.sol` — is the standing case for the figures themselves. The measurement above used a throwaway probe batching an empty `forwardCalls` with two execution orders, read at five settings and then removed | `forge test`, `forge test --isolate` — **193 passed, 0 failed** at 500, 2000, 3000, 4000 and 6000. Sizes: 21,747 / 23,642 / 23,836 / 23,987 / 24,137 |

### Notes for this run

**Correction to run `20261006T134124Z`.** Its optimizer note records 3000 as costing 202,646 more
deterministic gas with `OWN-04` 5.20% worse. Both figures are of the test harness, not the hub.
`compilation_restrictions` pins `src/v2/KSAllowanceHubV2.sol` to the `runs-N` profile, and that
profile reaches every file that imports the hub — which is the whole test tree and its mocks. At
3000 `RouterMock` deploys 2,151 bytes rather than 1,900, and each in-body deployment pays the
difference at 200 gas per byte. Tracing `ROUTER-01` at both settings shows it exactly: every
sub-call flat, the hub call itself 77,265 against 77,259 — six gas **cheaper** at 3000 — and
`new RouterMock` 462,839 against 515,393, which is 52,554 of the 52,588 the case moved. The
conclusion of that note survives; its evidence does not.

**`forge test --gas-report` is not comparable across builds either, unless the fuzz cases are
excluded.** Over the whole suite it reported `executeOrderWithPermit2Signature`'s median falling
60,755 gas between 2000 and 3000 while its min moved 0 and its max 141, which no uniform shift can
produce: the fuzz cases contribute most of the calls and their inputs vary with the artifact. Run
with `--no-match-test 'Fuzz|FUZZ'`, call counts identical, the four entry points move between 15 and
45 gas.

**So three instruments each have a failure mode, and only one of them does not.** A test's total gas
carries mock deployment cost, which moves with the hub's own size. A fuzz mean is not comparable
between builds at all. A gas report inherits the fuzz problem unless those cases are excluded. The
figures `multicall` already returns carry none of this, and are what gas accounting was moved into
`multicall` for. Any gas claim in an earlier run section that rests on a test total or a fuzz mean
should be re-measured against them before it is relied on.

## Run `20261007T032617Z`

Scope: the two all-static leaf hashes read their struct's calldata words directly, four new cases
hold the invariant that makes that sound, and the optimizer setting moves to 3000. `src/v1/**` and
`test/v1/**` remain frozen. The hub is **23,717** runtime bytes with **859** to spare.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261007T032617Z/HASH-01` | `ERC20TransferLib.hash` and `ERC721TransferLib.hash` take their three member words straight from calldata with one `calldatacopy` instead of `abi.encode`. For a struct whose members are all static the calldata region already **is** the EIP-712 member encoding, so the digest is unchanged — established by the oracle, not the reasoning. The words are copied **unmasked**, where `abi.encode` masks each field on read, and that read is also what rejects a word carrying dirty high bits | `T712-DIFF` `testFuzz_T712_DIFF_erc20Transfer` / `_erc721Transfer` reach the calldata variant through an external call, so they compare it against the memory variant on every input — which is why both `*Memory` twins stay on `abi.encode` rather than being converted with them | `forge test`, `forge test --isolate` — **197 passed, 0 failed**; EIP-712 suite **28 passed**. 132 bytes freed; 413 gas per ERC20 or ERC721 leg, flat from 1 leg to 20 |
| - [x] | - [ ] | `20261007T032617Z/DIRTY-01` | What makes `HASH-01` sound is that settling an order reads the same fields through Solidity, and Solidity validates a calldata `address` **on access** rather than at decode: a parameter behind a `calldata` struct or array is checked the moment a field is read, and not at all if none is. A revert anywhere unwinds the frame, so a digest taken from dirty words is never observable — but only while some reader remains. These four cases hold that on every rail, submitting the dirty payload first and the identical clean payload second, so the refusal is attributable to the dirtied word rather than to anything else the payload carried | `DIRTY-01..04` — `test/v2/DirtyCalldata.t.sol`, one per rail, over `_assertDirtyTokenWordIsRefused` in `test/v2/base/HubBase.sol` | `forge test`, `forge test --isolate` — **4 passed**, 197 overall. Non-vacuity: each case's clean leg settles, so a case cannot pass by submitting a payload that was malformed anyway |
| - [x] | - [ ] | `20261007T032617Z/BUILD-02` | `optimizer_runs` for the hub moves from 2000 to 3000, and `cbor_metadata` is no longer disabled | no case ID changes | `forge test`, `forge test --isolate` — **197 passed** at 3000. Costs 207 bytes — 194 for the setting and 13 for the metadata trailer returning — against **39 gas** per execution order, measured from the figures `multicall` returns |

### Notes for this run

**Where the 413 gas comes from.** Three reads of a calldata field each repeat the index bounds
check, the offset arithmetic, the `calldataload` and the validation, and the compiler shares almost
none of it: reading one slot five times costs 344 gas against 421 for five different slots, so only
about 18% is eliminated. Calldata is immutable for the life of a call, so every check after the
first is provably redundant; solc simply does not remove them. About 15 gas of the 413 is instead
the memory `abi.encode` grows for a buffer it hashes once and never reclaims, which is why the
saving creeps from 413 at one leg to 415 at twenty rather than staying exactly flat.

**Why the free memory pointer and not the scratch space.** A four-word hash spans `0x00`–`0x80`, and
only `0x00`–`0x40` is scratch, so the alternative writes the free memory pointer and the zero slot
and must restore both. That is sound — Solady's `ECDSA.recover` does exactly it under
`memory-safe-assembly` — but it costs 14 bytes more than reading `mload(0x40)` and leaving it alone,
because the save and restore cost about what the load saved. Writing those slots **without**
restoring them, and dropping the annotation to make that honest, costs 876 bytes: the annotation is
what lets solc keep optimising memory across the contract. `EfficientHashLib` draws the same line,
using the scratch space only while a hash fits in two words.

**A compiler limit worth knowing about.** Adding both fulfillment cases to `FulfillOrderTest`
produces a solc **internal compiler error** under `via_ir`. Either alone compiles; both together do
not, and the error names no source location. That contract is at a limit, which is why
`DIRTY-01..04` live in a file of their own rather than beside the rails they exercise. The next case
added to `FulfillOrderTest` may hit the same wall with nothing to go on.

**Measured and not taken.** `GenericCallLib.hash` can copy its two static words and keep
`keccak256(self.data)` for the third, worth 46 bytes and 243 gas per router call. It is left out
because `router` and `value` would stop being masked by the hash while no case dirties a `router`
word — the invariant would be argued rather than held. It wants a `DIRTY-05` first.

## Run `20261007T110305Z`

Scope: the struct is now the source of truth for every signed type, Permit2's included, and no hand-
written EIP-712 type string for a hub type remains in the suite. `src/v1/**` and `test/v1/**` remain
frozen. No production code changed: `forge build src` reports no change, and the hub is still 23,717
runtime bytes.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261007T110305Z/712-02` | The Permit2 signed type is declared as a struct and hashed from the schema `forge bind-json` derives from it, replacing the hand-rolled mirror of Permit2's layout. `PermitBatchWitnessTransferFrom` is declared twice, once per witness, because Permit2 gives both variants the same type name | `T712-SCHEMA-PERMIT2` in `test/v2/types/SchemaAudit.t.sol`; `test/base/types/Permit2{Execution,Fulfillment}Witness.sol`, `test/base/types/TokenPermissions.sol`, `SchemaHash.permit2{Execution,Fulfillment}Witness` | `forge test` |
| - [x] | - [ ] | `20261007T110305Z/712-03` | The last seven hand-written type strings are gone. `AuthDelegation` and `SessionKey` hash from their schemas; `SessionApproval` takes its typehash from its schema, keeping the field signature production uses. Five `T712-*` rows that compared a production typehash against a transcription are deleted as duplicates of the schema audit, which covers all thirteen | `T712-08b`, `T712-09`, `T712-10` reshaped; `T712-04..08` deleted; `test/base/V2TestBase.sol` 425 -> 383 lines | `forge test` |
| - [x] | - [ ] | `20261007T110305Z/BIND-01` | `forge bind-json` regeneration is a fixed point, not a one-shot, and the `[bind_json] include` set in `foundry.toml` is what makes it reproducible. The CI guard added in `ecf7df5` is sound because the committed bindings already sit at the fixed point | no case ID changes; `utils/JsonBindings.sol` at 17 schemas | `forge bind-json && git diff --exit-code utils/JsonBindings.sol` |

### Notes for this run

**`forge bind-json` converges rather than completing.** The generated file is itself compiled and
imports the types it binds, so a type added to the include set appears only on the *following* run:
the first run compiles a tree in which nothing imports it yet. Deleting `utils/JsonBindings.sol`
before regenerating makes this worse, because that removes a project file the types are reached
through, and the run then emits a subset. Run it twice after changing the set, leave the output in
place, and the result is byte-identical on every run after that — verified 6/6 on the previous set
and 3/3 on this one. An earlier reading of this behaviour as nondeterminism in the tool was wrong,
and was an artefact of deleting the file between runs.

**The colliding type name is handled, not dropped.** Permit2 hardcodes the name
`PermitBatchWitnessTransferFrom` for both witness variants, so the two declarations collide. `bind-
json` suffixes them `_0` and `_1` in discovery order and emits both. Which suffix is which is not
assumed: `T712-SCHEMA-PERMIT2` asserts each against the stub Permit2 prepends plus the witness
string the hub passes, so a swap fails there, and swapping them by hand was confirmed to fail.

**Why Permit2's own constants are on the expected side and its functions are not.** The signing
helpers read `_PERMIT_BATCH_WITNESS_TRANSFER_FROM_TYPEHASH_STUB`, `_TOKEN_PERMISSIONS_TYPEHASH` and
`_PERMIT_BATCH_TRANSFER_FROM_TYPEHASH` from the vendored `test/libraries/PermitHash.sol`. Those are
Permit2's spec and name no hub type, so they carry no circularity. `hashWithWitness` still does,
because the witness type string is its parameter, and stays unused.

**`SessionApproval` keeps a typehash rather than a struct hash.** Production hashes it from a key
that is already hashed, and `T712-10` uses a key hash of its own choosing that is no real key's
hash. Hashing the struct through the cheatcode would have forced that case to supply a real
`SessionKey` and quietly narrowed what it pins, so only the typehash is derived.

**Replacing an oracle is where coverage disappears quietly, so each conversion was mutation-
tested.** Reordering the referenced types inside the production witness type string fails
`T712-SCHEMA-PERMIT2`; swapping `nonce` and `deadline` in `AuthDelegationLib.hash` fails `T712-08b`;
hashing a session key's `publicKey` length instead of its content fails `T712-09`. The deleted
`T712-04..08` rows were duplicates in the strict sense that the schema audit asserts the same
equality with a mechanically derived string in place of a transcribed one.

## Run `20261007T111320Z`

Scope: `relayer` and `solver` are enforced on the delegated rails, which is where they were declared
but never read. One production change, in `KSAllowanceHubV2` only. `src/v1/**` and `test/v1/**`
remain frozen. The hub is **23,921** runtime bytes with **655** to spare, up 204 from the fix.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261007T111320Z/SUBMIT-01` | **Production fix.** The two delegated entry points now refuse a caller who is neither the `relayer`/`solver` the order names nor the owner, unless the order left the field open. The pin was enforced on the Permit2 rails only, so an order naming one relayer could be submitted by anyone holding a valid credential | `ORD-02b`, `ORD-03b` in `test/v2/SubmitterPinning.t.sol` | `forge test` |

### Notes for this run

**What the gap was.** `ExecutionOrder.relayer` and `FulfillmentOrder.solver` are documented as who
may submit an order, without qualification, and the struct field is covered by the order hash either
way. `executeOrderWithPermit2Signature` and `fulfillOrderWithPermit2Signature` read it; the two
delegated entry points never did. The field was therefore advisory on half the surface: an owner who
named one relayer got no narrowing at all from naming it, as long as the submitter could satisfy the
authenticator.

**Why the authenticator cannot be the place this is checked.** It receives the whole order, so a
particular authenticator could compare the submitter itself, and `SessionOrderAuthenticator` does
not. Leaving it there would make the guarantee a property of whichever authenticator an owner
happened to delegate rather than of the hub, and `IOrderAuthenticator` is an open interface. The hub
reads the pin itself, and the interface NatSpec now says so — it previously claimed the hub checks
only the delegation.

**The owner is not bound by the field.** `msg.sender == owner` short-circuits ahead of the check,
which is what the Permit2 rails already do. The field exists to bound everybody else, and an owner
acting for themselves has nothing to be bound to. The last leg of each new case settles an owner-
submitted order that names a different relayer, so this carve-out is pinned rather than assumed.

**The gate is read before the credential,** so an unnamed submitter is refused as such even when the
credential it presents could never have passed. The third leg of each case submits a one-byte
signature and still expects `UnauthorizedRelayer`/`UnauthorizedSolver`, which is what fixes the
ordering rather than leaving it to whichever check happens to run first.

**Both new cases fail against the pre-fix hub** with `next call did not revert as expected` — the
stranger settled the pinned order — and pass after. That direction was checked explicitly, because
the rest of the suite passes unchanged either way: nothing existing exercised a pinned relayer on a
delegated rail, which is how the gap survived `ORD-02` and `ORD-03`.

**A codeless authenticator is not a bypass.** `_checkDelegation` permits `address(0)`, and a
stranger passing it would reach `IOrderAuthenticator(address(0)).authenticateExecution`. That
reverts: solc emits an `extcodesize` check for the call, so it fails with `call to non-contract
address` rather than succeeding on empty returndata. Verified against both the pre-fix and post-fix
trees before this fix was written, since the fix would otherwise have been the only thing standing
between a stranger and an open order.

**`GenericCallLib.hash`'s partial `calldatacopy` is dropped,** not deferred. The previous run
recorded it as wanting a `DIRTY-05` first; it is no longer intended, and the 46 bytes and 243 gas
per router call it was worth are left on the table.

**These cases live in `test/v2/SubmitterPinning.t.sol`** rather than beside `ORD-02` and `ORD-03`,
because `FulfillOrderTest` produces a solc internal compiler error under `via_ir` when another case
joins it, as the previous run recorded.

## Run `20261007T114314Z`

Scope: a nonce belongs to the signer of the data it guards. `UnorderedNonce` keys by namespace and
keeps an address overload, so the call sites that were already right read as they did and the diff
is the two that moved: `KSAllowanceHubV2` and `SessionOrderAuthenticator`. `src/v1/**` and
`test/v1/**` remain frozen and do not use this base. The hub is **23,907** runtime bytes with
**669** to spare, 14 fewer than before the change.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261007T114314Z/NONCE-06` | **Production change.** `UnorderedNonce` keys its bitmap by a `bytes32` signer namespace rather than by an address, and each nonce now burns against whoever signed the data it guards: the approver for a route, the session key for an order, the owner for a delegation or a key approval. Two kinds of signed data in one contract no longer collide on a number | `NONCE-06`, `NONCE-07` in `test/v2/NonceNamespace.t.sol`; `MC-06` split in two | `forge test` |

### Notes for this run

**Where each nonce now lands, and who signs.** `AuthDelegation` and `SessionApproval` are verified
against the owner and keep the owner's namespace, which is what they always had. `SolutionApproval`
is verified against `order.solutionApprover` and moves there. Both order types are verified against
the session key and move to its hash, which the two `authenticate*` paths already had in hand for
the approval lookup.

**The collision this removes.** Each contract held two kinds of signed data under one owner-keyed
bitmap, so unrelated signatures competed for the same numbers: spending 7 as the owner blocked a
session key's order with nonce 7, and spending 9 as the owner blocked an approver's route with nonce
9. `NONCE-06` and `NONCE-07` spend the number in the owner's namespace first and then settle
somebody else's signature carrying it. Keying either one back to the owner fails them with
`NonceAlreadyUsed()`, so they pin the collision rather than restating the mapping.

**An order nonce is now spendable once per session key, and that is intended.** The order digest
does not include the key, so two approved keys sign the same digest and each has a namespace of its
own; the identical order settles once per key, where one owner-keyed bitmap used to stop the second.
An approved key already acts on the account with the owner's authority, so a second key authorising
the same transfer is the owner authorising it twice. This is a property of approving a key, not of
how the nonce is keyed.

**The owner can no longer revoke a single pending key-signed order,** because `revokeNonce` reaches
only the caller's own namespace. That follows from the same thing: the lever against a key is the
key, and revoking it withdraws the authority behind every order it signed.

**`MC-06` splits in two,** which is the clearest statement of the change in the suite: the batch's
session approval and its order used to be one assertion over one bitmap, and are now one assertion
per namespace — the approval against the owner, the order against the key.

## Run `20261007T125149Z`

Scope: the bound Permit2 declarations move into the two witness files, which makes the `[bind_json]`
file set two `src` patterns and nothing else. No behaviour changes and no code is emitted: the hub
is still **23,907** runtime bytes with **669** to spare.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261007T125149Z/BIND-02` | The two `PermitBatchWitnessTransferFrom` declarations move from `test/base/types/` to the witness files they wrap, and `TokenPermissions` comes from `ISignatureTransfer` instead of a redeclaration. Supersedes the file paths named in run `20261007T110305Z/712-02` | `T712-SCHEMA-PERMIT2` unchanged; declarations now in `src/v2/types/{Execution,Fulfillment}Witness.sol` | `forge test` |

### Notes for this run

**Why the declarations moved.** The bindings guard failed on CI and nowhere else: the runner's
regenerated file came back without `schema_TokenPermissions` or either
`schema_PermitBatchWitnessTransferFrom` variant, which are exactly the three that were declared
under `test/`. Eliminated with evidence: stale local artifacts (a pristine tracked-only checkout
emits all of them), an uncompiled test tree (the check was moved into the test job, which had
already run the suite, and it still failed), missing or ignored files (committed, and the suite
imports them), toolchain drift (`forge 1.8.3` on the runner), and local environment overrides
(none). What remains is that `**/test/base/types/*.sol` matches nothing there while the two `src`
patterns match, or that the whole `include` is ignored there and the surviving schemas come from a
fallback over `src`. Both are answered by declaring the types under `src`, which is why this was
preferred over guessing at glob forms, each of which costs a CI round trip to test.

**Where they live now.** Each variant sits beside the witness it wraps, so the collision that forced
two files is resolved by files that already had to exist. The suffixes still follow discovery order
and still come out `_0` for execution and `_1` for fulfillment, and `T712-SCHEMA-PERMIT2` pins which
is which rather than trusting it.

**`TokenPermissions` carries no schema and needs none.** It belongs to `ISignatureTransfer`, which
the hub already imports, so redeclaring it was redundant; being outside the bound file set it gets
no constant of its own. Both Permit2 schemas quote its `encodeType` in full as a referenced type, so
the two assertions that compare those complete strings are what pin it. The standalone assertion
against `PermitHash._TOKEN_PERMISSIONS_TYPEHASH` is dropped with it; that constant is Permit2's own
and the witness-free rail exercises it against the real Permit2 on the fork.

**The guard runs in the build job.** Every bound type is under `src`, which `forge build src
--sizes` compiles, so the check sits directly after it. It passed through the lint job, which
compiles nothing, and the test job, which compiles far more than the bindings need; the build job is
the one whose output the bindings are derived from. Verified by running that job's two steps against
a pristine tree with nothing pre-built.

**Struct declarations emit no code,** so the hub's size is unchanged at 23,907 bytes. Regeneration
is idempotent and a pristine tracked-only tree reproduces the committed file byte for byte at 16
schemas.

## Run `20261007T180905Z`

Scope: the order carries the account it draws on. `KSAllowanceHubV2`, both order types,
`SolutionApproval`, `IOrderAuthenticator` and `SessionOrderAuthenticator`. `src/v1/**` and
`test/v1/**` remain frozen. The hub is **24,081** runtime bytes with **495** to spare, 174 more than
before.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261007T180905Z/ORDER-01` | **Production change.** `owner` becomes the first member of {ExecutionOrder} and {FulfillmentOrder}, so the signed order names the account it draws on. The four order entry points lose their `owner` argument, as do `IOrderAuthenticator`'s two `authenticate*` functions and the hub's `_settleExecution`, `_settleFulfillment` and `_approveSolution` | no case ID changes; 106 call sites, 4 struct literals, 2 authenticator mocks and 3 hand-written ABI signature strings updated | `forge test` |
| - [x] | - [ ] | `20261007T180905Z/ORDER-02` | `SolutionApproval` drops its own `owner` member, which `orderHash` covers. `checkDelegation` moves ahead of `guardNativeSpend` on both delegated entry points | `T712-09`, `T712-SCHEMA` unchanged; `SolutionApprovalLib.hash` and `hashMemory` lose a parameter | `forge test` |

### Notes for this run

**What the 174 bytes buy, and where they went.** Adding the member and dropping the argument cost
254. Hoisting `order.owner` into a local recovered only 10, so the cost is the extra member in two
typehashes and the calldata offsets rather than repeated loads, and the local was not kept. Dropping
the redundant `owner` parameters from the authenticator interface and the three hub helpers
recovered 60, and `SolutionApproval` losing its own member another 20.

**The Permit2 witness type strings are untouched.** {ExecutionWitness} and {FulfillmentWitness} are
projections of an order rather than the order itself, so neither their `encodeType` nor the strings
the hub hands Permit2 move.

**`ORD-04` covers the member on the delegated rail,** beside the submitter cases: the same signature
is refused against another account that approved the same key, then settles against the one it
names. The repointed leg runs first, because the authenticator burns its nonce ahead of the
signature check and the refusal rolls that back, leaving the second leg the same number to spend.

**`checkDelegation` runs before `guardNativeSpend`,** so an authenticator the owner never delegated
is refused before any native-spend accounting is set up.

## Run `20261007T181946Z`

Scope: test files only. No production code and no case was added, removed or changed; the suite is
the same 191 cases before and after. Every file is now named for what it holds, and no two share a
name.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261007T181946Z/GROUP-01` | Four renames: `Relay`→`Forwarder` (holds `FWD`/`PF`), `SubmitterPinning`→`OrderParties` (`ORD-02b..04`), `DirtyCalldata`→`CalldataHygiene` (`DIRTY`), and `authenticators/types/Eip712`→`AuthenticatorEip712`, which ends two files sharing the name `Eip712.t.sol` | no case ID changes | `forge test` |
| - [x] | - [ ] | `20261007T181946Z/GROUP-02` | Two splits: `MC` leaves `Guards.t.sol` for `Multicall.t.sol`, and `NONCE` leaves `Delegation.t.sol` for `Nonces.t.sol`, which absorbs `NonceNamespace.t.sol` | no case ID changes | `forge test` |

### Notes for this run

**What the names were hiding.** `Guards.t.sol` held the whole batching surface, which is not a
guard; `Delegation.t.sol` held the nonce bitmap, which has nothing to do with delegating;
`Relay.t.sol` named no entry point, while holding `forwardCalls` and permit forwarding; and two
different files were both called `Eip712.t.sol`, so a stack trace naming one was ambiguous.

**Which helpers moved with `MC`.** The USDC permit chain — `_usdcPermitCall`,
`_usdcDomainSeparator`, `_usdcNonce` and `L_PERMIT_TYPEHASH` — turned out to be reachable only from
`MC-01`, as did `S_UPDATE_AUTHENTICATION`, `_orderCalldata`, `_isPayableItem` and the `BatchFuzz`
struct, so all of them moved. `_executeAtDeadline`, `_fulfillAtDeadline` and `_nativeSpendLeg`
belong to `GUARD` and stayed. `AMOUNT`, `PREFUND`, `VALUE` and `ROUTER_ROLE` are one-line literals
both files need and are now declared in each.

**Two families are still split, by design.** `ORD` sits in `ExecuteOrder`, `FulfillOrder` and
`OrderParties`, which is a split by rail and then by the parties an order names. `T712` sits in
`types/Eip712`, `types/SchemaAudit` and `authenticators/types/AuthenticatorEip712`, which is a split
by subject. Neither is the accident that `NONCE` and `MC` were.

**`OrderParties.t.sol` is the file the earlier runs call `SubmitterPinning.t.sol`,** and
`CalldataHygiene.t.sol` the one they call `DirtyCalldata.t.sol`. Both still exist as separate files
for the reason those runs record: `FulfillOrderTest` produces a solc internal compiler error under
`via_ir` when another case joins it.

## Run `20261007T183512Z`

Scope: test files only, no case added or removed. Five hand-written function signatures give way to
`abi.encodeCall` and `.selector` on the interfaces that declare them.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261007T183512Z/ABI-01` | `initAuthentication`, `updateAuthentication`, `authenticateExecution`, `authenticateFulfillment`, `ksExecute` and `transfer` are named through their interfaces instead of transcribed signature strings. The six `permit` signatures stay literal | no case ID changes; `DEL-13..15`, `MC-06`, `AUTH-11`, `FWD-*`, `SET-*` | `forge test` |

### Notes for this run

**A transcribed signature only earns its keep when the name is ambiguous.** The six `permit`
constants share one name across six interfaces, so a selector there has to be named by its argument
list. Every other entry point in the suite has a unique name, and `abi.encodeCall(IFace.fn, (...))`
is checked by the compiler against the declaration. The two `authenticate*` strings carried the
whole order tuple and had to be hand-edited when the order gained a member, which is the failure the
transcription invited.

**This does not make the refusals circular.** `FWD-16` asserts that `forwardCalls` refuses these
selectors, so a selector the hub wrongly allowlisted would not revert and the case would fail,
wherever the expected value came from. What the transcription used to guard — that the string names
a function that exists — the compiler now guarantees, which is why the three
`_assertReachesTheHubOnlyGate` legs no longer carry that argument and state only what they still
hold: the refusal is the forwarder's own.

## Run `20261007T183815Z`

Scope: a coverage check. No code changed and no case was added; this run exists to replace what
earlier runs record as an unresolved coverage gate.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261007T183815Z/COV-01` | `forge coverage --ir-minimum` runs. The hub reports **100% branch** (17/17) and **100% function** (13/13) coverage; `AuthDelegator` is 100% throughout and `CallsForwarder` 100% on branches and functions | no case ID changes | `forge coverage --ir-minimum --report summary` |

### Notes for this run

**The gate is closed, with a caveat.** Earlier runs record `forge coverage` as not running at all.
Plain mode still fails, with stack-too-deep in `lib/ks-common-
sc/src/base/ManagementRescuable.sol:63`, which is a vendored dependency. `--ir-minimum` now
completes, where it previously failed in the analyser on the `erc7201` builtin.

**Its line attribution is not trustworthy here, so the line percentages should not be read as
gaps.** `--ir-minimum` compiles with different codegen from the profile the suite runs under, and
the mapping drifts: it reports `KSAllowanceHubV2`'s constructor body uncovered though every `setUp`
deploys the hub, the first statements of `forwardCalls` and `multicall` uncovered though 29 cases
call them, `PackedBits.pos` uncovered though `PB-02` pins it, and the whole of
`SessionOrderAuthenticator.constructor` uncovered though the authenticator is deployed in every
authenticator case. Branch and function counts held up under spot checks; line counts did not.

**The only functions nothing calls are the four `*Memory` conversions in `ERC20Transfer.sol`** —
`toPermitBatchTransferFromMemory`, `toSignatureTransferDetailsMemory`, `extractTargetsMemory` and
`toAllowanceTransferDetailsMemory`. They are the integration surface for a caller holding an order
in memory, they are `internal` and uncalled so they carry no bytecode, and they are deliberately not
covered: a test over code no production path reaches would raise the percentage without testing
anything. They are why `ERC20Transfer.sol` reads 56%.


## Run `20261009T042147Z`

Scope: the two-tier key rails in `SessionOrderAuthenticator`. The owner's rail keeps its payload and
every existing case, so this run is additive: it covers the new master-key rail of
`updateAuthentication` and session-key resolution in `authenticate*`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261009T042147Z/TIER-01` | A master key approves a session key, which then authenticates on both order rails; the grant lands in `sessionKeyMaster` and not in `masterKeys`, and a master's revocation of its own session key clears it | `SV-TIER-01`, `SV-TIER-01b`, `SV-TIER-09`, `SV-FUZZ-TIER`; `test/v2/authenticators/SessionOrderAuthenticator.t.sol` |`forge test --match-path 'test/v2/authenticators/SessionOrderAuthenticator.t.sol'` |
| - [x] | - [ ] | `20261009T042147Z/TIER-02` | Who may grant a session key, and how far: a session key and an unapproved key are both refused `MasterKeyNotApproved`, and `SessionKeyOutlivesMasterKey` holds at the expiry boundary — equal passes, one second longer does not | `SV-TIER-02`, `SV-TIER-03`, `SV-TIER-05`; same file |`forge test --match-path 'test/v2/authenticators/SessionOrderAuthenticator.t.sol'` |
| - [x] | - [ ] | `20261009T042147Z/TIER-03` | The cascade: revoking a master refuses every session key under it with `SessionKeyNotApproved` and re-approving the identical credential revives them; a key holding both grants resolves through its master | `SV-TIER-04`, `SV-TIER-10`; same file |`forge test --match-path 'test/v2/authenticators/SessionOrderAuthenticator.t.sol'` |
| - [x] | - [ ] | `20261009T042147Z/TIER-04` | What the master's signature covers and where its nonce lands: a wrong signer and an approval bound to another owner are both refused, and the nonce burns in the master key's namespace rather than the owner's or the session key's | `SV-TIER-06`, `SV-TIER-07`, `SV-TIER-08`; same file |`forge test --match-path 'test/v2/authenticators/SessionOrderAuthenticator.t.sol'` |
| - [x] | - [ ] | `20261009T042147Z/OBS-01` | `SessionKeyApproval`, the type a master key signs, against the `encodeType` its own struct declares | `T712-11`; `test/v2/authenticators/types/AuthenticatorEip712.t.sol`, `test/v2/types/SchemaAudit.t.sol` |`forge test --match-path 'test/v2/authenticators/types/AuthenticatorEip712.t.sol'` |
| - [x] | - [ ] | `20261009T042147Z/FLOW-01` | The no-signing flow end to end: a relayed master-rail approval through `forwardCalls`, and one `multicall` batch that mints a fresh ephemeral key and spends on it in the same transaction | `FWD-20`, `MC-08`; `test/v2/Forwarder.t.sol`, `test/v2/Multicall.t.sol` |`forge test --match-test 'test_MC_08|test_FWD_20'` |

### Notes for this run

**The owner's rail did not move, which is why every earlier case still stands.** Its payload is
still `abi.encode(key, approved)`; the master key's rail adds a third member and is told apart by
the first key's offset, so the 191 cases from earlier runs pass unchanged against the new source.
No task-start assertion or input domain was altered.

**`SV-06b`'s rationale was corrected, not its assertions.** It used to say the two `authenticate*`
entry points duplicate each other; they now share one private `_authenticate`, so what the
fulfillment case constrains beyond `SV-06` is the hub-side wiring. The case and its oracles are
unchanged.

**Coverage reports two misses on the authenticator, and both are attribution artifacts.**
`--ir-minimum` gives 90% branches (9/10) and 83% functions (5/6), naming the `verify` arm at
`SessionOrderAuthenticator.sol:136` and the constructor. Deleting that arm's body makes `SV-TIER-06`
and `SV-TIER-07` fail, so it executes; `SV-DOMAIN` asserts the EIP-712 name and version that only
the constructor writes, so the constructor runs. The 65% line figure for this file is the same
mis-attribution the `20261007T183815Z/COV-01` notes record for the hub — the assembly key decode at
lines 65 and 114, `_useUnorderedNonce(owner, nonce)` at line 100, and `data.decodeBytes(1)` at line
184 are all reported uncovered though every case in the batch runs them.

**Each new case was mutation-checked against the production line it is there for.** Writing the
grant into `masterKeys` instead of `sessionKeyMaster` fails `SV-TIER-01` and `SV-TIER-02`; dropping
the expiry bound fails `SV-TIER-05`; ignoring `sessionKeyMaster` in `_authenticate` fails
`SV-TIER-01` and `SV-TIER-01b`; burning the nonce against the owner fails `SV-TIER-08`.

**The refusal says which tier failed.** `AuthKeyNotApproved` split into `MasterKeyNotApproved`, for
a key presented as a master key that the owner never approved, and `SessionKeyNotApproved`, for a
session key whose own grant stands while the master key it names does not. The latter carries that
master key's hash, so the refusal says which credential to re-approve rather than leaving the
holder to read `sessionKeyMaster` for it. Both are pinned, not merely raised: swapping the two
reverts fails 18 cases on the payload, and naming the session key's own hash in place of its
master's fails `SV-TIER-04` and `SV-TIER-10`. A master key's revocation of its own session key clears the grant, so that key
then reads as `MasterKeyNotApproved` — it has no standing of any kind left.

## Run `20261009T100830Z`

Scope: the V2 fixture stops forking mainnet. Permit2 is deployed from its checked-in creation code
and the four mainnet tokens give way to mocks, so the suite makes no network call. No case was
added or removed beyond the two that guard the artifact.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261009T100830Z/ART-01` | The checked-in Permit2 creation code is the canonical deployment's: Permit2 was created by the deterministic deployer, so recomputing CREATE2 over the deployer, the salt and the artifact reproduces `0x0000...22D473`. Deploying it locally yields a working contract that scopes its own EIP-712 domain | `ART-01`, `ART-02`; `test/base/Permit2Artifact.t.sol` | `forge test --match-path 'test/base/Permit2Artifact.t.sol'` |
| - [x] | - [ ] | `20261009T100830Z/FIX-01` | Every V2 batch runs on a local chain: `_deployPermit2` replaces `_forkMainnet`, `token18` and `token6` replace WETH and USDC, and a DAI-flavoured mock replaces the real DAI that `PF-02` relayed a permit to. `_asEoa` is gone with the fork that needed it | no case ID changes; all 195 V2 cases | `forge test --no-match-path 'test/v1/*'` |

### Notes for this run

**Permit2 is still the real contract.** `cast artifact` reconstructs creation code rather than
runtime code, so `vm.deployCode` runs the constructor and Permit2 computes its cached domain
separator and chain id for the local deployment — which `vm.etch` of mainnet's runtime code would
not have done. Generating the artifact with `cast artifact` needs an RPC tier that serves
`trace_transaction`, because Permit2 was CREATE2-deployed and its creation code sits in an
internal call; the deterministic deployer's transaction input is the salt followed by that code, so
`cast tx <hash> input` reaches it without tracing. `test/artifacts/README.md` records the recipe.

**The artifact needs no CI guard, because the suite proves it offline.** Permit2's address is a
CREATE2 of the deterministic deployer, a known salt and the creation code, so `ART-01` recomputing
that address from the checked-in bytes is a proof that they are the deployed code. A regeneration
job diffing against mainnet could not do better and would put the network back in CI.

**What the mocks cost.** The tokens were real WETH, USDC and DAI; they are now two
`ERC20Mock`s of 18 and 6 decimals and an `ERC20DaiPermitMock`. The rails never used any of them
as more than an ERC20, so nothing in the hub is less exercised — but `PF-02` and `MC-01` now
relay a permit to the suite's own transcription of the DAI and EIP-2612 flavours rather than to the
reference implementations. The signature still has to verify; what is lost is that the verifier is
somebody else's code. `PF-03` and `PF-04` already made this trade for both ERC-721 flavours.

**One ERC20 mock, not two.** A permit token behaves like a plain one, so `ERC20Mock` carries
EIP-2612 and a width of its own and serves every ERC20 the suite needs, the forwarder's permit
tokens included. `PermitTokenMocks` keeps only the flavours that are not plain EIP-2612: the DAI
permit, both ERC-721 drafts, the reentrant permit and the ERC-1155 seed.

**V1 is unchanged and still forks.** It keeps its own addresses and its own
`vm.createSelectFork`, so `RPC_1` remains a CI requirement for that batch alone.

## Run `20261009T103550Z`

Scope: the authentication payload gains a tier hint, and the two refusals carry a key hash rather
than a key. Behaviour changes on one point — a key holding both grants — so the case that pinned the
old precedence is reshaped rather than extended.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261009T103550Z/HINT-01` | `isSessionKey` in the authentication payload picks which mapping settles the key, so a master key costs one look-up instead of two. The hint is trusted for nothing: a key offered as the tier it does not hold finds no approval there and is refused, and both legs then settle under the tier they do hold | `SV-TIER-11`; `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | `forge test --match-test test_SV_TIER_11` |
| - [x] | - [ ] | `20261009T103550Z/HINT-02` | Each grant stands on its own tier: a key holding both is settled by whichever it is presented as, so revoking one route leaves the other, and the key dies only when both are gone. A master key granting itself resolves to its own approval on either tier | `SV-TIER-10`, `SV-TIER-10b`; same file | `forge test --match-test 'test_SV_TIER_10'` |
| - [x] | - [ ] | `20261009T103550Z/HINT-03` | The refusals say which key is at fault and carry its hash: `SessionKeyNotApproved` when nothing stands behind the presented key, and `MasterKeyNotApproved` naming the master when that master is the thing revoked | `SV-TIER-04`, `SV-TIER-09`, `MC-08` reshaped | `forge test` |
| - [x] | - [ ] | `20261009T103550Z/EXP-01` | An approval will not record a key whose expiry has already passed, on any of the three ways in — the hub's delegation path, the owner's rail and a master key's. Revocation of an expired key still lands, so stale state stays clearable. An expired master key can grant nothing: a session key inside its bound is expired with it, and one outside it breaks the bound | `SV-TIER-12`, `SV-TIER-12b`; `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | `forge test --match-test 'test_SV_TIER_12'` |
| - [x] | - [ ] | `20261009T103550Z/EXP-02` | A short authentication payload is refused on whichever gate it reaches: the key alone lands on the session tier and finds no master, the key with a tier reads a zero-length signature out of the key's own body, and only a whole payload truncated reaches the decoder's bounds check | `AUTH-13` reshaped; `test/v2/ExecuteOrder.t.sol` | `forge test --match-test test_AUTH_13` |

### Notes for this run

**What the hint saves, measured.** A master key authenticating an order went from 391,285 to
389,063 gas — one cold `SLOAD` and change. A session key pays 22 more for reading the flag. The
contract shrank 303 bytes to 12,451, because the two refusals now carry a `bytes32` rather than an
`AuthKey`, so neither revert path ABI-encodes a dynamic struct.

**The hint changes one behaviour, and improves it.** The caller names the tier, so a key holding
both the owner's grant and a master key's is settled by whichever it is presented as. Each grant
therefore stands on its own, where before the session grant took precedence and a master key could
mask a key the owner had approved directly. `SV-TIER-10` pinned the old precedence and now pins
the new independence.

**A revoked session key reads correctly now.** Earlier runs record that a session key whose master
had cleared its grant reported `MasterKeyNotApproved`, which was accurate but not the error a
holder would guess. With the tier named, that key reports `SessionKeyNotApproved` and a key whose
master was revoked reports `MasterKeyNotApproved` for that master.

**Mutation check.** Dropping the master look-up from the session branch — trusting the hint —
fails `SV-TIER-04` and `SV-TIER-10`, the two cases that cover a revoked master. The zero-grant
legs are unaffected by that mutation and are covered separately by `SV-TIER-11` and `MC-08`.

**Approving a key now checks its expiry, which it did not.** The call used to succeed and write a
key no order could ever present, so the holder learned of it only when a settlement was refused.
`_checkNotExpired` guards all four paths — the two approval rails, `initAuthentication`, and the
authentication path that already held the check inline. It sits behind the direction on both
approval rails, because an expired key must stay clearable. The master key needs no check of its
own: the bound on a session key's expiry, with this check, proves the master is live too.

**The tier flag sits between the key and the signature**, so the payload is
`abi.encode(AuthKey key, bool isSessionKey, bytes signature)`. That moved what word 1 means, which
`AUTH-13` had been reading as the signature's offset — see `EXP-02` for the three distinct ways a
short payload now fails.

## Run `20261019T050419Z`

Scope: the master-key rail's ordering and scoping, and the error payloads across V2. Two cases
change shape, one is added, and the expectations of the reshaped errors — in 46 cases — now
assert the whole payload.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261019T050419Z/SCOPE-01` | A master key may approve or revoke only a session key it approved, or one no key has approved yet. Another master key is refused both when approving the key under itself and when revoking it, with `SessionKeyApprovedByAnother` naming the presented and the expected master key; the approving master's own revocation then lands | `SV-TIER-13`; `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | `forge test --match-test test_SV_TIER_13` |
| - [x] | - [ ] | `20261019T050419Z/SCOPE-02` | The bound keeping a session key inside its master key's life applies on approval only. A key the bound refused on the way in can still be revoked through the same master | `SV-TIER-05` gains a revocation leg; same file | `forge test --match-test test_SV_TIER_05` |
| - [x] | - [ ] | `20261019T050419Z/ERR-01` | Every V2 error names its object, then the object's offending value, then what it was held against; values decoded from opaque bytes are always shown, fields the caller passed in plainly are not, and the four signature errors stay bare. Every expectation of those errors asserts the full payload | `AUTH-08`, `AUTH-13`, `DEL-02`, `DEL-05`, `DEL-12`, `FWD-16`, `GATE-01`, `GATE-02`, `GUARD-04`, `GUARD-06`, `LOCK-02`, `LOCK-03`, `MC-02`, `MC-06`, `MC-08`, `NONCE-04`, `NONCE-05`, `ORD-02`, `ORD-02b`, `ORD-03`, `ORD-03b`, `PF-06`, `PF-06b`, `SOL-04`, `SOL-05`, `SOL-06`, `SV-04`, `SV-05`, `SV-06`, `SV-06b`, `SV-07`, `SV-07b`, `SV-09`, `SV-11`, `SV-REV-01`, `SV-TIER-02`, `SV-TIER-03`, `SV-TIER-04`, `SV-TIER-05`, `SV-TIER-08`, `SV-TIER-09`, `SV-TIER-10`, `SV-TIER-11`, `SV-TIER-12`, `SV-TIER-12b`, `SV-TIER-13` | `forge test` |
| - [x] | - [ ] | `20261019T050419Z/ORD-01` | Every path checks a key's expiry straight after decoding it, before any hashing, storage read, nonce or signature, so an expired key is refused as expired whatever else is wrong with the call. Each case pairs the expired key with a second fault and then presents that same fault on a live key, which is refused for the fault; so the first refusal is about the order of the checks | `SV-ORD-01` owner's rail, ahead of a bad owner signature; `SV-ORD-02` master key's rail, ahead of an unapproved master key; `SV-ORD-03` authentication, ahead of an unapproved key; `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | `forge test --match-test test_SV_ORD` |

### Notes for this run

**A master key's reach is now its own approvals.** `sessionKeyMaster` was written without reading
it, so any approved master key could revoke another's session key, and could take one over by
approving it under itself. One read before the nonce closes both, on the master-key rail only; the
order-signing path is untouched. Removing the check fails `SV-TIER-13`.

**With that, the bound needs no check on revocation.** A master key can only revoke a session key it
approved, and the bound held when it did, since both expiries are part of the key hashes. Putting
the bound back on the revocation path fails `SV-TIER-05` on its new leg.

**The error payloads.** The rule came in two steps: show only what the caller did not pass in, and
always show the object of the error. Applied together, `owner`, `relayer` and `solver` leave
every payload they sat in, being plain parameters or decoded struct fields, while expiries and the
forwarder's selector stay because they are read out of opaque bytes. Errors that carried nothing now
name their object: the nonce and its namespace, the lock holder, the caller, the authenticator, the
amount overspent. The two expiry errors keep only the decoded expiries and no key hash, so neither
revert path hashes the key. The hub ends at 24,076 bytes, five under where this run began, the
dropped fields paying for the added ones; the authenticator is 12,609.

**The tests became stricter as a consequence.** Foundry matches an error with arguments only on its
whole payload, so every selector-only expectation of a reshaped error had to state its values, each
taken from the case's own variables and, for nonce namespaces, from `lNonceKey` and `_keyHash`.
Those expectations now pin which namespace collided, whose order held the lock and which entry the
forwarder refused, where before they pinned only that something did.

**Two notices were wrong and are fixed.** `NativeOverSpent` read "drawing on the contract's own"
with its noun missing, and `NonceAlreadyUsed` said a nonce is revoked "by its owner", which stopped
being true when namespaces became the signer's.

**Vocabulary.** Session keys are *approved*, not *granted*, throughout the source and the
`SV-TIER-*` cases; seven test functions are renamed to match, and every case ID is unchanged.
Role grants and Permit2 allowances keep the word, being the established terms for those.

**The order of the expiry checks is pinned.** Restoring each check to where it stood before this run
fails exactly its own case and no other: after the signature on the owner's rail fails `SV-ORD-01`,
after the master key's approval read fails `SV-ORD-02`, and after the tier lookup in authentication
fails `SV-ORD-03`.

**After `vm.warp`, the time is read with `vm.getBlockTimestamp()`.** Under `via_ir` the compiler
may fold `block.timestamp` across the warp: in `SV-ORD-03`, `block.timestamp + 1 hours` written
after the warp was folded into the identical expression computed before it, and the order went out
already past its deadline. The cheatcode is an external call the compiler cannot fold. All nine
other reads of `block.timestamp` after a warp, in `SOL-05`, `SV-07`, `SV-07b`, `SV-TIER-12`,
`SV-TIER-12b` and `SV-ORD-01..03`, passed only because those expressions happened not to be folded,
and now go through the cheatcode too.

## Run `20261019T073557Z`

Scope: `revokeNonce(AuthKey, uint256, uint256, bytes)` on the authenticator, through which a key spends one
of its own nonces by signing a `NonceRevocation`. The base `revokeNonce(uint256)` spends only the
caller's address namespace, which a key that is not an account cannot be.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261019T073557Z/NREV-01` | A key's signed revocation, submitted by anyone, spends the nonce in that key's namespace only. An order the key signed at that nonce is refused `NonceAlreadyUsed(keyHash, nonce)`; the owner's namespace is untouched and the key's next nonce still settles | `SV-NREV-01`; `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | `forge test --match-test test_SV_NREV_01` |
| - [x] | - [ ] | `20261019T073557Z/NREV-02` | A master key cancels a session key approval it signed and has not seen used, and the session key is never approved. A session key revokes in its own namespace, cancelling an order it signed, and leaves its master key's namespace alone | `SV-NREV-02`, `SV-NREV-03`; same file | `forge test --match-test 'test_SV_NREV_0[23]'` |
| - [x] | - [ ] | `20261019T073557Z/NREV-03` | The revocation must be signed by the key it names, for the nonce and deadline it names: another signer, a signature for another nonce, for another deadline, and a signature naming another key are each refused `InvalidRevocationSignature`, spending nothing. A submitted revocation cannot be submitted again | `SV-NREV-04`, `SV-NREV-05`; same file | `forge test --match-test 'test_SV_NREV_0[45]'` |
| - [x] | - [ ] | `20261019T073557Z/NREV-04` | A key revokes whether it was never approved, has had its approval withdrawn or has expired. A P256 key revokes through its own scheme, and a P256 signature for another nonce is refused | `SV-NREV-06`, `SV-NREV-07`; same file | `forge test --match-test 'test_SV_NREV_0[67]'` |
| - [x] | - [ ] | `20261019T073557Z/NREV-05` | Over the whole nonce domain, a revocation sets exactly the bit it names, in the key's namespace and not the owner's | `SV-FUZZ-NREV`; same file | `forge test --match-test testFuzz_SV_FUZZ_NREV` |
| - [x] | - [ ] | `20261019T073557Z/NREV-06` | The deadline is inclusive: a revocation submitted at its deadline spends the nonce, and one submitted a second later is refused `DeadlinePassed(deadline, currentTime)` and leaves the nonce free, so an order the key signs at that nonce afterwards settles | `SV-NREV-08`; same file | `forge test --match-test test_SV_NREV_08` |
| - [x] | - [ ] | `20261019T073557Z/T712-12` | `NonceRevocationLib.hash` matches the struct hash built from the bound schema, and the key, the nonce and the deadline each move the digest. `SchemaAudit` pins the typehash to `schema_NonceRevocation` | `T712-12` in `test/v2/authenticators/types/AuthenticatorEip712.t.sol`; `T712-SCHEMA` in `test/v2/types/SchemaAudit.t.sol` | `forge test --match-test 'T712_12\|T712_SCHEMA'` |

### Notes for this run

**Mutation checks.** Each mutant fails at least one case and was reverted: skipping the signature
check fails `SV-NREV-04` and `-07`; spending the caller's namespace instead of the key's fails
every `SV-NREV-*` case but `-04`; hashing a constant in place of the nonce, or in place of the key
hash, fails every case that submits a valid revocation. Dropping the deadline check fails `SV-NREV-08`, and
hashing a constant in place of the deadline fails every case that submits a valid revocation.

**The deadline bounds when a signed revocation may be submitted.** Without one, a revocation the key
signed but never submitted would stay usable, and anyone holding it could cancel a later signature
of the key at the same nonce. A second use is prevented by the nonce, as for every other signature.

**No expiry or approval check.** A key that has expired or lost its approval can still revoke, which
`SV-NREV-06` pins.

**The authenticator types are hashed as structs on the expected side.** `SchemaHash` hashes
`MasterKeyApproval`, `SessionKeyApproval` and `NonceRevocation` through `vm.eip712HashStruct`
from their bound schemas, as it does every hub type, so the `l*` helpers take whole keys and the
nested `AuthKey` encoding is checked with the outer one. T712-10..12 feed production the key hash
it computes itself. Reordering the `MasterKeyApproval` type string, swapping the nonce and the
deadline in `NonceRevocationLib.hash`, and dropping `owner` from `SessionKeyApprovalLib.hash`
each fail their T712 row.

The authenticator is 12,943 bytes; the hub is unchanged at 24,076. 226 tests pass.

## Run `20261019T085443Z`

Scope: `FulfillmentSolution` loses its `nonce`, and the hub no longer spends one in the solution
approver's namespace. The approval names `orderHash`, so it settles only its own order and at most
as often as that order does.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261019T085443Z/SOL-06` | An approved route spends no nonce of the approver's. Relayed over Permit2, the order settles once and the approver's namespace in the hub is untouched; a second submission of the same order and approval is refused by Permit2's `InvalidNonce` | `SOL-06` (renamed `test_SOL_06_anApprovalIsSpentWithItsOrder`); `test/v2/FulfillOrder.t.sol` | `forge test --match-test test_SOL_06` |
| - [x] | - [ ] | `20261019T085443Z/SOL-01` | The first order's approval, of the very same route, is refused with a second order that differs only in its tail; the second order's own approval of that route settles | `SOL-01`; same file | `forge test --match-test test_SOL_01` |
| - [x] | - [ ] | `20261019T085443Z/FU-FUZZ` | Over the delegated rail's domain, the approver's namespace stays empty whether or not an approver is named | `testFuzz_FU_FUZZ_delegatedRail`; same file | `forge test --match-test testFuzz_FU_FUZZ_delegatedRail` |
| - [x] | - [ ] | `20261019T085443Z/T712-SOL` | `FulfillmentSolution` and `SolutionApproval` type strings and their bound schemas agree without the member | `T712-SCHEMA` in `test/v2/types/SchemaAudit.t.sol`; the `FulfillmentSolution` and `SolutionApproval` rows in `test/v2/types/Eip712.t.sol` | `forge test --match-path test/v2/types/*` |

### Notes for this run

**`NONCE-07` is retired.** It showed that a delegation and a route kept separate numbers in the
hub; routes no longer have numbers.

**Mutation check.** Putting a burn back in `_approveSolution` fails `SOL-06` and
`testFuzz_FU_FUZZ_delegatedRail` on the approver's namespace, and turns the expected refusals of
`SOL-01`, `AUTH-01b` and `AUTH-07b` into `NonceAlreadyUsed`.

**An owner submitting their own order on the delegated rail spends no nonce,** so the owner can
settle the same order, with the same approval, more than once. The owner is the caller and the
assets are their own; the approval cannot reach any other order.

The hub is 24,153 bytes, 77 more than before the change; 225 tests pass.

## Run `20261019T093159Z`

Scope: `AuthKeyLib.verify` refuses a key of the wrong length. The key's hash covers only the bytes
within its length, while `verify` read fixed words from its start, so the bytes after an empty or
short key, which the submitter lays out, were read as part of it. A malformed key, once approved,
verified whatever signer the submitter chose.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261019T093159Z/LEN-01` | An empty Secp256k1 key, approved through the hub, does not authenticate an order signed by the address placed after it in the payload: `InvalidAuthenticationSignature` | `SV-KEY-LEN-01`; `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | `forge test --match-test test_SV_KEY_LEN_01` |
| - [x] | - [ ] | `20261019T093159Z/LEN-02` | A Secp256k1, P256 or WebAuthn key one byte short is refused even when the byte after it completes the genuine key, and the full key verifies the same signature | `SV-KEY-LEN-02..04`; same file | `forge test --match-test 'test_SV_KEY_LEN_0[234]'` |
| - [x] | - [ ] | `20261019T093159Z/LEN-03` | An empty RSA key is refused when a genuine `e` and `n` lie before it in calldata and the two words after it, read as head words, wrap back to them; `decodeBytes` checks only where a part ends | `SV-KEY-LEN-05`; same file | `forge test --match-test test_SV_KEY_LEN_05` |

### Notes for this run

**Each check is pinned by its own case.** Removing the Secp256k1 check fails `SV-KEY-LEN-01` and
`-02` (the first by letting the forged order settle); removing the P256, WebAuthn or RSA check
fails `-03`, `-04` or `-05` respectively, and nothing else.

**The premise is an approved malformed key.** Only the owner or a master key can approve one; a
well-formed key is never read beyond its length. The checks turn an encoding mistake in a client
from a key anyone can sign for into a key nobody can.

**What the RSA check covers.** With at least 64 bytes, the head words are within the hashed bytes.
A key whose own head word points outside it would still be read outside it; that needs the key's
bytes to be wrong, not short.

The authenticator is 13,012 bytes. 230 tests pass.

## Run `20261019T095620Z`

Scope: a key's nonces are spent under its credential, `keccak256(abi.encodePacked(keyType,
publicKey))`, rather than under the hash of one approval of it. An order signature names no key, so
two approvals of the same credential, such as a key renewed with a later expiry while the first
approval stands, each accepted the same signature in a namespace of its own, and the hub settled
the order twice. Secp256k1 keys must also be canonical, with their top 12 bytes clear.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261019T095620Z/CRED-01` | An order settled under one approval of a key is refused under a renewal of the same credential with `NonceAlreadyUsed(credentialHash, nonce)` | `SV-CRED-01`; `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | `forge test --match-test test_SV_CRED_01` |
| - [x] | - [ ] | `20261019T095620Z/CRED-02` | The namespace is shared across tiers: an order settled by a credential as a session key is refused when presented by the same credential as a master key | `SV-CRED-02`; same file | `forge test --match-test test_SV_CRED_02` |
| - [x] | - [ ] | `20261019T095620Z/CRED-03` | A revocation signed under one approval spends the nonce for every approval of the credential | `SV-CRED-03`; same file | `forge test --match-test test_SV_CRED_03` |
| - [x] | - [ ] | `20261019T095620Z/CRED-04` | A Secp256k1 key with a top byte set does not verify, while its clean encoding does, with an ERC-1271 wallet as the signer | `SV-CRED-04`; same file | `forge test --match-test test_SV_CRED_04` |
| - [x] | - [ ] | `20261019T095620Z/CRED-NS` | Every assertion of a key's nonce namespace, in the authenticator and hub batches, reads the credential namespace from the test-side `_credentialHash` | 26 assertions across `SessionOrderAuthenticator.t.sol`, `FulfillOrder.t.sol`, `ExecuteOrder.t.sol`, `Forwarder.t.sol`, `Multicall.t.sol`, `Nonces.t.sol` | `forge test` |

### Notes for this run

**Mutation checks.** Spending an order's nonce under the key hash fails `SV-CRED-01..03`; the
revocation's alone fails `SV-CRED-03`; the master-key rail's fails `SV-TIER-08`, `SV-NREV-02`,
`-03`, `FWD-20` and the tier fuzz. Adding the expiry to the credential fails `SV-CRED-01..03`, and
dropping the canonical Secp256k1 check fails `SV-CRED-04`.

**What stays per approval.** Approvals, and every signed type that names a key, still use the
key hash with its expiry. Two byte encodings of one RSA key remain two credentials.

**`SV-NREV-06`** gives its expired key a signer of its own, so its nonce does not land in the
namespace `key` already spent in.

The authenticator is 13,172 bytes. 234 tests pass.

## Run `20261021T091104Z`

Scope: the fulfillment order names what may leave the owner — `ERC20Allowance(address token,uint160 amount)` and `ERC721Approval(address token,uint256 tokenId)` legs, no targets — and the `FulfillmentSolution` names one target per leg in `erc20Targets` and `erc721Targets`. The witness no longer carries ERC20 targets and takes `ERC721Approval[]`; `SolutionApproval` nests the whole order; both fulfill entry points refuse a solution without exactly one target per leg (`MismatchedArrayLengths`). Existing fulfillment cases keep their IDs and assertions on the new shapes.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261021T091104Z/MIG-01` | Every existing fulfillment case runs on the new order and solution shapes with its assertions intact: orders built from allowances and approvals, routes defaulting each ERC20 leg to `router` and each NFT leg to `router2`, witness and approval signed over the new types | `AUTH-*`, `SOL-*`, `OWN-*`, `VAL-*`, `GUARD-*`, `GATE-*`, `ORD-*`, `DIRTY-*`, `SV-*` fulfillment legs, `SET-*`/`OWN-07`; `test/v2/**` | `forge test --isolate` — 245 passed |
| - [x] | - [ ] | `20261021T091104Z/TGT-01` | The solver chooses each leg's target, on every pull branch: owner-submitted plain pull, Permit2 allowance pull, relayed Permit2 witness, owner-submitted Permit2 permit. ERC20 and ERC721 legs land at the chosen targets, not at any target the owner signed; the witness carries no ERC20 target | `TGT-01..04`; `test/v2/FulfillTargets.t.sol` `test_TGT_01..04_*` | `forge test --match-path test/v2/FulfillTargets.t.sol` |
| - [x] | - [ ] | `20261021T091104Z/LEN-01` | Both fulfill entry points revert `MismatchedArrayLengths()` when `erc20Targets` or `erc721Targets` has 0 or 2 entries for 1 leg, with nothing moved; one target per leg settles | `LEN-01` in `test_TGT_01_solverChoosesTheTargetsOnTheDelegatedRail`, `LEN-02` in `test_TGT_03_witnessDoesNotBindTheErc20Targets`, whose settling legs are their controls; `test/v2/FulfillTargets.t.sol` | `forge test --match-test 'test_TGT_0[13]'` |
| - [x] | - [ ] | `20261021T091104Z/APR-01` | A named approver's signature covers the targets: an approval of one set of targets is refused with `InvalidSolutionSignature` for another, and the approval of that other set settles | `APR-01`; `test/v2/FulfillTargets.t.sol` `test_APR_01_theApprovalBindsTheTargets` | `forge test --match-test test_APR_01` |
| - [x] | - [ ] | `20261021T091104Z/EVT-01` | `TransferTokens` on a fulfillment lists each leg paired with the target the solution named, for two ERC20 legs and one NFT leg, and the balances follow it | `EVT-01`; `test/v2/FulfillTargets.t.sol` `test_EVT_01_fulfillmentEventPairsLegsWithTargets` | `forge test --match-test test_EVT_01` |
| - [x] | - [ ] | `20261021T091104Z/FUZZ-01` | The fulfillment fuzz cases draw the ERC20 and NFT targets, and assert the drawn targets receive the legs | `FU-FUZZ`; `test/v2/FulfillOrder.t.sol` `testFuzz_FU_FUZZ_delegatedRail`, `testFuzz_FU_FUZZ_permit2Rail` | `forge test --match-test FU_FUZZ` |
| - [x] | - [ ] | `20261021T091104Z/T712-01` | Struct hashes of `ERC20Allowance`, `ERC721Approval` and the changed `FulfillmentOrder`, `FulfillmentSolution`, `FulfillmentWitness`, `SolutionApproval` against their bound schemas, calldata and memory; the typehashes in `SchemaAudit`; `EfficientHashLibExt` against the word-by-word encoding | `T712-*` incl. `test_T712_erc20AllowanceStructHash`, `test_T712_erc721ApprovalStructHash`, `testFuzz_T712_DIFF_erc20Allowance`, `testFuzz_T712_DIFF_erc721Approval`, `testFuzz_T712_ARRAY_efficientHashLibExt`; `T712-SCHEMA` rows; `test/v2/types/*` | `forge test --match-path 'test/v2/types/*'` |

### Notes for this run

**Shared helpers.** `_solution(order, calls, deadline)` and `_route(order, calls)` send every ERC20 leg
of the order to `router` and every NFT leg to `router2`, the targets the suite's orders named before,
so the existing cases keep their balance assertions unchanged. `_solution(erc20Targets,
erc721Targets, calls, deadline)` names targets explicitly. `_tokenAllowance`, `_nftApproval`,
`_allowances`, `_approvals` and `_addresses` build the new legs.

**The new cases live in `FulfillTargets.t.sol`,** beside `FulfillOrder.t.sol`, which is at the
`via_ir` compiler limit noted in the PR. `LEN-01` and `LEN-02` are folded into `TGT-01` and `TGT-03`:
their controls were the same settlement those tests make.

**Mutation checks.** Sending the plain pull, the Permit2 allowance pull, the Permit2 signature pull
or the NFT to a fixed address instead of the solution's target fails the `TGT` cases and every
existing case on that branch. Dropping either `checkLengths` on either entry point fails `TGT-01` or
`TGT-03`. Hashing constants in place of the targets in `FulfillmentSolution` fails `APR-01`, `SOL-01`,
`SOL-06`, `AUTH-01b`, `AUTH-07b` and the two `T712` rows. Dropping either target from the event fails
`EVT-01`. Typing the approval's order member as `bytes32` fails `APR-01`, the `SOL` cases, `T712` and
`T712-SCHEMA`.

**Coverage, `--ir-minimum`.** Every reported miss in the changed files was checked: the assembly
bodies, the allocator calls and both `_transferERC20s` overloads are attribution artifacts. The
functions report as hit, and a trace of `TGT-02` shows `permit2::transferFrom` paying the solver's
target. The constructor lines run in every `setUp`.

The hub is 24,360 bytes, 216 under the limit. 245 tests pass.

## Run `20261021T125107Z`

Scope: `TransferTokens` has two emit sites again. `_announceExecution` takes the execution order's
ERC20 and ERC721 arrays as `calldata` and emits them as signed, without copying them to memory;
`_announceFulfillment` emits the transfers it builds by pairing each leg with the solution's target.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261021T125107Z/EVT-01` | The event payload is unchanged on every rail: the execution cases assert it from the order's own arrays, the fulfillment cases from the legs paired with their targets | `SET-01..03`, `OWN-07`, `EVT-01`, `EX-FUZZ`, `FU-FUZZ`; `test/v2/**` | `forge test --isolate` — 245 passed |

### Notes for this run

The hub is 23,931 bytes, 429 fewer. Over the 206 deterministic V2 cases the total is 62,211 gas
lower: an execution order saves about 800 to 2,500 gas, a fulfillment up to about 600, and the seven
cases that rose did so by 9 gas or less.

## Run `20261021T174529Z`

Scope: `IOrderAuthenticator.authenticateExecution` and `authenticateFulfillment` take the order's
EIP-712 hash, `(order, orderHash, data)`. The hub hashes the order once, before authentication, and
uses that hash for the authenticator, the solution approval and the event; `SessionOrderAuthenticator`
signs over it instead of hashing the order again.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261021T174529Z/AUTH-01` | The hub passes the order, its hash and the data unaltered: `AUTH-11` expects the exact call, the hash taken from the bound schema; every authenticated order on both rails settles only when the passed hash is the one the key signed | `AUTH-11` (`test/v2/ExecuteOrder.t.sol`), `SV-*`, `MC-06`, `MC-08`, `ORD-03b`, `OWN-03`, `DIRTY-01`, `DIRTY-03`; `test/v2/**` | `forge test --isolate` — 245 passed |
| - [x] | - [ ] | `20261021T174529Z/AUTH-02` | The hub-only gate holds on both entry points with the new signatures, sent directly and relayed through the forwarder | `SV-05`, `FWD-16`; mocks in `Delegation.t.sol` and `Guards.t.sol` | same |

### Notes for this run

**Gas and size.** An authenticated order that settles saves about 1,700 to 7,600 gas, growing with
the order's size; the authenticator suite is 68,774 gas lower, and the 206 deterministic V2 cases
88,038 lower in all. An order refused by its authenticator now pays for the hub's hash before the
refusal, so those cases rise by up to about 600 gas, and the forwarder case that sends both calls
directly by 1,501. `SessionOrderAuthenticator` is 11,677 bytes, 1,837 fewer; the hub is 23,969, 38
more.

**Mutation checks.** Passing a hash with one bit flipped fails 58 cases on the execution rail,
`AUTH-11` among them, and 18 on the fulfillment rail.

## Run `20261021T175259Z`

Scope: `ERC20TransferLib.targetsHash` replaces `extractTargets`, hashing the targets as an
`address[]` without building that array, and `ExecutionWitnessLib.hash` takes that hash. The four
uncalled `*Memory` conversions in `ERC20Transfer.sol` are removed, with
`DynamicArrayLibExt.mallocAddresses`, which only they used.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261021T175259Z/WIT-01` | The execution witness is unchanged: every relayed Permit2 execution still settles against the real Permit2's witness check, and `T712` holds the witness's memory hasher against the bound schema | `AUTH-02..04`, `ORD-02`, `DIRTY-02`, `EX-FUZZ`, `T712-*`; `test/v2/**` | `forge test --isolate` — 245 passed |

### Notes for this run

Ten relayed executions save 23 to 46 gas each, 266 in all; the hub is 23,961 bytes, 8 fewer.

## Run `20261022T085037Z`

Scope: the hub inherits `ManagementSimple` in place of `ManagementPausable` and
`ManagementRescuable`: the default admin role follows `Ownable` ownership, and
`rescueTokens(ERC20Transfer[], ERC721Transfer[])` replaces the three rescue functions.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261022T085037Z/MGMT-01` | Ownership holds the default admin role: deploy wiring, one-step transfer with the zero owner refused, renouncing leaves no admin, and the role cannot be granted, revoked or renounced; the delayed-admin interface is no longer claimed | `MGMT-01`, `MGMT-03`, `MGMT-05`, `MGMT-06`, `MGMT-07`, `MGMT-07b`, `MGMT-11b`; `test/v2/Management.t.sol` | `forge test --isolate` — 244 passed |
| - [x] | - [ ] | `20261022T085037Z/RESCUE-01` | `rescueTokens` sends each ERC20 leg to its target, a zero amount sweeping the balance, native under either sentinel, and each NFT leg; only a rescuer or the default admin may call it, and a token leg to the zero address surfaces the token's wrapped refusal | `MGMT-08a..c`, `MGMT-09`; same file | same |

### Notes for this run

`MGMT-04` (the external batch grant and revoke) and `MGMT-10` (ERC-1155 rescue) are retired: neither
function exists any more. A native leg to the zero address is not refused, and burns the ether.
Removing the full-balance sweep fails `MGMT-08a` and `MGMT-08b`; removing the caller check fails
`MGMT-08c`. The hub is 20,045 bytes.

## Run `20261022T092125Z`

Scope: `AuthDelegation` and `MasterKeyApproval` sign `owner` as their first member, so a
signature for one account cannot be submitted for another account the same signer controls.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261022T092125Z/OWN-BIND-01` | Both struct hashes match their bound schemas with `owner` included, and changing `owner` changes each digest | `T712-08b` — `test/v2/types/Eip712.t.sol`; `T712-10` — `test/v2/authenticators/types/AuthenticatorEip712.t.sol` | `forge test --isolate` — 246 passed |
| - [x] | - [ ] | `20261022T092125Z/OWN-BIND-02` | Two ERC-1271 wallets sharing one signer: a delegation or master-key approval signed for wallet A is refused for wallet B and accepted for A | `DEL-16` — `test/v2/Delegation.t.sol`; `SV-13` — `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | same |

### Notes for this run

Removing `owner` from both the production hashes and the test oracle fails exactly `DEL-16`,
`SV-13`, `T712-08b` and `T712-10`. Every other signing helper now passes the account it signs
for. The hub is 22,396 bytes and the authenticator 11,683.

## Run `20261022T093411Z`

Scope: `KeyType` gains `ERC1271` and `ERC7913`. `Secp256k1` verifies by ECDSA recovery alone,
`ERC1271` by the named contract alone, and `ERC7913` by calling its verifier's `verify`
directly, with a non-empty key after the verifier's address.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261022T093411Z/KEY-1271-01` | A Secp256k1 key naming a contract refuses a signature the contract accepts; an ERC1271 key over the same bytes accepts it, authenticates an order end to end, and refuses an account without code | `SV-KEY-SECP-02`, `SV-KEY-1271-01`, `SV-KEY-1271-02` — `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | `forge test --isolate` — 250 passed |
| - [x] | - [ ] | `20261022T093411Z/KEY-7913-01` | An ERC7913 key authenticates an order through OpenZeppelin's `ERC7913P256Verifier` and refuses a signature over another digest; a key with nothing after the verifier's address, even through a verifier that accepts every key, and a verifier without code verify nothing | `SV-KEY-7913-01`, `SV-KEY-7913-02`; same file | same |
| - [x] | - [ ] | `20261022T093411Z/KEY-CANON-01` | A Secp256k1 or ERC1271 key with any of its top 12 bytes set verifies nothing; the direct-update fuzz covers all six key types | `SV-CRED-04`, `SV-FUZZ-UPD`; same file | same |

### Notes for this run

`SV-KEY-SECP-02` is repurposed: the contract-signer case it held moved to `SV-KEY-1271-01` under
the `ERC1271` type. Mutations, each failing exactly its case: Secp256k1 falling back to ERC-1271
(`SV-KEY-SECP-02`), ERC1271 falling back to ECDSA (`SV-KEY-1271-02`), ERC7913 accepting a 20-byte
key (`SV-KEY-7913-02`), ERC7913 verifying nothing or ignoring the word the verifier returns
(`SV-KEY-7913-01`), dropping the canonical address check (`SV-CRED-04`). The authenticator is
12,070 bytes.

## Run `20261022T105959Z`

Scope: `forwardCalls` relays `updateDelegation`, so a relayer can carry past a delegation someone
else submitted first. `updateDelegation` never takes the hub, its caller on that route, for the
owner. The owner's own call to `updateDelegation` or to the authenticator's owner rail refuses a
non-empty signature with `UnexpectedSignature`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261022T105959Z/FWD-DEL-01` | A relayed delegation settles on the owner's signature and the hub's nonce; after a front-runner submits the same delegation, the relayer's batch unwinds with the failure bit clear and settles its order with it set | `FWD-21` — `test/v2/Forwarder.t.sol`; `MC-09` — `test/v2/Multicall.t.sol` | `forge test --isolate` — 254 passed |
| - [x] | - [ ] | `20261022T105959Z/FWD-DEL-02` | A forwarded delegation naming the hub as owner, or the owner with no signature, is refused | `FWD-22` — `test/v2/Forwarder.t.sol` | same |
| - [x] | - [ ] | `20261022T105959Z/SELF-SIG-01` | The owner's own call refuses a signature and accepts an empty one without spending the nonce, on the hub and on the authenticator | `DEL-17` — `test/v2/Delegation.t.sol`; `SV-UPD-01` — `test/v2/authenticators/SessionOrderAuthenticator.t.sol` | same |

### Notes for this run

`SV-UPD-01` is rewritten: it pinned that the owner's call ignored a signature. Mutations, each
failing exactly its cases: dropping the selector from the allowlist (`FWD-21`, `FWD-22`,
`MC-09`), dropping the hub-as-caller guard (`FWD-22`), and accepting a signature on the owner's
call in the hub (`DEL-17`) or the authenticator (`SV-UPD-01`). The hub is 22,493 bytes and the
authenticator 12,104.

## Run `20261022T175036Z`

Scope: errors renamed, behaviour unchanged. `NotDelegatedAuthenticator` →
`AuthenticatorNotDelegated`, `NotAllowanceHub` → `CallerNotAllowanceHub`, `NotSupportedSelector`
→ `UnsupportedSelector`, `NativeOverSpent` → `NativeOverspent`, `InvalidAuthenticationSignature`
→ `InvalidOrderSignature`, `SessionKeyApprovedByAnother` → `SessionKeyAlreadyApproved`. The
nonce bitmap's key, `NonceAlreadyUsed`'s first argument and `_useUnorderedNonce`'s word argument
are named `namespace`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261022T175036Z/ERR-01` | Every case asserting one of the renamed errors expects it under its new name | every case naming those errors; `test/v2/**` | `forge test --isolate` — 254 passed |

### Notes for this run

Earlier runs above keep the names that held when they ran.

## Run `20261022T180646Z`

Scope: `EIP712Base` and `IEIP712Base` are removed. `AuthDelegator` and
`SessionOrderAuthenticator` inherit OpenZeppelin's `EIP712` directly, so neither exposes
`DOMAIN_SEPARATOR()`; ERC-5267's `eip712Domain()` describes each domain.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261022T180646Z/DOM-02` | The hub and the authenticator sign under different domains; after the chain id moves, a delegation and a master-key approval signed for the old chain are refused and the same decisions signed for the new chain are accepted | `DOM-01` `test_DOM_01_bothDomainsAreChainScoped` — `test/v2/Management.t.sol`; the published fields stay `MGMT-02` and `SV-DOMAIN` | `forge test --isolate` — 254 passed |

### Notes for this run

`DOM-01` is rewritten: it read `DOMAIN_SEPARATOR()` and now observes the separator through the
signatures it accepts. The hub is 22,994 bytes and the authenticator 12,029.

## Run `20261029T120000Z`

Scope: `ExecutionOrder`, `FulfillmentOrder`, `ExecutionWitness` and `FulfillmentWitness` gain a
last member `string metadata`, encoded as `keccak256(bytes(metadata))`. The hub passes
`order.metadata` to both witness hashers. The `SolutionApproval` type string carries the new
`FulfillmentOrder` definition.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261029T120000Z/META-01` | An execution order authenticated for metadata A settles; the same signature with metadata B is refused by the authenticator | `AUTH-14` `test_AUTH_14_authenticationBindsMetadata` — `test/v2/ExecuteOrder.t.sol` | `forge test --isolate` — 261 passed |
| - [x] | - [ ] | `20261029T120000Z/META-02` | A Permit2 execution witness signed with metadata A settles with a relayer; submitted with metadata B, Permit2 refuses it | `AUTH-15` `test_AUTH_15_witnessPinsMetadata` — `test/v2/ExecuteOrder.t.sol` | same |
| - [x] | - [ ] | `20261029T120000Z/META-03` | A Permit2 fulfillment witness signed with metadata A settles with a solver; submitted with metadata B, Permit2 refuses it | `AUTH-16` `test_AUTH_16_witnessPinsMetadata` — `test/v2/FulfillOrder.t.sol` | same |
| - [x] | - [ ] | `20261029T120000Z/META-04` | A fulfillment authenticated for metadata A settles; the same signature with metadata B is refused by the authenticator | `AUTH-17` `test_AUTH_17_authenticationBindsMetadata` — `test/v2/FulfillOrder.t.sol` | same |
| - [x] | - [ ] | `20261029T120000Z/META-05` | Both hashers of each order and each witness, with non-empty metadata, equal the bind-json oracle, and empty metadata gives a different hash | `T712-metadata` `test_T712_executionWitnessMetadataStructHash`, `test_T712_fulfillmentWitnessMetadataStructHash`, `test_T712_ordersMetadataStructHash` — `test/v2/types/Eip712.t.sol` | same |

### Notes for this run

The sample orders in `Eip712.t.sol` carry non-empty metadata; the default orders in the hub suites
carry `''`. Mutations, each failing exactly its cases: dropping `keccak256(bytes(order.metadata))`
from `ExecutionOrderLib.hash` (`AUTH-14`, `test_T712_executionOrderStructHash`,
`test_T712_ordersMetadataStructHash`, `testFuzz_T712_DIFF_executionOrder`), the same in
`FulfillmentOrderLib.hash` (`AUTH-17`, `test_T712_fulfillmentOrderStructHash`,
`test_T712_ordersMetadataStructHash`, `testFuzz_T712_DIFF_fulfillmentOrder`), the hub passing an
empty string to `ExecutionWitnessLib.hash` (`AUTH-15`) and to `FulfillmentWitnessLib.hash`
(`AUTH-16`). The hub is 23,092 bytes and the authenticator 12,030.

## Run `20261029T150000Z`

Scope: `SessionOrderAuthenticator` is renamed `TwoTiersOrderAuthenticator`, with its interface,
suite, deploy script and EIP-712 domain name (`KyberSwap Two Tiers Order Authenticator`). The
deploy script's CREATE3 salt prefix and config key change with it. No behaviour changes.

- `forge test --isolate`: 261 passed, 0 failed.
- `DOM-01` and the authenticator's `eip712Domain` case assert the new domain name.

## Run `20261030T043718Z`

Scope: `MsgSender` sets the account an order acts for with `setMsgSender` (executions) or
`setMsgSenderAndLock` (fulfillments), in one transient slot whose bit 160 is the lock. An order may
settle inside a router call of an execution, and `msgSender()` is restored when it returns. No order
may settle inside a fulfillment, at any depth.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261030T043718Z/NEST-01` | Chains of 1 to 6 nested orders under a top-level execution on either rail, innermost an execution or a fulfillment: every router sees its own level's owner before and after the nested order, `TransferTokens` is emitted once per level in level order, `msgSender()` is zero afterwards | `LOCK-02` `testFuzz_LOCK_02_nestedOrdersRestoreEachOwner` — `test/v2/Settlement.t.sol` | `forge test --isolate` — 264 passed; `deep` profile 10,000 runs |
| - [x] | - [ ] | `20261030T043718Z/NEST-02` | A fulfillment nested in an execution releases the lock on return, so a later router call of the same execution settles another order | `LOCK-05` `test_LOCK_05_fulfillmentLockIsReleasedForTheNextSibling` — `test/v2/Settlement.t.sol` | same |
| - [x] | - [ ] | `20261030T043718Z/REFUSE-01` | Inside a fulfillment, each of the four settlement entry points reverts `AlreadyLocked(<fulfillment owner>)`, reached from a solver call directly or through an execution, and from an ERC721 receiver hook | `LOCK-03` `test_LOCK_03_receiverHookIsRefusedInsideAFulfillment`, `LOCK-06` `testFuzz_LOCK_06_noOrderSettlesInsideAFulfillment` — `test/v2/Settlement.t.sol` | same; `deep` profile 10,000 runs |
| - [x] | - [ ] | `20261030T043718Z/NATIVE-01` | An execution spends its value after a nested order returns; a nested zero-value order cannot spend the outer order's unspent value (`NativeOverspent(VALUE, 0)`) | `LOCK-07` `test_LOCK_07_nestedOrderCannotSpendTheOuterValue` — `test/v2/Settlement.t.sol` | same |

### Notes for this run

`test_LOCK_02_routerReentryIsLocked` and `test_LOCK_03_erc721ReceiverReentryIsLocked` are replaced:
an order settling inside an execution's router call now succeeds, so the refusal is asserted inside
a fulfillment instead. The receiver-hook path inside an execution goes through the same
`setMsgSender` as LOCK-02 and has no case of its own. Under `--isolate` the closing
`msgSender() == address(0)` assertions hold trivially; the restoration oracles are the readings
taken inside the call (`seenBefore`, `seenAfter`, `router2`).

Mutations, each failing the listed cases: dropping `LOCKED_FLAG` (`GATE-01`, `LOCK-03`, `LOCK-06`);
`setMsgSender` storing zero on exit (`LOCK-02`, `LOCK-05`); `setMsgSenderAndLock` storing zero on
exit (`LOCK-02`, `LOCK-05`); `AlreadyLocked` naming the new sender (`LOCK-03`, `LOCK-06`); the
execution rails using `setMsgSenderAndLock` (`LOCK-02`, `LOCK-05`, `LOCK-06`, `LOCK-07`); the
Permit2 execution rail alone using it (`LOCK-02`). The hub is 23,277 bytes.

## Run `20261030T105453Z`

Scope: `CallsForwarder` is a standalone contract that relays any call, with no selector
allowlist. The hub takes it in its constructor, and the hub's `forwardCalls` calls it, so every
relayed target sees the forwarder as `msg.sender`. `multicall` lives in the abstract `Multicall`,
which the hub inherits. `AuthDelegator.updateDelegation` takes the owner path whenever
`owner == msg.sender`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261030T105453Z/SPLIT-01` | `hub.forwardCalls` reaches its target through the forwarder, which is the caller the target sees; value sent with it stays in the hub and none reaches the forwarder | `FWD-24` `test_FWD_24_hubForwardsThroughTheForwarder`, `FWD-VALUE-01` `test_FWD_VALUE_01_valueSentWithForwardIsStranded` — `test/v2/Forwarder.t.sol` | `forge test --isolate` — 267 passed |
| - [x] | - [ ] | `20261030T105453Z/RELAY-01` | The forwarder relays when called directly; a relayed call that proves no authority of its own fails on the target's terms (`ERC20InsufficientBalance(forwarder, 0, 1)`, or no data for an empty, short or zero-selector payload), unwinds the batch unless its failure bit is set, and returns the revert data when it is | `FWD-23` `test_FWD_23_forwarderRelaysWhenCalledDirectly`, `PF-06` `test_PF_06_relayedCallWithoutAuthorityFailsOnTheTargetsTerms`, `PF-06b` `test_PF_06b_failingTransferUnwindsTheBatch` — `test/v2/Forwarder.t.sol` | same |
| - [x] | - [ ] | `20261030T105453Z/REFUSE-01` | The authenticator's hub-only calls (`initAuthentication`, `authenticateExecution`, `authenticateFulfillment`) relayed through the forwarder revert `CallerNotAllowanceHub(forwarder)`, and no key is planted | `FWD-16` `test_FWD_16_authenticatorRefusesTheForwarderOnHubOnlyCalls` — `test/v2/Forwarder.t.sol` | same |
| - [x] | - [ ] | `20261030T105453Z/DELEG-01` | An owner relaying their own unsigned `updateDelegation` is refused `InvalidDelegationSignature`, because the hub sees the forwarder as the caller | `FWD-22` `test_FWD_22_relayedDelegationNeedsTheOwnersSignature` — `test/v2/Forwarder.t.sol` | same |
| - [x] | - [ ] | `20261030T105453Z/MC-01` | The forwarder answers no `multicall`; the hub does | `FWD-25` `test_FWD_25_forwarderHasNoMulticall` — `test/v2/Forwarder.t.sol` | same |

### Notes for this run

References in earlier runs to the forwarder's selector allowlist, `UnsupportedSelector`,
`CallsForwarder.multicall` and the `msg.sender == address(this)` clause in `updateDelegation`
describe code that is gone. The cases that asserted them are rewritten in place under the same IDs:
`PF-06` (was `test_PF_06_unsupportedSelectorRefused`), `PF-06b` (was
`test_PF_06b_unsupportedSelectorUnwindsTheBatch`), `FWD-16` (was
`test_FWD_16_initAndAuthenticateAreNotForwardable`) and `FWD-22` (was
`test_FWD_22_theHubNeverAuthenticatesAsAnOwner`, whose half for an owner equal to the hub is
dropped). The relays of permits, delegations and authenticator updates (`PF-01..05`,
`FWD-13`, `FWD-15`, `FWD-17`, `FWD-20`, `FWD-21`) are unchanged apart from wording. The hub is
22,793 bytes and the forwarder 919.

## Run `20261030T112203Z`

Scope: removal of test cases that another case already covers, found by a semantic overlap review
of the tests added or changed in runs `20261030T043718Z` and `20261030T105453Z` against the rest
of `test/v2`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261030T112203Z/DEDUP-01` | `FWD-13` also asserts the authenticator stays undelegated before and after the relayed approval; `FWD-15`, which asserted only that, is deleted | `FWD-13` `test_FWD_13_updateAuthenticationIsRelayedAndApprovesTheKey` — `test/v2/Forwarder.t.sol` | `forge test --isolate` — 264 passed |
| - [x] | - [ ] | `20261030T112203Z/DEDUP-02` | Deleted outright: `FWD-19` (a failure bit on a succeeding or failing permit; `PF-FUZZ` generates both) and `LOCK-01` (the router sees the owner on the Permit2 execution rail; `LOCK-02` covers that rail with depth and restoration) | `PF-FUZZ` `testFuzz_PF_FUZZ_allowFailureBits` — `test/v2/Forwarder.t.sol`; `LOCK-02` `testFuzz_LOCK_02_nestedOrdersRestoreEachOwner` — `test/v2/Settlement.t.sol` | same |
| - [x] | - [ ] | `20261030T112203Z/DEDUP-03` | Legs removed from tests that keep their own subject: the signed `updateAuthentication` control in `FWD-16` (same as `FWD-13`), the paused order entry in `FWD-PAUSE-01` (same as `GUARD-02`, `GUARD-05`), and the `setMsgSenderAndLock` leg in `GATE-02`, whose router reading could not tell the lock from `setMsgSender` (the lock is `LOCK-03`, `LOCK-06`) | `FWD-16`, `FWD-PAUSE-01` — `test/v2/Forwarder.t.sol`; `GATE-02` `test_GATE_02_theUnwatchedModifierApplications` — `test/v2/Guards.t.sol` | same |

### Notes for this run

References to `FWD-15`, `FWD-19` and `LOCK-01` in earlier runs name deleted cases. `PF-08` and
`PF-09` are also covered by `PF-FUZZ` and are kept as the fixed examples of a failure that bubbles
and one that is skipped, since the fuzz does not guarantee that exact batch.

## Run `20261030T193923Z`

Scope: wording of the test documentation added or changed in runs `20261030T105453Z` and
`20261030T112203Z`, the term "float" across `test/v2`, and one test rename. No assertion or input domain changes.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261030T193923Z/WORDING-01` | `PF-06` is renamed to state that the target refuses the call; comments in `Forwarder.t.sol`, `Settlement.t.sol` and `PermitTokenMocks.sol` are reworded in a formal register; "float" becomes "native balance" in the comments and assertion messages of `Settlement.t.sol`, `Guards.t.sol` and `Multicall.t.sol` | `PF-06` `test_PF_06_relayedCallWithoutAuthorityIsRefusedByItsTarget` — `test/v2/Forwarder.t.sol`; `test/v2/Settlement.t.sol`; `test/v2/Guards.t.sol`; `test/v2/Multicall.t.sol`; `test/v2/mocks/PermitTokenMocks.sol` | `forge test --isolate` — 264 passed |

### Notes for this run

References to `test_PF_06_relayedCallWithoutAuthorityFailsOnTheTargetsTerms` in earlier runs name
the test now called `test_PF_06_relayedCallWithoutAuthorityIsRefusedByItsTarget`.

## Run `20261030T194233Z`

Scope: events on four state-changing functions that emitted none (`AuthDelegator.updateDelegation`,
both `revokeNonce` forms, and the authenticator's master-key and session-key updates), and the
rename of two EIP-712 types and one error. Events are emitted on every successful call, including a
call that writes the value already stored. A nonce spent by a signature emits nothing.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261030T194233Z/EVT-01` | `UpdateDelegation(owner, authenticator, delegated)` from the hub: owner path delegating with init data, preceded by the authenticator's `UpdateMasterKey`; signed path; withdrawal; fuzzed signed path | `DEL-01` `test_DEL_01_selfDelegationSpendsNoNonce`, `DEL-02` `test_DEL_02_relayedDelegationConsumesNonce`, `DEL-06` `test_DEL_06_withdrawDelegation`, `DEL-FUZZ` `testFuzz_DEL_FUZZ_relayedDelegation` — `test/v2/Delegation.t.sol` | `forge test --isolate` — 265 passed |
| - [x] | - [ ] | `20261030T194233Z/EVT-02` | `RevokeNonce(namespace, nonce)`: the hub's `revokeNonce(uint256)` in the caller's address namespace, the authenticator's inherited `revokeNonce(uint256)`, and the authenticator's `revokeNonce(AuthKey, ...)` in the key's credential-hash namespace | `NONCE-FUZZ` `testFuzz_NONCE_FUZZ_revokeSetsExactlyOneBit`, `NONCE-05` `test_NONCE_05_hubAndAuthenticatorAreIndependent` — `test/v2/Nonces.t.sol`; `SV-FUZZ-NREV` `testFuzz_SV_FUZZ_NREV_revokeNonce` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |
| - [x] | - [ ] | `20261030T194233Z/EVT-03` | `UpdateMasterKey(owner, masterKeyHash, masterKey, approved)`: `initAuthentication` through the hub (approved), owner-direct approve and revoke, signed approve and revoke, a write of the stored value, and the fuzzed owner and signed rails | `DEL-01` — `test/v2/Delegation.t.sol`; `SV-02` `test_SV_02_ownerApprovesDirectlyWithoutSignature`, `SV-REV-01` `test_SV_REV_01_ownerRevokesDirectly`, `SV-REV-02` `test_SV_REV_02_relayedRevocation`, `SV-REV-03` `test_SV_REV_03_directionCannotBeFlipped`, `SV-UPD-02` `test_SV_UPD_02_anUnchangedWriteStillEmits`, `SV-FUZZ-UPD` `testFuzz_SV_FUZZ_UPD_directUpdate` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |
| - [x] | - [ ] | `20261030T194233Z/EVT-04` | `UpdateSessionKey(owner, sessionKeyHash, masterKeyHash, sessionKey, approved)`: approve, revoke, a revoke of a key no master key approved, and the fuzzed master-key rail | `SV-TIER-01` `test_SV_TIER_01_masterKeyApprovesASessionKeyThatSignsAnOrder`, `SV-TIER-09` `test_SV_TIER_09_aMasterKeyRevokesItsSessionKey`, `SV-UPD-02`, `SV-FUZZ-TIER` `testFuzz_SV_FUZZ_TIER_masterKeyRail` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |
| - [x] | - [ ] | `20261030T194233Z/EVT-05` | A nonce spent by a signature emits no `RevokeNonce`: an order authenticated by a key, a signed master-key update, and a signed delegation at the hub; the check reads the recorded logs for the topic of `RevokeNonce(bytes32,uint256)` | `SV-01` `test_SV_01_sessionKeyAuthenticatesRelayedOrder`, `SV-REV-02` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol`; `DEL-02` — `test/v2/Delegation.t.sol` | same |
| - [x] | - [ ] | `20261030T194233Z/RENAME-01` | `MasterKeyApproval` becomes `MasterKeyUpdate` and `SessionKeyApproval` becomes `SessionKeyUpdate` (libraries, typehash constants, type strings, bindings, test helpers); error `InvalidApprovalSignature` becomes `InvalidUpdateSignature`. Members, including `approved`, are unchanged | `T712-10` `test_T712_10_masterKeyUpdateStructHash`, `T712-11` `test_T712_11_sessionKeyUpdateStructHash` — `test/v2/authenticators/types/AuthenticatorEip712.t.sol`; `T712-SCHEMA` `test_T712_SCHEMA_typehashesMatchTheirStructs` — `test/v2/types/SchemaAudit.t.sol`; `SV-13` `test_SV_13_masterKeyUpdateIsBoundToItsOwner` and the `InvalidUpdateSignature` expectations — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |

### Notes for this run

Earlier runs refer to `MasterKeyApproval` and `SessionKeyApproval` by their former names, and to the
error `InvalidApprovalSignature` as such. The new case `SV-UPD-02` continues the `SV-UPD` family.
`DEL-01` covers `initAuthentication`'s `UpdateMasterKey` and its order before `UpdateDelegation`; no
case in the authenticator file repeats it. The hub is 22,929 bytes and the authenticator 12,631.

## Run `20261101T154715Z`

Scope: an owner-signature rail on `TwoTiersOrderAuthenticator`'s order authentication. `data` is
`abi.encode(bytes signature)` when its first word is at most `0x20`, and the owner's signature over
the order's EIP-712 digest under the authenticator's domain spends `order.nonce` in the owner's
address namespace, with no key consulted. Any other first word takes the key rail, which is
unchanged. The cases are the family `SV-OWN-*`, in the authenticator file.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261101T154715Z/OWN-01` | The owner rail through both hub entry points, with the authenticator delegated with empty init data and so no master key: the order settles, the exact bit is set in the owner's address namespace, no credential namespace or hub nonce is touched, and no `RevokeNonce` is emitted. An ERC-1271 owner (`ERC1271WalletMock`) authenticates through its wallet, with the nonce in the wallet's namespace | `SV-OWN-01` `test_SV_OWN_01_ownerSignatureAuthenticatesAnExecution`, `SV-OWN-02` `test_SV_OWN_02_ownerSignatureAuthenticatesAFulfillment`, `SV-OWN-03` `test_SV_OWN_03_erc1271OwnerAuthenticatesAndMayRefuse` (first leg) — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol`; payload and signing helpers `_ownerAuthData`, `_executionOwnerAuthData`, `_fulfillmentOwnerAuthData` — `test/v2/authenticators/base/AuthenticatorBase.sol` | `forge test --isolate` — 280 passed |
| - [x] | - [ ] | `20261101T154715Z/OWN-02` | Refusals, each with `InvalidOrderSignature()` and no nonce spent: the wallet returning the wrong magic value, a signature by another account, the signature of an approved key presented on the owner rail, and a signature over the order hash under the hub's domain or under no domain. Each of the last two has a control leg that settles | `SV-OWN-03` (second leg), `SV-OWN-04` `test_SV_OWN_04_anotherAccountsSignatureIsRefused`, `SV-OWN-07` `test_SV_OWN_07_signatureIsBoundToTheAuthenticatorsDomain` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |
| - [x] | - [ ] | `20261101T154715Z/OWN-03` | The owner's namespace: replay of an owner-signed order and of its nonce on the other entry point revert with `NonceAlreadyUsed(bytes32(uint256(uint160(owner))), nonce)`; a relayed `MasterKeyUpdate` and an owner-signed order refuse each other's nonce; the owner's `revokeNonce(n)` cancels an outstanding order; a key's nonce, spent under its credential, does not block the owner's | `SV-OWN-05` `test_SV_OWN_05_replayIsRefused`, `SV-OWN-06` `test_SV_OWN_06_ownerNamespaceIsSharedWithMasterKeyUpdates`, `SV-OWN-06b` `test_SV_OWN_06b_ownerRevocationCancelsAnOutstandingOrder`, `SV-OWN-06c` `test_SV_OWN_06c_aKeyNonceDoesNotBlockTheOwnersRail` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |
| - [x] | - [ ] | `20261101T154715Z/OWN-04` | The discriminator and malformed payloads. A first word of `0x20` takes the owner rail, with or without padding. A first word of `0x00` takes the owner rail and reads an empty signature, so it reverts with `InvalidOrderSignature()`. A length word exceeding the data, and an empty payload, revert with the decoder's `0x3b99b53d` slice error. A first word of `0x80`, with the key placed after a gap, takes the key rail. After every master key is revoked, the owner rail settles and a key-rail payload carrying the owner's signature reverts with `MasterKeyNotApproved` | `SV-OWN-08` `test_SV_OWN_08_ownerRailConsultsNoKeys`, `SV-OWN-09` `test_SV_OWN_09_firstWord0x20IsTheOwnersRail`, `SV-OWN-09b` `test_SV_OWN_09b_firstWord0x00ReadsAnEmptySignature`, `SV-OWN-09c` `test_SV_OWN_09c_aTruncatedPayloadIsASliceError`, `SV-OWN-09d` `test_SV_OWN_09d_firstWordAbove0x20IsTheKeyRail` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |
| - [x] | - [ ] | `20261101T154715Z/OWN-05` | An owner-signed order settles for any private key in the secp256k1 range, nonce, deadline offset and entry point; exactly the bit for `nonce` is set in the signer's namespace, the neighbouring word and the fixed `owner`'s namespace are untouched, and no `RevokeNonce` is emitted | `SV-OWN-FUZZ` `testFuzz_SV_OWN_FUZZ_ownerSignedOrder` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |
| - [x] | - [ ] | `20261101T154715Z/OWN-06` | `AUTH-13`'s first leg submits `abi.encode(key)` alone. That payload starts with the word `0x20`, as `abi.encode(bytes)` does, so it takes the owner rail and is refused with `InvalidOrderSignature()` instead of `SessionKeyNotApproved`. The payload is still rejected; only the error changes, as the owner rail's discriminator requires | `AUTH-13` `test_AUTH_13_malformedAuthenticationDataRejected` — `test/v2/ExecuteOrder.t.sol` | same |

### Notes for this run

The authenticator suite has 87 cases, 15 of them new. The expected error of `AUTH-13`'s first leg
changes with the owner rail's discriminator (`OWN-06`); its other legs are unchanged.

Mutations, each confirmed to fail at least one new case and then restored: the nonce spent in
`bytes32(0)` (12 of 15 fail), the `_hashTypedDataV4` wrap dropped (11 of 15), and the key rail
selected by `== 0x60` (`SV-OWN-09d` fails). The authenticator is 12,716 bytes and the hub 22,929.

## Run `20261101T181718Z`

Scope: reusable orders, whose nonce is 0, on the delegated rails, where the authenticator spends no
nonce on either its owner rail or its key rail; cancellation of a reusable order by its owner
(`cancelReusableExecutionOrder`, `cancelReusableFulfillmentOrder`, `cancelledOrders`, `CancelOrder`),
which the delegated rails consult for a submitter other than the owner and the Permit2 signature
rails do not; the ERC20 amounts a fulfillment solution names, each at most the allowance of its
transfer and covered by the solution approval; and the renames `UnauthorizedRelayer` to
`CallerNotRelayer` and `UnauthorizedSolver` to `CallerNotSolver`. The new cases are the families
`RO-*` and `CAN-*`, in `test/v2/ReusableOrders.t.sol`, and `AMT-*`, in
`test/v2/FulfillTargets.t.sol`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261101T181718Z/REUSE-01` | A reusable order (nonce 0) settles twice through the delegated rails with no nonce spent and no `RevokeNonce`: an execution order under a master key, a fulfillment order under a master key, both order types on the owner's signature (authenticator delegated with no key), and a fulfillment order under a session key approved by a master key. The key's credential namespace, or the owner's, keeps word 0 at 0, and the balances reflect every settlement | `RO-01` `test_RO_01_reusableExecutionSettlesTwiceUnderAMasterKey`, `RO-02` `test_RO_02_reusableFulfillmentSettlesTwiceUnderAMasterKey`, `RO-03` `test_RO_03_reusableOrdersSettleTwiceOnTheOwnerSignature`, `RO-04` `test_RO_04_sessionKeyAuthenticatesAReusableFulfillmentTwice` — `test/v2/ReusableOrders.t.sol` | `forge test --isolate` — 305 passed |
| - [x] | - [ ] | `20261101T181718Z/REUSE-02` | Nonce 0 cannot be revoked and cannot be replayed: after the owner's `revokeNonce(0)` and the key's signed `revokeNonce(key, 0, ...)`, bit 0 is set in each namespace and a reusable order of either type still settles on the key rail and the owner rail, leaving both bits set. On the Permit2 signature rail a reusable fulfillment settles once and the second submission reverts with Permit2's `InvalidNonce()`. A control order with nonce 5 spends its nonce on the key rail and its replay reverts with `NonceAlreadyUsed(credentialHash, 5)`, for an execution and a fulfillment | `RO-05` `test_RO_05_revokingNonceZeroDoesNotStopAReusableOrder`, `RO-06` `test_RO_06_permit2SignatureRailSettlesAReusableOrderOnce`, `RO-07` `test_RO_07_nonReusableExecutionSpendsItsNonce`, `RO-07b` `test_RO_07b_nonReusableFulfillmentSpendsItsNonce` — `test/v2/ReusableOrders.t.sol`. The fulfillment replay is also asserted by `SOL-04` `test_SOL_04_anAuthenticatedFulfillmentCannotSettleTwice` — `test/v2/FulfillOrder.t.sol` | same |
| - [x] | - [ ] | `20261101T181718Z/CANCEL-01` | Cancellation by the owner: `CancelOrder(owner, orderHash)` with the hash taken from the schema oracle, `cancelledOrders` set, and a relayer or solver submission then reverts `OrderCancelled(orderHash)` before the authenticator is called (an empty `authenticationData` is refused by the hub, not by the authenticator, and no nonce is spent) while the owner's own submission still settles; cancelling twice succeeds and emits twice; cancelling one fulfillment order leaves a reusable execution order and a fulfillment order differing in `metadata` settleable; a cancelled order still settles once over a Permit2 signature, for a fulfillment and an execution | `CAN-01` `test_CAN_01_cancelledReusableExecutionIsRefusedForARelayer`, `CAN-02` `test_CAN_02_cancelledReusableFulfillmentIsRefusedForASolver`, `CAN-03` `test_CAN_03_cancellingTwiceSucceedsAndEmitsTwice`, `CAN-06` `test_CAN_06_cancellationIsolatesOneOrder`, `CAN-08` `test_CAN_08_cancellationDoesNotApplyToThePermit2SignatureRail`, `CAN-08b` `test_CAN_08b_cancelledExecutionStillSettlesOverAPermit2Signature` — `test/v2/ReusableOrders.t.sol` | same |
| - [x] | - [ ] | `20261101T181718Z/CANCEL-02` | Who may cancel and what: a caller other than the owner reverts `CallerNotOwner(caller)` for both functions, including for an order with a non-zero nonce, so the caller is checked before the nonce; the owner cancelling an order with nonce 1 or `type(uint256).max` reverts `OrderNotReusable(nonce)`; `multicall` by the owner cancels with the caller preserved, while a cancellation relayed by `forwardCalls` reverts `CallerNotOwner(callsForwarder)` and, with the entry's failure bit set, returns that revert data as the entry's result; the fuzz case draws the caller, the nonce, the order type and the metadata and asserts the refusal, the event and the mapping | `CAN-04` `test_CAN_04_onlyTheOwnerMayCancel`, `CAN-05` `test_CAN_05_ownerCannotCancelANonReusableOrder`, `CAN-07` `test_CAN_07_multicallKeepsTheCallerAndForwardingDoesNot`, `CAN-FUZZ` `testFuzz_CAN_FUZZ_cancel` — `test/v2/ReusableOrders.t.sol` | `forge test --isolate` — 305 passed; `FOUNDRY_PROFILE=deep forge test --isolate --match-path 'test/v2/{ReusableOrders,FulfillTargets}.t.sol'` — 31 passed |
| - [x] | - [ ] | `20261101T181718Z/AMOUNT-01` | The solver's amounts: an amount below the allowance moves exactly that amount on the hub-allowance, Permit2-allowance and Permit2-signature branches, with the owner and target deltas, the `TransferTokens` payload and the Permit2 allowance decrease as oracles; an amount equal to the allowance settles and an amount one above it reverts `ERC20AllowanceExceeded(index, amount, allowance)` on each branch, tested for the second and the first transfer of a two-transfer order; an amount of 0 moves nothing on its transfer; an `erc20Amounts` array one shorter or one longer than the transfers reverts `MismatchedArrayLengths()` on both fulfillment functions; an approval of amounts A is refused with `InvalidSolutionSignature()` for amounts B; a reusable order is filled with 40% and then 60% of the allowance; the fuzz case ranges the allowance over [1, 1e30] and the amount over [0, 2 * allowance] on every branch | `AMT-01` `test_AMT_01_amountBelowTheAllowanceMovesExactlyThatAmount`, `AMT-02` `test_AMT_02_amountAboveTheAllowanceIsRefusedWithItsIndex`, `AMT-03` `test_AMT_03_amountZeroMovesNothingOnItsTransfer`, `AMT-04` `test_AMT_04_amountsOfTheWrongLengthAreRefused`, `AMT-05` `test_AMT_05_theApprovalBindsTheAmounts`, `AMT-06` `test_AMT_06_reusableOrderFilledTwiceWithDifferentAmounts`, `AMT-FUZZ` `testFuzz_AMT_FUZZ_solverAmount` — `test/v2/FulfillTargets.t.sol` | same |
| - [x] | - [ ] | `20261101T181718Z/RENAME-01` | `UnauthorizedRelayer` becomes `CallerNotRelayer(address)` and `UnauthorizedSolver` becomes `CallerNotSolver(address)`. The existing expectations name the new errors and are otherwise unchanged | `ORD-02` `test_ORD_02_relayerPinningAndTheOpenSentinel` — `test/v2/ExecuteOrder.t.sol`; `ORD-03` `test_ORD_03_solverPinningAndTheOpenSentinel` — `test/v2/FulfillOrder.t.sol`; `ORD-02b` `test_ORD_02b_delegatedExecutionHonoursTheNamedRelayer`, `ORD-03b` `test_ORD_03b_delegatedFulfillmentHonoursTheNamedSolver` — `test/v2/OrderParties.t.sol` | `forge test --isolate` — 305 passed |
| - [x] | - [ ] | `20261101T181718Z/BASELINE-01` | Nonce 0 is reusable and spends no nonce, so four existing fuzz tests bound their nonce to `[1, type(uint256).max]` and still assert the exact bit spent. Existing callers of `_solution` pass `erc20Amounts` equal to the full allowance, which preserves their prior behaviour | `EX-FUZZ` `testFuzz_EX_FUZZ_delegatedRail` — `test/v2/ExecuteOrder.t.sol`; `FU-FUZZ` `testFuzz_FU_FUZZ_delegatedRail` — `test/v2/FulfillOrder.t.sol`; `SV-FUZZ-VER` `testFuzz_SV_FUZZ_VER_nonceAndDeadline`, `SV-OWN-FUZZ` `testFuzz_SV_OWN_FUZZ_ownerSignedOrder` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |

### Notes for this run

The suite has 305 cases, 25 of them new: 18 in `ReusableOrders.t.sol` (`RO-01..07b`, `CAN-01..08b`,
`CAN-FUZZ`) and 7 in `FulfillTargets.t.sol` (`AMT-01..06`, `AMT-FUZZ`). `RO-07` and `RO-07b` cover
the replay of a non-reusable order for both order types; `SOL-04` asserts the fulfillment replay
too. `CAN-FUZZ` draws a `reusable` flag in addition to the nonce, so that the success branch is
reached; the nonce is bounded to `[1, type(uint256).max]` when the flag is false.

Mutations, each confirmed to fail at least one new case and then restored (`git diff src/` was
identical before and after):

- The reusable-nonce guard removed from the key rail of `_authenticate`: `RO-01`, `RO-02`, `RO-04`,
  `RO-05`, `CAN-01`, `CAN-02`, `CAN-06` and `AMT-06` fail. The owner-rail cases `RO-03` and `RO-07`
  are unaffected.
- The same guard removed from the owner rail: `RO-03` and `RO-05` fail.
- The `OrderCancelled` check removed from `fulfillOrderWithDelegatedAuthentication`: `CAN-02` and
  `CAN-06` fail with `next call did not revert as expected`.
- `_checkAmount` removed from `toAllowanceTransferDetails`: `AMT-02` and `AMT-FUZZ` fail. The
  Permit2 allowance in those cases is twice the transfer, so Permit2 does not refuse the amount
  first and the transfer succeeds without the check.
- The caller and nonce checks swapped in `cancelReusableFulfillmentOrder`: `CAN-04` and `CAN-FUZZ`
  fail with `OrderNotReusable` where `CallerNotOwner` is expected.

The hub is 24,303 bytes, 273 below the 24,576 limit, and the authenticator is 12,742 bytes.

## Run `20261102T075108Z`

Scope: test changes that follow the forge-std upgrade from v1.11.0 to v1.17.0. The check that a
spent signature emits no `RevokeNonce` uses `vm.expectEmit` with a count of 0 in place of a scan of
the recorded logs, and the private key of `SV-OWN-FUZZ` is bounded by forge-std's
`boundPrivateKey`. No production code changes, and no case is added or removed.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261102T075108Z/NOREVOKE-01` | `_expectNoRevokeNonce` in `HubBase` replaces `_assertNoRevokeNonce` and the transcribed `REVOKE_NONCE_TOPIC`. It expects the next call to emit no `RevokeNonce` from any contract, whatever its namespace and nonce, and is placed immediately before each call the earlier scan covered; auth data that was built inline in the call is built first. The other assertions of each case are unchanged | `DEL-02` — `test/v2/Delegation.t.sol`; `RO-01`, `RO-02`, `RO-03`, `RO-04` — `test/v2/ReusableOrders.t.sol`; `SV-01`, `SV-REV-02`, `SV-OWN-01`, `SV-OWN-02`, `SV-OWN-03`, `SV-OWN-FUZZ` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 292 passed |
| - [x] | - [ ] | `20261102T075108Z/KEYBOUND-01` | The owner's private key in `SV-OWN-FUZZ` is bounded with `boundPrivateKey`, whose domain `[1, N - 1]` for the secp256k1 order `N` is the domain of the removed local `SECP256K1_N` bound | `SV-OWN-FUZZ` `testFuzz_SV_OWN_FUZZ_ownerSignedOrder` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | same |

### Notes for this run

The 13 cases of `test/v1/KSAllowanceHub.t.sol` fork mainnet through `RPC_1` and were not run; no
file they compile against changed. With them the suite has 305 cases, as before.

The expectation was confirmed before the conversion: a `RevokeNonce` emitted by the hub or by the
authenticator, with a namespace and nonce other than those of the expectation, fails it with `log
emitted but expected 0 times`, and a settlement that emits none passes it. It is also accepted
alongside the existing `vm.expectEmit` of `DEL-02` and `SV-REV-02`, in either order.

Mutation: an emission of `RevokeNonce` added after each `_useUnorderedNonce` call of
`TwoTiersOrderAuthenticator` and `AuthDelegator` fails `DEL-02`, `SV-01`, `SV-REV-02`, `SV-OWN-01`,
`SV-OWN-02`, `SV-OWN-03` and `SV-OWN-FUZZ`. `RO-01` to `RO-04` spend no nonce and still pass. The
source was restored and `git diff src/` was empty afterwards.

The description of `20261030T194233Z/EVT-05` refers to the recorded logs; its cases now use the
expectation of `NOREVOKE-01`.

## Run `20261102T103911Z`

Scope: the address an authenticator accepts on its caller-only functions is no longer named after
the hub, because an authenticator may also be called by another authenticator in a chain. In
`OrderAuthenticatorBase`, `ALLOWANCE_HUB` becomes `AUTHORIZED_CALLER` and `onlyAllowanceHub`
becomes `onlyAuthorizedCaller`; in `IOrderAuthenticator`, `CallerNotAllowanceHub` becomes
`CallerNotAuthorized`. Behaviour is unchanged, and no case is added or removed.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261102T103911Z/RENAME-01` | The existing expectations name `CallerNotAuthorized(caller)` with the same caller as before, and `SV-05` is renamed to `test_SV_05_onlyTheAuthorizedCallerMayAuthenticate`; the tests deploy the authenticator with the hub as its authorized caller | `SV-05` `test_SV_05_onlyTheAuthorizedCallerMayAuthenticate` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol`; `DEL-12` `test_DEL_12_initAuthenticationIsHubOnly` — `test/v2/Delegation.t.sol`; `FWD-16` `test_FWD_16_authenticatorRefusesTheForwarderOnHubOnlyCalls` — `test/v2/Forwarder.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 292 passed |

## Run `20261102T132026Z`

Scope: the order field `string metadata` becomes `bytes extraData` in `ExecutionOrder`, `FulfillmentOrder`, `ExecutionWitness` and `FulfillmentWitness`. The hash of the field is unchanged, because EIP-712 hashes a `bytes` value as the keccak256 of its content, the same as a `string`. Only the type strings change, and no case is added or removed.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261102T132026Z/RENAME-01` | The tests name the field `extraData` and the fixtures, helpers and fuzz struct use `bytes`. The typehashes of ExecutionOrder, FulfillmentOrder, ExecutionWitness, FulfillmentWitness and SolutionApproval and both Permit2 witness type strings change. | `AUTH-14` `test_AUTH_14_authenticationBindsExtraData` and `AUTH-15` `test_AUTH_15_witnessPinsExtraData` — `test/v2/ExecuteOrder.t.sol`; `AUTH-16` `test_AUTH_16_witnessPinsExtraData` and `AUTH-17` `test_AUTH_17_authenticationBindsExtraData` — `test/v2/FulfillOrder.t.sol`; `test_T712_executionWitnessExtraDataStructHash`, `test_T712_fulfillmentWitnessExtraDataStructHash` and `test_T712_ordersExtraDataStructHash` — `test/v2/types/Eip712.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 292 passed |
| - [x] | - [ ] | `20261102T132026Z/HASH-01` | The EIP-712 hashers of calldata structs hash each `bytes` member with solady's `EfficientHashLib.hashCalldata` in place of `keccak256`: `extraData` of the two orders and the two witnesses, `GenericCall.data`, both inputs of `ValidationParams` and `AuthKey.publicKey`. The memory hashers are unchanged. The hashes are unchanged, so every existing struct-hash, signature and settlement case covers the change | `T712-*` — `test/v2/types/Eip712.t.sol`, `test/v2/types/SchemaAudit.t.sol`; the order, witness and key cases of `test/v2/ExecuteOrder.t.sol`, `test/v2/FulfillOrder.t.sol` and `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 292 passed |

## Run `20261102T172124Z`

Scope: `IOrderAuthenticator.authenticateFulfillment` takes the fulfillment's `FulfillmentSolution` between the order hash and the authentication data, and the hub passes the solution submitted with the order. `TwoTiersOrderAuthenticator` does not read it.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261102T172124Z/AUTH-18` | The authenticator receives the order, its EIP-712 hash, the solution and the authentication data unaltered, and the order settles | `AUTH-18` `test_AUTH_18_authenticatorReceivesTheOrderAndTheSolution` — `test/v2/FulfillOrder.t.sol`; the mocks in `test/v2/Delegation.t.sol` and `test/v2/Guards.t.sol` and the callers in `test/v2/Forwarder.t.sol` (`FWD-16`) and `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` (`SV-05`) take the new parameter | `forge test --isolate --no-match-path 'test/v1/*'` — 293 passed |

## Run `20261103T000000Z`

Scope: reusable orders are removed. Nonce 0 is an ordinary nonce, the hub keeps no record of cancelled orders, and whether an order may settle more than once is the authenticator's decision.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261103T000000Z/REMOVE-01` | The `RO-*` and `CAN-*` cases of `test/v2/ReusableOrders.t.sol` are deleted with the behaviour they covered: the nonce-free reusable order, `cancelReusableExecutionOrder`, `cancelReusableFulfillmentOrder`, `cancelledOrders` and the `CancelOrder` event. 18 tests are deleted, and `AMT-06`, which filled a reusable order twice, is deleted with them. Nonce 0 is spent as any other nonce, so the nonce cases of `SV-09` and `SV-OWN-*` cover it. The nonce domains of `EX-FUZZ`, `FU-FUZZ`, `SV-FUZZ-VER` and `SV-OWN-FUZZ` include 0 again, as they did before the reusable order | `RO-01..07b` and `CAN-01..08b` with `CAN-FUZZ` — `test/v2/ReusableOrders.t.sol` (deleted); `AMT-06` — `test/v2/FulfillTargets.t.sol`; `testFuzz_EX_FUZZ_delegatedRail` — `test/v2/ExecuteOrder.t.sol`; `testFuzz_FU_FUZZ_delegatedRail` — `test/v2/FulfillOrder.t.sol`; `testFuzz_SV_FUZZ_VER_nonceAndDeadline`, `testFuzz_SV_OWN_FUZZ_ownerSignedOrder` — `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 274 passed |

## Run `20261103T060000Z`

Scope: the `deadline` field of `ExecutionOrder`, `FulfillmentOrder` and `FulfillmentSolution` becomes `expiration` in the structs and in the type strings that embed them. An expired order, solution or key is refused by `DeadlineChecker` with `DeadlinePassed(expiration, currentTime)`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261103T060000Z/RENAME-01` | The tests name the field `expiration`, and the order fixtures, the order and solution helpers and the fuzz structs use it. The typehashes of ExecutionOrder, FulfillmentOrder, FulfillmentSolution and SolutionApproval change, and so do the hashes of both Permit2 witnesses that carry them. The `deadline` of the delegation, the key updates, the nonce revocation and every Permit2 permit is unchanged. `GUARD-04` and `GUARD-05` are renamed to `test_GUARD_04_expirationBoundaryOnTheOrderEntryPoints` and `test_GUARD_05_pauseTakesPrecedenceOverTheExpiration`. | Struct hashes and differential hashes: `test_T712_executionOrderStructHash`, `test_T712_fulfillmentOrderStructHash`, `test_T712_fulfillmentSolutionStructHash`, `test_T712_solutionApprovalStructHash`, `testFuzz_T712_DIFF_executionOrder`, `testFuzz_T712_DIFF_fulfillmentOrder` and `test_T712_ordersExtraDataStructHash` — `test/v2/types/Eip712.t.sol`; witness digests through `HubBase` — `AUTH-02`, `AUTH-04`, `AUTH-07`, `AUTH-15`, `AUTH-16`, `ORD-01b`, `ORD-02`, `ORD-03` — `test/v2/ExecuteOrder.t.sol`, `test/v2/FulfillOrder.t.sol`; order fixtures — `test/v2/base/HubBase.sol`, `test/v2/CalldataHygiene.t.sol`, `test/v2/OrderParties.t.sol`, `test/v2/Settlement.t.sol`, `test/v2/Guards.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 274 passed |
| - [x] | - [ ] | `20261103T060000Z/KEYEXP-01` | `TwoTiersOrderAuthenticator` checks a key's expiration with `DeadlineChecker._checkDeadline`, so an expired master or session key is refused with `DeadlinePassed(expiration, currentTime)`, inclusively at the boundary, and `AuthKeyExpired` is removed. The expectations change selector only; the arguments are unchanged | `SV-07` `test_SV_07_expiryBoundary`, `SV-07b` `test_SV_07b_expiryBoundaryOnTheFulfillmentPath`, `SV-TIER-12` `test_SV_TIER_12_anExpiredKeyCannotBeApproved`, `SV-TIER-12b` `test_SV_TIER_12b_anExpiredMasterKeyCanApproveNothing`, `SV-ORD-01..03` and the other `AuthKeyExpired` expectations of `test/v2/authenticators/TwoTiersOrderAuthenticator.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 274 passed |

## Run `20261104T140601Z`

Scope: `FulfillmentSolution` gains a `nonce` before `expiration`. The hub spends `solution.nonce` in the `solutionApprover`'s address namespace whenever a solution approval is checked, so each approval settles at most once. A dead-address approver spends nothing. The typehashes of FulfillmentSolution and SolutionApproval change.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261104T140601Z/HASH-01` | The solution nonce is a member of the FulfillmentSolution struct hash and of the SolutionApproval hash. Changing it changes both, through the memory and calldata hashers. The expected hashes come from the generated JSON bindings | `test_T712_fulfillmentSolutionStructHash` and `test_T712_solutionApprovalStructHash` — `test/v2/types/Eip712.t.sol`; `SchemaAudit` rows — `test/v2/types/SchemaAudit.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 280 passed |
| - [x] | - [ ] | `20261104T140601Z/SOL-06` | An approval is spent when it settles. After a Permit2 settlement the solution nonce is set in the approver's namespace, and the same order and approval submitted again revert `NonceAlreadyUsed` before Permit2 sees its nonce again. The case was `test_SOL_06_anApprovalIsSpentWithItsOrder` and asserted an untouched namespace and a Permit2 `InvalidNonce` | `SOL-06` `test_SOL_06_anApprovalSettlesOnce` — `test/v2/FulfillOrder.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 280 passed |
| - [x] | - [ ] | `20261104T140601Z/SOL-07` | The owner settles an order twice. The same approval reverts `NonceAlreadyUsed` on the second call, and an approval with a fresh nonce settles | `SOL-07` `test_SOL_07_anApprovalCannotBeReplayedOnTheOwnerRail` — `test/v2/FulfillOrder.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 280 passed |
| - [x] | - [ ] | `20261104T140601Z/SOL-08` | The approver revokes an unused approval with `revokeNonce`, which emits `RevokeNonce`, and a fulfillment with that approval reverts `NonceAlreadyUsed` | `SOL-08` `test_SOL_08_theApproverRevokesAnApproval` — `test/v2/FulfillOrder.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 280 passed |
| - [x] | - [ ] | `20261104T140601Z/SOL-09` | A dead-address approver spends no nonce: the same nonzero solution nonce settles twice and the dead address's namespace stays 0 | `SOL-09` `test_SOL_09_theSentinelApproverSpendsNothing` — `test/v2/FulfillOrder.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 280 passed |
| - [x] | - [ ] | `20261104T140601Z/SOL-10` | The Permit2 entry point spends the approval nonce as the delegated entry point does | `SOL-10` `test_SOL_10_thePermit2RailSpendsTheApprovalNonce` — `test/v2/FulfillOrder.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 280 passed |
| - [x] | - [ ] | `20261104T140601Z/SOL-11` | Over a drawn nonce, exactly that bit is set in the approver's namespace after a settlement and a replay reverts `NonceAlreadyUsed` with that nonce | `SOL-11` `testFuzz_SOL_11_exactlyTheSolutionNonceIsSpent` — `test/v2/FulfillOrder.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 280 passed |
| - [x] | - [ ] | `20261104T140601Z/SOL-12` | The approver's namespace is shared with its `updateDelegation` nonces: an approval with a nonce spent by a delegation update reverts `NonceAlreadyUsed` | `SOL-12` `test_SOL_12_theApproverNamespaceIsSharedWithDelegationNonces` — `test/v2/FulfillOrder.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 280 passed |
| - [x] | - [ ] | `20261104T140601Z/EXISTING-01` | Existing cases that settle twice with one approver give each settlement a distinct solution nonce: `AUTH-07b` (second route nonce 1) and `SOL-01` (second route nonce 1). `FU-FUZZ` delegated rail now expects bit 0 of the approver's word 0 set when the solution is approved and 0 otherwise. `SOL-04` NatSpec no longer claims the approval carries no nonce. The solution helpers of `HubBase` take or set a nonce | `test_AUTH_07b_solutionApproverIsBoundByTheWitness`, `test_SOL_01_oneApprovalBindsOneOrder`, `testFuzz_FU_FUZZ_delegatedRail` — `test/v2/FulfillOrder.t.sol`; `test/v2/base/HubBase.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 280 passed |

## Run `20261106T090000Z`

Scope: the hub no longer refuses an order settled inside a fulfillment, and `msgSender()` is restored when each order returns. A fulfillment that must not run alongside another order enforces it through its `ownerCalls`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261106T090000Z/NEST-01` | Orders nested inside execution router calls settle at every depth up to 6, over the innermost type and the top rail, and each level sees its owner and restores it. Replaces `LOCK-02` `testFuzz_LOCK_02_nestedOrdersRestoreEachOwner` of HEAD; assertions and `NestingParams` are unchanged | `NEST-01` `testFuzz_NEST_01_nestedOrdersRestoreEachOwner` — `test/v2/Settlement.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |
| - [x] | - [ ] | `20261106T090000Z/NEST-02` | The ERC721 receiver hook of a fulfillment settles an execution the receiver owns that calls `router` once. The NFT reaches the receiver, the router sees the receiver as `msgSender`, the fulfillment's `TransferTokens` precedes the nested one, and nothing is recorded afterwards. Replaces `LOCK-03` `test_LOCK_03_receiverHookIsRefusedInsideAFulfillment` of HEAD | `NEST-02` `test_NEST_02_receiverHookSettlesAnOrderInsideAFulfillment` — `test/v2/Settlement.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |
| - [x] | - [ ] | `20261106T090000Z/NEST-03` | Over the type and rail of the outer order, the nested entry point (execution or fulfillment, delegated or Permit2) and whether an execution of the owner wraps the outer order, an order settles inside another. The outer router sees the outer owner before and after, the nested router sees the nested owner, and every `TransferTokens` carries its caller, owner and order hash. The outer and nested owners differ in every combination. Replaces `LOCK-06` `testFuzz_LOCK_06_noOrderSettlesInsideAFulfillment` of HEAD and absorbs `LOCK-05` `test_LOCK_05_fulfillmentLockIsReleasedForTheNextSibling` | `NEST-03` `testFuzz_NEST_03_anOrderSettlesInsideAnotherOnEveryEntryPoint` — `test/v2/Settlement.t.sol`; key-taking `_signExecutionWitness` and `_signFulfillmentWitness` overloads — `test/v2/base/HubBase.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |
| - [x] | - [ ] | `20261106T090000Z/NEST-04` | A router may call `revokeNonce` inside an order, and the nonce is spent in the router's namespace, not the owner's. Replaces `LOCK-04` `test_LOCK_04_revokeNonceIsReachableFromInsideAnOrder` of HEAD | `NEST-04` `test_NEST_04_revokeNonceIsReachableFromInsideAnOrder` — `test/v2/Settlement.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |
| - [x] | - [ ] | `20261106T090000Z/NEST-05` | A nested order cannot spend the outer order's value. Replaces `LOCK-07` `test_LOCK_07_nestedOrderCannotSpendTheOuterValue` of HEAD | `NEST-05` `test_NEST_05_nestedOrderCannotSpendTheOuterValue` — `test/v2/Settlement.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |
| - [x] | - [ ] | `20261106T090000Z/GATE-01` | The fulfillment Permit2 rail is pausable, expiration-checked and native-guarded, one step each after a control that settles. The step that expected `AlreadyLocked` is removed. Replaces `test_GATE_01_fulfillPermit2CarriesTheFourModifiers`; the NatSpec of `GATE-02` no longer refers to the lock | `GATE-01` `test_GATE_01_fulfillPermit2CarriesTheThreeModifiers` — `test/v2/Guards.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |
| - [x] | - [ ] | `20261106T090000Z/FWD-REENTRY-01` | The comment says the hub refuses no order that starts inside a `forwardCalls` batch. The assertions are unchanged | `FWD-REENTRY-01` `test_FWD_REENTRY_01_relayedPermitMayReenterTheHub` — `test/v2/Forwarder.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |
| - [x] | - [ ] | `20261106T090000Z/SUPERSEDED-01` | The `LOCK` cases of HEAD are superseded by `NEST-01..05` of this run and their test functions are removed. `LOCK-05` is absorbed by `NEST-01` and `NEST-03` | `testFuzz_LOCK_02_nestedOrdersRestoreEachOwner`, `test_LOCK_03_receiverHookIsRefusedInsideAFulfillment`, `test_LOCK_04_revokeNonceIsReachableFromInsideAnOrder`, `test_LOCK_05_fulfillmentLockIsReleasedForTheNextSibling`, `testFuzz_LOCK_06_noOrderSettlesInsideAFulfillment`, `test_LOCK_07_nestedOrderCannotSpendTheOuterValue` — removed from `test/v2/Settlement.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |
| - [x] | - [ ] | `20261106T090000Z/EIP712-01` | `test_T712_executionOrderStructHash` NatSpec states that it compares the memory and calldata hashers against the same `SchemaHash` value. No behaviour change | `test_T712_executionOrderStructHash` — `test/v2/types/Eip712.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |
| - [x] | - [ ] | `20261106T090000Z/APR-NOTE-01` | `APR-01` and `AMT-05` carry a comment that the refused attempt reverts, so the solution nonce it carries stays unspent for the valid submission. No behaviour change | `test_APR_01_theApprovalBindsTheTargets`, `test_AMT_05_theApprovalBindsTheAmounts` — `test/v2/FulfillTargets.t.sol` | `forge test --isolate --no-match-path 'test/v1/*'` — 279 passed |

## Run `20261107T120000Z`

Scope: the solution approval is checked only when the caller is not `order.owner`; the owner's call verifies no `solutionSignature` and spends no `solution.nonce` on either fulfillment entry point.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261107T120000Z/OWNER-APR-01` | When the owner submits an order with a named, non-dead `solutionApprover` and a garbage solution signature (`0xdead` or empty), both fulfillment entry points settle, the target receives the transfer, and the approver's nonce for `solution.nonce` is not spent | `OWNER-APR-01` `testFuzz_OWNER_APR_01_ownerSettlesWithoutAnApproval` — `test/FulfillOrder.t.sol` | `forge test --isolate` — 281 passed |
| - [x] | - [ ] | `20261107T120000Z/OWNER-APR-02` | The same order and solution with the same garbage signature, submitted by the solver over a valid authentication (delegated) or a valid witness signature (Permit2), reverts `InvalidSolutionSignature()` and moves nothing | `OWNER-APR-02` `testFuzz_OWNER_APR_02_solverIsRefusedWithoutAnApproval` — `test/FulfillOrder.t.sol` | `forge test --isolate` — 281 passed |
| - [x] | - [ ] | `20261107T120000Z/EXISTING-01` | Existing cases that called with the owner while exercising the approval now encode the owner's exemption or use a non-owner caller. Renamed: `test_AUTH_01b_fulfillmentPermit2SelfSubmitted` to `test_AUTH_01b_fulfillmentPermit2SelfSubmittedChecksNoApproval` (the owner settles with a mismatched approval and spends no nonce) and `test_SOL_07_anApprovalCannotBeReplayedOnTheOwnerRail` to `test_SOL_07_anApprovalNonceCannotBeReusedForAnotherOrder` (two orders share a solution nonce). Submitter changed from the owner to a relayer over a valid authentication, or to the solver over a witness: `SOL-01`, `SOL-02`, `SOL-03`, `SOL-08`, `SOL-10`, `SOL-11` (replay by a second order with the same solution nonce), `SOL-12`, `APR-01`, `AMT-05`. `SOL-01` takes an order nonce | `test_AUTH_01b_fulfillmentPermit2SelfSubmittedChecksNoApproval`, `test_SOL_07_anApprovalNonceCannotBeReusedForAnotherOrder`, `test_SOL_01_oneApprovalBindsOneOrder`, `test_SOL_02_sentinelApproverAcceptsAnyRoute`, `test_SOL_03_malformedApprovalSignature`, `test_SOL_08_theApproverRevokesAnApproval`, `test_SOL_10_thePermit2RailSpendsTheApprovalNonce`, `testFuzz_SOL_11_exactlyTheSolutionNonceIsSpent`, `test_SOL_12_theApproverNamespaceIsSharedWithDelegationNonces` — `test/FulfillOrder.t.sol`; `test_APR_01_theApprovalBindsTheTargets`, `test_AMT_05_theApprovalBindsTheAmounts` — `test/FulfillTargets.t.sol` | `forge test --isolate` — 281 passed |

## Run `20261110T090000Z`

Scope: `ExecutionOrder` and `FulfillmentOrder` carry a signed `bytes clientData` after `extraData`, hashed like `extraData` in the orders, the witnesses and the solution approval, and emitted as the last argument of `TransferTokens`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261110T090000Z/CLIENT-01` | Over the four entry points (delegated and Permit2 execution submitted by the relayer, delegated and Permit2 fulfillment submitted by the solver) and over any client data, the order settles and `TransferTokens` is emitted with exactly that client data, full payload and all three indexed topics | `CLIENT-01` `testFuzz_CLIENT_01_clientDataIsEmittedAsGiven` (`ClientDataFuzz`) — `test/Settlement.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 287 passed |
| - [x] | - [ ] | `20261110T090000Z/CLIENT-02` | An order authenticated or witnessed with client data A and submitted with A plus one byte is refused on each entry point: `InvalidOrderSignature()` of the authenticator on the delegated rails, Permit2 `InvalidSigner()` on the Permit2 rails. Nothing moves | `CLIENT-02` `testFuzz_CLIENT_02_clientDataIsCoveredByTheSignature` (`ClientDataFuzz`), `test_CLIENT_02b_emptyClientDataIsCoveredByTheSignature` — `test/Settlement.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 287 passed |
| - [x] | - [ ] | `20261110T090000Z/CLIENT-SCHEMA` | The type strings and typehashes of `ExecutionOrder`, `FulfillmentOrder`, `ExecutionWitness`, `FulfillmentWitness` and `SolutionApproval` end the order and witness members with `bytes extraData,bytes clientData`, checked against type strings written out in the test. Both witness hashers, both order hashers and the Permit2 witness strings agree with the regenerated `bind-json` schemas; the witness test helpers take `clientData` | `test_T712_SCHEMA_clientDataTypeStringsWrittenOut` — `test/types/SchemaAudit.t.sol`; `test_T712_witnessClientDataStructHash`, `test_T712_ordersClientDataStructHash` — `test/types/Eip712.t.sol`; `utils/JsonBindings.sol` regenerated, second run unchanged | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 287 passed |
| - [x] | - [ ] | `20261110T090000Z/CLIENT-EXISTING` | The `TransferTokens` topic of `HubBase` ends in `bytes`; every existing payload expectation (`SET-01..03`, `OWN-07`, `NEST-02`, `EVT-01`, `AMT-01`, `AMT-03`, `NEST-01`, `NEST-03`) appends the order's empty client data. Order builders set an empty `clientData`; the witness builders copy the order's. `SettlementTest` now extends `AuthenticatorBase` | `test/Settlement.t.sol`, `test/FulfillTargets.t.sol`, `test/base/HubBase.sol`, `test/base/V2TestBase.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 287 passed |

## Run `20261114T120000Z`

Scope: `CallsForwarder` and `PackedBits` are removed and `forwardCalls` takes `IMulticall3.Call3[]` and calls `aggregate3` on the canonical Multicall3 deployment set in the hub's constructor. Each target sees Multicall3 as `msg.sender`, and a failing call whose `allowFailure` is false reverts the batch with Multicall3's own error.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261114T120000Z/PERMITS-01` | Each self-authorising permit shape is relayed through `hub.forwardCalls` with Multicall3 as the caller the target sees: EIP-2612, DAI-style, Uniswap v3 and v4 ERC-721, and the Permit2 batch and single overloads. The allowance, approval, expiration and nonce are the oracle | `PF-01..05`, `FWD-17` `test_PF_01_eip2612PermitForwarded`, `test_PF_02_daiStylePermitForwarded`, `test_PF_03_erc721V3PermitForwarded`, `test_PF_04_erc721V4PermitForwarded`, `test_PF_05_permit2BatchPermitForwarded`, `test_FWD_17_permit2SinglePermitForwarded` — `test/Forwarder.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 282 passed |
| - [x] | - [ ] | `20261114T120000Z/AUTH-RELAY-01` | `updateAuthentication` on both rails and `updateDelegation` are relayed through Multicall3 on the signer's signature. An owner relaying their own unsigned `updateAuthentication` or `updateDelegation` is refused, and the refusal is read from the call's result with `allowFailure` true. The hub-only authenticator calls are refused with Multicall3 as the reported caller | `FWD-13`, `FWD-14`, `FWD-16`, `FWD-20`, `FWD-21`, `FWD-22` `test_FWD_13_updateAuthenticationIsRelayedAndApprovesTheKey`, `test_FWD_14_emptySignatureIsRefusedEvenFromTheOwner`, `test_FWD_16_authenticatorRefusesMulticall3OnHubOnlyCalls` (renamed from `test_FWD_16_authenticatorRefusesTheForwarderOnHubOnlyCalls`), `test_FWD_20_updateAuthenticationIsRelayedOnTheMasterKeyRail`, `test_FWD_21_updateDelegationIsRelayed`, `test_FWD_22_relayedDelegationNeedsTheOwnersSignature` — `test/Forwarder.t.sol`; `MC-06`, `MC-09` — `test/Multicall.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 282 passed |
| - [x] | - [ ] | `20261114T120000Z/FAILMODE-01` | `allowFailure` is per call. With it false, a failing call reverts the batch with Multicall3's `Error('Multicall3: call failed')` and rolls back the entries that ran; with it true, the failure is recorded as that call's result and the batch continues. A relayed `transfer` of Multicall3's own balance is refused by the token with Multicall3 as the holder. `PF-FUZZ` takes any mask of `allowFailure` over valid and expired permits. `test_PF_08_failingCallBubblesWhenNotAllowed` is renamed to `test_PF_08_failingCallRevertsWithMulticall3ErrorWhenNotAllowed` | `PF-06`, `PF-06b`, `PF-08`, `PF-09`, `PF-FUZZ` `test_PF_06_relayedCallWithoutAuthorityIsRefusedByItsTarget`, `test_PF_06b_failingTransferUnwindsTheBatch`, `test_PF_08_failingCallRevertsWithMulticall3ErrorWhenNotAllowed`, `test_PF_09_failingCallIsCarriedPastWhenAllowed`, `testFuzz_PF_FUZZ_allowFailureBits` — `test/Forwarder.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 282 passed |
| - [x] | - [ ] | `20261114T120000Z/SHAPE-01` | An empty `Call3[]` is a no-op. Multicall3 relays a permit and a failing call when called directly (`test_FWD_23_forwarderRelaysWhenCalledDirectly` renamed to `test_FWD_23_multicall3RelaysWhenCalledDirectly`). `hub.forwardCalls` calls the target with Multicall3 as `msg.sender` (`test_FWD_24_hubForwardsThroughTheForwarder` renamed to `test_FWD_24_hubForwardsThroughMulticall3`) | `FWD-18`, `FWD-23`, `FWD-24` `test_FWD_18_emptyBatchIsANoOp`, `test_FWD_23_multicall3RelaysWhenCalledDirectly`, `test_FWD_24_hubForwardsThroughMulticall3` — `test/Forwarder.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 282 passed |
| - [x] | - [ ] | `20261114T120000Z/GUARDS-01` | A pause does not close `forwardCalls`; native value sent with it remains in the hub and none reaches Multicall3; a relayed permit may reenter the hub and settle an order. The assertions are unchanged | `FWD-PAUSE-01`, `FWD-VALUE-01`, `FWD-REENTRY-01` `test_FWD_PAUSE_01_forwardStillWorksWhilePaused`, `test_FWD_VALUE_01_valueSentWithForwardIsStranded`, `test_FWD_REENTRY_01_relayedPermitMayReenterTheHub` — `test/Forwarder.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 282 passed |
| - [x] | - [ ] | `20261114T120000Z/WIRING-01` | The hub is constructed with the Multicall3 address in every test base, and the fresh deployment of `MGMT-01` passes the same address. Multicall3's runtime code is placed at its canonical address with `vm.etch` from the checked-in artifact, and `multicall3` is exposed by `HubBase`. The `Multicall` batches that include `forwardCalls` build `Call3[]` through `_call3s`; the batch whose relayed call is refused now expects `Error('Multicall3: call failed')` | `test/base/HubBase.sol`, `test/Management.t.sol`, `test/Multicall.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 282 passed |
| - [x] | - [ ] | `20261114T120000Z/ARTIFACT-01` | `test/artifacts/Multicall3.json` holds the canonical runtime code, read with `cast code 0xcA11bde05977b3631167028862bE2a173976CA11`, and `test/artifacts/README.md` states the regeneration command. The deploy script reads `multicall3` from `script/config/multicall3.json` | `test/artifacts/Multicall3.json`, `test/artifacts/README.md`, `script/config/multicall3.json`, `script/DeployKSAllowanceHubV2.s.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 282 passed |
| - [x] | - [ ] | `20261114T120000Z/SUPERSEDED-01` | Removed with their subject: `test_PF_07_mismatchedArrayLengths` (a `Call3[]` has no pair of arrays whose lengths can differ); `test_FWD_25_forwarderHasNoMulticall` (the property belonged to `CallsForwarder`); `test_PB_01_positionsThatExistAndPositionsThatDoNot`, `testFuzz_PB_01b_everyPositionAgreesWithTheWord`, `test_PB_02_resultIsACanonicalBool` (`PackedBits` is deleted, as `allowFailure` is a `bool` per call) | `PF-07`, `FWD-25` — removed from `test/Forwarder.t.sol`; `PB-01`, `PB-01b`, `PB-02` — `test/base/PackedBits.t.sol` deleted | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 282 passed |
| - [x] | - [ ] | `20261114T120000Z/SUPERSEDED-02` | The Permit2 artifact cases are removed: every suite deploys the artifact and runs the real Permit2 against it | `ART-01` `test_ART_01_artifactIsTheCanonicalPermit2`, `ART-02` `test_ART_02_deploysAndScopesItsOwnDomain` — `test/base/Permit2Artifact.t.sol` deleted | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 280 passed |

## Run `20261117T000000Z`

Scope: Move the two-tiers authenticator to ks-ahv2-authenticator-sc; hub tests authenticate with a test-only signer mock.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261117T000000Z/MOCK-01` | The hub tests that reach the hub over the delegated-authentication rail deploy `SignerAuthenticatorMock` through `SignerAuthenticatorBase`. The owner approves a signer, an order is signed by an approved signer, and the signer's nonce namespace is the address of the signer. The tests that exercised the authenticator's keys are rewritten to approve and refuse signers: the authenticator's `UpdateSigner` precedes the hub's `UpdateDelegation`, a withdrawn delegation leaves the signer approved, a payload truncated by one word reverts with empty data and an empty signature reverts with `InvalidOrderSignature`, the nonces of an order and of a signed approval are spent in the namespaces of the signer and of the owner, and an approval signed on another chain is refused. `test_MC_06_approveAMasterKeyAndSpendOnItInOneBatch` is renamed to `test_MC_06_approveASignerAndSpendOnItInOneBatch`, and `test_FWD_13_updateAuthenticationIsRelayedAndApprovesTheKey` to `test_FWD_13_updateAuthenticationIsRelayedAndApprovesTheSigner` | `DEL-01`, `DEL-06`, `DEL-12` `test_DEL_01_selfDelegationSpendsNoNonce`, `test_DEL_06_withdrawDelegation`, `test_DEL_12_initAuthenticationIsHubOnly` — `test/Delegation.t.sol`; `AUTH-13`, `AUTH-14`, `EX-FUZZ` `test_AUTH_13_malformedAuthenticationDataRejected`, `test_AUTH_14_authenticationBindsExtraData`, `testFuzz_EX_FUZZ_delegatedRail` — `test/ExecuteOrder.t.sol`; `AUTH-17`, `OWN-03`, `SOL-04`, `FU-FUZZ` `test_AUTH_17_authenticationBindsExtraData`, `test_OWN_03_authenticationBindsOwnerCalls`, `test_SOL_04_anAuthenticatedFulfillmentCannotSettleTwice`, `testFuzz_FU_FUZZ_delegatedRail` — `test/FulfillOrder.t.sol`; `ORD-04` `test_ORD_04_delegatedExecutionDrawsOnTheNamedOwner` — `test/OrderParties.t.sol`; `CLIENT-02` `testFuzz_CLIENT_02_clientDataIsCoveredByTheSignature`, `test_CLIENT_02b_emptyClientDataIsCoveredByTheSignature` — `test/Settlement.t.sol`; `DOM-01` `test_DOM_01_bothDomainsAreChainScoped` — `test/Management.t.sol`; `FWD-13`, `FWD-14`, `FWD-16` `test_FWD_13_updateAuthenticationIsRelayedAndApprovesTheSigner`, `test_FWD_14_emptySignatureIsRefusedEvenFromTheOwner`, `test_FWD_16_authenticatorRefusesMulticall3OnHubOnlyCalls` — `test/Forwarder.t.sol`; `MC-06` `test_MC_06_approveASignerAndSpendOnItInOneBatch` — `test/Multicall.t.sol`; `test/mocks/SignerAuthenticatorMock.sol`, `test/base/SignerAuthenticatorBase.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 184 passed, 0 failed, in 14 suites |
| - [x] | - [ ] | `20261117T000000Z/MOVED-01` | The cases that depend on the two-tiers authenticator are removed from the hub and run in ks-ahv2-authenticator-sc against `HierarchicalAuthKeyAHV2Authenticator`, with the hub as a submodule. The tests of the authenticator's own EIP-712 types and schemas move with it. The hub suite goes from 280 to 184 tests | `NONCE-06` is now `SV-HUB-01`, `DEL-10` is `SV-HUB-02`, `DEL-11` is `SV-HUB-03`, `FWD-20` is `SV-HUB-04` and `MC-08` is `SV-HUB-05`, in `HubIntegration.t.sol`; the `SV-*` suite is `HierarchicalAuthKeyAHV2AuthenticatorTest`; `T712-09..12` are now `T712-01..04`; the four schema assertions of `SchemaAuditTest` are now `HierarchicalAuthKeySchemaAuditTest` — all in ks-ahv2-authenticator-sc | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 184 passed, 0 failed, in 14 suites |
| - [x] | - [ ] | `20261117T000000Z/IMPORTS-01` | The files under `test/base`, `test/mocks` and `test/libraries` import with relative paths, so that a repository holding the hub as a submodule can inherit them. `V2TestBase._artifactsDir()` is the directory of the checked-in Permit2 and Multicall3 artifacts, `test/artifacts/` by default, and an inheriting repository overrides it | `test/base/V2TestBase.sol`, `test/base/HubBase.sol`, `test/base/SchemaHash.sol`, `test/mocks/RouterMock.sol`, `test/mocks/PermitTokenMocks.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate` — 184 passed, 0 failed, in 14 suites |

### Notes for this run

The hub suite went from 280 to 184 tests, because 96 moved to the new repo.

## Run `20261118T000000Z`

Scope: One order type (`AHV2Order` / `AHV2Solution` / `AHV2Witness`), hooks in place of validators, `IAHV2SolverCallee` / `IAHV2OwnerCallee` callees with `solverData`, `exclusiveCaller`; tests reorganized by concern.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261118T000000Z/AHV2-ENTRY-01` | Both settle entry points on AHV2 orders: owner submission needs no authentication, the exclusive caller (or any caller under the dead address) is checked before `authenticate`, undelegated and malformed authentication is refused, the asset source is the submitter's argument | AUTH-*, ORD-* in `settlement/Authentication.t.sol`; ORDER-FUZZ in `settlement/SettleFuzz.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate`: 176 passed, 0 failed, 17 suites |
| - [x] | - [ ] | `20261118T000000Z/HOOKS-01` | Hooks replace validators: flags 0x01 / 0x02 select `beforeSettlement` / `afterSettlement`, other bits are ignored, each hook receives its index, the before result reaches the after call (empty when before is not selected), hooks run while `msgSender` is the owner, the after call runs after the owner calls, both signatures bind the hooks | HOOK-01..10 in `settlement/Hooks.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate`: 176 passed, 0 failed, 17 suites |
| - [x] | - [ ] | `20261118T000000Z/CALLEE-01` | Solver calls reach only `solverCall` and owner calls reach only `ownerCall(ownerData, solverData)`; callees must hold `WHITELISTED_CALLEE_ROLE`; results list solver calls then owner calls | OWN-*, CALLEE-01..04 in `settlement/Calls.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate`: 176 passed, 0 failed, 17 suites |
| - [x] | - [ ] | `20261118T000000Z/SOLVERDATA-01` | `solution.solverData` has one entry per owner call (length checked on both entry points), reaches each owner call by index, is bound by the solution approval and not by the owner's signature | SD-01..04 in `settlement/Solution.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate`: 176 passed, 0 failed, 17 suites |
| - [x] | - [ ] | `20261118T000000Z/SCHEMA-01` | EIP-712 hashes and written-out type strings for `CallParams`, `HookParams`, `AHV2Order`, `AHV2Solution`, `AHV2Witness`, `SolutionApproval` and the single Permit2 witness; `bytes[]` hashing | T712-* in `types/Eip712.t.sol`, `types/SchemaAudit.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate`: 176 passed, 0 failed, 17 suites |
| - [x] | - [ ] | `20261118T000000Z/MIGRATED-01` | Execution-order tests carried onto AHV2 orders with IDs kept: SET-01/03, CLIENT-01/02/02b, NEST-01..05, MC-01..09, DIRTY-01..04, GUARD-02/04/05/06, GATE-01/02, FWD-16, FWD-REENTRY-01, ORD-03b/04, AUTH-04/06/08/13, ORD-01/01b; ROUTER-01..03 renamed CALLEE-01..03 | `settlement/*`, `batching/*`, `admin/Guards.t.sol` | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate`: 176 passed, 0 failed, 17 suites |
| - [x] | - [ ] | `20261118T000000Z/SUPERSEDED-01` | Removed with their premise or as duplicates of remaining tests: AUTH-01/02/03/11, ORD-02, ORD-02b, EX-FUZZ (folded into ORDER-FUZZ), SET-02 (OWN-07), SET-04 (OWN-06), AUTH-14/15/16/17 (`extraData`), the execution witness and transfer-hash T712 cases | `test/ExecuteOrder.t.sol` removed | `forge test --isolate` and `FOUNDRY_PROFILE=solar forge test --isolate`: 176 passed, 0 failed, 17 suites |

### Notes for this run

Test files moved to `test/settlement`, `test/delegation`, `test/batching` and `test/admin`; shared settlement helpers are in `test/settlement/base/SettlementBase.sol`. The suite went from 184 to 176 tests.

## Run `20261118T032317Z`

Scope: Tests for `AHV2ProxyCallee` (`src/callees/AHV2ProxyCallee.sol`) and the `V2TestBase.ANY` fixture moving to the zero address.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261118T032317Z/FIX-01` | `V2TestBase.ANY` is `address(0)`, matching `Constants.ADDRESS_ZERO` as the open exclusive caller and the no-approval solution approver | CH-01 in `test/base/V2TestBase.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 198 passed, 0 failed |
| - [x] | - [ ] | `20261118T032317Z/PROXY-ADMIN-01` | Constructor wiring (owner, admin, guardian, whitelisted callees, `RoleRevokerChanged`, zero admin refused) with a constructor fuzz, the proxy's own whitelist (any unwhitelisted callee refused, revoked by a guardian, re-granted, stranger revoke refused) and pause on both entry points | PX-01, PX-05, PX-06, PX-FUZZ-C, PX-FUZZ-W in `test/callees/AHV2ProxyCallee.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 198 passed, 0 failed |
| - [x] | - [ ] | `20261118T032317Z/PROXY-CALLS-01` | `solverCall` raw calldata and `ownerCall` raw or `ownerCall`-wrapped per solver data, in order, with `abi.encode(bytes[])` results; empty lists; length mismatches; malformed payloads (`SliceOutOfBounds`); full `msg.value` per callee; revert bubbling (custom, string, empty, panic, non-payable); a callee without code refused (`AddressEmptyCode`) | PX-02, PX-03, PX-04, PX-08, PX-09, PX-10, PX-11, PX-FUZZ-S, PX-FUZZ-O, PX-FUZZ-L | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 198 passed, 0 failed |
| - [x] | - [ ] | `20261118T032317Z/PROXY-FALLBACK-01` | Fallback reaches the active callee (echo, raw revert, empty revert, empty return, selector implemented by the proxy is answered by the proxy), nested calls restore the outer callee after a return and after a caught revert, `NoActiveCallee` when idle, `receive` keeps value and is not forwarded | PX-12, PX-13, PX-14, PX-15, PX-FUZZ-F, PX-FUZZ-R | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 198 passed, 0 failed |
| - [x] | - [ ] | `20261118T032317Z/PROXY-HUB-01` | The hub settles an order through the proxy on an owner call (raw and with solver data) and on a solver call; the delegated callee reads the order owner from the hub | PX-16 | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 198 passed, 0 failed |
| - [x] | - [ ] | `20261118T032317Z/PROXY-ERC721-01` | The proxy inherits `ERC721Holder`: a safe transfer to the proxy succeeds with no active callee, and `onERC721Received` during a callee is answered by the proxy and not delegatecalled | PX-17 in `test/callees/AHV2ProxyCallee.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 199 passed, 0 failed |

### Notes for this run

The suite went from 176 to 198 tests. `--ir-minimum` coverage of `AHV2ProxyCallee` is lines 41/47, statements 53/58, branches 8/10 and functions 6/6; the lines reported as uncovered are the fallback's assembly, which PX-13, PX-14 and PX-FUZZ-F execute (their assertions depend on the forwarded call). A planned PX-11 payload with an `address[]` length word exceeding the payload was dropped: `CalldataDecoder` in ks-common-sc does not check that the length times the element size fits, so the payload reverts with `MismatchedArrayLengths` instead of `SliceOutOfBounds`.

An independent coverage review traced PX-13 and PX-FUZZ-F through the fallback's `delegatecall` on both the return and the revert path; the zero hit count on those lines is a Forge `--ir-minimum` reporting artifact. The same review strengthened PX-01 to assert that every constructor event is emitted by the new proxy.

## Run `20261118T091749Z`

Scope: Removal of `AHV2ProxyCallee` from the repository.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261118T091749Z/PROXY-REMOVED-01` | `AHV2ProxyCallee`, `ProxyCalleeMock` and `Constants.ACTIVE_CALLEE_SLOT` are removed, together with the 23 proxy tests of run `20261118T032317Z` (PX-01 to PX-17 and PX-FUZZ-*); FIX-01 from that run remains | `test/callees/AHV2ProxyCallee.t.sol` and `test/mocks/ProxyCalleeMocks.sol` deleted | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 176 passed, 0 failed |

## Run `20261119T041628Z`

Scope: `IAHV2SolverCallee.solverCall` and `IAHV2OwnerCallee.ownerCall` merged into `IAHV2Callee.execute(ownerData, solverData)`; a solver call passes empty `ownerData`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261119T041628Z/CALLEE-EXECUTE-01` | A solver call reaches `execute` with empty `ownerData` and its data as `solverData`; an owner call reaches `execute` with its data as `ownerData` and the solution's solver data; the swapped encodings are never sent. The callee mocks implement `IAHV2Callee` and separate the two kinds by empty `ownerData`; no test builds an owner call with empty data | CALLEE-03, CALLEE-04 (`test_CALLEE_04_callKindsFillTheirOwnArguments`) in `test/settlement/Calls.t.sol`; `test/mocks/CalleeMocks.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 176 passed, 0 failed |

## Run `20261119T083747Z`

Scope: `settleOrder` as the single entry point, with `AHV2Order.authenticator` selecting the owner's EIP-712 signature (zero address), Permit2 or a delegated authenticator.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261119T083747Z/MIGRATE-01` | Every existing suite calls `settleOrder` with the authenticator in the order; the settlement check is inline and the delegation check runs only before `authenticate`; the duplicate Permit2 fuzz test is merged into the three-rail `ORDER-FUZZ`; `NotExclusiveCaller` fires before the approval and hooks on every flow (DISP-06) | CH-01 to CH-04, CH-06 across `test/` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 192 passed, 0 failed |
| - [x] | - [ ] | `20261119T083747Z/SCHEMA-03` | `AHV2Order` and `SolutionApproval` type strings include `authenticator`, and changing it changes both hashes | CH-05 in `test/types/Eip712.t.sol`, `test/types/SchemaAudit.t.sol`; `SchemaHash` picks up the member through the regenerated `JsonBindings` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 192 passed, 0 failed |
| - [x] | - [ ] | `20261119T083747Z/SIG-01` | Zero authenticator: EOA and ERC-1271 owner signatures, invalid and tampered signatures, the owner's own call, solution not covered, nonce spent in the owner's namespace and shared with `revokeNonce`, exclusive caller checked first | SIG-01 to SIG-09, SIG-FUZZ in `test/settlement/OrderSignature.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 192 passed, 0 failed |
| - [x] | - [ ] | `20261119T083747Z/DISPATCH-01` | Permit2 takes precedence over a delegation of the Permit2 address, an authenticator order never uses a Permit2 signature transfer, `usePermit2Allowances` is ignored on the Permit2 flow, delegation is required only when another account submits | DISP-01 to DISP-06 in `test/settlement/OrderSignature.t.sol`; rail field in `test/settlement/SettleFuzz.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 192 passed, 0 failed |

### Notes for this run

The suite went from 176 to 192 tests. One Permit2 fuzz test was merged into the three-rail `testFuzz_ORDER_FUZZ_settleOrder`, and the relayer step of DISP-04 was dropped as a duplicate of AUTH-08. `--ir-minimum` coverage of `KSAllowanceHubV2`, `AuthDelegator` and `AHV2Order` is 100% of lines and branches. An independent coverage review found four check orderings that no test pinned; SIG-08, SIG-09, DISP-06 and the SIG-04 extension pin them. Mutating the source to check the signature before spending the nonce, or to check the exclusive caller after the hooks, makes SIG-08, SIG-07, SIG-09 and DISP-06 fail.

## Run `20261119T102037Z`

Scope: `AHV2Solution.solverCalls` removed and `AHV2Order.ownerCalls` renamed `calls`; every call is in the order and runs with its `solverData` entry.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261119T102037Z/MIGRATE-02` | Every suite builds its calls into the order before signing; the route and solution helpers take no calls; native value sits on an order call; `ownerCalls` renamed and the solver/owner wording removed | MIG across `test/` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 188 passed, 0 failed |
| - [x] | - [ ] | `20261119T102037Z/CALLS-02` | Calls run in order on one list, an unwhitelisted callee reverts the whole order including earlier calls, the native-spend guard compares the sum of the calls' values, the event lists the value of each call, the after hook sees the calls; tests of the solver/owner distinction removed (OWN-04 merged into CALLEE-01; OWN-05, OWN-06, CALLEE-04 deleted as duplicates); callee mocks have one path | OWN-01 to OWN-03, OWN-07, CALLEE-01 to CALLEE-03 in `test/settlement/Calls.t.sol`; GUARD-06 in `test/admin/Guards.t.sol`; SET-03 in `Events.t.sol`; HOOK-02, HOOK-10 in `Hooks.t.sol`; `test/mocks/CalleeMocks.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 188 passed, 0 failed |
| - [x] | - [ ] | `20261119T102037Z/SOLUTION-02` | Solutions that differ only in `solverData` settle under one signature with the sentinel approver; the owner's EIP-712 signature covers the data of each call; a nested order cannot spend the outer value; the approval binds the targets | SOL-02 in `SolutionApproval.t.sol`, SIG-03 and SIG-05 in `OrderSignature.t.sol`, NEST-05 in `Nesting.t.sol`, APR-01 in `Solution.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 188 passed, 0 failed |
| - [x] | - [ ] | `20261119T102037Z/SCHEMA-04` | `AHV2Order` and `AHV2Witness` type strings use `CallParams[] calls`; `AHV2Solution` no longer references `CallParams` | `test/types/SchemaAudit.t.sol`, `test/types/Eip712.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 188 passed, 0 failed |
| - [x] | - [ ] | `20261119T102037Z/FUZZ-02` | `ORDER-FUZZ` draws one call list of 0 to 6 calls with the native value on the first | `testFuzz_ORDER_FUZZ_settleOrder` in `test/settlement/SettleFuzz.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 188 passed, 0 failed |

### Notes for this run

The suite went from 192 to 188 tests. OWN-04 was merged into CALLEE-01, which now also checks that an earlier call rolls back and that the order settles once the callee holds the role. OWN-05, OWN-06 and CALLEE-04 were deleted as duplicates of SET-03 and SD-01, or because the distinction they tested no longer exists. Where a solver call and an owner call both ran and only one call remains, the count drops (OWN-02, OWN-03 and SOL-01). `--ir-minimum` coverage of `KSAllowanceHubV2`, `AHV2Order` and `AuthDelegator` is 100% of lines and branches. In `CallParams` the one line reported as uncovered is the `mstore` that trims the length in `toNativeTransfers`; OWN-07 asserts the trimmed two-entry list exactly. An independent gap review found that no test on the zero authenticator tampered with `calls` and that no over-spend existed only as a sum across calls; SIG-03 and GUARD-06 now cover both.

## Run `20261119T182821Z`

Scope: gas snapshots of each settlement and delegation path; order and solution expirations revert with their own errors.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261119T182821Z/GAS-01` | One fixed scenario per settlement path and per delegation path, recorded with `vm.snapshotGasLastFrame` into `snapshots/settleOrder.json` and `snapshots/updateDelegation.json`; each scenario asserts its transfer or delegation; only the default solc profile writes snapshots, in isolate mode | GAS-01 to GAS-11 in `test/gas/GasSnapshots.t.sol` | `forge test` and `FOUNDRY_PROFILE=solar forge test`: 199 passed, 0 failed |
| - [x] | - [ ] | `20261119T182821Z/EXPIRY-01` | An expired order reverts with `OrderExpired` and an expired solution with `SolutionExpired`, each with the expiration and the block timestamp; a delegation past its deadline still reverts with `DeadlinePassed` | GUARD-04 and GATE-01 in `test/admin/Guards.t.sol`, SOL-05 in `test/settlement/SolutionApproval.t.sol`, DEL-05 in `test/delegation/Delegation.t.sol` | `forge test` and `FOUNDRY_PROFILE=solar forge test`: 199 passed, 0 failed |

## Run `20261120T072210Z`

Scope: on the Permit2 flow the witness is the whole `AHV2Order`, and `AHV2Witness` is removed.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261120T072210Z/WITNESS-01` | Every Permit2 signature from another account signs the `AHV2Order` as the member `order`, under `PERMIT2_ORDER_TYPE_STRING`; `_signPermit2Order` signs the order it is given, and AUTH-04 and AUTH-07b sign a separately built order that differs from the submitted one in the exclusive caller or the approver | `_signPermit2Order` in `test/base/HubBase.sol`; AUTH, OWN, TGT, DIRTY, DISP and GAS-05 suites unchanged | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 197 passed, 0 failed |
| - [x] | - [ ] | `20261120T072210Z/SCHEMA-05` | The Permit2 stub plus `PERMIT2_ORDER_TYPE_STRING` equals the `PermitBatchWitnessTransferFrom` schema with an `AHV2Order order` member, and the string lists its six referenced types in sorted order; the `AHV2Witness` typehash and struct-hash tests are removed with the type | T712-17 in `test/types/Eip712.t.sol`; T712-SCHEMA, T712-SCHEMA-PERMIT2 in `test/types/SchemaAudit.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 197 passed, 0 failed |
| - [x] | - [ ] | `20261120T072210Z/CLEANUP-01` | Unused test code removed (`ArrayHelper`, the ERC1155 mocks, the three-call `_calls`, `HookMock.lastAfterIndex`, `permitToken2`); `_one` replaced by `_addresses`; the Permit2 digests computed in their signing helpers with `lTypedDataHash`; `_noCalls`, `_noHooks`, `_noNfts` and `_calleeBalance` moved to `HubBase` and used in place of inline equivalents; no assertion changed | `test/base/`, `test/mocks/`, `test/admin/`, `test/batching/`, `test/settlement/`, `test/types/Eip712.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 197 passed, 0 failed |
| - [x] | - [ ] | `20261120T072210Z/CLEANUP-02` | Token and Permit2 reads use typed calls in place of raw `staticcall` helpers; one `_erc2612PermitCall` in `V2TestBase` replaces the Forwarder and Multicall permit builders; `AMOUNT`, the solution approver and the default `_order` builder live in `SettlementBase`, which `CalldataHygiene` now inherits; the DAI-style token and the V3 and V4 permit NFTs are deployed only by the tests that use them; no assertion changed | `test/base/V2TestBase.sol`, `test/settlement/base/SettlementBase.sol`, `test/batching/`, `test/settlement/`, `test/gas/GasSnapshots.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 197 passed, 0 failed; snapshots unchanged |

### Notes for this run

The suite went from 199 to 197 tests: `test_T712_witnessStructHash` and `test_T712_witnessClientDataStructHash` tested the removed witness hasher. The order hash they would now cover is tested by the T712 order cases. `relayedPermit2Witness` fell from 122,313 to 121,907 gas, and the other settlement paths by 23 to 75 gas. Removing the `lastAfterIndex` store from `HookMock` lowers `ownerTransferWithHooks` by a further 2,237 gas; the hub is unchanged.

## Run `20261120T081850Z`

Scope: `CallParams.data` renamed `ownerData`, and the native value of each call moved from `CallParams.value` to the solver's `AHV2Solution.callValues`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261120T081850Z/MIGRATE-03` | Every suite builds calls without a value and sets native values on the solution before any approval is signed; the native-spend guard, the event's native transfers and the nested-order value cases read `callValues` | OWN-07 in `Calls.t.sol`, GATE-01, GATE-02 in `Guards.t.sol`, NEST-05 in `Nesting.t.sol`, MC-01, MC-02 in `Multicall.t.sol`, `testFuzz_ORDER_FUZZ_settleOrder` in `SettleFuzz.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 200 passed, 0 failed |
| - [x] | - [ ] | `20261120T081850Z/CALLVALUES-01` | A `callValues` list of the wrong length is refused on both entry points; the solution approval binds `callValues`; the owner's signature does not, so one Permit2 signature settles with either of two values under the sentinel approver | SD-05, SD-06, SD-07 in `test/settlement/Solution.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 200 passed, 0 failed |
| - [x] | - [ ] | `20261120T081850Z/SCHEMA-06` | `CallParams(address callee,bytes ownerData)` and `AHV2Solution` with `uint256[] callValues` in every written-out type string; `callValues` moves the solution and approval hashes | `test/types/Eip712.t.sol`, `test/types/SchemaAudit.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 200 passed, 0 failed |

### Notes for this run

The suite went from 197 to 200 tests. No existing test asserted that the owner's signature binds a call's value, so no baseline was weakened; SD-06 and SD-07 pin the new split. Each settlement snapshot rises by 829 to 1,173 gas for the added array, and the hub's runtime size from 22,578 to 22,953 bytes.

## Run `20261120T090736Z`

Scope: with the zero authenticator, the owner's call refuses non-empty `authenticationData` with `UnexpectedSignature` and spends a non-zero `order.nonce`; the other flows are unchanged.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261120T090736Z/OWNER-NONCE-01` | The owner's zero-authenticator call spends a non-zero nonce once, is refused on replay and after `revokeNonce`, and spends nothing with nonce 0; non-empty data reverts `UnexpectedSignature` before the nonce is read; fuzzed over the nonce and the presence of data | SIG-04 (rewritten), SIG-10 to SIG-13, `testFuzz_SIG_FUZZ_ownerNonce` in `test/settlement/OrderSignature.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 205 passed, 0 failed |
| - [x] | - [ ] | `20261120T090736Z/MIGRATE-04` | Owner-submitted zero-authenticator orders that settle more than once use nonce 0 | AMT-01, AMT-02 in `test/settlement/Solution.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 205 passed, 0 failed |
| - [x] | - [ ] | `20261120T090736Z/OWNER-AUTH-01` | A delegated authenticator authenticates the owner's call too: an undelegated one reverts `AuthenticatorNotDelegated` without being called, a delegated one is called once with the exact arguments, and rejected data reverts with the authenticator's error | DISP-04 (rewritten) in `test/settlement/OrderSignature.t.sol`; AUTH-06 (narrowed), AUTH-19, AUTH-20, AUTH-21 in `test/settlement/Authentication.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 209 passed, 0 failed |
| - [x] | - [ ] | `20261120T090736Z/OWNER-APR-04` | A non-zero `solutionApprover` must approve the owner's solution on all three flows: a valid approval settles and spends its nonce, an empty or mismatched one reverts `InvalidSolutionSignature` with nothing moved | AUTH-01b (rewritten) in `Authentication.t.sol`; OWNER-APR-01 (rewritten), OWNER-APR-03 in `test/settlement/SolutionApproval.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 209 passed, 0 failed |
| - [x] | - [ ] | `20261120T090736Z/EXCLUSIVE-01` | The exclusive-caller check runs first on every flow and reverts `NotExclusiveCallerOrOwner`; the owner is exempt | ORD-03, ORD-03b and every other `NotExclusiveCallerOrOwner` case in `Authentication.t.sol` and `OrderSignature.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 209 passed, 0 failed |

### Notes for this run

The suite went from 200 to 209 tests. The requested changes contradict four baselines, each rewritten to the new behaviour: SIG-04 (the owner's nonce 5 was not spent; it is now), DISP-04 (the owner settled with an undelegated authenticator; it now reverts), AUTH-01b and OWNER-APR-01 (the owner skipped the solution approval; it is now required). AUTH-06 lost its step asserting that a delegated authenticator is not called for the owner. Against the start of this run, owner settlements on the zero authenticator cost 359 gas more, `ownerPermit2Signature` 324 more, and the relayed paths 17 to 115 more; the hub's runtime size is 23,100 bytes.

## Run `20261120T095617Z`

Scope: `updateDelegation` is refused while the hub is paused.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261120T095617Z/PAUSE-02` | A pause closes both settlement paths and `updateDelegation`, which reverts `EnforcedPause` with no delegation recorded and the authenticator not called | GUARD-02 (rewritten) in `test/admin/Guards.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 209 passed, 0 failed |

### Notes for this run

GUARD-02 asserted that a pause leaves delegation open; the requested change closes it, so GUARD-02 now asserts the refusal.

## Run `20261120T102632Z`

Scope: `MsgSender` renamed `SettlementContext`, which also records the caller of `settleOrder` as `solver()`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261120T102632Z/CONTEXT-01` | Callees and hooks read `solver()` as the caller of the innermost `settleOrder` while `msgSender()` returns the owner; a nested order sets its own solver and the outer one is restored when it returns; both read the zero address after the call; under `multicall` the solver is the batch's caller, and a contract calling `settleOrder` is its own solver | HOOK-08 in `Hooks.t.sol`; NEST-01 to NEST-04 in `Nesting.t.sol`; OWN-03 in `Calls.t.sol`; the multicall and forwarder settlement cases in `Multicall.t.sol` and `Forwarder.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 209 passed, 0 failed |

### Notes for this run

No test was added; the existing `msgSender` assertions gained `solver` beside them. The callee and hook mocks also store what `solver()` returned, so `ownerTransferWithHooks` and `ownerTransferWithNftAndCall` rise by the mocks' extra storage writes (46,327 and 23,354 gas); the hub itself costs about 340 gas more per settlement.

## Run `20261121T195630Z`

Scope: `rescueTokens` reports the amount each ERC20 entry transferred, and `ERC20Transfer.amount` is a `uint256`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261121T195630Z/RESCUE-01` | A zero-amount ERC20 or native entry transfers the hub's whole balance, and `RescueTokens` reports that balance as the entry's amount; an explicit amount is reported as given | MGMT-08a, MGMT-08b in `test/admin/Management.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 209 passed, 0 failed |
| - [x] | - [ ] | `20261121T195630Z/EVENT-01` | `SettleOrder` logs are matched by `IKSAllowanceHubV2.SettleOrder.selector`, whose signature now encodes the ERC20 transfer amount as `uint256` | the log filters in `test/base/HubBase.sol` and `test/settlement/Nesting.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 209 passed, 0 failed |

### Notes for this run

MGMT-08a expected the zero amount in the event; the requested change reports the transferred balance, so MGMT-08a now expects it. MGMT-08b gained the event assertion for the native entry. Settlement costs 26 to 70 gas more; the widened amount costs nothing, and the difference follows the change of `rescueTokens` to a memory array. The hub's runtime size is 23,253 bytes.

## Run `20261126T182426Z`

Scope: `usePermit2Allowances` is replaced by `AHV2Order.flags`. The high byte is the number of leading ERC20 entries drawn through the owner's Permit2 allowance, bit `j` selects `beforeSettlement` and bit `64 + j` selects `afterSettlement` for hook `j`, `HookParams` loses its `flags`, and an order has at most 255 ERC20 transfers and 64 hooks.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261126T182426Z/MIG-01` | Every existing case runs against the four-argument `settleOrder`; an order that drew on the owner's Permit2 allowance sets the high byte of `flags` to its number of ERC20 entries, and hooks are selected through `order.flags` | all suites under `test/` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 221 passed, 0 failed |
| - [x] | - [ ] | `20261126T182426Z/HOOK-SEL-01` | Bit `j` selects `beforeSettlement` and bit `64 + j` selects `afterSettlement` for hook `j`; an after call without a before call receives an empty result; bits for absent hooks and bits 128 to 247 select nothing | HOOK-05, HOOK-06 (rewritten) in `Hooks.t.sol`; FLG-06 in `test/settlement/Flags.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 221 passed, 0 failed |
| - [x] | - [ ] | `20261126T182426Z/SPLIT-01` | The first `numPermit2Transfers` ERC20 entries move in one Permit2 `transferFrom` batch and the rest through the owner's allowance to the hub, in index order; a zero count makes no Permit2 call; on the Permit2 signature transfer flow the count is not used | FLG-01, FLG-02a, FLG-02b, FLG-03 in `Flags.t.sol`; ORD-01, TGT-02, AUTH-06b and DISP-03 set the count; the `numPermit2Transfers` field of ORDER-FUZZ in `SettleFuzz.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 221 passed, 0 failed |
| - [x] | - [ ] | `20261126T182426Z/LIMIT-01` | `TooManyERC20s(256)`, `TooManyHooks(65)` and `TooManyPermit2Transfers(n + 1, n)` revert with nothing moved; the Permit2 signature transfer flow neither uses nor checks the count, and settles with a count of `n + 1`; 255 entries, 64 hooks and a count of `n` settle | FLG-04, FLG-05, FLG-03b (`test_FLG_03b_countAboveTheEntriesIsRefusedWhereUsed`) in `Flags.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 221 passed, 0 failed |
| - [x] | - [ ] | `20261126T182426Z/HASH-01` | `flags` is part of the order's type string and hash, so a changed `flags` invalidates the owner's signature; the type strings in the tests follow the new `AHV2Order` and `HookParams` | `test_T712_DIFF_flagsMoveOrderAndApprovalHash` and `testFuzz_T712_DIFF_flagsMoveOrderHash` in `Eip712.t.sol`; `SchemaAudit.t.sol`; FLG-07 in `Flags.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 221 passed, 0 failed |
| - [x] | - [ ] | `20261126T182426Z/FUZZ-01` | For a drawn split count and drawn before and after masks over three hooks, each ERC20 entry moves through the path the count selects and each hook receives exactly the calls its bits select | FLG-FUZZ in `Flags.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 221 passed, 0 failed |

### Notes for this run

The suite went from 209 to 221 tests. Rewritten baselines, each to the requested behaviour: HOOK-05 and HOOK-06 select calls by bits `j` and `64 + j` of `order.flags` instead of bits 0 and 1 of `HookParams.flags`, and HOOK-09 changes the order's flags instead of the hook's. ORD-01 is renamed `test_ORD_01_theAssetSourceIsSelectedByTheOrderFlags` and DISP-03 `test_DISP_03_permit2FlowIgnoresPermit2Transfers`. The ORDER-FUZZ field `usePermit2Allowances` became `numPermit2Transfers`, bounded to the order's one entry, with an added assertion on the owner's Permit2 allowance. FLG-02 is two tests because a `vm.expectCall` with count 0 stays registered for the whole test. `SignerAuthenticatorMock` restricts its hub-only functions itself, since `AHV2AuthenticatorBase` moved to the authenticator repository, and the DEL and FWD cases expect `SignerAuthenticatorMock.CallerNotAuthorized`. The limit and length checks moved from `checkSettlement` to the code that reads each array, so a malformed order reverts after authentication and the solution approval; FLG-03b now shows the count accepted on the Permit2 signature transfer flow.

## Run `20261127T123604Z`

Scope: `UnexpectedSignature` is removed. A non-empty signature on the owner's own call is checked as the owner's signature, on `settleOrder` with the zero authenticator and on `updateDelegation`, and spends its nonce.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261127T123604Z/OWNSIG-01` | On the owner's own call with the zero authenticator, one byte of data and a signature by another key revert with `InvalidOrderSignature` and spend no nonce; the owner's signature settles and spends `order.nonce`, a zero nonce included, and its replay reverts with `NonceAlreadyUsed`; a revoked nonce is refused before the signature is checked; empty data keeps spending only a non-zero nonce | SIG-12, SIG-13 and `testFuzz_SIG_FUZZ_ownerNonce` in `test/settlement/OrderSignature.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 221 passed, 0 failed |
| - [x] | - [ ] | `20261127T123604Z/OWNSIG-02` | On the owner's own `updateDelegation`, a signature by another key reverts with `InvalidDelegationSignature` and spends no nonce; the owner's signature delegates and spends `nonce`, and its replay reverts with `NonceAlreadyUsed`; an empty signature withdraws and spends no nonce | DEL-17 in `test/delegation/Delegation.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 221 passed, 0 failed |

### Notes for this run

The suite stays at 221 tests. Rewritten baselines, each to the requested behaviour: SIG-12 (`test_SIG_12_ownerAuthenticationDataIsChecked`) expected `UnexpectedSignature` for any data on the owner's call; SIG-13 (`test_SIG_13_ownerAuthenticationDataSpendsTheNonceFirst`) expected that error before `NonceAlreadyUsed`; the `withData` branch of `testFuzz_SIG_FUZZ_ownerNonce` now passes the owner's signature and expects the nonce spent; DEL-17 (`test_DEL_17_ownerSignatureIsChecked`) expected `UnexpectedSignature` for a signature on the owner's delegation call.

## Run `20261209T000000Z`

Scope: `updateDelegation` withdraws a delegation while the hub is paused; a pause still refuses new delegations.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261209T000000Z/PAUSE-03` | A pause closes both settlement paths and new delegations, which revert `EnforcedPause` with no delegation recorded and the authenticator not called; the owner's withdrawal of an existing delegation succeeds while paused and emits `UpdateDelegation` | GUARD-02 (extended, renamed `test_GUARD_02_pauseClosesOrdersAndNewDelegations`) in `test/admin/Guards.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 221 passed, 0 failed |
| - [x] | - [ ] | `20261209T000000Z/PAUSE-04` | While the hub is paused, a relayer submits the owner's signed withdrawal: an unsigned one reverts `InvalidDelegationSignature`, the signed one emits `UpdateDelegation(owner, authenticator, false)` and spends its nonce, and its replay reverts `NonceAlreadyUsed`. On `updateDelegation` with an expired deadline while paused, a new delegation reverts `EnforcedPause` and a withdrawal reverts `DeadlinePassed` | GUARD-02b `test_GUARD_02b_relayedWithdrawalWhilePaused`, GUARD-05b `test_GUARD_05b_pauseAndDeadlineOnUpdateDelegation` in `test/admin/Guards.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 223 passed, 0 failed. Non-vacuity: with HEAD's `whenNotPaused` modifier, both cases fail with `EnforcedPause` |

### Notes for this run

Run `20261120T095617Z/PAUSE-02` closed `updateDelegation` entirely under a pause; this run reopens it for withdrawals only, so GUARD-02 now asserts both the refusal and the withdrawal.

## Run `20261216T000000Z`

Scope: the settlement context records the `solutionApprover` of the order as a third value, next to `msgSender()` and `solver()`, and `settlementContext()` returns all three in one call.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261216T000000Z/CTX-01` | While an order settles, `solutionApprover()` returns the `solutionApprover` of the order, and `settlementContext()` returns the owner, the solver and the approver, equal to the three getters. A hook and a callee read both, in an order with a non-zero approver and a valid approval, and in orders with no approver | HOOK-08 (extended) in `test/settlement/Hooks.t.sol`; OWN-03 in `test/settlement/Calls.t.sol`; MC-06 in `test/batching/Multicall.t.sol`; FWD-REENTRY-01 in `test/batching/Forwarder.t.sol`; recording mocks in `test/mocks/CalleeMocks.sol` and `test/mocks/HookMock.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 224 passed, 0 failed |
| - [x] | - [ ] | `20261216T000000Z/CTX-02` | An inner order has another approver than the outer order: each level of a nested chain reads its own approver on entry, and reads it again after the inner order returns. After the call, `solutionApprover()` and `settlementContext()` return zero addresses | NEST-01, NEST-02, NEST-03, NEST-04 (extended) and NEST-06 (new) in `test/settlement/Nesting.t.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 224 passed, 0 failed. Non-vacuity: with the modifier storing `address(0)` instead of the approver, HOOK-08, NEST-01 and NEST-03 fail; with `settlementContext()` returning the solver and the owner swapped, OWN-03, MC-06, FWD-REENTRY-01, HOOK-08, NEST-01 and NEST-03 fail |

### Notes for this run

The suite went from 223 to 224 tests. `CalleeMock` and `HookMock` record whether `settlementContext()` matches the three getters in one `bool` that shares the slot of the solver address, to keep the gas snapshots near the hub cost. The modifier argument is named `solutionApprover_`, because `solutionApprover` is the name of a function of the same contract.

## Run `20261216T070000Z`

Scope: `IAHV2Hook` passes the solver to `beforeSettlement` and `afterSettlement`, between the order hash and the solution. The settlement context getters `msgSender()` and `solver()` are now `orderOwner()` and `orderSolver()`.

| Implemented and verified | Developer reviewed | Review ID | Contract / flow and coverage summary | Case IDs and test files / functions | Passing command or blocker |
|---|---|---|---|---|---|
| - [x] | - [ ] | `20261216T070000Z/HOOK-SOLVER-01` | A hook receives the caller of `settleOrder` as the `solver` argument of both `beforeSettlement` and `afterSettlement`, equal to `orderSolver()`, when a relayer submits and the owner is not the caller. The hub passes the exact calldata, with the solver after the order hash | HOOK-07 and HOOK-08 in `test/settlement/Hooks.t.sol`; `contextMatchesBefore` and `contextMatchesAfter` in `test/mocks/HookMock.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 224 passed, 0 failed. Non-vacuity: with the hub passing `address(0)` in `beforeSettlement`, HOOK-07 and HOOK-08 fail; with `address(0)` in `afterSettlement`, HOOK-07 and HOOK-08 fail |
| - [x] | - [ ] | `20261216T070000Z/CTX-RENAME-01` | `orderOwner()` returns the owner and `orderSolver()` returns the caller of `settleOrder`, and `settlementContext()` returns them with `solutionApprover()`, in hooks, callees, nested orders and batched calls. The transient slots use the namespaces `ks-allowance-hub.order-owner` and `ks-allowance-hub.order-solver` | HOOK-08 in `test/settlement/Hooks.t.sol`; OWN-03 in `test/settlement/Calls.t.sol`; MC-06 in `test/batching/Multicall.t.sol`; FWD-REENTRY-01 in `test/batching/Forwarder.t.sol`; NEST-01 to NEST-04 and NEST-06 in `test/settlement/Nesting.t.sol`; recording mocks in `test/mocks/CalleeMocks.sol` and `test/mocks/HookMock.sol` | `FOUNDRY_PROFILE=solar forge test --isolate` and `forge test --isolate`: 224 passed, 0 failed |

### Notes for this run

The suite stays at 224 tests. `HookMock` extends its packed `contextMatches` flags with the `solver` argument, so it adds no storage.
