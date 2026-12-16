# Tests

The suite has 224 tests in 20 contracts. Each row links to a test and gives the
first sentence of its documentation, or of the section heading above it. A test with neither
takes its ID and description from its name.

## GuardsTest

[`admin/Guards.t.sol`](admin/Guards.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| GUARD-01 | [`test_GUARD_01_pauseUnpauseRoundTrip`](admin/Guards.t.sol#L83) | Pause and unpause set `paused()` and emit `Paused` and `Unpaused` |
| GUARD-02 | [`test_GUARD_02_pauseClosesOrdersAndNewDelegations`](admin/Guards.t.sol#L102) | A pause closes both settlement paths and new delegations, but not withdrawals |
| GUARD-02b | [`test_GUARD_02b_relayedWithdrawalWhilePaused`](admin/Guards.t.sol#L147) | A relayer can submit the owner's signed withdrawal while the hub is paused |
| GUARD-03 | [`test_GUARD_03_pauseRolesAreEnforced`](admin/Guards.t.sol#L184) | Pausing needs the guardian or the admin, unpausing needs the admin alone |
| GUARD-04 | [`test_GUARD_04_expirationBoundaryOnTheOrderEntryPoints`](admin/Guards.t.sol#L218) | An order settles at its expiration time, but not one second later |
| GUARD-05 | [`test_GUARD_05_pauseTakesPrecedenceOverTheExpiration`](admin/Guards.t.sol#L236) | When both guards would fire, the pause wins, because it runs first |
| GUARD-05b | [`test_GUARD_05b_pauseAndDeadlineOnUpdateDelegation`](admin/Guards.t.sol#L260) | On `updateDelegation`, the pause check runs before the deadline check only for a new delegation |
| GUARD-06 | [`test_GUARD_06_nativeSpendBoundary`](admin/Guards.t.sol#L289) | The calls may spend up to the value the order was sent with, and not one wei more |
| GATE-01 | [`test_GATE_01_permit2EntryPointCarriesTheThreeModifiers`](admin/Guards.t.sol#L305) | The Permit2 path is pausable, expiration-checked and native-guarded |
| GATE-02 | [`test_GATE_02_theUnwatchedGuards`](admin/Guards.t.sol#L363) | An undelegated authenticator and overspent native are refused by `settleOrder` |

## ManagementTest

[`admin/Management.t.sol`](admin/Management.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| DOM-01 | [`test_DOM_01_bothDomainsAreChainScoped`](admin/Management.t.sol#L59) | The hub and the authenticator each sign under their own domain, scoped to the chain |
| MGMT-01 | [`test_MGMT_01_constructorWiring`](admin/Management.t.sol#L90) | The constructor grants the initial roles, sets the owner and emits one event |
| MGMT-02 | [`test_MGMT_02_eip712Domain`](admin/Management.t.sol#L136) | `eip712Domain()` returns the hub's name, version, chain id and address, no salt |
| MGMT-03 | [`test_MGMT_03_supportsInterface`](admin/Management.t.sol#L160) | `supportsInterface` accepts the ERC-165 and AccessControl ids, not the admin rules |
| MGMT-05 | [`test_MGMT_05_setRoleRevoker`](admin/Management.t.sol#L197) | A role cannot be its own revoker and the admin role has no revoker, but any other revoker is recorded |
| MGMT-06 | [`test_MGMT_06_revokeRoleNeedsRevokerOrAdmin`](admin/Management.t.sol#L220) | `revokeRole` from a stranger reverts with both roles that may revoke, and the admin can revoke |
| MGMT-07 | [`test_MGMT_07_transferOwnership`](admin/Management.t.sol#L241) | The default admin role follows ownership, and ownership moves in one step |
| MGMT-07b | [`test_MGMT_07b_renounceOwnership`](admin/Management.t.sol#L264) | Renouncing ownership leaves no default admin |
| MGMT-08a | [`test_MGMT_08a_rescueErc20s`](admin/Management.t.sol#L287) | Each ERC20 transfer goes to its target, a zero amount sends the whole balance, and the event reports the amount sent |
| MGMT-08b | [`test_MGMT_08b_rescueStrandedNative`](admin/Management.t.sol#L311) | `rescueTokens` sends the native balance for both native sentinels |
| MGMT-08c | [`test_MGMT_08c_rescueGuards`](admin/Management.t.sol#L337) | Only a rescuer or the default admin may rescue |
| MGMT-09 | [`test_MGMT_09_rescueErc721s`](admin/Management.t.sol#L379) | `rescueTokens` recovers an NFT that `transferFrom` sent to the hub |
| MGMT-11 | [`test_MGMT_11_grantRole`](admin/Management.t.sol#L405) | The admin of an ordinary role can grant it |
| MGMT-11b | [`test_MGMT_11b_defaultAdminRoleFollowsOwnershipOnly`](admin/Management.t.sol#L417) | The default admin role cannot be granted, revoked or renounced |

## ForwarderTest

[`batching/Forwarder.t.sol`](batching/Forwarder.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| PF-01 | [`test_PF_01_eip2612PermitForwarded`](batching/Forwarder.t.sol#L122) | A relayed EIP-2612 permit sets the token allowance and spends the permit nonce |
| PF-02 | [`test_PF_02_daiStylePermitForwarded`](batching/Forwarder.t.sol#L146) | A relayed DAI-style permit sets the maximum allowance and spends the permit nonce |
| PF-03 | [`test_PF_03_erc721V3PermitForwarded`](batching/Forwarder.t.sol#L170) | A relayed Uniswap v3 ERC-721 permit with a v/r/s signature sets the approval |
| PF-04 | [`test_PF_04_erc721V4PermitForwarded`](batching/Forwarder.t.sol#L195) | A relayed Uniswap v4 ERC-721 permit with an unordered nonce sets the approval |
| PF-05 | [`test_PF_05_permit2BatchPermitForwarded`](batching/Forwarder.t.sol#L214) | A relayed Permit2 batch `permit` sets the allowance, expiration and nonce |
| PF-06 | [`test_PF_06_relayedCallWithoutAuthorityIsRefusedByItsTarget`](batching/Forwarder.t.sol#L251) | A relayed call that proves no authority is refused by its target |
| PF-06b | [`test_PF_06b_failingTransferUnwindsTheBatch`](batching/Forwarder.t.sol#L296) | A relayed call that fails on its target unwinds the entries that ran before it |
| PF-08 | [`test_PF_08_failingCallRevertsWithMulticall3ErrorWhenNotAllowed`](batching/Forwarder.t.sol#L322) | With `allowFailure` false, a failing call reverts the batch with Multicall3's error |
| PF-09 | [`test_PF_09_failingCallIsCarriedPastWhenAllowed`](batching/Forwarder.t.sol#L337) | With `allowFailure` true, a failing call is recorded and the batch continues |
| PF-FUZZ | [`testFuzz_PF_FUZZ_allowFailureBits`](batching/Forwarder.t.sol#L372) | A batch settles if and only if every entry that fails has `allowFailure` true |
| FWD-13 | [`test_FWD_13_updateAuthenticationIsRelayedAndApprovesTheSigner`](batching/Forwarder.t.sol#L458) | A relayed `updateAuthentication` approves a signer, on the nonce of the authenticator |
| FWD-14 | [`test_FWD_14_emptySignatureIsRefusedEvenFromTheOwner`](batching/Forwarder.t.sol#L500) | A relayed `updateAuthentication` with an empty signature is refused for an owner |
| FWD-21 | [`test_FWD_21_updateDelegationIsRelayed`](batching/Forwarder.t.sol#L538) | A relayed `updateDelegation` delegates on the signature of the owner and the nonce of the hub |
| FWD-22 | [`test_FWD_22_relayedDelegationNeedsTheOwnersSignature`](batching/Forwarder.t.sol#L565) | A relayed `updateDelegation` needs the signature of the owner, also when the owner relays it |
| FWD-16 | [`test_FWD_16_authenticatorRefusesMulticall3OnHubOnlyCalls`](batching/Forwarder.t.sol#L594) | Multicall3 relays `initAuthentication` and `authenticate`, and the authenticator refuses Multicall3 as the caller because Multicall3 is not the hub |
| FWD-17 | [`test_FWD_17_permit2SinglePermitForwarded`](batching/Forwarder.t.sol#L648) | A relayed Permit2 single `permit` sets the allowance |
| FWD-18 | [`test_FWD_18_emptyBatchIsANoOp`](batching/Forwarder.t.sol#L678) | An empty batch is a legal no-op and not an error |
| FWD-PAUSE-01 | [`test_FWD_PAUSE_01_forwardStillWorksWhilePaused`](batching/Forwarder.t.sol#L695) | A pause does not close `forwardCalls` |
| FWD-VALUE-01 | [`test_FWD_VALUE_01_valueSentWithForwardIsStranded`](batching/Forwarder.t.sol#L720) | Value sent with `forwardCalls` remains in the hub, not Multicall3 |
| FWD-REENTRY-01 | [`test_FWD_REENTRY_01_relayedPermitMayReenterTheHub`](batching/Forwarder.t.sol#L750) | A relayed permit may reenter the hub and start an order |
| FWD-23 | [`test_FWD_23_multicall3RelaysWhenCalledDirectly`](batching/Forwarder.t.sol#L796) | Multicall3 relays a permit and a failing call in the same way when the test calls it directly |
| FWD-24 | [`test_FWD_24_hubForwardsThroughMulticall3`](batching/Forwarder.t.sol#L830) | `hub.forwardCalls` calls the target with Multicall3 as the caller |

## MulticallTest

[`batching/Multicall.t.sol`](batching/Multicall.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| MC-01 | [`test_MC_01_permitAndOrderInOneBatch`](batching/Multicall.t.sol#L47) | A permit and the order that uses the approval share one transaction, with value |
| MC-02 | [`test_MC_02_batchIsBoundedAsAWhole`](batching/Multicall.t.sol#L87) | Each sub-call can spend the value, but the batch as a whole cannot spend it twice |
| MC-03 | [`test_MC_03_subCallRevertBubbles`](batching/Multicall.t.sol#L112) | The revert of a sub-call arrives at the caller with its arguments intact |
| MC-04 | [`test_MC_04_twoOrdersInOneBatch`](batching/Multicall.t.sol#L130) | Two independent orders in one batch both settle, in the order of the batch |
| MC-07 | [`test_MC_07_gasIsMeasuredPerEntry`](batching/Multicall.t.sol#L163) | `multicall` measures the gas of each entry on its own and does not report a running total of the batch |
| MC-05 | [`test_MC_05_plainNativeTransferIsRefused`](batching/Multicall.t.sol#L194) | The hub has no `receive`, so a bare transfer cannot leave native value in the hub |
| MC-09 | [`test_MC_09_aFrontRunDelegationDoesNotUnwindTheBatch`](batching/Multicall.t.sol#L213) | A delegation relayed through `forwardCalls` with `allowFailure` set survives a front-run, so the order after it in the batch still settles |
| MC-06 | [`test_MC_06_approveASignerAndSpendOnItInOneBatch`](batching/Multicall.t.sol#L296) | One batch approves a signer at an authenticator and then spends on it |
| MC-FUZZ | [`testFuzz_MC_FUZZ_valueNeedsAnAllPayableBatch`](batching/Multicall.t.sol#L386) | A batch with native value succeeds only when every selector in it is payable |

## DelegationTest

[`delegation/Delegation.t.sol`](delegation/Delegation.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| DEL-01 | [`test_DEL_01_selfDelegationSpendsNoNonce`](delegation/Delegation.t.sol#L74) | The owner delegates for the owner: no nonce is spent and the hub accepts the authenticator |
| DEL-02 | [`test_DEL_02_relayedDelegationConsumesNonce`](delegation/Delegation.t.sol#L98) | A third party can submit the delegation when it has the signature of the owner |
| DEL-03 | [`test_DEL_03_tamperedDelegationRejected`](delegation/Delegation.t.sol#L127) | Changing any signed field invalidates the delegation |
| DEL-04 | [`test_DEL_04_erc1271Owner`](delegation/Delegation.t.sol#L141) | The signature of an ERC-1271 owner delegates, and a wrong magic value reverts |
| DEL-05 | [`test_DEL_05_expiredDelegation`](delegation/Delegation.t.sol#L182) | A relayed delegation past its deadline reverts with `DeadlinePassed` |
| DEL-06 | [`test_DEL_06_withdrawDelegation`](delegation/Delegation.t.sol#L201) | A withdrawal stops the hub from accepting that authenticator, and the signer stays approved |
| DEL-08 | [`test_DEL_08_withdrawalDoesNotCallTheAuthenticator`](delegation/Delegation.t.sol#L227) | A withdrawal never reaches the authenticator, so an authenticator that reverts cannot block the owner |
| DEL-09 | [`test_DEL_09_relayedWithdrawal`](delegation/Delegation.t.sol#L251) | A relayed withdrawal needs the signature of the owner over the same direction |
| DEL-12 | [`test_DEL_12_initAuthenticationIsHubOnly`](delegation/Delegation.t.sol#L292) | `initAuthentication` accepts only the hub, and the owner has no special access |
| DEL-13 | [`test_DEL_13_emptyPayloadNeverCallsInitAuthentication`](delegation/Delegation.t.sol#L323) | An empty payload skips the authenticator, even on the delegate direction |
| DEL-14 | [`test_DEL_14_nonEmptyPayloadDoesCallInitAuthentication`](delegation/Delegation.t.sol#L351) | The guard reads the length of the payload, and not the direction alone |
| DEL-15 | [`test_DEL_15_withdrawalSkipsTheAuthenticatorWhateverThePayload`](delegation/Delegation.t.sol#L391) | A withdrawal skips the authenticator whatever the payload says |
| DEL-16 | [`test_DEL_16_delegationIsBoundToItsOwner`](delegation/Delegation.t.sol#L415) | A delegation signed for one account is refused for another account of one signer |
| DEL-17 | [`test_DEL_17_ownerSignatureIsChecked`](delegation/Delegation.t.sol#L447) | A signature on a delegation call of the owner is checked and spends its nonce |
| DEL-FUZZ | [`testFuzz_DEL_FUZZ_relayedDelegation`](delegation/Delegation.t.sol#L479) | A relayed delegation sets the delegation and exactly its nonce bit |

## NoncesTest

[`delegation/Nonces.t.sol`](delegation/Nonces.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| NONCE-01 / NONCE-FUZZ | [`testFuzz_NONCE_FUZZ_revokeSetsExactlyOneBit`](delegation/Nonces.t.sol#L20) | Revoking any nonce sets exactly the bit at its position |
| NONCE-01 | [`test_NONCE_01_bitmapBoundaries`](delegation/Nonces.t.sol#L32) | Revoking nonces 0, 255, 256 and the maximum sets one bit each in the right word |
| NONCE-04 | [`test_NONCE_04_doubleRevoke`](delegation/Nonces.t.sol#L50) | Revoking twice reverts |
| NONCE-05 | [`test_NONCE_05_hubAndAuthenticatorAreIndependent`](delegation/Nonces.t.sol#L61) | The hub and the authenticator keep separate bitmaps |

## GasSnapshotsTest

[`gas/GasSnapshots.t.sol`](gas/GasSnapshots.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| GAS-01 | [`test_GAS_01_ownerTransfer`](gas/GasSnapshots.t.sol#L18) | The owner submits an order that draws on the allowance to the hub |
| GAS-02 | [`test_GAS_02_ownerPermit2Allowance`](gas/GasSnapshots.t.sol#L31) | The owner submits an order that draws on the Permit2 allowance |
| GAS-03 | [`test_GAS_03_ownerPermit2Signature`](gas/GasSnapshots.t.sol#L46) | The owner submits an order on the Permit2 signature transfer flow with a plain permit signature |
| GAS-04 | [`test_GAS_04_relayedOrderSignature`](gas/GasSnapshots.t.sol#L60) | A relayer submits an order with the owner's EIP-712 order signature |
| GAS-05 | [`test_GAS_05_relayedPermit2Witness`](gas/GasSnapshots.t.sol#L75) | A relayer submits an order on the Permit2 signature transfer flow with the witness signature |
| GAS-06 | [`test_GAS_06_relayedDelegatedAuthenticator`](gas/GasSnapshots.t.sol#L89) | A relayer submits an order authenticated by the delegated signer authenticator |
| GAS-07 | [`test_GAS_07_relayedOrderSignatureWithSolutionApproval`](gas/GasSnapshots.t.sol#L103) | As the relayed order signature, with a solution approval from the order's approver |
| GAS-08 | [`test_GAS_08_ownerTransferWithNftAndCall`](gas/GasSnapshots.t.sol#L128) | The owner submits an order with one ERC721 approval and one callee call |
| GAS-09 | [`test_GAS_09_ownerTransferWithHooks`](gas/GasSnapshots.t.sol#L151) | The owner submits an order with one hook that runs before and after settlement |
| GAS-10 | [`test_GAS_10_ownerDelegates`](gas/GasSnapshots.t.sol#L171) | The owner delegates the signer authenticator in a call that the owner submits |
| GAS-11 | [`test_GAS_11_relayedDelegation`](gas/GasSnapshots.t.sol#L183) | A relayer submits the owner's signed delegation of the signer authenticator |

## AuthenticationTest

[`settlement/Authentication.t.sol`](settlement/Authentication.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| AUTH-01b | [`test_AUTH_01b_permit2SelfSubmittedChecksTheApproval`](settlement/Authentication.t.sol#L58) | The owner submits their own order, so the permit has no witness, and the hub still checks the approval |
| AUTH-04 | [`test_AUTH_04_witnessPinsTheExclusiveCaller`](settlement/Authentication.t.sol#L105) | The witness covers the exclusive caller that the owner specified |
| AUTH-07 | [`test_AUTH_07_permit2Witness`](settlement/Authentication.t.sol#L136) | A solver settles an order that has a witness and the sentinel approver, with its own solution |
| AUTH-07b | [`test_AUTH_07b_solutionApproverIsBoundByTheWitness`](settlement/Authentication.t.sol#L166) | The solver cannot replace the approver that the owner signed with a different approver |
| ORD-03 | [`test_ORD_03_exclusiveCallerPinningAndTheOpenSentinel`](settlement/Authentication.t.sol#L207) | A caller other than the owner must be the named exclusive caller to submit a Permit2 settlement, and the sentinel admits anyone |
| AUTH-06 | [`test_AUTH_06_ownerCallerNeedsNoAuthentication`](settlement/Authentication.t.sol#L279) | An owner that acts for themselves with no authenticator needs no authentication |
| AUTH-06b | [`test_AUTH_06b_ownerCallerViaPermit2Allowance`](settlement/Authentication.t.sol#L297) | An owner's own call without an authenticator draws on the Permit2 allowance |
| AUTH-08 | [`test_AUTH_08_undelegatedAuthenticatorRefused`](settlement/Authentication.t.sol#L324) | The hub refuses an authenticator that the owner never delegated, before the hub calls it |
| ORD-01 | [`test_ORD_01_theAssetSourceIsSelectedByTheOrderFlags`](settlement/Authentication.t.sol#L355) | The order flags select the asset source, and the same order shape settles either way |
| ORD-01b | [`test_ORD_01b_thePermit2SignatureEntryPointConsultsNoAllowance`](settlement/Authentication.t.sol#L399) | The Permit2 signature path takes no source argument and draws on neither allowance |
| AUTH-13 | [`test_AUTH_13_malformedAuthenticationDataRejected`](settlement/Authentication.t.sol#L433) | The hub rejects authentication data that is too short to settle, on every check that the data reaches |
| AUTH-18 | [`test_AUTH_18_authenticatorReceivesTheOrderAndTheSolution`](settlement/Authentication.t.sol#L475) | The authenticator receives the order, its hash, the solution and the data, unaltered |
| AUTH-19 | [`test_AUTH_19_ownerWithDelegatedAuthenticatorIsAuthenticated`](settlement/Authentication.t.sol#L510) | The hub authenticates an owner that submits an order with a delegated authenticator |
| AUTH-20 | [`test_AUTH_20_ownerWithRejectedAuthenticationDataIsRefused`](settlement/Authentication.t.sol#L539) | The hub refuses an owner when the delegated authenticator rejects the data |
| AUTH-21 | [`test_AUTH_21_ownerWithDelegatedAuthenticatorSkipsTheExclusiveCaller`](settlement/Authentication.t.sol#L562) | The exclusive caller does not restrict an owner with a delegated authenticator |
| ORD-04 | [`test_ORD_04_delegatedEntryPointDrawsOnTheNamedOwner`](settlement/Authentication.t.sol#L597) | An order that the submitter repoints to another owner that approved the same signer reverts |
| ORD-03b | [`test_ORD_03b_delegatedEntryPointHonoursTheExclusiveCaller`](settlement/Authentication.t.sol#L641) | The delegated path refuses a submitter that the order does not specify |

## CalldataHygieneTest

[`settlement/CalldataHygiene.t.sol`](settlement/CalldataHygiene.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| DIRTY-01 | [`test_DIRTY_01_delegatedOwnerSubmitted`](settlement/CalldataHygiene.t.sol#L23) | The hub refuses a dirty token address word (zero authenticator, owner submits) |
| DIRTY-02 | [`test_DIRTY_02_permit2Witnessed`](settlement/CalldataHygiene.t.sol#L36) | The hub refuses a dirty token address word (Permit2 authenticator, witness) |
| DIRTY-03 | [`test_DIRTY_03_delegatedAuthenticated`](settlement/CalldataHygiene.t.sol#L50) | The hub refuses a dirty token address word (delegated authenticator) |
| DIRTY-04 | [`test_DIRTY_04_permit2OwnerSubmitted`](settlement/CalldataHygiene.t.sol#L66) | The hub refuses a dirty token address word (Permit2 authenticator, owner submits) |

## CallsTest

[`settlement/Calls.t.sol`](settlement/Calls.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| OWN-01 | [`test_OWN_01_callsRunInOrder`](settlement/Calls.t.sol#L51) | The calls run in the order listed |
| OWN-02 | [`test_OWN_02_witnessBindsCalls`](settlement/Calls.t.sol#L87) | The Permit2 witness covers the calls that the owner signed |
| OWN-03 | [`test_OWN_03_authenticationBindsCalls`](settlement/Calls.t.sol#L122) | The delegated path refuses an order whose calls change after the signature of the authenticator |
| OWN-07 | [`test_OWN_07_eventListsTheValueOfEachCall`](settlement/Calls.t.sol#L171) | The event lists the value of each call that has a value, in order |
| CALLEE-01 | [`test_CALLEE_01_unwhitelistedCalleeIsRejected`](settlement/Calls.t.sol#L221) | The hub refuses a callee without the role and rolls back the whole order, including the earlier calls |
| CALLEE-02 | [`test_CALLEE_02_guardianRevokeStopsTheNextOrder`](settlement/Calls.t.sol#L269) | A guardian can revoke the role of a callee, and the next order fails |
| CALLEE-03 | [`test_CALLEE_03_eachCalleeCalledOnce`](settlement/Calls.t.sol#L295) | The hub calls every whitelisted callee in the list exactly once, with its own data |

## EventsTest

[`settlement/Events.t.sol`](settlement/Events.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| SET-01 | [`test_SET_01_settleOrderPayload`](settlement/Events.t.sol#L63) | The whole `SettleOrder` payload of a relayed order, byte for byte |
| SET-03 | [`test_SET_03_emptyOrderStillEmits`](settlement/Events.t.sol#L98) | An order that moves no asset and makes no call still settles and emits the event |
| CLIENT-01 | [`testFuzz_CLIENT_01_clientDataIsEmittedAsGiven`](settlement/Events.t.sol#L129) | The `SettleOrder` event carries exactly the client data of the settled order |
| CLIENT-02 | [`testFuzz_CLIENT_02_clientDataIsCoveredByTheSignature`](settlement/Events.t.sol#L145) | The owner's signature covers the client data of the order |
| CLIENT-02b | [`test_CLIENT_02b_emptyClientDataIsCoveredByTheSignature`](settlement/Events.t.sol#L164) | When the signed client data is empty, the delegated and Permit2 paths refuse the same order with client data |
| EVT-01 | [`test_EVT_01_eventPairsTransfersWithTargets`](settlement/Events.t.sol#L260) | The `SettleOrder` event lists each transfer that happened with its solution target |

## FlagsTest

[`settlement/Flags.t.sol`](settlement/Flags.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| FLG-01 | [`test_FLG_01_mixedSplit`](settlement/Flags.t.sol#L64) | The hub pulls the first entries through Permit2 in one batch, and the rest from the hub allowance |
| FLG-02a | [`test_FLG_02a_countZeroMakesNoPermit2Call`](settlement/Flags.t.sol#L92) | A count of 0 makes no Permit2 call |
| FLG-02b | [`test_FLG_02b_countOfAllEntriesLeavesTheHubAllowanceUntouched`](settlement/Flags.t.sol#L112) | A count equal to the number of entries pulls all entries in one Permit2 batch |
| FLG-03 | [`test_FLG_03_permit2SignatureFlowIgnoresTheCount`](settlement/Flags.t.sol#L139) | The Permit2 signature transfer flow ignores the count |
| FLG-03b | [`test_FLG_03b_countAboveTheEntriesIsRefusedWhereUsed`](settlement/Flags.t.sol#L165) | The hub refuses a count above the number of entries where it uses the count |
| FLG-04 | [`test_FLG_04_erc20EntryLimit`](settlement/Flags.t.sol#L202) | An order has at most 255 ERC20 entries |
| FLG-05 | [`test_FLG_05_hookLimit`](settlement/Flags.t.sol#L230) | An order has at most 64 hooks, and the bits of the last hook select its calls |
| FLG-06 | [`test_FLG_06_ignoredBits`](settlement/Flags.t.sol#L262) | The hub ignores the bits of an absent hook and bits 128..247 |
| FLG-07 | [`test_FLG_07_orderHashCoversTheFlags`](settlement/Flags.t.sol#L285) | The order hash covers the flags |
| FLG-FUZZ | [`testFuzz_FLG_FUZZ_flagsSelectPathsAndCalls`](settlement/Flags.t.sol#L332) | The flags select the pull path of every entry and the calls of every hook |

## HooksTest

[`settlement/Hooks.t.sol`](settlement/Hooks.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| HOOK-01 | [`test_HOOK_01_hooksRunAroundTheSettlementOnTheDelegatedEntryPoint`](settlement/Hooks.t.sol#L41) | The hooks run around the whole order on the delegated path, and each hook reads its own entry |
| HOOK-02 | [`test_HOOK_02_hooksRunAroundThePermit2EntryPoint`](settlement/Hooks.t.sol#L109) | The hooks run around the order on the Permit2 path, and the after hook runs after the calls |
| HOOK-03 | [`test_HOOK_03_aRevertingHookRevertsTheOrder`](settlement/Hooks.t.sol#L156) | A hook that reverts makes the whole order revert |
| HOOK-04 | [`test_HOOK_04_noHooks`](settlement/Hooks.t.sol#L193) | An order with no hooks settles and runs its callee call |
| HOOK-05 | [`test_HOOK_05_flagsSelectTheCalls`](settlement/Hooks.t.sol#L211) | The flags of the order select which of the two calls each hook receives |
| HOOK-06 | [`testFuzz_HOOK_06_flagsSelectTheCalls`](settlement/Hooks.t.sol#L252) | Only bits 0 and 64 of the flags select the calls of the one hook |
| HOOK-07 | [`test_HOOK_07_hooksReceiveTheOrderTheSolutionAndTheirIndex`](settlement/Hooks.t.sol#L280) | A hook receives the order, its hash, the solver, the solution and the index of its entry |
| HOOK-08 | [`test_HOOK_08_hooksSeeTheOrderOwnerAndTheSolver`](settlement/Hooks.t.sol#L328) | The hooks run while `orderOwner` returns the owner and `orderSolver` returns the submitter, and the hooks receive the submitter as `solver` |
| HOOK-09 | [`test_HOOK_09_signaturesBindTheHooks`](settlement/Hooks.t.sol#L362) | Both signatures cover the hooks |
| HOOK-10 | [`test_HOOK_10_theAfterHookSeesTheCalls`](settlement/Hooks.t.sol#L421) | The after hook observes the effects of the calls |

## NestingTest

[`settlement/Nesting.t.sol`](settlement/Nesting.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| NEST-01 | [`testFuzz_NEST_01_nestedOrdersRestoreEachOwner`](settlement/Nesting.t.sol#L72) | Orders that nest inside calls settle, and each level sees its owner |
| NEST-02 | [`test_NEST_02_receiverHookSettlesAnOrderInsideAnOrder`](settlement/Nesting.t.sol#L160) | The ERC721 receiver hook of an order may settle an order |
| NEST-03 | [`testFuzz_NEST_03_anOrderSettlesInsideAnotherOnEveryEntryPoint`](settlement/Nesting.t.sol#L230) | An order settles inside another on the delegated and Permit2 paths, as outer and as nested order |
| NEST-04 | [`test_NEST_04_revokeNonceIsReachableFromInsideAnOrder`](settlement/Nesting.t.sol#L312) | A callee's `revokeNonce` inside an order spends the nonce in the callee's namespace |
| NEST-05 | [`test_NEST_05_nestedOrderCannotSpendTheOuterValue`](settlement/Nesting.t.sol#L341) | A nested order cannot spend the outer order's value |
| NEST-06 | [`test_NEST_06_outsideASettlementTheContextIsEmpty`](settlement/Nesting.t.sol#L384) | Outside a settlement, the context holds the zero address |

## OrderSignatureTest

[`settlement/OrderSignature.t.sol`](settlement/OrderSignature.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| SIG-01 | [`test_SIG_01_relayedSignedOrderSettlesAndSpendsItsNonce`](settlement/OrderSignature.t.sol#L93) | A relayer settles an order that the owner signed, and the order spends its nonce once |
| SIG-02 | [`test_SIG_02_erc1271OwnerAuthenticatesThroughItsWallet`](settlement/OrderSignature.t.sol#L128) | The hub authenticates an ERC-1271 owner through its wallet |
| SIG-03 | [`test_SIG_03_signatureNotCoveringTheOrderIsRefused`](settlement/OrderSignature.t.sol#L167) | The hub refuses a signature that does not cover the order as submitted |
| SIG-04 | [`test_SIG_04_ownerSubmitsWithZeroNonceAndSpendsNothing`](settlement/OrderSignature.t.sol#L228) | The owner submits an order with the zero authenticator and nonce 0 |
| SIG-05 | [`test_SIG_05_solutionIsFreeWithSentinelApproverAndBoundByANamedOne`](settlement/OrderSignature.t.sol#L253) | The order signature does not cover the solution, but the approval of a non-zero approver covers it |
| SIG-06 | [`test_SIG_06_nonceSpentByRevocationOrDelegationRefusesTheOrder`](settlement/OrderSignature.t.sol#L301) | The hub refuses an order whose nonce is already spent in the namespace of the owner |
| SIG-07 | [`test_SIG_07_exclusiveCallerIsCheckedBeforeTheSignature`](settlement/OrderSignature.t.sol#L338) | Only the exclusive caller or the owner may submit the order, and the hub checks this before it checks the signature |
| SIG-08 | [`test_SIG_08_spentNonceIsRefusedBeforeTheSignature`](settlement/OrderSignature.t.sol#L375) | The hub refuses a spent nonce before it verifies the signature |
| SIG-09 | [`test_SIG_09_exclusiveCallerIsCheckedBeforeTheNonce`](settlement/OrderSignature.t.sol#L404) | The hub checks the exclusive caller before the nonce |
| SIG-10 | [`test_SIG_10_ownerNonZeroNonceIsSpentOnce`](settlement/OrderSignature.t.sol#L435) | When the owner submits an order with a non-zero nonce, the order settles once and the hub spends that nonce |
| SIG-11 | [`test_SIG_11_ownerRevokedNonceRefusesTheOwner`](settlement/OrderSignature.t.sol#L458) | A nonce the owner revoked refuses the order of the owner |
| SIG-12 | [`test_SIG_12_ownerAuthenticationDataIsChecked`](settlement/OrderSignature.t.sol#L482) | When the owner submits the order with authentication data, the hub checks the data as the owner's signature |
| SIG-13 | [`test_SIG_13_ownerAuthenticationDataSpendsTheNonceFirst`](settlement/OrderSignature.t.sol#L514) | When the owner submits the order with authentication data, the hub spends the nonce before it checks the data |
| SIG-FUZZ | [`testFuzz_SIG_FUZZ_relayedSignedOrderSettlesExactly`](settlement/OrderSignature.t.sol#L534) | Any submitter settles a signed order for any nonce, amount and lifetime |
| SIG-FUZZ | [`testFuzz_SIG_FUZZ_ownerNonce`](settlement/OrderSignature.t.sol#L571) | When the owner submits the order, the hub spends the nonce if the order has a signature or the nonce is not zero |
| DISP-01 | [`test_DISP_01_delegatedPermit2IsNotCalledAsAnAuthenticator`](settlement/OrderSignature.t.sol#L595) | The Permit2 address as authenticator is never called, even when delegated |
| DISP-02 | [`test_DISP_02_delegatedAuthenticatorCallsNoPermit2SignatureTransfer`](settlement/OrderSignature.t.sol#L623) | For an order with a delegated authenticator, the hub never calls a signature transfer of Permit2 |
| DISP-03 | [`test_DISP_03_permit2FlowIgnoresPermit2Transfers`](settlement/OrderSignature.t.sol#L651) | With the Permit2 authenticator, the hub pulls the tokens with the owner's signature and not with the owner's allowance |
| DISP-04 | [`test_DISP_04_ownerWithAnUndelegatedAuthenticatorIsRefused`](settlement/OrderSignature.t.sol#L677) | The hub refuses the owner when the authenticator was never delegated |
| DISP-05 | [`test_DISP_05_permit2FlowRefusesPlainPermitAndEmptySignature`](settlement/OrderSignature.t.sol#L707) | A relayer on the Permit2 signature transfer flow needs the witness signature |
| DISP-06 | [`test_DISP_06_exclusiveCallerIsCheckedBeforeApprovalAndHooks`](settlement/OrderSignature.t.sol#L737) | The hub checks the exclusive caller before the approval and the hooks, on every authorization path |

## SettleFuzzTest

[`settlement/SettleFuzz.t.sol`](settlement/SettleFuzz.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| ORDER-FUZZ | [`testFuzz_ORDER_FUZZ_settleOrder`](settlement/SettleFuzz.t.sol#L61) | A relayed order settles for any drawn order on each of the three authenticator flows |

## SolutionTest

[`settlement/Solution.t.sol`](settlement/Solution.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| TGT-01 / LEN-01 | [`test_TGT_01_solverChoosesTheTargetsOnTheDelegatedEntryPoint`](settlement/Solution.t.sol#L61) | On the delegated path, the hub reverts on mismatched target counts and settles on matching counts |
| TGT-02 | [`test_TGT_02_solverTargetsOnThePermit2AllowancePull`](settlement/Solution.t.sol#L83) | On the delegated path, a Permit2 allowance pull pays the targets that the solution names |
| TGT-03 / LEN-02 | [`test_TGT_03_witnessDoesNotBindTheErc20Targets`](settlement/Solution.t.sol#L104) | Over Permit2, one witness accepts any ERC20 targets, and wrong counts revert |
| TGT-04 | [`test_TGT_04_ownerSubmitsWithTargetsOfTheirChoice`](settlement/Solution.t.sol#L143) | The owner submits over Permit2 with a plain permit, and still picks the targets |
| APR-01 | [`test_APR_01_theApprovalBindsTheTargets`](settlement/Solution.t.sol#L164) | An approval of one set of targets does not approve another |
| AMT-01 | [`test_AMT_01_amountBelowTheAllowanceMovesExactlyThatAmount`](settlement/Solution.t.sol#L201) | An amount below the allowance moves exactly that amount, on each pull branch |
| AMT-02 | [`test_AMT_02_amountAboveTheAllowanceIsRefusedWithItsIndex`](settlement/Solution.t.sol#L241) | An amount equal to the allowance settles, and an amount above it is refused with its index |
| AMT-03 | [`test_AMT_03_amountZeroMovesNothingOnItsTransfer`](settlement/Solution.t.sol#L263) | An amount of 0 settles and moves nothing on its transfer |
| AMT-04 | [`test_AMT_04_amountsOfTheWrongLengthAreRefused`](settlement/Solution.t.sol#L294) | The hub refuses amounts with a length other than the number of transfers, on the delegated and Permit2 paths |
| AMT-05 | [`test_AMT_05_theApprovalBindsTheAmounts`](settlement/Solution.t.sol#L323) | The hub refuses a solution with 2 ether when the approval is for amounts of 5 ether |
| AMT-FUZZ | [`testFuzz_AMT_FUZZ_solverAmount`](settlement/Solution.t.sol#L362) | The solver's amount moves exactly, or the hub refuses it above the allowance |
| SD-01 | [`test_SD_01_eachCallReceivesItsOwnSolverData`](settlement/Solution.t.sol#L392) | Each call receives the `solverData` entry of its own index |
| SD-02 | [`test_SD_02_solverDataLengthMustMatchTheCalls`](settlement/Solution.t.sol#L431) | The hub refuses a `solverData` list of the wrong length, on the delegated and Permit2 paths |
| SD-03 | [`test_SD_03_theSolutionApprovalBindsSolverData`](settlement/Solution.t.sol#L480) | The solution approval covers `solverData` |
| SD-04 | [`test_SD_04_theOwnersSignatureDoesNotBindSolverData`](settlement/Solution.t.sol#L517) | The owner's signature does not cover `solverData` |
| SD-05 | [`test_SD_05_callValuesLengthMustMatchTheCalls`](settlement/Solution.t.sol#L551) | The hub refuses a `callValues` list of the wrong length, on the delegated and Permit2 paths |
| SD-06 | [`test_SD_06_theSolutionApprovalBindsCallValues`](settlement/Solution.t.sol#L589) | The solution approval covers `callValues` |
| SD-07 | [`test_SD_07_theOwnersSignatureDoesNotBindCallValues`](settlement/Solution.t.sol#L627) | The owner's signature does not cover `callValues` |

## SolutionApprovalTest

[`settlement/SolutionApproval.t.sol`](settlement/SolutionApproval.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| SOL-01 | [`test_SOL_01_oneApprovalBindsOneOrder`](settlement/SolutionApproval.t.sol#L43) | One approval covers one order, `calls` included |
| SOL-05 | [`test_SOL_05_theSolutionExpirationIsEnforced`](settlement/SolutionApproval.t.sol#L91) | The hub refuses a solution after its own expiration, on the delegated and Permit2 paths and under any approver |
| SOL-06 | [`test_SOL_06_anApprovalSettlesOnce`](settlement/SolutionApproval.t.sol#L136) | An approval is spent when it settles, so it settles at most once |
| SOL-02 | [`test_SOL_02_sentinelApproverAcceptsAnySolution`](settlement/SolutionApproval.t.sol#L180) | The sentinel approver accepts any solution, with no signature to present |
| SOL-03 | [`test_SOL_03_malformedApprovalSignature`](settlement/SolutionApproval.t.sol#L229) | The hub refuses a malformed approval, and does not skip the approval check as it does for the sentinel approver |
| SOL-04 | [`test_SOL_04_anAuthenticatedOrderCannotSettleTwice`](settlement/SolutionApproval.t.sol#L257) | One authenticated order settles at most once |
| SOL-07 | [`test_SOL_07_anApprovalNonceCannotBeReusedForAnotherOrder`](settlement/SolutionApproval.t.sol#L297) | An approval nonce settles once for its approver, for any order that it approves |
| SOL-08 | [`test_SOL_08_theApproverRevokesAnApproval`](settlement/SolutionApproval.t.sol#L327) | The approver revokes an unused approval with `revokeNonce` |
| SOL-09 | [`test_SOL_09_theSentinelApproverSpendsNothing`](settlement/SolutionApproval.t.sol#L347) | The dead-address approver spends no nonce, so the same nonce repeats |
| SOL-10 | [`test_SOL_10_thePermit2EntryPointSpendsTheApprovalNonce`](settlement/SolutionApproval.t.sol#L367) | The Permit2 path spends the approval nonce as the delegated path does |
| SOL-11 | [`testFuzz_SOL_11_exactlyTheSolutionNonceIsSpent`](settlement/SolutionApproval.t.sol#L397) | Exactly the solution nonce is spent, and a replay reports it |
| SOL-12 | [`test_SOL_12_theApproverNamespaceIsSharedWithDelegationNonces`](settlement/SolutionApproval.t.sol#L431) | The approver's namespace is shared with its `updateDelegation` nonces |
| OWNER-APR-01 | [`test_OWNER_APR_01_ownerSettlesWithAValidApproval`](settlement/SolutionApproval.t.sol#L460) | The owner under a named approver settles with a valid approval |
| OWNER-APR-03 | [`test_OWNER_APR_03_ownerIsRefusedWithoutAnApproval`](settlement/SolutionApproval.t.sol#L470) | The hub refuses the owner under a named approver when no approval is present |
| OWNER-APR-02 | [`testFuzz_OWNER_APR_02_solverIsRefusedWithoutAnApproval`](settlement/SolutionApproval.t.sol#L480) | The hub refuses a solver with an empty or invalid approval |

## Eip712Test

[`types/Eip712.t.sol`](types/Eip712.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| T712-08b | [`test_T712_08b_authDelegationStructHash`](types/Eip712.t.sol#L37) | The {AuthDelegation} hash matches the independent hash and moves with its inputs |
| T712-17 | [`test_T712_17_permit2TypeStringSortsItsReferencedTypes`](types/Eip712.t.sol#L98) | The Permit2 witness string lists its referenced types in sorted order |
| T712 | [`test_T712_callAndHookStructHash`](types/Eip712.t.sol#L116) | The hashes of the sample {CallParams} and {HookParams} entries match {SchemaHash} |
| T712 | [`test_T712_orderStructHash`](types/Eip712.t.sol#L131) | The order hash matches {SchemaHash} |
| T712 | [`test_T712_orderClientDataStructHash`](types/Eip712.t.sol#L143) | The order hash matches {SchemaHash} with client data, and clearing it moves the hash |
| T712-DIFF | [`test_T712_DIFF_authenticatorMovesOrderAndApprovalHash`](types/Eip712.t.sol#L161) | The authenticator alone moves the order hash and the approval hash |
| T712-DIFF | [`test_T712_DIFF_flagsMoveOrderAndApprovalHash`](types/Eip712.t.sol#L185) | The flags alone move the order hash and the approval hash |
| T712-DIFF | [`testFuzz_T712_DIFF_flagsMoveOrderHash`](types/Eip712.t.sol#L205) | Any other value of the flags moves the order hash |
| T712 | [`test_T712_solutionStructHash`](types/Eip712.t.sol#L222) | The solution hash matches {SchemaHash}, and the nonce, `callValues` and `solverData` move the hash |
| T712 | [`test_T712_solutionApprovalStructHash`](types/Eip712.t.sol#L268) | The approval hash matches the independent encoding, and the order, targets, callValues, solverData and nonce move it |
| T712 | [`test_T712_erc20AllowanceStructHash`](types/Eip712.t.sol#L307) | The hash of each sample {ERC20Allowance} matches {SchemaHash} |
| T712 | [`test_T712_erc721ApprovalStructHash`](types/Eip712.t.sol#L316) | The hash of a sample {ERC721Approval} matches {SchemaHash} |
| T712-ARRAY | [`test_T712_ARRAY_addressArrayEncoding`](types/Eip712.t.sol#L328) | The packed encoding of an address array equals the per-element encoding |
| T712-ARRAY | [`testFuzz_T712_ARRAY_efficientHashLibExt`](types/Eip712.t.sol#L347) | The address array hash equals the hash of the words encoded one by one |
| T712-ARRAY | [`testFuzz_T712_ARRAY_bytesArrayHash`](types/Eip712.t.sol#L362) | The `bytes[]` hash equals the hash of the element hashes concatenated |
| T712-FUZZ | [`testFuzz_T712_FUZZ_callParamsStructHash`](types/Eip712.t.sol#L377) | The {CallParams} hash equals its EIP-712 struct hash |
| T712-FUZZ | [`testFuzz_T712_FUZZ_erc20AllowanceStructHash`](types/Eip712.t.sol#L382) | The {ERC20Allowance} hash equals its EIP-712 struct hash |
| T712-FUZZ | [`testFuzz_T712_FUZZ_erc721ApprovalStructHash`](types/Eip712.t.sol#L387) | The {ERC721Approval} hash equals its EIP-712 struct hash |
| T712-FUZZ | [`testFuzz_T712_FUZZ_hookParamsStructHash`](types/Eip712.t.sol#L392) | The {HookParams} hash equals its EIP-712 struct hash |
| T712-FUZZ | [`testFuzz_T712_FUZZ_orderStructHash`](types/Eip712.t.sol#L397) | The {AHV2Order} hash equals its EIP-712 struct hash |
| T712-FUZZ | [`testFuzz_T712_FUZZ_solutionStructHash`](types/Eip712.t.sol#L402) | The {AHV2Solution} hash equals its EIP-712 struct hash |

## SchemaAuditTest

[`types/SchemaAudit.t.sol`](types/SchemaAudit.t.sol)

| ID | Test | Description |
| --- | --- | --- |
| T712-SCHEMA | [`test_T712_SCHEMA_typehashesMatchTheirStructs`](types/SchemaAudit.t.sol#L36) | Each typehash equals the hash of the schema derived from its struct |
| T712-SCHEMA-PERMIT2 | [`test_T712_SCHEMA_PERMIT2_witnessTypeStringMatchesItsStruct`](types/SchemaAudit.t.sol#L82) | The Permit2 stub plus the witness type string equals its struct schema |
| T712-SCHEMA | [`test_T712_SCHEMA_typeStringsWrittenOut`](types/SchemaAudit.t.sol#L102) | Type strings written out |
