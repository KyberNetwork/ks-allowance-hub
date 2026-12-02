// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {SignerAuthenticatorBase} from 'test/base/SignerAuthenticatorBase.sol';

import {SignerAuthenticatorMock} from 'test/mocks/SignerAuthenticatorMock.sol';
import {ERC1271WalletMock} from 'test/mocks/TokenMocks.sol';

import {IAHV2Authenticator} from 'src/interfaces/base/IAHV2Authenticator.sol';
import {IAuthDelegator} from 'src/interfaces/base/IAuthDelegator.sol';
import {IUnorderedNonce} from 'src/interfaces/base/IUnorderedNonce.sol';

import {AHV2Order} from 'src/types/AHV2Order.sol';
import {AHV2Solution} from 'src/types/AHV2Solution.sol';

/// @notice Authenticator that a test can switch to revert, to show that a withdrawal never calls it
contract RevertingAuthenticator is IAHV2Authenticator {
  error Nope();

  bool public reverting;

  /// @dev Counts the calls that succeeded, so a test can show that a step made no call
  uint256 public initCount;

  function setReverting(bool value) external {
    reverting = value;
  }

  function initAuthentication(address, bytes calldata) external {
    if (reverting) {
      revert Nope();
    }
    initCount++;
  }

  function updateAuthentication(address, bytes calldata, uint256, uint256, bytes calldata)
    external
    view
  {
    if (reverting) {
      revert Nope();
    }
  }

  function authenticate(AHV2Order calldata, bytes32, AHV2Solution calldata, bytes calldata)
    external
    view
  {
    if (reverting) {
      revert Nope();
    }
  }
}

/// @notice `DEL-*` and `NONCE-*` — delegation and withdrawal of an authenticator, and the
/// unordered nonce bitmap of the hub.
contract DelegationTest is SignerAuthenticatorBase {
  /// @dev One struct for each entry-point domain, as the fuzz contract of the frozen plan requires
  struct DelegationFuzz {
    uint256 nonce;
    uint256 deadlineOffset;
  }

  // -------------------------------------------------------------------------------------------
  // DEL — delegation of an authenticator
  // -------------------------------------------------------------------------------------------

  /**
   * DEL-01 — the owner delegates for the owner: no nonce is spent and the hub accepts the
   * authenticator
   * @dev The `UpdateSigner` event of the authenticator comes before the `UpdateDelegation` event of
   * the hub, because the hub emits its event after the authenticator returns.
   */
  function test_DEL_01_selfDelegationSpendsNoNonce() public {
    uint256 word = 0;

    vm.expectEmit(address(authenticator));
    emit SignerAuthenticatorMock.UpdateSigner(owner, signer, true);
    vm.expectEmit(address(hub));
    emit IAuthDelegator.UpdateDelegation(owner, address(authenticator), true);
    vm.prank(owner);
    hub.updateDelegation(
      owner,
      address(authenticator),
      true,
      _encodeSigner(signer),
      0,
      vm.getBlockTimestamp() + 1 days,
      ''
    );

    assertTrue(hub.authDelegated(owner, address(authenticator)), 'delegated');
    assertTrue(authenticator.approvedSigners(owner, signer), 'signer approved without a signature');
    assertEq(hub.nonces(lNonceKey(owner), word), 0, 'no hub nonce consumed');
  }

  /// DEL-02 — a third party can submit the delegation when it has the signature of the owner
  function test_DEL_02_relayedDelegationConsumesNonce() public {
    uint256 nonce = 5;
    uint256 deadline = vm.getBlockTimestamp() + 1 days;
    bytes memory sig = _signAuthDelegation(
      ownerKey, owner, address(authenticator), true, _encodeSigner(signer), nonce, deadline
    );

    vm.expectEmit(address(hub));
    emit IAuthDelegator.UpdateDelegation(owner, address(authenticator), true);
    _expectNoRevokeNonce();
    vm.prank(relayer);
    hub.updateDelegation(
      owner, address(authenticator), true, _encodeSigner(signer), nonce, deadline, sig
    );

    assertTrue(hub.authDelegated(owner, address(authenticator)));
    assertEq(hub.nonces(lNonceKey(owner), nonce >> 8), 1 << (nonce & 0xff), 'exact bit set');

    // NONCE-02 — the same nonce cannot be spent twice
    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(IUnorderedNonce.NonceAlreadyUsed.selector, lNonceKey(owner), nonce)
    );
    hub.updateDelegation(
      owner, address(authenticator), true, _encodeSigner(signer), nonce, deadline, sig
    );
  }

  /// DEL-03 — changing any signed field invalidates the delegation
  function test_DEL_03_tamperedDelegationRejected() public {
    uint256 deadline = vm.getBlockTimestamp() + 1 days;
    bytes memory sig = _signAuthDelegation(
      ownerKey, owner, address(authenticator), true, _encodeSigner(signer), 1, deadline
    );

    vm.prank(relayer);
    vm.expectRevert(IAuthDelegator.InvalidDelegationSignature.selector);
    hub.updateDelegation(
      owner, address(authenticator), true, _encodeSigner(relayer), 1, deadline, sig
    );
  }

  /// DEL-04 — the signature of an ERC-1271 owner delegates, and a wrong magic value reverts
  function test_DEL_04_erc1271Owner() public {
    (address walletSigner, uint256 walletSignerKey) = makeAddrAndKey('wallet signer');
    ERC1271WalletMock wallet = new ERC1271WalletMock(walletSigner);

    uint256 deadline = vm.getBlockTimestamp() + 1 days;
    bytes memory sig = _signAuthDelegation(
      walletSignerKey,
      address(wallet),
      address(authenticator),
      true,
      _encodeSigner(signer),
      2,
      deadline
    );

    vm.prank(relayer);
    hub.updateDelegation(
      address(wallet), address(authenticator), true, _encodeSigner(signer), 2, deadline, sig
    );
    assertTrue(hub.authDelegated(address(wallet), address(authenticator)));

    // The hub rejects a wallet that returns the wrong magic value
    wallet.setReturnWrongMagic(true);
    bytes memory sig2 = _signAuthDelegation(
      walletSignerKey,
      address(wallet),
      address(authenticator),
      true,
      _encodeSigner(signer),
      3,
      deadline
    );

    vm.prank(relayer);
    vm.expectRevert(IAuthDelegator.InvalidDelegationSignature.selector);
    hub.updateDelegation(
      address(wallet), address(authenticator), true, _encodeSigner(signer), 3, deadline, sig2
    );
  }

  /// DEL-05 — a relayed delegation past its deadline reverts with `DeadlinePassed`
  function test_DEL_05_expiredDelegation() public {
    uint256 deadline = vm.getBlockTimestamp() - 1;
    bytes memory sig = _signAuthDelegation(
      ownerKey, owner, address(authenticator), true, _encodeSigner(signer), 4, deadline
    );

    vm.prank(relayer);
    vm.expectRevert(_deadlinePassed(deadline));
    hub.updateDelegation(
      owner, address(authenticator), true, _encodeSigner(signer), 4, deadline, sig
    );
  }

  /**
   * DEL-06 — a withdrawal stops the hub from accepting that authenticator, and the signer stays
   * approved
   * @dev The owner needs no signature, as for a delegation. `msg.sender` is the authentication. The
   * hub ignores `data` on a withdrawal, so the signer that `data` specifies does not change.
   */
  function test_DEL_06_withdrawDelegation() public {
    _delegateSignerThroughHub(signer);
    assertTrue(hub.authDelegated(owner, address(authenticator)));

    vm.expectEmit(address(hub));
    emit IAuthDelegator.UpdateDelegation(owner, address(authenticator), false);
    vm.prank(owner);
    hub.updateDelegation(
      owner, address(authenticator), false, '', 0, vm.getBlockTimestamp() + 1 days, ''
    );
    assertFalse(hub.authDelegated(owner, address(authenticator)));

    // The authenticator keeps the approval. Therefore a new delegation makes the signer valid
    // again.
    assertTrue(authenticator.approvedSigners(owner, signer));
  }

  /**
   * DEL-08 — a withdrawal never reaches the authenticator, so an authenticator that reverts cannot
   * block the owner
   * @dev A withdrawal must work in every case. If the owner could not withdraw an authenticator,
   * the authenticator would authenticate orders forever.
   * @dev Every step has the same non-empty `data`. Without it, the hub does not call the
   * authenticator at all. With an empty payload, the hub skips `initAuthentication` on both
   * directions, and the test compares two calls that never happened.
   */
  function test_DEL_08_withdrawalDoesNotCallTheAuthenticator() public {
    RevertingAuthenticator bad = new RevertingAuthenticator();
    uint256 deadline = vm.getBlockTimestamp() + 1 days;

    vm.prank(owner);
    hub.updateDelegation(owner, address(bad), true, hex'1234', 0, deadline, '');
    assertTrue(hub.authDelegated(owner, address(bad)), 'delegated while it still answered');
    assertEq(bad.initCount(), 1, 'and that payload did reach it');

    bad.setReverting(true);

    // The control. The same payload on the delegate direction now fails at the authenticator. The
    // withdrawal below therefore shows an effect of the direction and not of the payload.
    vm.prank(owner);
    vm.expectRevert(RevertingAuthenticator.Nope.selector);
    hub.updateDelegation(owner, address(bad), true, hex'1234', 0, deadline, '');

    vm.prank(owner);
    hub.updateDelegation(owner, address(bad), false, hex'1234', 0, deadline, '');
    assertFalse(hub.authDelegated(owner, address(bad)), 'withdrawn despite the revert');
    assertEq(bad.initCount(), 1, 'and the withdrawal never called it');
  }

  /// DEL-09 — a relayed withdrawal needs the signature of the owner over the same direction
  function test_DEL_09_relayedWithdrawal() public {
    _delegateSignerThroughHub(signer);
    uint256 deadline = vm.getBlockTimestamp() + 1 days;

    // The signature covers the direction, so a delegation signature cannot be submitted as a
    // withdrawal
    bytes memory delegateSig =
      _signAuthDelegation(ownerKey, owner, address(authenticator), true, '', 5, deadline);
    vm.prank(relayer);
    vm.expectRevert(IAuthDelegator.InvalidDelegationSignature.selector);
    hub.updateDelegation(owner, address(authenticator), false, '', 5, deadline, delegateSig);

    // The hub accepts the same signature on its own direction, so the refusal above is valid
    // evidence
    vm.prank(relayer);
    hub.updateDelegation(owner, address(authenticator), true, '', 5, deadline, delegateSig);
    assertTrue(hub.authDelegated(owner, address(authenticator)), 'delegated on its own direction');

    bytes memory withdrawSig =
      _signAuthDelegation(ownerKey, owner, address(authenticator), false, '', 6, deadline);
    vm.prank(relayer);
    hub.updateDelegation(owner, address(authenticator), false, '', 6, deadline, withdrawSig);

    assertFalse(hub.authDelegated(owner, address(authenticator)), 'withdrawn by the relayer');
    assertEq(
      hub.nonces(lNonceKey(owner), 0), (1 << 5) | (1 << 6), 'one hub nonce per accepted decision'
    );
  }

  // -------------------------------------------------------------------------------------------
  // DEL-12 — only the hub can call `initAuthentication`
  // -------------------------------------------------------------------------------------------

  /**
   * DEL-12 — `initAuthentication` accepts only the hub, and the owner has no special access
   * @dev The function takes no signature, no nonce and no deadline. It accepts every call from its
   * permitted caller, so the caller check is its only security.
   * @dev The owner step is as important as the stranger step. The reasoning that the owner can call
   * it anyway is the reasoning that justifies a weaker modifier. The owner already has a route
   * through {AuthDelegator-updateDelegation}.
   */
  function test_DEL_12_initAuthenticationIsHubOnly() public {
    bytes memory payload = _encodeSigner(signer);

    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(SignerAuthenticatorMock.CallerNotAuthorized.selector, relayer)
    );
    authenticator.initAuthentication(owner, payload);

    vm.prank(owner);
    vm.expectRevert(
      abi.encodeWithSelector(SignerAuthenticatorMock.CallerNotAuthorized.selector, owner)
    );
    authenticator.initAuthentication(owner, payload);

    assertFalse(authenticator.approvedSigners(owner, signer), 'nothing was approved either time');
  }

  // -------------------------------------------------------------------------------------------
  // DEL-13..15 — the guard on the forwarded `initAuthentication` is a conjunction
  // -------------------------------------------------------------------------------------------

  /**
   * DEL-13 — an empty payload skips the authenticator, even on the delegate direction
   * @dev The authenticator reverts. If the call does not revert, this suggests that the hub made no
   * call. This evidence is weak, because an authenticator that the hub called and that answered
   * gives the same result.
   * @dev The oracle is the expectation of zero calls with the exact calldata.
   * @dev The test builds the calldata from a signature string that this file writes out, and not
   * from the production interface.
   */
  function test_DEL_13_emptyPayloadNeverCallsInitAuthentication() public {
    RevertingAuthenticator bad = new RevertingAuthenticator();
    bad.setReverting(true);

    bytes memory empty = '';
    bytes memory expectedCall =
      abi.encodeCall(IAHV2Authenticator.initAuthentication, (owner, empty));

    vm.expectCall(address(bad), expectedCall, 0);

    vm.prank(owner);
    hub.updateDelegation(owner, address(bad), true, empty, 0, vm.getBlockTimestamp() + 1 days, '');

    assertTrue(
      hub.authDelegated(owner, address(bad)), 'delegated without touching the authenticator'
    );
    assertEq(bad.initCount(), 0, 'and it counted no call');
  }

  /**
   * DEL-14 — the guard reads the length of the payload, and not the direction alone
   * @dev This case differs from DEL-13 by one byte. The direction and the authenticator are the
   * same. A single zero byte is enough to pass the guard. This isolates `data.length > 0` from the
   * question of whether the payload has meaning.
   * @dev The first step also fixes the exact calldata that the hub forwards. The zero-call
   * expectations in DEL-13 and DEL-15 assert that this calldata is absent. A signature string that
   * specified nothing would make those two expectations pass vacuously, and it would fail here.
   */
  function test_DEL_14_nonEmptyPayloadDoesCallInitAuthentication() public {
    RevertingAuthenticator bad = new RevertingAuthenticator();
    uint256 deadline = vm.getBlockTimestamp() + 1 days;

    bytes memory payload = hex'00';
    bytes memory expectedCall =
      abi.encodeCall(IAHV2Authenticator.initAuthentication, (owner, payload));

    // Twice: once below while the authenticator still answers, and once on the refused attempt at
    // the end. The refused attempt reaches the authenticator before the authenticator reverts.
    vm.expectCall(address(bad), expectedCall, 2);

    vm.prank(owner);
    hub.updateDelegation(owner, address(bad), true, payload, 0, deadline, '');
    assertEq(bad.initCount(), 1, 'one byte of payload is enough to reach the authenticator');

    // When the authenticator refuses, the delegation does not stand
    bad.setReverting(true);

    vm.prank(owner);
    hub.updateDelegation(owner, address(bad), false, '', 0, deadline, '');
    assertFalse(hub.authDelegated(owner, address(bad)), 'cleared, so the next step is a transition');

    vm.prank(owner);
    vm.expectRevert(RevertingAuthenticator.Nope.selector);
    hub.updateDelegation(owner, address(bad), true, payload, 0, deadline, '');

    assertFalse(hub.authDelegated(owner, address(bad)), 'the delegation rolled back with it');
    assertEq(bad.initCount(), 1, 'and the refused call left its counter alone');
  }

  /**
   * DEL-15 — a withdrawal skips the authenticator whatever the payload says
   * @dev DEL-13 keeps the direction and empties the payload. This case keeps a payload that DEL-14
   * shows reaches an authenticator, and it changes the direction. The three cases together show
   * that the guard is the conjunction that the code states.
   * @dev Nothing is delegated before this case, so the withdrawal undoes nothing. The withdrawal
   * must still make no call, because the owner must be able to withdraw an authenticator that
   * refuses every call.
   */
  function test_DEL_15_withdrawalSkipsTheAuthenticatorWhateverThePayload() public {
    RevertingAuthenticator bad = new RevertingAuthenticator();
    bad.setReverting(true);

    bytes memory payload = hex'00';
    bytes memory expectedCall =
      abi.encodeCall(IAHV2Authenticator.initAuthentication, (owner, payload));

    vm.expectCall(address(bad), expectedCall, 0);

    vm.prank(owner);
    hub.updateDelegation(
      owner, address(bad), false, payload, 0, vm.getBlockTimestamp() + 1 days, ''
    );

    assertFalse(hub.authDelegated(owner, address(bad)), 'withdrawn');
    assertEq(bad.initCount(), 0, 'and the authenticator was never called');
  }

  /**
   * DEL-16 — a delegation signed for one account is refused for another account of one signer
   * @dev Two ERC-1271 wallets that share one signer accept the same signatures. Only the signed
   * `owner` shows the difference between them.
   */
  function test_DEL_16_delegationIsBoundToItsOwner() public {
    (address sharedSigner, uint256 sharedSignerKey) = makeAddrAndKey('shared signer');
    address walletA = address(new ERC1271WalletMock(sharedSigner));
    address walletB = address(new ERC1271WalletMock(sharedSigner));

    uint256 deadline = vm.getBlockTimestamp() + 1 days;
    bytes memory sig = _signAuthDelegation(
      sharedSignerKey, walletA, address(authenticator), true, _encodeSigner(signer), 7, deadline
    );

    vm.prank(relayer);
    vm.expectRevert(IAuthDelegator.InvalidDelegationSignature.selector);
    hub.updateDelegation(
      walletB, address(authenticator), true, _encodeSigner(signer), 7, deadline, sig
    );
    assertFalse(hub.authDelegated(walletB, address(authenticator)), 'B not delegated');

    // The hub accepts the same signature on the account that it specifies, so the refusal above is
    // valid evidence
    vm.prank(relayer);
    hub.updateDelegation(
      walletA, address(authenticator), true, _encodeSigner(signer), 7, deadline, sig
    );
    assertTrue(hub.authDelegated(walletA, address(authenticator)), 'A delegated');
  }

  /**
   * DEL-17 — a signature on a delegation call of the owner is checked and spends its nonce
   * @dev A signature by another key reverts with `InvalidDelegationSignature`. The owner's
   * signature delegates and spends nonce 9, so the signed delegation cannot be replayed. An empty
   * signature withdraws without spending a nonce.
   */
  function test_DEL_17_ownerSignatureIsChecked() public {
    uint256 deadline = vm.getBlockTimestamp() + 1 days;
    bytes memory wrongKeySig =
      _signAuthDelegation(signerPk, owner, address(authenticator), true, '', 9, deadline);
    bytes memory sig =
      _signAuthDelegation(ownerKey, owner, address(authenticator), true, '', 9, deadline);

    vm.prank(owner);
    vm.expectRevert(IAuthDelegator.InvalidDelegationSignature.selector);
    hub.updateDelegation(owner, address(authenticator), true, '', 9, deadline, wrongKeySig);
    assertEq(hub.nonces(lNonceKey(owner), 0), 0, 'wrong key: nonce unspent');

    vm.prank(owner);
    hub.updateDelegation(owner, address(authenticator), true, '', 9, deadline, sig);
    assertTrue(hub.authDelegated(owner, address(authenticator)), 'delegated on the signature');
    assertEq(hub.nonces(lNonceKey(owner), 0), 1 << 9, 'nonce 9 is spent');

    vm.prank(owner);
    vm.expectRevert(
      abi.encodeWithSelector(IUnorderedNonce.NonceAlreadyUsed.selector, lNonceKey(owner), 9)
    );
    hub.updateDelegation(owner, address(authenticator), true, '', 9, deadline, sig);

    vm.prank(owner);
    hub.updateDelegation(owner, address(authenticator), false, '', 9, deadline, '');
    assertFalse(
      hub.authDelegated(owner, address(authenticator)), 'withdrawn on the empty signature'
    );
    assertEq(hub.nonces(lNonceKey(owner), 0), 1 << 9, 'no further nonce spent');
  }

  /// DEL-FUZZ — a relayed delegation sets the delegation and exactly its nonce bit
  function testFuzz_DEL_FUZZ_relayedDelegation(DelegationFuzz memory f) public {
    uint256 nonce = f.nonce;
    uint256 deadline = vm.getBlockTimestamp() + bound(f.deadlineOffset, 0, 30 days);

    bytes memory sig = _signAuthDelegation(
      ownerKey, owner, address(authenticator), true, _encodeSigner(signer), nonce, deadline
    );

    vm.expectEmit(address(hub));
    emit IAuthDelegator.UpdateDelegation(owner, address(authenticator), true);
    vm.prank(relayer);
    hub.updateDelegation(
      owner, address(authenticator), true, _encodeSigner(signer), nonce, deadline, sig
    );

    assertTrue(hub.authDelegated(owner, address(authenticator)));
    assertEq(
      hub.nonces(lNonceKey(owner), nonce >> 8), 1 << (nonce & 0xff), 'exact bit for this nonce'
    );
  }
}
