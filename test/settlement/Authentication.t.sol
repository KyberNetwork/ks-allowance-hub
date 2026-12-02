// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {SchemaHash} from 'test/base/SchemaHash.sol';

import {SignerAuthenticatorMock} from 'test/mocks/SignerAuthenticatorMock.sol';

import {SettlementBase} from 'test/settlement/base/SettlementBase.sol';

import {IKSAllowanceHubV2} from 'src/interfaces/IKSAllowanceHubV2.sol';
import {IAHV2Authenticator} from 'src/interfaces/base/IAHV2Authenticator.sol';
import {IAuthDelegator} from 'src/interfaces/base/IAuthDelegator.sol';

import {AHV2Order} from 'src/types/AHV2Order.sol';
import {AHV2Solution} from 'src/types/AHV2Solution.sol';
import {CallParams} from 'src/types/CallParams.sol';
import {ERC20Allowance} from 'src/types/ERC20Allowance.sol';
import {ERC721Approval} from 'src/types/ERC721Approval.sol';
import {HookParams} from 'src/types/HookParams.sol';

import {IERC20} from 'openzeppelin-contracts/contracts/token/ERC20/IERC20.sol';

/**
 * @title AuthenticationTest
 * @notice `AUTH-01b`, `AUTH-04`, `AUTH-06..08`, `AUTH-13`, `AUTH-18..21` and `ORD-01..04` — how the
 * hub authenticates a settlement on each path, and the parties that an order names
 * @dev An owner that submits their own order needs no Permit2 witness. The owner gives a solution
 * approval only when the order names an approver. A delegated authenticator still authenticates the
 * order.
 * @dev Any other submitter carries the Permit2 witness signature of the owner, or the data of a
 * delegated authenticator.
 * @dev The exclusive caller says who may submit an order on every path. An approved signer
 * authenticates the owner. The approved signer does not say who may submit the order. If the hub
 * did not check the field itself, an authenticator that does not check the submitter would leave
 * the field unenforced.
 * @dev `ORD-03b` shows that the exclusive caller does not restrict the owner. `ORD-04` covers the
 * account that the order draws on.
 */
contract AuthenticationTest is SettlementBase {
  /// @dev The amount that the cases of `ORD-03b` and `ORD-04` move
  uint160 internal constant PARTY_AMOUNT = 1 ether;

  /// @dev The vendored Permit2 interface does not expose this selector, so the test writes it out
  bytes4 internal constant PERMIT2_INVALID_SIGNER = bytes4(keccak256('InvalidSigner()'));

  // -------------------------------------------------------------------------------------------
  // AUTH-01b / AUTH-04 / AUTH-07 — the Permit2 signature path
  // -------------------------------------------------------------------------------------------

  /**
   * AUTH-01b — the owner submits their own order, so the permit has no witness, and the hub still
   * checks the approval
   * @dev An owner that submits for themselves skips the witness, so no signature covers the hooks
   * and the approver that the order specifies. The hub checks the approval.
   * @dev The first step settles with a valid approval and spends its nonce. The second step
   * presents an approval of a solution other than the submitted solution, and the hub refuses it.
   */
  function test_AUTH_01b_permit2SelfSubmittedChecksTheApproval() public {
    ERC20Allowance[] memory erc20s = _allowances(_tokenAllowance(AMOUNT));
    HookParams[] memory hooks = _hooks(_hook(hook));
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    AHV2Order memory order = _ahv2Order(
      permit2, ANY, erc20s, _noNfts(), hooks, _calls(_calleeCall(hex'01')), approver, 61, deadline
    );
    AHV2Solution memory solution = _solution(order, deadline);

    bytes memory permitSig = _signPlainPermit(erc20s, 61, deadline);
    bytes memory approval = _signSolutionApproval(approverKey, order, solution);

    uint256 before = _calleeBalance();

    vm.prank(owner);
    bytes[] memory results = hub.settleOrder(order, permitSig, solution, approval);

    assertEq(_calleeBalance() - before, AMOUNT, 'erc20 transfer');
    assertEq(results.length, 1, 'one callee result');
    assertEq(hook.sequenceLength(), 2, 'the hook bracketed the order');
    assertEq(hub.nonces(lNonceKey(approver), 0), 1, 'the approval nonce is spent');

    AHV2Order memory again = _ahv2Order(
      permit2, ANY, erc20s, _noNfts(), hooks, _calls(_calleeCall(hex'02')), approver, 62, deadline
    );
    // a new solution nonce, so the approval does not match the solution
    AHV2Solution memory otherRoute = _solution(again, 1, deadline);
    bytes memory permitSig2 = _signPlainPermit(erc20s, 62, deadline);

    vm.prank(owner);
    vm.expectRevert(IKSAllowanceHubV2.InvalidSolutionSignature.selector);
    hub.settleOrder(again, permitSig2, otherRoute, approval);

    assertEq(_calleeBalance() - before, AMOUNT, 'nothing moved by the second step');
  }

  /**
   * AUTH-04 — the witness covers the exclusive caller that the owner specified
   * @dev `order.exclusiveCaller` is read twice. The hub compares it with the submitter, and the
   * witness carries it. ORD-03 tests the comparison, and this case tests the witness.
   * @dev The first step is the control, so the refusal in the second step shows that the witness
   * covers the exclusive caller. It does not show that the hub rejects a signature that was invalid
   * from the start.
   * @dev The owner signed a witness that specifies the solver. The submitted order specifies no
   * exclusive caller, so the hub builds a different witness from it.
   */
  function test_AUTH_04_witnessPinsTheExclusiveCaller() public {
    ERC20Allowance[] memory erc20s = _allowances(_tokenAllowance(AMOUNT));
    uint256 expiration = vm.getBlockTimestamp() + 1 hours;

    AHV2Order memory pinned =
      _ahv2Order(permit2, solver, erc20s, _noNfts(), _noHooks(), _noCalls(), ANY, 3, expiration);
    bytes memory matching = _signPermit2Order(pinned);

    uint256 before = _calleeBalance();

    vm.prank(solver);
    hub.settleOrder(pinned, matching, _defaultSolution(pinned), '');
    assertEq(_calleeBalance() - before, AMOUNT, 'the matching order settled');

    AHV2Order memory openOrder =
      _openAhv2Order(permit2, erc20s, _noHooks(), _noCalls(), 4, expiration);
    bytes memory forTheSolver = _signPermit2Order(
      _ahv2Order(permit2, solver, erc20s, _noNfts(), _noHooks(), _noCalls(), ANY, 4, expiration)
    );
    AHV2Solution memory solution = _defaultSolution(openOrder);

    vm.prank(solver);
    vm.expectRevert(PERMIT2_INVALID_SIGNER);
    hub.settleOrder(openOrder, forTheSolver, solution, '');
  }

  /**
   * AUTH-07 — a solver settles an order that has a witness and the sentinel approver, with its own
   * solution
   * @dev The witness specifies who may choose the solution, and not the solution.
   */
  function test_AUTH_07_permit2Witness() public {
    ERC20Allowance[] memory erc20s = _allowances(_tokenAllowance(AMOUNT));
    HookParams[] memory hooks = _hooks(_hook(hook));
    uint256 expiration = vm.getBlockTimestamp() + 1 hours;

    // the sentinel approver, so the owner signs any solution that the solver chooses
    AHV2Order memory order = _ahv2Order(
      permit2, ANY, erc20s, _noNfts(), hooks, _calls(_calleeCall(hex'01')), ANY, 30, expiration
    );
    bytes memory signature = _signPermit2Order(order);

    uint256 before = _calleeBalance();

    vm.prank(solver);
    bytes[] memory results = hub.settleOrder(order, signature, _defaultSolution(order), '');

    assertEq(_calleeBalance() - before, AMOUNT, 'erc20 transfer');
    assertEq(results.length, 1, 'one callee result');
    assertEq(hook.sequenceLength(), 2, 'the hook saw both calls');
  }

  /**
   * AUTH-07b — the solver cannot replace the approver that the owner signed with a different
   * approver
   * @dev `solutionApprover` is read twice. The hub asks the approver to approve the solution, and
   * the witness carries the approver.
   * @dev The second step presents a valid approval from an approver that the solver chose. The
   * refusal therefore comes from Permit2 and is about the witness, and not about the approval. The
   * first step is the control.
   */
  function test_AUTH_07b_solutionApproverIsBoundByTheWitness() public {
    ERC20Allowance[] memory erc20s = _allowances(_tokenAllowance(AMOUNT));
    CallParams[] memory calls = _calls(_calleeCall(hex'01'));
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    AHV2Order memory named =
      _ahv2Order(permit2, ANY, erc20s, _noNfts(), _noHooks(), calls, approver, 31, deadline);
    AHV2Solution memory solution = _solution(named, deadline);
    bytes memory approval = _signSolutionApproval(approverKey, named, solution);
    bytes memory matchingWitness = _signPermit2Order(named);

    uint256 before = _calleeBalance();

    vm.prank(solver);
    hub.settleOrder(named, matchingWitness, solution, approval);
    assertEq(_calleeBalance() - before, AMOUNT, 'the matching order settled');

    AHV2Order memory swapped =
      _ahv2Order(permit2, ANY, erc20s, _noNfts(), _noHooks(), calls, approver, 32, deadline);
    AHV2Solution memory solution2 = _solution(swapped, 1, deadline);
    bytes memory approval2 = _signSolutionApproval(approverKey, swapped, solution2);
    // the owner signed a witness that specifies no approver, so the approver in the order is not
    // the approver that the owner signed
    bytes memory openWitness = _signPermit2Order(
      _ahv2Order(permit2, ANY, erc20s, _noNfts(), _noHooks(), calls, ANY, 32, deadline)
    );

    vm.prank(solver);
    vm.expectRevert(PERMIT2_INVALID_SIGNER);
    hub.settleOrder(swapped, openWitness, solution2, approval2);
  }

  /**
   * ORD-03 — a caller other than the owner must be the named exclusive caller to submit a Permit2
   * settlement, and the sentinel admits anyone
   * @dev The witness covers `exclusiveCaller` as the order specifies it, and not as the caller
   * claims. Therefore only the comparison in the hub stands between a stranger and a settled order.
   * @dev The comparison runs before Permit2 pulls any asset, so the refusal in the middle step is
   * the error of the hub and reports the submitter. The last step shows that the middle refusal is
   * about the pin and not about the submitter.
   */
  function test_ORD_03_exclusiveCallerPinningAndTheOpenSentinel() public {
    ERC20Allowance[] memory erc20s = _allowances(_tokenAllowance(AMOUNT));
    AHV2Solution memory solution = _solution(
      _addresses(address(callee)),
      _amounts(AMOUNT),
      new address[](0),
      vm.getBlockTimestamp() + 1 hours
    );
    solution.callValues = new uint256[](1);
    solution.solverData = _solverData(1);
    uint256 expiration = vm.getBlockTimestamp() + 1 hours;

    AHV2Order memory pinned = _ahv2Order(
      permit2,
      solver,
      erc20s,
      _noNfts(),
      _noHooks(),
      _calls(_calleeCall(hex'01')),
      ANY,
      61,
      expiration
    );
    bytes memory pinnedSig = _signPermit2Order(pinned);

    uint256 before = _calleeBalance();
    vm.prank(solver);
    hub.settleOrder(pinned, pinnedSig, solution, '');
    assertEq(_calleeBalance() - before, AMOUNT, 'the named exclusive caller may submit');

    AHV2Order memory pinnedAgain = _ahv2Order(
      permit2,
      solver,
      erc20s,
      _noNfts(),
      _noHooks(),
      _calls(_calleeCall(hex'01')),
      ANY,
      62,
      expiration
    );
    bytes memory againSig = _signPermit2Order(pinnedAgain);

    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(IKSAllowanceHubV2.NotExclusiveCallerOrOwner.selector, relayer)
    );
    hub.settleOrder(pinnedAgain, againSig, solution, '');

    assertEq(
      _permit2NonceBitmap(owner, 62 >> 8) & (1 << 62),
      0,
      'the refused order burned no Permit2 nonce'
    );

    AHV2Order memory openOrder =
      _openAhv2Order(permit2, erc20s, _noHooks(), _calls(_calleeCall(hex'01')), 63, expiration);
    bytes memory openSig = _signPermit2Order(openOrder);

    before = _calleeBalance();
    vm.prank(relayer);
    hub.settleOrder(openOrder, openSig, solution, '');
    assertEq(
      _calleeBalance() - before, AMOUNT, 'the sentinel opened submission to the very same stranger'
    );
  }

  // -------------------------------------------------------------------------------------------
  // AUTH-06 / AUTH-08 / AUTH-13 / AUTH-18..21 / ORD-01 — the delegated authentication path
  // -------------------------------------------------------------------------------------------

  /// AUTH-06 — an owner that acts for themselves with no authenticator needs no authentication
  function test_AUTH_06_ownerCallerNeedsNoAuthentication() public {
    AHV2Order memory order = _openAhv2Order(
      _allowances(_tokenAllowance(AMOUNT)),
      _noHooks(),
      _noCalls(),
      0,
      vm.getBlockTimestamp() + 1 hours
    );
    AHV2Solution memory solution = _defaultSolution(order);
    uint256 before = _calleeBalance();

    vm.prank(owner);
    hub.settleOrder(order, '', solution, '');

    assertEq(_calleeBalance() - before, AMOUNT, 'no authenticator at all');
  }

  /// AUTH-06b — an owner's own call without an authenticator draws on the Permit2 allowance
  function test_AUTH_06b_ownerCallerViaPermit2Allowance() public {
    _grantPermit2Allowance(token18, 100 ether);

    uint256 before = _calleeBalance();
    uint160 allowanceBefore = _permit2Allowance(token18);

    AHV2Order memory order = _openAhv2Order(
      _allowances(_tokenAllowance(AMOUNT)),
      _noHooks(),
      _noCalls(),
      0,
      vm.getBlockTimestamp() + 1 hours
    );
    _withPermit2Transfers(order, order.erc20Allowances.length);

    vm.prank(owner);
    hub.settleOrder(order, '', _defaultSolution(order), '');

    assertEq(_calleeBalance() - before, AMOUNT);
    assertEq(allowanceBefore - _permit2Allowance(token18), AMOUNT, 'drawn on the Permit2 allowance');
  }

  /**
   * AUTH-08 — the hub refuses an authenticator that the owner never delegated, before the hub
   * calls it
   * @dev The hub makes no call of any kind to the authenticator.
   */
  function test_AUTH_08_undelegatedAuthenticatorRefused() public {
    AHV2Order memory order = _openAhv2Order(
      address(authenticator),
      _allowances(_tokenAllowance(AMOUNT)),
      _noHooks(),
      _noCalls(),
      0,
      vm.getBlockTimestamp() + 1 hours
    );
    AHV2Solution memory solution = _defaultSolution(order);
    bytes memory authData = _authData(signer, hex'00');

    vm.expectCall(
      address(authenticator), abi.encodeWithSelector(IAHV2Authenticator.authenticate.selector), 0
    );
    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(
        IAuthDelegator.AuthenticatorNotDelegated.selector, address(authenticator)
      )
    );
    hub.settleOrder(order, authData, solution, '');
  }

  /**
   * ORD-01 — the order flags select the asset source, and the same order shape settles either way
   * @dev The number of Permit2 transfers is part of the signed order, so what the owner signed
   * fixes the pull path.
   * @dev The two steps use the same order shape and the same amount. Each step asserts that the
   * source that it did not select stayed untouched.
   */
  function test_ORD_01_theAssetSourceIsSelectedByTheOrderFlags() public {
    _delegateSignerThroughHub(signer);
    _grantPermit2Allowance(token18, 100 ether);

    uint256 expiration = vm.getBlockTimestamp() + 1 hours;
    ERC20Allowance[] memory erc20s = _allowances(_tokenAllowance(AMOUNT));

    AHV2Order memory plainOrder =
      _openAhv2Order(address(authenticator), erc20s, _noHooks(), _noCalls(), 40, expiration);
    bytes memory plainAuth = _orderAuthData(plainOrder, signer, signerPk);

    uint256 before = _calleeBalance();
    uint160 allowanceBefore = _permit2Allowance(token18);

    vm.prank(relayer);
    hub.settleOrder(plainOrder, plainAuth, _defaultSolution(plainOrder), '');

    assertEq(_calleeBalance() - before, AMOUNT, 'plain allowance path');
    assertEq(_permit2Allowance(token18), allowanceBefore, 'and it left the Permit2 allowance alone');

    AHV2Order memory permit2Order = _withPermit2Transfers(
      _openAhv2Order(address(authenticator), erc20s, _noHooks(), _noCalls(), 41, expiration), 1
    );
    bytes memory permit2Auth = _orderAuthData(permit2Order, signer, signerPk);

    before = _calleeBalance();

    vm.prank(relayer);
    hub.settleOrder(permit2Order, permit2Auth, _defaultSolution(permit2Order), '');

    assertEq(_calleeBalance() - before, AMOUNT, 'permit2 allowance path');
    assertEq(allowanceBefore - _permit2Allowance(token18), AMOUNT, 'and that path did claim it');
  }

  /**
   * ORD-01b — the Permit2 signature path takes no source argument and draws on neither
   * allowance
   * @dev That path pulls with `permitWitnessTransferFrom`, a signature transfer, which uses
   * no allowance at all. The test shows this from both sides, because each side alone is weak.
   * @dev The test revokes the plain allowance of the owner to the hub, and the order still settles.
   * The test leaves the Permit2 allowance live and finite, so a draw on it is visible.
   * @dev The plain allowance in the setup is infinite, so an assertion that it did not change
   * proves nothing. The revocation gives the assertion its force.
   */
  function test_ORD_01b_thePermit2SignatureEntryPointConsultsNoAllowance() public {
    _grantPermit2Allowance(token18, 100 ether);

    // remove the one allowance that this path could draw on
    vm.prank(owner);
    IERC20(token18).approve(address(hub), 0);

    uint256 expiration = vm.getBlockTimestamp() + 1 hours;
    AHV2Order memory order = _openAhv2Order(
      permit2, _allowances(_tokenAllowance(AMOUNT)), _noHooks(), _noCalls(), 44, expiration
    );
    bytes memory witness = _signPermit2Order(order);

    uint160 permit2Before = _permit2Allowance(token18);
    uint256 before = _calleeBalance();

    vm.prank(relayer);
    hub.settleOrder(order, witness, _defaultSolution(order), '');

    assertEq(_calleeBalance() - before, AMOUNT, 'the signature transfer ran');
    assertEq(
      IERC20(token18).allowance(owner, address(hub)), 0, 'with no plain allowance to draw on'
    );
    assertEq(_permit2Allowance(token18), permit2Before, 'and the Permit2 allowance went untouched');
  }

  /**
   * AUTH-13 — the hub rejects authentication data that is too short to settle, on every check that
   * the data reaches
   * @dev A single word and a payload truncated by one word fail the ABI decoding of the
   * authenticator, and the call reverts with empty data.
   * @dev A well-formed payload with an empty signature fails verification with the error of the
   * authenticator. The hub returns that error unchanged.
   */
  function test_AUTH_13_malformedAuthenticationDataRejected() public {
    _delegateSignerThroughHub(signer);

    AHV2Order memory order = _openAhv2Order(
      address(authenticator),
      _allowances(_tokenAllowance(AMOUNT)),
      _noHooks(),
      _noCalls(),
      0,
      vm.getBlockTimestamp() + 1 hours
    );
    AHV2Solution memory solution = _defaultSolution(order);

    vm.prank(relayer);
    vm.expectRevert(bytes(''));
    hub.settleOrder(order, _encodeSigner(signer), solution, '');

    vm.prank(relayer);
    vm.expectRevert(SignerAuthenticatorMock.InvalidOrderSignature.selector);
    hub.settleOrder(order, _authData(signer, ''), solution, '');

    bytes memory whole = _orderAuthData(order, signer, signerPk);
    bytes memory truncated = new bytes(whole.length - 32);
    for (uint256 i = 0; i < truncated.length; i++) {
      truncated[i] = whole[i];
    }

    vm.prank(relayer);
    vm.expectRevert(bytes(''));
    hub.settleOrder(order, truncated, solution, '');
  }

  /**
   * AUTH-18 — the authenticator receives the order, its hash, the solution and the data,
   * unaltered
   * @dev The submitter sends the solution beside the order, and the owner has not signed it, so the
   * hub passes the struct that it received.
   * @dev The solution pays less than the allowance and the order has a call, so a hub that
   * substituted a default solution or a rebuilt solution would send different calldata.
   * @dev The test assembles the expected calldata from the interface, and the order hash from the
   * bound schema. The settlement assertion rules out a pass that proves nothing.
   */
  function test_AUTH_18_authenticatorReceivesTheOrderAndTheSolution() public {
    _delegateSignerThroughHub(signer);

    ERC20Allowance[] memory erc20s = _allowances(_tokenAllowance(AMOUNT));
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    AHV2Order memory order = _openAhv2Order(
      address(authenticator), erc20s, _noHooks(), _calls(_calleeCall(hex'01')), 37, deadline
    );
    bytes memory authData = _orderAuthData(order, signer, signerPk);

    uint160 paid = AMOUNT - 1 ether;
    AHV2Solution memory solution =
      _solution(_addresses(address(callee)), _amounts(paid), new address[](0), deadline - 1);
    solution.callValues = new uint256[](1);
    solution.solverData = _solverData(1);

    bytes memory expectedCall = abi.encodeCall(
      IAHV2Authenticator.authenticate, (order, SchemaHash.ahv2Order(order), solution, authData)
    );

    uint256 before = _calleeBalance();

    vm.expectCall(address(authenticator), expectedCall, 1);

    vm.prank(relayer);
    hub.settleOrder(order, authData, solution, '');

    assertEq(_calleeBalance() - before, paid, 'and the order settled by the solution');
  }

  /**
   * AUTH-19 — the hub authenticates an owner that submits an order with a delegated authenticator
   * @dev The hub calls `authenticate` once with the order, its hash, the solution and the data.
   */
  function test_AUTH_19_ownerWithDelegatedAuthenticatorIsAuthenticated() public {
    _delegateSignerThroughHub(signer);
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;
    AHV2Order memory order = _openAhv2Order(
      address(authenticator),
      _allowances(_tokenAllowance(AMOUNT)),
      _noHooks(),
      _noCalls(),
      38,
      deadline
    );
    AHV2Solution memory solution = _defaultSolution(order);
    bytes memory authData = _orderAuthData(order, signer, signerPk);
    uint256 before = _calleeBalance();

    vm.expectCall(
      address(authenticator),
      abi.encodeCall(
        IAHV2Authenticator.authenticate, (order, SchemaHash.ahv2Order(order), solution, authData)
      ),
      1
    );
    vm.prank(owner);
    hub.settleOrder(order, authData, solution, '');

    assertEq(_calleeBalance() - before, AMOUNT, 'the owner settled');
  }

  /// AUTH-20 — the hub refuses an owner when the delegated authenticator rejects the data
  function test_AUTH_20_ownerWithRejectedAuthenticationDataIsRefused() public {
    _delegateSignerThroughHub(signer);
    AHV2Order memory order = _openAhv2Order(
      address(authenticator),
      _allowances(_tokenAllowance(AMOUNT)),
      _noHooks(),
      _noCalls(),
      39,
      vm.getBlockTimestamp() + 1 hours
    );
    uint256 before = _calleeBalance();

    vm.prank(owner);
    vm.expectRevert(SignerAuthenticatorMock.InvalidOrderSignature.selector);
    hub.settleOrder(order, _authData(signer, hex'00'), _defaultSolution(order), '');

    assertEq(_calleeBalance(), before, 'nothing moved');
  }

  /**
   * AUTH-21 — the exclusive caller does not restrict an owner with a delegated authenticator
   * @dev The order names another exclusive caller.
   */
  function test_AUTH_21_ownerWithDelegatedAuthenticatorSkipsTheExclusiveCaller() public {
    _delegateSignerThroughHub(signer);
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;
    AHV2Order memory order = _ahv2Order(
      address(authenticator),
      solver,
      _allowances(_tokenAllowance(AMOUNT)),
      _noNfts(),
      _noHooks(),
      _noCalls(),
      ANY,
      40,
      deadline
    );
    bytes memory authData = _orderAuthData(order, signer, signerPk);
    uint256 before = _calleeBalance();

    vm.prank(owner);
    hub.settleOrder(order, authData, _defaultSolution(order), '');

    assertEq(_calleeBalance() - before, AMOUNT, 'the owner settled');
  }

  // -------------------------------------------------------------------------------------------
  // ORD-03b / ORD-04 — the parties the order names, on the delegated path
  // -------------------------------------------------------------------------------------------

  /**
   * ORD-04 — an order that the submitter repoints to another owner that approved the same signer
   * reverts
   * @dev More than one account may approve a signer, and the digest covers the owner, so a
   * submitter cannot point the signature at another account.
   * @dev The two steps use the same signature against the account that it specifies and against
   * another account that approved the same signer.
   */
  function test_ORD_04_delegatedEntryPointDrawsOnTheNamedOwner() public {
    _delegateSignerThroughHub(signer);
    address other = makeAddr('other owner');
    deal(token18, other, 100 ether);
    vm.prank(other);
    IERC20(token18).approve(address(hub), type(uint256).max);
    vm.prank(other);
    hub.updateDelegation(
      other,
      address(authenticator),
      true,
      _encodeSigner(signer),
      0,
      vm.getBlockTimestamp() + 1 days,
      ''
    );

    AHV2Order memory order = _openAhv2Order(
      address(authenticator),
      _allowances(_tokenAllowance(PARTY_AMOUNT)),
      _noHooks(),
      _noCalls(),
      75,
      vm.getBlockTimestamp() + 1 hours
    );
    bytes memory authData = _orderAuthData(order, signer, signerPk);

    // The test repoints the order first. The refusal rolls back the nonce that the authenticator
    // spends before the signature check, so the second step can spend the same nonce
    order.owner = other;
    vm.prank(relayer);
    vm.expectRevert(SignerAuthenticatorMock.InvalidOrderSignature.selector);
    hub.settleOrder(order, authData, _defaultSolution(order), '');

    order.owner = owner;
    uint256 before = _calleeBalance();
    uint256 otherBefore = IERC20(token18).balanceOf(other);
    vm.prank(relayer);
    hub.settleOrder(order, authData, _defaultSolution(order), '');
    assertEq(_calleeBalance() - before, PARTY_AMOUNT, 'the named account paid');
    assertEq(IERC20(token18).balanceOf(other), otherBefore, 'and the other one did not');
  }

  /// ORD-03b — the delegated path refuses a submitter that the order does not specify
  function test_ORD_03b_delegatedEntryPointHonoursTheExclusiveCaller() public {
    _delegateSignerThroughHub(signer);
    ERC20Allowance[] memory allowances = _allowances(_tokenAllowance(PARTY_AMOUNT));
    ERC721Approval[] memory noNfts = _noNfts();
    HookParams[] memory noHooks = _noHooks();
    CallParams[] memory calls = _calls(_calleeCall(hex'01'));
    uint256 expiration = vm.getBlockTimestamp() + 1 hours;

    AHV2Order memory pinned = _ahv2Order(
      address(authenticator), solver, allowances, noNfts, noHooks, calls, ANY, 80, expiration
    );
    uint256 before = _calleeBalance();
    vm.prank(solver);
    hub.settleOrder(pinned, _orderAuthData(pinned, signer, signerPk), _defaultSolution(pinned), '');
    assertEq(_calleeBalance() - before, PARTY_AMOUNT, 'the named solver may submit');

    AHV2Order memory again = _ahv2Order(
      address(authenticator), solver, allowances, noNfts, noHooks, calls, ANY, 81, expiration
    );
    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(IKSAllowanceHubV2.NotExclusiveCallerOrOwner.selector, relayer)
    );
    hub.settleOrder(again, _orderAuthData(again, signer, signerPk), _defaultSolution(again), '');

    // The hub reads the pin before the signature, so the hub refuses an unnamed submitter for that
    // reason even when the signature of the submitter could never pass
    AHV2Order memory third = _ahv2Order(
      address(authenticator), solver, allowances, noNfts, noHooks, calls, ANY, 82, expiration
    );
    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(IKSAllowanceHubV2.NotExclusiveCallerOrOwner.selector, relayer)
    );
    hub.settleOrder(third, _authData(signer, hex'00'), _defaultSolution(third), '');

    // The same stranger settles an order that specifies no exclusive caller, so the refusals were
    // about the pin
    AHV2Order memory open =
      _openAhv2Order(address(authenticator), allowances, noHooks, calls, 83, expiration);
    before = _calleeBalance();
    vm.prank(relayer);
    hub.settleOrder(open, _orderAuthData(open, signer, signerPk), _defaultSolution(open), '');
    assertEq(_calleeBalance() - before, PARTY_AMOUNT, 'the sentinel leaves it open to anyone');

    AHV2Order memory byOwner =
      _ahv2Order(solver, allowances, noNfts, noHooks, calls, ANY, 84, expiration);
    before = _calleeBalance();
    vm.prank(owner);
    hub.settleOrder(byOwner, '', _defaultSolution(byOwner), '');
    assertEq(
      _calleeBalance() - before, PARTY_AMOUNT, 'the owner may submit an order naming someone else'
    );
  }
}
