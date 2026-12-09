// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {SignerAuthenticatorBase} from 'test/base/SignerAuthenticatorBase.sol';

import {IAHV2Authenticator} from 'src/interfaces/base/IAHV2Authenticator.sol';
import {IAuthDelegator} from 'src/interfaces/base/IAuthDelegator.sol';
import {IUnorderedNonce} from 'src/interfaces/base/IUnorderedNonce.sol';

import {NativeSpendGuard} from 'src/base/NativeSpendGuard.sol';

import {AHV2Order} from 'src/types/AHV2Order.sol';
import {AHV2Solution} from 'src/types/AHV2Solution.sol';
import {CallParams} from 'src/types/CallParams.sol';
import {ERC20Allowance} from 'src/types/ERC20Allowance.sol';

import {IManagementSimple} from 'ks-common-sc/src/interfaces/IManagementSimple.sol';

import {IAccessControl} from 'openzeppelin-contracts/contracts/access/IAccessControl.sol';
import {Pausable} from 'openzeppelin-contracts/contracts/utils/Pausable.sol';

/**
 * @notice Authenticator that only records its calls, so a test can exercise `updateDelegation`
 * alone
 * @dev The stub has one counter for each entry point. One counter for both `initAuthentication`
 * and `updateAuthentication` cannot show which of the two a delegation reached. An assertion on
 * that counter holds in both cases and proves nothing.
 */
contract AHV2AuthenticatorStub is IAHV2Authenticator {
  bytes public lastInitData;
  uint256 public initCount;

  bytes public lastUpdateData;
  uint256 public updateCount;

  function initAuthentication(address, bytes calldata data) external {
    lastInitData = data;
    initCount++;
  }

  function updateAuthentication(address, bytes calldata data, uint256, uint256, bytes calldata)
    external
  {
    lastUpdateData = data;
    updateCount++;
  }

  function authenticate(AHV2Order calldata, bytes32, AHV2Solution calldata, bytes calldata)
    external {}
}

/**
 * @notice `GUARD-01..06`, `GATE-01..02` — pause, expiration and native spend.
 * @dev The test writes out the role identifiers and does not import them. If a production
 * constant changes, the expectation no longer agrees with the constant and the test fails.
 *
 * The native-spend boundary comes from {NativeSpendGuard}. The modifier compares
 * `balance + msg.value` with a `balanceBefore` that already contains `msg.value`. The modifier
 * reverts if and only if the call spent more than the value that the call received. To reach the
 * over-spend step, the hub must hold native value of its own before the call. If it does not,
 * nothing remains to over-spend.
 *
 * `settleOrder` has three modifiers. It also has an inline expiration check and an inline
 * delegation check. `GUARD-*` uses the path that the owner submits. `GATE-01` uses the Permit2
 * path. `GATE-02` uses the guards that neither of those paths reaches. `NEST-03` of
 * {NestingTest} observes `setSettlementContext`.
 */
contract GuardsTest is SignerAuthenticatorBase {
  uint160 internal constant AMOUNT = 1 ether;

  bytes32 internal constant GUARDIAN = keccak256('GUARDIAN_ROLE');
  bytes32 internal constant DEFAULT_ADMIN = bytes32(0);

  /// @dev The native balance that the hub holds before a call, so `msg.value + 1` is payable
  uint256 internal constant PREFUND = 1 ether;
  uint256 internal constant VALUE = 1 ether;

  // -----------------------------------------------------------------------------------------
  // GUARD — pause
  // -----------------------------------------------------------------------------------------

  /// GUARD-01 — pause and unpause set `paused()` and emit `Paused` and `Unpaused`
  function test_GUARD_01_pauseUnpauseRoundTrip() public {
    assertFalse(hub.paused(), 'starts live');

    vm.expectEmit(true, true, true, true, address(hub));
    emit Pausable.Paused(guardian);
    vm.prank(guardian);
    hub.pause();

    assertTrue(hub.paused(), 'paused');

    vm.expectEmit(true, true, true, true, address(hub));
    emit Pausable.Unpaused(admin);
    vm.prank(admin);
    hub.unpause();

    assertFalse(hub.paused(), 'live again');
  }

  /// GUARD-02 — a pause closes both settlement paths and new delegations, but not withdrawals
  function test_GUARD_02_pauseClosesOrdersAndNewDelegations() public {
    AHV2AuthenticatorStub mock = new AHV2AuthenticatorStub();
    AHV2AuthenticatorStub delegatedMock = new AHV2AuthenticatorStub();

    vm.prank(owner);
    hub.updateDelegation(owner, address(delegatedMock), true, '', 0, vm.getBlockTimestamp(), '');

    AHV2Order memory order = _openOrder(90, vm.getBlockTimestamp() + 1 hours);
    AHV2Order memory permitOrder = _permit2Order(90, vm.getBlockTimestamp() + 1 hours, _noCalls());
    bytes memory permitSig = _signPermit2Order(permitOrder);

    vm.prank(guardian);
    hub.pause();

    vm.prank(owner);
    vm.expectRevert(Pausable.EnforcedPause.selector);
    hub.settleOrder(order, '', _defaultSolution(order), '');

    vm.prank(relayer);
    vm.expectRevert(Pausable.EnforcedPause.selector);
    hub.settleOrder(permitOrder, permitSig, _defaultSolution(permitOrder), '');

    vm.prank(owner);
    vm.expectRevert(Pausable.EnforcedPause.selector);
    hub.updateDelegation(owner, address(mock), true, hex'1234', 0, vm.getBlockTimestamp(), '');

    assertFalse(hub.authDelegated(owner, address(mock)), 'no delegation was recorded');
    assertEq(mock.initCount(), 0, 'and the authenticator was not called');

    vm.expectEmit(true, true, true, true, address(hub));
    emit IAuthDelegator.UpdateDelegation(owner, address(delegatedMock), false);
    vm.prank(owner);
    hub.updateDelegation(owner, address(delegatedMock), false, '', 0, vm.getBlockTimestamp(), '');

    assertFalse(hub.authDelegated(owner, address(delegatedMock)), 'the withdrawal went through');
    assertTrue(hub.paused(), 'the hub is still paused');
  }

  /**
   * GUARD-02b — a relayer can submit the owner's signed withdrawal while the hub is paused
   * @dev The hub checks the signature while it is paused. A withdrawal with no signature from a
   * relayer reverts with `InvalidDelegationSignature`.
   * @dev The signed withdrawal spends its nonce, and a replay of the same signature reverts with
   * `NonceAlreadyUsed`.
   */
  function test_GUARD_02b_relayedWithdrawalWhilePaused() public {
    AHV2AuthenticatorStub delegatedMock = new AHV2AuthenticatorStub();
    uint256 nonce = 7;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    vm.prank(owner);
    hub.updateDelegation(owner, address(delegatedMock), true, '', 0, deadline, '');
    bytes memory sig =
      _signAuthDelegation(ownerKey, owner, address(delegatedMock), false, '', nonce, deadline);

    vm.prank(guardian);
    hub.pause();

    vm.prank(relayer);
    vm.expectRevert(IAuthDelegator.InvalidDelegationSignature.selector);
    hub.updateDelegation(owner, address(delegatedMock), false, '', nonce, deadline, '');

    assertTrue(hub.authDelegated(owner, address(delegatedMock)), 'an unsigned withdrawal fails');

    vm.expectEmit(true, true, true, true, address(hub));
    emit IAuthDelegator.UpdateDelegation(owner, address(delegatedMock), false);
    vm.prank(relayer);
    hub.updateDelegation(owner, address(delegatedMock), false, '', nonce, deadline, sig);

    assertFalse(hub.authDelegated(owner, address(delegatedMock)), 'the withdrawal went through');
    assertEq(hub.nonces(lNonceKey(owner), nonce >> 8), 1 << (nonce & 0xff), 'the nonce is spent');

    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(IUnorderedNonce.NonceAlreadyUsed.selector, lNonceKey(owner), nonce)
    );
    hub.updateDelegation(owner, address(delegatedMock), false, '', nonce, deadline, sig);

    assertTrue(hub.paused(), 'the hub is still paused');
  }

  /// GUARD-03 — pausing needs the guardian or the admin, unpausing needs the admin alone
  function test_GUARD_03_pauseRolesAreEnforced() public {
    bytes32[] memory needed = new bytes32[](2);
    needed[0] = GUARDIAN;
    needed[1] = DEFAULT_ADMIN;

    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(IManagementSimple.UnauthorizedAccount.selector, relayer, needed)
    );
    hub.pause();

    assertFalse(hub.paused(), 'a stranger changed nothing');

    vm.prank(guardian);
    hub.pause();
    assertTrue(hub.paused(), 'the guardian may pause');

    // The guardian can only pause. Only the admin can lift a pause.
    vm.prank(guardian);
    vm.expectRevert(
      abi.encodeWithSelector(
        IAccessControl.AccessControlUnauthorizedAccount.selector, guardian, DEFAULT_ADMIN
      )
    );
    hub.unpause();

    assertTrue(hub.paused(), 'and the pause survives the attempt');
  }

  // -----------------------------------------------------------------------------------------
  // GUARD — expiration
  // -----------------------------------------------------------------------------------------

  /// GUARD-04 — an order settles at its expiration time, but not one second later
  function test_GUARD_04_expirationBoundaryOnTheOrderEntryPoints() public {
    uint256 t = vm.getBlockTimestamp();

    _settleAtExpiration(t - 1, false);
    _settleAtExpiration(t, true);
    _settleAtExpiration(t + 1, true);

    // The Permit2 path passes the same expiration to the permit. The expiration check of the hub
    // must be the check that fires, because a stale order must not reach Permit2.
    AHV2Order memory stale = _permit2Order(91, t - 1, _noCalls());
    bytes memory staleSig = _signPermit2Order(stale);

    vm.prank(relayer);
    vm.expectRevert(_orderExpired(t - 1));
    hub.settleOrder(stale, staleSig, _defaultSolution(stale), '');
  }

  /// GUARD-05 — when both guards would fire, the pause wins, because it runs first
  function test_GUARD_05_pauseTakesPrecedenceOverTheExpiration() public {
    AHV2Order memory stale = _permit2Order(0, vm.getBlockTimestamp() - 1, _noCalls());
    AHV2Order memory ownerStale = _openOrder(0, vm.getBlockTimestamp() - 1);
    bytes memory staleSig = _signPermit2Order(stale);

    vm.prank(guardian);
    hub.pause();

    vm.prank(relayer);
    vm.expectRevert(Pausable.EnforcedPause.selector);
    hub.settleOrder(stale, staleSig, _defaultSolution(stale), '');

    vm.prank(owner);
    vm.expectRevert(Pausable.EnforcedPause.selector);
    hub.settleOrder(ownerStale, '', _defaultSolution(ownerStale), '');
  }

  /**
   * GUARD-05b — on `updateDelegation`, the pause check runs before the deadline check only for a
   * new delegation
   * @dev The hub does not check the pause for a withdrawal. While the hub is paused, an expired
   * withdrawal reverts with `DeadlinePassed`, and an expired delegation reverts with
   * `EnforcedPause`.
   */
  function test_GUARD_05b_pauseAndDeadlineOnUpdateDelegation() public {
    AHV2AuthenticatorStub delegatedMock = new AHV2AuthenticatorStub();
    uint256 deadline = vm.getBlockTimestamp() - 1;

    vm.prank(owner);
    hub.updateDelegation(owner, address(delegatedMock), true, '', 0, vm.getBlockTimestamp(), '');

    vm.prank(guardian);
    hub.pause();

    vm.prank(owner);
    vm.expectRevert(Pausable.EnforcedPause.selector);
    hub.updateDelegation(owner, address(delegatedMock), true, '', 0, deadline, '');

    vm.prank(owner);
    vm.expectRevert(_deadlinePassed(deadline));
    hub.updateDelegation(owner, address(delegatedMock), false, '', 0, deadline, '');

    assertTrue(hub.authDelegated(owner, address(delegatedMock)), 'the delegation is unchanged');
  }

  // -----------------------------------------------------------------------------------------
  // GUARD — native spend
  // -----------------------------------------------------------------------------------------

  /**
   * GUARD-06 — the calls may spend up to the value the order was sent with, and not one wei more
   * @dev Each step splits the spend across two calls, so the guard compares the sum of the calls
   */
  function test_GUARD_06_nativeSpendBoundary() public {
    _nativeSpendTransfer(VALUE - 1, true);
    _nativeSpendTransfer(VALUE, true);
    _nativeSpendTransfer(VALUE + 1, false);
  }

  // -----------------------------------------------------------------------------------------
  // GATE-01 — the three guards on the Permit2 path of `settleOrder`
  // -----------------------------------------------------------------------------------------

  /**
   * GATE-01 — the Permit2 path is pausable, expiration-checked and native-guarded
   * @dev Three guards, one step each. The control at the top makes the three refusals valid
   * evidence. An order of the same shape settles when no guard fires. Each step differs from a
   * settling order in only the one thing that its guard reads.
   */
  function test_GATE_01_permit2EntryPointCarriesTheThreeModifiers() public {
    uint256 expiration = vm.getBlockTimestamp() + 1 hours;

    // control
    uint256 before = _calleeBalance();
    AHV2Order memory control = _permit2Order(100, expiration, _calls(_calleeCall(hex'01')));

    vm.prank(solver);
    hub.settleOrder(control, _signPermit2Order(control), _defaultSolution(control), '');
    assertEq(_calleeBalance() - before, AMOUNT, 'the control settled');

    // whenNotPaused
    AHV2Order memory paused = _permit2Order(101, expiration, _calls(_calleeCall(hex'01')));
    bytes memory pausedSig = _signPermit2Order(paused);

    vm.prank(guardian);
    hub.pause();

    vm.prank(solver);
    vm.expectRevert(Pausable.EnforcedPause.selector);
    hub.settleOrder(paused, pausedSig, _defaultSolution(paused), '');

    vm.prank(admin);
    hub.unpause();

    // _checkExpiration
    AHV2Order memory stale =
      _permit2Order(102, vm.getBlockTimestamp() - 1, _calls(_calleeCall(hex'01')));
    bytes memory staleSig = _signPermit2Order(stale);

    vm.prank(solver);
    vm.expectRevert(_orderExpired(vm.getBlockTimestamp() - 1));
    hub.settleOrder(stale, staleSig, _defaultSolution(stale), '');

    // guardNativeSpend
    vm.deal(address(hub), PREFUND);
    vm.deal(solver, VALUE);

    AHV2Order memory overSpending = _permit2Order(104, expiration, _calls(_calleeCall(hex'01')));
    bytes memory overSpendingSig = _signPermit2Order(overSpending);
    AHV2Solution memory greedyRoute = _defaultSolution(overSpending);
    greedyRoute.callValues = _values(VALUE + 1);

    vm.prank(solver);
    vm.expectRevert(
      abi.encodeWithSelector(NativeSpendGuard.NativeOverspent.selector, VALUE + 1, VALUE)
    );
    hub.settleOrder{value: VALUE}(overSpending, overSpendingSig, greedyRoute, '');

    assertEq(address(hub).balance, PREFUND, "the hub's own native balance is intact");
  }

  /**
   * GATE-02 — an undelegated authenticator and overspent native are refused by `settleOrder`
   * @dev No other case watches these guards. One step covers the inline delegation check, and one
   * step covers `guardNativeSpend` on `settleOrder`. In each step, only the guard of the step can
   * produce the result.
   */
  function test_GATE_02_theUnwatchedGuards() public {
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    // delegation check
    AHV2Order memory undelegated = _openOrder(111, deadline);
    undelegated.authenticator = address(authenticator);

    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(
        IAuthDelegator.AuthenticatorNotDelegated.selector, address(authenticator)
      )
    );
    hub.settleOrder(undelegated, '', _defaultSolution(undelegated), '');

    // guardNativeSpend
    vm.deal(address(hub), PREFUND);
    vm.deal(owner, VALUE);

    AHV2Order memory overSpending = _openAhv2Order(
      new ERC20Allowance[](0), _noHooks(), _calls(_calleeCall(hex'01')), 112, deadline
    );
    AHV2Solution memory greedySolution = _defaultSolution(overSpending);
    greedySolution.callValues = _values(VALUE + 1);

    vm.prank(owner);
    vm.expectRevert(
      abi.encodeWithSelector(NativeSpendGuard.NativeOverspent.selector, VALUE + 1, VALUE)
    );
    hub.settleOrder{value: VALUE}(overSpending, '', greedySolution, '');

    assertEq(address(hub).balance, PREFUND, 'the hub kept its native balance');
  }

  /// @dev An order open to any submitter that draws `AMOUNT` of the token and calls nothing
  function _openOrder(uint256 nonce, uint256 expiration) internal view returns (AHV2Order memory) {
    return
      _openAhv2Order(
        _allowances(_tokenAllowance(AMOUNT)), _noHooks(), _noCalls(), nonce, expiration
      );
  }

  /// @dev As {_openOrder}, authorized through Permit2
  function _permit2Order(uint256 nonce, uint256 expiration, CallParams[] memory calls)
    internal
    view
    returns (AHV2Order memory order)
  {
    order = _openOrder(nonce, expiration);
    order.calls = calls;
    order.authenticator = permit2;
  }

  function _settleAtExpiration(uint256 expiration, bool shouldSettle) internal {
    uint256 calleeBefore = _calleeBalance();

    AHV2Order memory order = _openOrder(0, expiration);
    AHV2Solution memory solution = _defaultSolution(order);

    vm.prank(owner);
    if (!shouldSettle) {
      vm.expectRevert(_orderExpired(expiration));
    }
    hub.settleOrder(order, '', solution, '');

    assertEq(
      _calleeBalance() - calleeBefore,
      shouldSettle ? AMOUNT : 0,
      'the owner-submitted path moved assets only up to the expiration'
    );
  }

  function _nativeSpendTransfer(uint256 spend, bool shouldSettle) internal {
    vm.deal(address(hub), PREFUND);
    vm.deal(owner, VALUE);

    uint256 calleeBefore = address(callee).balance;

    AHV2Order memory order = _openAhv2Order(
      new ERC20Allowance[](0),
      _noHooks(),
      _calls(_calleeCall(hex'01'), _calleeCall(hex'02')),
      0,
      vm.getBlockTimestamp()
    );
    AHV2Solution memory solution = _defaultSolution(order);
    solution.callValues = _values(spend / 2, spend - spend / 2);

    vm.prank(owner);
    if (!shouldSettle) {
      vm.expectRevert(
        abi.encodeWithSelector(NativeSpendGuard.NativeOverspent.selector, spend, VALUE)
      );
    }
    hub.settleOrder{value: VALUE}(order, '', solution, '');

    if (shouldSettle) {
      assertEq(address(callee).balance - calleeBefore, spend, 'the callee was paid exactly');
      assertEq(
        address(hub).balance,
        PREFUND + VALUE - spend,
        'the hub kept its native balance plus the unspent value'
      );
    } else {
      assertEq(address(callee).balance, calleeBefore, 'nothing left the hub');
      assertEq(address(hub).balance, PREFUND, 'and its native balance is intact');
      assertEq(owner.balance, VALUE, 'the value went back to the sender');
    }
  }
}
