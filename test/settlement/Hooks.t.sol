// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {SchemaHash} from 'test/base/SchemaHash.sol';

import {HookMock} from 'test/mocks/HookMock.sol';
import {SignerAuthenticatorMock} from 'test/mocks/SignerAuthenticatorMock.sol';

import {SettlementBase} from 'test/settlement/base/SettlementBase.sol';

import {IAHV2Hook} from 'src/interfaces/base/IAHV2Hook.sol';

import {AHV2Order} from 'src/types/AHV2Order.sol';
import {AHV2Solution} from 'src/types/AHV2Solution.sol';
import {CallParams} from 'src/types/CallParams.sol';
import {ERC20Allowance} from 'src/types/ERC20Allowance.sol';
import {HookParams} from 'src/types/HookParams.sol';

/**
 * @title HooksTest
 * @notice `HOOK-01..10` — the hooks around the settlement
 * @dev The hooks run before and after the calls of the order on the delegated and Permit2 paths.
 */
contract HooksTest is SettlementBase {
  /// @dev The vendored Permit2 interface does not expose this selector, so the test writes it out
  bytes4 internal constant PERMIT2_INVALID_SIGNER = bytes4(keccak256('InvalidSigner()'));

  // -------------------------------------------------------------------------------------------
  // HOOK — the hooks around the settlement
  // -------------------------------------------------------------------------------------------

  /**
   * HOOK-01 — the hooks run around the whole order on the delegated path, and each hook
   * reads its own entry
   * @dev The spy reads the balance of the callee inside each hook. This read orders the hooks
   * against the transfer and the callee call. `beforeSettlement` must see the balance from before
   * the pull. `afterSettlement` must see the balance after both the pull and the callee call.
   * @dev Each hook reads the data of its own entry, receives the hash of the order, and returns a
   * result that reaches its own `afterSettlement`. The hooks hold no callee role.
   */
  function test_HOOK_01_hooksRunAroundTheSettlementOnTheDelegatedEntryPoint() public {
    hook.setBeforeResult(hex'aaaa');
    hook2.setBeforeResult(hex'bbbb');
    hook.observe(token18, address(callee));

    uint160 amount = 4 ether;
    uint256 payout = 1 ether;
    uint256 calleeBefore = _calleeBalance();

    // the callee pays part of the tokens away during the callee call, so the balance changes in
    // that call. Without this payout, the after hook reads the same value whether it runs before
    // or after the callee call, and the ordering assertion below proves nothing.
    callee.setPayout(token18, recipient, payout);

    AHV2Order memory order = _openAhv2Order(
      _allowances(_tokenAllowance(amount)),
      _hooks(_hook(hook, hex'11'), _hook(hook2, hex'22')),
      _calls(_calleeCall(hex'01')),
      0,
      vm.getBlockTimestamp()
    );

    vm.prank(owner);
    hub.settleOrder(order, '', _defaultSolution(order), '');

    assertEq(hook.sequenceLength(), 2, 'both hook calls ran');
    assertEq(hook.sequence(0), 'before');
    assertEq(hook.sequence(1), 'after');

    // the ordering follows from what each hook sees, and not only from the call order
    assertEq(hook.balanceAtBefore(), calleeBefore, 'beforeSettlement ran before the pull');
    assertEq(
      hook.balanceAtAfter(),
      calleeBefore + amount - payout,
      'afterSettlement ran after the callee call, not merely after the pull'
    );

    // the afterSettlement of each hook receives the result that its own beforeSettlement returns
    assertEq(hook.receivedBeforeResult(), hex'aaaa', 'hook 1 before result');
    assertEq(hook2.receivedBeforeResult(), hex'bbbb', 'hook 2 before result');

    // each hook reads its own entry, by the index that it receives
    assertEq(hook.beforeData(), hex'11', 'hook 1 read its own data before');
    assertEq(hook.afterData(), hex'11', 'hook 1 read its own data after');
    assertEq(hook2.beforeData(), hex'22', 'hook 2 read its own data before');
    assertEq(hook2.afterData(), hex'22', 'hook 2 read its own data after');
    assertEq(hook.lastBeforeIndex(), 0, 'hook 1 index');
    assertEq(hook2.lastBeforeIndex(), 1, 'hook 2 index');

    bytes32 orderHash = SchemaHash.ahv2Order(order);
    assertEq(hook.lastOrderHash(), orderHash, 'hook 1 received the order hash');
    assertEq(hook2.lastOrderHash(), orderHash, 'hook 2 received the order hash');

    assertFalse(hub.hasRole(CALLEE_ROLE, address(hook)), 'a hook holds no callee role');
    assertFalse(hub.hasRole(CALLEE_ROLE, address(hook2)), 'a hook holds no callee role');
    assertEq(callee.callCount(), 1);
  }

  /**
   * HOOK-02 — the hooks run around the order on the Permit2 path, and the after hook runs
   * after the calls
   * @dev The ERC20s move inside Permit2, and not through the own transfer of the hub. The hub calls
   * `beforeSettlement` before that permit. The test shows both facts with what the hook sees, and
   * not with the call order.
   * @dev Each of the two calls pays the same amount away. The balance that the after hook reads
   * therefore tells whether the hook ran after both calls or after the first call only. A hook that
   * ran between the calls would read one payout higher.
   */
  function test_HOOK_02_hooksRunAroundThePermit2EntryPoint() public {
    hook.observe(token18, address(callee));

    uint160 amount = 4 ether;
    uint256 payout = 1 ether;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;
    uint256 calleeBefore = _calleeBalance();

    callee.setPayout(token18, recipient, payout);

    AHV2Order memory order = _ahv2Order(
      permit2,
      ANY,
      _allowances(_tokenAllowance(amount)),
      _noNfts(),
      _hooks(_hook(hook)),
      _calls(_calleeCall(hex'99'), _calleeCall(hex'01')),
      ANY,
      80,
      deadline
    );
    bytes memory signature = _signPermit2Order(order);

    vm.prank(solver);
    hub.settleOrder(order, signature, _defaultSolution(order), '');

    assertEq(hook.sequenceLength(), 2, 'both hook calls ran');
    assertEq(
      hook.balanceAtBefore(), calleeBefore, 'beforeSettlement ran before Permit2 moved anything'
    );
    assertEq(
      hook.balanceAtAfter(),
      calleeBefore + amount - 2 * payout,
      'afterSettlement ran after both calls'
    );
    assertEq(hook.beforeData(), hex'11', 'the hook read its own entry before');
    assertEq(hook.afterData(), hex'11', 'the hook read its own entry after');
    assertEq(hook.lastOrderHash(), SchemaHash.ahv2Order(order), 'the hook received the order hash');
    assertEq(callee.callCount(), 2, 'both calls ran');
  }

  /**
   * HOOK-03 — a hook that reverts makes the whole order revert
   * @dev A before hook that reverts moves no asset. An after hook that reverts also reverts the
   * callee calls, the transfer before them, and the before call.
   * @dev The last step is the control. When both hooks accept, the same order settles.
   */
  function test_HOOK_03_aRevertingHookRevertsTheOrder() public {
    AHV2Order memory order = _openAhv2Order(
      _allowances(_tokenAllowance(AMOUNT)),
      _hooks(_hook(hook)),
      _calls(_calleeCall(hex'01')),
      0,
      vm.getBlockTimestamp()
    );
    AHV2Solution memory solution = _defaultSolution(order);
    uint256 before = _calleeBalance();

    hook.setReverts(true, false);
    vm.prank(owner);
    vm.expectRevert(bytes('before'));
    hub.settleOrder(order, '', solution, '');

    assertEq(_calleeBalance(), before, 'the refused order moved nothing');
    assertEq(callee.callCount(), 0, 'and ran no callee call');

    hook.setReverts(false, true);
    vm.prank(owner);
    vm.expectRevert(bytes('after'));
    hub.settleOrder(order, '', solution, '');

    assertEq(_calleeBalance(), before, 'the transfer rolled back');
    assertEq(callee.callCount(), 0, 'callee call rolled back');
    assertEq(hook.beforeCount(), 0, 'and so did the before call');

    hook.setReverts(false, false);
    vm.prank(owner);
    hub.settleOrder(order, '', solution, '');

    assertEq(_calleeBalance() - before, AMOUNT, 'the same order settles once the hook accepts');
    assertEq(callee.callCount(), 1);
  }

  /// HOOK-04 — an order with no hooks settles and runs its callee call
  function test_HOOK_04_noHooks() public {
    AHV2Order memory order = _openAhv2Order(
      new ERC20Allowance[](0), _noHooks(), _calls(_calleeCall(hex'01')), 0, vm.getBlockTimestamp()
    );

    vm.prank(owner);
    hub.settleOrder(order, '', _defaultSolution(order), '');

    assertEq(callee.callCount(), 1);
  }

  /**
   * HOOK-05 — the flags of the order select which of the two calls each hook receives
   * @dev The order has four hooks: before only, after only, both and neither.
   * @dev The hook that the flags select for `afterSettlement` alone receives an empty result,
   * although the mock returns a before result. The hook that the flags select for both calls
   * receives the result that its own before call returned.
   */
  function test_HOOK_05_flagsSelectTheCalls() public {
    HookMock beforeOnly = new HookMock();
    HookMock afterOnly = new HookMock();
    HookMock both = new HookMock();
    HookMock neither = new HookMock();
    beforeOnly.setBeforeResult(hex'ff');
    afterOnly.setBeforeResult(hex'ff');
    both.setBeforeResult(hex'ff');
    neither.setBeforeResult(hex'ff');

    HookParams[] memory hooks = new HookParams[](4);
    hooks[0] = _hook(beforeOnly);
    hooks[1] = _hook(afterOnly);
    hooks[2] = _hook(both);
    hooks[3] = _hook(neither);

    uint256 flags = _hookFlags(0, true, false) | _hookFlags(1, false, true)
      | _hookFlags(2, true, true) | _hookFlags(3, false, false);
    _settleWithHooks(hooks, flags);

    assertEq(beforeOnly.beforeCount(), 1, 'bit 0 selects the before call');
    assertEq(beforeOnly.afterCount(), 0, 'and not the after call');

    assertEq(afterOnly.beforeCount(), 0, 'bit 1 does not select the before call');
    assertEq(afterOnly.afterCount(), 1, 'and bit 65 selects the after call');
    assertEq(afterOnly.receivedBeforeResult(), '', 'which receives an empty before result');

    assertEq(both.beforeCount(), 1, 'bits 2 and 66 select the before call');
    assertEq(both.afterCount(), 1, 'and the after call');
    assertEq(both.receivedBeforeResult(), hex'ff', 'which receives the before result');

    assertEq(neither.beforeCount(), 0, 'bits 3 and 67 select no call');
    assertEq(neither.afterCount(), 0, 'of either kind');
  }

  /**
   * HOOK-06 — only bits 0 and 64 of the flags select the calls of the one hook
   * @dev The test clears the high byte, so the order requests no Permit2 transfer.
   * @dev The call counts equal bit 0 and bit 64 of the drawn flags. The after call receives the
   * before result exactly when the before call ran.
   */
  function testFuzz_HOOK_06_flagsSelectTheCalls(uint256 flags) public {
    flags &= type(uint248).max;
    HookMock spy = new HookMock();
    spy.setBeforeResult(hex'ff');

    HookParams[] memory hooks = _hooks(_hook(spy));
    _settleWithHooks(hooks, flags);

    bool runsBefore = flags & 1 == 1;
    bool runsAfter = (flags >> 64) & 1 == 1;

    assertEq(spy.beforeCount(), runsBefore ? 1 : 0, 'bit 0 selects the before call');
    assertEq(spy.afterCount(), runsAfter ? 1 : 0, 'bit 64 selects the after call');
    if (runsAfter) {
      assertEq(
        spy.receivedBeforeResult(),
        runsBefore ? bytes(hex'ff') : bytes(''),
        'the before result reaches the after call only when the before call ran'
      );
    }
  }

  /**
   * HOOK-07 — a hook receives the order, its hash, the solver, the solution and its index
   * @dev The order has two hooks, so the indices are 0 and 1. The test assembles the expected
   * calldata from the hook interface, and the order hash from the bound schema.
   * @dev The after call of each hook carries the result that its own before call returned.
   */
  function test_HOOK_07_hooksReceiveTheOrderTheSolutionAndTheirIndex() public {
    hook.setBeforeResult(hex'a0');
    hook2.setBeforeResult(hex'a1');

    AHV2Order memory order = _openAhv2Order(
      new ERC20Allowance[](0),
      _hooks(_hook(hook, hex'11'), _hook(hook2, hex'22')),
      _calls(_calleeCall(hex'01')),
      0,
      vm.getBlockTimestamp()
    );
    AHV2Solution memory solution = _defaultSolution(order);
    bytes32 orderHash = SchemaHash.ahv2Order(order);

    vm.expectCall(
      address(hook),
      abi.encodeCall(IAHV2Hook.beforeSettlement, (order, orderHash, owner, solution, 0)),
      1
    );
    vm.expectCall(
      address(hook2),
      abi.encodeCall(IAHV2Hook.beforeSettlement, (order, orderHash, owner, solution, 1)),
      1
    );
    vm.expectCall(
      address(hook),
      abi.encodeCall(IAHV2Hook.afterSettlement, (order, orderHash, owner, solution, 0, hex'a0')),
      1
    );
    vm.expectCall(
      address(hook2),
      abi.encodeCall(IAHV2Hook.afterSettlement, (order, orderHash, owner, solution, 1, hex'a1')),
      1
    );

    vm.prank(owner);
    hub.settleOrder(order, '', solution, '');

    assertEq(hook.sequenceLength(), 2, 'both calls reached the first hook');
    assertEq(hook2.sequenceLength(), 2, 'and the second');
  }

  /**
   * HOOK-08 — the hooks run while `orderOwner` returns the owner and `orderSolver` returns the
   * submitter, and the hooks receive the submitter as `solver`
   * @dev A relayer submits, so the owner is not the caller of the hub. The order names `approver`
   * as its `solutionApprover`, and the solution carries the approval.
   */
  function test_HOOK_08_hooksSeeTheOrderOwnerAndTheSolver() public {
    AHV2Order memory order = _openAhv2Order(
      address(authenticator),
      new ERC20Allowance[](0),
      _hooks(_hook(hook)),
      _noCalls(),
      0,
      vm.getBlockTimestamp() + 1 hours
    );
    order.solutionApprover = approver;
    bytes memory auth = _authOf(order);
    AHV2Solution memory solution = _defaultSolution(order);
    bytes memory approval = _signSolutionApproval(approverKey, order, solution);

    vm.prank(relayer);
    hub.settleOrder(order, auth, solution, approval);

    assertEq(hook.seenOrderOwnerBefore(), owner, 'the before call saw the owner');
    assertEq(hook.seenOrderOwnerAfter(), owner, 'and so did the after call');
    assertEq(hook.seenOrderSolverBefore(), relayer, 'the before call saw the relayer as solver');
    assertEq(hook.seenOrderSolverAfter(), relayer, 'and so did the after call');
    assertEq(hook.seenSolutionApproverBefore(), approver, 'the before call saw the approver');
    assertEq(hook.seenSolutionApproverAfter(), approver, 'and so did the after call');
    assertTrue(hook.contextMatchesBefore(), 'the bundled values of the before call match');
    assertTrue(hook.contextMatchesAfter(), 'the bundled values of the after call match');
  }

  /**
   * HOOK-09 — both signatures cover the hooks
   * @dev On the Permit2 path, a change of the flags of the order after signing gives the
   * refusal of Permit2. On the delegated path, a change of the data of an entry after
   * signing gives the refusal of the authenticator.
   * @dev Each step has a control before it. In the control, the order as signed settles.
   */
  function test_HOOK_09_signaturesBindTheHooks() public {
    _delegateSignerThroughHub(signer);

    ERC20Allowance[] memory erc20s = _allowances(_tokenAllowance(AMOUNT));
    uint256 expiration = vm.getBlockTimestamp() + 1 hours;

    // Permit2 path, flags
    AHV2Order memory signedPermit =
      _openAhv2Order(permit2, erc20s, _hooks(_hook(hook)), _noCalls(), 100, expiration);

    vm.prank(solver);
    hub.settleOrder(
      signedPermit, _signPermit2Order(signedPermit), _defaultSolution(signedPermit), ''
    );
    assertEq(hook.sequenceLength(), 2, 'the order as signed settled');

    AHV2Order memory signedFlags =
      _openAhv2Order(permit2, erc20s, _hooks(_hook(hook)), _noCalls(), 101, expiration);
    bytes memory signature = _signPermit2Order(signedFlags);
    AHV2Order memory changedFlags =
      _openAhv2Order(permit2, erc20s, _hooks(_hook(hook)), _noCalls(), 101, expiration);
    changedFlags.flags = _hookFlags(0, false, true);
    AHV2Solution memory changedFlagsRoute = _defaultSolution(changedFlags);

    vm.prank(solver);
    vm.expectRevert(PERMIT2_INVALID_SIGNER);
    hub.settleOrder(changedFlags, signature, changedFlagsRoute, '');

    // delegated path, data
    AHV2Order memory signedAuthenticated = _openAhv2Order(
      address(authenticator), erc20s, _hooks(_hook(hook, hex'11')), _noCalls(), 102, expiration
    );
    bytes memory controlAuth = _orderAuthData(signedAuthenticated, signer, signerPk);

    vm.prank(relayer);
    hub.settleOrder(signedAuthenticated, controlAuth, _defaultSolution(signedAuthenticated), '');
    assertEq(hook.sequenceLength(), 4, 'the authenticated order as signed settled');

    AHV2Order memory signedData = _openAhv2Order(
      address(authenticator), erc20s, _hooks(_hook(hook, hex'11')), _noCalls(), 103, expiration
    );
    bytes memory dataAuth = _orderAuthData(signedData, signer, signerPk);
    AHV2Order memory changedData = _openAhv2Order(
      address(authenticator), erc20s, _hooks(_hook(hook, hex'22')), _noCalls(), 103, expiration
    );
    AHV2Solution memory changedDataRoute = _defaultSolution(changedData);

    vm.prank(relayer);
    vm.expectRevert(SignerAuthenticatorMock.InvalidOrderSignature.selector);
    hub.settleOrder(changedData, dataAuth, changedDataRoute, '');
  }

  /**
   * HOOK-10 — the after hook observes the effects of the calls
   * @dev The call goes to the callee that holds the tokens, and the callee pays part of them away.
   * The balance that the after hook reads includes that payout, so `afterSettlement` ran after the
   * call.
   * @dev The sequence of the hook shows the before call first and the after call last.
   */
  function test_HOOK_10_theAfterHookSeesTheCalls() public {
    hook.observe(token18, address(callee));

    uint160 amount = 4 ether;
    uint256 payout = 1 ether;
    uint256 calleeBefore = _calleeBalance();

    callee.setPayout(token18, recipient, payout);

    AHV2Order memory order = _openAhv2Order(
      _allowances(_tokenAllowance(amount)),
      _hooks(_hook(hook)),
      _calls(_calleeCall(hex'99')),
      0,
      vm.getBlockTimestamp()
    );

    vm.prank(owner);
    hub.settleOrder(order, '', _defaultSolution(order), '');

    assertEq(callee.callCount(), 1, 'the call ran');
    assertEq(hook.balanceAtBefore(), calleeBefore, 'the before call saw no transfer');
    assertEq(
      hook.balanceAtAfter(),
      calleeBefore + amount - payout,
      'the after call saw the payout of the call'
    );
    assertEq(hook.sequenceLength(), 2, 'both hook calls ran');
    assertEq(hook.sequence(0), 'before');
    assertEq(hook.sequence(1), 'after');
  }

  // -------------------------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------------------------

  /// @dev Settles an order that the owner submits, with `hooks` and nothing else
  function _settleWithHooks(HookParams[] memory hooks) private {
    _settleWithHooks(hooks, _allHookFlags(hooks.length));
  }

  /// @dev As above, with `flags` as the flags of the order
  function _settleWithHooks(HookParams[] memory hooks, uint256 flags) private {
    AHV2Order memory order =
      _openAhv2Order(new ERC20Allowance[](0), hooks, _noCalls(), 0, vm.getBlockTimestamp());
    order.flags = flags;

    vm.prank(owner);
    hub.settleOrder(order, '', _defaultSolution(order), '');
  }
}
