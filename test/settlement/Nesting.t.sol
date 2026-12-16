// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Vm} from 'forge-std/Vm.sol';

import {SchemaHash} from 'test/base/SchemaHash.sol';

import {CalleeMock, ReentrantCalleeMock} from 'test/mocks/CalleeMocks.sol';
import {ReentrantReceiverMock} from 'test/mocks/TokenMocks.sol';

import {SettlementBase} from 'test/settlement/base/SettlementBase.sol';

import {IKSAllowanceHubV2} from 'src/interfaces/IKSAllowanceHubV2.sol';
import {IUnorderedNonce} from 'src/interfaces/base/IUnorderedNonce.sol';

import {NativeSpendGuard} from 'src/base/NativeSpendGuard.sol';

import {AHV2Order} from 'src/types/AHV2Order.sol';
import {AHV2Solution} from 'src/types/AHV2Solution.sol';
import {CallParams} from 'src/types/CallParams.sol';
import {ERC20Allowance} from 'src/types/ERC20Allowance.sol';
import {ERC20Transfer} from 'src/types/ERC20Transfer.sol';
import {ERC721Transfer} from 'src/types/ERC721Transfer.sol';
import {NativeTransfer} from 'src/types/NativeTransfer.sol';

/**
 * @title NestingTest
 * @notice `NEST-01..05` — an order that settles inside another order
 * @dev The transient message sender identifies the owner of the order to a callee. An order may
 * settle inside a call of another order.
 * @dev The test writes the role constant out and does not import it. A role that the test reads
 * from the hub would match a wrong role.
 */
contract NestingTest is SettlementBase {
  /// @dev Native balance that the hub holds before a call, so that a nested order has native value
  /// to overspend
  uint256 internal constant PREFUND = 1 ether;

  uint256 internal constant VALUE = 1 ether;

  /// @dev Inputs of {testFuzz_NEST_01_nestedOrdersRestoreEachOwner}
  struct NestingParams {
    uint256 depth;
    bool topViaPermit2;
  }

  /// @dev Inputs of {testFuzz_NEST_03_anOrderSettlesInsideAnotherOnEveryEntryPoint}
  struct NestedEntryParams {
    bool outerViaPermit2;
    bool nestedViaPermit2;
    bool wrapped;
  }

  // -----------------------------------------------------------------------------------------
  // NEST — the transient order owner identifies the owner to a callee, and an order may settle
  // inside another
  // -----------------------------------------------------------------------------------------

  /**
   * NEST-01 — orders that nest inside calls settle, and each level sees its owner
   * @dev Level 0 is the order of `owner`. `owner` submits it on the delegated path, and
   * `relayer` submits it on the Permit2 path.
   * @dev Each level `k` except the innermost calls `evils[k]`, which settles level `k + 1` as an
   * order that `evils[k]` owns. The innermost level calls `callee`.
   * @dev Each `evils[k]` reads {orderOwner} before and after its nested order. Level 0 calls
   * `callee2` last, so the next read detects a level that did not restore the order owner of the
   * level above it.
   * @dev A level with an even index names `approver` as its `solutionApprover` and carries a valid
   * approval. A level with an odd index names no approver. Therefore each level differs from the
   * level above it, and a level that did not restore the approver of the level above it shows.
   */
  function testFuzz_NEST_01_nestedOrdersRestoreEachOwner(NestingParams memory p) public {
    uint256 depth = bound(p.depth, 1, 6);

    ReentrantCalleeMock[] memory evils = new ReentrantCalleeMock[](depth);
    for (uint256 i = 0; i < depth; i++) {
      evils[i] = _newReentrantCallee();
    }

    (AHV2Order memory top, bytes32[] memory hashes) = _buildChain(evils, p.topViaPermit2);

    address topSubmitter = p.topViaPermit2 ? relayer : owner;

    AHV2Solution memory topSolution = _defaultSolution(top);
    bytes memory signature = p.topViaPermit2 ? _signPermit2Order(top) : bytes('');
    bytes memory topApproval = _signSolutionApproval(approverKey, top, topSolution);

    vm.recordLogs();

    vm.prank(topSubmitter);
    if (p.topViaPermit2) {
      hub.settleOrder(top, signature, topSolution, topApproval);
    } else {
      hub.settleOrder(top, '', topSolution, topApproval);
    }

    for (uint256 k = 0; k < depth; k++) {
      address levelOwner = k == 0 ? owner : address(evils[k - 1]);
      assertEq(evils[k].seenBefore(), levelOwner, 'a callee sees its level owner on entry');
      assertEq(evils[k].seenAfter(), levelOwner, 'and again once the nested order returned');
      address levelSolver = k == 0 ? topSubmitter : address(evils[k - 1]);
      assertEq(evils[k].seenOrderSolverBefore(), levelSolver, 'and its submitter on entry');
      assertEq(
        evils[k].seenOrderSolverAfter(), levelSolver, 'and its submitter once the nested returned'
      );
      assertEq(
        evils[k].seenSolutionApproverBefore(), _levelApprover(k), 'and its approver on entry'
      );
      assertEq(
        evils[k].seenSolutionApproverAfter(),
        _levelApprover(k),
        'and its approver once the nested returned'
      );
      assertEq(evils[k].ctxOrderOwnerBefore(), levelOwner, 'the bundled owner on entry');
      assertEq(evils[k].ctxOrderSolverBefore(), levelSolver, 'the bundled solver on entry');
      assertEq(
        evils[k].ctxSolutionApproverBefore(), _levelApprover(k), 'the bundled approver on entry'
      );
      assertEq(evils[k].ctxOrderOwnerAfter(), levelOwner, 'the bundled owner once restored');
      assertEq(evils[k].ctxOrderSolverAfter(), levelSolver, 'the bundled solver once restored');
      assertEq(
        evils[k].ctxSolutionApproverAfter(), _levelApprover(k), 'the bundled approver once restored'
      );
    }

    assertEq(callee.callCount(), 1, 'the innermost callee ran once');
    assertEq(callee.seenOrderOwner(), address(evils[depth - 1]), 'the innermost owner');
    assertEq(callee.seenOrderSolver(), address(evils[depth - 1]), 'the innermost submitter');
    assertEq(callee.seenSolutionApprover(), _levelApprover(depth), 'the innermost approver');
    _assertCalleeContext(callee);
    assertEq(callee2.callCount(), 1, 'the trailing call of level 0 ran once');
    assertEq(callee2.seenOrderOwner(), owner, 'level 0 owner was restored after the whole chain');
    assertEq(callee2.seenOrderSolver(), topSubmitter, 'and its submitter');
    assertEq(callee2.seenSolutionApprover(), approver, 'and its approver');
    _assertCalleeContext(callee2);

    Vm.Log[] memory logs = _settleOrderLogs();
    assertEq(logs.length, depth + 1, 'one SettleOrder per level');
    _assertEmptySettlement(logs[0], topSubmitter, owner, hashes[0]);
    for (uint256 k = 1; k <= depth; k++) {
      address levelOwner = address(evils[k - 1]);
      _assertEmptySettlement(logs[k], levelOwner, levelOwner, hashes[k]);
    }

    assertEq(hub.orderOwner(), address(0), 'nothing is recorded after the call');
    assertEq(hub.orderSolver(), address(0), 'and no solver');
    assertEq(hub.solutionApprover(), address(0), 'and no solution approver');
    _assertNoContext();
  }

  /**
   * NEST-02 — the ERC721 receiver hook of an order may settle an order
   * @dev The NFT target of the outer order is a receiver. The hook of the receiver settles an order
   * that the receiver owns, and that order calls `callee` once.
   * @dev The hub emits `SettleOrder` for an order before it moves any asset of that order, so the
   * log of the outer order comes before the log of the order that the hook settles.
   * @dev The outer order names `approver` as its `solutionApprover` and the nested order names no
   * approver, so the callee of the nested order sees the zero address.
   */
  function test_NEST_02_receiverHookSettlesAnOrderInsideAnOrder() public {
    ReentrantReceiverMock receiver = new ReentrantReceiverMock(address(hub));
    AHV2Order memory nested = _ownedOrder(address(receiver));
    receiver.setReentry(_settleCall(nested, _calls(_calleeCall(hex'01'))));

    AHV2Order memory order = _ahv2Order(
      ANY,
      new ERC20Allowance[](0),
      _approvals(_nftApproval()),
      _noHooks(),
      _noCalls(),
      approver,
      0,
      vm.getBlockTimestamp() + 1 hours
    );
    AHV2Solution memory solution = _solution(
      new address[](0),
      new uint160[](0),
      _addresses(address(receiver)),
      vm.getBlockTimestamp() + 1 hours
    );
    bytes memory approval = _signSolutionApproval(approverKey, order, solution);

    vm.recordLogs();

    vm.prank(owner);
    hub.settleOrder(order, '', solution, approval);

    assertEq(nft.ownerOf(NFT_ID), address(receiver), 'the NFT moved to the receiver');
    assertEq(callee.callCount(), 1, 'the callee call of the nested order ran');
    assertEq(callee.seenOrderOwner(), address(receiver), 'under the nested owner');
    assertEq(callee.seenOrderSolver(), address(receiver), 'submitted by the nested owner');
    assertEq(callee.seenSolutionApprover(), address(0), 'with the approver of the nested order');
    _assertCalleeContext(callee);

    // The outer order emits its event before it moves the NFT, and the hook runs during the move
    Vm.Log[] memory logs = _settleOrderLogs();
    assertEq(logs.length, 2, 'one SettleOrder per order');
    assertEq(logs[0].topics.length, 4, 'caller, owner and the order hash are indexed');
    assertEq(_topicAddress(logs[0].topics[1]), owner, 'the outer order caller');
    assertEq(_topicAddress(logs[0].topics[2]), owner, 'the outer order owner');
    assertEq(logs[0].topics[3], SchemaHash.ahv2Order(order), 'the outer order hash');
    _assertEmptySettlement(
      logs[1], address(receiver), address(receiver), SchemaHash.ahv2Order(nested)
    );

    assertEq(hub.orderOwner(), address(0), 'nothing is recorded after the call');
    assertEq(hub.orderSolver(), address(0), 'and no solver');
    assertEq(hub.solutionApprover(), address(0), 'and no solution approver');
    _assertNoContext();
  }

  /**
   * NEST-03 — an order settles inside another on the delegated and Permit2 paths, as outer and as
   * nested order
   * @dev The single call of the outer order is `evil`, which settles the nested order. On the
   * delegated path, `evilOuter` owns and submits the outer order. On the Permit2 path, `owner` owns
   * the outer order, signs it open to any submitter, and `evilOuter` submits it.
   * @dev With `wrapped`, an order of `owner` calls `evilOuter`, and `evilOuter` submits the outer
   * order from inside that call.
   * @dev The nested order calls `callee` once, and `evil` submits it. On the delegated path,
   * `evil` owns it. On the Permit2 path, `nestedOwner` owns it and its own signer signs it.
   * @dev The outer order names `approver` as its `solutionApprover` and carries a valid approval.
   * The nested order and the wrapping order name no approver.
   * @dev No order moves a token, so Permit2 verifies the signature and spends the nonce of an empty
   * batch. The owner of the outer order and the owner of the nested order differ in every
   * combination.
   * @param p The path of the outer order, the path of the nested order, and whether the outer order
   * is wrapped
   */
  function testFuzz_NEST_03_anOrderSettlesInsideAnotherOnEveryEntryPoint(NestedEntryParams memory p)
    public
  {
    ReentrantCalleeMock evil = _newReentrantCallee();
    ReentrantCalleeMock evilOuter = _newReentrantCallee();
    (address nestedOwner, uint256 nestedOwnerKey) = makeAddrAndKey('nestedOwner');

    address outerOwner = p.outerViaPermit2 ? owner : address(evilOuter);
    address nestedOrderOwner = p.nestedViaPermit2 ? nestedOwner : address(evil);
    assertNotEq(outerOwner, nestedOrderOwner, 'the two owners differ');

    (bytes memory nestedCall, bytes32 nestedHash) = _orderCall(
      p.nestedViaPermit2, nestedOrderOwner, nestedOwnerKey, 2, _calls(_calleeCall(hex'01')), false
    );
    evil.setReentry(nestedCall);

    (bytes memory outerCall, bytes32 outerHash) =
      _orderCall(p.outerViaPermit2, outerOwner, ownerKey, 1, _calls(_callTo(address(evil))), true);

    address submitter = address(evilOuter);
    bytes memory submitted = outerCall;
    bytes32 topHash;
    if (p.wrapped) {
      AHV2Order memory top = _ownedOrder(owner);
      evilOuter.setReentry(outerCall);
      submitter = owner;
      submitted = _settleCall(top, _calls(_callTo(address(evilOuter))));
      topHash = SchemaHash.ahv2Order(top);
    }

    vm.recordLogs();

    vm.prank(submitter);
    (bool ok,) = address(hub).call(submitted);
    assertTrue(ok, 'the outer order settled');

    assertEq(evil.seenBefore(), outerOwner, 'the callee is called under the outer owner');
    assertEq(evil.seenAfter(), outerOwner, 'and the outer owner is restored');
    assertEq(evil.seenSolutionApproverBefore(), approver, 'under the outer approver');
    assertEq(evil.seenSolutionApproverAfter(), approver, 'and the outer approver is restored');
    assertEq(evil.ctxOrderOwnerBefore(), outerOwner, 'the bundled owner on entry');
    assertEq(evil.ctxOrderSolverBefore(), address(evilOuter), 'the bundled solver on entry');
    assertEq(evil.ctxSolutionApproverBefore(), approver, 'the bundled approver on entry');
    assertEq(evil.ctxOrderOwnerAfter(), outerOwner, 'the bundled owner once restored');
    assertEq(evil.ctxOrderSolverAfter(), address(evilOuter), 'the bundled solver once restored');
    assertEq(evil.ctxSolutionApproverAfter(), approver, 'the bundled approver once restored');
    if (p.wrapped) {
      assertEq(evilOuter.seenBefore(), owner, 'the wrapping call runs under its owner');
      assertEq(evilOuter.seenAfter(), owner, 'and its owner is restored');
      assertEq(evilOuter.seenOrderSolverBefore(), owner, 'and as the solver the submitter');
      assertEq(evilOuter.seenOrderSolverAfter(), owner, 'which is restored');
      assertEq(evilOuter.seenSolutionApproverBefore(), address(0), 'and no approver');
      assertEq(evilOuter.seenSolutionApproverAfter(), address(0), 'which is restored');
      assertEq(evilOuter.ctxSolutionApproverBefore(), address(0), 'as the bundled value');
      assertEq(evilOuter.ctxSolutionApproverAfter(), address(0), 'and once restored');
    }
    assertEq(callee.callCount(), 1, 'the nested callee ran once');
    assertEq(callee.seenOrderOwner(), nestedOrderOwner, 'under the nested owner');
    assertEq(callee.seenOrderSolver(), address(evil), 'submitted by the callee that settled it');
    assertEq(callee.seenSolutionApprover(), address(0), 'with the approver of the nested order');
    _assertCalleeContext(callee);

    Vm.Log[] memory logs = _settleOrderLogs();
    uint256 base = p.wrapped ? 1 : 0;
    assertEq(logs.length, base + 2, 'one SettleOrder per order');
    if (p.wrapped) {
      _assertEmptySettlement(logs[0], owner, owner, topHash);
    }
    _assertEmptySettlement(logs[base], address(evilOuter), outerOwner, outerHash);
    _assertEmptySettlement(logs[base + 1], address(evil), nestedOrderOwner, nestedHash);

    assertEq(hub.orderOwner(), address(0), 'nothing is recorded after the call');
    assertEq(hub.orderSolver(), address(0), 'and no solver');
    assertEq(hub.solutionApprover(), address(0), 'and no solution approver');
    _assertNoContext();
  }

  /**
   * NEST-04 — a callee's `revokeNonce` inside an order spends the nonce in the callee's namespace
   * @dev A callee may call `revokeNonce` inside an order. The call spends the nonce in the
   * namespace of the callee, and not in the namespace of the owner.
   */
  function test_NEST_04_revokeNonceIsReachableFromInsideAnOrder() public {
    ReentrantCalleeMock evil = _newReentrantCallee();

    evil.setReentry(abi.encodeCall(IUnorderedNonce.revokeNonce, (7)));

    AHV2Order memory order = _ownedOrder(owner);
    order.calls = _calls(_callTo(address(evil)));

    vm.prank(owner);
    bytes[] memory results = hub.settleOrder(order, '', _defaultSolution(order), '');

    assertEq(results.length, 1, 'the order settled');
    assertEq(results[0].length, 0, 'revokeNonce returns nothing');
    assertEq(
      hub.nonces(lNonceKey(address(evil)), 0), 1 << 7, "burned against the callee's own bitmap"
    );
    assertEq(hub.nonces(lNonceKey(owner), 0), 0, "and not against the owner's");
    assertEq(hub.orderOwner(), address(0), 'nothing is recorded after the call');
    assertEq(hub.orderSolver(), address(0), 'and no solver');
    assertEq(hub.solutionApprover(), address(0), 'and no solution approver');
    _assertNoContext();
  }

  /**
   * NEST-05 — a nested order cannot spend the outer order's value
   * @dev The hub holds a native balance. The outer order may spend its own value after a nested
   * order returns. A nested order that receives no value cannot spend the value of the outer
   * order.
   */
  function test_NEST_05_nestedOrderCannotSpendTheOuterValue() public {
    ReentrantCalleeMock evil = _newReentrantCallee();
    vm.deal(address(hub), PREFUND);
    uint256 calleeBalanceBefore = address(callee).balance;

    // (a) the nested order spends nothing and the outer order spends its value afterwards
    evil.setReentry(_settleCall(_ownedOrder(address(evil)), _noCalls()));
    AHV2Order memory outer = _ownedOrder(owner);
    outer.calls = _calls(_callTo(address(evil)), _calleeCall(hex'01'));
    AHV2Solution memory outerSolution = _defaultSolution(outer);
    outerSolution.callValues = _values(0, VALUE);
    vm.deal(owner, VALUE);

    vm.prank(owner);
    hub.settleOrder{value: VALUE}(outer, '', outerSolution, '');

    assertEq(callee.callCount(), 1, 'the outer callee call ran');
    assertEq(callee.lastValue(), VALUE, 'with the outer value');
    assertEq(address(callee).balance - calleeBalanceBefore, VALUE, 'and the value landed');
    assertEq(address(hub).balance, PREFUND, "the hub's native balance is intact");

    // (b) the nested order tries to spend the value that the owner sent with the outer order
    evil.setReentry(
      _settleCall(_ownedOrder(address(evil)), _calls(_calleeCall(hex'02')), _values(VALUE))
    );
    AHV2Order memory outerB = _ownedOrder(owner);
    outerB.calls = _calls(_callTo(address(evil)));
    vm.deal(owner, VALUE);

    vm.prank(owner);
    vm.expectRevert(abi.encodeWithSelector(NativeSpendGuard.NativeOverspent.selector, VALUE, 0));
    hub.settleOrder{value: VALUE}(outerB, '', _defaultSolution(outerB), '');

    assertEq(callee.callCount(), 1, 'the nested callee call rolled back');
    assertEq(address(hub).balance, PREFUND, "the hub's native balance is intact");
    assertEq(owner.balance, VALUE, 'the value went back to the sender');
  }

  /**
   * NEST-06 — outside a settlement, the context holds the zero address
   * @dev {solutionApprover} and {settlementContext} return zero addresses when the hub settles no
   * order.
   */
  function test_NEST_06_outsideASettlementTheContextIsEmpty() public view {
    assertEq(hub.solutionApprover(), address(0), 'no solution approver');
    _assertNoContext();
  }

  // -------------------------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------------------------

  /// @dev Callee that has the callee role and calls back into the hub
  function _newReentrantCallee() internal returns (ReentrantCalleeMock evil) {
    evil = new ReentrantCalleeMock(address(hub));
    vm.prank(admin);
    hub.grantRole(CALLEE_ROLE, address(evil));
  }

  /// @dev The `solutionApprover` of level `level` of the chain that {_buildChain} builds
  function _levelApprover(uint256 level) internal view returns (address) {
    return level % 2 == 0 ? approver : address(0);
  }

  /// @dev Asserts that {settlementContext} returns the three zero addresses
  function _assertNoContext() internal view {
    (address contextOwner, address contextSolver, address contextApprover) = hub.settlementContext();
    assertEq(contextOwner, address(0), 'the bundled owner is empty');
    assertEq(contextSolver, address(0), 'the bundled solver is empty');
    assertEq(contextApprover, address(0), 'the bundled approver is empty');
  }

  /// @dev Asserts that the three values that {settlementContext} returned to `recorder` equal the
  /// three values that its single getters returned
  function _assertCalleeContext(CalleeMock recorder) internal view {
    assertTrue(recorder.contextMatches(), 'the bundled values match the three getters');
  }

  /// @dev A call to `target` with no value and no data
  function _callTo(address target) internal pure returns (CallParams memory) {
    return CallParams({callee: target, ownerData: hex''});
  }

  /// @dev Calldata with which the owner settles `order`, after the function sets its calls to
  /// `calls`
  function _settleCall(AHV2Order memory order, CallParams[] memory calls)
    internal
    view
    returns (bytes memory)
  {
    return _settleCall(order, calls, new uint256[](calls.length));
  }

  /// @dev As above, for level `level` of the chain that {_buildChain} builds. The order names
  /// {_levelApprover} as its approver, and the solution has the nonce `level`.
  function _levelSettleCall(AHV2Order memory order, CallParams[] memory calls, uint256 level)
    internal
    view
    returns (bytes memory)
  {
    order.calls = calls;
    order.solutionApprover = _levelApprover(level);
    AHV2Solution memory solution = _defaultSolution(order, level);
    solution.callValues = new uint256[](calls.length);
    bytes memory approval =
      level % 2 == 0 ? _signSolutionApproval(approverKey, order, solution) : bytes('');
    return abi.encodeCall(IKSAllowanceHubV2.settleOrder, (order, '', solution, approval));
  }

  /// @dev As above, with `callValues` as the `callValues` of the solution
  function _settleCall(
    AHV2Order memory order,
    CallParams[] memory calls,
    uint256[] memory callValues
  ) internal view returns (bytes memory) {
    order.calls = calls;
    AHV2Solution memory solution = _defaultSolution(order);
    solution.callValues = callValues;
    return abi.encodeCall(IKSAllowanceHubV2.settleOrder, (order, '', solution, ''));
  }

  /**
   * @dev Calldata that settles an order of `orderOwner` with the calls `calls`, and the order hash.
   * @dev Without Permit2, the owner makes the call. With Permit2, the calldata has the open witness
   * signature of `signerKey`. In that case the order moves no token and spends `nonce`.
   * @dev With `approved`, the order names `approver` and the calldata has its approval.
   */
  function _orderCall(
    bool viaPermit2,
    address orderOwner,
    uint256 signerKey,
    uint256 nonce,
    CallParams[] memory calls,
    bool approved
  ) internal view returns (bytes memory data, bytes32 orderHash) {
    AHV2Order memory order = _ownedOrder(orderOwner);
    order.nonce = nonce;
    order.calls = calls;
    if (approved) {
      order.solutionApprover = approver;
    }
    if (viaPermit2) {
      order.authenticator = permit2;
    }
    orderHash = SchemaHash.ahv2Order(order);

    AHV2Solution memory solution = _defaultSolution(order);
    bytes memory approval =
      approved ? _signSolutionApproval(approverKey, order, solution) : bytes('');
    bytes memory authentication = viaPermit2 ? _signPermit2Order(order, signerKey) : bytes('');
    data =
      abi.encodeCall(IKSAllowanceHubV2.settleOrder, (order, authentication, solution, approval));
  }

  /**
   * @dev Builds the nested orders of {testFuzz_NEST_01_nestedOrdersRestoreEachOwner} and arms each
   * of `evils` to settle the next level. Returns level 0 and the order hash of every level.
   * @dev Level 0 uses Permit2 as its authenticator when `topViaPermit2` is true.
   */
  function _buildChain(ReentrantCalleeMock[] memory evils, bool topViaPermit2)
    internal
    returns (AHV2Order memory top, bytes32[] memory hashes)
  {
    uint256 depth = evils.length;
    hashes = new bytes32[](depth + 1);

    // The last callee owns the innermost level, and that level calls `callee`
    AHV2Order memory inner = _ownedOrder(address(evils[depth - 1]));
    bytes memory reentry = _levelSettleCall(inner, _calls(_calleeCall(hex'01')), depth);
    hashes[depth] = SchemaHash.ahv2Order(inner);

    // The callee above level `level` owns it, and the level calls the callee at its own index
    for (uint256 level = depth - 1; level >= 1; level--) {
      evils[level].setReentry(reentry);
      AHV2Order memory order = _ownedOrder(address(evils[level - 1]));
      reentry = _levelSettleCall(order, _calls(_callTo(address(evils[level]))), level);
      hashes[level] = SchemaHash.ahv2Order(order);
    }
    evils[0].setReentry(reentry);

    top = _ownedOrder(owner);
    top.solutionApprover = _levelApprover(0);
    top.calls = _calls(
      _callTo(address(evils[0])), CallParams({callee: address(callee2), ownerData: hex'02'})
    );
    if (topViaPermit2) {
      top.authenticator = permit2;
    }
    hashes[0] = SchemaHash.ahv2Order(top);
  }

  /// @dev Every `SettleOrder` event that the hub emitted, in the order of emission
  function _settleOrderLogs() internal view returns (Vm.Log[] memory logs) {
    Vm.Log[] memory entries = vm.getRecordedLogs();

    uint256 found;
    logs = new Vm.Log[](entries.length);
    for (uint256 i = 0; i < entries.length; i++) {
      if (entries[i].emitter != address(hub)) {
        continue;
      }
      if (entries[i].topics.length == 0) {
        continue;
      }
      if (entries[i].topics[0] != IKSAllowanceHubV2.SettleOrder.selector) {
        continue;
      }

      logs[found++] = entries[i];
    }

    assembly ('memory-safe') {
      mstore(logs, found)
    }
  }

  /**
   * @dev Asserts a `SettleOrder` event of an order that moves nothing. `orderOwner` owns the order
   * and `submitter` submits it
   */
  function _assertEmptySettlement(
    Vm.Log memory entry,
    address submitter,
    address orderOwner,
    bytes32 orderHash
  ) internal pure {
    assertEq(entry.topics.length, 4, 'caller, owner and the order hash are indexed');
    assertEq(_topicAddress(entry.topics[1]), submitter, 'the submitter');
    assertEq(_topicAddress(entry.topics[2]), orderOwner, 'the owner');
    assertEq(entry.topics[3], orderHash, 'the order hash');
    assertEq(
      entry.data,
      abi.encode(
        new ERC20Transfer[](0), new ERC721Transfer[](0), new NativeTransfer[](0), bytes('')
      ),
      'nothing moved'
    );
  }
}
