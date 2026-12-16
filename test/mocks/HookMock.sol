// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IAHV2Hook} from '../../src/interfaces/base/IAHV2Hook.sol';
import {ISettlementContext} from '../../src/interfaces/base/ISettlementContext.sol';

import {AHV2Order} from '../../src/types/AHV2Order.sol';
import {AHV2Solution} from '../../src/types/AHV2Solution.sol';

import {IERC20} from 'openzeppelin-contracts/contracts/token/ERC20/IERC20.sol';

/// @notice Hook spy that records the call order, the index and data that the hub passes, and the
/// result of the before call that the hub passes to the after call.
contract HookMock is IAHV2Hook {
  /// @dev Every call appends to this array, so a test can assert the whole sequence in one place
  string[] public sequence;

  uint256 public beforeCount;
  uint256 public afterCount;

  bytes32 public lastOrderHash;
  uint256 public lastBeforeIndex;

  /// @dev `order.hooks[index].data` that each call reads
  bytes public beforeData;
  bytes public afterData;

  /// @dev The `beforeSettlementResult` that the after call receives
  bytes public receivedBeforeResult;

  /// @dev {orderOwner} of the hub that each call reads
  address public seenOrderOwnerBefore;
  address public seenOrderOwnerAfter;
  address public seenOrderSolverBefore;
  /// @dev True when {settlementContext} returned the values of the three getters in the before call
  /// and the `solver` argument equals {ISettlementContext-orderSolver}
  bool public contextMatchesBefore;
  address public seenOrderSolverAfter;
  /// @dev True when {settlementContext} returned the values of the three getters in the after call
  /// and the `solver` argument equals {ISettlementContext-orderSolver}
  bool public contextMatchesAfter;
  /// @dev {solutionApprover} of the hub that each call reads
  address public seenSolutionApproverBefore;
  address public seenSolutionApproverAfter;

  /// @dev The before call returns this value
  bytes public beforeResult;
  bool public revertOnBefore;
  bool public revertOnAfter;

  /// @dev Records the time of each call by reading a balance during the call
  address public observedToken;
  address public observedAccount;
  uint256 public balanceAtBefore;
  uint256 public balanceAtAfter;
  bool private observing;

  function observe(address token, address account) external {
    observedToken = token;
    observedAccount = account;
    observing = true;
  }

  /// @dev Gives two hooks different results
  function setBeforeResult(bytes calldata value) external {
    beforeResult = value;
  }

  function setReverts(bool onBefore, bool onAfter) external {
    revertOnBefore = onBefore;
    revertOnAfter = onAfter;
  }

  function sequenceLength() external view returns (uint256) {
    return sequence.length;
  }

  function beforeSettlement(
    AHV2Order calldata order,
    bytes32 orderHash,
    address solver,
    AHV2Solution calldata,
    uint256 index
  ) external returns (bytes memory) {
    if (revertOnBefore) {
      revert('before');
    }

    sequence.push('before');
    beforeCount++;
    lastOrderHash = orderHash;
    lastBeforeIndex = index;
    beforeData = order.hooks[index].data;
    seenOrderOwnerBefore = ISettlementContext(msg.sender).orderOwner();
    seenOrderSolverBefore = ISettlementContext(msg.sender).orderSolver();
    seenSolutionApproverBefore = ISettlementContext(msg.sender).solutionApprover();
    (address contextOwner, address contextSolver, address contextApprover) =
      ISettlementContext(msg.sender).settlementContext();
    contextMatchesBefore = contextOwner == seenOrderOwnerBefore
      && contextSolver == seenOrderSolverBefore && contextApprover == seenSolutionApproverBefore
      && solver == seenOrderSolverBefore;
    if (observing) {
      balanceAtBefore = IERC20(observedToken).balanceOf(observedAccount);
    }

    return beforeResult;
  }

  function afterSettlement(
    AHV2Order calldata order,
    bytes32 orderHash,
    address solver,
    AHV2Solution calldata,
    uint256 index,
    bytes calldata beforeSettlementResult
  ) external {
    if (revertOnAfter) {
      revert('after');
    }

    sequence.push('after');
    afterCount++;
    lastOrderHash = orderHash;
    afterData = order.hooks[index].data;
    receivedBeforeResult = beforeSettlementResult;
    seenOrderOwnerAfter = ISettlementContext(msg.sender).orderOwner();
    seenOrderSolverAfter = ISettlementContext(msg.sender).orderSolver();
    seenSolutionApproverAfter = ISettlementContext(msg.sender).solutionApprover();
    (address contextOwner, address contextSolver, address contextApprover) =
      ISettlementContext(msg.sender).settlementContext();
    contextMatchesAfter = contextOwner == seenOrderOwnerAfter
      && contextSolver == seenOrderSolverAfter && contextApprover == seenSolutionApproverAfter
      && solver == seenOrderSolverAfter;
    if (observing) {
      balanceAtAfter = IERC20(observedToken).balanceOf(observedAccount);
    }
  }
}
