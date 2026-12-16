// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IAHV2Callee} from '../../src/interfaces/base/IAHV2Callee.sol';
import {ISettlementContext} from '../../src/interfaces/base/ISettlementContext.sol';

import {IERC20} from 'openzeppelin-contracts/contracts/token/ERC20/IERC20.sol';
import {ERC721Holder} from 'openzeppelin-contracts/contracts/token/ERC721/utils/ERC721Holder.sol';

/// @notice Callee that records what the hub passed it, so tests can assert identity and order.
contract CalleeMock is IAHV2Callee, ERC721Holder {
  /// @dev Read inside the call, where {msgSender} still returns the owner of the order that the hub
  /// settles
  address public seenMsgSender;
  /// @dev Read inside the call, where {solver} returns the caller of `settleOrder`
  address public seenSolver;
  /// @dev True when the three values that {settlementContext} returned inside the call equal the
  /// values that {msgSender}, {solver} and {solutionApprover} returned
  bool public contextMatches;
  /// @dev Read inside the call, where {solutionApprover} returns the `solutionApprover` of the
  /// order
  address public seenSolutionApprover;
  /// @dev Counts the calls
  uint256 public callCount;
  uint256 public lastValue;
  /// @dev The `ownerData` of the last call
  bytes public lastData;
  /// @dev The `solverData` of the last call
  bytes public lastSolverData;

  /// @dev Set by a test to make the callee pay a token out, which proves that the funds arrived
  address public payoutToken;
  address public payoutTo;
  uint256 public payoutAmount;

  receive() external payable {}

  function setPayout(address token, address to, uint256 amount) external {
    payoutToken = token;
    payoutTo = to;
    payoutAmount = amount;
  }

  /// @dev Records the call
  function execute(bytes calldata ownerData, bytes calldata solverData)
    external
    payable
    returns (bytes memory)
  {
    lastSolverData = solverData;
    return _record(ownerData);
  }

  function _record(bytes calldata data) private returns (bytes memory) {
    seenMsgSender = ISettlementContext(msg.sender).msgSender();
    seenSolver = ISettlementContext(msg.sender).solver();
    seenSolutionApprover = ISettlementContext(msg.sender).solutionApprover();
    (address contextSender, address contextSolver, address contextApprover) =
      ISettlementContext(msg.sender).settlementContext();
    contextMatches = contextSender == seenMsgSender && contextSolver == seenSolver
      && contextApprover == seenSolutionApprover;
    callCount++;
    lastValue = msg.value;
    lastData = data;

    if (payoutAmount != 0) {
      IERC20(payoutToken).transfer(payoutTo, payoutAmount);
    }

    return abi.encode(callCount);
  }
}

/// @notice Callee that calls back into the hub and records {msgSender}, {solver} and
/// {solutionApprover} before and after the call.
contract ReentrantCalleeMock is IAHV2Callee, ERC721Holder {
  address public immutable HUB;
  bytes public reentryCalldata;

  /// @dev {msgSender} on entry to a call
  address public seenBefore;
  /// @dev {msgSender} after the reentry call returns
  address public seenAfter;
  /// @dev {solver} on entry to a call
  address public seenSolverBefore;
  /// @dev {solver} after the reentry call returns
  address public seenSolverAfter;
  /// @dev {solutionApprover} on entry to a call
  address public seenSolutionApproverBefore;
  /// @dev {solutionApprover} after the reentry call returns
  address public seenSolutionApproverAfter;
  /// @dev The three values that {settlementContext} returns on entry to a call
  address public ctxMsgSenderBefore;
  address public ctxSolverBefore;
  address public ctxSolutionApproverBefore;
  /// @dev The three values that {settlementContext} returns after the reentry call returns
  address public ctxMsgSenderAfter;
  address public ctxSolverAfter;
  address public ctxSolutionApproverAfter;

  constructor(address hub) {
    HUB = hub;
  }

  receive() external payable {}

  function setReentry(bytes calldata data) external {
    reentryCalldata = data;
  }

  function execute(bytes calldata, bytes calldata) external payable returns (bytes memory) {
    return _reenter();
  }

  function _reenter() private returns (bytes memory) {
    seenBefore = ISettlementContext(HUB).msgSender();
    seenSolverBefore = ISettlementContext(HUB).solver();
    seenSolutionApproverBefore = ISettlementContext(HUB).solutionApprover();
    (ctxMsgSenderBefore, ctxSolverBefore, ctxSolutionApproverBefore) =
      ISettlementContext(HUB).settlementContext();
    (bool ok, bytes memory ret) = HUB.call(reentryCalldata);
    seenAfter = ISettlementContext(HUB).msgSender();
    seenSolverAfter = ISettlementContext(HUB).solver();
    seenSolutionApproverAfter = ISettlementContext(HUB).solutionApprover();
    (ctxMsgSenderAfter, ctxSolverAfter, ctxSolutionApproverAfter) =
      ISettlementContext(HUB).settlementContext();
    if (!ok) {
      assembly ('memory-safe') {
        revert(add(ret, 0x20), mload(ret))
      }
    }
    return ret;
  }
}

/// @notice Callee that returns its own address and the data it receives, so the results show the
/// call order.
/// @dev {CalleeMock} returns a counter for each callee. That counter cannot distinguish two
/// callees that run in one order. This callee can.
contract EchoCalleeMock is IAHV2Callee {
  /// @dev Returns the callee, `ownerData` and `solverData`
  function execute(bytes calldata ownerData, bytes calldata solverData)
    external
    payable
    returns (bytes memory)
  {
    return abi.encode(address(this), ownerData, solverData);
  }
}

/**
 * @notice Callee whose calls can see the results of each other, so a test can check the order of
 * the calls.
 * @dev A call built by {produce} stores its payload. A call built by {observe} appends the current
 * payload to {observations} and returns it. An observer that runs before a producer records empty
 * bytes. This shows the difference between the fact that the calls ran and the order of the calls.
 */
contract ObservingCalleeMock is IAHV2Callee, ERC721Holder {
  bytes1 private constant PRODUCE = 0x01;
  bytes1 private constant OBSERVE = 0x02;

  bytes public product;
  bytes[] public observations;

  receive() external payable {}

  /// @dev Call data that stores `value` as the product
  function produce(bytes memory value) external pure returns (bytes memory) {
    return abi.encodePacked(PRODUCE, value);
  }

  /// @dev Call data that records the product at the time of the call
  function observe() external pure returns (bytes memory) {
    return abi.encodePacked(OBSERVE);
  }

  function observationCount() external view returns (uint256) {
    return observations.length;
  }

  function execute(bytes calldata ownerData, bytes calldata)
    external
    payable
    returns (bytes memory)
  {
    return _run(ownerData);
  }

  function _run(bytes calldata data) private returns (bytes memory) {
    if (data.length != 0 && data[0] == PRODUCE) {
      product = data[1:];
      return product;
    }

    observations.push(product);
    return product;
  }
}
