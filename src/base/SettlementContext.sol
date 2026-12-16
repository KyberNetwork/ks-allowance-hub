// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {ISettlementContext} from '../interfaces/base/ISettlementContext.sol';

import {Constants} from '../libraries/Constants.sol';

import {TransientSlot} from 'openzeppelin-contracts/contracts/utils/TransientSlot.sol';

/**
 * @title SettlementContext
 * @notice Records the owner, the solver and the solution approver of the order that the hub
 * settles, for the contracts that the settlement calls
 * @dev A settlement may run inside another settlement. When the inner settlement returns, the
 * contract restores the values from before the inner settlement.
 */
abstract contract SettlementContext is ISettlementContext {
  using TransientSlot for *;

  /// @dev Sets `owner` as {msgSender}, the caller as {solver} and `solutionApprover_` as
  /// {solutionApprover} for the call
  modifier setSettlementContext(address owner, address solutionApprover_) {
    TransientSlot.AddressSlot ownerSlot = Constants.MSG_SENDER_SLOT.asAddress();
    TransientSlot.AddressSlot solverSlot = Constants.SOLVER_SLOT.asAddress();
    TransientSlot.AddressSlot approverSlot = Constants.SOLUTION_APPROVER_SLOT.asAddress();
    address previousOwner = ownerSlot.tload();
    address previousSolver = solverSlot.tload();
    address previousApprover = approverSlot.tload();
    ownerSlot.tstore(owner);
    solverSlot.tstore(msg.sender);
    approverSlot.tstore(solutionApprover_);
    _;
    ownerSlot.tstore(previousOwner);
    solverSlot.tstore(previousSolver);
    approverSlot.tstore(previousApprover);
  }

  /// @inheritdoc ISettlementContext
  function msgSender() public view returns (address sender) {
    return Constants.MSG_SENDER_SLOT.asAddress().tload();
  }

  /// @inheritdoc ISettlementContext
  function solver() public view returns (address) {
    return Constants.SOLVER_SLOT.asAddress().tload();
  }

  /// @inheritdoc ISettlementContext
  function solutionApprover() public view returns (address) {
    return Constants.SOLUTION_APPROVER_SLOT.asAddress().tload();
  }

  /// @inheritdoc ISettlementContext
  function settlementContext() public view returns (address, address, address) {
    return (
      Constants.MSG_SENDER_SLOT.asAddress().tload(),
      Constants.SOLVER_SLOT.asAddress().tload(),
      Constants.SOLUTION_APPROVER_SLOT.asAddress().tload()
    );
  }
}
