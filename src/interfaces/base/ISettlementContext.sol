// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title ISettlementContext
/// @notice Interface of {SettlementContext}
interface ISettlementContext {
  /**
   * @notice The owner of the order that the hub settles
   * @return The owner of the innermost order that the hub settles, or the zero address when the
   * hub settles no order
   */
  function orderOwner() external view returns (address);

  /**
   * @notice The caller of the {IKSAllowanceHubV2-settleOrder} call that settles the current order
   * @return The `msg.sender` of the innermost {IKSAllowanceHubV2-settleOrder} call, or the zero
   * address when the hub settles no order
   */
  function orderSolver() external view returns (address);

  /**
   * @notice The solution approver of the order that the hub settles
   * @return The `solutionApprover` of the innermost order that the hub settles. The zero address
   * when the hub settles no order, or when the order names no solution approver.
   */
  function solutionApprover() external view returns (address);

  /**
   * @notice Returns {orderOwner}, {orderSolver} and {solutionApprover} in one call
   * @return The value of {orderOwner}
   * @return The value of {orderSolver}
   * @return The value of {solutionApprover}
   */
  function settlementContext() external view returns (address, address, address);
}
