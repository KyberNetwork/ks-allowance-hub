// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title ISettlementContext
/// @notice Interface of {SettlementContext}
interface ISettlementContext {
  /**
   * @notice The account on whose behalf the current call runs
   * @return The owner of the innermost order that the hub settles, or the zero address when the
   * hub settles no order
   */
  function msgSender() external view returns (address);

  /**
   * @notice The caller of the {IKSAllowanceHubV2-settleOrder} call that settles the current order
   * @return The `msg.sender` of the innermost {IKSAllowanceHubV2-settleOrder} call, or the zero
   * address when the hub settles no order
   */
  function solver() external view returns (address);
}
