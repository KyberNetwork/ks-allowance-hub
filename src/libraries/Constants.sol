// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title Constants
/// @notice Constants shared by the hub, its base contracts and its authenticators
library Constants {
  /// @dev Role that a callee must hold for an order to call the callee
  bytes32 internal constant WHITELISTED_CALLEE_ROLE = keccak256('WHITELISTED_CALLEE_ROLE');

  /// @dev The zero address
  address internal constant ADDRESS_ZERO = address(0);

  /// @dev Transient slot of {SettlementContext-msgSender}
  bytes32 internal constant MSG_SENDER_SLOT = bytes32(erc7201('ks-allowance-hub.msg-sender'));

  /// @dev Transient slot of {SettlementContext-solver}
  bytes32 internal constant SOLVER_SLOT = bytes32(erc7201('ks-allowance-hub.solver'));

  /// @dev Transient slot of {SettlementContext-solutionApprover}
  bytes32 internal constant SOLUTION_APPROVER_SLOT =
    bytes32(erc7201('ks-allowance-hub.solution-approver'));
}
