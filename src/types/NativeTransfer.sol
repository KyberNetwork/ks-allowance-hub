// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @notice Native value paid to a callee, as reported in {IKSAllowanceHubV2-SettleOrder}
 * @param target Callee that receives the value
 * @param amount Native value sent
 */
struct NativeTransfer {
  address target;
  uint256 amount;
}
