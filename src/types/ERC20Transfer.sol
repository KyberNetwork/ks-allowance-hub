// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @notice An ERC20 transfer as {IKSAllowanceHubV2-SettleOrder} reports it, from the owner to
 * `target`
 * @dev In {IKSAllowanceHubV2-rescueTokens}, the entry is a transfer from the hub. A zero `amount`
 * transfers the whole balance of `token` of the hub. A `token` that is the native-token address or
 * the zero address transfers native value.
 * @param token The ERC20 token
 * @param target Account that receives the amount
 * @param amount Amount that the transfer sends
 */
struct ERC20Transfer {
  address token;
  address target;
  uint256 amount;
}
