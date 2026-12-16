// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {AHV2Order} from '../../types/AHV2Order.sol';
import {AHV2Solution} from '../../types/AHV2Solution.sol';

/// @title IAHV2Hook
/// @notice Interface that a hook in `order.hooks` must implement
/// @dev A hook reverts to refuse the order.
interface IAHV2Hook {
  /**
   * @notice The hub calls this function before any asset moves. On the Permit2 signature transfer
   * flow, the call also happens before Permit2 checks the owner's signature.
   * @param order The order that the hub settles
   * @param orderHash EIP-712 struct hash of `order`
   * @param solver Account that calls {IKSAllowanceHubV2-settleOrder}
   * @param solution The solution that the hub uses to settle the order
   * @param index Index of the hook's entry in `order.hooks`
   * @return Data that the hub passes to {afterSettlement} as `beforeSettlementResult`
   */
  function beforeSettlement(
    AHV2Order calldata order,
    bytes32 orderHash,
    address solver,
    AHV2Solution calldata solution,
    uint256 index
  ) external returns (bytes memory);

  /**
   * @notice The hub calls this function after the calls of the order
   * @param order The order that the hub settles
   * @param orderHash EIP-712 struct hash of `order`
   * @param solver Account that calls {IKSAllowanceHubV2-settleOrder}
   * @param solution The solution that the hub uses to settle the order
   * @param index Index of the hook's entry in `order.hooks`
   * @param beforeSettlementResult Return value of {beforeSettlement}. The value is empty when
   * {AHV2Order-flags} does not select {beforeSettlement} for the hook.
   */
  function afterSettlement(
    AHV2Order calldata order,
    bytes32 orderHash,
    address solver,
    AHV2Solution calldata solution,
    uint256 index,
    bytes calldata beforeSettlementResult
  ) external;
}
