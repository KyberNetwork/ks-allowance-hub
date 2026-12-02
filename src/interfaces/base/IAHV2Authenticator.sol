// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {AHV2Order} from '../../types/AHV2Order.sol';
import {AHV2Solution} from '../../types/AHV2Solution.sol';

/// @title IAHV2Authenticator
/// @notice Interface that an authenticator must implement for delegation through {AuthDelegator}
interface IAHV2Authenticator {
  /**
   * @notice Records the owner's initial authentication material when the owner delegates this
   * authenticator
   * @dev This function takes no signature, nonce or deadline. Therefore an implementation must
   * accept calls only from the hub.
   * @param owner Account that owns the material
   * @param data Payload that the implementation defines
   */
  function initAuthentication(address owner, bytes calldata data) external;

  /**
   * @notice Records, replaces or withdraws the owner's authentication material
   * @dev Any account may call this function. An implementation must accept a call without a
   * signature only when `msg.sender == owner`. An implementation must verify `signature` for every
   * other caller, including Multicall3 and the hub.
   * @dev The implementation determines which signer may authorize an update. The implementation
   * also provides replay protection.
   * @param owner Account that owns the material
   * @param data Payload that the implementation defines
   * @param nonce Nonce of the signature. The implementation spends the nonce.
   * @param deadline Last timestamp at which the call is accepted
   * @param signature Authorization for the update. The signature is not required when the caller
   * is `owner`.
   */
  function updateAuthentication(
    address owner,
    bytes calldata data,
    uint256 nonce,
    uint256 deadline,
    bytes calldata signature
  ) external;

  /**
   * @notice Checks that `data` authenticates `order` on behalf of its owner
   * @dev Must revert when `data` does not authenticate `order`. The hub treats a normal return as
   * success. The hub calls this function for every caller, including the owner. The
   * implementation must provide replay protection. The owner does not sign `solution`.
   * @param order The order to authenticate
   * @param orderHash EIP-712 struct hash of `order`
   * @param solution The solution submitted with the order
   * @param data Credential and signature, in the encoding that the implementation reads
   */
  function authenticate(
    AHV2Order calldata order,
    bytes32 orderHash,
    AHV2Solution calldata solution,
    bytes calldata data
  ) external;
}
