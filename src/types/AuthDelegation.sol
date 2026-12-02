// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @notice An owner's signed decision to delegate an authenticator or to withdraw the delegation.
 * The decision requires the owner's signature when another account submits it.
 * @param owner Account whose orders the authenticator may authenticate
 * @param authenticator Authenticator contract
 * @param delegated True to delegate, false to withdraw
 * @param data Initial authentication material. The hub passes the material to the authenticator
 * only when `delegated` is true.
 * @param nonce Nonce spent in the owner's namespace
 * @param deadline Last timestamp at which an account may submit the decision
 */
struct AuthDelegation {
  address owner;
  address authenticator;
  bool delegated;
  bytes data;
  uint256 nonce;
  uint256 deadline;
}

using AuthDelegationLib for AuthDelegation global;

library AuthDelegationLib {
  // forgefmt: disable-next-item
  bytes32 internal constant AUTH_DELEGATION_TYPEHASH = keccak256(
    'AuthDelegation(address owner,address authenticator,bool delegated,bytes data,uint256 nonce'
    ',uint256 deadline)'
  );

  /// @dev EIP-712 hash of a delegation that the owner signs
  function hash(
    address owner,
    address authenticator,
    bool delegated,
    bytes memory data,
    uint256 nonce,
    uint256 deadline
  ) internal pure returns (bytes32) {
    return keccak256(
      abi.encode(
        AUTH_DELEGATION_TYPEHASH, owner, authenticator, delegated, keccak256(data), nonce, deadline
      )
    );
  }

  /// @dev Same as {hash}, for a delegation in a struct
  function hash(AuthDelegation memory self) internal pure returns (bytes32) {
    return
      hash(self.owner, self.authenticator, self.delegated, self.data, self.nonce, self.deadline);
  }
}
