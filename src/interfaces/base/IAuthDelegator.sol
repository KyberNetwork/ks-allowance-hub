// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title IAuthDelegator
/// @notice Interface of {AuthDelegator}
interface IAuthDelegator {
  /// @notice The signature is not the owner's signature over the delegation
  error InvalidDelegationSignature();

  /// @notice The deadline of the delegation is earlier than the current time
  error DeadlinePassed(uint256 deadline, uint256 currentTime);

  /// @notice The owner of the order did not delegate this authenticator
  error AuthenticatorNotDelegated(address authenticator);

  /// @notice Emitted when `owner` delegates `authenticator` or withdraws its delegation
  event UpdateDelegation(address indexed owner, address indexed authenticator, bool delegated);

  /**
   * @notice Whether `owner` delegated `authenticator` to authenticate the orders of `owner`
   * @param owner Account whose orders the authenticator may authenticate
   * @param authenticator Authenticator contract
   * @return Whether the delegation is in place
   */
  function authDelegated(address owner, address authenticator) external view returns (bool);

  /**
   * @notice Delegates `authenticator` to authenticate `owner`'s orders, or withdraws the delegation
   * @dev The hub refuses a new delegation while it is paused, but accepts a withdrawal.
   * @dev The owner may pass an empty signature. An empty signature spends no nonce. Every other
   * caller must give the owner's signature over the {AuthDelegation}. The function checks any
   * non-empty signature, including one that the owner gives.
   * @param owner Account whose orders the authenticator may authenticate
   * @param authenticator Authenticator contract
   * @param delegated True to delegate, false to withdraw
   * @param data Initial authentication material for the authenticator. The hub ignores the data
   * when withdrawing.
   * @param nonce Nonce of the signature. The hub does not use the nonce when the caller is `owner`
   * and `signature` is empty.
   * @param deadline Last timestamp at which the call is accepted
   * @param signature The owner's signature over the {AuthDelegation}. The signature may be empty
   * when the caller is `owner`.
   */
  function updateDelegation(
    address owner,
    address authenticator,
    bool delegated,
    bytes calldata data,
    uint256 nonce,
    uint256 deadline,
    bytes calldata signature
  ) external payable;
}
