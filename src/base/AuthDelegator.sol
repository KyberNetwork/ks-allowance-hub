// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IAHV2Authenticator} from '../interfaces/base/IAHV2Authenticator.sol';
import {IAuthDelegator} from '../interfaces/base/IAuthDelegator.sol';

import {EIP712Nonce} from './EIP712Nonce.sol';

import {AuthDelegationLib} from '../types/AuthDelegation.sol';

import {ManagementSimple} from 'ks-common-sc/src/base/ManagementSimple.sol';

import {EIP712} from 'openzeppelin-contracts/contracts/utils/cryptography/EIP712.sol';

/**
 * @title AuthDelegator
 * @notice Records which {IAHV2Authenticator} contracts each owner delegated to authenticate the
 * orders of the owner
 * @dev The owner who delegates an authenticator accepts the authenticator as a check of the orders
 * of the owner. This contract checks only that the delegation exists.
 */
abstract contract AuthDelegator is IAuthDelegator, EIP712Nonce, ManagementSimple {
  /// @inheritdoc IAuthDelegator
  mapping(address owner => mapping(address authenticator => bool)) public authDelegated;

  /**
   * @param name EIP-712 domain name of every signature that this contract checks
   * @param version EIP-712 domain version
   */
  constructor(string memory name, string memory version) EIP712(name, version) {}

  /// @inheritdoc IAuthDelegator
  function updateDelegation(
    address owner,
    address authenticator,
    bool delegated,
    bytes calldata data,
    uint256 nonce,
    uint256 deadline,
    bytes calldata signature
  ) external payable {
    // This contract refuses a new delegation while it is paused. It accepts a withdrawal, so that
    // an owner can remove an authenticator during an incident.
    if (delegated) {
      _requireNotPaused();
    }

    if (block.timestamp > deadline) {
      revert DeadlinePassed(deadline, block.timestamp);
    }

    // The owner may pass an empty signature. An empty signature spends no nonce. Every other
    // caller must give the owner's signature over the {AuthDelegation}. This includes Multicall3
    // when it relays the call through `forwardCalls`. This contract checks any non-empty
    // signature, including one that the owner gives. The check spends `nonce` in the owner's
    // namespace.
    if (signature.length != 0 || owner != msg.sender) {
      bytes32 delegationHash =
        AuthDelegationLib.hash(owner, authenticator, delegated, data, nonce, deadline);
      if (!_verifySignature(owner, nonce, delegationHash, signature)) {
        revert InvalidDelegationSignature();
      }
    }

    // When a delegation has non-empty `data`, this contract passes `data` to
    // `initAuthentication`. That function takes no signature because the checks above
    // authenticate the owner. Withdrawing calls no authenticator. Therefore an authenticator that
    // reverts cannot prevent a withdrawal. A withdrawal leaves the state of the authenticator
    // unchanged.
    if (delegated && data.length > 0) {
      IAHV2Authenticator(authenticator).initAuthentication(owner, data);
    }
    authDelegated[owner][authenticator] = delegated;

    emit UpdateDelegation(owner, authenticator, delegated);
  }
}
