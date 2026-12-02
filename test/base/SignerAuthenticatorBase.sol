// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {HubBase} from './HubBase.sol';
import {SchemaHash} from './SchemaHash.sol';

import {SignerAuthenticatorMock} from '../mocks/SignerAuthenticatorMock.sol';

import {AHV2Order} from '../../src/types/AHV2Order.sol';

/**
 * @title SignerAuthenticatorBase
 * @notice Contract base for the hub test batches that use the delegated-authentication path. It
 * deploys {SignerAuthenticatorMock} for the hub and builds the approvals and the order signatures
 * that the mock accepts.
 * @dev As in {HubBase}, this contract assembles every digest from literals that it writes out.
 */
abstract contract SignerAuthenticatorBase is HubBase {
  /// @dev Transcribed from {SignerAuthenticatorMock} and never imported
  bytes32 internal constant SIGNER_UPDATE_TYPEHASH =
    keccak256('SignerUpdate(address owner,bytes data,uint256 nonce,uint256 deadline)');

  SignerAuthenticatorMock internal authenticator;

  /// @dev The account that the owner approves at the authenticator, and the private key of the
  /// account
  address internal signer;
  uint256 internal signerPk;

  function setUp() public virtual override {
    super.setUp();

    authenticator = new SignerAuthenticatorMock(address(hub));
    vm.label(address(authenticator), 'authenticator');

    (signer, signerPk) = makeAddrAndKey('signer');
  }

  /// @dev The EIP-712 domain separator of the authenticator
  function _authenticatorDomain() internal view returns (bytes32) {
    return lDomainSeparator('AHV2 Signer Authenticator Mock', '1', address(authenticator));
  }

  /// @dev The payload that `initAuthentication` reads
  function _encodeSigner(address orderSigner) internal pure returns (bytes memory) {
    return abi.encode(orderSigner);
  }

  /// @dev The `updateAuthentication` payload that approves `orderSigner`
  function _approveSigner(address orderSigner) internal pure returns (bytes memory) {
    return abi.encode(orderSigner, true);
  }

  /// @dev The signature of the owner over a decision about `orderSigner`
  function _signSignerUpdate(address orderSigner, bool approved, uint256 nonce, uint256 deadline)
    internal
    view
    returns (bytes memory)
  {
    return _sign(
      ownerKey,
      lTypedDataHash(
        _authenticatorDomain(),
        keccak256(
          abi.encode(
            SIGNER_UPDATE_TYPEHASH,
            owner,
            keccak256(abi.encode(orderSigner, approved)),
            nonce,
            deadline
          )
        )
      )
    );
  }

  /// @dev Approves `orderSigner` through the hub. The hub calls `initAuthentication` on the
  /// authenticator.
  function _delegateSignerThroughHub(address orderSigner) internal {
    vm.prank(owner);
    hub.updateDelegation(
      owner,
      address(authenticator),
      true,
      _encodeSigner(orderSigner),
      0,
      vm.getBlockTimestamp() + 1 days,
      ''
    );
  }

  /// @dev The `authenticationData` that the authenticator reads
  function _authData(address orderSigner, bytes memory signature)
    internal
    pure
    returns (bytes memory)
  {
    return abi.encode(orderSigner, signature);
  }

  /// @dev The authentication data for an order signed with `signingKey`
  function _orderAuthData(AHV2Order memory order, address orderSigner, uint256 signingKey)
    internal
    view
    returns (bytes memory)
  {
    return _authData(
      orderSigner,
      _sign(signingKey, lTypedDataHash(_authenticatorDomain(), SchemaHash.ahv2Order(order)))
    );
  }
}
