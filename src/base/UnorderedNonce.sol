// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IUnorderedNonce} from '../interfaces/base/IUnorderedNonce.sol';

/**
 * @title UnorderedNonce
 * @notice Bitmap of spent nonces, like Permit2. A signer may spend nonces in any order.
 * @dev A namespace groups nonces. A namespace identifies the signer of the data that a nonce
 * protects. A namespace is an account's address as a 32-byte word or the credential hash of a key.
 */
abstract contract UnorderedNonce is IUnorderedNonce {
  /// @inheritdoc IUnorderedNonce
  mapping(bytes32 namespace => mapping(uint256 word => uint256 bitmap)) public nonces;

  /// @dev Same as {_useUnorderedNonce}, in the namespace of an account
  function _useUnorderedNonce(address account, uint256 nonce) internal {
    _useUnorderedNonce(bytes32(uint256(uint160(account))), nonce);
  }

  /// @dev The top bits of a nonce are a word index. The low byte of a nonce is a bit position.
  function _useUnorderedNonce(bytes32 namespace, uint256 nonce) internal {
    uint256 wordPos = nonce >> 8;
    // forge-lint: disable-next-line(unsafe-typecast)
    uint256 bitPos = uint8(nonce);

    uint256 bit = 1 << bitPos;
    // The XOR clears a bit that is already set. Therefore a clear bit after the XOR means that the
    // nonce was spent before.
    uint256 flipped = nonces[namespace][wordPos] ^= bit;
    if (flipped & bit == 0) {
      revert NonceAlreadyUsed(namespace, nonce);
    }
  }

  /// @inheritdoc IUnorderedNonce
  function revokeNonce(uint256 nonce) external payable {
    _useUnorderedNonce(msg.sender, nonce);

    emit RevokeNonce(bytes32(uint256(uint160(msg.sender))), nonce);
  }
}
