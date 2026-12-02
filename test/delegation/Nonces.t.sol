// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {SignerAuthenticatorBase} from 'test/base/SignerAuthenticatorBase.sol';

import {IUnorderedNonce} from 'src/interfaces/base/IUnorderedNonce.sol';

/**
 * @title NoncesTest
 * @notice NONCE-01..05 and NONCE-FUZZ — the unordered bitmap
 * @dev A nonce has a word index in its top bits and a bit position in its low byte. The hub
 * accepts nonces in any order. The boundary cases test the split between the word and the bit.
 */
contract NoncesTest is SignerAuthenticatorBase {
  // -------------------------------------------------------------------------------------------
  // NONCE — the unordered bitmap
  // -------------------------------------------------------------------------------------------

  /// NONCE-01 / NONCE-FUZZ — revoking any nonce sets exactly the bit at its position
  function testFuzz_NONCE_FUZZ_revokeSetsExactlyOneBit(uint256 nonce) public {
    vm.expectEmit(address(hub));
    emit IUnorderedNonce.RevokeNonce(lNonceKey(owner), nonce);
    vm.prank(owner);
    hub.revokeNonce(nonce);

    assertEq(hub.nonces(lNonceKey(owner), nonce >> 8), 1 << (nonce & 0xff), 'exact bit');
    // The next word does not change
    assertEq(hub.nonces(lNonceKey(owner), (nonce >> 8) + 1), 0, 'neighbouring word clean');
  }

  /// NONCE-01 — revoking nonces 0, 255, 256 and the maximum sets one bit each in the right word
  function test_NONCE_01_bitmapBoundaries() public {
    uint256[4] memory nonces = [uint256(0), 255, 256, type(uint256).max];

    for (uint256 i = 0; i < nonces.length; i++) {
      vm.prank(owner);
      hub.revokeNonce(nonces[i]);

      // Nonces 0 and 255 share word 0, so the test asserts the bit and not the whole word
      uint256 bit = 1 << (nonces[i] & 0xff);
      assertEq(hub.nonces(lNonceKey(owner), nonces[i] >> 8) & bit, bit, 'boundary bit set');
    }

    // Nonces 0 and 256 have the same bit position but are in different words
    assertEq(hub.nonces(lNonceKey(owner), 0), (1 << 0) | (1 << 255), 'word 0 holds 0 and 255');
    assertEq(hub.nonces(lNonceKey(owner), 1), 1 << 0, 'word 1 holds 256');
  }

  /// NONCE-04 — revoking twice reverts
  function test_NONCE_04_doubleRevoke() public {
    vm.startPrank(owner);
    hub.revokeNonce(9);
    vm.expectRevert(
      abi.encodeWithSelector(IUnorderedNonce.NonceAlreadyUsed.selector, lNonceKey(owner), 9)
    );
    hub.revokeNonce(9);
    vm.stopPrank();
  }

  /// NONCE-05 — the hub and the authenticator keep separate bitmaps
  function test_NONCE_05_hubAndAuthenticatorAreIndependent() public {
    vm.expectEmit(address(hub));
    emit IUnorderedNonce.RevokeNonce(lNonceKey(owner), 3);
    vm.prank(owner);
    hub.revokeNonce(3);

    vm.expectEmit(address(authenticator));
    emit IUnorderedNonce.RevokeNonce(lNonceKey(owner), 3);
    vm.prank(owner);
    authenticator.revokeNonce(3);

    assertEq(hub.nonces(lNonceKey(owner), 0), 1 << 3);
    assertEq(authenticator.nonces(lNonceKey(owner), 0), 1 << 3);

    // A spent nonce on one side is not spent on the other side
    vm.prank(owner);
    vm.expectRevert(
      abi.encodeWithSelector(IUnorderedNonce.NonceAlreadyUsed.selector, lNonceKey(owner), 3)
    );
    hub.revokeNonce(3);
  }
}
