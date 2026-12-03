// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {ERC20} from 'openzeppelin-contracts/contracts/token/ERC20/ERC20.sol';
import {ERC721} from 'openzeppelin-contracts/contracts/token/ERC721/ERC721.sol';
import {ECDSA} from 'openzeppelin-contracts/contracts/utils/cryptography/ECDSA.sol';
import {EIP712} from 'openzeppelin-contracts/contracts/utils/cryptography/EIP712.sol';
import {
  SignatureChecker
} from 'openzeppelin-contracts/contracts/utils/cryptography/SignatureChecker.sol';

/**
 * @title PermitTokenMocks
 * @notice The non-standard permit types that `forwardCalls` relays, in addition to the plain
 * EIP-2612 permit of {ERC20Mock}. Each `permit` here recovers a real EIP-712 signature over its
 * arguments in a fixed order. If a call has its arguments in the wrong order, the recovered signer
 * is different and the call fails.
 * @dev The type strings below come from the DAI permit and the ERC-721 permit drafts. The tests
 * sign against their own copies and never against these strings.
 */

/**
 * @notice The eight-argument permit that DAI defines, with a boolean `allowed` instead of an amount
 * @dev `allowed` sets the allowance to the maximum or to zero. The nonce is a counter for each
 * holder. The payload carries the nonce, and the token does not look it up.
 */
contract ERC20DaiPermitMock is ERC20, EIP712 {
  error DaiPermitExpired();
  error DaiPermitInvalidNonce();
  error DaiPermitInvalidSignature();

  bytes32 private constant PERMIT_TYPEHASH =
    keccak256('Permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed)');

  mapping(address holder => uint256 nonce) public nonces;

  constructor(string memory name) ERC20(name, 'DAIP') EIP712(name, '1') {}

  function mint(address to, uint256 amount) external {
    _mint(to, amount);
  }

  function DOMAIN_SEPARATOR() external view returns (bytes32) {
    return _domainSeparatorV4();
  }

  function permit(
    address holder,
    address spender,
    uint256 nonce,
    uint256 expiry,
    bool allowed,
    uint8 v,
    bytes32 r,
    bytes32 s
  ) external {
    require(expiry == 0 || block.timestamp <= expiry, DaiPermitExpired());
    require(nonce == nonces[holder]++, DaiPermitInvalidNonce());

    bytes32 digest = _hashTypedDataV4(
      keccak256(abi.encode(PERMIT_TYPEHASH, holder, spender, nonce, expiry, allowed))
    );
    require(ECDSA.recover(digest, v, r, s) == holder, DaiPermitInvalidSignature());

    _approve(holder, spender, allowed ? type(uint256).max : 0);
  }
}

/// @notice ERC-721 permit that Uniswap v3 defines: `(spender, tokenId, deadline, v, r, s)`
contract ERC721PermitV3Mock is ERC721, EIP712 {
  error PermitExpired();
  error InvalidPermitSignature();

  bytes32 private constant PERMIT_TYPEHASH =
    keccak256('Permit(address spender,uint256 tokenId,uint256 nonce,uint256 deadline)');

  /// @dev One counter for each token, as the v3 position manager does
  mapping(uint256 tokenId => uint256) public nonces;

  constructor() ERC721('V3 Permit NFT', 'V3P') EIP712('V3 Permit NFT', '1') {}

  function mint(address to, uint256 tokenId) external {
    _mint(to, tokenId);
  }

  function permit(address spender, uint256 tokenId, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
    external
    payable
  {
    require(block.timestamp <= deadline, PermitExpired());

    address tokenOwner = ownerOf(tokenId);
    bytes32 digest = _hashTypedDataV4(
      keccak256(abi.encode(PERMIT_TYPEHASH, spender, tokenId, nonces[tokenId]++, deadline))
    );

    require(ECDSA.recover(digest, v, r, s) == tokenOwner, InvalidPermitSignature());

    _approve(spender, tokenId, address(0));
  }
}

/// @notice ERC-721 permit that Uniswap v4 defines: `(spender, tokenId, deadline, nonce,
/// signature)`
contract ERC721PermitV4Mock is ERC721, EIP712 {
  error PermitExpired();
  error NonceAlreadyUsed();
  error InvalidPermitSignature();

  bytes32 private constant PERMIT_TYPEHASH =
    keccak256('Permit(address spender,uint256 tokenId,uint256 nonce,uint256 deadline)');

  /// @dev Unordered nonces for each owner. The payload carries the nonce, and the token does not
  /// read a counter.
  mapping(address owner => mapping(uint256 nonce => bool)) public nonceUsed;

  constructor() ERC721('V4 Permit NFT', 'V4P') EIP712('V4 Permit NFT', '1') {}

  function mint(address to, uint256 tokenId) external {
    _mint(to, tokenId);
  }

  function permit(
    address spender,
    uint256 tokenId,
    uint256 deadline,
    uint256 nonce,
    bytes calldata signature
  ) external payable {
    require(block.timestamp <= deadline, PermitExpired());

    address tokenOwner = ownerOf(tokenId);
    require(!nonceUsed[tokenOwner][nonce], NonceAlreadyUsed());
    nonceUsed[tokenOwner][nonce] = true;

    bytes32 digest =
      _hashTypedDataV4(keccak256(abi.encode(PERMIT_TYPEHASH, spender, tokenId, nonce, deadline)));

    require(
      SignatureChecker.isValidSignatureNow(tokenOwner, digest, signature), InvalidPermitSignature()
    );

    _approve(spender, tokenId, address(0));
  }
}

/**
 * @notice A token mock whose EIP-2612 `permit` calls back into the hub before it returns
 * @dev A relayed permit can start an order while the batch that relays the permit still runs. This
 * is by design. `forwardCalls` moves no assets of its own, and every payload that it relays
 * authorizes itself.
 * @dev This mock makes the callback observable. The mock ignores the permit arguments, because the
 * test checks the callback and not a signature.
 */
contract ReentrantPermitMock {
  address public immutable HUB;

  bytes public reentryCalldata;
  uint256 public permitCount;

  constructor(address hub) {
    HUB = hub;
  }

  function setReentry(bytes calldata data) external {
    reentryCalldata = data;
  }

  function permit(address, address, uint256, uint256, uint8, bytes32, bytes32) external {
    permitCount++;

    (bool ok, bytes memory ret) = HUB.call(reentryCalldata);
    if (!ok) {
      assembly ('memory-safe') {
        revert(add(ret, 0x20), mload(ret))
      }
    }
  }
}

/**
 * @notice A token mock whose EIP-2612 `permit` records the `msg.sender` it was called by
 * @dev The mock ignores the permit arguments, because the test checks the caller that a relayed
 * call observes.
 */
contract CallerRecorderMock {
  address public lastCaller;
  uint256 public permitCount;

  function permit(address, address, uint256, uint256, uint8, bytes32, bytes32) external {
    lastCaller = msg.sender;
    permitCount++;
  }
}
