// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IAHV2Authenticator} from '../../src/interfaces/base/IAHV2Authenticator.sol';

import {EIP712Nonce} from '../../src/base/EIP712Nonce.sol';

import {AHV2Order} from '../../src/types/AHV2Order.sol';
import {AHV2Solution} from '../../src/types/AHV2Solution.sol';

import {EIP712} from 'openzeppelin-contracts/contracts/utils/cryptography/EIP712.sol';
import {
  SignatureChecker
} from 'openzeppelin-contracts/contracts/utils/cryptography/SignatureChecker.sol';

/**
 * @title SignerAuthenticatorMock
 * @notice Test authenticator that accepts an order that an address signs when the owner of the
 * order approved that address
 * @dev The mock verifies signatures over EIP-712 digests in the domain of this contract.
 * @dev An order spends `order.nonce` in the namespace of the signer. A signed update spends `nonce`
 * in the namespace of the owner.
 */
contract SignerAuthenticatorMock is IAHV2Authenticator, EIP712Nonce {
  bytes32 internal constant SIGNER_UPDATE_TYPEHASH =
    keccak256('SignerUpdate(address owner,bytes data,uint256 nonce,uint256 deadline)');

  /// @notice The caller is not the hub set at construction
  error CallerNotAuthorized(address caller);

  /// @notice The update's deadline has passed
  error DeadlinePassed(uint256 deadline, uint256 currentTime);

  /// @notice The owner's signature over the update is not valid
  error InvalidUpdateSignature();

  /// @notice The signer's signature over the order is not valid
  error InvalidOrderSignature();

  /// @notice The owner did not approve the signer, or revoked the approval
  error SignerNotApproved(address owner, address signer);

  /// @notice Emitted when `owner` approves or revokes `signer`
  event UpdateSigner(address indexed owner, address indexed signer, bool approved);

  /// @notice Whether `owner` has approved `signer` to sign its orders
  mapping(address owner => mapping(address signer => bool)) public approvedSigners;

  address internal immutable HUB;

  /// @param hub The only address whose authentication requests this contract accepts
  constructor(address hub) EIP712('AHV2 Signer Authenticator Mock', '1') {
    HUB = hub;
  }

  /// @dev Restricts the function to the hub
  modifier onlyHub() {
    if (msg.sender != HUB) {
      revert CallerNotAuthorized(msg.sender);
    }
    _;
  }

  /**
   * @inheritdoc IAHV2Authenticator
   * @dev `data` is `abi.encode(address signer)`. The mock approves this signer
   */
  function initAuthentication(address owner, bytes calldata data) external onlyHub {
    _updateSigner(owner, abi.decode(data, (address)), true);
  }

  /**
   * @inheritdoc IAHV2Authenticator
   * @dev `data` is `abi.encode(address signer, bool approved)`.
   * @dev When the caller is not `owner`, `signature` must be the owner's signature over
   * `SignerUpdate(address owner,bytes data,uint256 nonce,uint256 deadline)`, and `nonce` is spent
   * in the owner's namespace. When the caller is `owner`, `signature` is not read.
   */
  function updateAuthentication(
    address owner,
    bytes calldata data,
    uint256 nonce,
    uint256 deadline,
    bytes calldata signature
  ) external {
    if (block.timestamp > deadline) {
      revert DeadlinePassed(deadline, block.timestamp);
    }

    (address signer, bool approved) = abi.decode(data, (address, bool));
    if (msg.sender != owner) {
      bytes32 updateHash =
        keccak256(abi.encode(SIGNER_UPDATE_TYPEHASH, owner, keccak256(data), nonce, deadline));
      if (!_verifySignature(owner, nonce, updateHash, signature)) {
        revert InvalidUpdateSignature();
      }
    }
    _updateSigner(owner, signer, approved);
  }

  /**
   * @inheritdoc IAHV2Authenticator
   * @dev `data` is `abi.encode(address signer, bytes signature)`. The solution is not read.
   */
  function authenticate(
    AHV2Order calldata order,
    bytes32 orderHash,
    AHV2Solution calldata,
    bytes calldata data
  ) external onlyHub {
    _authenticate(order.owner, order.nonce, orderHash, data);
  }

  /// @dev Records the decision of the owner about one signer
  function _updateSigner(address owner, address signer, bool approved) private {
    approvedSigners[owner][signer] = approved;
    emit UpdateSigner(owner, signer, approved);
  }

  /// @dev Checks that `owner` approved the signer in `data` and that the signer signed the order
  /// with hash `orderHash`. Spends `nonce` in the namespace of the signer.
  function _authenticate(address owner, uint256 nonce, bytes32 orderHash, bytes calldata data)
    private
  {
    (address signer, bytes memory signature) = abi.decode(data, (address, bytes));
    if (!approvedSigners[owner][signer]) {
      revert SignerNotApproved(owner, signer);
    }
    _useUnorderedNonce(signer, nonce);
    if (!SignatureChecker.isValidSignatureNow(signer, _hashTypedDataV4(orderHash), signature)) {
      revert InvalidOrderSignature();
    }
  }
}
