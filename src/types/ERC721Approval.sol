// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {ERC721Transfer} from './ERC721Transfer.sol';

import {ICommon} from 'ks-common-sc/src/interfaces/ICommon.sol';

import {IERC721} from 'openzeppelin-contracts/contracts/token/ERC721/IERC721.sol';

import {EfficientHashLib} from 'solady/utils/EfficientHashLib.sol';

/**
 * @notice One ERC721 transfer of an order. The transfer moves a token from the owner.
 * @dev The order does not specify the target of the transfer. The {AHV2Solution} specifies
 * one target for each transfer.
 * @param token The ERC721 contract
 * @param tokenId ID of the token that the hub transfers
 */
struct ERC721Approval {
  address token;
  uint256 tokenId;
}

using ERC721ApprovalLib for ERC721Approval global;

library ERC721ApprovalLib {
  using EfficientHashLib for *;

  bytes32 internal constant ERC721_APPROVAL_TYPEHASH =
    keccak256('ERC721Approval(address token,uint256 tokenId)');

  /// @dev EIP-712 hash of one approval
  function hash(ERC721Approval calldata self) internal pure returns (bytes32 digest) {
    bytes32 typehash = ERC721_APPROVAL_TYPEHASH;
    assembly ('memory-safe') {
      let fmp := mload(0x40)
      mstore(fmp, typehash)
      calldatacopy(add(fmp, 0x20), self, 0x40)
      digest := keccak256(fmp, 0x60)
    }
  }

  /// @dev EIP-712 hash of the array. The result is the hash of the concatenated member hashes.
  function hash(ERC721Approval[] calldata approvals) internal pure returns (bytes32) {
    bytes32[] memory approvalHashes = approvals.length.malloc();
    for (uint256 i = 0; i < approvals.length; i++) {
      approvalHashes[i] = hash(approvals[i]);
    }

    return approvalHashes.hash();
  }

  /// @dev Transfers each token from `owner` to the target at the same index
  function execute(ERC721Approval[] calldata approvals, address owner, address[] calldata targets)
    internal
  {
    for (uint256 i = 0; i < approvals.length; i++) {
      ERC721Approval calldata approval = approvals[i];
      IERC721(approval.token).safeTransferFrom(owner, targets[i], approval.tokenId);
    }
  }

  /// @dev Converts the approvals into transfers. Each transfer has the target at the same index.
  /// Reverts unless there is one target for each approval.
  function toTransfers(ERC721Approval[] calldata approvals, address[] calldata targets)
    internal
    pure
    returns (ERC721Transfer[] memory transfers)
  {
    if (targets.length != approvals.length) {
      revert ICommon.MismatchedArrayLengths();
    }

    bytes32[] memory buffer = approvals.length.malloc();
    assembly ('memory-safe') {
      transfers := buffer
    }

    for (uint256 i = 0; i < approvals.length; i++) {
      ERC721Approval calldata approval = approvals[i];
      transfers[i] =
        ERC721Transfer({token: approval.token, tokenId: approval.tokenId, target: targets[i]});
    }
  }
}
