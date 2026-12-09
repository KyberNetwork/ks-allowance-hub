// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IKSAllowanceHubV2} from '../interfaces/IKSAllowanceHubV2.sol';

import {ERC20Transfer} from './ERC20Transfer.sol';

import {IAllowanceTransfer} from 'ks-common-sc/src/interfaces/IAllowanceTransfer.sol';
import {ICommon} from 'ks-common-sc/src/interfaces/ICommon.sol';
import {ISignatureTransfer} from 'ks-common-sc/src/interfaces/ISignatureTransfer.sol';

import {TokenHelper} from 'ks-common-sc/src/libraries/token/TokenHelper.sol';

import {EfficientHashLib} from 'solady/utils/EfficientHashLib.sol';

/**
 * @notice One ERC20 transfer of an order. The transfer moves an amount of `token` from the owner.
 * @dev The order does not specify the target or the amount of the transfer. The
 * {AHV2Solution} specifies a target and an amount for each transfer. The amount of the transfer
 * is at most `amount`.
 * @param token The ERC20 token
 * @param amount Largest amount that the transfer sends in one settlement. The type of `amount`
 * matches the type of a Permit2 allowance.
 */
struct ERC20Allowance {
  address token;
  uint160 amount;
}

using ERC20AllowanceLib for ERC20Allowance global;

library ERC20AllowanceLib {
  using EfficientHashLib for *;
  using TokenHelper for address;

  bytes32 internal constant ERC20_ALLOWANCE_TYPEHASH =
    keccak256('ERC20Allowance(address token,uint160 amount)');

  /// @dev Largest number of ERC20 transfers in an order outside the Permit2 signature transfer flow
  uint256 internal constant MAX_ERC20S = 255;

  /// @dev Offset of the high byte of {AHV2Order-flags}. The byte is the number of leading ERC20
  /// transfers that the hub draws from the owner's Permit2 allowance.
  uint256 internal constant PERMIT2_TRANSFERS_OFFSET = 248;

  // forgefmt: disable-next-item
  /// @dev Completes Permit2's `PermitBatchWitnessTransferFrom` type stub with the order
  string internal constant PERMIT2_ORDER_TYPE_STRING =
    'AHV2Order order)'
    'AHV2Order(address owner,address authenticator,address exclusiveCaller'
    ',ERC20Allowance[] erc20Allowances,ERC721Approval[] erc721Approvals,HookParams[] hooks'
    ',CallParams[] calls,uint256 flags,address solutionApprover,uint256 nonce,uint256 expiration'
    ',bytes clientData)'
    'CallParams(address callee,bytes ownerData)'
    'ERC20Allowance(address token,uint160 amount)'
    'ERC721Approval(address token,uint256 tokenId)'
    'HookParams(address hook,bytes data)'
    'TokenPermissions(address token,uint256 amount)';

  /// @dev EIP-712 hash of one allowance
  function hash(ERC20Allowance calldata self) internal pure returns (bytes32 digest) {
    bytes32 typehash = ERC20_ALLOWANCE_TYPEHASH;
    assembly ('memory-safe') {
      let fmp := mload(0x40)
      mstore(fmp, typehash)
      calldatacopy(add(fmp, 0x20), self, 0x40)
      digest := keccak256(fmp, 0x60)
    }
  }

  /// @dev EIP-712 hash of the array. The result is the hash of the concatenated member hashes.
  function hash(ERC20Allowance[] calldata allowances) internal pure returns (bytes32) {
    bytes32[] memory allowanceHashes = allowances.length.malloc();
    for (uint256 i = 0; i < allowances.length; i++) {
      allowanceHashes[i] = hash(allowances[i]);
    }

    return allowanceHashes.hash();
  }

  /**
   * @dev Transfers `amounts[i]` of each allowance from `owner` to `targets[i]`. The high byte of
   * `flags` is the number of leading allowances that move through the owner's Permit2 allowances
   * at `permit2`. The other allowances move through the owner's allowances to this contract.
   * @dev Reverts in each of these cases:
   * - The number of allowances is above 255.
   * - The high byte of `flags` exceeds the number of allowances.
   * - An amount exceeds its allowance.
   */
  function executeAllowanceTransfer(
    ERC20Allowance[] calldata allowances,
    address owner,
    address[] calldata targets,
    uint160[] calldata amounts,
    uint256 flags,
    address permit2
  ) internal {
    if (allowances.length > MAX_ERC20S) {
      revert IKSAllowanceHubV2.TooManyERC20s(allowances.length);
    }

    uint256 numPermit2Transfers = flags >> PERMIT2_TRANSFERS_OFFSET;
    if (numPermit2Transfers > allowances.length) {
      revert IKSAllowanceHubV2.TooManyPermit2Transfers(numPermit2Transfers, allowances.length);
    }

    // The first `numPermit2Transfers` allowances move in one Permit2 call. The function makes no
    // call when `numPermit2Transfers` is zero.
    if (numPermit2Transfers > 0) {
      IAllowanceTransfer.AllowanceTransferDetails[] memory details;
      bytes32[] memory buffer = numPermit2Transfers.malloc();
      assembly ('memory-safe') {
        details := buffer
      }

      for (uint256 i = 0; i < numPermit2Transfers; i++) {
        ERC20Allowance calldata allowance = allowances[i];
        _checkAmount(i, amounts[i], allowance.amount);

        details[i] = IAllowanceTransfer.AllowanceTransferDetails({
          from: owner, to: targets[i], token: allowance.token, amount: amounts[i]
        });
      }

      IAllowanceTransfer(permit2).transferFrom(details);
    }

    for (uint256 i = numPermit2Transfers; i < allowances.length; i++) {
      ERC20Allowance calldata allowance = allowances[i];
      _checkAmount(i, amounts[i], allowance.amount);

      allowance.token.safeTransferFrom(owner, targets[i], amounts[i]);
    }
  }

  /**
   * @dev Transfers `amounts[i]` of each allowance from `owner` to `targets[i]` with a Permit2
   * signature transfer at `permit2`. The permit has nonce `nonce` and deadline `deadline`.
   * `signature` is the owner's signature over the permit. When the caller is not `owner`, the
   * permit also covers the order with hash `orderHash`.
   */
  function executeSignatureTransfer(
    ERC20Allowance[] calldata allowances,
    address owner,
    address[] calldata targets,
    uint160[] calldata amounts,
    bytes32 orderHash,
    uint256 nonce,
    uint256 deadline,
    bytes calldata signature,
    address permit2
  ) internal {
    ISignatureTransfer.PermitBatchTransferFrom memory permit =
      toPermitBatchTransferFrom(allowances, nonce, deadline);
    ISignatureTransfer.SignatureTransferDetails[] memory details =
      toSignatureTransferDetails(allowances, targets, amounts);

    if (msg.sender == owner) {
      ISignatureTransfer(permit2).permitTransferFrom(permit, details, owner, signature);
    } else {
      ISignatureTransfer(permit2)
        .permitWitnessTransferFrom(
          permit, details, owner, orderHash, PERMIT2_ORDER_TYPE_STRING, signature
        );
    }
  }

  /// @dev Converts the allowances into transfers. Each transfer has `targets[i]` and
  /// `amounts[i]`. Reverts unless there is one target and one amount for each allowance.
  function toTransfers(
    ERC20Allowance[] calldata allowances,
    address[] calldata targets,
    uint160[] calldata amounts
  ) internal pure returns (ERC20Transfer[] memory transfers) {
    if (targets.length != allowances.length || amounts.length != allowances.length) {
      revert ICommon.MismatchedArrayLengths();
    }

    bytes32[] memory buffer = allowances.length.malloc();
    assembly ('memory-safe') {
      transfers := buffer
    }
    for (uint256 i = 0; i < allowances.length; i++) {
      transfers[i] =
        ERC20Transfer({token: allowances[i].token, target: targets[i], amount: amounts[i]});
    }
  }

  /// @dev Converts the allowances into a Permit2 batch permit
  function toPermitBatchTransferFrom(
    ERC20Allowance[] calldata allowances,
    uint256 nonce,
    uint256 deadline
  ) internal pure returns (ISignatureTransfer.PermitBatchTransferFrom memory permit) {
    ISignatureTransfer.TokenPermissions[] memory permitted;
    bytes32[] memory buffer = allowances.length.malloc();
    assembly ('memory-safe') {
      permitted := buffer
    }

    permit.permitted = permitted;
    permit.nonce = nonce;
    permit.deadline = deadline;

    for (uint256 i = 0; i < allowances.length; i++) {
      ERC20Allowance calldata allowance = allowances[i];
      permit.permitted[i] =
        ISignatureTransfer.TokenPermissions({token: allowance.token, amount: allowance.amount});
    }
  }

  /// @dev Converts the allowances into Permit2 signature transfer details. Each detail requests
  /// `amounts[i]` for `targets[i]`. Reverts when an amount exceeds its allowance.
  function toSignatureTransferDetails(
    ERC20Allowance[] calldata allowances,
    address[] calldata targets,
    uint160[] calldata amounts
  ) internal pure returns (ISignatureTransfer.SignatureTransferDetails[] memory details) {
    bytes32[] memory buffer = allowances.length.malloc();
    assembly ('memory-safe') {
      details := buffer
    }
    for (uint256 i = 0; i < allowances.length; i++) {
      _checkAmount(i, amounts[i], allowances[i].amount);
      details[i] =
        ISignatureTransfer.SignatureTransferDetails({to: targets[i], requestedAmount: amounts[i]});
    }
  }

  /// @dev Reverts when the amount at `index` exceeds the allowance of its transfer
  function _checkAmount(uint256 index, uint160 amount, uint160 allowance) private pure {
    if (amount > allowance) {
      revert IKSAllowanceHubV2.ERC20AllowanceExceeded(index, amount, allowance);
    }
  }
}
