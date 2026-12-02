// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IKSAllowanceHubV2} from '../interfaces/IKSAllowanceHubV2.sol';
import {IAHV2Hook} from '../interfaces/base/IAHV2Hook.sol';

import {MallocBytesLib} from '../libraries/MallocBytesLib.sol';

import {AHV2Solution} from './AHV2Solution.sol';
import {CallParams, CallParamsLib} from './CallParams.sol';
import {ERC20Allowance, ERC20AllowanceLib} from './ERC20Allowance.sol';
import {ERC721Approval, ERC721ApprovalLib} from './ERC721Approval.sol';
import {HookParams, HookParamsLib} from './HookParams.sol';

import {ISignatureTransfer} from 'ks-common-sc/src/interfaces/ISignatureTransfer.sol';

import {EfficientHashLib} from 'solady/utils/EfficientHashLib.sol';

/**
 * @notice An owner's order to transfer assets and call callees, settled with data that a solver
 * chooses
 * @dev An {AHV2Solution} supplies the targets of the transfers of the order, the amounts of its
 * ERC20 transfers and the solver data of its calls. The hooks limit the result of the solution.
 * When `solutionApprover` is set, the `solutionApprover` must approve the solution.
 * @param owner Account from which the hub transfers the assets
 * @param authenticator Method of authorization for the order. The zero address requires the
 * owner's EIP-712 signature over the order. The owner may submit the order without a signature
 * instead. The Permit2 address requires the owner's Permit2 signature. Any other address is an
 * {IAHV2Authenticator} that the owner delegated. The hub calls the authenticator for every
 * submitter.
 * @param exclusiveCaller Account other than the owner that may submit the order. The zero address
 * allows any account to submit the order.
 * @param erc20Allowances ERC20 transfers from the owner. The solution specifies the target and the
 * amount of each transfer. The amount is at most the `amount` of the entry. Outside the Permit2
 * signature transfer flow, an order has at most 255 entries.
 * @param erc721Approvals ERC721 transfers from the owner. The solution specifies the target of
 * each transfer.
 * @param hooks At most 64 hooks. The hub calls the hooks before the assets move and after the
 * calls.
 * @param calls Calls to callees that the owner fixes. The hub runs each call with the entries of
 * `callValues` and `solverData` in the solution.
 * @param flags The high byte is the number of leading `erc20Allowances` that the hub draws from
 * the owner's Permit2 allowance. The hub draws the other entries from the owner's allowance to the
 * hub. The number is at most the number of entries. The Permit2 signature transfer flow does not
 * use or check the number. Bits `j` and `64 + j` select {IAHV2Hook-beforeSettlement} and
 * {IAHV2Hook-afterSettlement} for hook `j`. The hub ignores the other bits.
 * @param solutionApprover Account whose signature the solution requires. The zero address requires
 * no signature.
 * @param nonce When `authenticator` is the zero address, the hub spends the nonce in the owner's
 * namespace. The hub spends no nonce when the owner calls with empty authentication data and the
 * nonce is zero. When `authenticator` is the Permit2 address, the nonce is the Permit2 nonce.
 * Otherwise the authenticator spends the nonce.
 * @param expiration Last timestamp at which the order may settle
 * @param clientData Data for off-chain clients, emitted in {IKSAllowanceHubV2-SettleOrder}
 */
struct AHV2Order {
  address owner;
  address authenticator;
  address exclusiveCaller;
  ERC20Allowance[] erc20Allowances;
  ERC721Approval[] erc721Approvals;
  HookParams[] hooks;
  CallParams[] calls;
  uint256 flags;
  address solutionApprover;
  uint256 nonce;
  uint256 expiration;
  bytes clientData;
}

/**
 * @notice The struct that Permit2 hashes for a permit that also covers an order
 * @param permitted Tokens and amounts that the permit covers
 * @param spender Account that may transfer the tokens
 * @param nonce Permit2 nonce
 * @param deadline Last timestamp at which the spender may use the permit
 * @param order The order
 */
struct PermitBatchWitnessTransferFrom {
  ISignatureTransfer.TokenPermissions[] permitted;
  address spender;
  uint256 nonce;
  uint256 deadline;
  AHV2Order order;
}

using AHV2OrderLib for AHV2Order global;

library AHV2OrderLib {
  using CallParamsLib for CallParams[];
  using EfficientHashLib for bytes;
  using ERC20AllowanceLib for ERC20Allowance[];
  using ERC721ApprovalLib for ERC721Approval[];
  using HookParamsLib for HookParams[];
  using MallocBytesLib for uint256;

  // forgefmt: disable-next-item
  bytes32 internal constant AHV2_ORDER_TYPEHASH = keccak256(
    'AHV2Order(address owner,address authenticator,address exclusiveCaller'
    ',ERC20Allowance[] erc20Allowances,ERC721Approval[] erc721Approvals,HookParams[] hooks'
    ',CallParams[] calls,uint256 flags,address solutionApprover,uint256 nonce,uint256 expiration'
    ',bytes clientData)'
    'CallParams(address callee,bytes ownerData)'
    'ERC20Allowance(address token,uint160 amount)'
    'ERC721Approval(address token,uint256 tokenId)'
    'HookParams(address hook,bytes data)'
  );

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

  /// @dev Largest number of hooks in an order
  uint256 internal constant MAX_HOOKS = 64;

  /// @dev Offset in {AHV2Order-flags} of the bits that select {IAHV2Hook-afterSettlement}
  uint256 internal constant AFTER_SETTLEMENT_HOOKS_OFFSET = 64;

  /// @dev Offset of the high byte of {AHV2Order-flags}. The byte is the number of leading ERC20
  /// transfers that the hub draws from the owner's Permit2 allowance.
  uint256 internal constant PERMIT2_TRANSFERS_OFFSET = 248;

  /// @dev EIP-712 hash of the order
  function hash(AHV2Order calldata order) internal pure returns (bytes32) {
    return keccak256(
      abi.encode(
        AHV2_ORDER_TYPEHASH,
        order.owner,
        order.authenticator,
        order.exclusiveCaller,
        order.erc20Allowances.hash(),
        order.erc721Approvals.hash(),
        order.hooks.hash(),
        order.calls.hash(),
        order.flags,
        order.solutionApprover,
        order.nonce,
        order.expiration,
        order.clientData.hashCalldata()
      )
    );
  }

  /**
   * @dev Transfers the ERC20 tokens of the order, as `solution` specifies, with a Permit2
   * signature transfer at `permit2`. `signature` is the owner's signature over the permit. When
   * the caller is not the owner, the permit also covers the order with hash `orderHash`.
   */
  function executeSignatureTransfer(
    AHV2Order calldata order,
    bytes32 orderHash,
    AHV2Solution calldata solution,
    bytes calldata signature,
    address permit2
  ) internal {
    ISignatureTransfer.PermitBatchTransferFrom memory permit =
      order.erc20Allowances.toPermitBatchTransferFrom(order.nonce, order.expiration);
    ISignatureTransfer.SignatureTransferDetails[] memory details =
      order.erc20Allowances.toSignatureTransferDetails(solution.erc20Targets, solution.erc20Amounts);

    if (msg.sender == order.owner) {
      ISignatureTransfer(permit2).permitTransferFrom(permit, details, order.owner, signature);
    } else {
      ISignatureTransfer(permit2)
        .permitWitnessTransferFrom(
          permit, details, order.owner, orderHash, PERMIT2_ORDER_TYPE_STRING, signature
        );
    }
  }

  /// @dev Calls `beforeSettlement` on each hook whose bit is set in `order.flags`. Returns the
  /// results in hook order. Each hook whose bit is not set has an empty result. Reverts when the
  /// order has more than 64 hooks.
  function beforeSettlement(
    AHV2Order calldata order,
    bytes32 orderHash,
    AHV2Solution calldata solution
  ) internal returns (bytes[] memory results) {
    HookParams[] calldata hooks = order.hooks;
    if (hooks.length > MAX_HOOKS) {
      revert IKSAllowanceHubV2.TooManyHooks(hooks.length);
    }
    uint256 flags = order.flags;
    results = hooks.length.mallocBytes();

    for (uint256 i = 0; i < hooks.length; i++) {
      HookParams calldata params = hooks[i];
      if ((flags >> i) & 1 != 0) {
        results[i] = IAHV2Hook(params.hook).beforeSettlement(order, orderHash, solution, i);
      } else {
        results[i] = new bytes(0);
      }
    }
  }

  /// @dev Calls `afterSettlement` on each hook whose bit is set in `order.flags`. The call passes
  /// the result of the `beforeSettlement` of that hook.
  function afterSettlement(
    AHV2Order calldata order,
    bytes32 orderHash,
    AHV2Solution calldata solution,
    bytes[] memory beforeSettlementResults
  ) internal {
    HookParams[] calldata hooks = order.hooks;
    uint256 flags = order.flags >> AFTER_SETTLEMENT_HOOKS_OFFSET;

    for (uint256 i = 0; i < hooks.length; i++) {
      HookParams calldata params = hooks[i];
      if ((flags >> i) & 1 != 0) {
        IAHV2Hook(params.hook)
          .afterSettlement(order, orderHash, solution, i, beforeSettlementResults[i]);
      }
    }
  }
}
