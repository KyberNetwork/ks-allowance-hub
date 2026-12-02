// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {AHV2Order} from '../types/AHV2Order.sol';
import {AHV2Solution} from '../types/AHV2Solution.sol';
import {ERC20Transfer} from '../types/ERC20Transfer.sol';
import {ERC721Transfer} from '../types/ERC721Transfer.sol';
import {NativeTransfer} from '../types/NativeTransfer.sol';

import {IMulticall3} from 'forge-std/interfaces/IMulticall3.sol';

/// @title IKSAllowanceHubV2
/// @notice Interface of {KSAllowanceHubV2}
interface IKSAllowanceHubV2 {
  /// @notice The caller is neither the owner of the order nor its exclusive caller, and the order
  /// specifies an exclusive caller
  error NotExclusiveCallerOrOwner(address caller);

  /// @notice The expiration of the order is earlier than the current time
  error OrderExpired(uint256 expiration, uint256 currentTime);

  /// @notice The expiration of the solution is earlier than the current time
  error SolutionExpired(uint256 expiration, uint256 currentTime);

  /// @notice The owner's signature is not valid for the order
  error InvalidOrderSignature();

  /// @notice The solution signature is not valid for the `solutionApprover` the order specifies
  error InvalidSolutionSignature();

  /// @notice The order has more ERC20 transfers than the hub accepts
  error TooManyERC20s(uint256 numERC20s);

  /// @notice The flags of the order select more ERC20 transfers for Permit2 than the order has
  /// ERC20 transfers
  error TooManyPermit2Transfers(uint256 numPermit2Transfers, uint256 numERC20s);

  /// @notice The order has more hooks than the hub accepts
  error TooManyHooks(uint256 numHooks);

  /// @notice The amount the solution specifies for an ERC20 transfer exceeds its allowance
  error ERC20AllowanceExceeded(uint256 index, uint256 amount, uint256 allowance);

  /**
   * @notice Emitted once for each order that the hub settles, before the assets move and the calls
   * run
   * @dev Each ERC20 and ERC721 entry pairs a transfer of the order with the target that the
   * solution specifies for it.
   * @dev `nativeTransfers` lists, in call order, only the calls with a non-zero value in the
   * `callValues` of the solution. The list is empty when `callValues` has no non-zero value.
   * @dev When a call to a callee settles a second order, the hub emits the event of the second
   * order after the event of the first order. The hub emits it before the later calls of the first
   * order run.
   */
  event SettleOrder(
    address indexed caller,
    address indexed owner,
    bytes32 indexed orderHash,
    ERC20Transfer[] erc20Transfers,
    ERC721Transfer[] erc721Transfers,
    NativeTransfer[] nativeTransfers,
    bytes clientData
  );

  /// @notice Emitted when the hub transfers out assets that it holds. Each ERC20 entry has the
  /// amount that the hub transferred.
  event RescueTokens(ERC20Transfer[] erc20Transfers, ERC721Transfer[] erc721Transfers);

  /**
   * @notice Settles an order with the targets, amounts and solver data in `solution`.
   * `order.authenticator` specifies the authorization.
   * @dev A call by the owner bypasses `order.exclusiveCaller`.
   * @dev When `order.authenticator` is the zero address, the owner may pass empty
   * `authenticationData`. In that case the hub spends `order.nonce` only when it is not zero. With
   * the zero address, the hub always checks non-empty `authenticationData` as the owner's
   * signature.
   * @param order The order to settle
   * @param authenticationData The owner's signature over the order, the owner's Permit2 signature,
   * or the credential that the authenticator reads
   * @param solution The target of each transfer, the amount of each ERC20 transfer and the data of
   * each call that the solver chose
   * @param solutionSignature The `solutionApprover`'s signature over the {SolutionApproval}
   * @return results Return data of each call, in order
   */
  function settleOrder(
    AHV2Order calldata order,
    bytes calldata authenticationData,
    AHV2Solution calldata solution,
    bytes calldata solutionSignature
  ) external payable returns (bytes[] memory results);

  /**
   * @notice Calls {IMulticall3-aggregate3} with `calls`
   * @dev The hub accepts the call while the hub is paused. Native value that the caller sends with
   * the call remains in the hub.
   * @param calls Calls for Multicall3 to make
   * @return results Result of each call
   */
  function forwardCalls(IMulticall3.Call3[] calldata calls)
    external
    payable
    returns (IMulticall3.Result[] memory results);

  /**
   * @notice Transfers assets that the hub holds to the targets in the entries. Only an account with
   * the rescuer role or the default admin may call this function.
   * @dev An ERC20 entry with a zero `amount` transfers the hub's whole balance of `token`.
   * @param erc20Transfers ERC20 and native entries
   * @param erc721Transfers ERC721 entries
   */
  function rescueTokens(
    ERC20Transfer[] calldata erc20Transfers,
    ERC721Transfer[] calldata erc721Transfers
  ) external;
}
