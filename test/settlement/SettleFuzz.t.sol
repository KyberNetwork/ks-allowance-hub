// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Vm} from 'forge-std/Vm.sol';

import {SchemaHash} from 'test/base/SchemaHash.sol';

import {SettlementBase} from 'test/settlement/base/SettlementBase.sol';

import {AHV2Order} from 'src/types/AHV2Order.sol';
import {AHV2Solution} from 'src/types/AHV2Solution.sol';
import {CallParams} from 'src/types/CallParams.sol';

import {IERC20} from 'openzeppelin-contracts/contracts/token/ERC20/IERC20.sol';

/**
 * @title SettleFuzzTest
 * @notice `ORDER-FUZZ` — one property of a successful settlement for each authorization path
 * @dev Each property draws the order, the solution and the submitter through one struct.
 */
contract SettleFuzzTest is SettlementBase {
  // -------------------------------------------------------------------------------------------
  // ORDER-FUZZ — one property for each authorization path
  // -------------------------------------------------------------------------------------------

  /// @dev One parameter struct for the settlement fuzz tests
  struct OrderFuzz {
    uint160 amount;
    uint8 callCount;
    uint256 expirationOffset;
    uint96 msgValue;
    bool moveNft;
    uint8 numPermit2Transfers;
    bool pinSubmitter;
    bool approveSolution;
    uint8 rail;
    uint256 nonce;
    address erc20Target;
    address erc721Target;
  }

  /**
   * ORDER-FUZZ — a relayed order settles for any drawn order on each of the three authenticator
   * flows
   * @dev `rail % 3` selects the authenticator.
   * - When `rail % 3` is 0, the order uses the zero address. The EIP-712 signature of the owner
   *   over the order spends the order nonce in the namespace of the owner in the hub.
   * - When `rail % 3` is 1, the order uses the Permit2 address. A witness signature spends the
   *   Permit2 nonce.
   * - When `rail % 3` is 2, the order uses an approved signer through the delegated authenticator.
   *   The authenticator spends the order nonce in its own bitmap.
   * @dev The call list is empty or non-empty. `approveSolution` switches between a specified
   * approver with a real approval and the sentinel.
   * @dev `numPermit2Transfers` is 0 or 1. It picks the pull path of the zero-authenticator and
   * delegated paths. The Permit2 signature transfer flow ignores it.
   * @dev The order hash that the event reports, and the signature of the path, cover `pinSubmitter`
   * and the nonce.
   * @dev The test draws the targets of the solution, and they receive the transfers. The test
   * places the drawn native value on the first call.
   */
  function testFuzz_ORDER_FUZZ_settleOrder(OrderFuzz memory f) public {
    uint8 rail = f.rail % 3;

    _delegateSignerThroughHub(signer);

    _boundFuzz(f);
    if (f.numPermit2Transfers > 0) {
      _grantPermit2Allowance(token18, uint160(100 ether));
    }

    address orderAuthenticator =
      rail == 0 ? address(0) : rail == 1 ? permit2 : address(authenticator);
    (AHV2Order memory order, AHV2Solution memory solution, uint256 value) =
      _fuzzOrder(f, relayer, orderAuthenticator);
    bytes memory authData = rail == 0
      ? _signOrder(order)
      : rail == 1 ? _signPermit2Order(order) : _orderAuthData(order, signer, signerPk);
    bytes memory approval =
      f.approveSolution ? _signSolutionApproval(approverKey, order, solution) : bytes('');

    uint256 before = IERC20(token18).balanceOf(f.erc20Target);
    uint160 permit2AllowanceBefore = _permit2Allowance(token18);
    uint256 nativeBefore = address(callee).balance;
    uint256 permit2BitmapBefore = _permit2NonceBitmap(owner, f.nonce >> 8);
    vm.deal(relayer, value);

    vm.recordLogs();

    vm.prank(relayer);
    bytes[] memory results = hub.settleOrder{value: value}(order, authData, solution, approval);

    assertEq(
      _permit2Allowance(token18),
      permit2AllowanceBefore - (rail != 1 && f.numPermit2Transfers > 0 ? f.amount : 0),
      'the Permit2 allowance paid only when a transfer is selected on a flow that uses it'
    );

    _assertFuzzSettled(f, order, results, before, nativeBefore, value);
    assertEq(
      hub.nonces(lNonceKey(approver), 0),
      f.approveSolution ? 1 : 0,
      "the approval spent solution nonce 0 of the approver's namespace, unless waived"
    );

    uint256 nonceBit = 1 << (f.nonce & 0xff);
    assertEq(
      hub.nonces(lNonceKey(owner), f.nonce >> 8),
      rail == 0 ? nonceBit : 0,
      'the hub burned the order nonce only for the zero authenticator'
    );
    assertEq(
      authenticator.nonces(lNonceKey(signer), f.nonce >> 8),
      rail == 2 ? nonceBit : 0,
      'the authenticator burned the order nonce only on its own rail'
    );
    assertEq(
      _permit2NonceBitmap(owner, f.nonce >> 8),
      rail == 1 ? permit2BitmapBefore | nonceBit : permit2BitmapBefore,
      'Permit2 burned the order nonce only on its own rail'
    );
  }

  // -------------------------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------------------------

  /**
   * @dev Bounds the drawn values. The test draws the targets from every account that can receive
   * both transfers and whose balance shows the move. Such an account meets three conditions.
   * - It is not the zero address, because both mocks refuse that address.
   * - It has no code, because a contract target needs an ERC-721 receiver hook.
   * - It is not the owner, because the balance of the owner nets to zero.
   */
  function _boundFuzz(OrderFuzz memory f) private view {
    f.amount = uint160(bound(f.amount, 0, 100 ether));
    f.callCount = uint8(bound(f.callCount, 0, 6));
    f.expirationOffset = bound(f.expirationOffset, 0, 30 days);
    f.msgValue = uint96(bound(f.msgValue, 0, 5 ether));
    f.numPermit2Transfers = uint8(bound(f.numPermit2Transfers, 0, 1));

    vm.assume(f.erc20Target != address(0) && f.erc20Target.code.length == 0);
    vm.assume(f.erc20Target != owner);
    vm.assume(f.erc721Target != address(0) && f.erc721Target.code.length == 0);
    vm.assume(f.erc721Target != owner);
  }

  /// @dev Returns the drawn order with the authenticator `orderAuthenticator`, the drawn solution,
  /// and the native value that the submitter sends. The value is on the first call, and is zero
  /// when the order has no call
  function _fuzzOrder(OrderFuzz memory f, address submitter, address orderAuthenticator)
    private
    view
    returns (AHV2Order memory order, AHV2Solution memory solution, uint256 value)
  {
    value = f.callCount == 0 ? 0 : f.msgValue;

    CallParams[] memory calls = new CallParams[](f.callCount);
    for (uint256 i = 0; i < f.callCount; i++) {
      calls[i] = CallParams({callee: address(callee), ownerData: abi.encodePacked(uint8(i))});
    }

    order = _ahv2Order(
      orderAuthenticator,
      f.pinSubmitter ? submitter : ANY,
      _allowances(_tokenAllowance(f.amount)),
      f.moveNft ? _approvals(_nftApproval()) : _noNfts(),
      _hooks(_hook(hook)),
      calls,
      f.approveSolution ? approver : ANY,
      f.nonce,
      vm.getBlockTimestamp() + f.expirationOffset
    );
    _withPermit2Transfers(order, f.numPermit2Transfers);
    solution = _solution(
      _addresses(f.erc20Target),
      _amounts(f.amount),
      f.moveNft ? _addresses(f.erc721Target) : new address[](0),
      vm.getBlockTimestamp() + f.expirationOffset
    );
    solution.callValues = new uint256[](f.callCount);
    if (f.callCount > 0) {
      solution.callValues[0] = f.msgValue;
    }
    solution.solverData = _solverData(f.callCount);
  }

  function _assertFuzzSettled(
    OrderFuzz memory f,
    AHV2Order memory order,
    bytes[] memory results,
    uint256 targetBefore,
    uint256 nativeBefore,
    uint256 value
  ) private view {
    assertEq(
      IERC20(token18).balanceOf(f.erc20Target) - targetBefore,
      f.amount,
      'exact amount moved to the drawn target'
    );
    assertEq(address(callee).balance - nativeBefore, value, 'native forwarded, none stranded');
    assertEq(results.length, f.callCount, 'one result per call');
    assertEq(callee.callCount(), f.callCount, 'every call ran');
    assertEq(hook.sequenceLength(), 2, 'the hook bracketed the order');
    if (f.moveNft) {
      assertEq(nft.ownerOf(NFT_ID), f.erc721Target, 'nft transfer to the drawn target');
    }

    Vm.Log memory entry = _settlementLog();
    assertEq(entry.topics[3], SchemaHash.ahv2Order(order), 'the event reports this exact order');
  }
}
