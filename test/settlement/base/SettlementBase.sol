// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {SignerAuthenticatorBase} from 'test/base/SignerAuthenticatorBase.sol';

import {AHV2Order} from 'src/types/AHV2Order.sol';
import {CallParams} from 'src/types/CallParams.sol';
import {ERC20Allowance} from 'src/types/ERC20Allowance.sol';

import {IERC20} from 'openzeppelin-contracts/contracts/token/ERC20/IERC20.sol';

/**
 * @title SettlementBase
 * @notice Base contract for the settlement test files. It holds the helpers that more than one file
 * uses
 */
abstract contract SettlementBase is SignerAuthenticatorBase {
  uint160 internal constant AMOUNT = 5 ether;

  address internal approver;
  uint256 internal approverKey;

  function setUp() public virtual override {
    super.setUp();
    (approver, approverKey) = makeAddrAndKey('solution approver');
  }

  /// @dev The balance of `token18` held by `account`
  function _balance(address account) internal view returns (uint256) {
    return IERC20(token18).balanceOf(account);
  }

  /// @dev Delegates `signer` and returns the authentication data of `order` for a submitter
  /// that is not the owner
  function _authOf(AHV2Order memory order) internal returns (bytes memory) {
    _delegateSignerThroughHub(signer);
    return _orderAuthData(order, signer, signerPk);
  }

  /**
   * @dev Order that `orderOwner` owns, with no transfers, no hooks and no calls. The order takes
   * the owner path when `orderOwner` submits it
   */
  function _ownedOrder(address orderOwner) internal view returns (AHV2Order memory order) {
    order = _openAhv2Order(
      new ERC20Allowance[](0), _noHooks(), _noCalls(), 0, vm.getBlockTimestamp() + 1 hours
    );
    order.owner = orderOwner;
  }

  /// @dev An open order with one `AMOUNT` allowance of `token18` and no hooks
  function _order(
    address orderAuthenticator,
    CallParams[] memory calls,
    uint256 nonce,
    uint256 expiration
  ) internal view returns (AHV2Order memory) {
    return _openAhv2Order(
      orderAuthenticator, _allowances(_tokenAllowance(AMOUNT)), _noHooks(), calls, nonce, expiration
    );
  }
}
