// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {SettlementBase} from 'test/settlement/base/SettlementBase.sol';

import {IKSAllowanceHubV2} from 'src/interfaces/IKSAllowanceHubV2.sol';

import {AHV2Order} from 'src/types/AHV2Order.sol';
import {CallParams} from 'src/types/CallParams.sol';

/**
 * @title CalldataHygieneTest
 * @notice DIRTY-01..04 — the hub takes the order hash from unmasked calldata on every settlement
 * path
 * @dev The leaf hashes copy the calldata words of their struct without masking them. This is sound
 * only because the settlement of the order reads the same fields through Solidity. That read
 * rejects a word that has dirty high bits.
 * @dev These cases test that rejection. If a path stops reading the fields, or needs only the
 * digest, a dirty payload passes and the case fails.
 */
contract CalldataHygieneTest is SettlementBase {
  /// DIRTY-01 — the hub refuses a dirty token address word (zero authenticator, owner submits)
  function test_DIRTY_01_delegatedOwnerSubmitted() public {
    AHV2Order memory order =
      _order(address(0), _calls(_calleeCall(hex'01')), 90, vm.getBlockTimestamp() + 1 hours);

    _assertDirtyTokenWordIsRefused(
      owner, abi.encodeCall(IKSAllowanceHubV2.settleOrder, (order, '', _defaultSolution(order), ''))
    );
  }

  /**
   * DIRTY-02 — the hub refuses a dirty token address word (Permit2 authenticator, witness)
   * @dev The witness covers the same order members.
   */
  function test_DIRTY_02_permit2Witnessed() public {
    AHV2Order memory order =
      _order(permit2, _calls(_calleeCall(hex'01')), 91, vm.getBlockTimestamp() + 1 hours);

    _assertDirtyTokenWordIsRefused(
      relayer,
      abi.encodeCall(
        IKSAllowanceHubV2.settleOrder,
        (order, _signPermit2Order(order), _defaultSolution(order), '')
      )
    );
  }

  /// DIRTY-03 — the hub refuses a dirty token address word (delegated authenticator)
  function test_DIRTY_03_delegatedAuthenticated() public {
    _delegateSignerThroughHub(signer);
    AHV2Order memory order = _order(
      address(authenticator), _calls(_calleeCall(hex'01')), 92, vm.getBlockTimestamp() + 1 hours
    );

    _assertDirtyTokenWordIsRefused(
      relayer,
      abi.encodeCall(
        IKSAllowanceHubV2.settleOrder,
        (order, _orderAuthData(order, signer, signerPk), _defaultSolution(order), '')
      )
    );
  }

  /// DIRTY-04 — the hub refuses a dirty token address word (Permit2 authenticator, owner submits)
  function test_DIRTY_04_permit2OwnerSubmitted() public {
    AHV2Order memory order =
      _order(permit2, _calls(_calleeCall(hex'02')), 93, vm.getBlockTimestamp() + 1 hours);

    _assertDirtyTokenWordIsRefused(
      owner,
      abi.encodeCall(
        IKSAllowanceHubV2.settleOrder,
        (
          order,
          _signPlainPermit(order.erc20Allowances, order.nonce, order.expiration),
          _defaultSolution(order),
          ''
        )
      )
    );
  }
}
