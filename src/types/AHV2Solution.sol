// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {CalldataHashLib} from '../libraries/CalldataHashLib.sol';

/**
 * @notice The target of each transfer, the amount of each ERC20 transfer, and the native value and
 * data of each call that a solver chose for an {AHV2Order}
 * @dev The `solutionApprover` of the order approves the solution. The owner does not sign the
 * solution. Therefore a solver may choose the solution after the owner signs the order.
 * @dev `erc20Targets[i]` receives `erc20Amounts[i]` of `order.erc20Allowances[i]`.
 * `erc721Targets[i]` receives `order.erc721Approvals[i]`. `erc20Targets`, `erc20Amounts` and
 * `erc721Targets` must each have one entry for each transfer. `callValues` and `solverData` must
 * have one entry for each call.
 * @dev The order requires no approval when its `solutionApprover` is the zero address.
 * @param erc20Targets Target of each ERC20 transfer, in order
 * @param erc20Amounts Amount of each ERC20 transfer, in order. Each amount is at most its
 * allowance.
 * @param erc721Targets Target of each ERC721 transfer, in order
 * @param callValues Native value sent with each call of the order, in order. The value comes from
 * the native value sent with the order.
 * @param solverData Data that the solver supplies for each call of the order. The hub passes each
 * entry as the `solverData` argument of {IAHV2Callee-execute}. The owner does not sign the data.
 * The solution approval covers the data when the order requires an approval.
 * @param nonce Nonce of the solution approval. The hub spends the nonce in the namespace of the
 * `solutionApprover` when the hub checks the approval. Otherwise the hub ignores the nonce.
 * @param expiration Last timestamp at which the solution may settle
 */
struct AHV2Solution {
  address[] erc20Targets;
  uint160[] erc20Amounts;
  address[] erc721Targets;
  uint256[] callValues;
  bytes[] solverData;
  uint256 nonce;
  uint256 expiration;
}

using AHV2SolutionLib for AHV2Solution global;

library AHV2SolutionLib {
  using CalldataHashLib for address[];
  using CalldataHashLib for bytes[];
  using CalldataHashLib for uint160[];
  using CalldataHashLib for uint256[];

  // forgefmt: disable-next-item
  bytes32 internal constant AHV2_SOLUTION_TYPEHASH = keccak256(
    'AHV2Solution(address[] erc20Targets,uint160[] erc20Amounts,address[] erc721Targets'
    ',uint256[] callValues,bytes[] solverData,uint256 nonce,uint256 expiration)'
  );

  /// @dev EIP-712 hash of the solution
  function hash(AHV2Solution calldata self) internal pure returns (bytes32) {
    return keccak256(
      abi.encode(
        AHV2_SOLUTION_TYPEHASH,
        self.erc20Targets.hash(),
        self.erc20Amounts.hash(),
        self.erc721Targets.hash(),
        self.callValues.hash(),
        self.solverData.hash(),
        self.nonce,
        self.expiration
      )
    );
  }
}
