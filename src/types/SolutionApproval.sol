// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {AHV2Order} from './AHV2Order.sol';
import {AHV2Solution} from './AHV2Solution.sol';

/**
 * @notice A solution approver's approval of one {AHV2Solution} for one {AHV2Order}
 * @dev The hub spends `solution.nonce` in the namespace of the approver. Therefore each approval
 * settles at most once. The approver may revoke an unused approval with
 * {UnorderedNonce-revokeNonce}.
 * @param order Order that the solution settles
 * @param solution Solution that the approver approves
 */
struct SolutionApproval {
  AHV2Order order;
  AHV2Solution solution;
}

library SolutionApprovalLib {
  // forgefmt: disable-next-item
  bytes32 internal constant SOLUTION_APPROVAL_TYPEHASH = keccak256(
    'SolutionApproval(AHV2Order order,AHV2Solution solution)'
    'AHV2Order(address owner,address authenticator,address exclusiveCaller'
    ',ERC20Allowance[] erc20Allowances,ERC721Approval[] erc721Approvals,HookParams[] hooks'
    ',CallParams[] calls,uint256 flags,address solutionApprover,uint256 nonce,uint256 expiration'
    ',bytes clientData)'
    'AHV2Solution(address[] erc20Targets,uint160[] erc20Amounts,address[] erc721Targets'
    ',uint256[] callValues,bytes[] solverData,uint256 nonce,uint256 expiration)'
    'CallParams(address callee,bytes ownerData)'
    'ERC20Allowance(address token,uint160 amount)'
    'ERC721Approval(address token,uint256 tokenId)'
    'HookParams(address hook,bytes data)'
  );

  /// @dev EIP-712 hash of the approval. The function takes the struct hash of the order.
  function hash(bytes32 orderHash, AHV2Solution calldata solution) internal pure returns (bytes32) {
    return keccak256(abi.encode(SOLUTION_APPROVAL_TYPEHASH, orderHash, solution.hash()));
  }
}
