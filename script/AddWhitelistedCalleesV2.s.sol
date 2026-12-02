// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import 'ks-common-sc/script/Base.s.sol';

import {IAccessControl} from 'openzeppelin-contracts/contracts/access/IAccessControl.sol';

import {IMulticall} from 'src/interfaces/base/IMulticall.sol';

import {Constants} from 'src/libraries/Constants.sol';

contract AddWhitelistedCalleesV2Script is BaseScript {
  function run(string[] memory chainIds) public multiChain(chainIds) {
    address allowanceHubV2 = _readAddress('allowance-hub-v2');
    address[] memory whitelistedCallees = _readAddressArray('whitelisted-callees');

    uint256 count;
    bytes[] memory grants = new bytes[](whitelistedCallees.length);
    for (uint256 i = 0; i < whitelistedCallees.length; i++) {
      if (!IAccessControl(allowanceHubV2)
          .hasRole(Constants.WHITELISTED_CALLEE_ROLE, whitelistedCallees[i])) {
        grants[count++] = abi.encodeCall(
          IAccessControl.grantRole, (Constants.WHITELISTED_CALLEE_ROLE, whitelistedCallees[i])
        );
      }
    }

    if (count == 0) {
      return;
    }

    // Shrinks the array to the number of callees to grant
    assembly {
      mstore(grants, count)
    }

    // The multicall of the hub delegates each grant to the hub. Therefore all grants go in one
    // transaction
    IMulticall(allowanceHubV2).multicall(grants);
  }
}
