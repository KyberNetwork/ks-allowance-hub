// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title IAHV2Callee
/// @notice Interface that a contract must implement for the allowance hub to call the contract
interface IAHV2Callee {
  /**
   * @notice Runs one action for the order's owner
   * @dev The owner does not sign `solverData`. Therefore a callee must treat `solverData` as
   * untrusted input within the limits that `ownerData` sets.
   * @param ownerData Payload for the callee that the owner signs
   * @param solverData Payload for the callee that the solver chooses
   * @return Return data that the callee defines. The hub returns the data to its caller.
   */
  function execute(bytes calldata ownerData, bytes calldata solverData)
    external
    payable
    returns (bytes memory);
}
