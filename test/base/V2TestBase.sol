// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Test} from 'forge-std/Test.sol';

import {CallParams} from '../../src/types/CallParams.sol';
import {ERC20Allowance} from '../../src/types/ERC20Allowance.sol';
import {ERC20Transfer} from '../../src/types/ERC20Transfer.sol';
import {ERC721Approval} from '../../src/types/ERC721Approval.sol';
import {ERC721Transfer} from '../../src/types/ERC721Transfer.sol';
import {HookParams} from '../../src/types/HookParams.sol';

import {ISignatureTransfer} from 'ks-common-sc/src/interfaces/ISignatureTransfer.sol';

import {
  IERC20Permit
} from 'openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Permit.sol';

/**
 * @title V2TestBase
 * @notice Global base for the V2 suite.
 * @dev Struct hashes come from {SchemaHash}. {SchemaHash} derives them from the Solidity struct
 * definitions through the `forge bind-json` schemas. This contract assembles digests from those
 * struct hashes. The digests are the hub and Permit2 domains, the typed-data envelope and the
 * Permit2 permit structures.
 * @dev This contract must not import a production constant or a production hashing library.
 * Permit2 derives its typehash from the string that the hub passes to it. A test that signs with
 * the same production constant agrees with a wrong type string in the same way as with a right
 * type string. `test/types/SchemaAudit.t.sol` compares the production constants against the
 * schemas.
 * @dev This file imports the struct types for their ABI shape only. Each struct type has a
 * `using ... global` directive, so any file that imports the type can reach the production
 * hashers. The production hashers must never appear on the expected side of an assertion.
 */

abstract contract V2TestBase is Test {
  /// @dev The real Permit2, deployed from its checked-in creation code
  address internal permit2;

  /// @dev The two ERC20 tokens of the suite, with 18 decimals and 6 decimals
  address internal token18;
  address internal token6;

  /// @dev Sentinel that the hub uses for an order that specifies no counterparty. This is the zero
  /// address. The address is written out and never imported.
  address internal constant ANY = address(0);

  /// @dev Role that a callee must hold for an order to call the callee. The role is written out
  /// and never imported, so a wrong role in the hub fails the suite.
  bytes32 internal constant CALLEE_ROLE = keccak256('WHITELISTED_CALLEE_ROLE');

  // ---------------------------------------------------------------------------------------------
  // Actors
  // ---------------------------------------------------------------------------------------------

  address internal admin = makeAddr('admin');
  address internal guardian = makeAddr('guardian');
  address internal rescuer = makeAddr('rescuer');
  address internal relayer = makeAddr('relayer');
  address internal solver = makeAddr('solver');
  address internal recipient = makeAddr('recipient');

  address internal owner;
  uint256 internal ownerKey;

  /// @dev Directory of the Permit2 and Multicall3 artifacts in the repository, relative to the root
  /// of the project
  function _artifactsDir() internal pure virtual returns (string memory) {
    return 'test/artifacts/';
  }

  /// @dev Deploys the real Permit2, with its constructor, on the chain of the test. Permit2 then
  /// scopes its EIP-712 domain to this deployment.
  function _deployPermit2() internal returns (address) {
    return vm.deployCode(string.concat(_artifactsDir(), 'Permit2.json'));
  }

  // ---------------------------------------------------------------------------------------------
  // Permit2 digest, rebuilt rather than imported
  // ---------------------------------------------------------------------------------------------

  /// @dev The `permitted` array of Permit2, built from the ERC-20 allowances of the order
  function lTokenPermissions(address[] memory tokens, uint256[] memory amounts)
    internal
    pure
    returns (ISignatureTransfer.TokenPermissions[] memory permitted)
  {
    permitted = new ISignatureTransfer.TokenPermissions[](tokens.length);
    for (uint256 i = 0; i < tokens.length; i++) {
      permitted[i] = ISignatureTransfer.TokenPermissions({token: tokens[i], amount: amounts[i]});
    }
  }

  /// @dev Read from the deployed Permit2. Permit2 is an external dependency and not code under
  /// test.
  function _permit2DomainSeparator() internal view returns (bytes32 separator) {
    (bool ok, bytes memory data) = permit2.staticcall(abi.encodeWithSignature('DOMAIN_SEPARATOR()'));
    require(ok, 'permit2 domain');
    separator = abi.decode(data, (bytes32));
  }

  /// @dev Signature-transfer nonce bitmap of Permit2, read from the deployed contract
  function _permit2NonceBitmap(address account, uint256 word) internal view returns (uint256) {
    return ISignatureTransfer(permit2).nonceBitmap(account, word);
  }

  /// @dev Calldata of an EIP-2612 `permit` that the owner signs, for the token `token` that has
  /// the name `name`
  function _erc2612PermitCall(
    string memory name,
    address token,
    address spender,
    uint256 value,
    uint256 nonce,
    uint256 deadline
  ) internal view returns (bytes memory) {
    bytes32 structHash = keccak256(
      abi.encode(
        keccak256(
          'Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)'
        ),
        owner,
        spender,
        value,
        nonce,
        deadline
      )
    );
    // ERC20Permit of OpenZeppelin takes the domain name from the token and sets the version to '1'
    (uint8 v, bytes32 r, bytes32 s) =
      vm.sign(ownerKey, lTypedDataHash(lDomainSeparator(name, '1', token), structHash));
    return abi.encodeCall(IERC20Permit.permit, (owner, spender, value, deadline, v, r, s));
  }

  /// @dev Builds a domain separator from its parts, so a test never reuses the value of the
  /// contract
  function lDomainSeparator(string memory name, string memory version, address verifyingContract)
    internal
    view
    returns (bytes32)
  {
    return keccak256(
      abi.encode(
        keccak256(
          'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'
        ),
        keccak256(bytes(name)),
        keccak256(bytes(version)),
        vm.getChainId(),
        verifyingContract
      )
    );
  }

  function lTypedDataHash(bytes32 domainSeparator, bytes32 structHash)
    internal
    pure
    returns (bytes32)
  {
    return keccak256(abi.encodePacked('\x19\x01', domainSeparator, structHash));
  }

  function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
    (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
    return abi.encodePacked(r, s, v);
  }

  // ---------------------------------------------------------------------------------------------
  // Array builders
  // ---------------------------------------------------------------------------------------------

  /// @dev The nonce namespace of an account, which is the address as a 32-byte word. Transcribed
  /// from {UnorderedNonce}.
  function lNonceKey(address signer) internal pure returns (bytes32) {
    return bytes32(uint256(uint160(signer)));
  }

  function _erc20s(ERC20Transfer memory a) internal pure returns (ERC20Transfer[] memory out) {
    out = new ERC20Transfer[](1);
    out[0] = a;
  }

  function _erc721s(ERC721Transfer memory a) internal pure returns (ERC721Transfer[] memory out) {
    out = new ERC721Transfer[](1);
    out[0] = a;
  }

  function _allowances(ERC20Allowance memory a)
    internal
    pure
    returns (ERC20Allowance[] memory out)
  {
    out = new ERC20Allowance[](1);
    out[0] = a;
  }

  function _approvals(ERC721Approval memory a) internal pure returns (ERC721Approval[] memory out) {
    out = new ERC721Approval[](1);
    out[0] = a;
  }

  function _addresses(address a) internal pure returns (address[] memory out) {
    out = new address[](1);
    out[0] = a;
  }

  /// @dev A one-entry list of native values
  function _values(uint256 a) internal pure returns (uint256[] memory out) {
    out = new uint256[](1);
    out[0] = a;
  }

  /// @dev A two-entry list of native values
  function _values(uint256 a, uint256 b) internal pure returns (uint256[] memory out) {
    out = new uint256[](2);
    out[0] = a;
    out[1] = b;
  }

  function _calls(CallParams memory a) internal pure returns (CallParams[] memory out) {
    out = new CallParams[](1);
    out[0] = a;
  }

  function _calls(CallParams memory a, CallParams memory b)
    internal
    pure
    returns (CallParams[] memory out)
  {
    out = new CallParams[](2);
    out[0] = a;
    out[1] = b;
  }

  function _hooks(HookParams memory a) internal pure returns (HookParams[] memory out) {
    out = new HookParams[](1);
    out[0] = a;
  }

  function _hooks(HookParams memory a, HookParams memory b)
    internal
    pure
    returns (HookParams[] memory out)
  {
    out = new HookParams[](2);
    out[0] = a;
    out[1] = b;
  }

  /// @dev `count` empty entries, one per call
  function _solverData(uint256 count) internal pure returns (bytes[] memory) {
    return new bytes[](count);
  }

  /// @dev Splits allowances into the token and amount arrays of a Permit2 batch
  function _tokensAndAmounts(ERC20Allowance[] memory allowances)
    internal
    pure
    returns (address[] memory tokens, uint256[] memory amounts)
  {
    tokens = new address[](allowances.length);
    amounts = new uint256[](allowances.length);
    for (uint256 i = 0; i < allowances.length; i++) {
      tokens[i] = allowances[i].token;
      amounts[i] = allowances[i].amount;
    }
  }
}
