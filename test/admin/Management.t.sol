// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Vm} from 'forge-std/Vm.sol';

import {SignerAuthenticatorBase} from 'test/base/SignerAuthenticatorBase.sol';

import {SignerAuthenticatorMock} from 'test/mocks/SignerAuthenticatorMock.sol';

import {KSAllowanceHubV2} from 'src/KSAllowanceHubV2.sol';

import {IKSAllowanceHubV2} from 'src/interfaces/IKSAllowanceHubV2.sol';
import {IAuthDelegator} from 'src/interfaces/base/IAuthDelegator.sol';

import {ERC20Transfer} from 'src/types/ERC20Transfer.sol';
import {ERC721Transfer} from 'src/types/ERC721Transfer.sol';

import {IManagementSimple} from 'ks-common-sc/src/interfaces/IManagementSimple.sol';

import {IAccessControl} from 'openzeppelin-contracts/contracts/access/IAccessControl.sol';
import {Ownable} from 'openzeppelin-contracts/contracts/access/Ownable.sol';
import {IERC20Errors} from 'openzeppelin-contracts/contracts/interfaces/draft-IERC6093.sol';
import {IERC20} from 'openzeppelin-contracts/contracts/token/ERC20/IERC20.sol';

/**
 * @title ManagementTest
 * @notice `MGMT-01..11` and `DOM-01` — constructor wiring, both EIP-712 domains, ERC-165, the role
 * admin surface, ownership and the rescue path.
 * @dev This file writes out every role hash, interface id and domain field on the expected side of
 * an assertion and does not import them. The suite then disagrees with the hub whenever the hub is
 * wrong.
 * @dev The test rebuilds the interface ids with a XOR of selectors that it transcribes from the
 * interface source.
 */
contract ManagementTest is SignerAuthenticatorBase {
  // Role hashes, written out and not imported
  bytes32 internal constant CALLEE_ROLE = keccak256('WHITELISTED_CALLEE_ROLE');
  bytes32 internal constant GUARDIAN_ROLE = keccak256('GUARDIAN_ROLE');
  bytes32 internal constant RESCUER_ROLE = keccak256('RESCUER_ROLE');
  bytes32 internal constant ADMIN_ROLE = bytes32(0);
  bytes32 internal constant TEST_ROLE = keccak256('TEST_ROLE');

  /// @dev The sentinel that {TokenHelper} treats as native. The address is written out.
  address internal constant NATIVE = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;

  uint256 internal constant STRANDED_NFT_ID = 77;

  // -----------------------------------------------------------------------------------------------
  // MGMT-01..03 — deploy-time state and the read surface
  // -----------------------------------------------------------------------------------------------

  /**
   * DOM-01 — the hub and the authenticator each sign under their own domain, scoped to the chain
   * @dev The test observes the separator through the signatures that the contract accepts. After
   * the chain id changes, the contract refuses a signature made for the previous chain and
   * accepts a signature made for the new chain.
   * @dev `MGMT-02` covers the fields that the domain of the hub publishes.
   */
  function test_DOM_01_bothDomainsAreChainScoped() public {
    assertTrue(_hubDomain() != _authenticatorDomain(), 'the two domains are not the same');

    uint256 deadline = vm.getBlockTimestamp() + 1 days;
    bytes memory delegationSig =
      _signAuthDelegation(ownerKey, owner, address(authenticator), true, '', 1, deadline);
    bytes memory approvalSig = _signSignerUpdate(recipient, true, 1, deadline);

    vm.chainId(block.chainid + 1);

    vm.prank(relayer);
    vm.expectRevert(IAuthDelegator.InvalidDelegationSignature.selector);
    hub.updateDelegation(owner, address(authenticator), true, '', 1, deadline, delegationSig);

    vm.prank(relayer);
    vm.expectRevert(SignerAuthenticatorMock.InvalidUpdateSignature.selector);
    authenticator.updateAuthentication(owner, _approveSigner(recipient), 1, deadline, approvalSig);

    delegationSig =
      _signAuthDelegation(ownerKey, owner, address(authenticator), true, '', 1, deadline);
    vm.prank(relayer);
    hub.updateDelegation(owner, address(authenticator), true, '', 1, deadline, delegationSig);
    assertTrue(hub.authDelegated(owner, address(authenticator)), "the new chain's delegation");

    approvalSig = _signSignerUpdate(recipient, true, 1, deadline);
    vm.prank(relayer);
    authenticator.updateAuthentication(owner, _approveSigner(recipient), 1, deadline, approvalSig);
    assertTrue(authenticator.approvedSigners(owner, recipient), "the new chain's approval");
  }

  /// MGMT-01 — the constructor grants the initial roles, sets the owner and emits one event
  function test_MGMT_01_constructorWiring() public {
    // `permit2` is an internal immutable with no getter. A test can observe the constructor
    // argument only through the Permit2 path of `settleOrder`, and the AUTH-* cases exercise it.
    assertTrue(hub.hasRole(CALLEE_ROLE, address(callee)), 'callee whitelisted');
    assertTrue(hub.hasRole(CALLEE_ROLE, address(callee2)), 'second callee whitelisted');
    assertTrue(hub.hasRole(GUARDIAN_ROLE, guardian), 'guardian');
    assertTrue(hub.hasRole(RESCUER_ROLE, rescuer), 'rescuer');
    assertFalse(hub.hasRole(CALLEE_ROLE, relayer), 'nobody else is whitelisted');

    assertEq(hub.owner(), admin, 'owner');
    assertTrue(hub.hasRole(ADMIN_ROLE, admin), 'the owner holds the default admin role');
    assertFalse(hub.hasRole(ADMIN_ROLE, guardian), 'and nobody else does');

    assertEq(hub.roleRevokers(CALLEE_ROLE), GUARDIAN_ROLE, 'guardians may drop a callee');
    assertEq(hub.roleRevokers(GUARDIAN_ROLE), ADMIN_ROLE, 'an unset revoker reads as the admin');

    // A test can observe the construction event only on a fresh deployment
    vm.recordLogs();
    new KSAllowanceHubV2(
      admin,
      _addresses(guardian),
      _addresses(rescuer),
      _addresses(address(callee)),
      permit2,
      multicall3
    );
    Vm.Log[] memory logs = vm.getRecordedLogs();

    bytes32 topic = keccak256('RoleRevokerChanged(bytes32,bytes32,bytes32)');
    bool found;
    for (uint256 i = 0; i < logs.length; i++) {
      if (logs[i].topics.length != 4 || logs[i].topics[0] != topic) {
        continue;
      }
      assertEq(logs[i].topics[1], CALLEE_ROLE, 'role');
      assertEq(logs[i].topics[2], ADMIN_ROLE, 'previous revoker');
      assertEq(logs[i].topics[3], GUARDIAN_ROLE, 'new revoker');
      found = true;
    }
    assertTrue(found, 'RoleRevokerChanged emitted once at deploy');
  }

  /**
   * MGMT-02 — `eip712Domain()` returns the hub's name, version, chain id and address, no salt
   * @dev The order signatures use this domain.
   */
  function test_MGMT_02_eip712Domain() public view {
    (
      bytes1 fields,
      string memory name,
      string memory version,
      uint256 chainId,
      address verifyingContract,
      bytes32 salt,
      uint256[] memory extensions
    ) = hub.eip712Domain();

    assertEq(fields, hex'0f', 'name, version, chainId and verifyingContract are present');
    assertEq(name, 'KyberSwap Allowance Hub', 'name');
    assertEq(version, '2.0.0', 'version');
    assertEq(chainId, block.chainid, 'chain id');
    assertEq(verifyingContract, address(hub), 'verifying contract');
    assertEq(salt, bytes32(0), 'no salt');
    assertEq(extensions.length, 0, 'no extensions');
  }

  /**
   * MGMT-03 — `supportsInterface` accepts the ERC-165 and AccessControl ids, not the admin rules
   * @dev The test rebuilds the interface ids from selectors that it writes out by hand.
   */
  function test_MGMT_03_supportsInterface() public view {
    bytes4 erc165 = bytes4(keccak256('supportsInterface(bytes4)'));

    bytes4 accessControl = bytes4(keccak256('hasRole(bytes32,address)'))
      ^ bytes4(keccak256('getRoleAdmin(bytes32)')) ^ bytes4(keccak256('grantRole(bytes32,address)'))
      ^ bytes4(keccak256('revokeRole(bytes32,address)'))
      ^ bytes4(keccak256('renounceRole(bytes32,address)'));

    bytes4 adminRules = bytes4(keccak256('defaultAdmin()'))
      ^ bytes4(keccak256('pendingDefaultAdmin()')) ^ bytes4(keccak256('defaultAdminDelay()'))
      ^ bytes4(keccak256('pendingDefaultAdminDelay()'))
      ^ bytes4(keccak256('beginDefaultAdminTransfer(address)'))
      ^ bytes4(keccak256('cancelDefaultAdminTransfer()'))
      ^ bytes4(keccak256('acceptDefaultAdminTransfer()'))
      ^ bytes4(keccak256('changeDefaultAdminDelay(uint48)'))
      ^ bytes4(keccak256('rollbackDefaultAdminDelay()'))
      ^ bytes4(keccak256('defaultAdminDelayIncreaseWait()'));

    // The published ids, which check the selector lists above
    assertEq(erc165, bytes4(0x01ffc9a7), 'ERC-165 id');
    assertEq(accessControl, bytes4(0x7965db0b), 'IAccessControl id');
    assertEq(adminRules, bytes4(0x31498786), 'IAccessControlDefaultAdminRules id');

    assertTrue(hub.supportsInterface(erc165), 'ERC-165');
    assertTrue(hub.supportsInterface(accessControl), 'IAccessControl');
    assertFalse(hub.supportsInterface(adminRules), 'the delayed admin rules are not claimed');

    assertFalse(hub.supportsInterface(0xffffffff), 'the ERC-165 invalid id');
    assertFalse(hub.supportsInterface(bytes4(keccak256('nothing()'))), 'an unrelated id');
  }

  // -----------------------------------------------------------------------------------------------
  // MGMT-05..07 — the role admin surface and ownership
  // -----------------------------------------------------------------------------------------------

  /// MGMT-05 — a role cannot be its own revoker and the admin role has no revoker, but any other
  /// revoker is recorded
  function test_MGMT_05_setRoleRevoker() public {
    vm.prank(admin);
    vm.expectRevert(IManagementSimple.SelfRoleRevokerNotAllowed.selector);
    hub.setRoleRevoker(TEST_ROLE, TEST_ROLE);

    vm.prank(admin);
    vm.expectRevert(IManagementSimple.DefaultAdminRoleActionNotAllowed.selector);
    hub.setRoleRevoker(ADMIN_ROLE, GUARDIAN_ROLE);

    assertEq(hub.roleRevokers(TEST_ROLE), ADMIN_ROLE, 'rejected change left no trace');
    assertEq(hub.roleRevokers(ADMIN_ROLE), ADMIN_ROLE, 'and neither did the second');

    vm.expectEmit(true, true, true, true, address(hub));
    emit IManagementSimple.RoleRevokerChanged(TEST_ROLE, ADMIN_ROLE, GUARDIAN_ROLE);

    vm.prank(admin);
    hub.setRoleRevoker(TEST_ROLE, GUARDIAN_ROLE);

    assertEq(hub.roleRevokers(TEST_ROLE), GUARDIAN_ROLE, 'revoker recorded');
  }

  /// MGMT-06 — `revokeRole` from a stranger reverts with both roles that may revoke, and the admin
  /// can revoke
  function test_MGMT_06_revokeRoleNeedsRevokerOrAdmin() public {
    bytes32[] memory neededRoles = new bytes32[](2);
    neededRoles[0] = GUARDIAN_ROLE; // the nominated revoker
    neededRoles[1] = ADMIN_ROLE; // the role's admin

    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(IManagementSimple.UnauthorizedAccount.selector, relayer, neededRoles)
    );
    hub.revokeRole(CALLEE_ROLE, address(callee));

    assertTrue(hub.hasRole(CALLEE_ROLE, address(callee)), 'role intact after the refusal');

    // The admin of the role is the second of the two accepted callers
    vm.prank(admin);
    hub.revokeRole(CALLEE_ROLE, address(callee2));

    assertFalse(hub.hasRole(CALLEE_ROLE, address(callee2)), 'admin may revoke');
  }

  /// MGMT-07 — the default admin role follows ownership, and ownership moves in one step
  function test_MGMT_07_transferOwnership() public {
    address newAdmin = makeAddr('newAdmin');

    vm.prank(relayer);
    vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, relayer));
    hub.transferOwnership(newAdmin);

    vm.prank(admin);
    vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableInvalidOwner.selector, address(0)));
    hub.transferOwnership(address(0));

    vm.expectEmit(true, true, true, true, address(hub));
    emit Ownable.OwnershipTransferred(admin, newAdmin);

    vm.prank(admin);
    hub.transferOwnership(newAdmin);

    assertEq(hub.owner(), newAdmin, 'owner moved');
    assertTrue(hub.hasRole(ADMIN_ROLE, newAdmin), 'new admin holds the role');
    assertFalse(hub.hasRole(ADMIN_ROLE, admin), 'old admin gave it up');
  }

  /// MGMT-07b — renouncing ownership leaves no default admin
  function test_MGMT_07b_renounceOwnership() public {
    vm.prank(admin);
    hub.renounceOwnership();

    assertEq(hub.owner(), address(0), 'no owner');
    assertFalse(hub.hasRole(ADMIN_ROLE, admin), 'the former owner lost the role');
    assertFalse(hub.hasRole(ADMIN_ROLE, address(0)), 'and the zero address does not hold it');

    vm.prank(admin);
    vm.expectRevert(
      abi.encodeWithSelector(
        IAccessControl.AccessControlUnauthorizedAccount.selector, admin, ADMIN_ROLE
      )
    );
    hub.grantRole(TEST_ROLE, relayer);
  }

  // -----------------------------------------------------------------------------------------------
  // MGMT-08..09 — the rescue path
  // -----------------------------------------------------------------------------------------------

  /// MGMT-08a — each ERC20 transfer goes to its target, a zero amount sends the whole balance, and
  /// the event reports the amount sent
  function test_MGMT_08a_rescueErc20s() public {
    deal(token18, address(hub), 3 ether);
    deal(token6, address(hub), 500e6);

    ERC20Transfer[] memory erc20s = new ERC20Transfer[](2);
    erc20s[0] = ERC20Transfer({token: token18, target: recipient, amount: 0});
    erc20s[1] = ERC20Transfer({token: token6, target: solver, amount: 100e6});

    ERC20Transfer[] memory sent = new ERC20Transfer[](2);
    sent[0] = ERC20Transfer({token: token18, target: recipient, amount: 3 ether});
    sent[1] = erc20s[1];
    vm.expectEmit(address(hub));
    emit IKSAllowanceHubV2.RescueTokens(sent, new ERC721Transfer[](0));

    vm.prank(rescuer);
    hub.rescueTokens(erc20s, new ERC721Transfer[](0));

    assertEq(IERC20(token18).balanceOf(recipient), 3 ether, 'the zero amount swept the balance');
    assertEq(IERC20(token18).balanceOf(address(hub)), 0, 'nothing left of it');
    assertEq(IERC20(token6).balanceOf(solver), 100e6, 'the second transfer, to its own target');
    assertEq(IERC20(token6).balanceOf(address(hub)), 400e6, 'the rest stays put');
  }

  /// MGMT-08b — `rescueTokens` sends the native balance for both native sentinels
  function test_MGMT_08b_rescueStrandedNative() public {
    // The hub has no `receive`. A coinbase payment or a selfdestruct can put native value on the
    // hub. The cheatcode `vm.deal` has the same effect in the test.
    vm.deal(address(hub), 3 ether);
    uint256 recipientBefore = recipient.balance;
    uint256 solverBefore = solver.balance;

    ERC20Transfer[] memory erc20s = new ERC20Transfer[](2);
    erc20s[0] = ERC20Transfer({token: NATIVE, target: recipient, amount: 2 ether});
    erc20s[1] = ERC20Transfer({token: address(0), target: solver, amount: 0});

    ERC20Transfer[] memory sent = new ERC20Transfer[](2);
    sent[0] = erc20s[0];
    sent[1] = ERC20Transfer({token: address(0), target: solver, amount: 1 ether});
    vm.expectEmit(address(hub));
    emit IKSAllowanceHubV2.RescueTokens(sent, new ERC721Transfer[](0));

    vm.prank(rescuer);
    hub.rescueTokens(erc20s, new ERC721Transfer[](0));

    assertEq(recipient.balance - recipientBefore, 2 ether, 'under the native-token address');
    assertEq(solver.balance - solverBefore, 1 ether, 'and the rest under the zero address');
    assertEq(address(hub).balance, 0, 'hub drained');
  }

  /// MGMT-08c — only a rescuer or the default admin may rescue
  function test_MGMT_08c_rescueGuards() public {
    deal(token18, address(hub), 2 ether);
    ERC20Transfer[] memory erc20s = new ERC20Transfer[](1);
    erc20s[0] = ERC20Transfer({token: token18, target: recipient, amount: 1 ether});

    bytes32[] memory neededRoles = new bytes32[](2);
    neededRoles[0] = RESCUER_ROLE;
    neededRoles[1] = ADMIN_ROLE;

    vm.prank(relayer);
    vm.expectRevert(
      abi.encodeWithSelector(IManagementSimple.UnauthorizedAccount.selector, relayer, neededRoles)
    );
    hub.rescueTokens(erc20s, new ERC721Transfer[](0));
    assertEq(IERC20(token18).balanceOf(address(hub)), 2 ether, 'nothing moved');

    ERC20Transfer[] memory toZero = new ERC20Transfer[](1);
    toZero[0] = ERC20Transfer({token: token18, target: address(0), amount: 1 ether});
    // TokenHelper wraps the refusal of the token as ERC-7751 describes. The wrapped error reports
    // the call that failed.
    vm.prank(rescuer);
    vm.expectRevert(
      abi.encodeWithSelector(
        bytes4(keccak256('WrappedError(address,bytes4,bytes,bytes)')),
        token18,
        bytes4(keccak256('transfer(address,uint256)')),
        abi.encodeWithSelector(IERC20Errors.ERC20InvalidReceiver.selector, address(0)),
        abi.encodeWithSelector(bytes4(keccak256('ERC20TransferFailed()')))
      )
    );
    hub.rescueTokens(toZero, new ERC721Transfer[](0));

    // The default admin is the other accepted caller
    vm.prank(admin);
    hub.rescueTokens(erc20s, new ERC721Transfer[](0));
    assertEq(IERC20(token18).balanceOf(recipient), 1 ether, 'the admin rescued');
  }

  /**
   * MGMT-09 — `rescueTokens` recovers an NFT that `transferFrom` sent to the hub
   * @dev Only an unsafe transfer can strand an NFT, because the hub has no `onERC721Received`.
   */
  function test_MGMT_09_rescueErc721s() public {
    nft.mint(owner, STRANDED_NFT_ID);

    // `safeTransferFrom` reverts on the hub, because the hub implements no `onERC721Received`
    vm.prank(owner);
    nft.transferFrom(owner, address(hub), STRANDED_NFT_ID);
    assertEq(nft.ownerOf(STRANDED_NFT_ID), address(hub), 'stranded');

    ERC721Transfer[] memory nfts = new ERC721Transfer[](1);
    nfts[0] = ERC721Transfer({token: address(nft), tokenId: STRANDED_NFT_ID, target: recipient});

    vm.expectEmit(address(hub));
    emit IKSAllowanceHubV2.RescueTokens(new ERC20Transfer[](0), nfts);

    vm.prank(rescuer);
    hub.rescueTokens(new ERC20Transfer[](0), nfts);

    assertEq(nft.ownerOf(STRANDED_NFT_ID), recipient, 'recovered');
    assertEq(nft.ownerOf(NFT_ID), owner, 'the owner keeps what was never stranded');
  }

  // -----------------------------------------------------------------------------------------------
  // MGMT-11 — grantRole
  // -----------------------------------------------------------------------------------------------

  /// MGMT-11 — the admin of an ordinary role can grant it
  function test_MGMT_11_grantRole() public {
    vm.expectEmit(true, true, true, true, address(hub));
    emit IAccessControl.RoleGranted(CALLEE_ROLE, relayer, admin);

    vm.prank(admin);
    hub.grantRole(CALLEE_ROLE, relayer);

    assertTrue(hub.hasRole(CALLEE_ROLE, relayer), 'granted');
    assertEq(hub.getRoleAdmin(CALLEE_ROLE), ADMIN_ROLE, 'administered by the default admin');
  }

  /// MGMT-11b — the default admin role cannot be granted, revoked or renounced
  function test_MGMT_11b_defaultAdminRoleFollowsOwnershipOnly() public {
    vm.startPrank(admin);
    vm.expectRevert(IManagementSimple.DefaultAdminRoleActionNotAllowed.selector);
    hub.grantRole(ADMIN_ROLE, relayer);

    vm.expectRevert(IManagementSimple.DefaultAdminRoleActionNotAllowed.selector);
    hub.revokeRole(ADMIN_ROLE, admin);

    vm.expectRevert(IManagementSimple.DefaultAdminRoleActionNotAllowed.selector);
    hub.renounceRole(ADMIN_ROLE, admin);
    vm.stopPrank();

    assertFalse(hub.hasRole(ADMIN_ROLE, relayer), 'nothing granted');
    assertTrue(hub.hasRole(ADMIN_ROLE, admin), 'nothing revoked');
    assertEq(hub.owner(), admin, 'owner unchanged');
  }
}
