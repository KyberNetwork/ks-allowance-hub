// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IMulticall3} from 'forge-std/interfaces/IMulticall3.sol';

import {SignerAuthenticatorBase} from 'test/base/SignerAuthenticatorBase.sol';

import {
  CallerRecorderMock,
  ERC20DaiPermitMock,
  ERC721PermitV3Mock,
  ERC721PermitV4Mock,
  ReentrantPermitMock
} from 'test/mocks/PermitTokenMocks.sol';
import {SignerAuthenticatorMock} from 'test/mocks/SignerAuthenticatorMock.sol';
import {ERC20Mock} from 'test/mocks/TokenMocks.sol';

import {IKSAllowanceHubV2} from 'src/interfaces/IKSAllowanceHubV2.sol';
import {IAHV2Authenticator} from 'src/interfaces/base/IAHV2Authenticator.sol';
import {IAuthDelegator} from 'src/interfaces/base/IAuthDelegator.sol';

import {AHV2Order} from 'src/types/AHV2Order.sol';
import {AHV2Solution} from 'src/types/AHV2Solution.sol';
import {ERC20Allowance} from 'src/types/ERC20Allowance.sol';

import {IAllowanceTransfer} from 'ks-common-sc/src/interfaces/IAllowanceTransfer.sol';

import {IERC20Errors} from 'openzeppelin-contracts/contracts/interfaces/draft-IERC6093.sol';
import {IERC20} from 'openzeppelin-contracts/contracts/token/ERC20/IERC20.sol';
import {ERC20Permit} from 'openzeppelin-contracts/contracts/token/ERC20/extensions/ERC20Permit.sol';

/**
 * @title ForwarderTest
 * @notice `PF-01..06b`, `PF-08..09`, `PF-FUZZ`, `FWD-13`, `FWD-14`, `FWD-16..18`, `FWD-21..24` and
 * `FWD-PAUSE/VALUE/REENTRY` — the calls that {IKSAllowanceHubV2-forwardCalls} relays through
 * Multicall3 and that carry their own authorization, the `allowFailure` flag of each call, the
 * calls that the target refuses, and the checks that the hub does not do.
 * @dev Multicall3 makes a plain `call` for each entry, so the return value is never the oracle.
 * The oracle is the allowance, approval or nonce that the target holds afterwards.
 * @dev Every digest here comes from a type string that this file writes out from EIP-2612, the DAI
 * permit and the ERC-721 permit drafts. Every relayed call comes from a hand-written function
 * signature. No production constant and no production selector appears on the expected side of an
 * assertion.
 */
contract ForwarderTest is SignerAuthenticatorBase {
  // -----------------------------------------------------------------------------------------------
  // Literal type strings
  // -----------------------------------------------------------------------------------------------

  string internal constant L_DAI_PERMIT =
    'Permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed)';
  string internal constant L_ERC721_PERMIT =
    'Permit(address spender,uint256 tokenId,uint256 nonce,uint256 deadline)';
  string internal constant L_PERMIT2_DETAILS =
    'PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)';
  string internal constant L_PERMIT2_BATCH_STUB =
    'PermitBatch(PermitDetails[] details,address spender,uint256 sigDeadline)';
  /// @dev The stub of the single-permit Permit2 overload
  string internal constant L_PERMIT2_SINGLE_STUB =
    'PermitSingle(PermitDetails details,address spender,uint256 sigDeadline)';

  // -----------------------------------------------------------------------------------------------
  // Literal `permit` signatures. These six have one name in six interfaces, so the argument list
  // must identify a selector. A function cannot supply the selector.
  // -----------------------------------------------------------------------------------------------

  string internal constant S_EIP2612_PERMIT =
    'permit(address,address,uint256,uint256,uint8,bytes32,bytes32)';
  string internal constant S_DAI_PERMIT =
    'permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)';
  string internal constant S_ERC721_V3_PERMIT =
    'permit(address,uint256,uint256,uint8,bytes32,bytes32)';
  string internal constant S_ERC721_V4_PERMIT = 'permit(address,uint256,uint256,uint256,bytes)';
  string internal constant S_PERMIT2_BATCH_PERMIT =
    'permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)';
  string internal constant S_PERMIT2_SINGLE_PERMIT =
    'permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)';

  uint256 internal constant PERMIT_NFT_ID = 7;

  ERC20DaiPermitMock internal daiToken;
  ERC20Mock internal permitToken;
  ERC721PermitV3Mock internal nftV3;
  ERC721PermitV4Mock internal nftV4;

  struct PermitFuzz {
    uint8 entryCount;
    uint8 validMask;
    uint256 allowFailure;
    uint256 deadlineOffset;
  }

  function setUp() public override {
    super.setUp();

    permitToken = new ERC20Mock('Permit Token', 'PT', 18);
    permitToken.mint(owner, 1000 ether);
  }

  /// @dev Deploys the DAI-style permit token
  function _deployDai() internal {
    daiToken = new ERC20DaiPermitMock('Dai Flavoured Token');
  }

  /// @dev Deploys the Uniswap v3 permit NFT and mints `PERMIT_NFT_ID` to the owner
  function _deployNftV3() internal {
    nftV3 = new ERC721PermitV3Mock();
    nftV3.mint(owner, PERMIT_NFT_ID);
  }

  /// @dev Deploys the Uniswap v4 permit NFT and mints `PERMIT_NFT_ID` to the owner
  function _deployNftV4() internal {
    nftV4 = new ERC721PermitV4Mock();
    nftV4.mint(owner, PERMIT_NFT_ID);
  }

  // -----------------------------------------------------------------------------------------------
  // PF-01..05 — one case for each self-authorizing `permit` shape that a token or Permit2 accepts
  // -----------------------------------------------------------------------------------------------

  /// PF-01 — a relayed EIP-2612 permit sets the token allowance and spends the permit nonce
  function test_PF_01_eip2612PermitForwarded() public {
    uint256 value = 123 ether;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    bytes[] memory data = new bytes[](1);
    data[0] =
      _erc2612PermitCall('Permit Token', address(permitToken), address(hub), value, 0, deadline);

    // Anyone can relay the permit of another account. The signature in the permit is the
    // authorization. The `msg.sender` that the token sees is Multicall3 and not the relayer.
    vm.prank(relayer);
    IMulticall3.Result[] memory results =
      hub.forwardCalls(_call3s(_addresses(address(permitToken)), data, 0));

    assertEq(permitToken.allowance(owner, address(hub)), value, 'allowance');
    assertEq(permitToken.nonces(owner), 1, 'nonce consumed');
    assertEq(results.length, 1, 'one result per entry');
    assertEq(results[0].returnData.length, 0, 'an EIP-2612 permit returns nothing');
  }

  /**
   * PF-02 — a relayed DAI-style permit sets the maximum allowance and spends the permit nonce
   * @dev The `allowed` flag sets the allowance to the maximum or to zero. It is not an amount.
   */
  function test_PF_02_daiStylePermitForwarded() public {
    _deployDai();
    uint256 nonce = daiToken.nonces(owner);
    uint256 expiry = vm.getBlockTimestamp() + 1 hours;

    bytes32 structHash = keccak256(
      abi.encode(keccak256(bytes(L_DAI_PERMIT)), owner, address(hub), nonce, expiry, true)
    );
    (uint8 v, bytes32 r, bytes32 s) =
      vm.sign(ownerKey, lTypedDataHash(daiToken.DOMAIN_SEPARATOR(), structHash));

    bytes[] memory data = new bytes[](1);
    data[0] =
      abi.encodeWithSignature(S_DAI_PERMIT, owner, address(hub), nonce, expiry, true, v, r, s);

    vm.prank(relayer);
    hub.forwardCalls(_call3s(_addresses(address(daiToken)), data, 0));

    // DAI uses `allowed` to set the allowance to the maximum or to zero, and not as an amount
    assertEq(daiToken.allowance(owner, address(hub)), type(uint256).max, 'allowance');
    assertEq(daiToken.nonces(owner), nonce + 1, 'nonce consumed');
  }

  /// PF-03 — a relayed Uniswap v3 ERC-721 permit with a v/r/s signature sets the approval
  function test_PF_03_erc721V3PermitForwarded() public {
    _deployNftV3();
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    bytes32 structHash = keccak256(
      abi.encode(
        keccak256(bytes(L_ERC721_PERMIT)), address(hub), PERMIT_NFT_ID, uint256(0), deadline
      )
    );
    (uint8 v, bytes32 r, bytes32 s) = vm.sign(
      ownerKey, lTypedDataHash(lDomainSeparator('V3 Permit NFT', '1', address(nftV3)), structHash)
    );

    bytes[] memory data = new bytes[](1);
    data[0] =
      abi.encodeWithSignature(S_ERC721_V3_PERMIT, address(hub), PERMIT_NFT_ID, deadline, v, r, s);

    vm.prank(relayer);
    hub.forwardCalls(_call3s(_addresses(address(nftV3)), data, 0));

    assertEq(nftV3.getApproved(PERMIT_NFT_ID), address(hub), 'approval');
    assertEq(nftV3.nonces(PERMIT_NFT_ID), 1, 'nonce consumed');
  }

  /// PF-04 — a relayed Uniswap v4 ERC-721 permit with an unordered nonce sets the approval
  function test_PF_04_erc721V4PermitForwarded() public {
    _deployNftV4();
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;
    uint256 nonce = 99;

    bytes[] memory data = new bytes[](1);
    data[0] = _erc721V4Call(address(hub), deadline, nonce);

    vm.prank(relayer);
    hub.forwardCalls(_call3s(_addresses(address(nftV4)), data, 0));

    assertEq(nftV4.getApproved(PERMIT_NFT_ID), address(hub), 'approval');
    assertTrue(nftV4.nonceUsed(owner, nonce), 'nonce consumed');
  }

  /**
   * PF-05 — a relayed Permit2 batch `permit` sets the allowance, expiration and nonce
   * @dev This case covers one of the two Permit2 overloads.
   */
  function test_PF_05_permit2BatchPermitForwarded() public {
    uint160 amount = 42 ether;
    uint48 expiration = uint48(vm.getBlockTimestamp() + 1 days);
    uint256 sigDeadline = vm.getBlockTimestamp() + 1 hours;

    IAllowanceTransfer.PermitBatch memory batch =
      _permit2Batch(token18, amount, expiration, 0, address(hub), sigDeadline);
    bytes memory signature = _sign(ownerKey, _permit2BatchDigest(batch));

    bytes[] memory data = new bytes[](1);
    data[0] = abi.encodeWithSignature(S_PERMIT2_BATCH_PERMIT, owner, batch, signature);

    vm.prank(relayer);
    hub.forwardCalls(_call3s(_addresses(permit2), data, 0));

    (uint160 allowed, uint48 storedExpiration, uint48 storedNonce) =
      IAllowanceTransfer(permit2).allowance(owner, token18, address(hub));

    assertEq(allowed, amount, 'allowance');
    assertEq(storedExpiration, expiration, 'expiration');
    assertEq(storedNonce, 1, 'nonce bumped');
  }

  // -----------------------------------------------------------------------------------------------
  // PF-06 — a relayed call has no authority of its own
  // -----------------------------------------------------------------------------------------------

  /**
   * PF-06 — a relayed call that proves no authority is refused by its target
   * @dev Multicall3 holds no allowance, role or asset. A call that Multicall3 relays has no
   * authority beyond what its own payload proves. `transfer` moves the balance of Multicall3,
   * which is zero, so the token refuses the call.
   * @dev A payload that is too short to hold a selector reaches a target with no fallback, and the
   * call reverts without data.
   * @dev If `allowFailure` is true, the batch continues and the refusal is the result of the call.
   * If `allowFailure` is false, the batch reverts with the error of Multicall3.
   */
  function test_PF_06_relayedCallWithoutAuthorityIsRefusedByItsTarget() public {
    uint256 relayerBalance = permitToken.balanceOf(relayer);
    bytes memory insufficient =
      abi.encodeWithSelector(IERC20Errors.ERC20InsufficientBalance.selector, multicall3, 0, 1);

    bytes[] memory data = new bytes[](1);
    data[0] = abi.encodeCall(IERC20.transfer, (relayer, 1));

    vm.prank(relayer);
    vm.expectRevert(_callFailed());
    hub.forwardCalls(_call3s(_addresses(address(permitToken)), data, 0));
    assertEq(permitToken.balanceOf(relayer), relayerBalance, 'the relayer gained nothing');

    // With `allowFailure` true, the batch records the same refusal as the result of that entry
    vm.prank(relayer);
    IMulticall3.Result[] memory results =
      hub.forwardCalls(_call3s(_addresses(address(permitToken)), data, 1));
    assertFalse(results[0].success, 'the entry is recorded as failed');
    assertEq(results[0].returnData, insufficient, 'the result holds the token revert data');
    assertEq(permitToken.balanceOf(relayer), relayerBalance, 'and the relayer still gained nothing');
    assertEq(permitToken.balanceOf(multicall3), 0, 'Multicall3 holds nothing');

    // An empty payload, a payload shorter than a selector and a zero selector all reach a token
    // that has no fallback. The token reverts without data.
    bytes[] memory shapes = new bytes[](3);
    shapes[0] = '';
    shapes[1] = hex'010203';
    shapes[2] = abi.encodePacked(bytes4(0));

    for (uint256 i = 0; i < shapes.length; i++) {
      bytes[] memory single = new bytes[](1);
      single[0] = shapes[i];

      vm.prank(relayer);
      vm.expectRevert(_callFailed());
      hub.forwardCalls(_call3s(_addresses(address(permitToken)), single, 0));

      vm.prank(relayer);
      results = hub.forwardCalls(_call3s(_addresses(address(permitToken)), single, 1));
      assertEq(results.length, 1, 'the batch carried on');
      assertEq(results[0].returnData.length, 0, 'and the entry returned no data');
    }
  }

  /// PF-06b — a relayed call that fails on its target unwinds the entries that ran before it
  function test_PF_06b_failingTransferUnwindsTheBatch() public {
    uint256 value = 11 ether;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    address[] memory targets = new address[](2);
    targets[0] = address(permitToken);
    targets[1] = address(permitToken);

    bytes[] memory data = new bytes[](2);
    data[0] =
      _erc2612PermitCall('Permit Token', address(permitToken), address(hub), value, 0, deadline);
    data[1] = abi.encodeCall(IERC20.transfer, (relayer, 1));

    vm.prank(relayer);
    vm.expectRevert(_callFailed());
    hub.forwardCalls(_call3s(targets, data, 0));

    assertEq(permitToken.allowance(owner, address(hub)), 0, 'the earlier permit rolled back');
    assertEq(permitToken.nonces(owner), 0, 'and burned nothing');
  }

  // -----------------------------------------------------------------------------------------------
  // PF-08..09 — the two directions of `allowFailure`
  // -----------------------------------------------------------------------------------------------

  /// PF-08 — with `allowFailure` false, a failing call reverts the batch with Multicall3's error
  function test_PF_08_failingCallRevertsWithMulticall3ErrorWhenNotAllowed() public {
    uint256 value = 7 ether;
    uint256 expired = vm.getBlockTimestamp() - 1;

    (address[] memory targets, bytes[] memory data) = _goodThenExpired(value, expired);

    vm.prank(relayer);
    vm.expectRevert(_callFailed());
    hub.forwardCalls(_call3s(targets, data, 0));

    assertEq(permitToken.allowance(owner, address(hub)), 0, 'the good permit rolled back too');
    assertEq(permitToken.nonces(owner), 0, 'nothing consumed');
  }

  /// PF-09 — with `allowFailure` true, a failing call is recorded and the batch continues
  function test_PF_09_failingCallIsCarriedPastWhenAllowed() public {
    uint256 value = 7 ether;
    uint256 expired = vm.getBlockTimestamp() - 1;

    (address[] memory targets, bytes[] memory data) = _goodThenExpired(value, expired);

    vm.prank(relayer);
    IMulticall3.Result[] memory results = hub.forwardCalls(_call3s(targets, data, 1 << 1));

    assertEq(permitToken.allowance(owner, address(hub)), value, 'the good permit landed');
    assertEq(permitToken.nonces(owner), 1, 'and consumed exactly its own nonce');

    assertEq(results.length, 2, 'one result per entry');
    assertTrue(results[0].success, 'the permit that worked succeeded');
    assertEq(results[0].returnData.length, 0, 'the permit that worked returned nothing');
    assertFalse(results[1].success, 'the one that failed is recorded as failed');
    assertEq(
      results[1].returnData,
      abi.encodeWithSelector(ERC20Permit.ERC2612ExpiredSignature.selector, expired),
      'the one that failed returned its revert data'
    );
  }

  // -----------------------------------------------------------------------------------------------
  // PF-FUZZ
  // -----------------------------------------------------------------------------------------------

  /**
   * PF-FUZZ — a batch settles if and only if every entry that fails has `allowFailure` true
   * @dev Each entry is an EIP-2612 permit against the same token. A valid permit has the next
   * sequential nonce. An invalid permit is past its deadline and consumes no nonce, so the sequence
   * stays intact for any set of skipped entries.
   * @dev The oracle is the allowance and the nonce counter of the token, and never the return value
   * of the call.
   */
  function testFuzz_PF_FUZZ_allowFailureBits(PermitFuzz memory f) public {
    uint256 count = bound(f.entryCount, 1, 4);
    uint256 deadline = vm.getBlockTimestamp() + bound(f.deadlineOffset, 1, 30 days);
    uint256 expired = vm.getBlockTimestamp() - 1;

    address[] memory targets = new address[](count);
    bytes[] memory data = new bytes[](count);

    uint256 validCount;
    uint256 lastValidValue;
    bool bubbles;

    for (uint256 i = 0; i < count; i++) {
      targets[i] = address(permitToken);
      bool valid = (uint256(f.validMask) >> i) & 1 == 1;

      if (valid) {
        uint256 value = (i + 1) * 1 ether;
        data[i] = _erc2612PermitCall(
          'Permit Token', address(permitToken), address(hub), value, validCount, deadline
        );
        validCount++;
        lastValidValue = value;
      } else {
        data[i] = _erc2612PermitCall(
          'Permit Token', address(permitToken), address(hub), 1 ether, 0, expired
        );
        // One failure that is not allowed reverts the whole batch
        if ((f.allowFailure >> i) & 1 == 0) {
          bubbles = true;
        }
      }
    }

    if (bubbles) {
      vm.prank(relayer);
      vm.expectRevert(_callFailed());
      hub.forwardCalls(_call3s(targets, data, f.allowFailure));

      assertEq(permitToken.allowance(owner, address(hub)), 0, 'the whole batch rolled back');
      assertEq(permitToken.nonces(owner), 0, 'and burned no nonce');
      return;
    }

    vm.prank(relayer);
    IMulticall3.Result[] memory results = hub.forwardCalls(_call3s(targets, data, f.allowFailure));

    assertEq(results.length, count, 'one result per entry');
    assertEq(permitToken.nonces(owner), validCount, 'one nonce per permit that worked');
    assertEq(
      permitToken.allowance(owner, address(hub)),
      lastValidValue,
      'the last permit that worked is the allowance that stands'
    );

    for (uint256 i = 0; i < count; i++) {
      bool valid = (uint256(f.validMask) >> i) & 1 == 1;
      if (valid) {
        assertEq(results[i].returnData.length, 0, 'a permit that worked returns nothing');
      } else {
        assertEq(
          results[i].returnData,
          abi.encodeWithSelector(ERC20Permit.ERC2612ExpiredSignature.selector, expired),
          'a skipped entry carries its revert data'
        );
      }
    }
  }

  // -----------------------------------------------------------------------------------------------
  // FWD-13, FWD-14, FWD-16 — a relayed `updateAuthentication`, and the authenticator calls that
  // refuse Multicall3 as the caller
  // -----------------------------------------------------------------------------------------------

  /**
   * FWD-13 — a relayed `updateAuthentication` approves a signer, on the nonce of the authenticator
   * @dev This call is not a token permit. It is an instruction of the owner to an authenticator
   * and specifies the signer that can sign for the owner. The relayer relays the call, so the
   * approval and the order that uses it fit in one transaction.
   * @dev The authenticator owns the replay protection for the call. Its nonce bitmap changes and
   * the nonce bitmap of the hub does not, because the hub only relays the call and spends no nonce
   * of its own.
   * @dev The relay reaches an authenticator that the owner never delegated, and the authenticator
   * stays undelegated. An order on the delegated path needs the delegation. `updateAuthentication`
   * has the signature of the owner, so the relay needs no delegation.
   */
  function test_FWD_13_updateAuthenticationIsRelayedAndApprovesTheSigner() public {
    uint256 nonce = 300;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    assertFalse(hub.authDelegated(owner, address(authenticator)), 'the owner never delegated it');

    bytes memory approvalSig = _signSignerUpdate(signer, true, nonce, deadline);

    bytes[] memory data = new bytes[](1);
    data[0] = abi.encodeCall(
      IAHV2Authenticator.updateAuthentication,
      (owner, _approveSigner(signer), nonce, deadline, approvalSig)
    );

    vm.prank(relayer);
    IMulticall3.Result[] memory results =
      hub.forwardCalls(_call3s(_addresses(address(authenticator)), data, 0));

    assertTrue(authenticator.approvedSigners(owner, signer), 'the signer is approved');
    assertEq(
      authenticator.nonces(lNonceKey(owner), nonce >> 8),
      1 << (nonce & 0xff),
      'the authenticator burned that nonce'
    );
    assertEq(
      hub.nonces(lNonceKey(owner), nonce >> 8), 0, 'and the hub burned nothing on this solution'
    );
    assertEq(results[0].returnData.length, 0, 'updateAuthentication returns nothing');
    assertFalse(hub.authDelegated(owner, address(authenticator)), 'and still nothing is delegated');
  }

  /**
   * FWD-14 — a relayed `updateAuthentication` with an empty signature is refused for an owner
   * @dev Multicall3 makes the call, so the authenticator sees Multicall3 as `msg.sender`. It never
   * sees the account that submitted the transaction. The owner branch of the authenticator is
   * therefore not reachable from here. The authenticator checks the empty signature, which the
   * owner branch would accept, and the check fails.
   * @dev The failed check prevents a relay through the hub from replacing the owner. If the
   * authenticator accepted the hub as proof of the identity of the owner, this call would approve a
   * signer for `owner` with no proof from the owner. Any account that pays for the gas could then
   * submit it.
   */
  function test_FWD_14_emptySignatureIsRefusedEvenFromTheOwner() public {
    uint256 nonce = 301;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    bytes memory noSignature = '';

    bytes[] memory data = new bytes[](1);
    data[0] = abi.encodeCall(
      IAHV2Authenticator.updateAuthentication,
      (owner, _approveSigner(recipient), nonce, deadline, noSignature)
    );
    address[] memory targets = _addresses(address(authenticator));

    vm.prank(owner);
    IMulticall3.Result[] memory results = hub.forwardCalls(_call3s(targets, data, 1));

    assertFalse(results[0].success, 'the relayed call failed');
    assertEq(
      results[0].returnData,
      abi.encodeWithSelector(SignerAuthenticatorMock.InvalidUpdateSignature.selector),
      'on the empty signature'
    );
    assertFalse(authenticator.approvedSigners(owner, recipient), 'nothing was approved');

    // The same instruction from the same account, sent directly to the authenticator. There the
    // owner is `msg.sender` and the authenticator accepts the empty signature. The refusal above
    // therefore shows an effect of the relay and not of the payload.
    vm.prank(owner);
    authenticator.updateAuthentication(
      owner, _approveSigner(recipient), nonce, deadline, noSignature
    );
    assertTrue(
      authenticator.approvedSigners(owner, recipient), 'accepted when the owner calls directly'
    );
  }

  /// FWD-21 — a relayed `updateDelegation` delegates on the signature of the owner and the nonce of
  /// the hub
  function test_FWD_21_updateDelegationIsRelayed() public {
    uint256 nonce = 310;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;
    bytes memory sig =
      _signAuthDelegation(ownerKey, owner, address(authenticator), true, '', nonce, deadline);

    bytes[] memory data = new bytes[](1);
    data[0] = abi.encodeCall(
      IAuthDelegator.updateDelegation,
      (owner, address(authenticator), true, '', nonce, deadline, sig)
    );

    vm.prank(relayer);
    hub.forwardCalls(_call3s(_addresses(address(hub)), data, 0));

    assertTrue(hub.authDelegated(owner, address(authenticator)), 'delegated');
    assertEq(
      hub.nonces(lNonceKey(owner), nonce >> 8), 1 << (nonce & 0xff), 'the hub burned that nonce'
    );
  }

  /**
   * FWD-22 — a relayed `updateDelegation` needs the signature of the owner, also when the owner
   * relays it
   * @dev The hub sees Multicall3 as the caller and never sees the owner. An owner who forwards a
   * delegation of the owner must therefore sign it.
   */
  function test_FWD_22_relayedDelegationNeedsTheOwnersSignature() public {
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    bytes[] memory data = new bytes[](1);
    data[0] = abi.encodeCall(
      IAuthDelegator.updateDelegation, (owner, address(authenticator), true, '', 0, deadline, '')
    );
    vm.prank(owner);
    IMulticall3.Result[] memory results =
      hub.forwardCalls(_call3s(_addresses(address(hub)), data, 1));
    assertFalse(results[0].success, 'the relayed call failed');
    assertEq(
      results[0].returnData,
      abi.encodeWithSelector(IAuthDelegator.InvalidDelegationSignature.selector),
      'on the missing signature'
    );
    assertFalse(hub.authDelegated(owner, address(authenticator)), 'the owner is not delegated');
  }

  /**
   * FWD-16 — Multicall3 relays `initAuthentication` and `authenticate`, and the authenticator
   * refuses Multicall3 as the caller because Multicall3 is not the hub
   * @dev `initAuthentication` and `authenticate` accept only the hub as the caller. A relay makes
   * Multicall3 the caller, so the authenticator refuses each call with
   * {SignerAuthenticatorMock-CallerNotAuthorized} that reports Multicall3. The state of the
   * authenticator does not change.
   * @dev If `allowFailure` is true, the batch records the refusal as the result of that entry. If
   * `allowFailure` is false, the batch reverts with the error of Multicall3.
   */
  function test_FWD_16_authenticatorRefusesMulticall3OnHubOnlyCalls() public {
    bytes memory payload = _encodeSigner(relayer);

    address[] memory targets = _addresses(address(authenticator));

    bytes[] memory initData = new bytes[](1);
    initData[0] = abi.encodeCall(IAHV2Authenticator.initAuthentication, (owner, payload));

    AHV2Order memory order =
      _openAhv2Order(new ERC20Allowance[](0), _noHooks(), _noCalls(), 0, vm.getBlockTimestamp());

    AHV2Solution memory solution;
    bytes[] memory authenticateData = new bytes[](1);
    authenticateData[0] =
      abi.encodeCall(IAHV2Authenticator.authenticate, (order, bytes32(0), solution, payload));

    // When the test sends the two calls directly to the authenticator, each call reaches its
    // hub-only gate. The refusals below therefore concern the caller and not a malformed payload.
    _assertReachesTheHubOnlyGate(initData[0], 'initAuthentication');
    _assertReachesTheHubOnlyGate(authenticateData[0], 'authenticate');

    bytes memory refusal =
      abi.encodeWithSelector(SignerAuthenticatorMock.CallerNotAuthorized.selector, multicall3);

    vm.prank(relayer);
    vm.expectRevert(_callFailed());
    hub.forwardCalls(_call3s(targets, initData, 0));

    assertFalse(
      authenticator.approvedSigners(owner, relayer), 'no signer was approved on the owner'
    );

    // With `allowFailure` true, the batch records the refusal as the result of the entry
    vm.prank(relayer);
    IMulticall3.Result[] memory results = hub.forwardCalls(_call3s(targets, initData, 1));
    assertEq(results[0].returnData, refusal, 'the result holds the authenticator refusal');
    assertFalse(authenticator.approvedSigners(owner, relayer), 'and still no signer was approved');

    vm.prank(relayer);
    results = hub.forwardCalls(_call3s(targets, authenticateData, 1));
    assertEq(results[0].returnData, refusal, 'authenticate is refused the same way');
  }

  // -----------------------------------------------------------------------------------------------
  // FWD-17..18 — the single permit of Permit2, and the shape of a batch
  // -----------------------------------------------------------------------------------------------

  /**
   * FWD-17 — a relayed Permit2 single `permit` sets the allowance
   * @dev The two overloads differ only in whether `details` is an array. Their selectors are
   * different, but no `.selector` expression can show the difference.
   * @dev PF-05 covers the batch form. This case covers the single form, and it fails if the two
   * signature strings are exchanged.
   */
  function test_FWD_17_permit2SinglePermitForwarded() public {
    uint160 amount = 17 ether;
    uint48 expiration = uint48(vm.getBlockTimestamp() + 2 days);
    uint256 sigDeadline = vm.getBlockTimestamp() + 1 hours;

    IAllowanceTransfer.PermitSingle memory single = IAllowanceTransfer.PermitSingle({
      details: IAllowanceTransfer.PermitDetails({
        token: token6, amount: amount, expiration: expiration, nonce: 0
      }),
      spender: address(hub),
      sigDeadline: sigDeadline
    });

    bytes memory signature = _sign(ownerKey, _permit2SingleDigest(single));

    bytes[] memory data = new bytes[](1);
    data[0] = abi.encodeWithSignature(S_PERMIT2_SINGLE_PERMIT, owner, single, signature);

    vm.prank(relayer);
    hub.forwardCalls(_call3s(_addresses(permit2), data, 0));

    (uint160 allowed, uint48 storedExpiration, uint48 storedNonce) =
      IAllowanceTransfer(permit2).allowance(owner, token6, address(hub));

    assertEq(allowed, amount, 'allowance');
    assertEq(storedExpiration, expiration, 'expiration');
    assertEq(storedNonce, 1, 'nonce bumped');
  }

  /// FWD-18 — an empty batch is a legal no-op and not an error
  function test_FWD_18_emptyBatchIsANoOp() public {
    vm.prank(relayer);
    IMulticall3.Result[] memory results = hub.forwardCalls(new IMulticall3.Call3[](0));

    assertEq(results.length, 0, 'no entries, no results');
  }

  // -----------------------------------------------------------------------------------------------
  // FWD-PAUSE / FWD-VALUE / FWD-REENTRY — the guards `forwardCalls` does not apply
  // -----------------------------------------------------------------------------------------------

  /**
   * FWD-PAUSE-01 — a pause does not close `forwardCalls`
   * @dev This is intended. A relayed permit moves no assets and only records an allowance.
   * @dev A pause blocks the spending of an allowance that a call grants during the pause. If
   * `forwardCalls` stays open, a user can still submit the approval in a transaction.
   */
  function test_FWD_PAUSE_01_forwardStillWorksWhilePaused() public {
    uint256 value = 5 ether;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    bytes[] memory data = new bytes[](1);
    data[0] =
      _erc2612PermitCall('Permit Token', address(permitToken), address(hub), value, 0, deadline);

    vm.prank(guardian);
    hub.pause();

    vm.prank(relayer);
    hub.forwardCalls(_call3s(_addresses(address(permitToken)), data, 0));

    assertTrue(hub.paused(), 'the hub is still paused');
    assertEq(permitToken.allowance(owner, address(hub)), value, 'and the permit was relayed');
  }

  /**
   * FWD-VALUE-01 — value sent with `forwardCalls` remains in the hub, not Multicall3
   * @dev `forwardCalls` is payable and has no native-spend guard, because none of the calls that it
   * relays takes value. `forwardCalls` passes `calls` and never passes `msg.value`.
   * @dev Value that the caller sends with the call remains in the hub, which has no refund path. A
   * rescuer can recover the value, and the caller receives no refund.
   */
  function test_FWD_VALUE_01_valueSentWithForwardIsStranded() public {
    uint256 value = 5 ether;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    bytes[] memory data = new bytes[](1);
    data[0] =
      _erc2612PermitCall('Permit Token', address(permitToken), address(hub), value, 0, deadline);

    vm.deal(relayer, 1 ether);
    assertEq(address(hub).balance, 0, 'the hub starts empty');

    vm.prank(relayer);
    hub.forwardCalls{value: 1 ether}(_call3s(_addresses(address(permitToken)), data, 0));

    assertEq(address(hub).balance, 1 ether, 'every wei of it stayed behind');
    assertEq(multicall3.balance, 0, 'and none reached Multicall3');
    assertEq(relayer.balance, 0, 'and none came back to the sender');
    assertEq(permitToken.allowance(owner, address(hub)), value, 'the permit itself still landed');
  }

  /**
   * FWD-REENTRY-01 — a relayed permit may reenter the hub and start an order
   * @dev This behaviour is intended, and the test records it. The hub refuses no order that
   * starts inside a `forwardCalls` batch. `forwardCalls` moves no assets of its own, so a target
   * that the batch calls can open an order.
   * @dev The order has its own authorization. Here the authorization is the Permit2 signature of
   * the owner over a witness that is open to any caller. Without this signature, the token contract
   * could not submit the order.
   * @dev The assertion is that the reentrant order settled, and not only that no call reverted.
   */
  function test_FWD_REENTRY_01_relayedPermitMayReenterTheHub() public {
    ReentrantPermitMock reentrant = new ReentrantPermitMock(address(hub));

    uint160 amount = 6 ether;
    uint256 nonce = 310;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    AHV2Order memory order = _openAhv2Order(
      permit2,
      _allowances(ERC20Allowance({token: token18, amount: amount})),
      _noHooks(),
      _calls(_calleeCall(hex'01')),
      nonce,
      deadline
    );

    reentrant.setReentry(
      abi.encodeCall(
        IKSAllowanceHubV2.settleOrder,
        (order, _signPermit2Order(order), _defaultSolution(order), '')
      )
    );

    // A well-formed EIP-2612 payload. The mock ignores the arguments and calls back instead of
    // checking them.
    bytes[] memory data = new bytes[](1);
    data[0] = abi.encodeWithSignature(
      S_EIP2612_PERMIT, owner, address(hub), uint256(1), deadline, uint8(27), bytes32(0), bytes32(0)
    );

    uint256 before = _calleeBalance();

    vm.prank(relayer);
    hub.forwardCalls(_call3s(_addresses(address(reentrant)), data, 0));

    assertEq(reentrant.permitCount(), 1, '`forwardCalls` did relay the permit');
    assertEq(_calleeBalance() - before, amount, 'the reentrant order settled');
    assertEq(callee.callCount(), 1, 'and its call ran');
    assertEq(callee.seenOrderOwner(), owner, 'with the owner as the order owner while it ran');
    assertEq(callee.seenOrderSolver(), address(reentrant), 'and the permit target as the solver');
    assertEq(callee.seenSolutionApprover(), address(0), 'and the order names no approver');
    assertTrue(callee.contextMatches(), 'the bundled values match the three getters');
  }

  /// FWD-23 — Multicall3 relays a permit and a failing call in the same way when the test calls it
  /// directly
  function test_FWD_23_multicall3RelaysWhenCalledDirectly() public {
    uint256 value = 17 ether;
    uint256 deadline = vm.getBlockTimestamp() + 1 hours;

    bytes[] memory data = new bytes[](1);
    data[0] =
      _erc2612PermitCall('Permit Token', address(permitToken), address(hub), value, 0, deadline);

    vm.prank(relayer);
    IMulticall3.Result[] memory results =
      IMulticall3(multicall3).aggregate3(_call3s(_addresses(address(permitToken)), data, 0));

    assertEq(permitToken.allowance(owner, address(hub)), value, 'allowance');
    assertEq(permitToken.nonces(owner), 1, 'nonce consumed');
    assertEq(results.length, 1, 'one result per entry');

    // A permit and then a transfer of tokens that Multicall3 does not hold reverts with the own
    // error of Multicall3. The entries before the transfer do not change this.
    bytes[] memory failing = new bytes[](2);
    failing[0] =
      _erc2612PermitCall('Permit Token', address(permitToken), address(hub), value, 1, deadline);
    failing[1] = abi.encodeCall(IERC20.transfer, (relayer, 1));

    address[] memory targets = new address[](2);
    targets[0] = address(permitToken);
    targets[1] = address(permitToken);

    vm.prank(relayer);
    vm.expectRevert(_callFailed());
    IMulticall3(multicall3).aggregate3(_call3s(targets, failing, 0));
    assertEq(permitToken.nonces(owner), 1, 'the permit ahead of the failure rolled back');
  }

  /// FWD-24 — `hub.forwardCalls` calls the target with Multicall3 as the caller
  function test_FWD_24_hubForwardsThroughMulticall3() public {
    CallerRecorderMock recorder = new CallerRecorderMock();

    bytes[] memory data = new bytes[](1);
    data[0] = abi.encodeWithSignature(
      S_EIP2612_PERMIT,
      owner,
      address(hub),
      uint256(1),
      vm.getBlockTimestamp() + 1 hours,
      uint8(27),
      bytes32(0),
      bytes32(0)
    );

    vm.prank(relayer);
    hub.forwardCalls(_call3s(_addresses(address(recorder)), data, 0));

    assertEq(recorder.permitCount(), 1, 'the target was called once');
    assertEq(recorder.lastCaller(), multicall3, 'Multicall3 is the caller');
  }

  // -----------------------------------------------------------------------------------------------
  // Helpers
  // -----------------------------------------------------------------------------------------------

  /// @dev A direct call must reach the hub-only gate of the authenticator, which proves that the
  /// payload is valid
  function _assertReachesTheHubOnlyGate(bytes memory callData, string memory what) private {
    (bool ok, bytes memory ret) = address(authenticator).call(callData);
    assertFalse(ok, string.concat(what, ' refused the call'));
    assertEq(
      ret,
      abi.encodeWithSelector(SignerAuthenticatorMock.CallerNotAuthorized.selector, address(this)),
      string.concat('and refused it at the hub-only gate, so the payload reached the real ', what)
    );
  }

  /// @dev The single-allowance digest of Permit2, rebuilt from the literals above
  function _permit2SingleDigest(IAllowanceTransfer.PermitSingle memory single)
    internal
    view
    returns (bytes32)
  {
    bytes32 detailsHash = keccak256(
      abi.encode(
        keccak256(bytes(L_PERMIT2_DETAILS)),
        single.details.token,
        single.details.amount,
        single.details.expiration,
        single.details.nonce
      )
    );

    bytes32 structHash = keccak256(
      abi.encode(
        keccak256(abi.encodePacked(L_PERMIT2_SINGLE_STUB, L_PERMIT2_DETAILS)),
        detailsHash,
        single.spender,
        single.sigDeadline
      )
    );

    return lTypedDataHash(_permit2DomainSeparator(), structHash);
  }

  /// @dev A valid permit and then a permit that is past its deadline, with one target for both
  function _goodThenExpired(uint256 value, uint256 expired)
    internal
    view
    returns (address[] memory targets, bytes[] memory data)
  {
    targets = new address[](2);
    targets[0] = address(permitToken);
    targets[1] = address(permitToken);

    data = new bytes[](2);
    data[0] = _erc2612PermitCall(
      'Permit Token', address(permitToken), address(hub), value, 0, vm.getBlockTimestamp() + 1 hours
    );
    data[1] =
      _erc2612PermitCall('Permit Token', address(permitToken), address(hub), value, 1, expired);
  }

  /// @dev The revert of Multicall3 when a call that has `allowFailure` false fails
  function _callFailed() internal pure returns (bytes memory) {
    return abi.encodeWithSignature('Error(string)', 'Multicall3: call failed');
  }

  function _erc721V4Call(address spender, uint256 deadline, uint256 nonce)
    internal
    view
    returns (bytes memory)
  {
    bytes32 structHash = keccak256(
      abi.encode(keccak256(bytes(L_ERC721_PERMIT)), spender, PERMIT_NFT_ID, nonce, deadline)
    );
    bytes memory signature = _sign(
      ownerKey, lTypedDataHash(lDomainSeparator('V4 Permit NFT', '1', address(nftV4)), structHash)
    );
    return
      abi.encodeWithSignature(
        S_ERC721_V4_PERMIT, spender, PERMIT_NFT_ID, deadline, nonce, signature
      );
  }

  /// @dev The allowance batch digest of Permit2, rebuilt from the literals above
  function _permit2BatchDigest(IAllowanceTransfer.PermitBatch memory batch)
    internal
    view
    returns (bytes32)
  {
    bytes32[] memory detailHashes = new bytes32[](batch.details.length);
    for (uint256 i = 0; i < batch.details.length; i++) {
      detailHashes[i] = keccak256(
        abi.encode(
          keccak256(bytes(L_PERMIT2_DETAILS)),
          batch.details[i].token,
          batch.details[i].amount,
          batch.details[i].expiration,
          batch.details[i].nonce
        )
      );
    }

    bytes32 structHash = keccak256(
      abi.encode(
        keccak256(abi.encodePacked(L_PERMIT2_BATCH_STUB, L_PERMIT2_DETAILS)),
        keccak256(abi.encodePacked(detailHashes)),
        batch.spender,
        batch.sigDeadline
      )
    );

    return lTypedDataHash(_permit2DomainSeparator(), structHash);
  }

  function _permit2Batch(
    address token,
    uint160 amount,
    uint48 expiration,
    uint48 nonce,
    address spender,
    uint256 sigDeadline
  ) internal pure returns (IAllowanceTransfer.PermitBatch memory batch) {
    IAllowanceTransfer.PermitDetails[] memory details = new IAllowanceTransfer.PermitDetails[](1);
    details[0] = IAllowanceTransfer.PermitDetails({
      token: token, amount: amount, expiration: expiration, nonce: nonce
    });
    batch = IAllowanceTransfer.PermitBatch({
      details: details, spender: spender, sigDeadline: sigDeadline
    });
  }
}
