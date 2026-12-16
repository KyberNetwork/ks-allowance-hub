# KS Allowance Hub

The allowance hub separates token approval from execution. An owner approves the hub, or Permit2,
once instead of approving each callee. The hub transfers the owner's tokens to the targets of an
order and then calls whitelisted callees.

The hub calls only callees that hold `WHITELISTED_CALLEE_ROLE`. Therefore no other contract can
reach the allowances that the owners give to the hub. Guardians can revoke that role without the
admin.

## KSAllowanceHubV2

### Orders

The owner authorizes an `AHV2Order`. The order names these items:

- the assets that may leave the owner
- the authentication method of the order
- the account that may submit the order
- the hooks that limit the result
- the calls to callees that the order makes

A solver supplies an `AHV2Solution`. The owner does not sign the solution. The solution holds the
target and the amount of each ERC20 transfer. The solution also holds the target of each ERC721
transfer and the solver data of each call.

```
AHV2Order(address owner,address authenticator,address exclusiveCaller,ERC20Allowance[] erc20Allowances,ERC721Approval[] erc721Approvals,HookParams[] hooks,CallParams[] calls,uint256 flags,address solutionApprover,uint256 nonce,uint256 expiration,bytes clientData)
AHV2Solution(address[] erc20Targets,uint160[] erc20Amounts,address[] erc721Targets,uint256[] callValues,bytes[] solverData,uint256 nonce,uint256 expiration)
CallParams(address callee,bytes ownerData)
HookParams(address hook,bytes data)
SolutionApproval(AHV2Order order,AHV2Solution solution)
```

`exclusiveCaller` is the only account other than the owner that may submit the order. The hub
reverts with `NotExclusiveCallerOrOwner` for any other caller. When `exclusiveCaller` is the zero
address, any account may submit. When `solutionApprover` is the zero address, the hub accepts any
solution without an approval.

The hub reverts when `block.timestamp` is later than `order.expiration` or `solution.expiration`.
The solution must have these entries:

- one `erc20Targets` entry and one `erc20Amounts` entry for each ERC20 transfer
- one `erc721Targets` entry for each ERC721 transfer
- one `callValues` entry and one `solverData` entry for each call

The hub reverts otherwise. An ERC20 transfer sends `solution.erc20Amounts[i]`. This amount must not
exceed the allowance of the transfer.

`flags` is a bit field that the owner signs with the order:

| Bits | Meaning |
|---|---|
| 248 to 255, the high byte | the number of leading `erc20Allowances` that the hub draws from the owner's Permit2 allowance in one Permit2 call. The hub draws the other entries from the owner's allowance to the hub |
| `j` | hook `j` runs `beforeSettlement` |
| `64 + j` | hook `j` runs `afterSettlement` |

A zero count makes the hub draw every transfer from the allowance to the hub. A count equal to
`erc20Allowances.length` makes the hub draw every transfer through Permit2. The hub reverts with
`TooManyPermit2Transfers` for a larger count. The hub ignores the other bits. When
`order.authenticator` is the Permit2 address, the hub does not use or check the count.

An order has at most 64 hooks. The hub reverts with `TooManyHooks` for more hooks. Outside the
Permit2 signature transfer flow, an order has at most 255 ERC20 transfers. The hub reverts with
`TooManyERC20s` for more transfers.

A settlement runs in this order:

1. The hub checks the expirations.
2. The hub checks the caller against `exclusiveCaller`. The hub authenticates the order, as
   `order.authenticator` requires. On the Permit2 signature transfer flow, Permit2 checks the
   owner's signature in step 6.
3. The hub checks the solution approval, unless `solutionApprover` is the zero address.
4. The hub checks the number of hooks, then calls `beforeSettlement` on each hook that `flags`
   selects.
5. The hub checks the lengths of the solution's ERC20, ERC721 and `callValues` arrays, then emits
   the `SettleOrder` event.
6. The hub transfers the ERC20 tokens to the targets of the solution. Outside the Permit2 signature
   transfer flow, the hub first checks the number of ERC20 transfers and the Permit2 count.
7. The hub transfers the ERC721 tokens to the targets of the solution.
8. The hub checks the length of `solution.solverData`. Then the hub makes `order.calls` in order
   through `IAHV2Callee.execute(ownerData, solverData)`. Call `i` passes its own `ownerData`. Call
   `i` also sends `solution.callValues[i]` as native value and passes `solution.solverData[i]` as
   `solverData`.
9. The hub calls `afterSettlement` on each hook that `flags` selects.

`settleOrder` returns the return data of each call, in order.

The solution approval is an EIP-712 `SolutionApproval` that `solutionApprover` signs. The hub spends
`solution.nonce` in the namespace of the approver. Therefore each approval settles at most once.
The hub spends no nonce when it checks no approval.

An order with no hooks, no calls and a zero `solutionApprover` does not limit the solver. The solver
chooses every target and every ERC20 amount up to the allowance.

### Hooks

```
HookParams(address hook,bytes data)
```

`order.flags` selects the calls that the hub makes to each hook. Any address may be a hook. A hook
needs no role.

The hub calls `IAHV2Hook` with the order, the order hash, the solver, the solution and the index of
the hook's entry in `order.hooks`. The hook reads its own `data` from the order at that index. The
hub passes the result of `beforeSettlement` to `afterSettlement` as `beforeSettlementResult`. The
result is empty when `flags` does not select `beforeSettlement` for the hook. A hook reverts to
refuse the order.

When `order.authenticator` is the Permit2 address, the `beforeSettlement` hooks run before Permit2
checks the permit signature.

### `solverData`

`solution.solverData` has one entry for each call. The hub reverts when the lengths differ. When
the order requires a solution approval, the approval covers `solverData`. The owner's signature does
not cover `solverData`. Therefore a callee must treat `solverData` as untrusted input, within the
limits that `ownerData` sets.

### Authorization

`settleOrder(order, authenticationData, solution, solutionSignature)` is the only entry point that
settles an order. `order.authenticator` selects the authorization method of an order:

| `order.authenticator` | Authorization |
|---|---|
| the zero address | the owner's EIP-712 signature over the order, in `authenticationData` |
| the Permit2 address | the owner's Permit2 signature, in `authenticationData` |
| any other address | an authenticator that the owner delegated. The authenticator accepts `authenticationData` |

The owner must delegate any other authenticator, whoever submits the order. The hub reverts with
`AuthenticatorNotDelegated` otherwise.

When `order.authenticator` is the zero address, the signature is the owner's EIP-712 signature
over the `AHV2Order` under the hub's domain. When the owner is a contract, the hub validates the
signature through ERC-1271. The hub reverts with `InvalidOrderSignature` when the signature is not
valid. The check spends `order.nonce` in the owner's namespace. Therefore a signed order settles at
most once.

The high byte of `flags` sets how many ERC20 transfers use the owner's Permit2 allowances. The
other transfers use the owner's allowances to the hub.

When `order.authenticator` is the Permit2 address, the hub executes the ERC20 transfers through a
Permit2 batch permit. The permit uses `order.nonce` as its nonce and `order.expiration` as its
deadline. The permitted amounts are the allowances of the order. The requested amounts are
`solution.erc20Amounts`. The hub does not use the high byte of `flags`.

When another account submits the order, the permit also covers the order. Therefore the owner's
signature covers the `AHV2Order` as well. The type string that the hub passes to Permit2 is:

```
AHV2Order order)AHV2Order(address owner,address authenticator,address exclusiveCaller,ERC20Allowance[] erc20Allowances,ERC721Approval[] erc721Approvals,HookParams[] hooks,CallParams[] calls,uint256 flags,address solutionApprover,uint256 nonce,uint256 expiration,bytes clientData)CallParams(address callee,bytes ownerData)ERC20Allowance(address token,uint160 amount)ERC721Approval(address token,uint256 tokenId)HookParams(address hook,bytes data)TokenPermissions(address token,uint256 amount)
```

When `order.authenticator` is a delegated authenticator, the authenticator must accept
`authenticationData` for the order, including when the owner submits. The hub does not spend
`order.nonce` and keeps no record of settled orders. Therefore the authenticator decides whether
an order may settle more than once. The high byte of `flags` sets how many ERC20 transfers use the
owner's Permit2 allowances, as in the zero-address flow.

### Orders submitted by the owner

When the caller is `order.owner`, `exclusiveCaller` does not apply. The solution approval applies
as for any caller. The other rules depend on `order.authenticator`:

- Zero address: the owner may pass empty `authenticationData`. The hub then checks no signature.
  The hub spends a non-zero `order.nonce` in the owner's namespace. The hub spends no zero nonce.
  Therefore an order with a zero nonce may settle more than once. The hub always checks non-empty
  `authenticationData` as the owner's signature over the order. This check spends `order.nonce` as
  for any other caller.
- Permit2 address: the owner signs a permit that does not cover the order.
- Delegated authenticator: the authenticator must accept `authenticationData`, as for any caller.

### Delegation

```
AuthDelegation(address owner,address authenticator,bool delegated,bytes data,uint256 nonce,uint256 deadline)
```

`updateDelegation` delegates an `IAHV2Authenticator` or withdraws the delegation. A caller other
than the owner must present the owner's signature over the `AuthDelegation`. The owner may pass an
empty signature instead. The hub always checks a non-empty signature, including when the owner
calls.

A check of a signature spends `nonce` in the owner's namespace. An empty signature spends no nonce.
When a delegation has non-empty `data`, the hub passes `data` to `initAuthentication` of the
authenticator. Withdrawing calls no authenticator. A withdrawal leaves the state of the
authenticator unchanged.

An authenticator has two update functions:

- `initAuthentication(owner, data)` takes no signature. An authenticator must accept calls only
  from the hub. The hub calls `initAuthentication` only from `updateDelegation`.
- `updateAuthentication(owner, data, nonce, deadline, signature)` takes a call from any account.
  This includes Multicall3 when it relays the call through `forwardCalls` of the hub. Therefore an
  authenticator must accept an update without a signature only when `msg.sender == owner`.

The hub spends `solution.nonce` of a solution approval in the namespace of the `solutionApprover`
address. The `updateDelegation` nonces of that address use the same namespace. The approver may
revoke an unused approval with `revokeNonce(nonce)` of the hub.

### Authenticators

`HierarchicalAuthKeyAHV2Authenticator` is an authenticator in
[ks-ahv2-authenticator-sc](https://github.com/KyberNetwork/ks-ahv2-authenticator-sc). In this
authenticator the owner approves master keys and a master key approves session keys. Both kinds of
key sign orders without the owner's wallet.

### Approvals that the hub relays

`forwardCalls(calls)` of the hub passes `calls` unchanged to `aggregate3` of the Multicall3
deployment that the constructor sets. On most chains this deployment is at
`0xcA11bde05977b3631167028862bE2a173976CA11`. Multicall3 holds no allowance, role or asset of the
hub. Therefore a call that the hub relays has no authority beyond what its own payload proves.
Examples of such a payload are a token permit, a signed delegation and a signed authenticator
update.

The relayed calls run in a hub `multicall` together with the order that uses them. The relayer
remains the `msg.sender` of the order. When a call whose `allowFailure` is false fails, the batch
reverts with the Multicall3 error `Multicall3: call failed`. The batch does not revert with the
revert data of the call.

A relayer that batches a signed permit or delegation with the order that uses it should set
`allowFailure`. Otherwise, another account that submits the same signature first makes the batch
revert. `forwardCalls` does not forward native value. The native value remains in the hub.

```solidity
hub.multicall([
  abi.encodeCall(hub.forwardCalls, (permitCalls)),
  abi.encodeCall(
    hub.settleOrder, (order, authData, solution, solutionSignature)
  )
]);
```

### Callees

```solidity
interface IAHV2Callee {
  function execute(bytes calldata ownerData, bytes calldata solverData)
    external
    payable
    returns (bytes memory);
}
```

Each callee must hold `WHITELISTED_CALLEE_ROLE` when its call runs. The solver chooses
`AHV2Solution.callValues`, which is the native value of each call. The hub pays these values from
`msg.value` of the order. The hub reverts when the order spends more native value than the order
received.

The hub has no `receive` function. Therefore a callee cannot refund native value to the hub.
`msg.value` that the order does not spend remains in the hub.

While an order settles, `orderOwner()` returns the owner of the order. Therefore a callee can
identify the owner. `orderSolver()` returns the caller of `settleOrder`. `solutionApprover()`
returns the `solutionApprover` of the order. `settlementContext()` returns these three values in
one call. When an order settles inside another order, all three values return to the values of the
outer order after the inner order returns.

A callee must treat `solverData` as untrusted input. The owner does not sign `solverData`.

A call to a callee may settle another order of any authenticator. After the inner order returns,
`orderOwner()` returns the owner of the outer order again. The hub refuses no order because the
order settles inside another order.

### Reentrancy and hooks

The hub allows reentrancy by design. A call to a callee may settle another order. The hub does not
refuse the nested order. A hook that compares balances before and after the calls of the order also
counts the assets that a nested order delivers in the same interval. Two orders with the same
recipient can each pass a hook that checks the balance increase of the recipient. The recipient
receives the output of only one of the orders.

Therefore an order protects the intent of the owner when it combines hooks with its calls. Hooks
alone do not protect the intent. In a swap, one call executes the route in its `solverData` and
delivers the output to an account that the order specifies. The last call in `calls` transfers the
output from that account to the recipient.

The owner signs that transfer and its amount. Therefore the call of this order moves the funds that
the recipient receives. Each such transfer removes its amount from the account. Therefore the
output of another order with the same recipient cannot satisfy that transfer.

### Management

The hub inherits `ManagementSimple` from `ks-common-sc`. The owner holds the default admin role.
`transferOwnership` transfers the role in one step. Guardians pause the hub and revoke callees. A
pause stops `settleOrder` and new delegations through `updateDelegation`. The hub accepts a
withdrawal of a delegation while it is paused.

Rescuers and the default admin call `rescueTokens(erc20Transfers, erc721Transfers)` to transfer
assets that the hub holds. An ERC20 entry with a zero amount transfers the whole balance of the
token that the hub holds. The `RescueTokens` event reports the amount that the hub transferred. An
entry whose token is `0xEeee…EEeE` or the zero address transfers native value.

### Signing domains

| Contract | EIP-712 name | Version |
|---|---|---|
| `KSAllowanceHubV2` | `KyberSwap Allowance Hub` | `2.0.0` |

The hub publishes the domain through `eip712Domain()` of ERC-5267.

## Layout

```
src/
  KSAllowanceHubV2.sol
  base/            AuthDelegator, EIP712Nonce, Multicall, NativeSpendGuard, SettlementContext,
                   UnorderedNonce
  interfaces/      IKSAllowanceHubV2; base/ holds the interfaces of the base contracts, IAHV2Hook,
                   IAHV2Authenticator and IAHV2Callee
  libraries/       CalldataHashLib, Constants, MallocBytesLib
  types/           AHV2Order, AHV2Solution, AuthDelegation, CallParams, HookParams,
                   SolutionApproval, ERC20Allowance, ERC20Transfer, ERC721Approval, ERC721Transfer,
                   NativeTransfer
test/
  settlement/      Authentication, CalldataHygiene, Calls, Events, Hooks, Nesting, SettleFuzz,
                   Solution and SolutionApproval suites; base/ holds the helpers they share
  delegation/      Delegation and Nonces suites
  batching/        Forwarder and Multicall suites
  admin/           Guards and Management suites
  base/            HubBase, SchemaHash, SignerAuthenticatorBase, V2TestBase
  mocks/           callee, hook, permit token, signer authenticator and token mocks
  types/           Eip712 and SchemaAudit suites
  gas/             GasSnapshots suite
  libraries/       PermitHash
  artifacts/       Multicall3 and Permit2 creation code
script/
  DeployKSAllowanceHubV2.s.sol, AddWhitelistedCalleesV2.s.sol
  config/          per-chain deployment parameters
```

## Testing

```shell
forge test                                 # the whole suite
FOUNDRY_PROFILE=deep forge test            # 1,000 fuzz runs per property
forge coverage --ir-minimum --report summary
```

The suite deploys Permit2 from `test/artifacts/Permit2.json` and needs no RPC.

The files under `test/base`, `test/mocks` and `test/libraries` use relative paths for imports. A
repository that holds this repository as a submodule can then inherit the files. Such a repository
overrides `V2TestBase._artifactsDir()` with the path of `test/artifacts/` inside the submodule.

CI runs `FOUNDRY_PROFILE=solar forge test -vvv --isolate`. This command executes each top-level call as its own
transaction. The command clears transient state between calls. An example of transient state is the
value that `orderOwner()` returns. Therefore a test can observe transient state only from inside a
call to a callee.

The tests check the EIP-712 type strings against the struct declarations. The check uses
`forge bind-json`, which generates `utils/JsonBindings.sol`. Run `forge bind-json` twice after you
change a struct that the bindings include. CI fails when the regenerated file differs.

### Known tooling issues

- **Coverage requires `--ir-minimum`.** Plain `forge coverage` compiles without `via_ir` and fails
  with stack-too-deep. `--ir-minimum` compiles in a different way from the build that the tests
  run against. `--ir-minimum` reports the statements inside `assembly` blocks as missed, although
  they run. `--keep-optimizer` keeps the optimizer, which merges code. Therefore it reports less
  coverage than `--ir-minimum`.
- **Cheatcodes apply to the next external call, including an external call that the test makes
  while it builds an argument.** Read the result of such a call into a local variable before
  `vm.prank` or `vm.expectRevert`.

## Documentation

`forge doc` generates a [Vocs](https://vocs.dev) site from the NatSpec into `docs/`. The repository
does not commit `docs/`. The dependencies that `forge doc` declares do not currently install
cleanly. Therefore run an install that pins working versions after each run of `forge doc`:

```shell
forge doc
cd docs
pnpm pkg set type=module
pnpm add --save-exact --allow-build='esbuild,vue-demi,!es5-ext' \
  vocs@2.10.3 \
  waku@1.0.0-rc.4 \
  react@19.3.1 \
  react-dom@19.3.1
pnpm dev      # serve locally
pnpm build    # build the static site
```

The generated `package.json` does not set `"type": "module"`. Without it, the build writes
`dist/server/build.mjs` where waku expects `build.js`, and fails. pnpm refuses to install while a
dependency has a build script that is neither allowed nor denied. `--allow-build` records each
choice in `docs/pnpm-workspace.yaml`. The `es5-ext` script only prints a message, so the command
denies it.

See [Foundry's contract documentation guide](https://www.getfoundry.sh/forge/documentation#contract-documentation).

## Deployment

The scripts deploy with CREATE3 and read `script/config/*.json` per chain.

```shell
forge script script/DeployKSAllowanceHubV2.s.sol           --sig 'run(string[])' '[1,56]' --broadcast
forge script script/AddWhitelistedCalleesV2.s.sol          --sig 'run(string[])' '[1,56]' --broadcast
```

`DeployKSAllowanceHubV2` reads the Multicall3 address from `multicall3.json`. The file holds the
canonical address by default. A chain where Multicall3 is deployed elsewhere needs its own entry.
The script passes the addresses in `whitelisted-callees.json` to the constructor as
`initialWhitelistedCallees`. The script writes the address of the hub to `allowance-hub-v2.json`.
`AddWhitelistedCalleesV2` reads that file.

`AddWhitelistedCalleesV2` grants `WHITELISTED_CALLEE_ROLE` to the callees in
`whitelisted-callees.json` that do not hold it. The script does this in one transaction through
`multicall` of the hub.

The `salt` of each deploy script is part of the CREATE3 salt. A change to `salt` changes the
deployed address on every chain.
