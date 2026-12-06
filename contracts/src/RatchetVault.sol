// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {ISigScheme} from "./ISigScheme.sol";
import {AlgorithmRegistry} from "./AlgorithmRegistry.sol";
import {ReentrancyGuard} from "./ReentrancyGuard.sol";

/// @title RatchetVault v0: one vault per owner, holding ETH.
/// @notice Three key sets, all chosen at construction:
///   - hot set (2 keys, both must sign): announce a withdrawal that matures after `delay` seconds;
///   - cancel key (1 key, can ONLY cancel): kills a pending withdrawal and switches the vault to cold-only forever;
///   - cold set (2 keys, both must sign): spend immediately, as long as at least one cold scheme is ACTIVE.
/// Anyone may call `migrate()` once a hot scheme is BROKEN in the registry: the vault becomes cold-only and
/// all pending withdrawals are void. Authorization never uses msg.sender: every signed message binds a domain,
/// the chain id, this vault, the action, a strictly increasing per-key-set nonce, all parameters and the
/// next-key commitments, so any relayer may submit it.
///
/// No owner, no admin, no upgrade, no selfdestruct, no delegatecall. Scheme ids, delay and registry are
/// immutable; keys change only through the signed actions (one-time keys must change on every use).
contract RatchetVault is ReentrancyGuard {
    // ------------------------------------------------------------------ constants

    bytes32 public constant DOMAIN = keccak256("Detent.RatchetVault.v0");
    uint8 public constant ACTION_ANNOUNCE = 1;
    uint8 public constant ACTION_CANCEL = 2;
    uint8 public constant ACTION_COLD_SPEND = 3;
    uint256 public constant MIN_DELAY = 1 hours;
    uint256 public constant MAX_DELAY = 365 days;
    /// @notice coldSpend amount meaning "the whole balance at execution time".
    uint256 public constant SWEEP = type(uint256).max;

    // ------------------------------------------------------------------ types

    enum WithdrawalStatus {
        NONE,
        PENDING,
        CANCELLED,
        FINALIZED
    }

    struct Withdrawal {
        address to;
        uint64 maturesAt;
        WithdrawalStatus status;
        uint256 amount;
    }

    struct Config {
        AlgorithmRegistry registry;
        uint256 delay;
        uint8[2] hotSchemes;
        bytes32[2] hotKeys;
        uint8 cancelScheme;
        bytes32 cancelKey;
        uint8[2] coldSchemes;
        bytes32[2] coldKeys;
    }

    // Key slots, used in events and errors.
    uint8 public constant SLOT_HOT0 = 0;
    uint8 public constant SLOT_HOT1 = 1;
    uint8 public constant SLOT_CANCEL = 2;
    uint8 public constant SLOT_COLD0 = 3;
    uint8 public constant SLOT_COLD1 = 4;

    // ------------------------------------------------------------------ immutable configuration

    AlgorithmRegistry public immutable registry;
    uint256 public immutable delay;
    uint8 public immutable hotScheme0;
    uint8 public immutable hotScheme1;
    uint8 public immutable cancelScheme;
    uint8 public immutable coldScheme0;
    uint8 public immutable coldScheme1;

    // ------------------------------------------------------------------ state

    /// @notice Current keys per slot: index 0,1 hot; 2 cancel; 3,4 cold.
    bytes32[5] private _keys;
    uint256 public hotNonce;
    uint256 public cancelNonce;
    uint256 public coldNonce;
    bool public coldOnly;
    uint256 public nextWithdrawalId;
    mapping(uint256 => Withdrawal) private _withdrawals;
    /// @notice One-time keys that have signed once and may never be installed again in this vault.
    mapping(bytes32 => bool) public retiredKey;

    // ------------------------------------------------------------------ events

    event VaultCreated(
        address indexed registry,
        uint256 delay,
        uint8[2] hotSchemes,
        uint8 cancelScheme,
        uint8[2] coldSchemes,
        bytes32[5] keys
    );
    event Deposited(address indexed from, uint256 amount);
    /// @notice Everything a watchtower needs: which withdrawal, where to, how much, when it matures, and the
    /// signed digest (so the owner can check whether they signed it).
    event Announced(
        uint256 indexed id,
        address indexed to,
        uint256 amount,
        uint64 maturesAt,
        uint256 hotNonce,
        bytes32 digest,
        address relayer
    );
    event Finalized(uint256 indexed id, address indexed to, uint256 amount, address relayer);
    event Cancelled(uint256 indexed id, bool signed, address relayer);
    event ColdOnlyActivated(uint8 reason, uint256 triggerId, address relayer);
    event ColdSpent(address indexed to, uint256 amount, uint256 coldNonce, bytes32 digest, address relayer);
    event KeyRotated(uint8 indexed slot, bytes32 oldKey, bytes32 newKey);

    uint8 public constant REASON_CANCEL = 1;
    uint8 public constant REASON_MIGRATE = 2;

    // ------------------------------------------------------------------ errors

    error BadRegistry();
    error BadDelay();
    error SchemeNotActive(uint8 schemeId);
    error DuplicateScheme(uint8 schemeId);
    error FamilyClash(uint8 family);
    error ZeroKey(uint8 slot);
    error DuplicateKey(bytes32 key);
    error KeyNotRotated(uint8 slot);
    error KeyRetired(bytes32 key);
    error VaultIsColdOnly();
    error HotSchemeBroken(uint8 schemeId);
    error AllColdSchemesBroken();
    error NoHotSchemeBroken();
    error InvalidSignature(uint8 slot);
    error ZeroAddress();
    error ZeroAmount();
    error NotPending(uint256 id);
    error NotMature(uint256 id, uint64 maturesAt);
    error InsufficientBalance(uint256 requested, uint256 available);
    error TransferFailed();

    // ------------------------------------------------------------------ construction

    constructor(Config memory c) {
        if (address(c.registry).code.length == 0) revert BadRegistry();
        if (c.delay < MIN_DELAY || c.delay > MAX_DELAY) revert BadDelay();
        AlgorithmRegistry reg = c.registry;

        uint8[5] memory ids = [c.hotSchemes[0], c.hotSchemes[1], c.cancelScheme, c.coldSchemes[0], c.coldSchemes[1]];
        uint8[5] memory fam;
        for (uint256 i = 0; i < 5; i++) {
            if (!reg.isActive(ids[i])) revert SchemeNotActive(ids[i]); // also reverts on unknown id
            fam[i] = reg.familyOf(ids[i]);
        }
        if (ids[0] == ids[1]) revert DuplicateScheme(ids[0]);
        if (ids[3] == ids[4]) revert DuplicateScheme(ids[3]);
        // Both hot keys must come from different families, both cold keys too, and the cancel key must not
        // share a family with either hot key: a secret break of the hot families must not also give the
        // attacker the power to stop the owner's cancel.
        if (fam[0] == fam[1]) revert FamilyClash(fam[0]);
        if (fam[3] == fam[4]) revert FamilyClash(fam[3]);
        if (fam[2] == fam[0] || fam[2] == fam[1]) revert FamilyClash(fam[2]);

        bytes32[5] memory initKeys = [c.hotKeys[0], c.hotKeys[1], c.cancelKey, c.coldKeys[0], c.coldKeys[1]];
        for (uint256 i = 0; i < 5; i++) {
            if (initKeys[i] == bytes32(0)) revert ZeroKey(uint8(i));
            for (uint256 j = 0; j < i; j++) {
                if (initKeys[i] == initKeys[j]) revert DuplicateKey(initKeys[i]);
            }
        }

        registry = reg;
        delay = c.delay;
        hotScheme0 = ids[0];
        hotScheme1 = ids[1];
        cancelScheme = ids[2];
        coldScheme0 = ids[3];
        coldScheme1 = ids[4];
        _keys = initKeys;
        emit VaultCreated(address(reg), c.delay, c.hotSchemes, c.cancelScheme, c.coldSchemes, initKeys);
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ------------------------------------------------------------------ views

    function keys() external view returns (bytes32[5] memory) {
        return _keys;
    }

    function getWithdrawal(uint256 id) external view returns (Withdrawal memory) {
        return _withdrawals[id];
    }

    function announceDigest(uint256 nonce, address to, uint256 amount, bytes32[2] calldata nextHotKeys)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                DOMAIN,
                block.chainid,
                address(this),
                ACTION_ANNOUNCE,
                nonce,
                to,
                amount,
                nextHotKeys[0],
                nextHotKeys[1]
            )
        );
    }

    function cancelDigest(uint256 nonce, uint256 id, bytes32 nextCancelKey) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), ACTION_CANCEL, nonce, id, nextCancelKey));
    }

    function coldSpendDigest(uint256 nonce, address to, uint256 amount, bytes32[2] calldata nextColdKeys)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                DOMAIN,
                block.chainid,
                address(this),
                ACTION_COLD_SPEND,
                nonce,
                to,
                amount,
                nextColdKeys[0],
                nextColdKeys[1]
            )
        );
    }

    // ------------------------------------------------------------------ hot path

    /// @notice Step 1 of a hot withdrawal. Needs both hot schemes ACTIVE and valid signatures from both hot keys
    /// over announceDigest(hotNonce, to, amount, nextHotKeys). Installs the next hot keys atomically.
    function announce(address to, uint256 amount, bytes32[2] calldata nextHotKeys, bytes[2] calldata signatures)
        external
        nonReentrant
        returns (uint256 id)
    {
        if (coldOnly) revert VaultIsColdOnly();
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        _requireHotActive();

        uint256 nonce = hotNonce;
        bytes32 digest = announceDigest(nonce, to, amount, nextHotKeys);
        _verify(SLOT_HOT0, hotScheme0, digest, signatures[0]);
        _verify(SLOT_HOT1, hotScheme1, digest, signatures[1]);

        _rotate(SLOT_HOT0, hotScheme0, nextHotKeys[0], nextHotKeys[1]);
        _rotate(SLOT_HOT1, hotScheme1, nextHotKeys[1], nextHotKeys[0]);
        hotNonce = nonce + 1;

        id = nextWithdrawalId++;
        uint64 maturesAt = uint64(block.timestamp + delay);
        _withdrawals[id] = Withdrawal(to, maturesAt, WithdrawalStatus.PENDING, amount);
        emit Announced(id, to, amount, maturesAt, nonce, digest, msg.sender);
    }

    /// @notice Step 2 of a hot withdrawal. Anyone may call it once the withdrawal has matured, unless it was
    /// cancelled, the vault is cold-only, or a hot scheme has since been marked BROKEN.
    function finalize(uint256 id) external nonReentrant {
        Withdrawal storage w = _withdrawals[id];
        if (w.status != WithdrawalStatus.PENDING) revert NotPending(id);
        if (coldOnly) revert VaultIsColdOnly();
        if (block.timestamp < w.maturesAt) revert NotMature(id, w.maturesAt);
        _requireHotActive();
        uint256 amount = w.amount;
        if (address(this).balance < amount) revert InsufficientBalance(amount, address(this).balance);

        w.status = WithdrawalStatus.FINALIZED;
        address to = w.to;
        emit Finalized(id, to, amount, msg.sender);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    // ------------------------------------------------------------------ cancel

    /// @notice Cancel a pending withdrawal and switch the vault to cold-only forever. Needs a valid signature from
    /// the cancel key over cancelDigest(cancelNonce, id, nextCancelKey) while the cancel scheme is ACTIVE; once
    /// the cancel scheme is BROKEN anyone may cancel without a signature (the only effect is cold-only).
    /// Allowed at any time while the withdrawal is PENDING, i.e. also after maturity if nobody finalized yet.
    /// Sends no ETH, so no recipient can block it.
    function cancel(uint256 id, bytes32 nextCancelKey, bytes calldata signature) external nonReentrant {
        if (coldOnly) revert VaultIsColdOnly();
        Withdrawal storage w = _withdrawals[id];
        if (w.status != WithdrawalStatus.PENDING) revert NotPending(id);

        bool signed = registry.isActive(cancelScheme);
        if (signed) {
            uint256 nonce = cancelNonce;
            _verify(SLOT_CANCEL, cancelScheme, cancelDigest(nonce, id, nextCancelKey), signature);
            _rotate(SLOT_CANCEL, cancelScheme, nextCancelKey, bytes32(0));
            cancelNonce = nonce + 1;
        }
        w.status = WithdrawalStatus.CANCELLED;
        coldOnly = true;
        emit Cancelled(id, signed, msg.sender);
        emit ColdOnlyActivated(REASON_CANCEL, id, msg.sender);
    }

    // ------------------------------------------------------------------ cold path

    /// @notice Immediate spend with both cold keys over coldSpendDigest(coldNonce, to, amount, nextColdKeys).
    /// Allowed while at least one cold scheme is ACTIVE (both signatures are still required). amount = 0 is a
    /// pure cold-key rotation. amount = type(uint256).max (SWEEP) pays the whole balance at execution time, so a
    /// signed emergency sweep cannot be made to fail by someone changing the balance first (a failed, published
    /// one-time signature would force the owner to sign again with the same key). Works whether or not the
    /// vault is cold-only.
    function coldSpend(address to, uint256 amount, bytes32[2] calldata nextColdKeys, bytes[2] calldata signatures)
        external
        nonReentrant
    {
        if (to == address(0)) revert ZeroAddress();
        if (!registry.isActive(coldScheme0) && !registry.isActive(coldScheme1)) revert AllColdSchemesBroken();
        uint256 pay = amount == SWEEP ? address(this).balance : amount;
        if (address(this).balance < pay) revert InsufficientBalance(pay, address(this).balance);

        uint256 nonce = coldNonce;
        bytes32 digest = coldSpendDigest(nonce, to, amount, nextColdKeys);
        _verify(SLOT_COLD0, coldScheme0, digest, signatures[0]);
        _verify(SLOT_COLD1, coldScheme1, digest, signatures[1]);

        _rotate(SLOT_COLD0, coldScheme0, nextColdKeys[0], nextColdKeys[1]);
        _rotate(SLOT_COLD1, coldScheme1, nextColdKeys[1], nextColdKeys[0]);
        coldNonce = nonce + 1;

        emit ColdSpent(to, pay, nonce, digest, msg.sender);
        if (pay > 0) {
            (bool ok,) = to.call{value: pay}("");
            if (!ok) revert TransferFailed();
        }
    }

    // ------------------------------------------------------------------ migrate

    /// @notice Anyone, no signature: if a hot scheme is BROKEN, switch to cold-only and void every pending
    /// withdrawal. Moves no funds and pays nobody.
    function migrate() external nonReentrant {
        if (coldOnly) revert VaultIsColdOnly();
        if (registry.isActive(hotScheme0) && registry.isActive(hotScheme1)) revert NoHotSchemeBroken();
        coldOnly = true;
        emit ColdOnlyActivated(REASON_MIGRATE, type(uint256).max, msg.sender);
    }

    // ------------------------------------------------------------------ internals

    function _requireHotActive() internal view {
        if (!registry.isActive(hotScheme0)) revert HotSchemeBroken(hotScheme0);
        if (!registry.isActive(hotScheme1)) revert HotSchemeBroken(hotScheme1);
    }

    function _verify(uint8 slot, uint8 schemeId, bytes32 digest, bytes calldata signature) internal view {
        ISigScheme verifier = registry.verifierOf(schemeId);
        if (!verifier.verify(abi.encode(_keys[slot]), digest, signature)) revert InvalidSignature(slot);
    }

    /// @dev Install `newKey` in `slot`. `sibling` is the other key installed by the same action (or 0).
    /// Rules: non-zero; not equal to any key currently installed in another slot or to the sibling; for one-time
    /// schemes it must differ from the current key, must never have been used before, and the old key is retired.
    function _rotate(uint8 slot, uint8 schemeId, bytes32 newKey, bytes32 sibling) internal {
        if (newKey == bytes32(0)) revert ZeroKey(slot);
        if (newKey == sibling) revert DuplicateKey(newKey);
        bytes32 oldKey = _keys[slot];
        for (uint8 i = 0; i < 5; i++) {
            if (i != slot && _keys[i] == newKey) revert DuplicateKey(newKey);
        }
        if (retiredKey[newKey]) revert KeyRetired(newKey);
        if (registry.verifierOf(schemeId).oneTime()) {
            if (newKey == oldKey) revert KeyNotRotated(slot);
            retiredKey[oldKey] = true;
        }
        if (newKey != oldKey) {
            _keys[slot] = newKey;
            emit KeyRotated(slot, oldKey, newKey);
        }
    }
}
