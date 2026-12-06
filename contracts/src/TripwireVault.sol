// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {ISigScheme} from "./ISigScheme.sol";
import {ITripwireScheme} from "./ITripwireScheme.sol";
import {AlgorithmRegistry} from "./AlgorithmRegistry.sol";
import {ReentrancyGuard} from "./ReentrancyGuard.sol";
import {TripwireMerkle} from "./TripwireMerkle.sol";

/// @title TripwireVault v0: RatchetVault plus a tripwire on BOTH lock levels and a veto by evidence.
/// @notice Differences from RatchetVault (kept unchanged for comparison):
///   - hot set = 3 keys (ordinary 0, ordinary 1, tripwire); cold set = 3 keys (ordinary 0, ordinary 1, tripwire);
///   - the cold path is TWO-STEP too (coldAnnounce -> coldDelay -> coldFinalize). A coldAnnounce switches the
///     vault to cold-only at once (so it also works as the owner's instant "stop the hot path");
///   - every announce stores a Merkle root of the 256 revealed tripwire values and emits them;
///   - four permissionless vetoes, each accepting only evidence that a hash was broken:
///       veto               value collision x != x*, H(x) == H(x*), x* revealed by this withdrawal (watchers);
///       vetoKeyMismatch    the owner's full public key A has the committed key commitment but the revealed
///                          x* does not hash to A's entry: the forger used another key with the same commitment
///                          (a commitment-hash collision). Needs no secret, only A;
///       vetoDigestCollision other parameters with the SAME signed digest: a collision of the message hash;
///       vetoSecondSignature other parameters (same nonce and action) with their own valid tripwire signature
///                          under this withdrawal's one-time tripwire key: the key signed twice.
///     A vetoed hot withdrawal -> cold-only (like cancel). A vetoed cold withdrawal -> cancelled and the cold key
///     rotation it carried is DISCARDED (keys roll back to the owner's), so a forger cannot take over the cold
///     key chain by forging once.
contract TripwireVault is ReentrancyGuard {
    bytes32 public constant DOMAIN = keccak256("Detent.TripwireVault.v0");
    uint8 public constant ACTION_ANNOUNCE = 1;
    uint8 public constant ACTION_CANCEL = 2;
    uint8 public constant ACTION_COLD_ANNOUNCE = 3;
    uint256 public constant MIN_DELAY = 1 hours;
    uint256 public constant MAX_DELAY = 365 days;
    uint256 public constant SWEEP = type(uint256).max;

    uint8 public constant KIND_HOT = 1;
    uint8 public constant KIND_COLD = 2;

    uint8 public constant REASON_CANCEL = 1;
    uint8 public constant REASON_MIGRATE = 2;
    uint8 public constant REASON_VETO = 3;
    uint8 public constant REASON_COLD_ANNOUNCE = 4;

    uint8 public constant VETO_VALUE_COLLISION = 1;
    uint8 public constant VETO_KEY_MISMATCH = 2;
    uint8 public constant VETO_DIGEST_COLLISION = 3;
    uint8 public constant VETO_SECOND_SIGNATURE = 4;

    // Key slots
    uint8 public constant SLOT_HOT0 = 0;
    uint8 public constant SLOT_HOT1 = 1;
    uint8 public constant SLOT_HOT_TRIP = 2;
    uint8 public constant SLOT_CANCEL = 3;
    uint8 public constant SLOT_COLD0 = 4;
    uint8 public constant SLOT_COLD1 = 5;
    uint8 public constant SLOT_COLD_TRIP = 6;

    enum Status {
        NONE,
        PENDING,
        CANCELLED,
        FINALIZED,
        VETOED
    }

    struct Withdrawal {
        address to;
        uint64 maturesAt;
        Status status;
        uint8 kind;
        uint256 amount;
        uint256 nonce;
        bytes32 tripKey; // tripwire key commitment the announce was signed with
        bytes32 tripRoot; // Merkle root of the 256 revealed tripwire values
        bytes32 digest; // the signed message hash
        bytes32 paramsHash; // keccak256(abi.encode(to, amount, nextKeys))
    }

    struct Config {
        AlgorithmRegistry registry;
        uint256 hotDelay;
        uint256 coldDelay;
        uint8[3] hotSchemes;
        bytes32[3] hotKeys;
        uint8 cancelScheme;
        bytes32 cancelKey;
        uint8[3] coldSchemes;
        bytes32[3] coldKeys;
    }

    AlgorithmRegistry public immutable registry;
    uint256 public immutable hotDelay;
    uint256 public immutable coldDelay;
    uint8 public immutable hotScheme0;
    uint8 public immutable hotScheme1;
    uint8 public immutable hotTripScheme;
    uint8 public immutable cancelScheme;
    uint8 public immutable coldScheme0;
    uint8 public immutable coldScheme1;
    uint8 public immutable coldTripScheme;

    bytes32[7] private _keys;
    uint256 public hotNonce;
    uint256 public cancelNonce;
    uint256 public coldNonce;
    bool public coldOnly;
    uint256 public nextWithdrawalId;
    /// @notice True while a cold withdrawal is pending (at most one at a time).
    bool public coldPending;
    uint256 public coldPendingId;
    bytes32[3] private _pendingColdKeys;
    mapping(uint256 => Withdrawal) private _withdrawals;
    mapping(bytes32 => bool) public retiredKey;

    event VaultCreated(address indexed registry, uint256 hotDelay, uint256 coldDelay, uint8[7] schemes, bytes32[7] keys);
    event Deposited(address indexed from, uint256 amount);
    event Announced(
        uint256 indexed id,
        uint8 kind,
        address indexed to,
        uint256 amount,
        uint64 maturesAt,
        uint256 nonce,
        bytes32 digest,
        bytes32[3] nextKeys,
        address relayer
    );
    /// @notice The 256 values the tripwire signature revealed, in position order. Watchers read these.
    event TripwireRevealed(uint256 indexed id, bytes32 tripKey, bytes32 root, bytes revealed);
    event Finalized(uint256 indexed id, address indexed to, uint256 amount, address relayer);
    event PaymentFailed(uint256 indexed id, address indexed to, uint256 amount);
    event Cancelled(uint256 indexed id, bool signed, address relayer);
    event Vetoed(uint256 indexed id, uint8 vetoType, uint256 position, address relayer);
    event ColdOnlyActivated(uint8 reason, uint256 triggerId, address relayer);
    event KeyRotated(uint8 indexed slot, bytes32 oldKey, bytes32 newKey);

    error BadRegistry();
    error BadDelay();
    error SchemeNotActive(uint8 schemeId);
    error DuplicateScheme(uint8 schemeId);
    error FamilyClash(uint8 family);
    error NotTripwireScheme(uint8 schemeId);
    error TripwireNotAllowed(uint8 schemeId);
    error ZeroKey(uint8 slot);
    error DuplicateKey(bytes32 key);
    error KeyNotRotated(uint8 slot);
    error KeyRetired(bytes32 key);
    error VaultIsColdOnly();
    error HotSchemeBroken(uint8 schemeId);
    error NoHotSchemeBroken();
    error InvalidSignature(uint8 slot);
    error ZeroAddress();
    error ZeroAmount();
    error NotPending(uint256 id);
    error WrongKind(uint256 id);
    error NotMature(uint256 id, uint64 maturesAt);
    error InsufficientBalance(uint256 requested, uint256 available);
    error TransferFailed();
    error ColdWithdrawalPending(uint256 id);
    error InvalidRevealProof();
    error NotACollision();
    error BadPublicKey();
    error NoMismatch();
    error NoDigestCollision();
    error NoSecondSignature();
    error InsufficientGasForPayment();

    // ------------------------------------------------------------------ construction

    constructor(Config memory c) {
        if (address(c.registry).code.length == 0) revert BadRegistry();
        if (c.hotDelay < MIN_DELAY || c.hotDelay > MAX_DELAY) revert BadDelay();
        if (c.coldDelay < MIN_DELAY || c.coldDelay > MAX_DELAY) revert BadDelay();
        AlgorithmRegistry reg = c.registry;

        uint8[7] memory ids = [
            c.hotSchemes[0],
            c.hotSchemes[1],
            c.hotSchemes[2],
            c.cancelScheme,
            c.coldSchemes[0],
            c.coldSchemes[1],
            c.coldSchemes[2]
        ];
        uint8[7] memory fam;
        for (uint256 i = 0; i < 7; i++) {
            if (!reg.isActive(ids[i])) revert SchemeNotActive(ids[i]);
            fam[i] = reg.familyOf(ids[i]);
            bool trip = reg.isCollisionScheme(ids[i]);
            bool tripSlot = i == SLOT_HOT_TRIP || i == SLOT_COLD_TRIP;
            if (tripSlot && !trip) revert NotTripwireScheme(ids[i]);
            if (!tripSlot && trip) revert TripwireNotAllowed(ids[i]);
        }
        if (ids[0] == ids[1]) revert DuplicateScheme(ids[0]);
        if (ids[4] == ids[5]) revert DuplicateScheme(ids[4]);
        if (fam[0] == fam[1]) revert FamilyClash(fam[0]);
        if (fam[4] == fam[5]) revert FamilyClash(fam[4]);
        if (fam[3] == fam[0] || fam[3] == fam[1]) revert FamilyClash(fam[3]);

        bytes32[7] memory initKeys =
            [c.hotKeys[0], c.hotKeys[1], c.hotKeys[2], c.cancelKey, c.coldKeys[0], c.coldKeys[1], c.coldKeys[2]];
        for (uint256 i = 0; i < 7; i++) {
            if (initKeys[i] == bytes32(0)) revert ZeroKey(uint8(i));
            for (uint256 j = 0; j < i; j++) {
                if (initKeys[i] == initKeys[j]) revert DuplicateKey(initKeys[i]);
            }
        }

        registry = reg;
        hotDelay = c.hotDelay;
        coldDelay = c.coldDelay;
        hotScheme0 = ids[0];
        hotScheme1 = ids[1];
        hotTripScheme = ids[2];
        cancelScheme = ids[3];
        coldScheme0 = ids[4];
        coldScheme1 = ids[5];
        coldTripScheme = ids[6];
        _keys = initKeys;
        emit VaultCreated(address(reg), c.hotDelay, c.coldDelay, ids, initKeys);
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ------------------------------------------------------------------ views

    function keys() external view returns (bytes32[7] memory) {
        return _keys;
    }

    function pendingColdKeys() external view returns (bytes32[3] memory) {
        return _pendingColdKeys;
    }

    function getWithdrawal(uint256 id) external view returns (Withdrawal memory) {
        return _withdrawals[id];
    }

    function announceDigest(uint256 nonce, address to, uint256 amount, bytes32[3] calldata nextKeys)
        public
        view
        returns (bytes32)
    {
        return _digest(ACTION_ANNOUNCE, nonce, to, amount, nextKeys);
    }

    function coldAnnounceDigest(uint256 nonce, address to, uint256 amount, bytes32[3] calldata nextKeys)
        public
        view
        returns (bytes32)
    {
        return _digest(ACTION_COLD_ANNOUNCE, nonce, to, amount, nextKeys);
    }

    function cancelDigest(uint256 nonce, uint256 id, bytes32 nextCancelKey) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), ACTION_CANCEL, nonce, id, nextCancelKey));
    }

    // ------------------------------------------------------------------ hot path

    /// @notice Hot withdrawal, step 1. Needs both ordinary hot schemes ACTIVE (the tripwire scheme's status does
    /// not matter: a forged tripwire still leaves evidence), and valid signatures from all three hot keys.
    function announce(address to, uint256 amount, bytes32[3] calldata nextKeys, bytes[3] calldata signatures)
        external
        nonReentrant
        returns (uint256 id)
    {
        if (coldOnly) revert VaultIsColdOnly();
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        _requireHotActive();

        uint256 nonce = hotNonce;
        bytes32 digest = _digest(ACTION_ANNOUNCE, nonce, to, amount, nextKeys);
        _verify(SLOT_HOT0, hotScheme0, digest, signatures[0]);
        _verify(SLOT_HOT1, hotScheme1, digest, signatures[1]);
        _verify(SLOT_HOT_TRIP, hotTripScheme, digest, signatures[2]);
        _checkNext(SLOT_HOT0, hotScheme0, nextKeys[0], nextKeys[1], nextKeys[2]);
        _checkNext(SLOT_HOT1, hotScheme1, nextKeys[1], nextKeys[0], nextKeys[2]);
        _checkNext(SLOT_HOT_TRIP, hotTripScheme, nextKeys[2], nextKeys[0], nextKeys[1]);
        id = _record(KIND_HOT, to, amount, nonce, digest, nextKeys, signatures[2]); // reads the pre-rotation key
        _install(SLOT_HOT0, hotScheme0, nextKeys[0]);
        _install(SLOT_HOT1, hotScheme1, nextKeys[1]);
        _install(SLOT_HOT_TRIP, hotTripScheme, nextKeys[2]);
        hotNonce = nonce + 1;
    }

    /// @notice Hot withdrawal, step 2: anyone, after maturity, unless cancelled/vetoed, the vault is cold-only,
    /// or an ordinary hot scheme has since become BROKEN.
    function finalize(uint256 id) external nonReentrant {
        Withdrawal storage w = _withdrawals[id];
        if (w.status != Status.PENDING) revert NotPending(id);
        if (w.kind != KIND_HOT) revert WrongKind(id);
        if (coldOnly) revert VaultIsColdOnly();
        if (block.timestamp < w.maturesAt) revert NotMature(id, w.maturesAt);
        _requireHotActive();
        uint256 amount = w.amount;
        if (address(this).balance < amount) revert InsufficientBalance(amount, address(this).balance);
        w.status = Status.FINALIZED;
        address to = w.to;
        emit Finalized(id, to, amount, msg.sender);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice Same as RatchetVault.cancel, hot withdrawals only.
    function cancel(uint256 id, bytes32 nextCancelKey, bytes calldata signature) external nonReentrant {
        if (coldOnly) revert VaultIsColdOnly();
        Withdrawal storage w = _withdrawals[id];
        if (w.status != Status.PENDING) revert NotPending(id);
        if (w.kind != KIND_HOT) revert WrongKind(id);
        bool signed = registry.isActive(cancelScheme);
        if (signed) {
            uint256 nonce = cancelNonce;
            _verify(SLOT_CANCEL, cancelScheme, cancelDigest(nonce, id, nextCancelKey), signature);
            _checkNext(SLOT_CANCEL, cancelScheme, nextCancelKey, bytes32(0), bytes32(0));
            _install(SLOT_CANCEL, cancelScheme, nextCancelKey);
            cancelNonce = nonce + 1;
        }
        w.status = Status.CANCELLED;
        coldOnly = true;
        emit Cancelled(id, signed, msg.sender);
        emit ColdOnlyActivated(REASON_CANCEL, id, msg.sender);
    }

    function migrate() external nonReentrant {
        if (coldOnly) revert VaultIsColdOnly();
        if (registry.isActive(hotScheme0) && registry.isActive(hotScheme1)) revert NoHotSchemeBroken();
        coldOnly = true;
        emit ColdOnlyActivated(REASON_MIGRATE, type(uint256).max, msg.sender);
    }

    // ------------------------------------------------------------------ cold path (two-step)

    /// @notice Cold withdrawal, step 1. All three cold keys sign. Allowed whatever the registry says about the cold
    /// schemes: once both ordinary cold schemes are BROKEN, the tripwire and the watchers are the only protection
    /// left (documented). Only one cold withdrawal may be pending. Switches the vault to cold-only. The next cold
    /// keys are only installed at coldFinalize. amount = SWEEP pays the whole balance at finalize time.
    function coldAnnounce(address to, uint256 amount, bytes32[3] calldata nextKeys, bytes[3] calldata signatures)
        external
        nonReentrant
        returns (uint256 id)
    {
        if (coldPending) revert ColdWithdrawalPending(coldPendingId);
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (amount != SWEEP && address(this).balance < amount) {
            revert InsufficientBalance(amount, address(this).balance);
        }

        uint256 nonce = coldNonce;
        bytes32 digest = _digest(ACTION_COLD_ANNOUNCE, nonce, to, amount, nextKeys);
        _verify(SLOT_COLD0, coldScheme0, digest, signatures[0]);
        _verify(SLOT_COLD1, coldScheme1, digest, signatures[1]);
        _verify(SLOT_COLD_TRIP, coldTripScheme, digest, signatures[2]);
        _checkNext(SLOT_COLD0, coldScheme0, nextKeys[0], nextKeys[1], nextKeys[2]);
        _checkNext(SLOT_COLD1, coldScheme1, nextKeys[1], nextKeys[0], nextKeys[2]);
        _checkNext(SLOT_COLD_TRIP, coldTripScheme, nextKeys[2], nextKeys[0], nextKeys[1]);
        coldNonce = nonce + 1;
        _pendingColdKeys = nextKeys;

        id = _record(KIND_COLD, to, amount, nonce, digest, nextKeys, signatures[2]);
        coldPending = true;
        coldPendingId = id;
        if (!coldOnly) {
            coldOnly = true;
            emit ColdOnlyActivated(REASON_COLD_ANNOUNCE, id, msg.sender);
        }
    }

    /// @notice Cold withdrawal, step 2: anyone, after coldDelay. Installs the announced next cold keys. A failed
    /// payment does NOT revert (it would otherwise block the single cold slot forever): the funds stay in the
    /// vault and PaymentFailed is emitted. A relayer that starves the payment of gas makes the call revert.
    function coldFinalize(uint256 id) external nonReentrant {
        Withdrawal storage w = _withdrawals[id];
        if (w.status != Status.PENDING) revert NotPending(id);
        if (w.kind != KIND_COLD) revert WrongKind(id);
        if (block.timestamp < w.maturesAt) revert NotMature(id, w.maturesAt);

        w.status = Status.FINALIZED;
        coldPending = false;
        bytes32[3] memory nk = _pendingColdKeys;
        delete _pendingColdKeys;
        _install(SLOT_COLD0, coldScheme0, nk[0]);
        _install(SLOT_COLD1, coldScheme1, nk[1]);
        _install(SLOT_COLD_TRIP, coldTripScheme, nk[2]);

        address to = w.to;
        uint256 pay = w.amount == SWEEP ? address(this).balance : w.amount;
        if (address(this).balance < pay) {
            emit PaymentFailed(id, to, pay);
            return;
        }
        emit Finalized(id, to, pay, msg.sender);
        uint256 g = gasleft();
        (bool ok,) = to.call{value: pay}("");
        if (!ok) {
            if (gasleft() <= g / 64) revert InsufficientGasForPayment();
            emit PaymentFailed(id, to, pay);
        }
    }

    // ------------------------------------------------------------------ vetoes (no signature, anyone)

    /// @notice Value collision: x* = the value this withdrawal revealed at `position` (proved against the stored
    /// Merkle root), x = a different value with the same tripwire hash (a watcher's real secret).
    function veto(uint256 id, uint256 position, bytes calldata xStar, bytes32[] calldata proof, bytes calldata x)
        external
        nonReentrant
    {
        Withdrawal storage w = _pending(id);
        if (!TripwireMerkle.verify(w.tripRoot, position, xStar, proof)) revert InvalidRevealProof();
        if (!_tripScheme(w.kind).isCollision(x, xStar)) revert NotACollision();
        _applyVeto(id, w, VETO_VALUE_COLLISION, position);
    }

    /// @notice Key mismatch: `publicValues` (512 packed public values) has the key commitment this withdrawal was
    /// signed with, but the revealed value at `position` does not hash to the entry selected by the signed digest.
    /// Then two different public keys share one commitment: a collision of the commitment hash.
    function vetoKeyMismatch(
        uint256 id,
        bytes calldata publicValues,
        uint256 position,
        bytes calldata xStar,
        bytes32[] calldata proof
    ) external nonReentrant {
        Withdrawal storage w = _pending(id);
        ITripwireScheme t = _tripScheme(w.kind);
        if (t.commit(publicValues) != w.tripKey) revert BadPublicKey();
        if (!TripwireMerkle.verify(w.tripRoot, position, xStar, proof)) revert InvalidRevealProof();
        uint256 hb = t.hashLength();
        uint256 bit = (uint256(w.digest) >> (255 - position)) & 1;
        uint256 off = (2 * position + bit) * hb;
        bytes32 expected = bytes32(publicValues[off:off + hb]);
        if (t.valueHash(xStar) == expected) revert NoMismatch();
        _applyVeto(id, w, VETO_KEY_MISMATCH, position);
    }

    /// @notice Digest collision: different parameters that produce the same signed digest (same nonce, same
    /// action). Whoever knows what the owner really signed (the owner, or anyone who saw the owner's transaction)
    /// can stop a front-runner who reused the owner's signatures on a colliding message.
    function vetoDigestCollision(uint256 id, address to, uint256 amount, bytes32[3] calldata nextKeys)
        external
        nonReentrant
    {
        Withdrawal storage w = _pending(id);
        uint8 action = w.kind == KIND_HOT ? ACTION_ANNOUNCE : ACTION_COLD_ANNOUNCE;
        if (_digest(action, w.nonce, to, amount, nextKeys) != w.digest) revert NoDigestCollision();
        if (keccak256(abi.encode(to, amount, nextKeys)) == w.paramsHash) revert NoDigestCollision();
        _applyVeto(id, w, VETO_DIGEST_COLLISION, 0);
    }

    /// @notice Second signature: different parameters for the same nonce and action, validly signed under the
    /// one-time tripwire key this withdrawal was signed with. A one-time key signs once, so two valid signatures
    /// on two parameter sets mean one of them is forged. Typical use: the owner's announce was front-run by an
    /// announce whose digest differs from the owner's only at positions no watcher holds; whoever saw the owner's
    /// announce submits it here. A party that cannot forge the tripwire cannot produce a second signature.
    function vetoSecondSignature(
        uint256 id,
        address to,
        uint256 amount,
        bytes32[3] calldata nextKeys,
        bytes calldata tripSig
    ) external nonReentrant {
        Withdrawal storage w = _pending(id);
        if (keccak256(abi.encode(to, amount, nextKeys)) == w.paramsHash) revert NoSecondSignature();
        uint8 action = w.kind == KIND_HOT ? ACTION_ANNOUNCE : ACTION_COLD_ANNOUNCE;
        bytes32 d = _digest(action, w.nonce, to, amount, nextKeys);
        if (!_tripScheme(w.kind).verify(abi.encode(w.tripKey), d, tripSig)) revert NoSecondSignature();
        _applyVeto(id, w, VETO_SECOND_SIGNATURE, 0);
    }

    // ------------------------------------------------------------------ internals

    function _pending(uint256 id) internal view returns (Withdrawal storage w) {
        w = _withdrawals[id];
        if (w.status != Status.PENDING) revert NotPending(id);
    }

    function _tripScheme(uint8 kind) internal view returns (ITripwireScheme) {
        return ITripwireScheme(address(registry.verifierOf(kind == KIND_HOT ? hotTripScheme : coldTripScheme)));
    }

    function _applyVeto(uint256 id, Withdrawal storage w, uint8 vetoType, uint256 position) internal {
        w.status = Status.VETOED;
        emit Vetoed(id, vetoType, position, msg.sender);
        if (w.kind == KIND_HOT) {
            if (!coldOnly) {
                coldOnly = true;
                emit ColdOnlyActivated(REASON_VETO, id, msg.sender);
            }
        } else {
            // Roll back: the forged announce's next cold keys are never installed.
            coldPending = false;
            delete _pendingColdKeys;
        }
    }

    function _record(
        uint8 kind,
        address to,
        uint256 amount,
        uint256 nonce,
        bytes32 digest,
        bytes32[3] calldata nextKeys,
        bytes calldata tripSig
    ) internal returns (uint256 id) {
        id = nextWithdrawalId++;
        Withdrawal storage w = _withdrawals[id];
        w.to = to;
        w.maturesAt = uint64(block.timestamp + (kind == KIND_HOT ? hotDelay : coldDelay));
        w.status = Status.PENDING;
        w.kind = kind;
        w.amount = amount;
        w.nonce = nonce;
        w.digest = digest;
        w.paramsHash = keccak256(abi.encode(to, amount, nextKeys));
        _emitAnnounced(id, w, nextKeys);
        _recordTripwire(id, w, tripSig);
    }

    function _emitAnnounced(uint256 id, Withdrawal storage w, bytes32[3] calldata nextKeys) private {
        emit Announced(id, w.kind, w.to, w.amount, w.maturesAt, w.nonce, w.digest, nextKeys, msg.sender);
    }

    function _recordTripwire(uint256 id, Withdrawal storage w, bytes calldata tripSig) private {
        bytes32 tripKey = _keys[w.kind == KIND_HOT ? SLOT_HOT_TRIP : SLOT_COLD_TRIP];
        uint256 s = _tripScheme(w.kind).secretLength();
        bytes32 root = TripwireMerkle.root(tripSig[0:256 * s], s);
        w.tripKey = tripKey;
        w.tripRoot = root;
        emit TripwireRevealed(id, tripKey, root, tripSig[0:256 * s]);
    }

    function _digest(uint8 action, uint256 nonce, address to, uint256 amount, bytes32[3] calldata nk)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(DOMAIN, block.chainid, address(this), action, nonce, to, amount, nk[0], nk[1], nk[2])
        );
    }

    function _requireHotActive() internal view {
        if (!registry.isActive(hotScheme0)) revert HotSchemeBroken(hotScheme0);
        if (!registry.isActive(hotScheme1)) revert HotSchemeBroken(hotScheme1);
    }

    function _verify(uint8 slot, uint8 schemeId, bytes32 digest, bytes calldata signature) internal view {
        ISigScheme verifier = registry.verifierOf(schemeId);
        if (!verifier.verify(abi.encode(_keys[slot]), digest, signature)) revert InvalidSignature(slot);
    }

    /// @dev Validity of a next key: non-zero, distinct from its siblings and from every key installed in another
    /// slot, never retired, and (one-time schemes) different from the slot's current key.
    function _checkNext(uint8 slot, uint8 schemeId, bytes32 newKey, bytes32 sib1, bytes32 sib2) internal view {
        if (newKey == bytes32(0)) revert ZeroKey(slot);
        if (newKey == sib1 || newKey == sib2) revert DuplicateKey(newKey);
        for (uint8 i = 0; i < 7; i++) {
            if (i != slot && _keys[i] == newKey) revert DuplicateKey(newKey);
        }
        if (retiredKey[newKey]) revert KeyRetired(newKey);
        if (registry.verifierOf(schemeId).oneTime() && newKey == _keys[slot]) revert KeyNotRotated(slot);
    }

    function _install(uint8 slot, uint8 schemeId, bytes32 newKey) internal {
        bytes32 oldKey = _keys[slot];
        if (registry.verifierOf(schemeId).oneTime()) retiredKey[oldKey] = true;
        if (newKey != oldKey) {
            _keys[slot] = newKey;
            emit KeyRotated(slot, oldKey, newKey);
        }
    }
}
