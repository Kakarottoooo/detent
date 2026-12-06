// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {ISigScheme} from "./ISigScheme.sol";
import {ITripwireScheme} from "./ITripwireScheme.sol";
import {ReentrancyGuard} from "./ReentrancyGuard.sol";

/// @title AlgorithmRegistry: fixed list of signature schemes, each guarded by a canary bounty.
/// @notice There is no owner and no way to add, remove or reset a scheme. A scheme moves from ACTIVE to BROKEN
/// exactly once, when someone presents a valid signature under that scheme's canary key. Canary keys used in
/// production must be keys whose secret nobody knows (see CanaryLib); a valid canary signature is then objective
/// evidence that the scheme can be forged.
contract AlgorithmRegistry is ReentrancyGuard {
    enum Status {
        ACTIVE,
        BROKEN
    }

    uint8 public constant FAMILY_ELLIPTIC_CURVE = 1;
    uint8 public constant FAMILY_KECCAK = 2;
    uint8 public constant FAMILY_SHA2 = 3;
    uint256 public constant MAX_SCHEMES = 32;

    bytes32 public constant CLAIM_DOMAIN = keccak256("Detent.AlgorithmRegistry.claim.v0");

    struct SchemeInit {
        ISigScheme verifier;
        uint8 family;
        bytes canaryKey;
        string name;
    }

    struct Scheme {
        ISigScheme verifier;
        uint8 family;
        Status status;
        uint64 brokenAtBlock;
        uint256 bounty;
        bytes canaryKey;
        string name;
        /// @notice True for tripwire schemes: they can also be marked BROKEN by a collision (commit-reveal).
        bool collisionEvidence;
    }

    /// @notice State of a collision report for one tripwire scheme.
    struct CollisionClaim {
        uint64 commitBlock; // commit block of the best (earliest) revealed commitment so far
        uint64 payoutBlock; // bounty can be paid after this block
        address payee;
        bool paid;
    }

    /// @notice Blocks after the first valid reveal during which a reveal backed by an EARLIER commitment can
    /// still take the bounty. The scheme is BROKEN from the first reveal on; only the payout waits.
    uint256 public constant REVEAL_WINDOW = 50;
    bytes32 public constant COLLISION_DOMAIN = keccak256("Detent.AlgorithmRegistry.collision.v0");

    Scheme[] private _schemes;
    mapping(uint8 => CollisionClaim) public collisionClaims;
    /// @notice commitment => block it was first committed in.
    mapping(bytes32 => uint256) public commitBlock;
    /// @notice Bounty that could not be pushed to a claim's payee (payee reverted); payable later via withdrawOwed.
    mapping(address => uint256) public owed;

    event SchemeRegistered(uint8 indexed schemeId, address verifier, uint8 family, bytes canaryKey, string name);
    event BountyFunded(uint8 indexed schemeId, address indexed from, uint256 amount, uint256 newBounty);
    event SchemeBroken(uint8 indexed schemeId, address indexed payee, uint256 bounty, uint256 blockNumber, address submitter);
    event BountyPaymentDeferred(address indexed payee, uint256 amount);
    event OwedWithdrawn(address indexed payee, uint256 amount);
    event CollisionCommitted(bytes32 indexed commitment, uint256 blockNumber);
    event CollisionRevealed(
        uint8 indexed schemeId, address indexed payee, bytes a, bytes b, uint256 commitBlock, bool firstReveal
    );
    event CollisionBountyPaid(uint8 indexed schemeId, address indexed payee, uint256 amount);

    error NoSchemes();
    error TooManySchemes();
    error NotAContract(address verifier);
    error BadFamily(uint8 family);
    error EmptyCanaryKey();
    error UnknownScheme(uint8 schemeId);
    error AlreadyBroken(uint8 schemeId);
    error ZeroPayee();
    error InvalidCanarySignature();
    error ZeroValue();
    error NothingOwed();
    error TransferFailed();
    error NotCollisionScheme(uint8 schemeId);
    error NotACollision();
    error NoCommitment();
    error CommitmentTooRecent();
    error RevealWindowClosed();
    error NotEarlier();
    error NoCollisionClaim(uint8 schemeId);
    error PayoutNotReady(uint256 payoutBlock);
    error AlreadyPaid();

    constructor(SchemeInit[] memory schemes) {
        if (schemes.length == 0) revert NoSchemes();
        if (schemes.length > MAX_SCHEMES) revert TooManySchemes();
        for (uint256 i = 0; i < schemes.length; i++) {
            SchemeInit memory s = schemes[i];
            if (address(s.verifier).code.length == 0) revert NotAContract(address(s.verifier));
            if (s.family < FAMILY_ELLIPTIC_CURVE || s.family > FAMILY_SHA2) revert BadFamily(s.family);
            if (s.canaryKey.length == 0) revert EmptyCanaryKey();
            bool tripwire;
            try ITripwireScheme(address(s.verifier)).isTripwire() returns (bool t) {
                tripwire = t;
            } catch {}
            _schemes.push(Scheme(s.verifier, s.family, Status.ACTIVE, 0, 0, s.canaryKey, s.name, tripwire));
            emit SchemeRegistered(uint8(i), address(s.verifier), s.family, s.canaryKey, s.name);
        }
    }

    // ------------------------------------------------------------------ views

    function schemeCount() external view returns (uint256) {
        return _schemes.length;
    }

    function getScheme(uint8 schemeId) external view returns (Scheme memory) {
        return _get(schemeId);
    }

    function verifierOf(uint8 schemeId) external view returns (ISigScheme) {
        return _get(schemeId).verifier;
    }

    function familyOf(uint8 schemeId) external view returns (uint8) {
        return _get(schemeId).family;
    }

    function statusOf(uint8 schemeId) external view returns (Status) {
        return _get(schemeId).status;
    }

    function isActive(uint8 schemeId) external view returns (bool) {
        return _get(schemeId).status == Status.ACTIVE;
    }

    /// @notice The exact hash a canary claim must be signed over. Binds chain, this registry, scheme and payee,
    /// so a claim copied from the mempool cannot be redirected to another payee, scheme, registry or chain.
    function claimMessage(uint8 schemeId, address payee) public view returns (bytes32) {
        return keccak256(abi.encode(CLAIM_DOMAIN, block.chainid, address(this), schemeId, payee));
    }

    // ------------------------------------------------------------------ actions

    /// @notice Anyone may add ETH to a scheme's bounty while it is ACTIVE. Funding a BROKEN scheme reverts
    /// (the ETH could never be paid out).
    function fund(uint8 schemeId) external payable {
        Scheme storage s = _get(schemeId);
        if (msg.value == 0) revert ZeroValue();
        if (s.status != Status.ACTIVE) revert AlreadyBroken(schemeId);
        s.bounty += msg.value;
        emit BountyFunded(schemeId, msg.sender, msg.value, s.bounty);
    }

    /// @notice Prove that `schemeId` is forgeable: `signature` must verify under the canary key over
    /// claimMessage(schemeId, payee). Marks the scheme BROKEN forever and pays the whole bounty to `payee`.
    /// A second claim of the same scheme reverts with AlreadyBroken.
    /// If paying `payee` fails, the status change still happens and the bounty is credited to `owed[payee]`.
    function claim(uint8 schemeId, address payee, bytes calldata signature) external nonReentrant {
        Scheme storage s = _get(schemeId);
        if (s.status != Status.ACTIVE) revert AlreadyBroken(schemeId);
        if (payee == address(0)) revert ZeroPayee();
        if (!s.verifier.verify(s.canaryKey, claimMessage(schemeId, payee), signature)) {
            revert InvalidCanarySignature();
        }
        uint256 amount = s.bounty;
        s.status = Status.BROKEN;
        s.brokenAtBlock = uint64(block.number);
        s.bounty = 0;
        emit SchemeBroken(schemeId, payee, amount, block.number, msg.sender);
        if (amount > 0) {
            (bool ok,) = payee.call{value: amount}("");
            if (!ok) {
                owed[payee] += amount;
                emit BountyPaymentDeferred(payee, amount);
            }
        }
    }

    /// @notice Retry a bounty payment that failed during claim. Anyone may trigger it; funds go only to `payee`.
    function withdrawOwed(address payee) external nonReentrant {
        uint256 amount = owed[payee];
        if (amount == 0) revert NothingOwed();
        owed[payee] = 0;
        emit OwedWithdrawn(payee, amount);
        (bool ok,) = payee.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    // ------------------------------------------------------------------ collision evidence (tripwire schemes)
    //
    // A collision (a, b) is not bound to anybody: whoever sees it can copy it. So reporting is commit-reveal:
    //   1. commitCollision(c) with c = collisionCommitment(schemeId, a, b, payee), in some block N;
    //   2. reportCollision(schemeId, a, b, payee) in a block > N.
    // The first valid report marks the scheme BROKEN at once. For REVEAL_WINDOW blocks afterwards a report backed
    // by an EARLIER commitment replaces the payee (so copying a revealed collision and committing later never
    // wins). Then anyone calls payCollisionBounty. Vault vetoes never touch the registry, so a veto can never
    // depend on winning this race.
    // The commitment uses the OTHER hash family than the scheme (SHA-256 for Keccak-family schemes, keccak256
    // otherwise): someone able to invert the broken hash still cannot open an old commitment to a new payee.

    function isCollisionScheme(uint8 schemeId) external view returns (bool) {
        return _get(schemeId).collisionEvidence;
    }

    function collisionCommitment(uint8 schemeId, bytes calldata a, bytes calldata b, address payee)
        public
        view
        returns (bytes32)
    {
        bytes memory data = abi.encode(COLLISION_DOMAIN, block.chainid, address(this), schemeId, a, b, payee);
        return _get(schemeId).family == FAMILY_KECCAK ? sha256(data) : keccak256(data);
    }

    /// @notice Record a commitment (first block wins; re-committing the same value changes nothing).
    function commitCollision(bytes32 commitment) external {
        if (commitBlock[commitment] == 0) {
            commitBlock[commitment] = block.number;
            emit CollisionCommitted(commitment, block.number);
        }
    }

    /// @notice Reveal a committed collision of a tripwire scheme's value hash.
    function reportCollision(uint8 schemeId, bytes calldata a, bytes calldata b, address payee) external nonReentrant {
        Scheme storage s = _get(schemeId);
        if (!s.collisionEvidence) revert NotCollisionScheme(schemeId);
        if (payee == address(0)) revert ZeroPayee();
        uint256 cb = commitBlock[collisionCommitment(schemeId, a, b, payee)];
        if (cb == 0) revert NoCommitment();
        if (cb >= block.number) revert CommitmentTooRecent();
        if (!ITripwireScheme(address(s.verifier)).isCollision(a, b)) revert NotACollision();

        CollisionClaim storage cc = collisionClaims[schemeId];
        if (s.status == Status.ACTIVE) {
            s.status = Status.BROKEN;
            s.brokenAtBlock = uint64(block.number);
            cc.commitBlock = uint64(cb);
            cc.payoutBlock = uint64(block.number + REVEAL_WINDOW);
            cc.payee = payee;
            emit SchemeBroken(schemeId, payee, s.bounty, block.number, msg.sender);
            emit CollisionRevealed(schemeId, payee, a, b, cb, true);
        } else {
            if (cc.payoutBlock == 0) revert AlreadyBroken(schemeId); // broken earlier by a canary claim
            if (cc.paid || block.number > cc.payoutBlock) revert RevealWindowClosed();
            if (cb >= cc.commitBlock) revert NotEarlier();
            cc.commitBlock = uint64(cb);
            cc.payee = payee;
            emit CollisionRevealed(schemeId, payee, a, b, cb, false);
        }
    }

    /// @notice After the reveal window, pay the whole bounty to the earliest committed reporter.
    function payCollisionBounty(uint8 schemeId) external nonReentrant {
        Scheme storage s = _get(schemeId);
        CollisionClaim storage cc = collisionClaims[schemeId];
        if (cc.payoutBlock == 0) revert NoCollisionClaim(schemeId);
        if (cc.paid) revert AlreadyPaid();
        if (block.number <= cc.payoutBlock) revert PayoutNotReady(cc.payoutBlock);
        cc.paid = true;
        uint256 amount = s.bounty;
        s.bounty = 0;
        address payee = cc.payee;
        emit CollisionBountyPaid(schemeId, payee, amount);
        if (amount > 0) {
            (bool ok,) = payee.call{value: amount}("");
            if (!ok) {
                owed[payee] += amount;
                emit BountyPaymentDeferred(payee, amount);
            }
        }
    }

    function _get(uint8 schemeId) internal view returns (Scheme storage) {
        if (schemeId >= _schemes.length) revert UnknownScheme(schemeId);
        return _schemes[schemeId];
    }
}
