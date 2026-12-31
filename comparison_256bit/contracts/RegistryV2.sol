// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
interface IBits2 {
    function verifyProof(
        uint[2] calldata a,
        uint[2][2] calldata b,
        uint[2] calldata c,
        uint[258] calldata p
    ) external view returns (bool);
}
interface ILimbs {
    function verifyProof(
        uint[2] calldata a,
        uint[2][2] calldata b,
        uint[2] calldata c,
        uint[4] calldata p
    ) external view returns (bool);
}
/// Measurement contract only. It takes the hash either as 256 public bits or as two 128-bit field elements,
/// so the two verifiers can be compared under the same voting rules. Use contracts/ForensicCustodyRegistry.sol otherwise.
contract RegistryV2 is AccessControl, ReentrancyGuard {
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant INVESTIGATOR_ROLE = keccak256("INVESTIGATOR_ROLE");
    bytes32 public constant VALIDATOR_ROLE = keccak256("VALIDATOR_ROLE");
    uint256 public constant TOTAL_VALIDATORS = 5;
    uint256 public constant QUORUM_THRESHOLD = 4;
    uint256 public constant STAKE = 1 ether;
    address public immutable verifier;
    bool public immutable limbs;
    uint256 public validatorCount;
    struct Sensor {
        uint256 ax;
        uint256 ay;
        bool active;
    }
    struct Proposal {
        bytes32 evidenceHash;
        bytes32 sensorId;
        bytes32 proofHash;
        address proposer;
        uint96 stake;
        uint8 approvalCount;
        uint8 rejectCount;
        bool processed;
        bool exists;
    }
    mapping(bytes32 => Sensor) public sensors;
    mapping(bytes32 => Proposal) public proposals;
    mapping(bytes32 => bool) public evidenceIdUsed;
    mapping(bytes32 => mapping(address => bool)) public hasVoted;
    mapping(address => uint256) public validatorStakes;
    event EvidenceProposed(
        bytes32 indexed proposalId,
        bytes32 indexed evidenceHash,
        bytes32 indexed sensorId
    );
    event EvidenceValidated(bytes32 indexed proposalId);
    event EvidenceQuarantined(bytes32 indexed proposalId);
    event ValidatorSlashed(address indexed v, uint256 amount);
    constructor(address v, bool l) {
        verifier = v;
        limbs = l;
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(ADMIN_ROLE, msg.sender);
    }
    function registerSensor(bytes32 id, uint256 ax, uint256 ay) external onlyRole(ADMIN_ROLE) {
        require(!sensors[id].active, "registered");
        sensors[id] = Sensor(ax, ay, true);
    }
    function grantValidatorRole(address a) external onlyRole(ADMIN_ROLE) {
        require(!hasRole(VALIDATOR_ROLE, a) && validatorCount < TOTAL_VALIDATORS, "validator set");
        validatorCount++;
        _grantRole(VALIDATOR_ROLE, a);
    }
    function stakeAsValidator() external payable onlyRole(VALIDATOR_ROLE) {
        validatorStakes[msg.sender] += msg.value;
    }
    function proposeEvidence(
        bytes32 id,
        bytes32 h,
        bytes32 sensorId,
        bytes32 proofHash
    ) external payable onlyRole(INVESTIGATOR_ROLE) returns (bytes32 pid) {
        require(msg.value == STAKE, "stake");
        require(!evidenceIdUsed[id], "duplicate evidenceId");
        require(sensors[sensorId].active, "unknown sensor");
        evidenceIdUsed[id] = true;
        pid = keccak256(abi.encodePacked(id, block.number));
        proposals[pid] = Proposal(h, sensorId, proofHash, msg.sender, uint96(msg.value), 0, 0, false, true);
        emit EvidenceProposed(pid, h, sensorId);
    }
    function _check(bytes calldata pr, bytes32 h, Sensor storage s) internal view returns (bool) {
        (uint[2] memory a, uint[2][2] memory b, uint[2] memory c) = abi.decode(
            pr,
            (uint[2], uint[2][2], uint[2])
        );
        if (limbs) {
            uint[4] memory q;
            q[0] = uint256(h) >> 128;
            q[1] = uint256(uint128(uint256(h)));
            q[2] = s.ax;
            q[3] = s.ay;
            return ILimbs(verifier).verifyProof(a, b, c, q);
        }
        uint[258] memory p;
        for (uint i; i < 256; ) {
            p[i] = (uint256(h) >> i) & 1;
            unchecked {
                ++i;
            }
        }
        p[256] = s.ax;
        p[257] = s.ay;
        return IBits2(verifier).verifyProof(a, b, c, p);
    }
    function submitValidatorVote(
        bytes32 pid,
        bool asserted,
        bytes calldata proof
    ) external nonReentrant onlyRole(VALIDATOR_ROLE) {
        Proposal storage p = proposals[pid];
        require(p.exists && !p.processed, "proposal");
        require(validatorStakes[msg.sender] > 0, "no stake");
        require(!hasVoted[pid][msg.sender], "already voted");
        require(keccak256(proof) == p.proofHash, "wrong proof");
        hasVoted[pid][msg.sender] = true;
        bool ok = _check(proof, p.evidenceHash, sensors[p.sensorId]);
        if (asserted == ok && ok) p.approvalCount++;
        else {
            p.rejectCount++;
            if (asserted != ok) {
                uint256 x = validatorStakes[msg.sender] / 10;
                validatorStakes[msg.sender] -= x;
                (bool s, ) = payable(address(0)).call{value: x}("");
                require(s);
                emit ValidatorSlashed(msg.sender, x);
            }
        }
        if (p.approvalCount >= QUORUM_THRESHOLD) {
            p.processed = true;
            uint256 r = p.stake;
            p.stake = 0;
            (bool s, ) = payable(p.proposer).call{value: r}("");
            require(s);
            emit EvidenceValidated(pid);
        } else if (p.approvalCount + p.rejectCount >= TOTAL_VALIDATORS) {
            p.processed = true;
            emit EvidenceQuarantined(pid);
        }
    }
}
