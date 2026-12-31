// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "./IGroth16Verifier.sol";

/// @title IAPQ evidence registry
/// @notice Admits evidence after 4 of 5 validator approvals. Every vote is compared with the
///         result of an on-chain Groth16 check of the sensor signature. The public inputs of
///         that check are read from contract storage and are never supplied by the voter.
contract ForensicCustodyRegistry is AccessControl, ReentrancyGuard {
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant INVESTIGATOR_ROLE = keccak256("INVESTIGATOR_ROLE");
    bytes32 public constant VALIDATOR_ROLE = keccak256("VALIDATOR_ROLE");
    uint256 public constant TOTAL_VALIDATORS = 5;
    uint256 public constant QUORUM_THRESHOLD = 4;
    uint256 public constant PROPOSER_STAKE = 1 ether;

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

    IGroth16Verifier public immutable verifier;
    uint256 public validatorCount;
    mapping(bytes32 => Sensor) public sensors;
    mapping(bytes32 => Proposal) public proposals;
    mapping(bytes32 => bool) public evidenceIdUsed;
    /// true while a (sensor, hash) pair is under vote or admitted; cleared if it is quarantined
    mapping(bytes32 => bool) public evidenceReserved;
    mapping(bytes32 => mapping(address => bool)) public hasVoted;
    mapping(address => uint256) public validatorStakes;

    event SensorRegistered(bytes32 indexed sensorId, uint256 ax, uint256 ay);
    event EvidenceProposed(
        bytes32 indexed proposalId,
        bytes32 indexed evidenceHash,
        bytes32 indexed sensorId
    );
    event EvidenceValidated(bytes32 indexed proposalId, bytes32 indexed evidenceHash);
    event EvidenceQuarantined(bytes32 indexed proposalId, bytes32 indexed evidenceHash);
    event ValidatorSlashed(address indexed validator, uint256 penalty);

    constructor(address verifierAddress) {
        require(verifierAddress != address(0), "invalid verifier");
        verifier = IGroth16Verifier(verifierAddress);
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(ADMIN_ROLE, msg.sender);
        _setRoleAdmin(VALIDATOR_ROLE, bytes32(uint256(1))); // validators only through addValidator
    }

    function registerSensor(bytes32 sensorId, uint256 ax, uint256 ay) external onlyRole(ADMIN_ROLE) {
        require(!sensors[sensorId].active, "sensor registered");
        sensors[sensorId] = Sensor(ax, ay, true);
        emit SensorRegistered(sensorId, ax, ay);
    }

    function addValidator(address account) external onlyRole(ADMIN_ROLE) {
        require(validatorCount < TOTAL_VALIDATORS, "validator set full");
        require(!hasRole(VALIDATOR_ROLE, account), "already validator");
        validatorCount += 1;
        _grantRole(VALIDATOR_ROLE, account);
    }

    function stakeAsValidator() external payable onlyRole(VALIDATOR_ROLE) {
        require(msg.value > 0, "stake required");
        validatorStakes[msg.sender] += msg.value;
    }

    /// @param proofHash keccak256 of the encoded proof; every vote must use this proof
    function proposeEvidence(
        bytes32 evidenceId,
        bytes32 evidenceHash,
        bytes32 sensorId,
        bytes32 proofHash
    ) external payable onlyRole(INVESTIGATOR_ROLE) returns (bytes32 proposalId) {
        require(msg.value == PROPOSER_STAKE, "stake must be 1 ether");
        require(!evidenceIdUsed[evidenceId], "duplicate evidenceId");
        require(sensors[sensorId].active, "unknown sensor");
        bytes32 evidenceKey = keccak256(abi.encodePacked(sensorId, evidenceHash));
        require(!evidenceReserved[evidenceKey], "evidence already registered");
        evidenceReserved[evidenceKey] = true;
        evidenceIdUsed[evidenceId] = true;
        proposalId = keccak256(abi.encodePacked(evidenceId, block.number));
        proposals[proposalId] = Proposal(
            evidenceHash,
            sensorId,
            proofHash,
            msg.sender,
            uint96(msg.value),
            0,
            0,
            false,
            true
        );
        emit EvidenceProposed(proposalId, evidenceHash, sensorId);
    }

    function submitValidatorVote(
        bytes32 proposalId,
        bool assertedValid,
        bytes calldata proof
    ) external nonReentrant onlyRole(VALIDATOR_ROLE) {
        Proposal storage p = proposals[proposalId];
        require(p.exists, "unknown proposal");
        require(!p.processed, "proposal processed");
        require(validatorStakes[msg.sender] > 0, "no validator stake");
        require(!hasVoted[proposalId][msg.sender], "already voted");
        require(keccak256(proof) == p.proofHash, "wrong proof");
        hasVoted[proposalId][msg.sender] = true;

        bool actualValid = _verify(proof, p.evidenceHash, sensors[p.sensorId]);
        if (assertedValid && actualValid) {
            p.approvalCount += 1;
        } else {
            p.rejectCount += 1;
            if (assertedValid != actualValid) _slash(msg.sender);
        }

        if (p.approvalCount >= QUORUM_THRESHOLD) {
            p.processed = true;
            uint256 refund = p.stake;
            p.stake = 0;
            (bool ok, ) = payable(p.proposer).call{value: refund}("");
            require(ok, "refund failed");
            emit EvidenceValidated(proposalId, p.evidenceHash);
        } else if (uint256(p.approvalCount) + p.rejectCount >= TOTAL_VALIDATORS) {
            p.processed = true;
            evidenceReserved[keccak256(abi.encodePacked(p.sensorId, p.evidenceHash))] = false;
            emit EvidenceQuarantined(proposalId, p.evidenceHash);
        }
    }

    /// The 256-bit hash is passed as two 128-bit limbs, since it does not fit one BN254 field element.
    function _verify(bytes calldata proof, bytes32 h, Sensor storage s) internal view returns (bool) {
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = abi.decode(
            proof,
            (uint256[2], uint256[2][2], uint256[2])
        );
        uint256[4] memory inputs = [uint256(h) >> 128, uint256(uint128(uint256(h))), s.ax, s.ay];
        return verifier.verifyProof(a, b, c, inputs);
    }

    function _slash(address validator) internal {
        uint256 penalty = validatorStakes[validator] / 10;
        validatorStakes[validator] -= penalty;
        (bool ok, ) = payable(address(0)).call{value: penalty}("");
        require(ok, "burn failed");
        emit ValidatorSlashed(validator, penalty);
    }
}
