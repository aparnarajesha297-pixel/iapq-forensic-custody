// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "../IGroth16Verifier.sol";

/// @title Comparison design: verification alone, without validators
/// @notice One transaction checks the proof and admits the item. No institution approves it.
contract VerifyOnlyRegistry is AccessControl {
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant INVESTIGATOR_ROLE = keccak256("INVESTIGATOR_ROLE");

    struct Sensor {
        uint256 ax;
        uint256 ay;
        bool active;
    }
    struct Record {
        bytes32 evidenceHash;
        bytes32 sensorId;
        bytes32 proofHash;
        address proposer;
        uint64 blockNumber;
    }

    IGroth16Verifier public immutable verifier;
    mapping(bytes32 => Sensor) public sensors;
    mapping(bytes32 => Record) public records;
    mapping(bytes32 => bool) public evidenceReserved;

    event EvidenceValidated(bytes32 indexed evidenceId, bytes32 indexed evidenceHash);

    constructor(address verifierAddress) {
        verifier = IGroth16Verifier(verifierAddress);
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(ADMIN_ROLE, msg.sender);
    }

    function registerSensor(bytes32 sensorId, uint256 ax, uint256 ay) external onlyRole(ADMIN_ROLE) {
        require(!sensors[sensorId].active, "sensor registered");
        sensors[sensorId] = Sensor(ax, ay, true);
    }

    function admitEvidence(
        bytes32 evidenceId,
        bytes32 evidenceHash,
        bytes32 sensorId,
        bytes calldata proof
    ) external onlyRole(INVESTIGATOR_ROLE) {
        Sensor storage s = sensors[sensorId];
        require(records[evidenceId].blockNumber == 0, "duplicate evidenceId");
        require(s.active, "unknown sensor");
        bytes32 evidenceKey = keccak256(abi.encodePacked(sensorId, evidenceHash));
        require(!evidenceReserved[evidenceKey], "evidence already registered");
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = abi.decode(
            proof,
            (uint256[2], uint256[2][2], uint256[2])
        );
        uint256 h = uint256(evidenceHash);
        require(verifier.verifyProof(a, b, c, [h >> 128, uint256(uint128(h)), s.ax, s.ay]), "invalid proof");
        evidenceReserved[evidenceKey] = true;
        records[evidenceId] = Record(
            evidenceHash,
            sensorId,
            keccak256(proof),
            msg.sender,
            uint64(block.number)
        );
        emit EvidenceValidated(evidenceId, evidenceHash);
    }
}
