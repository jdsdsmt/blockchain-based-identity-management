// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title IdentityRegistry
/// @notice On-chain directory mapping DIDs to their owner and current signing key.
/// @dev The "public key" is stored as an Ethereum address (keccak256 of the public key).

contract IdentityRegistry
{
    //kept from the original stub in case the server/health check reads it
    string public name = "Registry";

    struct Identity
    {
        //account allowed to manage this DID
        address owner;
        //current authentication key
        address signer;
        //non senstitive metadata
        string metadata;
        //false once revoked
        bool active;
        uint64 created;
        uint64 updated;
    }

    //main storage, maps the hashed DID string to its identity record
    mapping(bytes32 => Identity) private identities;

    //events logged on chain whenever an identity changes, gives an audit trail
    event DIDRegistered(bytes32 indexed id, string did, address indexed owner, address signer);
    event SignerRotated(bytes32 indexed id, address oldSigner, address newSigner);
    event MetadataUpdated(bytes32 indexed id, string metadata);
    event OwnershipTransferred(bytes32 indexed id, address indexed oldOwner, address indexed newOwner);
    event DIDRevoked(bytes32 indexed id);

    //errors
    error EmptyDID();
    error ZeroAddress();
    error AlreadyRegistered();
    error NotRegistered();
    error NotOwner();
    error DIDIsRevoked();

    /// @dev Only the DID's owner may change it, and never after revocation.
    modifier onlyOwner(string calldata did) {
        Identity storage idt = identities[_id(did)];
        if (idt.owner == address(0)) revert NotRegistered();
        if (idt.owner != msg.sender) revert NotOwner();
        if (!idt.active) revert DIDIsRevoked();
        _;
    }



    //writes

    //creates a new identity, the caller becomes the owner and each DID can only be claimed once
    function register(string calldata did, address signer, string calldata metadata) external
    {
        //reject an empty DID or a zero address signer
        if (bytes(did).length == 0) revert EmptyDID();
        if (signer == address(0)) revert ZeroAddress();

        //make sure nobody has already registered this DID
        bytes32 id = _id(did);
        if (identities[id].owner != address(0)) revert AlreadyRegistered();

        //store the new identity record
        identities[id] = Identity({
            owner: msg.sender,
            signer: signer,
            metadata: metadata,
            active: true,
            created: uint64(block.timestamp),
            updated: uint64(block.timestamp)
        });

        //log the registration
        emit DIDRegistered(id, did, msg.sender, signer);
    }



    /// @notice Replace the signing key (e.g. after the old key is lost or stolen).
    function rotateSigner(string calldata did, address newSigner) external onlyOwner(did)
    {
        if (newSigner == address(0)) revert ZeroAddress();
        Identity storage idt = identities[_id(did)];
        address old = idt.signer;
        idt.signer = newSigner;
        idt.updated = uint64(block.timestamp);
        emit SignerRotated(_id(did), old, newSigner);
    }



    //owner can change the metadata
    function updateMetadata(string calldata did, string calldata metadata) external onlyOwner(did)
    {
        Identity storage idt = identities[_id(did)];
        idt.metadata = metadata;
        idt.updated = uint64(block.timestamp);
        emit MetadataUpdated(_id(did), metadata);
    }


    //hands control of the DID to a new account old owner loses access
    function transferOwnership(string calldata did, address newOwner) external onlyOwner(did)
    {
        if (newOwner == address(0)) revert ZeroAddress();
        Identity storage idt = identities[_id(did)];
        address old = idt.owner;
        idt.owner = newOwner;
        idt.updated = uint64(block.timestamp);
        emit OwnershipTransferred(_id(did), old, newOwner);
    }



    /// @notice Permanently deactivate a DID. It cannot be revived or re-registered.
    function revoke(string calldata did) external onlyOwner(did)
    {
        Identity storage idt = identities[_id(did)];
        idt.active = false;
        idt.updated = uint64(block.timestamp);
        emit DIDRevoked(_id(did));
    }




    //reads

    /// @notice Full record. owner == address(0) means the DID was never registered.
    function resolve(string calldata did) external view returns (Identity memory)
    {
        return identities[_id(did)];
    }




    /// @notice What the auth server calls: is `candidate` the active key for this DID?
    function isAuthorizedSigner(string calldata did, address candidate) external view returns (bool)
    {
        Identity storage idt = identities[_id(did)];
        return idt.active && idt.signer != address(0) && idt.signer == candidate;
    }


    //helper that hashes the DID string into the bytes32 key used by the mapping
    function _id(string calldata did) internal pure returns (bytes32)
    {
        return keccak256(bytes(did));
    }
}