// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {IdentityRegistry} from "../src/IdentityRegistry.sol";

contract IdentityRegistryTest is Test {
    IdentityRegistry registry;

    string constant DID = "did:example:alice";
    string constant META = "ipfs://QmExampleHash";

    address alice = makeAddr("alice");   // owner of DID
    address bob = makeAddr("bob");       // attacker / other user
    address signer;                      // alice's authentication key
    uint256 signerKey;

    // Redeclared so vm.expectEmit can match them.
    event DIDRegistered(bytes32 indexed id, string did, address indexed owner, address signer);
    event SignerRotated(bytes32 indexed id, address oldSigner, address newSigner);

    function setUp() public {
        registry = new IdentityRegistry();
        (signer, signerKey) = makeAddrAndKey("aliceSigner");
    }

    function _registerAlice() internal {
        vm.prank(alice);
        registry.register(DID, signer, META);
    }

    //register

    function test_RegisterStoresIdentity() public {
        _registerAlice();
        IdentityRegistry.Identity memory idt = registry.resolve(DID);
        assertEq(idt.owner, alice);
        assertEq(idt.signer, signer);
        assertEq(idt.metadata, META);
        assertTrue(idt.active);
        assertEq(idt.created, block.timestamp);
    }

    function test_RegisterEmitsEvent() public {
        vm.expectEmit(true, true, false, true);
        emit DIDRegistered(keccak256(bytes(DID)), DID, alice, signer);
        _registerAlice();
    }

    function test_RevertWhen_DuplicateRegistration() public {
        _registerAlice();
        vm.prank(bob);
        vm.expectRevert(IdentityRegistry.AlreadyRegistered.selector);
        registry.register(DID, bob, "");
    }

    function test_RevertWhen_EmptyDID() public {
        vm.expectRevert(IdentityRegistry.EmptyDID.selector);
        registry.register("", signer, META);
    }

    function test_RevertWhen_ZeroSigner() public {
        vm.expectRevert(IdentityRegistry.ZeroAddress.selector);
        registry.register(DID, address(0), META);
    }

    function test_ResolveUnregisteredReturnsEmpty() public view {
        IdentityRegistry.Identity memory idt = registry.resolve("did:example:nobody");
        assertEq(idt.owner, address(0));
        assertFalse(idt.active);
    }

    //owner actions

    function test_OwnerCanRotateSigner() public {
        _registerAlice();
        address newSigner = makeAddr("newSigner");

        vm.expectEmit(true, false, false, true);
        emit SignerRotated(keccak256(bytes(DID)), signer, newSigner);
        vm.prank(alice);
        registry.rotateSigner(DID, newSigner);

        assertEq(registry.resolve(DID).signer, newSigner);
        assertFalse(registry.isAuthorizedSigner(DID, signer)); // old key no longer works
        assertTrue(registry.isAuthorizedSigner(DID, newSigner));
    }

    function test_OwnerCanUpdateMetadata() public {
        _registerAlice();
        vm.prank(alice);
        registry.updateMetadata(DID, "ipfs://QmNew");
        assertEq(registry.resolve(DID).metadata, "ipfs://QmNew");
    }

    function test_TransferOwnership() public {
        _registerAlice();
        vm.prank(alice);
        registry.transferOwnership(DID, bob);

        // old owner locked out
        vm.prank(alice);
        vm.expectRevert(IdentityRegistry.NotOwner.selector);
        registry.rotateSigner(DID, alice);

        // new owner in control
        vm.prank(bob);
        registry.rotateSigner(DID, bob);
        assertEq(registry.resolve(DID).signer, bob);
    }

    function test_RevokeDisablesDID() public {
        _registerAlice();
        vm.prank(alice);
        registry.revoke(DID);

        assertFalse(registry.resolve(DID).active);
        assertFalse(registry.isAuthorizedSigner(DID, signer));

        vm.prank(alice);
        vm.expectRevert(IdentityRegistry.DIDIsRevoked.selector);
        registry.rotateSigner(DID, alice);

        // cannot be re-registered by anyone
        vm.prank(bob);
        vm.expectRevert(IdentityRegistry.AlreadyRegistered.selector);
        registry.register(DID, bob, "");
    }

    function test_RevertWhen_ActingOnUnregisteredDID() public {
        vm.expectRevert(IdentityRegistry.NotRegistered.selector);
        registry.rotateSigner("did:example:nobody", signer);
    }

    //access control (security)

    function test_RevertWhen_NonOwnerRotates() public {
        _registerAlice();
        vm.prank(bob);
        vm.expectRevert(IdentityRegistry.NotOwner.selector);
        registry.rotateSigner(DID, bob);
    }

    function test_RevertWhen_NonOwnerUpdatesMetadata() public {
        _registerAlice();
        vm.prank(bob);
        vm.expectRevert(IdentityRegistry.NotOwner.selector);
        registry.updateMetadata(DID, "evil");
    }

    function test_RevertWhen_NonOwnerTransfers() public {
        _registerAlice();
        vm.prank(bob);
        vm.expectRevert(IdentityRegistry.NotOwner.selector);
        registry.transferOwnership(DID, bob);
    }

    function test_RevertWhen_NonOwnerRevokes() public {
        _registerAlice();
        vm.prank(bob);
        vm.expectRevert(IdentityRegistry.NotOwner.selector);
        registry.revoke(DID);
    }

    function test_SignerKeyCannotManageDID() public {
        // A stolen signing key alone must not let an attacker take over the DID.
        _registerAlice();
        vm.prank(signer);
        vm.expectRevert(IdentityRegistry.NotOwner.selector);
        registry.rotateSigner(DID, signer);
    }

    /// Fuzz: forge tries hundreds of random attacker addresses.
    function testFuzz_NonOwnerCannotRotate(address attacker, address newSigner) public {
        vm.assume(attacker != alice);
        vm.assume(newSigner != address(0));
        _registerAlice();
        vm.prank(attacker);
        vm.expectRevert(IdentityRegistry.NotOwner.selector);
        registry.rotateSigner(DID, newSigner);
    }

    //signature <-> registry link

    function test_SignatureRecoversToRegisteredSigner() public {
        _registerAlice();

        // Same EIP-191 format ethers' signMessage uses for a 32-byte message.
        bytes32 challenge = keccak256("nonce-123|example.com");
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", challenge));

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);
        address recovered = ecrecover(digest, v, r, s);
        assertTrue(registry.isAuthorizedSigner(DID, recovered));

        // Signature from a different key is rejected
        (, uint256 otherKey) = makeAddrAndKey("mallory");
        (v, r, s) = vm.sign(otherKey, digest);
        assertFalse(registry.isAuthorizedSigner(DID, ecrecover(digest, v, r, s)));

        // Tampered challenge recovers a different address -> rejected
        bytes32 tampered = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", keccak256("nonce-124|example.com")));
        (v, r, s) = vm.sign(signerKey, digest);
        assertFalse(registry.isAuthorizedSigner(DID, ecrecover(tampered, v, r, s)));
    }
}
