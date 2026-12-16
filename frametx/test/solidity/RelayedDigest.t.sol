// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

struct Call { address to; uint256 value; bytes data; }

contract Acc {
    bytes32 constant TYPEHASH = keccak256("RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)");
    function digest(Call[] calldata calls, uint256 nonce, uint256 deadline) external view returns (bytes32 ch, bytes32 ds, bytes32 d) {
        ch = keccak256(abi.encode(calls));
        ds = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("PQAccount"), keccak256("1"), block.chainid, address(this)));
        d = keccak256(abi.encodePacked(hex"1901", ds, keccak256(abi.encode(TYPEHASH, ch, nonce, deadline))));
    }
}

contract DigestTest {
    function check(uint256 chainId, Call[] memory calls, uint256 nonce, uint256 deadline, bytes32 eCh, bytes32 eDs, bytes32 eD) internal {
        Vm(address(uint160(uint256(keccak256("hevm cheat code"))))).chainId(chainId);
        Acc a = new Acc();
        Vm(address(uint160(uint256(keccak256("hevm cheat code"))))).etch(0x5555555555555555555555555555555555555555, address(a).code);
        (bytes32 ch, bytes32 ds, bytes32 d) = Acc(0x5555555555555555555555555555555555555555).digest(calls, nonce, deadline);
        require(ch == eCh, "callsHash");
        require(ds == eDs, "domainSeparator");
        require(d == eD, "digest");
    }
    function test_vectors() public {
        Call[] memory c = new Call[](2);
        c[0] = Call(0x3333333333333333333333333333333333333333, 1e15, "");
        c[1] = Call(0x4444444444444444444444444444444444444444, 0, hex"a9059cbb0000000000000000000000003333333333333333333333333333333333333333000000000000000000000000000000000000000000000000000000000000002a");
        check(9, c, 0, 1800000000, 0x6e0d2cec79248099e02a25328156a38d11c145021e458d44de0ec076ce0c9d10, 0x5fb32fa24ec67d50abe87379c77647459aa6b409628389876c37105704143bc6, 0x70cf0b22a7004a3dfc64dee4e34b3b4c09f437e2d3046c7a9088afe5d3d5da3c);
        Call[] memory c1 = new Call[](1);
        c1[0] = c[0];
        check(7092, c1, 5, 2**64, 0x36623f9117f1ef6ccbee0c94b051104896794b3db03a7f025541ad224671ef5e, 0x74cd9a0d3cab7b1e698eaf4fbabd3bcb56e69a5fb1f51293de59ab64c482b42b, 0x1baa00e1b4cd183e940699adc920756f48e05b20c47a6fc94cb0cdcd692bed8a);
        check(9, new Call[](0), 0, 0, 0x569e75fc77c1a856f6daaf9e69d8a9566ca34aa47f9133711ce065a571af0cfd, 0x5fb32fa24ec67d50abe87379c77647459aa6b409628389876c37105704143bc6, 0xdc80c266e91582535858d582abc1169cc8e8d47163e91a1bc199388333bacefa);
    }
}
interface Vm { function chainId(uint256) external; function etch(address, bytes calldata) external; }
