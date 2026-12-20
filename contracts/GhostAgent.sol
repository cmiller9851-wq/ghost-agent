// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
/// @title GhostAgent - oracle-verified, per-intent escrow. No whole-balance seizure.
contract GhostAgent {
    enum IntentStatus { Uninitialized, Declared, Verified, Seized, Refunded }
    struct Intent { address declarer; address beneficiary; uint256 amount; uint256 expiry; IntentStatus status; }
    address public immutable oracle;
    mapping(bytes32 => Intent) public intents;
    uint256 private _lock;
    event IntentDeclared(bytes32 indexed intentHash, address indexed declarer, address indexed beneficiary, uint256 amount, uint256 expiry);
    event IntentVerified(bytes32 indexed intentHash);
    event AssetsSeized(bytes32 indexed intentHash, address indexed beneficiary, uint256 amount);
    event IntentRefunded(bytes32 indexed intentHash, address indexed declarer, uint256 amount);
    modifier nonReentrant(){ require(_lock==0,"reentrant"); _lock=1; _; _lock=0; }
    constructor(address _oracle){ require(_oracle!=address(0),"oracle zero"); oracle=_oracle; }
    function declareIntent(bytes32 h, address beneficiary, uint256 amount, uint256 expiry) external payable {
        require(intents[h].status==IntentStatus.Uninitialized,"exists");
        require(beneficiary!=address(0),"beneficiary zero");
        require(amount>0 && msg.value==amount,"exact escrow required");
        require(expiry>block.timestamp,"expiry past");
        intents[h]=Intent(msg.sender,beneficiary,amount,expiry,IntentStatus.Declared);
        emit IntentDeclared(h,msg.sender,beneficiary,amount,expiry);
    }
    function intentDigest(bytes32 h) public view returns(bytes32){
        Intent storage i=intents[h];
        return keccak256(abi.encode(block.chainid,address(this),h,i.declarer,i.beneficiary,i.amount,i.expiry));
    }
    function verifyIntent(bytes32 h, bytes memory sig) external {
        Intent storage i=intents[h];
        require(i.status==IntentStatus.Declared,"not declared");
        require(block.timestamp<=i.expiry,"expired");
        require(sig.length==65,"bad sig length");
        bytes32 digest=keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32",intentDigest(h)));
        bytes32 r_; bytes32 s_; uint8 v_;
        assembly { r_:=mload(add(sig,32)) s_:=mload(add(sig,64)) v_:=byte(0,mload(add(sig,96))) }
        require(v_==27||v_==28,"bad v");
        require(uint256(s_)<=0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0,"bad s");
        address signer=ecrecover(digest,v_,r_,s_);
        require(signer!=address(0) && signer==oracle,"oracle signature required");
        i.status=IntentStatus.Verified; emit IntentVerified(h);
    }
    function seizeAssets(bytes32 h) external nonReentrant {
        Intent storage i=intents[h];
        require(i.status==IntentStatus.Verified,"not verified");
        require(block.timestamp<=i.expiry,"expired");
        i.status=IntentStatus.Seized;
        uint256 amount=i.amount; address to=i.beneficiary;
        (bool ok,)=to.call{value:amount}(""); require(ok,"transfer failed");
        emit AssetsSeized(h,to,amount);
    }
    function refundExpired(bytes32 h) external nonReentrant {
        Intent storage i=intents[h];
        require(i.status==IntentStatus.Declared||i.status==IntentStatus.Verified,"not refundable");
        require(block.timestamp>i.expiry,"not expired");
        i.status=IntentStatus.Refunded;
        uint256 amount=i.amount; address to=i.declarer;
        (bool ok,)=to.call{value:amount}(""); require(ok,"transfer failed");
        emit IntentRefunded(h,to,amount);
    }
    receive() external payable { revert("use declareIntent escrow"); }
}
