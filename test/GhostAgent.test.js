const {expect}=require("chai"); const {ethers}=require("hardhat");
describe("GhostAgent",function(){
 it("self-declare/self-sign cannot seize; oracle-verified escrow pays beneficiary only its amount",async function(){
  const [declarer,oracle,beneficiary,attacker]=await ethers.getSigners();
  const C=await ethers.getContractFactory("GhostAgent"); const c=await C.deploy(oracle.address);
  const h=ethers.keccak256(ethers.toUtf8Bytes("intent-1"));
  const expiry=(await ethers.provider.getBlock("latest")).timestamp+3600;
  await c.connect(declarer).declareIntent(h,beneficiary.address,ethers.parseEther("1"),expiry,{value:ethers.parseEther("1")});
  const digest=await c.intentDigest(h);
  const selfSig=await declarer.signMessage(ethers.getBytes(digest));
  await expect(c.verifyIntent(h,selfSig)).to.be.revertedWith("oracle signature required");
  await expect(c.connect(attacker).seizeAssets(h)).to.be.revertedWith("not verified");
  const oracleSig=await oracle.signMessage(ethers.getBytes(digest));
  await c.verifyIntent(h,oracleSig);
  const before=await ethers.provider.getBalance(beneficiary.address);
  await c.connect(attacker).seizeAssets(h);
  expect(await ethers.provider.getBalance(beneficiary.address)-before).to.equal(ethers.parseEther("1"));
  await expect(c.seizeAssets(h)).to.be.revertedWith("not verified");
 });
 it("rejects zero oracle and inexact escrow",async function(){
  const [declarer,oracle,beneficiary]=await ethers.getSigners();
  const C=await ethers.getContractFactory("GhostAgent");
  await expect(C.deploy(ethers.ZeroAddress)).to.be.revertedWith("oracle zero");
  const c=await C.deploy(oracle.address); const h=ethers.keccak256(ethers.toUtf8Bytes("x"));
  const expiry=(await ethers.provider.getBlock("latest")).timestamp+3600;
  await expect(c.declareIntent(h,beneficiary.address,100,expiry,{value:99})).to.be.revertedWith("exact escrow required");
 });
});
