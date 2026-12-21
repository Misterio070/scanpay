import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.mjs";
const invoke=(p,opts={})=>worker.fetch(new Request("https://edge.example"+p,opts));
test("only fixed public paths and no credentials, query or body reach the origin",async ()=>{
  let count=0;
  globalThis.fetch=async(url,opt)=>{
    count++;
    assert.equal(url,"https://scanpay-ob3w.onrender.com/api/v1/trust/check");
    assert.equal(opt.headers,undefined);
    assert.equal(opt.body,undefined);
    return new Response("terms",{status:402,headers:{"payment-required":"terms","set-cookie":"private"}});
  };
  for(const method of ["GET","HEAD"]){
    const r=await invoke("/api/v1/trust/check?source=sensitive",{method,headers:{cookie:"private"}});
    assert.equal(r.status,402);
    assert.equal(r.headers.get("payment-required"),"terms");
    assert.equal(r.headers.get("set-cookie"),null);
    assert.equal(await r.text(),method==="GET"?"terms":"");
  }
  assert.equal((await invoke("/api/v1/health",{method:"OPTIONS"})).status,204);
  for(const opts of [{method:"POST",body:"sensitive"},{headers:{"payment-signature":"old"}}]){
    const r=await invoke("/api/v1/trust/check",opts);
    assert.equal(r.status,409);
    assert.equal((await r.json()).authorize_payment,false);
  }
  assert.equal((await invoke("//example.org/")).headers.get("location"),"https://scanpay-ob3w.onrender.com/.well-known/x402");
  assert.equal(count,2);
});
test("failed origin never pretends to be healthy",async()=>{
  globalThis.fetch=async()=>{throw Error("offline")};
  const r=await invoke("/api/v1/health");
  assert.equal(r.status,503);
  assert.equal((await r.json()).authorize_payment,false);
});
