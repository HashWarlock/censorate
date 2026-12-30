// Replay an isolated managed-lab run in a new offline tab per report.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {resolve,join} from 'node:path';
import {readFileSync,readdirSync} from 'node:fs';
import {createHash} from 'node:crypto';

const root=resolve(process.argv[2]),read=name=>readFileSync(join(root,name));
const results=JSON.parse(read('validation.json'));
assert.equal(results.schema,'censorate.managed-lab.v1');
assert.deepEqual(results.results.map(r=>[r.name,r.checks.length]),[['restored',4],['unrepaired',3],['replayed',1]]);
const require=createRequire(import.meta.url);
let chromium;
try{({chromium}=require('playwright'))}
catch(error){
  if(error.code!=='MODULE_NOT_FOUND')throw error;
  const lib='build/checks/lib',py=readdirSync(lib).find(s=>s.startsWith('python'));
  ({chromium}=require(resolve(lib,py,'site-packages/playwright/driver/package')));
}
const browser=await chromium.launch({executablePath:process.env.CHROMIUM||'/usr/bin/chromium'});
try{
  const body=readFileSync('Censorate.html'),registry=readFileSync('sample/printer.nac.json');
  for(const {name,checks} of results.results)for(const {stage,frame,reportSha256,engine,rule,reason} of checks){
    assert(['initial','contained','recheck','restored'].includes(stage));
    const page=await browser.newPage({offline:true,viewport:{width:1440,height:960}});
    const errors=[],url='https://censorate.test/';
    page.on('pageerror',e=>errors.push(e.message));
    page.on('dialog',d=>d.accept());
    await page.route(url,r=>r.fulfill({contentType:'text/html',body}));
    await page.goto(url);
    const load=async(target,name,buffer)=>{
      await page.setInputFiles(target,{name,mimeType:'application/octet-stream',buffer});
      await page.waitForFunction(()=>!nacState.busy);
    };
    const file=ext=>read(join(name,stage+'.'+ext));
    const signed=file('signed');
    assert.equal(createHash('sha256').update(signed).digest('hex'),reportSha256);
    await load('#file',stage+'.pcap',file('pcap'));
    await page.waitForFunction(filename=>capture?.name===filename,stage+'.pcap');
    await page.click('#devices');
    await page.waitForFunction(()=>!nacState.busy);
    await load('#nacImportFile','printer.nac.json',registry);
    await load('#endpointTrustFile','trust.json',read(join(name,'trust.json')));
    await load('#endpointFile',stage+'.signed',signed);
    const detail=await page.innerText('#nacDetail');
    assert.match(detail,/Signature verified/,await page.innerText('#nacNotice'));
    assert(detail.includes(engine) && detail.includes(rule),detail);
    assert.match(detail,reason==='review_quarantine'?/Review quarantine/:/Reported benign/);
    if(process.env.MANAGED_SCREENSHOTS)await page.screenshot({path:join(process.env.MANAGED_SCREENSHOTS,name+'-'+stage+'.png')});
    await page.click('[data-syn="'+frame+'"]');
    assert.equal(await page.evaluate(()=>current.id),frame);
    assert.deepEqual(errors,[]);
    console.log('PASS',name,stage,engine,reason,'#'+frame);
    await page.close();
  }
}finally{await browser.close()}
