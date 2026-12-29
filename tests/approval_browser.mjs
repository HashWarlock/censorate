import {readFileSync,readdirSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {createRequire} from 'node:module';
import assert from 'node:assert/strict';

const require=createRequire(import.meta.url);
let chromium;
try {({chromium}=require('playwright'))}
catch(error) {
  if(error.code!=='MODULE_NOT_FOUND')throw error;
  const lib='build/checks/lib',py=readdirSync(lib).find(s=>s.startsWith('python'));
  ({chromium}=require(resolve(lib,py,'site-packages/playwright/driver/package')));
}
const root=resolve(process.argv[2]);
const {results,totals}=JSON.parse(readFileSync(join(root,'validation.json')));
const browser=await chromium.launch({executablePath:process.env.CHROMIUM||'/usr/bin/chromium'});
try {
  const page=await browser.newPage({offline:true,viewport:{width:1360,height:880}});
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.on('request',r=>{if(/^https?:/.test(r.url()))errors.push(r.url())});
  page.setDefaultTimeout(5000);
  await page.setContent(readFileSync(join(root,'Approvals.html'),'utf8'));
  await page.waitForSelector('#ap[open]');
  assert.equal(await page.locator('#aCase option').count(),totals.cases);
  let links=0,checks=0;
  for(const [i,row] of results.entries()){
    await page.selectOption('#aCase',String(i));
    const stages=page.locator('#aSteps button');
    for(let j=0;j<await stages.count();j++){
      await stages.nth(j).click();
      if(row.name==='restored'&&j===1){
        assert.match(await page.innerText('#aRows'),/completed PR-01\/LAB-01/);
        await page.screenshot({path:'build/approval-preview.png'});
      }
      if(j===await stages.count()-1)assert((await page.innerText('#aInfo')).includes(row.finalRole),row.name);
      for(const width of [1360,900,710,390,320]){
        await page.setViewportSize({width,height:880});
        assert(await page.evaluate(()=>$('ap').scrollWidth<=$('ap').clientWidth &&
          document.documentElement.scrollWidth<=innerWidth),[width,row.name,j].join(' '));
        if(width===390 && row.name==='restored' && j===2)await page.screenshot({path:'build/approval-mobile.png'});
      }
      await page.setViewportSize({width:1360,height:880});
      checks+=await page.locator('#aRows .aRow').count();
      const frames=await page.locator('#ap [data-frame]').evaluateAll(bs=>bs.map(b=>Number(b.dataset.frame)));
      for(const id of frames){
        await page.locator('#ap [data-frame="'+id+'"]').evaluate(b=>b.click());
        const selected=await page.evaluate(()=>({id:current.id,source:capture.name,bytes:current.hex.length/2,size:current.size}));
        assert.equal(selected.id,id);assert.equal(selected.source,row.name+'.pcap');assert.equal(selected.bytes,selected.size);
        await page.locator('#apEntry').evaluate(b=>b.click());
        links++;
      }
    }
  }
  assert.deepEqual(errors,[]);
  assert.equal(checks,totals.checks);
  console.log('PASS',results.length,'approval scenarios,',links,'packet links, five widths, offline Chromium');
} finally {await browser.close()}
