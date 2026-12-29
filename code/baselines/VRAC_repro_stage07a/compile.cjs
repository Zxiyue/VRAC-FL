'use strict';
const fs=require('fs'), path=require('path'), solc=require('solc'), crypto=require('crypto');
if(!solc.version().startsWith('0.8.20+')) throw Error('requires solc 0.8.20');
const source=fs.readFileSync('author/contracts/FLBL2.sol','utf8');
const prefix='https://github.com/OpenZeppelin/openzeppelin-contracts/blob/v5.0.2/contracts/';
function imports(name) {
  if(name.startsWith('https:/github.com/')) name=name.replace('https:/github.com/','https://github.com/');
  if(!name.startsWith(prefix)) return {error:'unexpected import '+name};
  const rel=name.slice(prefix.length);
  if(rel.includes('..')) return {error:'invalid source path'};
  return {contents:fs.readFileSync(path.join('node_modules/@openzeppelin/contracts',rel),'utf8')};
}
const output=JSON.parse(solc.compile(JSON.stringify({language:'Solidity',sources:{'FLBL2.sol':{content:source}},settings:{optimizer:{enabled:true,runs:200},outputSelection:{'*':{'*':['abi','evm.bytecode.object','evm.deployedBytecode.object']}}}}),{import:imports}));
for(const e of output.errors||[]) console.error(e.formattedMessage);
if((output.errors||[]).some(e=>e.severity==='error')) process.exit(1);
const c=output.contracts['FLBL2.sol'].FLBL2;
fs.writeFileSync('FLBL2.compiled.json',JSON.stringify({source_sha256:crypto.createHash('sha256').update(source).digest('hex'),compiler:solc.version(),oz:require('@openzeppelin/contracts/package.json').version,optimizer:{enabled:true,runs:200},abi:c.abi,bytecode:'0x'+c.evm.bytecode.object,deployedBytecode:'0x'+c.evm.deployedBytecode.object},null,2));
console.log('compiled author contract',solc.version());
