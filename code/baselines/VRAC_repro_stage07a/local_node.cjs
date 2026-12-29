'use strict';
const hre=require(process.argv[2]+'/blockchain/node_modules/hardhat');
hre.run('node',{hostname:'127.0.0.1',port:Number(process.argv[3])}).catch(e=>{console.error(e);process.exitCode=1;});
