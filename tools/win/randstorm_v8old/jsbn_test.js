// End-to-end check: real V8 3.20 Math.random + real bitcoinjs 0.1.3.
// Run with node0116.exe (V8 3.20).
var fs = require('fs');
var vm = require('vm');

var times = [];
var origGT = Date.prototype.getTime;
Date.prototype.getTime = function () {
  var v = origGT.call(this);
  times.push(v);
  return v;
};

global.window = global;
global.navigator = { appName: 'Netscape', appVersion: '5.0 (Windows)' };

var src = fs.readFileSync('C:/opt/crypto/hunt/weakrng/bitcoinjs-0.1.3-min.js', 'utf8');
var t0 = Date.now();
vm.runInThisContext(src, { filename: 'bitcoinjs.js' });
var tLoad = Date.now();
var k = new Bitcoin.ECKey();
var tKey = Date.now();

console.log('V8 ' + process.versions.v8);
console.log('LOADT ' + t0 + ' ' + tLoad + ' KEYT ' + tKey);
console.log('GETTIMES ' + JSON.stringify(times));
console.log('PRIV ' + k.priv.toString(16));
console.log('ADDR ' + k.getBitcoinAddress().toString());
console.log('COMP ' + k.compressed);
