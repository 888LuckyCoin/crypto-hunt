// Realistic page order: tiny inline script, then bitcoinjs, then keygen.
// Reports the actual (T1 - T0) that a browser page would see.
var fs = require('fs');
var vm = require('vm');
var src = fs.readFileSync('C:/opt/crypto/hunt/weakrng/bitcoinjs-0.1.3-min.js', 'utf8');

var times = [];
var orig = Date.prototype.getTime;
Date.prototype.getTime = function () { var v = orig.call(this); times.push(v); return v; };

global.window = global;
global.navigator = { appName: 'Netscape', appVersion: '5.0 (Windows)' };

vm.runInThisContext('var page = 1;', { filename: 'inline.js' });
vm.runInThisContext(src, { filename: 'bjs.js' });
var k = new Bitcoin.ECKey();
console.log('gettimes ' + JSON.stringify(times));
if (times.length >= 2) console.log('d1 ' + (times[1] - times[0]));
console.log('priv ' + k.priv.toString(16));
