// Is the ~2 s d1 just the first-ever Date use?  Warm Date first.
var fs = require('fs');
var vm = require('vm');
var src = fs.readFileSync('C:/opt/crypto/hunt/weakrng/bitcoinjs-0.1.3-min.js', 'utf8');

var warm = new Date().getTime();      // first Date use in the process
var warm2 = new Date().getTime();
console.log('warm ' + warm + ' ' + warm2);

var times = [];
var orig = Date.prototype.getTime;
Date.prototype.getTime = function () { var v = orig.call(this); times.push(v); return v; };

global.window = global;
global.navigator = { appName: 'Netscape', appVersion: '5.0 (Windows)' };

vm.runInThisContext('var page = 1;', { filename: 'inline.js' });
var a = Date.now();
vm.runInThisContext(src, { filename: 'bjs.js' });
var b = Date.now();
var k = new Bitcoin.ECKey();
var c = Date.now();
console.log('eval ' + (b - a) + ' key ' + (c - b));
console.log('gettimes ' + JSON.stringify(times));
if (times.length >= 2) console.log('d1 ' + (times[1] - times[0]));
console.log('priv ' + k.priv.toString(16));
