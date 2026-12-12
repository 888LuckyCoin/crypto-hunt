// Is the ~1.7 s a one-time V8 warm-up absorbed by the first script?
var fs = require('fs');
var vm = require('vm');
var src = fs.readFileSync('C:/opt/crypto/hunt/weakrng/bitcoinjs-0.1.3-min.js', 'utf8');

global.window = global;
global.navigator = { appName: 'Netscape', appVersion: '5.0 (Windows)' };

var a = Date.now();
vm.runInThisContext('var warm = 1;', { filename: 'warm.js' });
var b = Date.now();
console.log('warmup ms ' + (b - a));

var c = Date.now();
vm.runInThisContext(src, { filename: 'bjs.js' });
var d = Date.now();
var k = new Bitcoin.ECKey();
var e = Date.now();
console.log('eval ms ' + (d - c) + ' key ms ' + (e - d) + ' priv ' + k.priv.toString(16).slice(0, 12));
