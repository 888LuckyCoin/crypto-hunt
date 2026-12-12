// How long does V8 3.20 take to eval a 50 KB script, and where does the
// bitcoinjs eval time actually go?  (Informs d1 = T1 - T0.)
var fs = require('fs');
var vm = require('vm');

var src = fs.readFileSync('C:/opt/crypto/hunt/weakrng/bitcoinjs-0.1.3-min.js', 'utf8');
console.log('len ' + src.length);

// 1) A 50 KB comment/padding script, to measure raw compile+exec overhead.
var pad = '/*' + new Array(50000).join('x') + '*/';
var t = Date.now();
vm.runInThisContext(pad, { filename: 'pad.js' });
console.log('pad ms ' + (Date.now() - t));

// 2) Split bitcoinjs at the ECKey definition and time the two halves.
var cut = src.indexOf('Bitcoin.ECKey=function()');
console.log('cut ' + cut);
var head = src.slice(0, cut);
var tail = src.slice(cut);

global.window = global;
global.navigator = { appName: 'Netscape', appVersion: '5.0 (Windows)' };

var t0 = Date.now();
vm.runInThisContext(head, { filename: 'head.js' });
var t1 = Date.now();
vm.runInThisContext(tail, { filename: 'tail.js' });
var t2 = Date.now();
console.log('head ms ' + (t1 - t0) + ' tail ms ' + (t2 - t1));

var t3 = Date.now();
var k = new Bitcoin.ECKey();
var t4 = Date.now();
console.log('key ms ' + (t4 - t3));
console.log('PRIV ' + k.priv.toString(16));
