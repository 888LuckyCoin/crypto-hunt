// Why did jsbn_test see T1-T0 ~1.5 s?  Compare patched vs unpatched Date.
var fs = require('fs');
var vm = require('vm');
var src = fs.readFileSync('C:/opt/crypto/hunt/weakrng/bitcoinjs-0.1.3-min.js', 'utf8');

function run(patch, label) {
  var times = [];
  var orig = Date.prototype.getTime;
  if (patch) {
    Date.prototype.getTime = function () { var v = orig.call(this); times.push(v); return v; };
  }
  var t0 = Date.now();
  vm.runInThisContext(src, { filename: 'bjs.js' });
  var t1 = Date.now();
  var k = new Bitcoin.ECKey();
  var t2 = Date.now();
  if (patch) Date.prototype.getTime = orig;
  console.log(label + ' eval ' + (t1 - t0) + ' key ' + (t2 - t1) +
              ' gettimes ' + JSON.stringify(times) + ' priv ' + k.priv.toString(16).slice(0, 12));
}

global.window = global;
global.navigator = { appName: 'Netscape', appVersion: '5.0 (Windows)' };
run(false, 'plain ');
run(true, 'patched');
