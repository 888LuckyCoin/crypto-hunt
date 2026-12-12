// Dump the first 128 Math.random() draws exactly as jsbn rng.js uses them.
// Run:  node0116.exe pooltest.js
var t0 = Date.now();
var pool = [];
var pptr = 0;
while (pptr < 256) {
  var t = Math.floor(65536 * Math.random());
  pool[pptr++] = t >>> 8;
  pool[pptr++] = t & 255;
}
var t1 = Date.now();
console.log("V8 " + process.versions.v8);
console.log("T0 " + t0 + " T1 " + t1);
console.log("POOL " + pool.join(","));
