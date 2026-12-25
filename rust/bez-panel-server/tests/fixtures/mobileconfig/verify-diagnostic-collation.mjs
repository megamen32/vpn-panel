import assert from "node:assert/strict";
const chars = [..."-0123456789abcdefghijklmnopqrstuvwxyz"];
const alphabet = ["", ...chars.flatMap(a=>[a, ...chars.map(b=>a+b)])];
for (const locale of ["en-US", "ru-RU"]) {
    const col = new Intl.Collator(locale);
    const sorted = [...alphabet].sort((a,b)=>a.localeCompare(b, locale));
    for (let i=1;i<sorted.length;i++) {
        assert.ok(col.compare(sorted[i-1],sorted[i]) < 0);
    }
    assert.deepEqual(sorted,[...alphabet].sort(), locale);
    console.log("qualified ASCII collation matches", col.resolvedOptions().locale, process.versions.icu, sorted.length);
}
