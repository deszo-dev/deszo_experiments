/* Read only the four approved sources and their build map in the pinned app image. */
const fs = require("node:fs");
const crypto = require("node:crypto");
const path = require("node:path");
const pairs = JSON.parse(process.argv[2]);
const build = "packages/core/build";
const file = fs.readdirSync(build).find(n => /^main-[A-Z0-9]+\.js\.map$/.test(n));
const map = JSON.parse(fs.readFileSync(path.join(build, file)));
const sha256 = raw => crypto.createHash("sha256").update(raw).digest("hex");
const blob = raw => crypto.createHash("sha1").update("blob "+raw.length+"\0").update(raw).digest("hex");
const rows = {};
for (const [name, expected] of Object.entries(pairs)) {
    if (!/^packages\/core\/src\/[a-z0-9/-]+\.ts$/.test(name)) throw Error();
    const raw = fs.readFileSync(name);
    const i = map.sources.findIndex(s => path.normalize(path.join(build,s))===name);
    const mapped = i>=0 && map.sourcesContent[i]!==null ? Buffer.from(map.sourcesContent[i]) : null;
    rows[name] = {sha256:sha256(raw),git_blob:blob(raw),release:blob(raw)===expected,
        source_map:!!mapped && raw.equals(mapped)};
}
const program = fs.readFileSync(path.join(build,file.slice(0,-4)));
console.log(JSON.stringify({version:require("./packages/core/package.json").version,
    main_sha256:sha256(program),map_referenced:program.includes("sourceMappingURL="+file),rows}));
