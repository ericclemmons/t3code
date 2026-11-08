// Usage: node repack.mjs <original app.asar> <extracted dir> <output app.asar>
// Repacks an extracted asar, keeping exactly the original archive's unpacked files outside it.
import * as asar from "@electron/asar";
import * as fs from "node:fs";
import * as path from "node:path";

const [original, extractedArg, output] = process.argv.slice(2);
if (!original || !extractedArg || !output) {
  console.error("usage: repack.mjs <original app.asar> <extracted dir> <output app.asar>");
  process.exit(64);
}
const extracted = path.resolve(extractedArg);

const unpackedFiles = (archive) => {
  const files = [];
  const walk = (node, prefix) => {
    for (const [name, entry] of Object.entries(node.files ?? {})) {
      const relative = prefix ? `${prefix}/${name}` : name;
      if (entry.files) walk(entry, relative);
      else if (entry.unpacked) files.push(relative);
    }
  };
  walk(asar.getRawHeader(archive).header, "");
  return files.sort();
};

const unpacked = unpackedFiles(original);
const filenames = [];
const metadata = {};
const collect = (dir) => {
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    const stat = fs.lstatSync(full);
    filenames.push(full);
    if (stat.isSymbolicLink()) metadata[full] = { type: "link", stat };
    else if (stat.isDirectory()) {
      metadata[full] = { type: "directory", stat };
      collect(full);
    } else metadata[full] = { type: "file", stat };
  }
};
collect(extracted);

// The packer only honors an `unpack` glob, so match the original unpacked files exactly.
const escapeGlob = (value) => value.replace(/[\\*?[\]{}()!+@,]/g, "\\$&");
const unpack = `{${unpacked.map((relative) => escapeGlob(path.join(extracted, relative))).join(",")}}`;
await asar.createPackageFromFiles(extracted, output, filenames, metadata, { unpack });

const repacked = unpackedFiles(output);
if (repacked.join("\n") !== unpacked.join("\n")) {
  console.error(`unpacked layout changed: ${unpacked.length} -> ${repacked.length} files`);
  process.exit(1);
}
console.log(`packed ${filenames.length} entries, ${unpacked.length} unpacked`);
