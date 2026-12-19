import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { windowsSmartDnsPackage } from "../src/windows-smart-dns.js";
import {
  MAX_PREVIEW_MANIFEST_BYTES, windowsSmartDnsNativeAdmissionPreview, verifyWindowsSmartDnsNativeAdmissionPreview,
} from "../src/windows-smart-dns-admission-preview.js";

function boundedFile(path: string, maximumBytes: number): Buffer {
  const info = lstatSync(path);
  if (!info.isFile() || info.size <= 0 || info.size > maximumBytes) throw Error("not a bounded regular build file");
  const file = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK || 0) | (constants.O_NOFOLLOW || 0));
  try {
    const opened = fstatSync(file);
    if (!opened.isFile() || opened.dev !== info.dev || opened.ino !== info.ino || opened.size !== info.size) {
      throw Error("build file changed while opening");
    }
    const buffer = Buffer.alloc(maximumBytes + 1);
    let used = 0;
    while (used < buffer.length) {
      const read = readSync(file,buffer,used,buffer.length-used,null);
      if (!read) break;
      used += read;
    }
    if (used !== info.size || used > maximumBytes) throw Error("build file changed while reading");
    return buffer.subarray(0,used);
  } finally { closeSync(file); }
}

function readExpectedRelease(path: string, digest: string, arch?: string) {
  return windowsSmartDnsNativeAdmissionPreview(boundedFile(path, MAX_PREVIEW_MANIFEST_BYTES), digest, arch);
}

function stage(directory: string, files: Readonly<Record<string,string>>) {
  // Claim a fresh build directory. Never replace or clean previous output.
  mkdirSync(directory);
  for (const [name, contents] of Object.entries(files)) {
    writeFileSync(join(directory, name), contents, { flag: "wx" });
  }
}

function verify(directory: string, expected: Readonly<Record<string,string>>) {
  if (!lstatSync(directory).isDirectory()) throw Error("invalid build directory");
  const names = readdirSync(directory);
  if (names.length !== Object.keys(expected).length || names.some(name => !Object.hasOwn(expected,name))) {
    throw Error("unexpected Smart DNS build inventory");
  }
  const observed = Object.fromEntries(names.map(name => [
    name, boundedFile(join(directory,name),Buffer.byteLength(expected[name])),
  ]));
  if (!verifyWindowsSmartDnsNativeAdmissionPreview(expected,observed)) {
    throw Error("Smart DNS build does not match expected admission preview");
  }
}

const [mode, directory, ...extra] = process.argv.slice(2);
if (mode === "--verify-native-release" && directory && extra.length === 2) {
  verify(directory, readExpectedRelease(extra[0],extra[1]));
} else if (mode && mode !== "--verify-native-release" && directory && extra.length === 3 && extra[0] === "--preview-native-release") {
  stage(directory, readExpectedRelease(extra[1],extra[2],mode));
} else if (mode && mode !== "--verify-native-release" && directory && !extra.length) {
  const bundle = windowsSmartDnsPackage(mode);
  stage(directory,{...bundle.assets,"manifest.json":JSON.stringify(bundle.manifest,null,2)+"\n"});
} else {
  throw Error("usage: stage-windows-smart-dns <amd64|arm64> <new-output-directory> [--preview-native-release MANIFEST SHA256] or --verify-native-release DIRECTORY MANIFEST SHA256");
}
