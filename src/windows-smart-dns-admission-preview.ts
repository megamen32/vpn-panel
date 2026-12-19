import { createHash } from "node:crypto";
import { nativeRuntimeManifest } from "./bez-native-runtime.js";
import { windowsSmartDnsPackage } from "./windows-smart-dns.js";

const sha256 = (contents: string | Buffer): string => createHash("sha256").update(contents).digest("hex");
export const MAX_PREVIEW_MANIFEST_BYTES = 16_384;
export const PREVIEW_FILENAME = "native-admission-preview.json";
const MANIFEST_FILENAME = "manifest.json";

const jsonFile = (value: unknown) => JSON.stringify(value, null, 2) + "\n";

export function windowsSmartDnsNativeAdmissionPreview(
  manifestBytes: Buffer,
  expectedNativeManifestSha256: string,
  expectedArch?: string,
): Readonly<Record<string, string>> {
  if (
    !/^[0-9a-f]{64}$/.test(expectedNativeManifestSha256) ||
    !manifestBytes.length || manifestBytes.length > MAX_PREVIEW_MANIFEST_BYTES ||
    sha256(manifestBytes) !== expectedNativeManifestSha256
  ) throw Error("exact native runtime manifest digest required");
  const release = nativeRuntimeManifest.parse(JSON.parse(manifestBytes.toString("utf8")));
  const arch = release.platform === "windows-x64" ? "amd64" : release.platform === "windows-arm64" ? "arm64" : null;
  if (!arch || (expectedArch !== undefined && expectedArch !== arch)) throw Error("Windows native manifest architecture mismatch");
  const bundle = windowsSmartDnsPackage(arch);
  const preview = {
    schema: "bez.windows.smartdns.admission-preview.v1",
    activation: "not-authorized",
    nativeRelease: {
      platform: release.platform,
      sourceCommit: release.sourceCommit,
      version: release.version,
      manifestSha256: expectedNativeManifestSha256,
    },
    runtimeId: bundle.manifest.runtimeId,
    assets: Object.fromEntries(Object.entries(bundle.assets).map(([name, text]) => [
      name, {sha256: sha256(text), bytes: Buffer.byteLength(text)},
    ])),
    vendorArchivePins: bundle.manifest.dependencies,
  };
  return {...bundle.assets, [MANIFEST_FILENAME]: jsonFile(bundle.manifest), [PREVIEW_FILENAME]: jsonFile(preview)};
}

/** This only verifies identical build bytes. It never authenticates a release or authorizes execution. */
export function verifyWindowsSmartDnsNativeAdmissionPreview(
  expected: Readonly<Record<string, string>>,
  observed: Readonly<Record<string, Buffer>>,
): boolean {
  const keys = Object.keys(expected);
  return Object.keys(observed).length === keys.length
    && keys.every(name => Object.hasOwn(observed, name) && observed[name].equals(Buffer.from(expected[name])));
}
