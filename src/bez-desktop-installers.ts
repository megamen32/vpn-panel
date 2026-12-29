import { BEZ_CLIENT_VERSION } from "./bez-version.js";
import { createHash } from "node:crypto";
import { statSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
export const desktopPlatforms = ["macos-arm64", "macos-x64", "windows-x64", "windows-arm64", "linux-x64", "linux-arm64"] as const;
export type DesktopPlatform = typeof desktopPlatforms[number];
/** The file of a version for a system. The program was called Bez before 1.5.0. */
export function installerFilename(version: string, platform: DesktopPlatform): string {
  const [major, minor] = version.split(".").map(Number) as [number, number];
  const linux = platform.startsWith("linux"), named = linux || major > 1 || (major === 1 && minor >= 5);
  return (named ? "BezVPN-" : "Bez-") + version + "-" + platform + (linux ? ".tar.gz" : platform.startsWith("macos") ? ".pkg" : ".exe");
}
export const desktopInstallerFilename = (platform: DesktopPlatform) => installerFilename(BEZ_CLIENT_VERSION, platform);

export function desktopInstallerPath(platform: DesktopPlatform): string {
  const root = process.env.BEZ_DESKTOP_INSTALLERS_DIR;
  return resolve(root || join(process.cwd(), "desktop-installers"), BEZ_CLIENT_VERSION, desktopInstallerFilename(platform));
}
const verifiedArtifacts=new Map<string,string>();
export function desktopInstallerAvailable(platform: DesktopPlatform): boolean {
  try {
    const file=desktopInstallerPath(platform),metadata=file+".json";
    const info=statSync(file),receiptInfo=statSync(metadata);
    if(!info.isFile()||!receiptInfo.isFile()||receiptInfo.size>8192)return false;
    const fingerprint=[info.size,info.mtimeMs,info.ctimeMs,receiptInfo.size,receiptInfo.mtimeMs,receiptInfo.ctimeMs].join(":");
    if(verifiedArtifacts.get(file)===fingerprint)return true;
    const receipt=JSON.parse(readFileSync(metadata,"utf8"));
    if(receipt.schema!=="bez.desktop.installer.v1"||receipt.platform!==platform||receipt.version!==BEZ_CLIENT_VERSION||
      receipt.file!==desktopInstallerFilename(platform)||receipt.size!==info.size||!/^[0-9a-f]{40}$/.test(receipt.sourceCommit||"")||
      createHash("sha256").update(readFileSync(file)).digest("hex")!==receipt.sha256)return false;
    if(verifiedArtifacts.size>=16)verifiedArtifacts.clear();
    verifiedArtifacts.set(file,fingerprint);return true;
  } catch { return false; }
}
