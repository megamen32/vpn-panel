// The program was called Bez before 1.5.0, and Linux joined in 1.5.0.
const since150=version=>{const [major,minor]=version.split(".").map(Number);return major>1||major===1&&minor>=5;};
/** The file of a version for a system. */
export const packageName=(version,platform)=>(since150(version)||platform.startsWith("linux")?"BezVPN-":"Bez-")+version+"-"+platform+(platform.startsWith("linux")?".tar.gz":platform.startsWith("macos")?".pkg":".exe");
