export type ActiveTunnel = {
  interfaceName: string;
  address: string;
  owner: string;
  pid: number | null;
  bezOwned: boolean;
};

export function parseActiveTunnels(ifconfig: string, lsof: string, bezPatterns: string[] = ["xray", "sing-box", "bez-vpn", "native-xray"]): ActiveTunnel[] {
  const addresses = new Map<string, string>();
  let current = "";
  for (const line of ifconfig.split(/\r?\n/)) {
    const header = line.match(/^(utun\d+):/);
    if (header) { current = header[1]; continue; }
    const inet = line.match(/^\s+inet\s+(\d+(?:\.\d+){3})/);
    if (current && inet) addresses.set(current, inet[1]);
  }
  const owners = new Map<string, { owner: string; pid: number | null }>();
  for (const line of lsof.split(/\r?\n/)) {
    const fields = line.trim().split(/\s+/);
    if (fields.length < 2 || fields[0] === "COMMAND") continue;
    const pid = Number(fields[1]);
    const match = line.match(/\b(utun\d+)\b/);
    if (match) owners.set(match[1], { owner: fields[0], pid: Number.isFinite(pid) ? pid : null });
  }
  return [...addresses.entries()].map(([interfaceName, address]) => {
    const process = owners.get(interfaceName) ?? { owner: "unknown", pid: null };
    const bezOwned = bezPatterns.some((pattern) => process.owner.toLowerCase().includes(pattern));
    return { interfaceName, address, owner: process.owner, pid: process.pid, bezOwned };
  });
}
