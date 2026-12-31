// The owned Windows Smart DNS adapter uses a fixed /30, not the LAN subnet.
// Windows reports its subnet, the assigned local host, and the broadcast host.
export function ownsSmartDnsTunSideRoute(prefix) {
  const localAddress = '172.31.255.249';
  const [a, b, c, host] = localAddress.split('.');
  const network = Number(host) & ~3;
  const subnet = `${a}.${b}.${c}`;
  return prefix === `${subnet}.${network}/30`
    || prefix === `${localAddress}/32`
    || prefix === `${subnet}.${network + 3}/32`;
}
