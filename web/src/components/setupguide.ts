/** The host and port of a listener address (`192.0.2.1:53`, `[::1]:53`). */
function splitListener(addr: string): { host: string; port: number } {
  const i = addr.lastIndexOf(":");
  return { host: addr.slice(0, i).replace(/^\[|\]$/g, ""), port: Number(addr.slice(i + 1)) };
}

const isLoopback = (host: string) => host.startsWith("127.") || host === "::1" || host.toLowerCase().startsWith("::ffff:127.");

/** True when the server listens for plain DNS, but no listener is one a router or device can use: each is loopback or not on port 53. */
export function noUsableListener(dns: string[]): boolean {
  return dns.length > 0 && dns.every((a) => {
    const { host, port } = splitListener(a);
    return isLoopback(host) || port !== 53;
  });
}
