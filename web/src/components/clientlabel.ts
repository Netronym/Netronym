// Adapted from AdGuard Home `client_v2/src/components/QueryLog/helpers.ts` (`getClientDisplayName`, GPL-3.0).

interface ClientFields {
  client: string;
  client_name?: string | null;
  persistent?: boolean;
  dns_client_id?: string | null;
}

/** How a query log row names its client: a persistent client's name, else the ClientID, else the name learned at run time, else the address. */
export function clientLabel(r: ClientFields): string {
  if (r.persistent && r.client_name) return r.client_name;
  return r.dns_client_id || r.client_name || r.client;
}

/** The identifiers the label leaves out: the address, and the ClientID when a persistent name took the label. */
export function clientSecondary(r: ClientFields): string[] {
  const label = clientLabel(r);
  const out: string[] = [];
  if (label !== r.client) out.push(r.client);
  if (r.dns_client_id && r.dns_client_id !== label) out.push(`ClientID ${r.dns_client_id}`);
  return out;
}
