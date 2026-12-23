export interface PublicResolver {
  id: string;
  name: string;
  ip: string;
  doh: string;
  adFilter: boolean;
}

/** Public DNS resolvers resolve names to addresses. They do not perform web search. */
export const PUBLIC_RESOLVERS: PublicResolver[] = [
  { id: "cloudflare", name: "Cloudflare", ip: "1.1.1.1", doh: "https://cloudflare-dns.com/dns-query", adFilter: false },
  { id: "google", name: "Google Public DNS", ip: "8.8.8.8", doh: "https://dns.google/dns-query", adFilter: false },
  { id: "quad9", name: "Quad9", ip: "9.9.9.9", doh: "https://dns.quad9.net/dns-query", adFilter: true },
  { id: "opendns", name: "OpenDNS", ip: "208.67.222.222", doh: "https://doh.opendns.com/dns-query", adFilter: false },
  { id: "adguard", name: "AdGuard DNS", ip: "94.140.14.14", doh: "https://dns.adguard-dns.com/dns-query", adFilter: true },
  { id: "controld", name: "Control D", ip: "76.76.2.0", doh: "https://freedns.controld.com/p0", adFilter: true },
  { id: "nextdns", name: "NextDNS", ip: "45.90.28.0", doh: "https://dns.nextdns.io/dns-query", adFilter: true },
  { id: "mullvad", name: "Mullvad DNS", ip: "194.242.2.2", doh: "https://dns.mullvad.net/dns-query", adFilter: true },
  { id: "cleanbrowsing", name: "CleanBrowsing", ip: "185.228.168.9", doh: "https://doh.cleanbrowsing.org/doh/security-filter/", adFilter: true },
  { id: "comodo", name: "Comodo Secure DNS", ip: "8.26.56.26", doh: "https://dns.comodo.com/dns-query", adFilter: true },
  { id: "verisign", name: "Verisign", ip: "64.6.64.6", doh: "https://dns.verisign.com/dns-query", adFilter: false },
  { id: "dnswatch", name: "DNS.WATCH", ip: "84.200.69.80", doh: "https://resolver2.dns.watch/dns-query", adFilter: false },
  { id: "lumen", name: "Level3 / Lumen", ip: "4.2.2.1", doh: "", adFilter: false },
  { id: "alternate", name: "Alternate DNS", ip: "76.76.19.19", doh: "https://dns.alternate-dns.com/dns-query", adFilter: true },
  { id: "neustar", name: "Neustar / UltraDNS", ip: "156.154.70.1", doh: "https://dns.ultradns.com/dns-query", adFilter: false },
];

export type DnsMode = "race" | "consensus" | "ad-filter";
