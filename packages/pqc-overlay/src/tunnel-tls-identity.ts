import net from "node:net";
import tls from "node:tls";

/** Keep certificate identity checking while sending SNI only for DNS names. */
export function tunnelTlsIdentity(name: string): Pick<tls.ConnectionOptions, "host" | "servername" | "checkServerIdentity"> {
  if (typeof name !== "string" || name.trim() === "") {
    throw new TypeError("TLS peer identity must be a non-empty host name or IP address");
  }
  const bracketed = name.startsWith("[") && name.endsWith("]");
  const identity = bracketed && net.isIP(name.slice(1, -1)) === 6 ? name.slice(1, -1) : name;
  return {
    host: identity,
    servername: net.isIP(identity) !== 0 ? "" : identity,
    checkServerIdentity: (_host, cert) => tls.checkServerIdentity(identity, cert),
  };
}
