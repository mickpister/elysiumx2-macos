export interface DnsAnswer {
  name: string;
  type: number;
  ttl: number;
  data: string;
}

export interface DnsMessage {
  id: number;
  rcode: number;
  answers: DnsAnswer[];
}

export function encodeQuery(name: string, id = 0x1234, qtype = 1): Buffer {
  const labels = name.replace(/\.$/, "").split(".").filter(Boolean);
  const qname = Buffer.concat([...labels.map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(qtype, 0);
  tail.writeUInt16BE(1, 2);
  return Buffer.concat([header, qname, tail]);
}

function readName(buf: Buffer, offset: number): { name: string; offset: number } {
  const labels: string[] = [];
  let jumped = false;
  let end = offset;
  let guard = 0;
  while (guard++ < 128) {
    if (offset >= buf.length) break;
    const len = buf[offset];
    if (len === 0) {
      if (!jumped) end = offset + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      const ptr = ((len & 0x3f) << 8) | buf[offset + 1];
      if (!jumped) end = offset + 2;
      offset = ptr;
      jumped = true;
      continue;
    }
    labels.push(buf.subarray(offset + 1, offset + 1 + len).toString("ascii"));
    offset += 1 + len;
    if (!jumped) end = offset;
  }
  return { name: labels.join("."), offset: end };
}

export function decodeMessage(buf: Buffer): DnsMessage {
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  let offset = 12;
  for (let i = 0; i < qd; i++) {
    offset = readName(buf, offset).offset + 4;
  }
  const answers: DnsAnswer[] = [];
  for (let i = 0; i < an; i++) {
    const nm = readName(buf, offset);
    offset = nm.offset;
    const type = buf.readUInt16BE(offset);
    const ttl = buf.readUInt32BE(offset + 4);
    const rdlen = buf.readUInt16BE(offset + 8);
    offset += 10;
    const rdata = buf.subarray(offset, offset + rdlen);
    offset += rdlen;
    let data = "";
    if (type === 1 && rdlen === 4) data = [...rdata].join(".");
    else if (type === 16) {
      const parts: string[] = [];
      let cursor = 0;
      while (cursor < rdata.length) {
        const len = rdata[cursor];
        parts.push(rdata.subarray(cursor + 1, cursor + 1 + len).toString("utf8"));
        cursor += 1 + len;
      }
      data = parts.join("");
    } else if (type === 28 && rdlen === 16) {
      const parts: string[] = [];
      for (let k = 0; k < 16; k += 2) parts.push(rdata.readUInt16BE(k).toString(16));
      data = parts.join(":");
    } else if (type === 5) data = readName(buf, offset - rdlen).name;
    else data = rdata.toString("hex");
    answers.push({ name: nm.name, type, ttl, data });
  }
  return { id, rcode: flags & 0xf, answers };
}

export function aRecords(msg: DnsMessage): string[] {
  return msg.answers.filter((a) => a.type === 1).map((a) => a.data);
}
