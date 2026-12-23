interface TrieNode {
  children: Map<string, TrieNode>;
  terminal: boolean;
}

export class DomainSuffixTrie {
  private root: TrieNode = { children: new Map(), terminal: false };

  add(domain: string): void {
    const labels = domain.toLowerCase().replace(/^\.+/, "").split(".").filter(Boolean).reverse();
    let node = this.root;
    for (const label of labels) {
      if (!node.children.has(label)) node.children.set(label, { children: new Map(), terminal: false });
      node = node.children.get(label)!;
    }
    node.terminal = true;
  }

  matches(hostname: string): boolean {
    const labels = hostname.toLowerCase().replace(/\.$/, "").split(".").filter(Boolean).reverse();
    let node = this.root;
    for (const label of labels) {
      const next = node.children.get(label);
      if (!next) return node.terminal;
      node = next;
      if (node.terminal) return true;
    }
    return node.terminal;
  }
}
