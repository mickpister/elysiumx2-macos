#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

const HEAP_LEN: usize = 262144;
static mut HEAP: [u8; HEAP_LEN] = [0; HEAP_LEN];
static mut OFFSET: usize = 16;

#[no_mangle]
pub extern "C" fn vault_alloc(len: usize) -> *mut u8 {
    unsafe {
        let need = (len + 7) & !7;
        if OFFSET + need > HEAP_LEN {
            OFFSET = 16;
        }
        let ptr = HEAP.as_mut_ptr().add(OFFSET);
        OFFSET += need;
        ptr
    }
}

#[no_mangle]
pub extern "C" fn vault_derive(
    pass_ptr: *const u8,
    pass_len: usize,
    url_ptr: *const u8,
    url_len: usize,
    out_ptr: *mut u8,
) -> i32 {
    if pass_len > 4096 || url_len > 4096 {
        return 1;
    }
    let password = unsafe { core::slice::from_raw_parts(pass_ptr, pass_len) };
    let url = unsafe { core::slice::from_raw_parts(url_ptr, url_len) };
    let mut origin = [0u8; 512];
    let origin_len = match normalize_origin(url, &mut origin) {
        Some(len) => len,
        None => return 2,
    };
    let mut salt = [0u8; 64];
    site_salt(&origin[..origin_len], &mut salt);

    let mut salted = [0u8; 4096 + 64 + 512 + 2];
    let mut n = 0usize;
    salted[n..n + pass_len].copy_from_slice(password);
    n += pass_len;
    salted[n] = 0x1e;
    n += 1;
    salted[n..n + 64].copy_from_slice(&salt);
    n += 64;
    salted[n] = 0x1e;
    n += 1;
    salted[n..n + origin_len].copy_from_slice(&origin[..origin_len]);
    n += origin_len;

    let mut digest = sha512(&salted[..n]);
    let mut round = 2;
    while round <= 50 {
        digest = sha512(&digest);
        round += 1;
    }
    let md6 = md6_128(&digest);
    let hex = b"0123456789abcdef";
    unsafe {
        let out = core::slice::from_raw_parts_mut(out_ptr, 32);
        for i in 0..16 {
            out[i * 2] = hex[(md6[i] >> 4) as usize];
            out[i * 2 + 1] = hex[(md6[i] & 0x0f) as usize];
        }
    }
    0
}

fn pepper() -> [u8; 32] {
    const A: [u8; 32] = [
        0x9c, 0x14, 0x7a, 0xe1, 0x03, 0xb8, 0x55, 0x2d, 0x6f, 0xc0, 0x91, 0x48, 0xda, 0x27, 0xbe, 0x73,
        0x0e, 0xf4, 0x39, 0x86, 0x5b, 0xa2, 0x1d, 0xc7, 0x68, 0x30, 0xef, 0x94, 0x4a, 0xd1, 0x07, 0xbc,
    ];
    const B: [u8; 32] = [
        0x51, 0xaa, 0x0c, 0x37, 0xe8, 0x6d, 0x92, 0xf0, 0x1b, 0x74, 0xc5, 0x29, 0x83, 0xde, 0x46, 0x0f,
        0xb3, 0x58, 0xe2, 0x1a, 0x97, 0x40, 0xcd, 0x65, 0x2e, 0xf9, 0x14, 0x8b, 0x70, 0x36, 0xa9, 0x5d,
    ];
    const C: [u8; 32] = [
        0x2f, 0x63, 0xd8, 0x04, 0xbb, 0x19, 0x7e, 0xc4, 0x80, 0x3a, 0x56, 0xed, 0x11, 0x98, 0x4c, 0xa7,
        0x75, 0x0b, 0xe6, 0x32, 0xc9, 0x5f, 0x18, 0x84, 0xd0, 0x47, 0x9a, 0x21, 0x6c, 0xf5, 0x0d, 0xb2,
    ];
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = A[i] ^ B[i] ^ C[i];
        i += 1;
    }
    out
}

fn site_salt(origin: &[u8], out: &mut [u8; 64]) {
    let secret = pepper();
    let mut material = [0u8; 32 + 512 + 32 + 1];
    material[..32].copy_from_slice(&secret);
    material[32..32 + origin.len()].copy_from_slice(origin);
    let mut i = 0;
    while i < 32 {
        material[32 + origin.len() + i] = secret[31 - i];
        i += 1;
    }
    material[32 + origin.len() + 32] = (origin.len() & 0xff) as u8;
    let digest = sha512(&material[..32 + origin.len() + 32 + 1]);
    out.copy_from_slice(&digest);
}

fn normalize_origin(input: &[u8], out: &mut [u8; 512]) -> Option<usize> {
    let mut start = 0;
    let mut end = input.len();
    while start < end && is_space(input[start]) {
        start += 1;
    }
    while end > start && is_space(input[end - 1]) {
        end -= 1;
    }
    if start == end {
        return None;
    }
    let raw = &input[start..end];
    let mut buf = [0u8; 520];
    let mut raw_len = raw.len();
    let has_scheme = has_scheme_sep(raw);
    if !has_scheme {
        buf[..8].copy_from_slice(b"https://");
        if raw_len + 8 > buf.len() {
            return None;
        }
        buf[8..8 + raw_len].copy_from_slice(raw);
        raw_len += 8;
    } else {
        if raw_len > buf.len() {
            return None;
        }
        buf[..raw_len].copy_from_slice(raw);
    }
    let scheme_n = scheme_len(&buf[..raw_len])?;
    let mut scheme = [0u8; 16];
    if scheme_n > scheme.len() {
        return None;
    }
    let mut i = 0;
    while i < scheme_n {
        scheme[i] = ascii_lower(buf[i]);
        i += 1;
    }
    let https = scheme_n == 5 && &scheme[..5] == b"https";
    let http = scheme_n == 4 && &scheme[..4] == b"http";
    if !https && !http {
        return None;
    }
    let mut pos = scheme_n + 1;
    if pos + 1 >= raw_len || buf[scheme_n] != b':' || buf[pos] != b'/' || buf[pos + 1] != b'/' {
        return None;
    }
    pos += 2;
    let mut host_start = pos;
    while pos < raw_len && buf[pos] != b'/' && buf[pos] != b'?' && buf[pos] != b'#' {
        if buf[pos] == b'@' {
            host_start = pos + 1;
        }
        pos += 1;
    }
    if host_start >= pos {
        return None;
    }
    let authority = &buf[host_start..pos];
    let mut host = [0u8; 256];
    let mut host_len = 0usize;
    let mut port = [0u8; 8];
    let mut port_len = 0usize;
    if authority[0] == b'[' {
        let mut j = 1;
        while j < authority.len() && authority[j] != b']' {
            if host_len >= host.len() {
                return None;
            }
            host[host_len] = ascii_lower(authority[j]);
            host_len += 1;
            j += 1;
        }
        if j >= authority.len() || authority[j] != b']' {
            return None;
        }
        if j + 1 < authority.len() {
            if authority[j + 1] != b':' {
                return None;
            }
            let p = &authority[j + 2..];
            if p.is_empty() || p.len() > port.len() {
                return None;
            }
            port[..p.len()].copy_from_slice(p);
            port_len = p.len();
        }
    } else {
        let mut colon = None;
        let mut j = 0;
        while j < authority.len() {
            if authority[j] == b':' {
                colon = Some(j);
            }
            j += 1;
        }
        let host_part = if let Some(c) = colon { &authority[..c] } else { authority };
        if let Some(c) = colon {
            let p = &authority[c + 1..];
            if p.is_empty() || p.len() > port.len() {
                return None;
            }
            port[..p.len()].copy_from_slice(p);
            port_len = p.len();
        }
        if host_part.is_empty() || host_part.len() > host.len() {
            return None;
        }
        j = 0;
        while j < host_part.len() {
            host[host_len] = ascii_lower(host_part[j]);
            host_len += 1;
            j += 1;
        }
    }
    if host_len > 0 && host[host_len - 1] == b'.' {
        host_len -= 1;
    }
    if host_len == 0 {
        return None;
    }
    let default_port = (https && (port_len == 0 || eq(&port[..port_len], b"443")))
        || (http && (port_len == 0 || eq(&port[..port_len], b"80")));
    let mut n = 0usize;
    let scheme_bytes = if https { b"https://" as &[u8] } else { b"http://" as &[u8] };
    out[n..n + scheme_bytes.len()].copy_from_slice(scheme_bytes);
    n += scheme_bytes.len();
    let ipv6 = host[..host_len].contains(&b':');
    if ipv6 {
        out[n] = b'[';
        n += 1;
    }
    out[n..n + host_len].copy_from_slice(&host[..host_len]);
    n += host_len;
    if ipv6 {
        out[n] = b']';
        n += 1;
    }
    if !default_port {
        out[n] = b':';
        n += 1;
        out[n..n + port_len].copy_from_slice(&port[..port_len]);
        n += port_len;
    }
    Some(n)
}

fn has_scheme_sep(raw: &[u8]) -> bool {
    match scheme_len(raw) {
        Some(n) => n + 2 < raw.len() && raw[n] == b':' && raw[n + 1] == b'/' && raw[n + 2] == b'/',
        None => false,
    }
}

fn scheme_len(raw: &[u8]) -> Option<usize> {
    if raw.is_empty() || !raw[0].is_ascii_alphabetic() {
        return None;
    }
    let mut i = 1;
    while i < raw.len() {
        let c = raw[i];
        if c == b':' {
            return Some(i);
        }
        if !(c.is_ascii_alphanumeric() || c == b'+' || c == b'.' || c == b'-') {
            return None;
        }
        i += 1;
    }
    None
}

fn is_space(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\n' || c == b'\r'
}

fn ascii_lower(c: u8) -> u8 {
    if c >= b'A' && c <= b'Z' {
        c + 32
    } else {
        c
    }
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    a == b
}

fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538,
        0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe,
        0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235,
        0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab,
        0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
        0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
        0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53,
        0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c,
        0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6,
        0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1,
        0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let bit_len = (data.len() as u128) * 8;
    let mut block = [0u8; 128];
    let mut offset = 0;
    while offset + 128 <= data.len() {
        compress512(&mut h, &data[offset..offset + 128], &K);
        offset += 128;
    }
    let rem = data.len() - offset;
    block[..rem].copy_from_slice(&data[offset..]);
    block[rem] = 0x80;
    if rem >= 112 {
        compress512(&mut h, &block, &K);
        block = [0u8; 128];
    }
    block[112..].copy_from_slice(&bit_len.to_be_bytes());
    compress512(&mut h, &block, &K);
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 8 {
        out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_be_bytes());
        i += 1;
    }
    out
}

fn compress512(h: &mut [u64; 8], block: &[u8], k: &[u64; 80]) {
    let mut w = [0u64; 80];
    let mut i = 0;
    while i < 16 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&block[i * 8..i * 8 + 8]);
        w[i] = u64::from_be_bytes(bytes);
        i += 1;
    }
    while i < 80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }
    let mut a = h[0];
    let mut b = h[1];
    let mut c = h[2];
    let mut d = h[3];
    let mut e = h[4];
    let mut f = h[5];
    let mut g = h[6];
    let mut hh = h[7];
    i = 0;
    while i < 80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
        i += 1;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

const MD6_Q: [u64; 15] = [
    0x7311c2812425cfa0, 0x6432286434aac8e7, 0xb60450e9ef68b7c1, 0xe8fb23908d9f06f1, 0xdd2e76cba691e5bf,
    0x0cd0d63b2c30bc41, 0x1f8ccf6823058f8a, 0x54e5ed5b88e3775d, 0x4ad12aae0a6d6031, 0x3e7f16bb88222e0d,
    0x8af8671d3fb50c2c, 0x995ad1178bd25c31, 0xc878c1dd04c4b633, 0x3b72066c7a1552ac, 0x0d6f3522631effcb,
];
const MD6_RS: [u32; 16] = [10, 5, 13, 10, 11, 12, 2, 7, 14, 15, 7, 13, 11, 7, 6, 12];
const MD6_LS: [u32; 16] = [11, 24, 9, 16, 15, 9, 27, 15, 6, 2, 29, 8, 15, 5, 31, 9];

fn md6_compress(block: &[u64; 64], ell: u64, index: u64, z: u64, pad: u64) -> [u64; 16] {
    let mut a = [0u64; 72 * 16 + 89];
    let mut j = 0;
    while j < 15 {
        a[j] = MD6_Q[j];
        j += 1;
    }
    a[23] = (ell << 56) | index;
    a[24] = (72u64 << 48) | (64u64 << 40) | (z << 36) | (pad << 20) | 128u64;
    j = 0;
    while j < 64 {
        a[25 + j] = block[j];
        j += 1;
    }
    let mut s = 0x0123456789abcdefu64;
    let mut i = 89usize;
    let mut step_base = 0usize;
    while step_base < 72 * 16 {
        let mut step = 0usize;
        while step < 16 {
            let mut x = s;
            x ^= a[i + step - 89];
            x ^= a[i + step - 17];
            x ^= a[i + step - 18] & a[i + step - 21];
            x ^= a[i + step - 31] & a[i + step - 67];
            x ^= x >> MD6_RS[step];
            a[i + step] = x ^ (x << MD6_LS[step]);
            step += 1;
        }
        s = (s << 1) ^ (s >> 63) ^ (s & 0x7311c2812425cfa0);
        i += 16;
        step_base += 16;
    }
    let mut out = [0u64; 16];
    let base = (72 - 1) * 16 + 89;
    j = 0;
    while j < 16 {
        out[j] = a[base + j];
        j += 1;
    }
    out
}

fn md6_128(data: &[u8]) -> [u8; 16] {
    let mut bits = [0usize; 29];
    let mut index = [0u64; 29];
    let mut blocks = [[0u64; 64]; 29];
    let mut top = 1usize;
    let mut hash = [0u64; 16];
    let mut offset = 0usize;
    while offset < data.len() {
        let room = 4096 - bits[1];
        let take_bits = core::cmp::min((data.len() - offset) * 8, room);
        let take = take_bits / 8;
        let start = bits[1] / 8;
        let mut i = 0;
        while i < take {
            let pos = start + i;
            let shift = 56 - (pos & 7) * 8;
            blocks[1][pos >> 3] |= (data[offset + i] as u64) << shift;
            i += 1;
        }
        offset += take;
        bits[1] += take * 8;
        if bits[1] == 4096 && offset < data.len() {
            md6_process(&mut bits, &mut index, &mut blocks, &mut top, &mut hash, 1, false);
        }
    }
    let mut ell = 1usize;
    if top != 1 {
        while ell <= top && bits[ell] == 0 {
            ell += 1;
        }
    }
    md6_process(&mut bits, &mut index, &mut blocks, &mut top, &mut hash, ell, true);
    let mut raw = [0u8; 128];
    let mut w = 0;
    while w < 16 {
        raw[w * 8..w * 8 + 8].copy_from_slice(&hash[w].to_be_bytes());
        w += 1;
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&raw[112..]);
    out
}

fn md6_process(
    bits: &mut [usize; 29],
    index: &mut [u64; 29],
    blocks: &mut [[u64; 64]; 29],
    top: &mut usize,
    hash: &mut [u64; 16],
    ell: usize,
    final_block: bool,
) {
    if !final_block {
        if bits[ell] < 4096 {
            return;
        }
    } else if ell == *top {
        if ell == 65 {
            if bits[ell] == 1024 && index[ell] > 0 {
                return;
            }
        } else if ell > 1 && bits[ell] == 1024 {
            return;
        }
    }
    let z = if final_block && ell == *top { 1u64 } else { 0u64 };
    let pad = (4096 - bits[ell]) as u64;
    let compressed = md6_compress(&blocks[ell], ell as u64, index[ell], z, pad);
    bits[ell] = 0;
    index[ell] += 1;
    blocks[ell] = [0u64; 64];
    if z == 1 {
        *hash = compressed;
        return;
    }
    let next = core::cmp::min(ell + 1, 65);
    if next == 65 && index[next] == 0 && bits[next] == 0 {
        bits[next] = 1024;
    }
    let dest_word = bits[next] / 64;
    let mut j = 0;
    while j < 16 {
        blocks[next][dest_word + j] = compressed[j];
        j += 1;
    }
    bits[next] += 1024;
    if next > *top {
        *top = next;
    }
    md6_process(bits, index, blocks, top, hash, next, final_block);
}
