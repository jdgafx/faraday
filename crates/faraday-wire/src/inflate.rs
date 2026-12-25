//! Bounded pure-Rust RFC 1951 (DEFLATE), RFC 1950 (zlib), and RFC 1952 (gzip)
//! decompressor used by `faraday-wire` to inspect compressed HTTP request bodies
//! before DLP without risking decompression-bomb OOM or pulling extra crates.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InflateError {
    TooLarge,
    Malformed(&'static str),
}

impl std::fmt::Display for InflateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => write!(f, "decompressed body exceeds max_body_bytes limit"),
            Self::Malformed(msg) => write!(f, "malformed compressed body: {msg}"),
        }
    }
}

pub fn decompress_gzip_bounded(input: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    const MAX_GZIP_MEMBERS: usize = 64;
    if input.len() < 18 {
        return Err(InflateError::Malformed("gzip stream truncated"));
    }
    let mut total_out = Vec::new();
    let mut offset = 0usize;
    let mut members = 0usize;

    while offset < input.len() {
        members += 1;
        if members > MAX_GZIP_MEMBERS {
            return Err(InflateError::Malformed("too many concatenated gzip members"));
        }
        let rem_in = &input[offset..];
        if rem_in.len() < 18 {
            return Err(InflateError::Malformed(
                "truncated trailing gzip member or trailing garbage",
            ));
        }
        if rem_in[0] != 0x1f || rem_in[1] != 0x8b || rem_in[2] != 8 {
            return Err(InflateError::Malformed("invalid gzip header magic/method"));
        }
        let flg = rem_in[3];
        if (flg & 0xe0) != 0 {
            return Err(InflateError::Malformed("reserved gzip header flags set"));
        }
        let mut pos = 10usize;
        if (flg & 0x04) != 0 {
            // FEXTRA
            if pos + 2 > rem_in.len() {
                return Err(InflateError::Malformed("truncated gzip FEXTRA length"));
            }
            let xlen = u16::from_le_bytes([rem_in[pos], rem_in[pos + 1]]) as usize;
            pos += 2 + xlen;
            if pos > rem_in.len() {
                return Err(InflateError::Malformed("truncated gzip FEXTRA payload"));
            }
        }
        if (flg & 0x08) != 0 {
            // FNAME (NUL-terminated)
            let nul = rem_in[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or(InflateError::Malformed("unterminated gzip FNAME"))?;
            pos += nul + 1;
        }
        if (flg & 0x10) != 0 {
            // FCOMMENT (NUL-terminated)
            let nul = rem_in[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or(InflateError::Malformed("unterminated gzip FCOMMENT"))?;
            pos += nul + 1;
        }
        if (flg & 0x02) != 0 {
            // FHCRC
            pos += 2;
        }
        if pos + 8 > rem_in.len() {
            return Err(InflateError::Malformed("gzip stream missing trailer"));
        }
        let budget = max_out.saturating_sub(total_out.len());
        let (member_out, consumed) = inflate_raw_bounded(&rem_in[pos..], budget)?;
        let trailer_start = pos + consumed;
        if trailer_start + 8 > rem_in.len() {
            return Err(InflateError::Malformed("gzip trailer out of bounds"));
        }
        let expected_crc = u32::from_le_bytes([
            rem_in[trailer_start],
            rem_in[trailer_start + 1],
            rem_in[trailer_start + 2],
            rem_in[trailer_start + 3],
        ]);
        let expected_isize = u32::from_le_bytes([
            rem_in[trailer_start + 4],
            rem_in[trailer_start + 5],
            rem_in[trailer_start + 6],
            rem_in[trailer_start + 7],
        ]);
        if crc32_ieee(&member_out) != expected_crc {
            return Err(InflateError::Malformed("gzip CRC32 checksum mismatch"));
        }
        if (member_out.len() as u32) != expected_isize {
            return Err(InflateError::Malformed("gzip ISIZE mismatch"));
        }
        if total_out.len().saturating_add(member_out.len()) > max_out {
            return Err(InflateError::TooLarge);
        }
        total_out.extend_from_slice(&member_out);
        offset += trailer_start + 8;
    }
    Ok(total_out)
}

pub fn decompress_deflate_bounded(input: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    if input.len() >= 6 {
        let cmf = input[0];
        let flg = input[1];
        let is_zlib = (cmf & 0x0f) == 8
            && ((cmf >> 4) <= 7)
            && (((cmf as u16) * 256 + (flg as u16)).is_multiple_of(31));
        if is_zlib {
            if (flg & 0x20) != 0 {
                return Err(InflateError::Malformed("zlib preset dictionary unsupported"));
            }
            let (out, consumed) = inflate_raw_bounded(&input[2..], max_out)?;
            let trailer = 2 + consumed;
            if trailer + 4 > input.len() {
                return Err(InflateError::Malformed("zlib Adler32 trailer truncated"));
            }
            if trailer + 4 != input.len() {
                return Err(InflateError::Malformed(
                    "unexpected trailing bytes after zlib trailer",
                ));
            }
            let expected = u32::from_be_bytes([
                input[trailer],
                input[trailer + 1],
                input[trailer + 2],
                input[trailer + 3],
            ]);
            if adler32(&out) != expected {
                return Err(InflateError::Malformed("zlib Adler32 checksum mismatch"));
            }
            return Ok(out);
        }
    }
    let (out, consumed) = inflate_raw_bounded(input, max_out)?;
    if consumed != input.len() {
        return Err(InflateError::Malformed(
            "unexpected trailing bytes after raw deflate stream",
        ));
    }
    Ok(out)
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in bytes {
        s1 = (s1 + b as u32) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure(&mut self, n: u32) -> Result<(), InflateError> {
        while self.bit_cnt < n {
            if self.byte_pos >= self.data.len() {
                return Err(InflateError::Malformed("unexpected EOF in deflate stream"));
            }
            self.bit_buf |= (self.data[self.byte_pos] as u64) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, InflateError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bit_cnt % 8;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
    }

    fn read_aligned_u16(&mut self) -> Result<u16, InflateError> {
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn bytes_consumed(&self) -> usize {
        self.byte_pos - (self.bit_cnt as usize / 8)
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, InflateError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len as usize >= 16 {
                return Err(InflateError::Malformed("invalid Huffman code length"));
            }
            if len > 0 {
                counts[len as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            offsets[bits] = total;
            total = total
                .checked_add(counts[bits])
                .ok_or(InflateError::Malformed("Huffman symbol overflow"))?;
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize] as usize;
                offsets[len as usize] += 1;
                symbols[idx] = sym as u16;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, InflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateError::Malformed("invalid Huffman symbol"))
    }
}

fn fixed_tables() -> (HuffTable, HuffTable) {
    let mut lit = [0u8; 288];
    for b in &mut lit[0..144] {
        *b = 8;
    }
    for b in &mut lit[144..256] {
        *b = 9;
    }
    for b in &mut lit[256..280] {
        *b = 7;
    }
    for b in &mut lit[280..288] {
        *b = 8;
    }
    let dist = [5u8; 32];
    (
        HuffTable::from_lengths(&lit).unwrap(),
        HuffTable::from_lengths(&dist).unwrap(),
    )
}

fn inflate_raw_bounded(input: &[u8], max_out: usize) -> Result<(Vec<u8>, usize), InflateError> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut br = BitReader::new(input);
    let mut out = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_aligned_u16()? as usize;
                let nlen = br.read_aligned_u16()?;
                if (len as u16) != !nlen {
                    return Err(InflateError::Malformed("stored block LEN/NLEN mismatch"));
                }
                if out.len().saturating_add(len) > max_out {
                    return Err(InflateError::TooLarge);
                }
                for _ in 0..len {
                    out.push(br.read_bits(8)? as u8);
                }
            }
            1 | 2 => {
                let (lit_tbl, dist_tbl) = if btype == 1 {
                    fixed_tables()
                } else {
                    let hlit = br.read_bits(5)? as usize + 257;
                    let hdist = br.read_bits(5)? as usize + 1;
                    let hclen = br.read_bits(4)? as usize + 4;
                    if hlit > 286 || hdist > 30 {
                        return Err(InflateError::Malformed("invalid dynamic Huffman counts"));
                    }
                    let mut cl_lens = [0u8; 19];
                    for i in 0..hclen {
                        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
                    }
                    let cl_tbl = HuffTable::from_lengths(&cl_lens)?;
                    let total = hlit + hdist;
                    let mut lengths = Vec::with_capacity(total);
                    while lengths.len() < total {
                        let sym = cl_tbl.decode(&mut br)?;
                        match sym {
                            0..=15 => lengths.push(sym as u8),
                            16 => {
                                let prev = *lengths.last().ok_or(InflateError::Malformed(
                                    "repeat code 16 with no previous length",
                                ))?;
                                let rep = br.read_bits(2)? as usize + 3;
                                if lengths.len() + rep > total {
                                    return Err(InflateError::Malformed("length repeat overflow"));
                                }
                                lengths.resize(lengths.len() + rep, prev);
                            }
                            17 => {
                                let rep = br.read_bits(3)? as usize + 3;
                                if lengths.len() + rep > total {
                                    return Err(InflateError::Malformed("zero repeat 17 overflow"));
                                }
                                lengths.resize(lengths.len() + rep, 0);
                            }
                            18 => {
                                let rep = br.read_bits(7)? as usize + 11;
                                if lengths.len() + rep > total {
                                    return Err(InflateError::Malformed("zero repeat 18 overflow"));
                                }
                                lengths.resize(lengths.len() + rep, 0);
                            }
                            _ => return Err(InflateError::Malformed("invalid code-length symbol")),
                        }
                    }
                    (
                        HuffTable::from_lengths(&lengths[..hlit])?,
                        HuffTable::from_lengths(&lengths[hlit..])?,
                    )
                };

                loop {
                    let sym = lit_tbl.decode(&mut br)?;
                    match sym {
                        0..=255 => {
                            if out.len() >= max_out {
                                return Err(InflateError::TooLarge);
                            }
                            out.push(sym as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let idx = (sym - 257) as usize;
                            let length = LEN_BASE[idx] + br.read_bits(LEN_EXTRA[idx])? as usize;
                            let dist_sym = dist_tbl.decode(&mut br)? as usize;
                            if dist_sym >= 30 {
                                return Err(InflateError::Malformed("invalid distance symbol"));
                            }
                            let dist =
                                DIST_BASE[dist_sym] + br.read_bits(DIST_EXTRA[dist_sym])? as usize;
                            if dist == 0 || dist > out.len() {
                                return Err(InflateError::Malformed("distance out of range"));
                            }
                            if out.len().saturating_add(length) > max_out {
                                return Err(InflateError::TooLarge);
                            }
                            for _ in 0..length {
                                let b = out[out.len() - dist];
                                out.push(b);
                            }
                        }
                        _ => return Err(InflateError::Malformed("invalid literal/length symbol")),
                    }
                }
            }
            _ => return Err(InflateError::Malformed("invalid deflate block type 3")),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok((out, br.bytes_consumed()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompresses_gzip_and_blocks_zip_bombs() {
        let gz_hex = "1f8b08000000000002ff2b4e4d2e4a2db175f4f674f4f40f76f377f1f333778d70f40df071050068126a851b000000";
        let gz = hex::decode(gz_hex).unwrap();
        let out = decompress_gzip_bounded(&gz, 1024).unwrap();
        assert_eq!(out, b"secret=AKIAIOSFODNN7EXAMPLE");

        let zl_hex = "789c2b4e4d2e4a2db175f4f674f4f40f76f377f1f333778d70f40df07105007ea1087d";
        let zl = hex::decode(zl_hex).unwrap();
        let zl_out = decompress_deflate_bounded(&zl, 1024).unwrap();
        assert_eq!(zl_out, b"secret=AKIAIOSFODNN7EXAMPLE");

        // Strict output cap rejects decompression bomb
        assert_eq!(
            decompress_gzip_bounded(&gz, 10).unwrap_err(),
            InflateError::TooLarge
        );

        // Concatenated two-member gzip stream must decompress BOTH members so secrets in member 2 cannot bypass DLP.
        let mut concat_gz = gz.clone();
        concat_gz.extend_from_slice(&gz);
        let concat_out = decompress_gzip_bounded(&concat_gz, 1024).unwrap();
        assert_eq!(
            concat_out,
            b"secret=AKIAIOSFODNN7EXAMPLEsecret=AKIAIOSFODNN7EXAMPLE"
        );

        // Trailing non-gzip garbage fails closed
        let mut trailing_gz = gz.clone();
        trailing_gz.extend_from_slice(b"junk");
        assert!(matches!(
            decompress_gzip_bounded(&trailing_gz, 1024),
            Err(InflateError::Malformed(_))
        ));

        // Trailing bytes after zlib stream fail closed
        let mut trailing_zl = zl.clone();
        trailing_zl.extend_from_slice(b"extra");
        assert!(matches!(
            decompress_deflate_bounded(&trailing_zl, 1024),
            Err(InflateError::Malformed(_))
        ));

        // Corrupt bytes fail closed
        assert!(matches!(
            decompress_gzip_bounded(b"abcd", 1024),
            Err(InflateError::Malformed(_))
        ));
    }
}
