//! 公開する物理範囲が連続していることを確認する。
//! アドレス変換ではメモリを固定しないため、使用中は呼び出し側がマッピングを保持する。

const PAGE_SIZE: u64 = 4096;
const PAGE_MASK: u64 = PAGE_SIZE - 1;

pub(crate) fn contiguous_address(
    address: u64,
    length: usize,
    mut translate: impl FnMut(u64) -> Option<u64>,
) -> Option<u64> {
    let length = u64::try_from(length).ok()?;
    let last = length.checked_sub(1)?;
    address.checked_add(last)?;

    let physical = translate(address)?;
    physical.checked_add(last)?;
    if physical & PAGE_MASK != address & PAGE_MASK {
        return None;
    }

    // 先頭がページの途中でも、二枚目以降は各ページの先頭で連続性を検査する。
    let mut offset = PAGE_SIZE - (address & PAGE_MASK);
    while offset < length {
        translate(address + offset).filter(|&actual| actual == physical + offset)?;
        offset = offset.checked_add(PAGE_SIZE)?;
    }

    Some(physical)
}

#[cfg(test)]
mod tests {
    use super::contiguous_address;

    #[test]
    fn unaligned_kernel_views_resolve_across_every_page() {
        let base = 0xffff_8000_0040_0011;
        let mut visited = Vec::new();
        assert_eq!(
            contiguous_address(base, 8192, |address| {
                visited.push(address);
                Some(address - 0xffff_8000_0000_0000)
            }),
            Some(0x0040_0011)
        );
        assert_eq!(visited, [base, base + 4079, base + 8175]);
    }

    #[test]
    fn missing_noncontiguous_or_misaligned_mappings_are_not_published() {
        for fault in 0..3 {
            let result = contiguous_address(0x1011, 8192, |address| faulty_mapping(fault, address));
            assert_eq!(result, None);
        }
    }

    fn faulty_mapping(fault: u8, address: u64) -> Option<u64> {
        match (fault, address) {
            (2, _) => Some(address + 1),
            (0, 0x3000) => None,
            (_, 0x3000) => Some(0x5000),
            _ => Some(address),
        }
    }

    #[test]
    fn zero_and_overflowing_spans_fail_before_publication() {
        assert_eq!(
            contiguous_address(4096, 0, |_| panic!("no translation")),
            None
        );
        assert_eq!(
            contiguous_address(u64::MAX, 2, |_| panic!("no translation")),
            None
        );
        assert_eq!(
            contiguous_address(4096, 8192, |_| Some(u64::MAX - 4095)),
            None
        );
    }
}
