// Four rounds at a time. XMM1 and XMM2 hold the two halves of the state.
// The low pair of XMM0 feeds each SHA256RNDS2.
.macro sha_rounds w, off
    movdqu xmm0, [{keys} + \off]
    paddd xmm0, \w
    sha256rnds2 xmm2, xmm1, xmm0
    pshufd xmm0, xmm0, 0x0e
    sha256rnds2 xmm1, xmm2, xmm0
.endm

.macro sha_next a, b, c, d, off
    sha256msg1 \a, \b
    movdqa xmm7, \d
    palignr xmm7, \c, 4
    paddd \a, xmm7
    sha256msg2 \a, \d
    sha_rounds \a, \off
.endm

movdqu xmm1, [{state}]
movdqu xmm2, [{state} + 16]
movdqu xmm10, [{swap}]
2:
    movdqa xmm8, xmm1
    movdqa xmm9, xmm2
    movdqu xmm3, [{data}]
    movdqu xmm4, [{data} + 16]
    movdqu xmm5, [{data} + 32]
    movdqu xmm6, [{data} + 48]
    pshufb xmm3, xmm10
    pshufb xmm4, xmm10
    pshufb xmm5, xmm10
    pshufb xmm6, xmm10

    sha_rounds xmm3, 0
    sha_rounds xmm4, 16
    sha_rounds xmm5, 32
    sha_rounds xmm6, 48
    .irp base, 64, 128, 192
        sha_next xmm3, xmm4, xmm5, xmm6, \base
        sha_next xmm4, xmm5, xmm6, xmm3, (\base+16)
        sha_next xmm5, xmm6, xmm3, xmm4, (\base+32)
        sha_next xmm6, xmm3, xmm4, xmm5, (\base+48)
    .endr
    paddd xmm1, xmm8
    paddd xmm2, xmm9
    add {data}, 64
    dec {count}
    jnz 2b
movdqu [{state}], xmm1
movdqu [{state} + 16], xmm2
.purgem sha_next
.purgem sha_rounds
