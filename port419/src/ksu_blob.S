.section .rodata
.balign 16

.global embedded_ksu_start
.type embedded_ksu_start, %object
embedded_ksu_start:
.incbin "build/embed/kernelsu.ko"
.global embedded_ksu_end
.type embedded_ksu_end, %object
embedded_ksu_end:
.byte 0

.balign 16
.global embedded_ksud_start
.type embedded_ksud_start, %object
embedded_ksud_start:
.incbin "build/embed/ksud"
.global embedded_ksud_end
.type embedded_ksud_end, %object
embedded_ksud_end:
.byte 0
