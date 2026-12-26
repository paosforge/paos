; LAB profile only. A per-visit, standard TZif-v1 fixture, selected through
; the ordinary owner-authenticated TZSET. No clock setter or firmware write.
; Accepted file has two ascending 32-bit transitions and STD/DST types.
; Its decoded rows feed clock_zone_offset's SAME .row loop as ordinary zones.
; The exact original file remains in the sender's visit.tzif and TZSET intent.
;
; RDI = NUL-terminated token. EAX 0: not fixture-install syntax; 1: installed
; and selected; -1: malformed fixture, original zone/rows unchanged.
clock_lab_tzif_offer:
    lea rsi, [rel clock_lab_tzif_token]
    xor ecx, ecx
.prefix:
    mov al, [rsi + rcx]
    test al, al
    jz .payload
    cmp al, [rdi + rcx]
    jne .other
    inc ecx
    jmp .prefix
.payload:
    add rdi, rcx
    lea rsi, [rel clock_lab_tzif_stage]
    xor r8d, r8d
.byte:
    mov al, [rdi]
    call .nibble
    jc .bad
    mov r9b, al
    shl r9b, 4
    inc rdi
    mov al, [rdi]
    call .nibble
    jc .bad
    or al, r9b
    mov [rsi + r8], al
    inc rdi
    inc r8d
    cmp r8d, 74
    jb .byte
    cmp byte [rdi], 0
    jne .bad
    xor ecx, ecx
    lea rdx, [rel clock_lab_tzif_shape]
.shape:
    cmp ecx, 44
    jb .compare
    cmp ecx, 52
    jb .next
.compare:
    mov al, [rsi + rcx]
    cmp al, [rdx + rcx]
    jne .bad
.next:
    inc ecx
    cmp ecx, 74
    jb .shape
    mov r10d, [rsi + 44]
    bswap r10d
    mov r11d, [rsi + 48]
    bswap r11d
    cmp r10d, CLOCK_ZONE_UTC_LO
    jb .bad
    cmp r11d, 0x7fffffff
    ja .bad
    cmp r11d, r10d
    jbe .bad
    ; Publish only after every file byte and both instants have been checked.
    mov [rel clock_lab_tzif_rows], r10d
    mov [rel clock_lab_tzif_rows + 8], r11d
    mov byte [rel clock_lab_tzif_valid], 1
    mov byte [rel clock_tz_zone], 4
    mov eax, 1
    ret
.other:
    xor eax, eax
    ret
.bad:
    mov eax, -1
    ret
.nibble:
    sub al, '0'
    cmp al, 9
    jbe .yes
    sub al, 'a' - '0'
    cmp al, 5
    ja .no
    add al, 10
.yes:
    clc
    ret
.no:
    stc
    ret

clock_lab_tzif_token: db 'PaOS-Lab/DST ',0
clock_lab_tzif_shape:
    db 'TZif',0
    times 15 db 0
    ; Six big-endian TZif count fields.
    times 12 db 0
    db 0,0,0,2, 0,0,0,2, 0,0,0,8
    times 8 db 0                      ; two per-visit big-endian UTC instants
    db 1,0                            ; forward DST, then standard
    db 0,0,0,0,0,0                   ; type0: UTC+0, STD, abbr0
    db 0,0,14,16,1,4                 ; type1: UTC+3600, DST, abbr4
    db 'STD',0,'DST',0
    times 74 - ($ - clock_lab_tzif_shape) db 0
clock_lab_tzif_stage: times 74 db 0
clock_lab_tzif_valid: db 0
align 4
clock_lab_tzif_rows: dd 0,60, 0,0     ; native rows: UTC, minutes after transition
