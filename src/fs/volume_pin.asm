;; MODULE fs/volume_pin
;; LAYER 4
;; EXPORTS volume_pin_admits, volume_pin_machine, volume_pin_reserved_attrs, volume_pin_ntfs_board
;; IMPORTS boot/smbios, fs/blockdev
;; CAPS
;; OWNER saga:rcq20_filesystems
; T5-15.4 MSI pin (root 88569, SEC 88677 V-C5). Peter: the MSI writes only its
; reserved partition; the Windows volumes share its nvme0. This checks every write
; sink the volume rule names: FAT, exFAT, ext and the lab NTFS writer. It does not
; sit in storage_access_require, which also serves boot-slot writes.
;
; Lab builds only. A public build carries no machine pin: it writes only removable
; media and adopted volumes, so the sinks' own public rules already cover an MSI.
; SMBIOS that is absent or unreadable is not "not an MSI": fixed volumes refuse.
%define VOLUME_PIN_ENFORCED 1
%ifdef PAOS_PUBLIC_BUILD
%if PAOS_PUBLIC_BUILD != 0
%define VOLUME_PIN_ENFORCED 0
%endif
%endif

VOLUME_PIN_OTHER   equ 0
VOLUME_PIN_MSI     equ 1
VOLUME_PIN_UNKNOWN equ 2
VOLUME_PIN_START   equ 3769495552
VOLUME_PIN_SECTORS equ 134217728

; -> EAX VOLUME_PIN_*. Clobbers RAX, RCX, RDX, RDI, RSI.
volume_pin_machine:
%if VOLUME_PIN_ENFORCED
    cmp  byte [rel smbios_identity_resolved], 0
    je   .unknown
    cmp  dword [rel smbios_identity_state], SMB_ST_OK
    jne  .unknown
    lea  rdi, [rel smbios_sys_product]
    call .find
    test eax, eax
    jnz  .msi
    lea  rdi, [rel smbios_board_product]
    call .find
    test eax, eax
    jnz  .msi
    xor  eax, eax
    ret
.msi:
    mov  eax, VOLUME_PIN_MSI
    ret
.unknown:
    mov  eax, VOLUME_PIN_UNKNOWN
    ret
.find:                                  ; NUL-terminated SMBIOS copy contains MS-7E19?
    xor  ecx, ecx
.scan:
    cmp  ecx, SMB_STR_MAX
    jae  .absent
    cmp  byte [rdi + rcx], 0
    je   .absent
    lea  rsi, [rel volume_pin_board]
    xor  edx, edx
.char:
    movzx eax, byte [rsi + rdx]
    test al, al
    jz   .found
    lea  rax, [rcx + rdx]
    cmp  eax, SMB_STR_MAX
    jae  .absent
    movzx eax, byte [rdi + rax]
    cmp  al, [rsi + rdx]
    jne  .step
    inc  edx
    jmp  .char
.step:
    inc  ecx
    jmp  .scan
.found:
    mov  eax, 1
    ret
.absent:
    xor  eax, eax
    ret
%else
    xor  eax, eax
    ret
%endif

; RDI=dev, RSI=live disk GUID or 0, RDX=live partition GUID or 0, RCX=start, R8=count
; -> RAX 0 admitted / -1 refused. Preserves every other register.
volume_pin_admits:
%if VOLUME_PIN_ENFORCED
    push rbx
    push rcx
    push rdx
    push rdi
    push rsi
    push r8
    push r9
    mov  rbx, rdi
    mov  r8, rsi
    mov  r9, rdx
    call volume_pin_machine
    cmp  eax, VOLUME_PIN_OTHER
    je   .yes
    cmp  eax, VOLUME_PIN_MSI
    je   .msi
    ; Unknown machine: only a native removable transport may still write.
    test rbx, rbx
    jz   .no
    mov  rax, [rbx + dev.info]
    test rax, rax
    jz   .no
    cmp  byte [rax + blk_info.removable], 0
    jne  .yes
    test dword [rax + blk_info.flags], BLKF_REMOVABLE
    jnz  .yes
    jmp  .no
.msi:
    test r8, r8
    jz   .no
    test r9, r9
    jz   .no
    mov  rax, VOLUME_PIN_START
    cmp  [rsp + 40], rax                ; caller RCX
    jne  .no
    mov  rax, VOLUME_PIN_SECTORS
    cmp  [rsp + 8], rax                 ; caller R8
    jne  .no
    mov  rax, [rel volume_pin_disk]
    cmp  [r8], rax
    jne  .no
    mov  rax, [rel volume_pin_disk + 8]
    cmp  [r8 + 8], rax
    jne  .no
    mov  rax, [rel volume_pin_part]
    cmp  [r9], rax
    jne  .no
    mov  rax, [rel volume_pin_part + 8]
    cmp  [r9 + 8], rax
    jne  .no
.yes:
    xor  eax, eax
    jmp  .out
.no:
    mov  rax, -1
.out:
    pop  r9
    pop  r8
    pop  rsi
    pop  rdi
    pop  rdx
    pop  rcx
    pop  rbx
    ret

volume_pin_board: db 'MS-7E19',0
; Lab builds pin the reserved partition's disk and partition GUIDs here, in on-disk GUID byte order. The public source carries zeros.
volume_pin_disk: db 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
volume_pin_part: db 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
%else
    xor  eax, eax
    ret
%endif

; Root 119199. RDI=GPT attributes (nonzero), RSI=selected disk GUID, RDX=that GPT
; entry's partition GUID, RCX=its first LBA, R8=its sector count -> EAX 1 admitted /
; 0 refused. Only attribute bit 63 alone, only on the pinned MSI reserved partition.
; 0 is the old behaviour (nonzero attributes refuse), so any harness that stubs this
; call to return 0 keeps refusing.
; Peter's Windows sets that bit; PaOS reads it and never writes a GPT attribute.
; Identity only: the write pin (volume_pin_admits) still decides every FAT write.
; Preserves every register but RAX.
volume_pin_reserved_attrs:
%if VOLUME_PIN_ENFORCED
    mov  rax, 0x8000000000000000
    cmp  rdi, rax
    jne  .no
    test rsi, rsi
    jz   .no
    test rdx, rdx
    jz   .no
    mov  rax, VOLUME_PIN_START
    cmp  rcx, rax
    jne  .no
    mov  rax, VOLUME_PIN_SECTORS
    cmp  r8, rax
    jne  .no
    mov  rax, [rel volume_pin_disk]
    cmp  [rsi], rax
    jne  .no
    mov  rax, [rel volume_pin_disk + 8]
    cmp  [rsi + 8], rax
    jne  .no
    mov  rax, [rel volume_pin_part]
    cmp  [rdx], rax
    jne  .no
    mov  rax, [rel volume_pin_part + 8]
    cmp  [rdx + 8], rax
    jne  .no
    mov  eax, 1
    ret
.no:
    xor  eax, eax
    ret
%else
    xor  eax, eax                      ; public: no machine pin, nonzero attributes refuse
    ret
%endif

; NTFS write gate, rc-root 2026-12-17 19:43 (b): PROTECTED boards. On these boards
; PaOS writes NO NTFS volume, PaOS-marked or not, until an exact per-board pin
; exists; their NTFS pin list is empty. Identity = the exact 16-byte SMBIOS Type 1
; UUID (smbios_sys_uuid), stored in both byte orders (SMBIOS >= 2.6 little-endian
; first fields, and the order Windows prints), so a byte-order reading cannot miss.
; Their SMBIOS strings in saved evidence are vendor placeholders that other boards
; share ("System Product Name", "Default string"), so no string is matched.
;   Lab builds list each protected board's exact UUID here; the public source lists none.
; SMBIOS absent or unreadable: 0 here; volume_pin_admits keeps removable-only.
; RDI=dev (unused) -> RAX 0 / -1. Preserves every register but RAX. Lab builds only.
volume_pin_ntfs_board:
%if VOLUME_PIN_ENFORCED
    push rcx
    push rsi
    cmp  byte [rel smbios_identity_resolved], 0
    je   .yes
    cmp  dword [rel smbios_identity_state], SMB_ST_OK
    jne  .yes
    cmp  byte [rel smbios_sys_uuid_present], 1
    jne  .yes
    lea  rsi, [rel volume_pin_ntfs_uuids]
    xor  ecx, ecx
.entry:
    cmp  ecx, VOLUME_PIN_NTFS_UUIDS
    jae  .yes
    mov  rax, [rsi]
    cmp  rax, [rel smbios_sys_uuid]
    jne  .next
    mov  rax, [rsi + 8]
    cmp  rax, [rel smbios_sys_uuid + 8]
    jne  .next
    mov  rax, -1                       ; a PROTECTED board: no NTFS extent is pinned
    jmp  .out
.next:
    add  rsi, 16
    inc  ecx
    jmp  .entry
.yes:
    xor  eax, eax
.out:
    pop  rsi
    pop  rcx
    ret

align 8
volume_pin_ntfs_uuids:
; (lab builds list the protected boards' 16-byte UUIDs here; the public source lists none)
VOLUME_PIN_NTFS_UUIDS equ ($ - volume_pin_ntfs_uuids) / 16
%else
    xor  eax, eax                      ; public: NTFS is read-only there already
    ret
%endif
