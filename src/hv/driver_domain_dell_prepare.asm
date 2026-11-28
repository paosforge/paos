;; MODULE hv/driver_domain_dell_prepare
;; LAYER 5
;; EXPORTS nd_dell_prepare_check_parked, nd_dell_prepare, nd_dell_prepare_state, nd_dell_prepare_reset_in, nd_dell_prepare_binding, nd_dell_prepare_config
;; IMPORTS hv/driver_domain_dell_owner, hv/a1_nic_selection, hv/a1_dell_irq, hv/a1_intel_held, hv/a1_dell_bar, hv/a1_reset_i219, hv/a1_dell_route, hv/a1_dell_virtual_exit, hv/a1_dell_data_exit, hv/a1_dell_pci, hv/a1_dell_pio, core/time
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; Native parked preparation, currently unwired. RDI actual loader SLAT root.
; No caller plan/receipt/window/permission input. Returns0 prepared with BME
; STILL OFF,2 pre-effect refusal,3 uncertain with all custody retained.
; Success includes parked controller initialization, NOT guest entry, physical
; qualification, published ready, return or reuse.
; State0unused/1prepared/2refused/3uncertain; never retry or release here.
; Actual owner/Intel/IRQ primitives establish their own native facts. The
; complete original snapshot is retained; ONLY documented own Command and
; MSI/MSI-X fence bits enter the expected post-transition snapshot. No fresh
; capture becomes replacement authority. Native serialization is mandatory.

nd_dell_prepare:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    cmp dword [rel nd_dell_prepare_state],0
    jne .repeat
    mov dword [rel nd_dell_prepare_state],2
    pushfq
    pop rax
    test eax,1<<9
    jnz .refused
    call nd_dell_owner_capture
    test eax,eax
    jnz .refused
    call nd_dell_owner_check
    test eax,eax
    jnz .refused
    lea rdi,[rel a1dp_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    rep movsq
    call a1dp_guard
    test eax,eax
    jnz .refused
    call a1dp_expected_make
    test eax,eax
    jnz .refused
    mov dword [rel nd_dell_prepare_state],3 ; BEFORE first possible effect
    lea rdi,[rel a1dp_binding]
    mov esi,256
    call a1_dell_irq_fence
    test eax,eax
    jnz .uncertain
    mov dword [rel a1dp_irq],1
    call a1dp_snapshot_check
    test eax,eax
    jnz .uncertain
    lea rdi,[rel a1dp_binding]
    mov esi,256
    call a1_intel_hold
    test eax,eax
    jnz .uncertain
    mov dword [rel a1dp_held],1
    call a1dp_snapshot_check
    test eax,eax
    jnz .uncertain
    call a1_dell_bar_hold
    test eax,eax
    jnz .uncertain
    call a1dp_snapshot_check
    test eax,eax
    jnz .uncertain
    call a1dp_reset_request
    call a1dp_guard
    test eax,eax
    jnz .uncertain
    lea rdi,[rel a1dp_request]
    lea rsi,[rel nd_dell_prepare_reset_in]
    mov edx,256
    call a1_reset_i219_phase
    test eax,eax
    jnz .uncertain
    call a1dp_snapshot_check
    test eax,eax
    jnz .uncertain
    call a1dp_witness
    test eax,eax
    jnz .uncertain
    lea rdi,[rel a1dp_binding]
    mov esi,256
    call a1_intel_install         ; checked RAM-only tables, BME remains OFF
    test eax,eax
    jnz .uncertain
    call a1dp_snapshot_check
    test eax,eax
    jnz .uncertain
    call a1dp_witness
    test eax,eax
    jnz .uncertain
    ; Physical preparation is now exact. IF0/BSP serialization keeps this
    ; private prerequisite from publishing guest readiness during init.
    mov dword [rel nd_dell_prepare_state],1
    call a1_dell_route_init
    test eax,eax
    jnz .uncertain
    call a1dp_snapshot_check
    test eax,eax
    jnz .uncertain
    call a1dp_witness
    test eax,eax
    jnz .uncertain
    call a1dp_ready
    test eax,eax
    jnz .uncertain
    xor eax,eax
    jmp .out
.uncertain:
    mov dword [rel nd_dell_prepare_state],3
    call a1_dell_route_abort      ; retain physical custody, close all service
    mov eax,3
    jmp .out
.refused:
.repeat:
    mov eax,2
.out:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Read-only re-observation before the ONE native activation. No reset,
; renewed deadline, controller initialization or config baseline replacement.
nd_dell_prepare_check_parked:
    sub rsp,8
    cmp dword [rel nd_dell_prepare_state],1
    jne .bad
    call a1dp_snapshot_check
    test eax,eax
    jnz .bad
    call a1dp_witness
    test eax,eax
    jnz .bad
    call a1dp_ready
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

; No callback between these final controller observations and success.
a1dp_ready:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    cmp dword [rel nd_dell_prepare_state],1
    jne .bad
    cmp dword [rel a1_dell_route_state],1
    jne .bad
    cmp dword [rel a1_dell_virtual_exit_state],1
    jne .bad
    cmp dword [rel a1_dell_data_exit_state],1
    jne .bad
    cmp dword [rel a1_dell_pci_state],1
    jne .bad
    cmp dword [rel a1_dell_pio_state],0 ; no guest config exit has run yet
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

; Full immutable original custody, not a caller or refreshed copy's digest.
a1dp_guard:
    sub rsp,8
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    call nd_dell_owner_check_custody
    test eax,eax
    jnz .bad
    cmp dword [rel nd_dell_owner_state],1
    jne .bad
    lea rdi,[rel a1dp_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    cmp dword [rel a1dp_irq],0
    je .intel
    lea rdi,[rel a1dp_binding]
    mov esi,256
    call a1_dell_irq_check
    test eax,eax
    jnz .bad
.intel:
    cmp dword [rel a1dp_held],0
    je .last
    lea rdi,[rel a1dp_binding]
    mov esi,256
    call a1_intel_check
    test eax,eax
    jnz .bad
.last:
    call tsc_now
    mov rdx,[rel a1dp_binding+64]
    sub rdx,rax
    jc .bad
    cmp rdx,[rel a1dp_binding+80]
    jbe .bad
    mov rcx,[rel a1dp_binding+72]
    cmp rcx,100000
    jb .bad
    cmp rcx,10000000
    ja .bad
    imul rcx,4000
    cmp rdx,rcx
    ja .bad
    ; The last callbacks cannot replace any original authority bytes.
    lea rdi,[rel a1dp_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

; Derive a single exact expected PCI/topology transition from the original.
; Other config/header/DA/claim/peer/padding bytes are never normalized away.
a1dp_expected_make:
    lea rdi,[rel a1dp_expected]
    lea rsi,[rel a1dp_binding+1264]
    mov ecx,608/8
    cld
    rep movsq
    movzx eax,word [rel a1dp_expected+20]
    cmp ax,[rel a1dp_expected+68]
    jne .bad
    and eax,~4
    or eax,0x400
    mov [rel a1dp_expected+20],ax
    mov [rel a1dp_expected+68],ax
    lea rbx,[rel a1dp_expected+64]
    movzx edx,byte [rbx+0x34]
    test dword [rbx+4],1<<20
    jnz .walk
    test edx,edx
    jnz .bad
    xor eax,eax
    ret
.walk:
    xor r8d,r8d                  ; visited dword offsets
    xor r9d,r9d                  ; count, independently bounded
    xor r10d,r10d                ; duplicate MSI/MSI-X refusal
.next:
    test edx,edx
    jz .ok
    cmp edx,0x40
    jb .bad
    cmp edx,0xfc
    ja .bad
    test edx,3
    jnz .bad
    cmp r9d,48
    jae .bad
    mov eax,edx
    shr eax,2
    bts r8,rax
    jc .bad
    mov eax,[rbx+rdx]
    test al,al
    jz .bad
    cmp al,0xff
    je .bad
    cmp al,5
    jne .msix
    bts r10d,0
    jc .bad
    and eax,0xfffeffff
    jmp .store
.msix:
    cmp al,0x11
    jne .advance
    bts r10d,1
    jc .bad
    and eax,0x7fffffff
    or eax,0x40000000
.store:
    mov [rbx+rdx],eax
.advance:
    shr eax,8
    movzx edx,al
    inc r9d
    jmp .next
.ok:
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1dp_snapshot_check:
    sub rsp,8
    call a1dp_guard
    test eax,eax
    jnz .out
    mov rdi,[rel a1dp_binding+256]
    mov esi,0xfe
    lea rdx,[rel a1dp_fresh]
    mov ecx,608
    call a1_nic_snapshot
    test eax,eax
    jnz .out
    lea rdi,[rel a1dp_expected]
    lea rsi,[rel a1dp_fresh]
    mov ecx,608/8
    cld
    repe cmpsq
    jne .bad
    call a1dp_guard
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

; Native private ABI2 request. The original ABI1 probe/map stay untouched.
; Cookie is this protected binding's address AFTER actual held Intel checks;
; its nonzero value alone is no authority. No guest ABI or supplied receipt.
a1dp_reset_request:
    lea rdi,[rel a1dp_request]
    lea rsi,[rel a1dp_binding+1872]
    mov ecx,320/8
    cld
    rep movsq
    lea rdi,[rel a1dp_map]
    lea rsi,[rel a1dp_binding+2192]
    mov ecx,64/8
    rep movsq
    mov dword [rel a1dp_request+4],(320<<16)|2
    mov dword [rel a1dp_request+12],3
    mov dword [rel a1dp_map+36],3
    lea rax,[rel a1dp_map]
    mov [rel a1dp_request+112],rax
    lea rax,[rel a1dp_binding]
    mov [rel a1dp_request+128],rax
%macro A1DP_HASH 2
    lea rdi,[rel a1dp_request+%1]
    lea rsi,[rel a1dp_binding+384+%2]
    mov ecx,4
    rep movsq
%endmacro
    A1DP_HASH 136,80
    A1DP_HASH 168,48
    A1DP_HASH 200,112
    A1DP_HASH 232,144
    A1DP_HASH 264,176
    ret

; Frozen original reset result, distinct from virtual guest reset completion.
; Leaf checks all hardware observations; repeat the essential raw witness
; joins here so a summary or changed original operation cannot suffice.
a1dp_witness:
    lea rbx,[rel nd_dell_prepare_reset_in]
    cmp dword [rbx],0x53523141
    jne .bad
    cmp dword [rbx+4],(256<<16)|2
    jne .bad
    cmp dword [rbx+8],0x20001
    jne .bad
    cmp dword [rbx+12],3
    jne .bad
    cmp dword [rbx+16],0
    jne .bad
    cmp dword [rbx+20],4
    jne .bad
    cmp dword [rbx+24],7
    jne .bad
    cmp dword [rbx+28],0
    jne .bad
    cmp dword [rbx+32],0xfe
    jne .bad
%macro A1DP_RESULT 2
    mov rax,[rel a1dp_binding+%2]
    cmp [rbx+%1],rax
    jne .bad
%endmacro
    A1DP_RESULT 40,8
    A1DP_RESULT 48,16
    A1DP_RESULT 56,32
    A1DP_RESULT 64,24
    cmp dword [rbx+224],0x3243414d ; MAC2
    jne .bad
    cmp dword [rbx+228],31
    jne .bad
    test dword [rbx+232],1<<9      ; independently observed old clear
    jnz .bad
    test dword [rbx+236],32        ; SWFLAG released
    jnz .bad
    cmp dword [rbx+96+12*8],0x10000008
    jne .bad
    test dword [rbx+100+12*8],1<<9 ; independently observed fresh set
    jz .bad
    mov rax,[rbx+240]
    test rax,rax
    jz .bad
    mov rdx,[rbx+248]
    sub rdx,rax
    jc .bad
    mov rax,[rel a1dp_binding+72]
    imul rax,20                  ; TSC_kHz*20000us/1000; original bounded clock
    mov rdx,[rbx+248]
    sub rdx,[rbx+240]
    cmp rdx,rax
    jb .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_prepare 0
alignb 8
nd_dell_prepare_state: resd 1
a1dp_irq: resd 1
a1dp_held: resd 1
alignb 8
nd_dell_prepare_binding:
a1dp_binding: resb 2312
nd_dell_prepare_config:
a1dp_expected: resb 608
a1dp_fresh: resb 608
a1dp_request: resb 320
a1dp_map: resb 64
nd_dell_prepare_reset_in: resb 256
%endmacro
WDATA_BSS_DEFER WDATA_dell_prepare
