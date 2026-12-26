; Observation of the two actual committed journal buffers at Manager admission.
; One bounded NV record, no journal/policy mutation, and no effect from failure.
; This is called only after record_manager_start successfully commits.
journal_admission_return:
    pushfq
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    mov rbx,[rel runtime_services]
    test rbx,rbx
    jz .done
    cld
    lea rsi,[rel state0]
    lea rdi,[rel journal_admission_record+16]
    mov ecx,512
    rep movsb
    lea rsi,[rel state1]
    mov ecx,512
    rep movsb
    lea rdi,[rel journal_admission_record]
    mov ecx,1040
    call crc32
    mov [rel journal_admission_record+1040],eax
    lea rcx,[rel journal_admission_name]
    lea rdx,[rel b1_init_var_guid]
    mov r8d,7                       ; NV | boot-service | runtime
    mov r9d,1044
    PBM_FW_ENTER 40
    lea rax,[rel journal_admission_record]
    mov [rsp+32],rax
    call [rbx+0x58]                  ; SetVariable, status is observation only
    PBM_FW_LEAVE 40
.done:
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    popfq
    ret

%macro PBM_JOURNAL_ADMISSION_DATA 0
align 8
journal_admission_record:
    db 'PJA1'
    dd 1,1044,1                     ; version, total bytes, ADMIT kind
    times 1024 db 0                 ; actual state0, then actual state1
    dd 0                            ; IEEE CRC32 of preceding 1040 bytes
%endmacro
