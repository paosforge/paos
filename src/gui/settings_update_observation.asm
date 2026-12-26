;; MODULE gui/settings_update_observation
;; LAYER 6
;; EXPORTS settings_update_observation_declare, settings_update_observation_verb, settings_update_observation_format
;; IMPORTS svc/command, svc/command_auth, gui/settings_update_backend, core/build_id, config/keep_config
;; CAPS
;; OWNER td-row3
; UPDATEOBS <32 lowercase hex nonce>: one passive original UNO1 snapshot.
; No request/take, policy change, signing, counter, IO, tick, wait or retry.
; Public content is operation/phase, public verifier hashes and IO counts;
; the existing getter omits the owner's session token and private buffers.
; Exact1277 ASCII bytes + NUL fit AUTH_OUT_MAX1280 and the normal UDP clamp.

settings_update_observation_declare:
    lea rdi,[rel str_updateobs_verb]
    lea rsi,[rel settings_update_observation_verb]
    xor edx,edx
    mov ecx,ARGT_TEXT
    xor r8d,r8d
    xor r9d,r9d
    jmp command_register_verb

settings_update_observation_verb:
    call cmd_handler_prologue
    push rbx
    mov rbx,rsi
    mov byte [rel command_auth_out_ready],0
    mov rdx,[rdi+REQ_ARG]
    lea rdi,[rel command_auth_out_buf]
    mov esi,AUTH_OUT_MAX
    call settings_update_observation_format
    mov [rbx+RSP_CODE],rax
    mov byte [rel command_auth_out_ready],1
    pop rbx
    ret

; RDI writable output, RSI capacity, RDX nonce -> RAX CMDE_*.
; Capacity is checked before any output; invalid nonce never calls the getter.
; A refused getter never publishes stale snapshot bytes. Callee-saved ABI.
settings_update_observation_format:
    pushfq
    cld
    push rbx
    push r12
    push r13
    push r14
    sub rsp,576
    mov rbx,rdi
    mov r12,rdx
    mov eax,CMDE_BADARG
    test rdi,rdi
    jz .out
    cmp rsi,1278
    jb .out
    mov byte [rbx],0
    test rdx,rdx
    jz .nonce_bad
    xor ecx,ecx
.nonce:
    mov al,[r12+rcx]
    cmp al,'0'
    jb .nonce_bad
    cmp al,'9'
    jbe .next
    cmp al,'a'
    jb .nonce_bad
    cmp al,'f'
    ja .nonce_bad
.next:
    inc ecx
    cmp ecx,32
    jb .nonce
    cmp byte [r12+32],0
    jne .nonce_bad
    mov rdi,rsp
    mov esi,576
    call settings_update_backend_observe
    cmp eax,1
    jne .busy
    mov rdi,rbx
    lea rsi,[rel str_updateobs_head]
    mov ecx,12
    rep movsb
    mov rsi,r12
    mov ecx,32
    rep movsb
    mov byte [rdi],' '
    mov byte [rdi+1],'b'
    mov byte [rdi+2],'='
    add rdi,3
    lea rsi,[rel paos_build_hex]
    mov ecx,64
    rep movsb
    mov byte [rdi],' '
    mov byte [rdi+1],'s'
    mov byte [rdi+2],'='
    add rdi,3
    mov eax,[rel boot_nonce]
    mov ecx,8
.boot:
    rol eax,4
    mov edx,eax
    and edx,15
    lea rsi,[rel str_updateobs_hex]
    mov dl,[rsi+rdx]
    mov [rdi],dl
    inc rdi
    loop .boot
    mov byte [rdi],' '
    mov byte [rdi+1],'d'
    mov byte [rdi+2],'='
    add rdi,3
    mov r12,rsp
    lea r13,[rsp+576]
    lea r14,[rel str_updateobs_hex]
.data:
    movzx eax,byte [r12]
    mov edx,eax
    shr eax,4
    and edx,15
    mov al,[r14+rax]
    mov dl,[r14+rdx]
    mov [rdi],al
    mov [rdi+1],dl
    add rdi,2
    inc r12
    cmp r12,r13
    jb .data
    mov byte [rdi],0
    xor eax,eax
    jmp .out
.nonce_bad:
    lea rsi,[rel str_updateobs_nonce]
    mov ecx,str_updateobs_nonce_end-str_updateobs_nonce
    mov rdi,rbx
    rep movsb
    mov eax,CMDE_BADARG
    jmp .out
.busy:
    lea rsi,[rel str_updateobs_busy]
    mov ecx,str_updateobs_busy_end-str_updateobs_busy
    mov rdi,rbx
    rep movsb
    mov eax,CMDE_BUSY
.out:
    add rsp,576
    pop r14
    pop r13
    pop r12
    pop rbx
    popfq
    ret

str_updateobs_verb: db 'UPDATEOBS',0
str_updateobs_head: db 'UPDATEOBS n='
str_updateobs_hex: db '0123456789abcdef'
str_updateobs_nonce: db 'UPDATEOBS refused=nonce',0
str_updateobs_nonce_end:
str_updateobs_busy: db 'UPDATEOBS refused=busy',0
str_updateobs_busy_end:
