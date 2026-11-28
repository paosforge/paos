; Passive scalar observation; independent link units and fixtures emit no bytes.
%ifndef PAOS_RUNTIME_PROGRESS_INC
%define PAOS_RUNTIME_PROGRESS_INC 1
%macro RUNTIME_PROGRESS 2
%ifdef PAOS_RUNTIME_PROGRESS_DIAG
    pushfq
    push rdi
    push rsi
    mov rdi, %1
    mov esi, %2
    call serial_diagnostic_marker
    pop rsi
    pop rdi
    popfq
%endif
%endmacro
%macro RUNTIME_LOCK 1
%ifdef PAOS_RUNTIME_PROGRESS_DIAG
    pushfq
    push rdi
    push rsi
    mov esi, %1
    call serial_diagnostic_marker
    pop rsi
    pop rdi
    popfq
%endif
%endmacro
%endif
