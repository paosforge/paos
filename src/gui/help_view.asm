;; MODULE gui/help_view
;; LAYER 6
;; EXPORTS help_view_init, help_view_get, help_view_draw, help_view_hit, help_view_key, help_view_click, help_view_type, hv_ids, hv_slot, hv_live
;; IMPORTS gui/widget, gui/window_mgmt, gui/start_programs, gui/l10n_paint, gui/res_pack_boot, svc/command_auth, sec/session, core/lib/str, boot/serial
;; CAPS CAP_GUI
;; OWNER rc-input-claude
;; CONTEXT: bsp_only
; ============================================================================
; gui/help_view.asm — RCQ-38 offline help H2: the native Help surface
; (PLAN_HELP_H2_SURFACE_20261011.md 6b546dd5; root 2026-10-11 04:24:42).
;
; One read-only window, Help (gui/forms/help.frm, registry row offline_help):
; a `helptext` view plus three .frm buttons, Contents, Previous and Next. The
; view shows the Contents (the help's page titles) or one page (its title and
; blocks, scrolled a whole block at a time). Start/Summon lists the row; Win+F1
; opens it on the owner's hand (gui/input_route). There is no Help on the lock
; screen in RC1 (root Q1).
;
; PAINTING (t6). The generated Commands page uses l10n_native_wrap; existing
; help text reaches the screen through rc-boot's two H1b
; entries, l10n_help_paint / l10n_help_rows (gui/l10n_paint): this module
; passes (page, block) and never holds a pointer to help text or a parameter
; value. l10n_help_rows is the same wrap with nothing drawn, so the layout here
; and the paint never disagree.
;
; WHOLE PAGES. A page is shown only when every one of its blocks can be shown
; whole at the view's live width and height; otherwise the view shows one native
; line, hv_s_unavailable, and nothing of that page. The same line shows while no
; valid help exists (l10n_help_page_count 0). A page never shows a cut block.
;
; READ-ONLY. The view writes only its own hv_* state: no setting, file, verb or
; network. A key or a click only navigates, so an injected one needs no origin
; gate (rc-sec classifies the start_programs route). WIDGETSET navigate routes
; only named navigation keys through that same handler; content writes stay refused.
;
; KEYS (the Help window focused; the view itself is not a focus stop, so focus
; rests on the buttons and these keys act from any of them; Tab stays the kit's):
;   Contents: Up/Down move the selection, PgUp/Home the first title, PgDn/End
;             the last, Enter opens the selected page
;   Page:     Up/Down scroll one block, PgUp/PgDn one view, Home the title, End
;             the last position that shows the final block, Left/Right the
;             previous/next page (clamped, no wrap), Esc/Backspace the Contents
;             with the selection on this page
;   Enter (on a page) and Space activate the focused button.
; Buttons: Contents shows the Contents; Previous/Next turn the page, or on the
; Contents move the selection. A click on a Contents title opens that page.
; ============================================================================

HV_W_VIEW       equ 0                   ; hv_ids: help.frm declaration order
HV_W_CONTENTS   equ 1
HV_W_PREV       equ 2
HV_W_NEXT       equ 3
HV_W_COUNT      equ 4
HV_INSET_X      equ 8                   ; text inset inside the view, left and right
HV_INSET_Y      equ 4                   ; top and bottom
HV_CELL_PX      equ 8                   ; an 8x16 cell (l10n_paint's L10N_ROW_PX rows)
HV_ROW_PX       equ 16
HV_MARK_CELLS   equ 2                   ; the right column for the ^ / v markers, and a gap
HV_PREFIX_CELLS equ 3                   ; "1. " before a Contents title
HV_MIN_CELLS    equ HV_PREFIX_CELLS + 8 ; narrower than this shows only the native line
HV_ITEMS_MAX    equ COMMAND_CATALOG_BLOCKS + 1                  ; a page's title + blocks; more is never laid out
HV_FG           equ GUI_TOK_LABEL_TEXT
HV_BG           equ GUI_TOK_WINDOW_BODY
HV_SEL_FG       equ GUI_TOK_CONTROL_TEXT
HV_SEL_BG       equ GUI_TOK_SELECTION
; The native line's message id. Its catalog record (relops DATA, provisional id
; 4055, key site.2167fdac08f9b6b6169d078c) lands with H2; until then 0 resolves
; to nothing and l10n_paint_wrap paints the English below, escaped and wrapped.
HV_UNAVAILABLE_ID equ L10N_ID_hv_s_unavailable

%if L10N_HELP_PAGES + 1 > 9
%error "the page indicator and the Contents numbers are one digit"
%endif

; ---------------------------------------------------------------------------
; help_view_init(): register the `helptext` type (after every shipped type, so
; no type number moves). Called once from start_programs_init. -> EAX 0, or 1
; when the type table is full (Help then never loads: unknown_widget).
; Clobbers caller-saved registers.
; ---------------------------------------------------------------------------
help_view_init:
    sub  rsp, 8
    lea  rdi, [rel hv_str_type]
    lea  rsi, [rel help_view_draw]
    lea  rdx, [rel help_view_hit]
    lea  rcx, [rel help_view_set]
    lea  r8,  [rel help_view_get]       ; state: bounded navigation; value/text: form token
    mov  r9, (348 << 32) | 568
    call wgt_type_register
    mov  [rel help_view_type], eax
    add  rsp, 8
    cmp  eax, -1
    je   .full
    xor  eax, eax
    ret
.full:
    mov  eax, 1
    ret

; WIDGETSET <view> navigate <key>: navigation, never a content write.
; Uses the existing exact-live-instance read validation, then the same native
; Help key handler. The registered WIDGETSET command owns caller/host authority.
; Keys are named below; no key is sent to the shared ring or another window.
; -> EAX 0 on accepted navigation, 1 for an unsupported field/key/live instance.
help_view_set:
    push rbx
    push r12
    push r13
    mov  r12d, edi
    mov  r13, rdx
    lea  rdi, [rel hv_s_navigate]
    call strcmp
    test eax, eax
    jnz  .bad
    lea  rbx, [rel hv_nav_keys]
.find:
    mov  rdi, rbx
    mov  rsi, r13
    call strcmp
    test eax, eax
    jz   .key
    add  rbx, 16
    cmp  qword [rbx], 0
    jne  .find
.bad:
    mov  eax, 1
    jmp  .out
.key:
    call sp_help_scan                   ; same form-owned scan as native keys/clicks
    mov  edi, r12d
    lea  rsi, [rel hv_s_state_field]
    call help_view_get
    test rax, rax
    jz   .bad
    mov  eax, [rbx + 8]
    mov  edi, r12d
    call help_view_key
    xor  eax, 1                        ; native taken=1 -> setter accepted=0
.out:
    pop  r13
    pop  r12
    pop  rbx
    ret

; ---------------------------------------------------------------------------
; WIDGETGET <id> state: passive navigation for this exact live Help instance.
; page=contents or a zero-based page; selected/first are zero-based; pages=0
; means no usable pack. Contents reports first=0 (retained page scroll is idle).
; This is navigation state, not a paint/content result.
; No rebind, navigation, resource mutation or authority follows from a read.
; value/text retain the original form token through the kit getter.
help_view_get:
    cmp  byte [rsi], 's'
    jne  .token
    cmp  byte [rsi + 1], 't'
    jne  .token
    cmp  byte [rsi + 2], 'a'
    jne  .token
    cmp  byte [rsi + 3], 't'
    jne  .token
    cmp  byte [rsi + 4], 'e'
    jne  .token
    cmp  byte [rsi + 5], 0
    jne  .token
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov  ebx, edi
    cmp  byte [rel hv_live], 1
    jne  .bad
    cmp  byte [rel session_locked], SESSION_LOCKED
    je   .bad
    cmp  edi, [rel hv_ids + HV_W_VIEW * 4]
    jne  .bad
    call wgt_birth_lifetime
    test rax, rax
    jz   .bad
    cmp  rax, [rel hv_birth]
    jne  .bad
    lea  ecx, [rbx + 1]
    cmp  ecx, [rel hv_view]
    jne  .bad
    mov  edi, ebx
    call wgt_slot_ptr
    mov  ecx, [rel help_view_type]
    cmp  ecx, -1
    je   .bad
    inc  ecx
    cmp  [rax + WGI_TYPE], ecx
    jne  .bad
    mov  edi, [rel hv_slot]
    cmp  [rax + WGI_WIN], edi
    jne  .bad
    call wmx_window_id
    test eax, eax
    jz   .bad
    cmp  eax, [rel hv_host]
    jne  .bad
    call hv_help_page_count
    mov  r12d, eax
    mov  r13d, [rel hv_page]
    mov  r14d, [rel hv_sel]
    mov  r15d, [rel hv_first]
    test eax, eax
    jz   .empty
    cmp  r14d, eax
    jae  .bad
    cmp  r13d, -1
    je   .contents
    cmp  r13d, eax
    jae  .bad
    mov  edi, r13d
    call hv_help_page
    test eax, eax
    jz   .bad
    cmp  ecx, HV_ITEMS_MAX
    jae  .bad
    cmp  r15d, ecx                     ; title=0, final block=block count
    ja   .bad
    jmp  .emit
.empty:
    test r14d, r14d
    jnz  .bad
    cmp  r13d, -1
    jne  .bad
.contents:
    cmp  r15d, HV_ITEMS_MAX
    jae  .bad
    xor  r15d, r15d                    ; Contents has no first content block
.emit:
    lea  rbx, [rel hv_state_buf]
    mov  rdi, rbx
    lea  rsi, [rel hv_s_state]
    call hv_state_put_str
    cmp  r13d, -1
    jne  .page
    lea  rsi, [rel hv_s_contents]
    call hv_state_put_str
    jmp  .selection
.page:
    mov  eax, r13d
    call hv_state_put_dec
.selection:
    lea  rsi, [rel hv_s_selected]
    call hv_state_put_str
    mov  eax, r14d
    call hv_state_put_dec
    lea  rsi, [rel hv_s_first]
    call hv_state_put_str
    mov  eax, r15d
    call hv_state_put_dec
    lea  rsi, [rel hv_s_pages]
    call hv_state_put_str
    mov  eax, r12d
    call hv_state_put_dec
    mov  byte [rdi], 0
    mov  rax, rbx
    jmp  .out
.bad:
    xor  eax, eax
.out:
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret
.token:
    jmp  help_view_get_text

; Read public Help content through the same native widget getter. Fields are
; title, blocks, block:<zero-based decimal>. On Contents, blocks are the page
; titles; on a page, its resource/native blocks. No navigation or paint occurs.
; value/text retain the original form token. Every new field first uses the
; exact state getter's live/birth/window/type/lock admission above.
help_view_get_text:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov  r12d, edi
    mov  r13, rsi
    xor  ebx, ebx                      ; title
    lea  rdi, [rel hv_s_title_field]
    call strcmp
    test eax, eax
    jz   .admit
    inc  ebx                           ; blocks
    lea  rdi, [rel hv_s_blocks_field]
    mov  rsi, r13
    call strcmp
    test eax, eax
    jz   .admit
    lea  rdi, [rel hv_s_block_prefix]
    mov  rsi, r13
    mov  ecx, 6
.prefix:
    mov  al, [rsi]
    cmp  al, [rdi]
    jne  .token
    inc  rsi
    inc  rdi
    dec  ecx
    jnz  .prefix
    mov  ebx, 2                        ; block:<index>
    xor  r14d, r14d
    cmp  byte [rsi], 0
    je   .bad
.index:
    movzx eax, byte [rsi]
    test eax, eax
    jz   .admit
    sub  eax, '0'
    cmp  eax, 9
    ja   .bad
    cmp  r14d, 6553                    ; bounded before multiply/add
    ja   .bad
    imul r14d, r14d, 10
    add  r14d, eax
    cmp  r14d, 65535
    ja   .bad
    inc  rsi
    jmp  .index
.admit:
    mov  edi, r12d
    lea  rsi, [rel hv_s_state_field]
    call help_view_get
    test rax, rax
    jz   .bad
    call hv_help_page_count
    mov  ebp, eax
    test eax, eax
    jz   .unavailable
    mov  r15d, [rel hv_page]
    cmp  r15d, -1
    je   .contents
    mov  edi, r15d
    call hv_help_page
    test eax, eax
    jz   .bad
    mov  ebp, ecx
    cmp  ebx, 1
    je   .count
    mov  esi, -1
    test ebx, ebx
    jz   .record
    cmp  r14d, ebp
    jae  .bad
    mov  esi, r14d
    jmp  .record
.contents:
    cmp  ebx, 1
    je   .count
    test ebx, ebx
    jz   .contents_title
    cmp  r14d, ebp
    jae  .bad
    mov  r15d, r14d
    mov  esi, -1
.record:
    mov  edi, r15d
    call hv_help_is_commands
    test eax, eax
    jnz  .native
    mov  edi, r15d
    lea  r8, [rel hv_text_buf]
    mov  ecx, 1025
    call l10n_help_copy                 ; exact trusted painter composition
    test eax, eax
    js   .bad
    lea  rax, [rel hv_text_buf]
    jmp  .out
.native:
    mov  edi, esi
    call command_catalog_block_text    ; same generated block as native paint
    test rsi, rsi
    jz   .bad
    lea  rdi, [rel hv_text_buf]
    xor  ecx, ecx
.native_size:
    cmp  ecx, 1024
    ja   .bad
    cmp  byte [rsi + rcx], 0
    je   .native_copy
    inc  ecx
    jmp  .native_size
.native_copy:
    xor  edx, edx
.native_byte:
    mov  al, [rsi + rdx]
    mov  [rdi + rdx], al
    inc  edx
    test al, al
    jnz  .native_byte
    mov  rax, rdi
    jmp  .out
.count:
    lea  rdi, [rel hv_text_buf]
    push rdi
    mov  eax, ebp
    call hv_state_put_dec
    mov  byte [rdi], 0
    pop  rax
    jmp  .out
.unavailable:
    cmp  ebx, 1
    je   .count                         ; no pack has zero content blocks
    test ebx, ebx
    jnz  .bad
    lea  rax, [rel hv_s_unavailable]
    jmp  .out
.contents_title:
    lea  rax, [rel hv_s_contents_title]
    jmp  .out
.token:
    mov  edi, r12d
    mov  rsi, r13
    call wgt_label_get
    jmp  .out
.bad:
    xor  eax, eax
.out:
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbp
    pop  rbx
    ret

; Only fixed protocol literals and bounded unsigned integers enter the 96-byte
; scratch (maximum 75 bytes including NUL, even for ten-digit u32 numbers).
hv_state_put_str:
    mov  al, [rsi]
    test al, al
    jz   .out
    mov  [rdi], al
    inc  rsi
    inc  rdi
    jmp  hv_state_put_str
.out:
    ret

hv_state_put_dec:
    mov  r8d, 10
    xor  ecx, ecx
.div:
    xor  edx, edx
    div  r8d
    add  dl, '0'
    push rdx
    inc  ecx
    test eax, eax
    jnz  .div
.put:
    pop  rdx
    mov  [rdi], dl
    inc  rdi
    dec  ecx
    jnz  .put
    ret

; ---------------------------------------------------------------------------
; help_view_hit(EDI widget id, ESI x, EDX y) -> EAX 1 inside its rectangle.
; WT_HIT records the point for the following Contents click hook.
help_view_hit:
    mov  [rel hv_hit_x], esi
    mov  [rel hv_hit_y], edx
    jmp  wgt_rect_hittest

; hv_bind(EDI view widget id): navigation belongs to this exact allocator
; birth, not a slot number that a closed/reopened form can reuse. No widget
; field is changed. An unavailable/retired identity retains no navigation.
hv_bind:
    push rdi
    call wgt_birth_lifetime
    pop  rdi
    test rax, rax
    jz   .none
    push rax                          ; keep the full allocator birth
    push rdi
    call wgt_slot_ptr
    mov  edi, [rax + WGI_WIN]
    call wmx_window_id
    pop  rdi
    mov  edx, eax
    pop  rax
    test edx, edx
    jz   .none
    lea  ecx, [rdi + 1]
    cmp  ecx, [rel hv_view]
    jne  .bind
    cmp  rax, [rel hv_birth]
    jne  .bind
    cmp  edx, [rel hv_host]
    je   .out
.bind:
    mov  [rel hv_view], ecx
    mov  [rel hv_birth], rax
    mov  [rel hv_host], edx
.reset:
    mov  dword [rel hv_page], -1
    mov  dword [rel hv_first], 0
    mov  dword [rel hv_sel], 0
.out:
    ret
.none:
    mov  dword [rel hv_view], 0
    mov  qword [rel hv_birth], 0
    mov  dword [rel hv_host], 0
    jmp  .reset

; hv_geom(EDI view widget id) -> EAX 1 and hv_gx/gy (text origin), hv_gcells /
; hv_grows (the text area: cells less the marker column, rows less the status
; row), hv_acells/hv_arows (the whole inset area); EAX 0 when the view is too
; small for any text. From the LIVE rectangle on every call. Clobbers
; caller-saved registers.
hv_geom:
    call wgt_slot_ptr
    mov  rdx, rax
    mov  ecx, [rdx + WGI_X]
    add  ecx, HV_INSET_X
    mov  [rel hv_gx], ecx
    mov  ecx, [rdx + WGI_Y]
    add  ecx, HV_INSET_Y
    mov  [rel hv_gy], ecx
    mov  eax, [rdx + WGI_W]
    sub  eax, 2 * HV_INSET_X
    jle  .small
    shr  eax, 3                         ; / HV_CELL_PX
    mov  [rel hv_acells], eax
    sub  eax, HV_MARK_CELLS
    cmp  eax, HV_MIN_CELLS
    jl   .small
    mov  [rel hv_gcells], eax
    mov  eax, [rdx + WGI_H]
    sub  eax, 2 * HV_INSET_Y
    jle  .small
    shr  eax, 4                         ; / HV_ROW_PX
    mov  [rel hv_arows], eax
    dec  eax                            ; the status row
    cmp  eax, 1
    jl   .small
    mov  [rel hv_grows], eax
    mov  eax, 1
    ret
.small:
    xor  eax, eax
    ret

; hv_measure(EDI page) -> EAX the page's items (title + blocks) with their rows
; at hv_gcells in hv_h[]; -1 when an item cannot be shown whole at the view's
; size (l10n_help_rows -1, or taller than hv_grows) or the page is out of range.
; Clobbers caller-saved registers.
hv_measure:
    push rbx
    push r12
    push r13
    mov  r12d, edi
    call hv_help_page                 ; EAX title id, ECX blocks (0, 0: none)
    test eax, eax
    jz   .bad
    lea  r13d, [rcx + 1]                ; items
    cmp  r13d, HV_ITEMS_MAX
    ja   .bad
    cmp  r13d, 16                      ; existing resource pages retain their cap
    jbe  .size_ok
    mov  edi, r12d
    call hv_help_is_commands
    test eax, eax
    jz   .bad
.size_ok:
    xor  ebx, ebx
.item:
    cmp  ebx, r13d
    jae  .done
    mov  edi, r12d
    lea  esi, [rbx - 1]                 ; item 0 is the title (-1)
    mov  r10d, [rel hv_gcells]
    call hv_help_rows
    test eax, eax
    jle  .bad                           ; -1, or a record of no rows
    cmp  eax, [rel hv_grows]
    jg   .bad                           ; taller than the view: never whole
    lea  rcx, [rel hv_h]
    mov  [rcx + rbx * 4], eax
    inc  ebx
    jmp  .item
.done:
    mov  eax, r13d
    jmp  .out
.bad:
    mov  eax, -1
.out:
    pop  r13
    pop  r12
    pop  rbx
    ret

; hv_fit(EDI first item, EDX items) -> EAX the item after the last one that fits
; whole in hv_grows rows from that first item (a blank row after each). Uses
; hv_h[]. Clobbers RAX, RCX, RSI, R8.
hv_fit:
    xor  ecx, ecx                       ; rows used
    mov  eax, edi
    lea  r8, [rel hv_h]
.next:
    cmp  eax, edx
    jae  .out
    mov  esi, ecx
    add  esi, [r8 + rax * 4]
    cmp  esi, [rel hv_grows]
    jg   .out
    lea  ecx, [rsi + 1]
    inc  eax
    jmp  .next
.out:
    ret

; hv_last_first(EDX items) -> EAX the smallest first item that still shows the
; final one (End, and the clamp for every scroll). Uses hv_h[]. Clobbers RAX,
; RCX, RSI.
hv_last_first:
    lea  eax, [rdx - 1]
    lea  rsi, [rel hv_h]
    mov  ecx, [rsi + rax * 4]           ; rows from the first shown to the end
.back:
    test eax, eax
    jz   .out
    push rcx
    add  ecx, [rsi + rax * 4 - 4]
    inc  ecx                            ; the blank row between
    cmp  ecx, [rel hv_grows]
    pop  rcx
    jg   .out
    add  ecx, [rsi + rax * 4 - 4]
    inc  ecx
    dec  eax
    jmp  .back
.out:
    ret

; hv_contents(void) -> EAX 1 and hv_crow[r] / hv_cn[r] (first row, rows) of each
; title at hv_gcells - HV_PREFIX_CELLS; EAX 0 when there is no valid help or the
; titles do not fit whole in hv_grows. Clobbers caller-saved registers.
hv_contents:
    push rbx
    push r12
    push r13
    call hv_help_page_count
    mov  r13d, eax
    test eax, eax
    jz   .bad
    xor  ebx, ebx                       ; title
    xor  r12d, r12d                     ; row
.title:
    cmp  ebx, r13d
    jae  .ok
    mov  edi, ebx
    mov  esi, -1
    mov  r10d, [rel hv_gcells]
    sub  r10d, HV_PREFIX_CELLS
    call hv_help_rows
    test eax, eax
    jle  .bad
    lea  ecx, [r12 + rax]
    cmp  ecx, [rel hv_grows]
    jg   .bad
    lea  rdx, [rel hv_crow]
    mov  [rdx + rbx * 4], r12d
    lea  rdx, [rel hv_cn]
    mov  [rdx + rbx * 4], eax
    mov  r12d, ecx
    inc  ebx
    jmp  .title
.ok:
    mov  eax, 1
    jmp  .out
.bad:
    xor  eax, eax
.out:
    pop  r13
    pop  r12
    pop  rbx
    ret

; ---------------------------------------------------------------------------
; help_view_draw(EDI widget id): the type's WT_DRAW, inside the kit's window
; draw. Fills its rectangle, then the Contents, the page, or the native line.
; Everything it paints lies inside the view. Preserves the callee-saved
; registers (the kit's DRAW ABI).
; ---------------------------------------------------------------------------
help_view_draw:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub  rsp, 24
    mov  r12d, edi
    call hv_bind
    mov  edi, r12d
    call wgt_slot_ptr
    mov  r8d, [rax + WGI_X]
    mov  r9d, [rax + WGI_Y]
    mov  r10d, [rax + WGI_W]
    mov  r11d, [rax + WGI_H]
    mov  ebx, HV_BG
    call wgt_fill_rect
    mov  edi, r12d
    call hv_geom
    test eax, eax
    jz   .out                           ; too small for one line: the fill only
    cmp  dword [rel hv_page], -1
    je   .contents
    ; ---- a page ----
    mov  edi, [rel hv_page]
    call hv_measure
    test eax, eax
    js   .unavailable
    mov  r13d, eax                      ; items
    mov  edx, r13d
    call hv_last_first
    cmp  [rel hv_first], eax
    jle  .first_ok
    mov  [rel hv_first], eax            ; re-clamped after a resize
.first_ok:
    mov  r14d, [rel hv_first]           ; item
    xor  r15d, r15d                     ; row
.paint:
    cmp  r14d, r13d
    jae  .painted
    lea  rcx, [rel hv_h]
    mov  ebp, [rcx + r14 * 4]           ; its rows
    lea  eax, [r15 + rbp]
    cmp  eax, [rel hv_grows]
    jg   .painted                       ; the first one that does not fit whole
    mov  edi, [rel hv_page]
    lea  esi, [r14 - 1]
    mov  r8d, [rel hv_gx]
    mov  r9d, r15d
    shl  r9d, 4
    add  r9d, [rel hv_gy]
    mov  ebx, HV_FG
    mov  ecx, HV_BG
    mov  r10d, [rel hv_gcells]
    mov  r11d, ebp
    call hv_help_paint
    test eax, eax
    jz   .unavailable_refill            ; measured whole, not painted: never a partial page
    lea  r15d, [r15 + rbp + 1]
    inc  r14d
    jmp  .paint
.painted:
    mov  [rsp], r14d                    ; the first item not shown
    ; markers in the right column: ^ above, v below
    mov  r8d, [rel hv_acells]
    dec  r8d
    shl  r8d, 3
    add  r8d, [rel hv_gx]
    cmp  dword [rel hv_first], 0
    je   .no_up
    mov  r9d, [rel hv_gy]
    mov  edx, '^'
    mov  ebx, HV_FG
    mov  ecx, HV_BG
    call wgt_draw_glyph
.no_up:
    cmp  [rsp], r13d
    jae  .no_down
    mov  r9d, [rel hv_grows]
    dec  r9d
    shl  r9d, 4
    add  r9d, [rel hv_gy]
    mov  edx, 'v'
    mov  ebx, HV_FG
    mov  ecx, HV_BG
    call wgt_draw_glyph
.no_down:
    ; the page indicator "p/N", right-aligned on the status row
    mov  r9d, [rel hv_grows]
    shl  r9d, 4
    add  r9d, [rel hv_gy]
    mov  r8d, [rel hv_acells]
    sub  r8d, 3
    shl  r8d, 3
    add  r8d, [rel hv_gx]
    mov  ebx, HV_FG
    mov  ecx, HV_BG
    mov  edx, [rel hv_page]
    add  edx, '1'
    call wgt_draw_glyph
    add  r8d, HV_CELL_PX
    mov  edx, '/'
    call wgt_draw_glyph
    add  r8d, HV_CELL_PX
    call hv_help_page_count
    lea  edx, [rax + '0']
    mov  ebx, HV_FG
    mov  ecx, HV_BG
    call wgt_draw_glyph
    jmp  .out

.contents:
    call hv_contents
    test eax, eax
    jz   .unavailable
    call hv_help_page_count
    mov  r13d, eax
    mov  eax, [rel hv_sel]
    cmp  eax, r13d
    jb   .sel_ok
    lea  eax, [r13 - 1]
    mov  [rel hv_sel], eax
.sel_ok:
    xor  r14d, r14d                     ; title
.title:
    cmp  r14d, r13d
    jae  .out
    lea  rax, [rel hv_crow]
    mov  r9d, [rax + r14 * 4]
    shl  r9d, 4
    add  r9d, [rel hv_gy]
    lea  rax, [rel hv_cn]
    mov  ebp, [rax + r14 * 4]           ; its rows
    mov  ebx, HV_FG
    mov  r15d, HV_BG
    cmp  r14d, [rel hv_sel]
    jne  .colours
    mov  r8d, [rel hv_gx]               ; the selected title: the selection strip
    mov  r10d, [rel hv_gcells]
    shl  r10d, 3
    mov  r11d, ebp
    shl  r11d, 4
    mov  ebx, HV_SEL_BG
    call wgt_fill_rect
    mov  ebx, HV_SEL_FG
    mov  r15d, HV_SEL_BG
.colours:
    mov  r8d, [rel hv_gx]
    lea  edx, [r14 + '1']
    mov  ecx, r15d
    call wgt_draw_glyph
    add  r8d, HV_CELL_PX
    mov  edx, '.'
    call wgt_draw_glyph
    add  r8d, 2 * HV_CELL_PX
    mov  edi, r14d
    mov  esi, -1
    mov  ecx, r15d
    mov  r10d, [rel hv_gcells]
    sub  r10d, HV_PREFIX_CELLS
    mov  r11d, ebp
    call hv_help_paint
    test eax, eax
    jz   .unavailable_refill
    inc  r14d
    jmp  .title

.unavailable_refill:
    mov  edi, r12d
    call wgt_slot_ptr
    mov  r8d, [rax + WGI_X]
    mov  r9d, [rax + WGI_Y]
    mov  r10d, [rax + WGI_W]
    mov  r11d, [rax + WGI_H]
    mov  ebx, HV_BG
    call wgt_fill_rect
.unavailable:
    mov  edi, HV_UNAVAILABLE_ID
    lea  rsi, [rel hv_s_unavailable]
    mov  r8d, [rel hv_gx]
    mov  r9d, [rel hv_gy]
    mov  ebx, HV_FG
    mov  ecx, HV_BG
    mov  r10d, [rel hv_acells]
    mov  r11d, [rel hv_arows]
    call l10n_paint_wrap
.out:
    add  rsp, 24
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbp
    pop  rbx
    ret

; hv_repaint(): the view, after a key or click changed what it shows.
; Clobbers caller-saved registers.
hv_repaint:
    mov  edi, [rel hv_ids + HV_W_VIEW * 4]
    jmp  wgt_draw_id

; hv_open_page(EDI page): show that page from its title. Touches memory only.
hv_open_page:
    mov  [rel hv_page], edi
    mov  dword [rel hv_first], 0
    ret

; hv_to_contents(): the Contents, the selection on the page that was shown.
; Touches memory only.
hv_to_contents:
    mov  eax, [rel hv_page]
    cmp  eax, -1
    je   .out
    mov  [rel hv_sel], eax
    mov  dword [rel hv_page], -1
.out:
    ret

; hv_step(ESI -1 or +1): Previous / Next. A page turns (clamped, no wrap, from
; its title); on the Contents the selection moves. Clobbers caller-saved.
hv_step:
    push rbx
    mov  ebx, esi
    call hv_help_page_count
    mov  ecx, [rel hv_page]
    cmp  ecx, -1
    jne  .page
    mov  ecx, [rel hv_sel]
    add  ecx, ebx
    js   .out
    cmp  ecx, eax
    jae  .out
    mov  [rel hv_sel], ecx
    jmp  .out
.page:
    add  ecx, ebx
    js   .out
    cmp  ecx, eax
    jae  .out
    mov  edi, ecx
    call hv_open_page
.out:
    pop  rbx
    ret

; hv_button(EDI widget id) -> EAX 1 when it is one of Help's buttons (and it
; acted). Clobbers caller-saved registers.
hv_button:
    cmp  edi, [rel hv_ids + HV_W_CONTENTS * 4]
    je   .contents
    mov  esi, -1
    cmp  edi, [rel hv_ids + HV_W_PREV * 4]
    je   .step
    mov  esi, 1
    cmp  edi, [rel hv_ids + HV_W_NEXT * 4]
    je   .step
    xor  eax, eax
    ret
.contents:
    call hv_to_contents
    mov  eax, 1
    ret
.step:
    sub  rsp, 8
    call hv_step
    add  rsp, 8
    mov  eax, 1
    ret

; ---------------------------------------------------------------------------
; help_view_key(EDI focused widget id, EAX key) -> EAX 1 taken. Called from
; start_programs' key filter after sp_help_scan; a key acts only while Help is
; live, the session is unlocked and the focused widget is in Help's window.
; Clobbers caller-saved registers.
; ---------------------------------------------------------------------------
help_view_key:
    push rbx
    push r12
    push r13
    mov  ebx, edi
    mov  r12d, eax
    cmp  byte [rel hv_live], 1
    jne  .no
    cmp  byte [rel session_locked], SESSION_LOCKED
    je   .no
    cmp  ebx, [rel wgt_count]
    jae  .no
    mov  edi, ebx
    call wgt_slot_ptr
    mov  ecx, [rel hv_slot]
    cmp  [rax + WGI_WIN], ecx
    jne  .no
    mov  edi, [rel hv_ids + HV_W_VIEW * 4]
    call hv_bind
    cmp  r12d, ' '
    je   .press
    cmp  dword [rel hv_page], -1
    jne  .page
    ; ---- Contents ----
    call hv_help_page_count
    lea  r13d, [rax - 1]                ; the last title (-1: no help, navigation does nothing)
    mov  ecx, [rel hv_sel]
    cmp  r12d, GUI_KEY_UP
    je   .sel_up
    cmp  r12d, GUI_KEY_DOWN
    je   .sel_down
    cmp  r12d, GUI_KEY_HOME
    je   .sel_first
    cmp  r12d, GUI_KEY_PGUP
    je   .sel_first
    cmp  r12d, GUI_KEY_END
    je   .sel_last
    cmp  r12d, GUI_KEY_PGDN
    je   .sel_last
    cmp  r12d, GUI_KEY_ENTER
    je   .sel_open
    jmp  .nav_keys
.sel_up:
    test ecx, ecx
    jz   .nav_taken
    dec  ecx
    jmp  .sel_set
.sel_down:
    cmp  ecx, r13d
    jge  .nav_taken
    inc  ecx
    jmp  .sel_set
.sel_first:
    xor  ecx, ecx
    jmp  .sel_set
.sel_last:
    test r13d, r13d
    js   .nav_taken
    mov  ecx, r13d
.sel_set:
    mov  [rel hv_sel], ecx
    jmp  .changed
.sel_open:
    test r13d, r13d
    js   .nav_taken
    mov  edi, ecx
    call hv_open_page
    jmp  .changed
    ; ---- a page ----
.page:
    cmp  r12d, GUI_KEY_ENTER
    je   .press
    cmp  r12d, GUI_KEY_LEFT
    je   .prev
    cmp  r12d, GUI_KEY_RIGHT
    je   .next
    cmp  r12d, GUI_KEY_ESC
    je   .back
    cmp  r12d, GUI_KEY_BACKSPACE
    je   .back
    cmp  r12d, GUI_KEY_UP
    je   .scroll
    cmp  r12d, GUI_KEY_DOWN
    je   .scroll
    cmp  r12d, GUI_KEY_PGUP
    je   .scroll
    cmp  r12d, GUI_KEY_PGDN
    je   .scroll
    cmp  r12d, GUI_KEY_HOME
    je   .scroll
    cmp  r12d, GUI_KEY_END
    je   .scroll
    jmp  .no
.prev:
    mov  esi, -1
    call hv_step
    jmp  .changed
.next:
    mov  esi, 1
    call hv_step
    jmp  .changed
.back:
    call hv_to_contents
    jmp  .changed
.scroll:
    mov  edi, [rel hv_ids + HV_W_VIEW * 4]
    call hv_geom
    test eax, eax
    jz   .nav_taken
    mov  edi, [rel hv_page]
    call hv_measure
    test eax, eax
    js   .nav_taken                     ; the native line: nothing to scroll
    mov  r13d, eax                      ; items
    mov  edi, r12d
    mov  esi, r13d
    call hv_scroll
    jmp  .changed
.press:
    mov  edi, ebx
    call hv_button
    test eax, eax
    jz   .nav_taken                     ; Space / Enter elsewhere in Help: nothing
    jmp  .changed
.nav_keys:
    cmp  r12d, GUI_KEY_LEFT             ; on the Contents these navigate nothing
    je   .nav_taken
    cmp  r12d, GUI_KEY_RIGHT
    je   .nav_taken
    cmp  r12d, GUI_KEY_ESC
    je   .nav_taken
    cmp  r12d, GUI_KEY_BACKSPACE
    je   .nav_taken
    jmp  .no
.changed:
    call hv_repaint
.nav_taken:
    mov  eax, 1
    jmp  .out
.no:
    xor  eax, eax
.out:
    pop  r13
    pop  r12
    pop  rbx
    ret

; hv_scroll(EDI key, ESI items; hv_h[] measured at the live size): move
; hv_first, always inside [0, the last first]. Clobbers caller-saved.
hv_scroll:
    push rbx
    push r12
    push r13
    mov  ebx, edi
    mov  r12d, esi
    mov  edx, r12d
    call hv_last_first
    mov  r13d, eax                      ; the last first
    mov  ecx, [rel hv_first]
    cmp  ebx, GUI_KEY_HOME
    je   .home
    cmp  ebx, GUI_KEY_END
    je   .end
    cmp  ebx, GUI_KEY_UP
    je   .up
    cmp  ebx, GUI_KEY_DOWN
    je   .down
    cmp  ebx, GUI_KEY_PGDN
    je   .pgdn
    ; PgUp: the earliest first from which the view still reaches the item
    ; just above the current first
.pgup:
    test ecx, ecx
    jz   .set
    mov  ebx, ecx                       ; the current first
    lea  r13d, [rcx - 1]                ; must stay shown
.pgup_back:
    test r13d, r13d
    jz   .pgup_done
    lea  edi, [r13 - 1]
    mov  edx, r12d
    call hv_fit
    cmp  eax, ebx
    jb   .pgup_done                     ; from one earlier it would not reach that item
    dec  r13d
    jmp  .pgup_back
.pgup_done:
    mov  ecx, r13d
    jmp  .set
.pgdn:
    mov  edi, ecx
    mov  edx, r12d
    call hv_fit                         ; the first item not shown
    mov  ecx, eax
    jmp  .clamp
.home:
    xor  ecx, ecx
    jmp  .set
.end:
    mov  ecx, r13d
    jmp  .set
.up:
    test ecx, ecx
    jz   .set
    dec  ecx
    jmp  .set
.down:
    inc  ecx
.clamp:
    cmp  ecx, r13d
    jle  .set
    mov  ecx, r13d
.set:
    mov  [rel hv_first], ecx
    pop  r13
    pop  r12
    pop  rbx
    ret

; ---------------------------------------------------------------------------
; help_view_click(EDI widget id) -> EAX 1 handled. The kit's click hook route
; (start_programs_click, after sp_help_scan): a Contents title opens its page;
; Contents / Previous / Next act. Clobbers caller-saved registers.
; ---------------------------------------------------------------------------
help_view_click:
    push rbx
    mov  ebx, edi
    cmp  byte [rel hv_live], 1
    jne  .no
    cmp  byte [rel session_locked], SESSION_LOCKED
    je   .no
    mov  edi, [rel hv_ids + HV_W_VIEW * 4]
    call hv_bind
    cmp  ebx, [rel hv_ids + HV_W_VIEW * 4]
    je   .view
    mov  edi, ebx
    call hv_button
    test eax, eax
    jz   .out
    jmp  .changed
.view:
    cmp  dword [rel hv_page], -1
    jne  .taken                         ; a page: a click selects nothing
    mov  edi, ebx
    call hv_geom
    test eax, eax
    jz   .taken
    call hv_contents
    test eax, eax
    jz   .taken
    mov  eax, [rel hv_hit_y]
    sub  eax, [rel hv_gy]
    js   .taken
    shr  eax, 4                         ; the row under the press
    mov  r8d, eax
    mov  eax, [rel hv_hit_x]
    sub  eax, [rel hv_gx]
    js   .taken
    shr  eax, 3
    cmp  eax, [rel hv_gcells]
    jae  .taken                         ; the marker column is no title
    call hv_help_page_count
    xor  ecx, ecx
.find:
    cmp  ecx, eax
    jae  .taken
    lea  rdx, [rel hv_crow]
    mov  esi, r8d
    sub  esi, [rdx + rcx * 4]
    jb   .find_next
    lea  rdx, [rel hv_cn]
    cmp  esi, [rdx + rcx * 4]
    jb   .hit
.find_next:
    inc  ecx
    jmp  .find
.hit:
    mov  [rel hv_sel], ecx
    mov  edi, ecx
    call hv_open_page
.changed:
    call hv_repaint
.taken:
    mov  eax, 1
    jmp  .out
.no:
    xor  eax, eax
.out:
    pop  rbx
    ret

; The final page is native, generated command documentation. Existing pages
; keep their validated resource format and unavailable-pack guard. Navigation,
; sizing, whole-block painting and session lock handling are shared unchanged.
hv_help_page_count:
    call l10n_help_page_count
    test eax, eax
    jz   .out
    cmp  eax, L10N_HELP_PAGES
    ja   .bad
    inc  eax
.out:
    ret
.bad:
    xor  eax, eax
    ret

hv_help_is_commands:
    ; Preserve the page/block and paint geometry while querying the pack.
    push rdi
    call l10n_help_page_count
    pop  rdi
    test eax, eax
    jz   .no
    cmp  eax, L10N_HELP_PAGES
    ja   .no
    cmp  edi, eax
    sete al
    movzx eax, al
    ret
.no:
    xor  eax, eax
    ret

hv_help_page:
    call hv_help_is_commands
    test eax, eax
    jz   .old
    call command_catalog_block_count
    mov  ecx, eax
    mov  eax, 1                        ; native title exists; not a catalog ID
    ret
.old:
    call l10n_help_page
    ret

hv_help_rows:
    call hv_help_is_commands
    test eax, eax
    jz   .old
    push rdi
    push rsi
    mov  edi, esi
    call command_catalog_block_text
    test rsi, rsi
    jz   .bad
    push rdx
    push r11
    xor  edx, edx
    mov  r11d, -1
    call l10n_native_wrap
    pop  r11
    pop  rdx
    pop  rsi
    pop  rdi
    ret
.bad:
    pop  rsi
    pop  rdi
    mov  eax, -1
    ret
.old:
    call l10n_help_rows
    ret

hv_help_paint:
    call hv_help_is_commands
    test eax, eax
    jz   .old
    push rdi
    push rsi
    mov  edi, esi
    call command_catalog_block_text
    test rsi, rsi
    jz   .bad
    push rdx
    mov  edx, 1                        ; l10n's existing DRAW flag
    call l10n_native_wrap
    pop  rdx
    pop  rsi
    pop  rdi
    test eax, eax
    setg al
    movzx eax, al
    ret
.bad:
    pop  rsi
    pop  rdi
    xor  eax, eax
    ret
.old:
    call l10n_help_paint
    ret

; Fixed protocol navigation tokens (qword names include their NUL padding).
hv_s_navigate:    db "navigate", 0
hv_s_state_field: db "state", 0
hv_s_title_field: db "title", 0
hv_s_blocks_field: db "blocks", 0
hv_s_block_prefix: db "block:", 0
hv_s_contents_title: db "Contents", 0
hv_nav_keys:
    dq "up", GUI_KEY_UP
    dq "down", GUI_KEY_DOWN
    dq "home", GUI_KEY_HOME
    dq "end", GUI_KEY_END
    dq "pgup", GUI_KEY_PGUP
    dq "pgdn", GUI_KEY_PGDN
    dq "enter", GUI_KEY_ENTER
    dq "left", GUI_KEY_LEFT
    dq "right", GUI_KEY_RIGHT
    dq "esc", GUI_KEY_ESC
    dq "back", GUI_KEY_BACKSPACE
    dq "space", ' '
    dq 0, 0

; Machine-readable state fields; these are not displayed UI strings.
hv_s_state:       db "help page=", 0
hv_s_contents:    db "contents", 0
hv_s_selected:    db " selected=", 0
hv_s_first:       db " first=", 0
hv_s_pages:       db " pages=", 0
hv_str_type:       db "helptext", 0
hv_s_unavailable:  db "Offline help is not available in this build.", 0

%include "core/abi/wdata.inc"
%macro WDATA_BSS_gui_help_view 0
alignb 8
help_view_type:    resd 1               ; the registered type index (-1: none)
hv_ids:            resd HV_W_COUNT      ; the live Help window's widgets (sp_help_scan)
hv_slot:           resd 1               ; its WM slot
hv_view:           resd 1               ; the view id + 1 the state belongs to, 0 none
alignb 8
hv_birth:          resq 1               ; exact native allocator birth, 0 none
hv_host:           resd 1               ; stamped WM identity captured with birth
hv_state_buf:      resb 96              ; passive machine-readable state scratch
hv_text_buf:       resb 1025            ; one bounded composed public Help block
hv_page:           resd 1               ; -1 the Contents, else the page shown
hv_first:          resd 1               ; the first item shown (0 = the title)
hv_sel:            resd 1               ; the selected Contents title
hv_hit_x:          resd 1               ; the last press inside the view
hv_hit_y:          resd 1
hv_gx:             resd 1               ; hv_geom
hv_gy:             resd 1
hv_gcells:         resd 1
hv_grows:          resd 1
hv_acells:         resd 1
hv_arows:          resd 1
hv_h:              resd HV_ITEMS_MAX    ; rows of each item of the measured page
hv_crow:           resd L10N_HELP_PAGES + 1 ; each Contents title's first row
hv_cn:             resd L10N_HELP_PAGES + 1 ; and its rows
hv_live:           resb 1               ; 1 while the whole Help form is open
%endmacro
WDATA_BSS_DEFER WDATA_BSS_gui_help_view
