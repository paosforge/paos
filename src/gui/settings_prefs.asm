;; MODULE gui/settings_prefs
;; LAYER 6
;; EXPORTS settings_prefs_declare, settings_prefs_reply_retire, settings_prefs_show, settings_prefs_click, settings_prefs_key, settings_prefs_tick, stp_ids, stp_slot, stp_live, stp_pending, stp_page
;; IMPORTS gui/lock_keyboard, gui/accessibility, gui/widget, gui/wm_pointer, gui/window, gui/command_gui, gui/clock_prefs, gui/kbd_prefs, gui/lang_prefs, gui/config_prefs, gui/input_route, sec/session, sec/principal, svc/command, svc/command_auth, dev/input/ps2, gui/form_loader, gui/wallpaper_prefs, gui/start_programs
;; CAPS CAP_GUI
;; OWNER saga:msi_start_programs_settings
; ============================================================================
; gui/settings_prefs.asm — RCQ-17: the Settings Preferences area applies,
; cancels and resets the display time zone, and the choice is saved.
;
; Settings (form row 16, gui/forms/settings.frm) shows one radio list: the
; pinned named zones in window.asm clock_zone_names id order (UTC, Phoenix,
; New_York), then Fixed, the legacy fixed offset (TZSET <minutes>; shipped
; default -420). Apply, Cancel and Reset follow it. gui/start_programs.asm finds
; the live window's widgets (declaration order -> stp_ids, stp_live) and chains
; its click hook, key filter and idle tick here. This module is the behaviour:
;   Apply   the chosen zone takes effect through the check TZSET uses
;           (clock_zone_select: a seeded wall outside the pinned rule interval
;           refuses and nothing changes) and is saved the way TZSET saves it
;           (clock_prefs_persist: the MACed PaOSClockPrefs record, written only
;           when the zone changed, then read back). Fixed keeps the fixed offset
;           already in force.
;   Cancel  the list shows the zone in force again. Nothing is written.
;   Reset   the shipped default (fixed UTC-07:00) is applied and saved.
; The status line says what happened: Current / Saved / Unchanged <zone>, or
; that the zone applies until restart only (no store this boot), or that the
; save failed (the zone still applies), or the refusal.
; Clicks and keys only record the action. The idle tick performs it after the
; input path has unwound, as the power confirmation does. Nothing is recorded
; or performed while the session is locked, and only the owner changes the
; zone (TZSET is owner-signed). Apply and Reset carry the authority of the
; local login session that pressed them, never the execution principal:
; principal_current is the identity of whatever request or frame is running
; (an SSH or SYSTEM frame; before fe22ce76e also every owner-signed AUTH1
; request, RCQ-17 QEMU be387a90), so it says nothing about who is at the
; keyboard. The click records the login's PID and authority token
; (session_shell_local_authority; the token changes on every lock and bind),
; and records none for a click made inside a command dispatch, an injected
; line or a remote request. The tick waits while a remote request is in
; flight, then acts only if a fresh snapshot is the same login, unlocked, and
; that login is the owner. Anyone may Cancel; it writes nothing. Up/Down move the choice from any
; Settings control, because the kit's Tab reaches only buttons and text fields.
; Enter or Space presses the focused button; opening Settings focuses Apply.
; SEC R1: KBINJ keys are delivered after their request returns, outside any
; dispatch, so only their origin tells them apart. An injected Enter or Space
; never presses Apply or Reset (it may still press Cancel).
; RCQ-38 L2: a second list chooses the keyboard layout (en-US, es, fr, de),
; separate from the zone. Left/Right move it from any Settings control, as
; Up/Down move the zone. Apply applies the zone, then the layout
; (kbd_prefs_select: the same captured login, saved only when it changed);
; Reset also returns to en-US; Cancel shows both in force. A layout this build
; has no text consumers for is refused visibly (root 12:04:44).
; RCQ-38 L3: a third list chooses the display language (English, Spanish,
; French, German: rows 0..3 are lang_prefs ordinals 0..3). Page Up/Page Down
; move it, and only a HUMAN pick applies, as for the layout. Apply applies the
; zone, then the layout, then the language (lang_prefs_select: the same captured
; login, written only when it changed); Reset also returns to English and
; rewrites a damaged (POISONED) record; Cancel shows all three in force. A saved
; language the list cannot show (ja, zh-Hans) marks no row and is kept until a
; human picks another. This build carries only the English catalog, so a saved
; choice says so. No pick outlives a Show, a Cancel or an Apply/Reset.
; Design-neutral seam: the wording and layout are placeholders until Peter
; hands over his Settings design (charter: design simulators).
; ============================================================================

STP_W_FACTS     equ 0                   ; settings.frm declaration order
STP_W_HEADING   equ 1
STP_W_STATUS    equ 2
STP_W_ZONE      equ 3
STP_W_APPLY     equ 4
STP_W_CANCEL    equ 5
STP_W_RESET     equ 6
STP_W_KBD       equ 7                   ; RCQ-38 L2: declared last, so 0..6 keep their places
STP_W_LANG      equ 8                   ; RCQ-38 L3: declared last, so 0..7 keep their places
STP_W_APPS      equ 9                   ; declared last, so 0..8 keep
STP_W_UPDATES   equ 10                  ; settings_updates' entry (not used here)
STP_W_NAME      equ 11                  ; Peter 107784: computer name, read-only
STP_W_ABOUT     equ 12                  ; opens the existing About this PC (form 3)
STP_W_NAV0      equ 13                  ; T5-14.C4a: the sidebar, nav_0..nav_11, appended so 0..12 keep
STP_W_TITLE     equ 25                  ; names the page shown
STP_W_LATER     equ 26                  ; "Coming later": the pages with no 0.1 controls
STP_W_TERMINAL_NET equ 27              ; AV: opens the Terminal network editor (form STNC_FORM); Network page
STP_W_BADGE     equ 28                  ; T5-14.U7's update-ready slot: hidden at open, its owner shows it
STP_W_PAGED     equ 28                  ; 0..27 follow the page mask; the badge (declared last) never does
STP_W_QUERY     equ 29                  ; bounded long UTF-8 search field
STP_W_SEARCH_STATUS equ 30
STP_W_RESULT0   equ 31
STP_SEARCH_ROWS equ 8
STP_W_PREV      equ 39
STP_W_NEXT      equ 40
STP_W_SEARCH_LABEL equ 41
STP_W_CONTRAST  equ 42                 ; appended after existing search controls
STP_W_LARGER    equ 43
STP_W_WALLPAPER equ 44                 ; appended after frozen search and accessibility controls
STP_W_TIME_POLICY equ 45                ; C6 public declarations follow existing accessibility controls
STP_TIME_POLICY_ROWS equ 5
STP_W_KEYBOARD  equ 50                 ; last control, shown on the access page
STP_W_COUNT     equ 51
STP_PAGES       equ 12                  ; section 21.2.6 order (stp_page_names)
STP_PAGE_SYSTEM equ 0                   ; shown at open
STP_PAGE_NETWORK equ 2                  ; AV: Terminal network
STP_PAGE_PERSONAL equ 3
STP_PAGE_APPS   equ 4
STP_PAGE_TIME   equ 7                   ; Time and language: the preferences
STP_PAGE_ACCESS equ 8
STP_PAGE_UPDATES equ 11
STP_PG_SYSTEM   equ 1 << STP_PAGE_SYSTEM
STP_PG_NETWORK  equ 1 << STP_PAGE_NETWORK
STP_PG_PERSONAL equ 1 << STP_PAGE_PERSONAL
STP_PG_APPS     equ 1 << STP_PAGE_APPS
STP_PG_TIME     equ 1 << STP_PAGE_TIME
STP_PG_UPDATES  equ 1 << STP_PAGE_UPDATES
STP_PG_ACCESS   equ 1 << STP_PAGE_ACCESS
STP_PG_ALL      equ (1 << STP_PAGES) - 1
STP_PG_LATER    equ STP_PG_ALL & ~(STP_PG_SYSTEM | STP_PG_NETWORK | STP_PG_APPS | STP_PG_TIME | STP_PG_UPDATES | STP_PG_ACCESS | STP_PG_PERSONAL)
STP_PAGE_NAME_SZ equ 24                 ; stp_page_names stride
STP_LANG_LAST   equ 3                   ; rows 0..3 = lang_prefs ordinals en, es, fr, de
STP_LANG_TAG_LEN equ 2                  ; stp_lang_tags slot, passed as the tag length
STP_LANG_NONE   equ 2                   ; no select call (lang_prefs_select answers 1..-4)
STP_KBD_LAST    equ INPUT_LAYOUT_COUNT - 1
STP_ROW_FIXED   equ CLOCK_ZONE_COUNT    ; rows 0..COUNT-1 are zone ids 1..COUNT
STP_DEFAULT_MIN equ -420                ; window.asm clock_tz_min as shipped
STP_TEXT_MAX    equ WGI_VAL_MAX         ; the status label's bound

STP_NONE        equ 0
STP_APPLY       equ 1
STP_CANCEL      equ 2
STP_RESET       equ 3
STP_APPS        equ 4
STP_ABOUT       equ 5
STP_CONTRAST    equ 8
STP_LARGER      equ 9
STP_KEYBOARD    equ 10
STP_WALLPAPER   equ 11
STP_PAGE        equ 6                   ; T5-14.C4a: a sidebar entry; stp_page_new is the page

STP_SEARCH      equ 7                   ; reveal/focus only, never activate a result

;; settings_prefs_show(): the Settings window was just opened or raised. It
;; opens on the System page (T5-14.C4a) with the keyboard on that sidebar entry
;; (a form without a text field has no focus of its own, so its keys would be
;; dropped). The list marks the zone in force and the status line names it.
;; Needs stp_live.
settings_prefs_show:
    cmp  byte [rel stp_live], 1
    jne  .out
    call stp_unpin                      ; a re-created form starts with no pick
    mov  byte [rel stp_pending], STP_NONE
    mov  edi, [rel stp_ids + STP_W_BADGE*4]
    call wgt_slot_ptr
    and  dword [rax + WGI_FLAGS], ~1    ; U7's slot starts hidden; only its owner shows it
    mov  eax, STP_PAGE_SYSTEM
    call stp_page_show
    call about_device_name_line         ; Peter 107784: read-only, top of Settings
    mov  edi, [rel stp_ids + STP_W_NAME*4]
    mov  rsi, rax
    call wgt_set_text
    call stp_zone_row
    call stp_mark_row
    call stp_lang_mark_in_force
    call stp_kbd_mark_in_force
    lea  rsi, [rel stp_s_current]
    jmp  stp_say_zone
.out:
    ret

;; settings_prefs_click(EDI = widget id) -> EAX 1 when it is Apply, Cancel or
;; Reset of the live Settings window: the action is recorded for the tick.
settings_prefs_click:
    xor  eax, eax
    cmp  byte [rel stp_live], 1
    jne  .out
    cmp  byte [rel session_locked], SESSION_LOCKED
    je   .out
    cmp  edi, [rel wgt_count]
    jae  .out
    push rdi
    call wgt_slot_ptr
    pop  rdi
    test dword [rax + WGI_FLAGS], 1
    mov  eax, 0
    jz   .out                           ; T5-14.C4a: a control of another page takes no press
    cmp  edi, [rel stp_ids + STP_W_PREV*4]
    je   .search_prev
    cmp  edi, [rel stp_ids + STP_W_NEXT*4]
    je   .search_next
    xor  ecx, ecx
.search_button:
    lea  rdx, [rel stp_ids + STP_W_RESULT0*4]
    cmp  edi, [rdx + rcx*4]
    je   .search_result
    inc  ecx
    cmp  ecx, STP_SEARCH_ROWS
    jb   .search_button
    lea  rdx, [rel stp_ids + STP_W_NAV0*4]
    mov  ecx, STP_PAGES - 1
.nav:
    cmp  edi, [rdx + rcx*4]
    je   .page
    dec  ecx
    jns  .nav
    cmp  edi, [rel stp_ids + STP_W_KBD*4]
    je   .kbd_click
    cmp  edi, [rel stp_ids + STP_W_LANG*4]
    je   .lang_click
    cmp  edi, [rel stp_ids + STP_W_APPS*4]
    jne  .about
    mov  byte [rel stp_pending], STP_APPS ; only opens a read-only window
    mov  eax, 1
    ret
.about:
    cmp  edi, [rel stp_ids + STP_W_ABOUT*4]
    jne  .buttons
    mov  byte [rel stp_pending], STP_ABOUT ; only opens a read-only window
    mov  eax, 1
    ret
.page:
    mov  [rel stp_page_new], cl         ; any origin, as Apps/About: it only changes which
    mov  byte [rel stp_pending], STP_PAGE ; controls show (SEC R1 K2 still keeps injected keys off it)
    mov  eax, 1
    ret
.search_prev:
    cmp  dword [rel stp_search_offset], STP_SEARCH_ROWS
    jb   .out
    sub  dword [rel stp_search_offset], STP_SEARCH_ROWS
    jmp  .search_changed
.search_next:
    mov  eax, [rel stp_search_offset]
    add  eax, STP_SEARCH_ROWS
    cmp  eax, [rel stp_search_count]
    jae  .not_action
    mov  [rel stp_search_offset], eax
.search_changed:
    mov  byte [rel stp_search_dirty], 1
    mov  eax, 1
    ret
.search_result:
    add  ecx, [rel stp_search_offset]
    cmp  ecx, [rel stp_search_count]
    jae  .not_action
    lea  rdx, [rel stp_search_matches]
    movzx eax, byte [rdx + rcx]
    cmp  eax, STP_SEARCH_ITEMS
    jae  .not_action
    mov  [rel stp_search_choice], al
    mov  byte [rel stp_pending], STP_SEARCH
    mov  eax, 1
    ret
.buttons:
    mov ecx, STP_WALLPAPER
    cmp edi, [rel stp_ids + STP_W_WALLPAPER*4]
    je .take
    mov ecx, STP_KEYBOARD
    cmp edi, [rel stp_ids + STP_W_KEYBOARD*4]
    je .take
    mov  ecx, STP_CONTRAST
    cmp  edi, [rel stp_ids + STP_W_CONTRAST*4]
    je   .take
    mov  ecx, STP_LARGER
    cmp  edi, [rel stp_ids + STP_W_LARGER*4]
    je   .take
    mov  ecx, STP_APPLY
    cmp  edi, [rel stp_ids + STP_W_APPLY*4]
    je   .take
    mov  ecx, STP_CANCEL
    cmp  edi, [rel stp_ids + STP_W_CANCEL*4]
    je   .take
    mov  ecx, STP_RESET
    cmp  edi, [rel stp_ids + STP_W_RESET*4]
    jne  .out
.take:
    mov  [rel stp_pending], cl
    ; Capture the local login. The LAB-only C9 exception below accepts only
    ; a consumed signed LAB1 pointer on the two display preference buttons.
    ; It keeps the injected origin and the tick revalidates the same epoch.
    xor  eax, eax
    xor  edx, edx
%ifdef PAOS_LAB_CHANNEL
    cmp  byte [rel cmd_in_dispatch], 0
    je   .local_capture
    call settings_prefs_lab_pointer_authority
    jmp  .who
.local_capture:
%endif
    cmp  byte [rel cmd_in_dispatch], 0
    jne  .who
    call session_shell_local_authority  ; at the click: RAX=PID, RDX=token
.who:
    mov  [rel stp_pending_pid], rax
    mov  [rel stp_pending_authority], rdx
    mov  eax, 1
.out:
    ret
.kbd_click:
    ; RCQ-38 L2-F3 (rc-sec 14:26:16): the kit's row hit set the choice before
    ; this hook. Only a HUMAN pointer outside a dispatch makes it a pick; any
    ; other click un-picks, so the next Apply asks for the layout again.
    mov  dword [rel stp_kbd_pick_row], -1
    cmp  byte [rel wm_pointer_origin], WM_PTR_ORIGIN_HUMAN
    jne  .not_action
    cmp  byte [rel cmd_in_dispatch], 0
    jne  .not_action
    call stp_kbd_picked
.not_action:
    xor  eax, eax                       ; a choice, not an action: the chain goes on
    ret
.lang_click:
    ; RCQ-38 L3 (SEC R11): as the layout list, only a HUMAN pointer outside a
    ; dispatch picks a language; any other click un-picks.
    mov  dword [rel stp_lang_pick_row], -1
    cmp  byte [rel wm_pointer_origin], WM_PTR_ORIGIN_HUMAN
    jne  .not_action
    cmp  byte [rel cmd_in_dispatch], 0
    jne  .not_action
    call stp_lang_picked
    jmp  .not_action

%ifdef PAOS_LAB_CHANNEL
; Signed lab pointer input may exercise Apply, contrast and caption-size buttons.
; Never promote its origin or alter global authority.
; The deferred tick still requires this exact unlocked local-owner login/epoch.
; ECX=the already matched button action -> RAX=owner PID, RDX=authority, or 0/0.
settings_prefs_lab_pointer_authority:
    cmp  ecx, STP_APPLY
    je   .pointer
    cmp  ecx, STP_CONTRAST
    je   .pointer
    cmp  ecx, STP_LARGER
    jne  .bad
.pointer:
    cmp  byte [rel cmd_in_dispatch], 1
    jne  .bad
    cmp  qword [rel cmd_dispatch_last_source], CMD_SOURCE_UDP
    jne  .bad
    cmp  byte [rel wm_pointer_origin], WM_PTR_ORIGIN_INJECTED
    jne  .bad
    cmp  byte [rel command_auth_remote_active], 1
    jne  .bad
    mov  rdx, [rel command_auth_remote_ticket]
    test rdx, rdx
    jz   .bad
    mov  rax, LAB_TICKET_TAG
    cmp  [rdx + AUTH_T_ISSUED], rax
    jne  .bad
    cmp  qword [rdx + AUTH_T_STATE], AUTH_TS_CONSUMED
    jne  .bad
    cmp  qword [rdx + AUTH_T_PRINCIPAL], PRIN_OWNER
    jne  .bad
    mov  rax, [rdx + AUTH_T_COMMAND]
    test rax, rax
    jz   .bad
    cmp  dword [rax], 'MOUS'
    jne  .bad
    cmp  dword [rax + 4], 'EINJ'
    jne  .bad
    ; UDP splits its verified inner line in place before dispatch.
    cmp  byte [rax + 8], 0
    jne  .bad
    cmp  byte [rel session_locked], SESSION_UNLOCKED
    jne  .bad
    cmp  qword [rel session_key_handle], 0
    je   .bad
    cmp  qword [rel session_bound_pid], PRIN_OWNER
    jne  .bad
    mov  rdx, [rel session_authority]
    test rdx, rdx
    jz   .bad
    cmp  rdx, [rel session_authority_epoch]
    jne  .bad
    mov  eax, PRIN_OWNER
    ret
.bad:
    xor  eax, eax
    xor  edx, edx
    ret
%endif

;; settings_prefs_key(EDI = focused widget id, EAX = key) -> EAX 1 handled.
;; Only a key on a control of the live Settings window: Up/Down move the zone
;; choice, Left/Right the layout choice and Page Up/Page Down the language
;; choice (bounded, no wrap), Enter/Space press the focused button. SEC R1 K2: a
;; key that is not KO_HUMAN may only press Cancel; every other one on a Settings
;; control (Tab, Up/Down, Enter/Space on Apply or Reset) is taken and ignored.
settings_prefs_key:
    push rbx
    push r12
    mov  ebx, edi
    mov  r12d, eax
    cmp  byte [rel stp_live], 1
    jne  .no
    cmp  byte [rel session_locked], SESSION_LOCKED
    je   .no
    cmp  ebx, [rel wgt_count]
    jae  .no
    mov  edi, ebx
    call wgt_slot_ptr
    mov  ecx, [rel stp_slot]
    cmp  [rax + WGI_WIN], ecx
    jne  .no
    cmp  byte [rel input_key_origin], KO_HUMAN
    je   .human
    cmp  ebx, [rel stp_ids + STP_W_CANCEL*4]
    jne  .taken                         ; SEC R1 K2: an injected key may only cancel, so no
    cmp  r12d, GUI_KEY_ENTER            ; Tab, zone/layout row or Apply/Reset from it
    je   .pressed
    cmp  r12d, ' '
    je   .pressed
    jmp  .taken
.human:
    cmp  ebx, [rel stp_ids + STP_W_QUERY*4]
    jne  .human_control
    cmp  r12d, GUI_KEY_ENTER
    jne  .no                            ; text editing, including Space, stays in the field
    cmp  dword [rel stp_search_count], 0
    je   .taken
    mov  edi, [rel stp_ids + STP_W_RESULT0*4]
    call settings_prefs_click
    jmp  .out
.human_control:
    cmp  r12d, GUI_KEY_ENTER
    je   .pressed
    cmp  r12d, ' '
    je   .pressed
    cmp  byte [rel stp_page], STP_PAGE_TIME
    jne  .no                            ; T5-14.C4a: the lists' keys only where the lists show
    cmp  r12d, GUI_KEY_UP
    je   .up
    cmp  r12d, GUI_KEY_DOWN
    je   .down
    cmp  r12d, GUI_KEY_LEFT
    je   .left
    cmp  r12d, GUI_KEY_RIGHT
    je   .right
    cmp  r12d, GUI_KEY_PGUP
    je   .pgup
    cmp  r12d, GUI_KEY_PGDN
    je   .pgdn
    jmp  .no
.pressed:
    cmp  ebx, [rel stp_ids + STP_W_KBD*4]
    je   .no                            ; L2-F3: a key on the list is not a pointer pick
    cmp  ebx, [rel stp_ids + STP_W_LANG*4]
    je   .no                            ; L3 (R4): nor on the language list
    mov  edi, ebx
    call settings_prefs_click
    jmp  .out
.up:
    call stp_sel
    test eax, eax
    jle  .first                         ; the first row, or none chosen
    dec  eax
    jmp  .mark
.down:
    call stp_sel
    test eax, eax
    js   .first
    cmp  eax, STP_ROW_FIXED
    jae  .mark                          ; the last row stays
    inc  eax
    jmp  .mark
.first:
    xor  eax, eax
.mark:
    call stp_mark_row
    jmp  .taken
.left:
    call stp_kbd_sel
    test eax, eax
    jle  .kbd_first
    dec  eax
    jmp  .kbd_mark
.right:
    call stp_kbd_sel
    test eax, eax
    js   .kbd_first
    cmp  eax, STP_KBD_LAST
    jae  .kbd_mark                      ; the last row stays
    inc  eax
    jmp  .kbd_mark
.kbd_first:
    xor  eax, eax
.kbd_mark:
    call stp_kbd_mark
    call stp_kbd_picked                 ; L2-F3: a HUMAN Left/Right is a pick
    jmp  .taken
.pgup:
    call stp_lang_sel
    test eax, eax
    jle  .lang_first                    ; the first row, or none chosen
    dec  eax
    jmp  .lang_mark
.pgdn:
    call stp_lang_sel
    test eax, eax
    js   .lang_first
    cmp  eax, STP_LANG_LAST
    jae  .lang_mark                     ; the last row stays (the table's, not the kit's count)
    inc  eax
    jmp  .lang_mark
.lang_first:
    xor  eax, eax
.lang_mark:
    call stp_lang_mark
    call stp_lang_picked                ; L3: a HUMAN Page Up/Page Down is a pick
.taken:
    mov  eax, 1
    jmp  .out
.no:
    xor  eax, eax
.out:
    pop  r12
    pop  rbx
    ret

;; settings_prefs_tick(): the idle loop performs a recorded action, once.
settings_prefs_tick:
    movzx eax, byte [rel stp_pending]
    test eax, eax
    jz   stp_search_tick
    mov  byte [rel stp_pending], STP_NONE
    cmp  byte [rel stp_live], 1
    jne  .out                           ; the window closed since: nothing
    cmp  byte [rel session_locked], SESSION_LOCKED
    je   .out
    cmp  eax, STP_CANCEL
    je   .cancel
    cmp  eax, STP_APPS
    je   .apps
    cmp  eax, STP_ABOUT
    je   .about
    cmp  eax, STP_PAGE
    je   .page
    cmp  eax, STP_SEARCH
    je   stp_search_open
    cmp  byte [rel command_auth_remote_active], 0
    jne  .wait                          ; never inside a remote request: later
    push rax
    call session_shell_local_authority  ; now: RAX=PID, RDX=token (0/0 refused)
    mov  ecx, 1
    cmp  rax, PRIN_OWNER
    jne  .judged                        ; the zone is the owner's setting
    cmp  rax, [rel stp_pending_pid]
    jne  .judged                        ; not the login that clicked
    cmp  rdx, [rel stp_pending_authority]
    jne  .judged                        ; that login has locked or rebound since
    xor  ecx, ecx
.judged:
    pop  rax
    test ecx, ecx
    jnz  .not_owner
    cmp eax, STP_WALLPAPER
    je .wallpaper
    cmp eax, STP_KEYBOARD
    je lock_osk_from_settings
    cmp  eax, STP_CONTRAST
    je   .contrast
    cmp  eax, STP_LARGER
    je   .larger
    cmp  eax, STP_RESET
    je   .reset
    call stp_kbd_unpicked               ; L2-F3: before the zone, so a refusal changes nothing
    jc   .repick
    call stp_lang_unpicked              ; L3 (SEC R12): the language too, before the zone
    jc   .lang_repick
    call stp_unpin                      ; both picks are spent once Apply has read them
    call stp_sel                        ; Apply
    test eax, eax
    js   .choose
    cmp  eax, STP_ROW_FIXED
    je   .fixed
    lea  edi, [rax + 1]
    call clock_zone_select
    jc   .refused
    jmp  .applied
.fixed:
    mov  byte [rel clock_tz_zone], 0    ; the fixed offset in force stays
    jmp  .applied
.reset:
    mov  dword [rel clock_tz_min], STP_DEFAULT_MIN
    mov  byte [rel clock_tz_zone], 0
    xor  eax, eax                       ; L2: and the layout list to en-US
    call stp_kbd_mark
    xor  eax, eax                       ; L3: and the language list to English,
    call stp_lang_mark
    mov  byte [rel stp_lang_reset], 1   ; which also repairs a POISONED record (set here only)
    call stp_unpin
.applied:
    mov  word [rel clock_last_hhmm], 0xFFFF ; the next taskbar tick repaints, as after TZSET
    call clock_prefs_persist            ; EAX -1: the write or its readback failed
    push rax
    call stp_zone_row
    call stp_mark_row
    call stp_kbd_apply                  ; RCQ-38 L2: then the layout -> ECX its answer
    push rcx
    call stp_lang_apply                 ; RCQ-38 L3: then the language -> EDX its answer
    pop  rcx
    pop  rax
    lea  rsi, [rel stp_s_kbd_refused]
    cmp  ecx, -5
    je   stp_say                        ; this build has no text consumers for it
    lea  rsi, [rel stp_s_kbd_failed]
    cmp  ecx, -1
    jl   stp_say                        ; refused: the layout in force stays
    ; -1/1 are legacy NVRAM persistence outcomes: the choice applied. DATA
    ; persistence is independent and must work without firmware variables.
    lea  rsi, [rel stp_s_lang_refused]
    cmp  edx, -3
    je   stp_say                        ; L3: refused (stale login), nothing changes
    cmp  edx, -2
    je   stp_say                        ; a tag lang_prefs does not know
    lea  rsi, [rel stp_s_lang_failed]
    cmp  edx, -4
    je   stp_say                        ; no arena: the language in force stays
    mov  rdi, [rel stp_pending_pid]
    mov  rsi, [rel stp_pending_authority]
    call config_prefs_save              ; provider rechecks this local owner at effects
    lea  rsi, [rel stp_s_data_uncertain]
    cmp  eax, -3
    je   stp_say
    lea  rsi, [rel stp_s_data_pending]
    cmp  eax, 1
    je   stp_say
    lea  rsi, [rel stp_s_data_failed]
    test eax, eax
    jnz  stp_say
    lea  rsi, [rel stp_s_data_saved]
    jmp  stp_say
.refused:
    call stp_unpin_shown
    lea  rsi, [rel stp_s_refused]
    jmp  stp_say
.not_owner:
    call stp_unpin_shown
    lea  rsi, [rel stp_s_not_owner]
    jmp  stp_say
.choose:
    call stp_unpin_shown
    lea  rsi, [rel stp_s_choose]
    jmp  stp_say
.repick:
    call stp_unpin_shown
    lea  rsi, [rel stp_s_kbd_repick]
    jmp  stp_say
.lang_repick:
    call stp_unpin_shown
    lea  rsi, [rel stp_s_lang_repick]
    jmp  stp_say
.apps:
    sub  rsp, 8
    call start_programs_open_apps
    add  rsp, 8
    test eax, eax
    jnz  .apps_open
    lea  rsi, [rel stp_s_apps_refused]  ; past the widget or window cap: say so
    jmp  stp_say
.apps_open:
    ret
.about:
    sub  rsp, 8
    call start_programs_open_about
    add  rsp, 8
    test eax, eax
    jnz  .apps_open
    lea  rsi, [rel stp_s_about_refused] ; the loader refused it: say so
    jmp  stp_say
.wallpaper:
    ; Opening the existing picker changes no wallpaper or saved preference.
    ; Its own original per-choice owner/epoch/identity guards still own effects.
    sub rsp, 8
    call sp_disarm
    mov edi, FORM_WALLPAPERS_INDEX
    mov edx, 1
    call form_load_internal
    call wallpaper_prefs_scan
    add rsp, 8
    cmp byte [rel wp_live], 1
    je .apps_open
    lea rsi, [rel stp_s_wallpaper_refused]
    jmp stp_say
.cancel:
    call stp_unpin
    call stp_zone_row
    call stp_mark_row
    call stp_lang_mark_in_force
    call stp_kbd_mark_in_force
    lea  rsi, [rel stp_s_unchanged]
    jmp  stp_say_zone
.contrast:
    call accessibility_contrast_toggle
    jmp  .accessibility
.larger:
    call accessibility_larger_toggle
.accessibility:
    call stp_accessibility_labels
    jmp  wmx_draw_all
.page:
    call sp_disarm_settings             ; SEC R1 F1: arming ignores visibility, so a switch never
    movzx eax, byte [rel stp_page_new]  ; reveals an Apply/Reset armed while hidden
    jmp  stp_page_show
.wait:
    mov  [rel stp_pending], al          ; the same action, on a later tick
.out:
    ret

;; stp_page_show(EAX = page 0..STP_PAGES-1): T5-14.C4a. That page's controls
;; shown and every other paged control hidden (WGI_FLAGS bit 0: not painted,
;; hit, focused or listed), the title names it, and the keyboard moves to Apply
;; on Time and language (as at open before the sidebar) or to the page's own
;; sidebar entry, never onto a hidden control. Then the desktop repaints.
stp_page_show:
    push rbx
    push r12
    mov  r12d, eax
    call stp_search_reset
    mov  eax, r12d
    mov  [rel stp_page], al
    call stp_accessibility_labels
    mov  eax, r12d
    call stp_accessibility_visibility
    mov eax, r12d
    call stp_wallpaper_visibility
    mov  eax, r12d
    call stp_time_policy_visibility
    xor  ebx, ebx
.next:
    lea  rax, [rel stp_ids]
    mov  edi, [rax + rbx*4]
    cmp  edi, [rel wgt_count]
    jae  .skip
    call wgt_slot_ptr
    lea  rcx, [rel stp_page_mask]
    movzx ecx, word [rcx + rbx*2]
    bt   ecx, r12d
    jc   .shown
    and  dword [rax + WGI_FLAGS], ~1
    jmp  .skip
.shown:
    or   dword [rax + WGI_FLAGS], 1
.skip:
    inc  ebx
    cmp  ebx, STP_W_PAGED
    jb   .next
    imul esi, r12d, STP_PAGE_NAME_SZ
    lea  rax, [rel stp_page_names]
    add  rsi, rax
    mov  edi, [rel stp_ids + STP_W_TITLE*4]
    call wgt_set_text
    mov  eax, [rel stp_ids + STP_W_APPLY*4]
    cmp  r12d, STP_PAGE_TIME
    je   .focus
    lea  rax, [rel stp_ids + STP_W_NAV0*4]
    mov  eax, [rax + r12*4]
.focus:
    mov  ecx, [rel stp_slot]
    lea  rdx, [rel wgt_focus_by_win]
    mov  [rdx + rcx*4], eax
    cmp  ecx, [rel wm_focus]
    jne  .focused
    mov  [rel wgt_focus_id], eax
.focused:
    call wmx_draw_all
    pop  r12
    pop  rbx
    ret


stp_wallpaper_visibility:
    push rbx
    xor ebx, ebx
    cmp eax, STP_PAGE_PERSONAL
    sete bl
    mov edi, [rel stp_ids + STP_W_WALLPAPER*4]
    cmp edi, [rel wgt_count]
    jae .out
    call wgt_slot_ptr
    and dword [rax + WGI_FLAGS], ~1
    or [rax + WGI_FLAGS], ebx
.out:
    pop rbx
    ret

; C6: declarations are ordinary form labels, owned by the Time page. Visibility
; follows the existing Time page; search hides the labels. This path grants no input authority,
; does not change a clock choice or touch the independently owned update badge.
; EAX page, or -1 for search. Existing widget indices stay stable.
stp_time_policy_visibility:
    push rbx
    push r12
    xor  r12d, r12d
    cmp  eax, STP_PAGE_TIME
    setz r12b
    mov  ebx, STP_W_TIME_POLICY
.next:
    lea  rax, [rel stp_ids]
    mov  edi, [rax + rbx*4]
    cmp  edi, [rel wgt_count]
    jae  .skip
    call wgt_slot_ptr
    and  dword [rax + WGI_FLAGS], ~1
    or   dword [rax + WGI_FLAGS], r12d
.skip:
    inc  ebx
    cmp  ebx, STP_W_TIME_POLICY + STP_TIME_POLICY_ROWS
    jb   .next
    pop  r12
    pop  rbx
    ret


; RC 21.2.6: local Settings search. Catalog rows describe existing pages and
; controls, in en/es/fr/de/ja/zh-Hans. Search changes visibility/focus only:
; result data never enters an action dispatcher, preference or update store.
; The field's accessor owns capacity (255 UTF-8 bytes); all loops below have
; catalog/field bounds. A new Show/page consumes prior matches and armed picks.
STP_SEARCH_ITEM_SZ equ 32              ; page dd, target index dd, six catalog-relative name offsets
STP_SEARCH_ITEMS equ 29

stp_search_reset:
    push rbx
    mov  byte [rel stp_search_cache], 0
    mov  byte [rel stp_search_dirty], 0
    mov  dword [rel stp_search_offset], 0
    mov  dword [rel stp_search_count], 0
    mov  edi, [rel stp_ids + STP_W_QUERY*4]
    lea  rsi, [rel stp_search_empty]
    call wgt_set_text
    mov  ebx, STP_W_SEARCH_STATUS
.hide:
    lea  rax, [rel stp_ids]
    mov  edi, [rax + rbx*4]
    call wgt_slot_ptr
    and  dword [rax + WGI_FLAGS], ~1
    inc  ebx
    cmp  ebx, STP_W_NEXT+1
    jb   .hide
    pop  rbx
    ret

; EDI haystack, RSI needle. UTF-8 is compared as whole original byte sequences;
; ASCII case and form underscores fold as in the existing naming picker.
; Catalog strings are NUL-ended; the query is copied within its accessor cap.
stp_search_contains:
    cmp  byte [rsi], 0
    je   .no
    mov  r8, rdi
.start:
    cmp  byte [r8], 0
    je   .no
    mov  r9, r8
    mov  r10, rsi
.compare:
    mov  al, [r10]
    test al, al
    jz   .yes
    mov  dl, [r9]
    test dl, dl
    jz   .no
%macro STP_SEARCH_FOLD 1
    cmp  %1, 'A'
    jb   %%space
    cmp  %1, 'Z'
    ja   %%space
    or   %1, 32
%%space:
    cmp  %1, '_'
    jne  %%done
    mov  %1, ' '
%%done:
%endmacro
    STP_SEARCH_FOLD al
    STP_SEARCH_FOLD dl
    cmp  al, dl
    jne  .advance
    inc  r9
    inc  r10
    jmp  .compare
.advance:
    inc  r8
    jmp  .start
.yes:
    mov  eax, 1
    ret
.no:
    xor  eax, eax
    ret

stp_search_tick:
    cmp  byte [rel stp_live], 1
    jne  .out
    cmp  byte [rel session_locked], SESSION_LOCKED
    je   .out
    push rbx
    push r12
    push r13
    push r14
    mov  edi, [rel stp_ids + STP_W_QUERY*4]
    cmp  edi, [rel wgt_count]
    jae  .done
    call wgt_slot_ptr
    mov  edx, [rel stp_slot]
    cmp  [rax + WGI_WIN], edx
    jne  .done
    call wgt_tf_buf
    cmp  ecx, 255
    ja   .done
    mov  r12, rax
    xor  edx, edx
.measure:
    cmp  byte [rax + rdx], 0
    je   .compare_cache
    cmp  edx, ecx
    jae  .done                          ; no terminator inside the field's capacity
    inc  edx
    jmp  .measure
.compare_cache:
    lea  rsi, [rel stp_search_cache]
    xor  ecx, ecx
.same:
    mov  al, [r12 + rcx]
    cmp  al, [rsi + rcx]
    jne  .changed
    cmp  ecx, edx
    jae  .same_query
    inc  ecx
    jmp  .same
.same_query:
    cmp  byte [rel stp_search_dirty], 1
    jne  .done
    jmp  .build
.changed:
    mov  dword [rel stp_search_offset], 0
    xor  ecx, ecx
.copy:
    mov  al, [r12 + rcx]
    mov  [rsi + rcx], al
    inc  ecx
    cmp  ecx, edx
    jbe  .copy                          ; copy the verified terminator as well
.build:
    mov  byte [rel stp_search_dirty], 0
    call sp_disarm_settings
    call stp_unpin                      ; searching spends prior HUMAN language/layout picks
    cmp  byte [rel stp_search_cache], 0
    jne  .nonempty
    movzx eax, byte [rel stp_page]
    call stp_page_show
    jmp  .done
.nonempty:
    mov  dword [rel stp_search_count], 0
    xor  ebx, ebx
.item:
    imul eax, ebx, STP_SEARCH_ITEM_SZ
    lea  r13, [rel stp_search_catalog]
    add  r13, rax
    xor  r14d, r14d
.language:
    movsxd rdi, dword [r13 + 8 + r14*4]
    lea  rax, [rel stp_search_catalog]
    add  rdi, rax
    lea  rsi, [rel stp_search_cache]
    call stp_search_contains
    test eax, eax
    jnz  .match
    inc  r14d
    cmp  r14d, 6
    jb   .language
    jmp  .next
.match:
    mov  ecx, [rel stp_search_count]
    lea  rax, [rel stp_search_matches]
    mov  [rax + rcx], bl
    inc  dword [rel stp_search_count]
.next:
    inc  ebx
    cmp  ebx, STP_SEARCH_ITEMS
    jb   .item
    ; Hide only page body controls. Navigation, query and the badge retain
    ; their owners; the independent result panel never creates a live action.
    xor  ebx, ebx
.hide_body:
    cmp  ebx, STP_W_NAV0
    jb   .hide_one
    cmp  ebx, STP_W_LATER
    jb   .keep
.hide_one:
    lea  rax, [rel stp_ids]
    mov  edi, [rax + rbx*4]
    call wgt_slot_ptr
    and  dword [rax + WGI_FLAGS], ~1
.keep:
    inc  ebx
    cmp  ebx, STP_W_PAGED
    jb   .hide_body
    ; Appended preference buttons are page body controls too.
    mov  eax, -1
    call stp_accessibility_visibility
    mov  eax, -1
    call stp_time_policy_visibility
    mov  edi, [rel stp_ids + STP_W_SEARCH_STATUS*4]
    lea  rsi, [rel stp_search_found]
    cmp  dword [rel stp_search_count], 0
    jne  .status
    lea  rsi, [rel stp_search_none]
.status:
    call wgt_set_text
    mov  edi, [rel stp_ids + STP_W_SEARCH_STATUS*4]
    call wgt_slot_ptr
    or   dword [rax + WGI_FLAGS], 1
    xor  ebx, ebx
.result:
    lea  rax, [rel stp_ids + STP_W_RESULT0*4]
    mov  edi, [rax + rbx*4]
    call wgt_slot_ptr
    and  dword [rax + WGI_FLAGS], ~1
    mov  ecx, [rel stp_search_offset]
    add  ecx, ebx
    cmp  ecx, [rel stp_search_count]
    jae  .result_next
    or   dword [rax + WGI_FLAGS], 1
    lea  rax, [rel stp_search_matches]
    movzx eax, byte [rax + rcx]
    imul eax, STP_SEARCH_ITEM_SZ
    lea  rdx, [rel stp_search_catalog]
    movsxd rsi, dword [rdx + rax + 8]
    add  rsi, rdx          ; English display names in the shipped English UI
    lea  rax, [rel stp_ids + STP_W_RESULT0*4]
    mov  edi, [rax + rbx*4]
    call wgt_set_text
.result_next:
    inc  ebx
    cmp  ebx, STP_SEARCH_ROWS
    jb   .result
    mov  edi, [rel stp_ids + STP_W_PREV*4]
    call wgt_slot_ptr
    and  dword [rax + WGI_FLAGS], ~1
    cmp  dword [rel stp_search_offset], 0
    je   .next_button
    or   dword [rax + WGI_FLAGS], 1
.next_button:
    mov  edi, [rel stp_ids + STP_W_NEXT*4]
    call wgt_slot_ptr
    and  dword [rax + WGI_FLAGS], ~1
    mov  ecx, [rel stp_search_offset]
    add  ecx, STP_SEARCH_ROWS
    cmp  ecx, [rel stp_search_count]
    jae  .draw
    or   dword [rax + WGI_FLAGS], 1
.draw:
    call wmx_draw_all
.done:
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
.out:
    ret

stp_search_open:
    push rbx
    movzx ebx, byte [rel stp_search_choice]
    cmp  ebx, STP_SEARCH_ITEMS
    jae  .out
    imul ebx, STP_SEARCH_ITEM_SZ
    call sp_disarm_settings
    call stp_unpin
    lea  rax, [rel stp_search_catalog]
    mov  eax, [rax + rbx]
    call stp_page_show                  ; resets query/results before revealing a page
    lea  rax, [rel stp_search_catalog]
    mov  eax, [rax + rbx + 4]
    lea  rdx, [rel stp_ids]
    mov  edi, [rdx + rax*4]
    call wgt_slot_ptr
    test dword [rax + WGI_FLAGS], 1
    jz   .out                          ; e.g. update-ready remains hidden until its owner shows it
    mov  ecx, [rel stp_slot]
    lea  rdx, [rel wgt_focus_by_win]
    mov  [rdx + rcx*4], edi
    cmp  ecx, [rel wm_focus]
    jne  .draw
    mov  [rel wgt_focus_id], edi
.draw:
    call wmx_draw_all
.out:
    pop  rbx
    ret

; Runtime-only, local owner choice. The labels expose the actual state, not a
; saved preference. Both toggles use the same captured PID/epoch as Apply.
; EAX page. Appended controls are outside the original contiguous page-mask
; prefix; the existing badge ownership is unchanged.
stp_accessibility_visibility:
    push rbx
    push r12
    xor  r12d, r12d
    cmp  eax, STP_PAGE_ACCESS
    setz r12b
    mov  ebx, STP_W_CONTRAST
.next:
    lea  rax, [rel stp_ids]
    mov  edi, [rax + rbx*4]
    call wgt_slot_ptr
    and  dword [rax + WGI_FLAGS], ~1
    or   [rax + WGI_FLAGS], r12d
    inc  ebx
    cmp  ebx, STP_W_WALLPAPER
    jne  .bound
    mov  ebx, STP_W_KEYBOARD            ; Wallpaper and time policy have their own pages
.bound:
    cmp  ebx, STP_W_KEYBOARD
    jbe  .next
    pop  r12
    pop  rbx
    ret

stp_accessibility_labels:
    lea  rsi, [rel stp_contrast_off]
    cmp  byte [rel accessibility_contrast], 0
    je   .contrast
    lea  rsi, [rel stp_contrast_on]
.contrast:
    mov  edi, [rel stp_ids + STP_W_CONTRAST*4]
    call wgt_set_text
    lea  rsi, [rel stp_larger_off]
    cmp  byte [rel accessibility_larger], 0
    je   .larger
    lea  rsi, [rel stp_larger_on]
.larger:
    mov  edi, [rel stp_ids + STP_W_LARGER*4]
    jmp  wgt_set_text
stp_contrast_off: db "High contrast: Off",0
stp_contrast_on: db "High contrast: On",0
stp_larger_off: db "Caption text: Default",0
stp_larger_on: db "Caption text: Larger",0

; stp_zone_row -> EAX the list row of the zone in force.
stp_zone_row:
    movzx eax, byte [rel clock_tz_zone]
    dec  eax
    cmp  eax, CLOCK_ZONE_COUNT
    jb   .out
    mov  eax, STP_ROW_FIXED
.out:
    ret

; stp_sel -> EAX the chosen row 0..STP_ROW_FIXED, or -1 when none is.
stp_sel:
    mov  edi, [rel stp_ids + STP_W_ZONE*4]
    call wgt_slot_ptr
    mov  eax, [rax + WGI_SEL_LO]
    cmp  eax, STP_ROW_FIXED
    jbe  .out
    mov  eax, -1
.out:
    ret

; stp_mark_row(EAX row): the list marks that row and repaints.
stp_mark_row:
    push rbx
    mov  ebx, eax
    mov  edi, [rel stp_ids + STP_W_ZONE*4]
    call wgt_slot_ptr
    mov  [rax + WGI_SEL_LO], ebx
    mov  [rax + WGI_SEL_HI], ebx        ; one row: WIDGETGET sel answers r,r, which WIDGETSET takes
    mov  edi, [rel stp_ids + STP_W_ZONE*4]
    call wgt_draw_id
    pop  rbx
    ret

; stp_kbd_apply -> ECX kbd_prefs_select's answer for the layout list's choice,
; 0 when it is the layout in force (or none is chosen): then nothing is
; selected or written, so a saved layout this build cannot use is kept. The
; list then shows the layout in force. The login is the one the tick judged.
stp_kbd_apply:
    call stp_kbd_sel
    xor  ecx, ecx
    test eax, eax
    js   .shown
    cmp  al, [rel input_layout_id]
    je   .shown
    mov  edi, eax
    mov  rsi, [rel stp_pending_pid]
    mov  rdx, [rel stp_pending_authority]
    call kbd_prefs_select
    mov  ecx, eax
.shown:
    push rcx
    call stp_kbd_mark_in_force
    pop  rcx
    ret

; stp_kbd_picked: the layout list's choice now is a HUMAN pick, pinned to the
; kit's change counter (WGI_INTENT_SEQ moves on every kit write: WIDGETSET, a
; pointer row hit, a list key), so any later change the human did not make
; unpins it. Settings' own marks do not move the counter.
stp_kbd_picked:
    mov  edi, [rel stp_ids + STP_W_KBD*4]
    call wgt_slot_ptr
    mov  ecx, [rax + WGI_SEL_LO]
    mov  [rel stp_kbd_pick_row], ecx
    mov  rcx, [rax + WGI_INTENT_SEQ]
    mov  [rel stp_kbd_pick_seq], rcx
    ret

; stp_kbd_unpicked -> CF 1 when the list holds a layout other than the one in
; force that is not the HUMAN's last pick (rc-sec 14:26:16: Apply applies only a
; layout the human picked). No choice, or the layout in force, is no change.
stp_kbd_unpicked:
    mov  edi, [rel stp_ids + STP_W_KBD*4]
    call wgt_slot_ptr
    mov  ecx, [rax + WGI_SEL_LO]
    cmp  ecx, STP_KBD_LAST
    ja   .picked                        ; none chosen: the layout in force stays
    cmp  cl, [rel input_layout_id]
    je   .picked
    cmp  ecx, [rel stp_kbd_pick_row]
    jne  .unpicked
    mov  rcx, [rax + WGI_INTENT_SEQ]
    cmp  rcx, [rel stp_kbd_pick_seq]
    jne  .unpicked
.picked:
    clc
    ret
.unpicked:
    stc
    ret

; stp_kbd_sel -> EAX the chosen layout row 0..STP_KBD_LAST, or -1 when none is.
stp_kbd_sel:
    mov  edi, [rel stp_ids + STP_W_KBD*4]
    call wgt_slot_ptr
    mov  eax, [rax + WGI_SEL_LO]
    cmp  eax, STP_KBD_LAST
    jbe  .out
    mov  eax, -1
.out:
    ret

; stp_kbd_mark_in_force / stp_kbd_mark(EAX row): the layout list marks the
; layout in force, or that row, and repaints.
stp_kbd_mark_in_force:
    movzx eax, byte [rel input_layout_id]
stp_kbd_mark:
    push rbx
    mov  ebx, eax
    mov  edi, [rel stp_ids + STP_W_KBD*4]
    call wgt_slot_ptr
    mov  [rax + WGI_SEL_LO], ebx
    mov  [rax + WGI_SEL_HI], ebx        ; one row: WIDGETGET sel answers r,r, which WIDGETSET takes
    mov  edi, [rel stp_ids + STP_W_KBD*4]
    call wgt_draw_id
    pop  rbx
    ret

; stp_unpin: no pick outlives a Show, a Cancel or an Apply/Reset the tick has
; judged (rc-sec L26895). A later WIDGETSET "sel" (it moves no counter) or a
; counter replayed after the form is re-created can never match a spent pick.
stp_unpin:
    mov  dword [rel stp_kbd_pick_row], -1
    mov  dword [rel stp_lang_pick_row], -1
    ret

; stp_unpin_shown: stp_unpin, and both lists show what is in force again. An
; Apply the tick stopped (not the owner, a list to pick again, no zone, a zone
; refused) wrote neither, so no spent row stays on screen for the next Apply to
; refuse again (srcreview SR-L3-1).
stp_unpin_shown:
    call stp_unpin
    call stp_kbd_mark_in_force
    jmp  stp_lang_mark_in_force

; stp_lang_apply -> EDX lang_prefs_select's answer for the language list's
; choice, or STP_LANG_NONE when none is chosen or it is the language in force:
; then nothing is selected or written, so a saved tag the list cannot show is
; kept. Reset alone (stp_lang_reset) also rewrites a POISONED record as English.
; The tag comes from stp_lang_tags, never from the widget's text. The list then
; shows the language in force. The login is the one the tick judged.
stp_lang_apply:
    push rbx
    call stp_lang_sel                   ; bounded by STP_LANG_LAST here, not by the kit
    mov  ebx, eax
    mov  edx, STP_LANG_NONE
    test ebx, ebx
    js   .shown
    jnz  .compare
    cmp  byte [rel stp_lang_reset], 0
    je   .compare
    cmp  byte [rel lang_prefs_state], LGP_ST_POISONED
    je   .select                        ; Reset repairs a damaged record
.compare:
    call lang_prefs_get                 ; EAX the ordinal in force (clobbers RDX)
    mov  edx, STP_LANG_NONE
    cmp  eax, ebx
    je   .shown
.select:
    lea  rdi, [rel stp_lang_tags]
    lea  rdi, [rdi + rbx*STP_LANG_TAG_LEN]
    mov  esi, STP_LANG_TAG_LEN
    mov  rdx, [rel stp_pending_pid]
    mov  rcx, [rel stp_pending_authority]
    call lang_prefs_select
    mov  edx, eax
.shown:
    mov  byte [rel stp_lang_reset], 0   ; never outlives this Apply or Reset
    push rdx
    call stp_lang_mark_in_force
    pop  rdx
    pop  rbx
    ret

; stp_lang_picked: the language list's choice now is a HUMAN pick, pinned to the
; kit's change counter and its row, as stp_kbd_picked.
stp_lang_picked:
    mov  edi, [rel stp_ids + STP_W_LANG*4]
    call wgt_slot_ptr
    mov  ecx, [rax + WGI_SEL_LO]
    mov  [rel stp_lang_pick_row], ecx
    mov  rcx, [rax + WGI_INTENT_SEQ]
    mov  [rel stp_lang_pick_seq], rcx
    ret

; stp_lang_unpicked -> CF 1 when the list holds a language other than the one in
; force that is not the HUMAN's last pick, by row and counter (a WIDGETSET "sel"
; moves the row without the counter). No choice, or the language in force, is no
; change.
stp_lang_unpicked:
    push rbx
    mov  edi, [rel stp_ids + STP_W_LANG*4]
    call wgt_slot_ptr
    mov  rbx, rax
    mov  ecx, [rbx + WGI_SEL_LO]
    cmp  ecx, STP_LANG_LAST
    ja   .picked                        ; none chosen (unsigned): the language in force stays
    push rcx
    call lang_prefs_get
    pop  rcx
    cmp  ecx, eax
    je   .picked
    cmp  ecx, [rel stp_lang_pick_row]
    jne  .unpicked
    mov  rcx, [rbx + WGI_INTENT_SEQ]
    cmp  rcx, [rel stp_lang_pick_seq]
    jne  .unpicked
.picked:
    pop  rbx
    clc
    ret
.unpicked:
    pop  rbx
    stc
    ret

; stp_lang_sel -> EAX the chosen language row 0..STP_LANG_LAST, or -1 when none
; is. The bound is this module's (unsigned), never the kit's option count: a
; WIDGETSET may give the list more options, or "sel" any number.
stp_lang_sel:
    mov  edi, [rel stp_ids + STP_W_LANG*4]
    call wgt_slot_ptr
    mov  eax, [rax + WGI_SEL_LO]
    cmp  eax, STP_LANG_LAST
    jbe  .out
    mov  eax, -1
.out:
    ret

; stp_lang_mark_in_force / stp_lang_mark(EAX row or -1): the language list marks
; the language in force, or that row, and repaints. A language in force that
; has no row (ja, zh-Hans) marks none.
stp_lang_mark_in_force:
    call lang_prefs_get
    cmp  eax, STP_LANG_LAST
    jbe  stp_lang_mark
    mov  eax, -1
stp_lang_mark:
    push rbx
    mov  ebx, eax
    mov  edi, [rel stp_ids + STP_W_LANG*4]
    call wgt_slot_ptr
    mov  [rax + WGI_SEL_LO], ebx
    mov  [rax + WGI_SEL_HI], ebx        ; one row: WIDGETGET sel answers r,r, which WIDGETSET takes
    mov  edi, [rel stp_ids + STP_W_LANG*4]
    call wgt_draw_id
    pop  rbx
    ret

; stp_say(RSI line) / stp_say_zone(RSI prefix): the status line becomes the
; line, or the prefix plus the zone and the layout in force.
stp_say:
    mov  dword [rel stp_text_len], 0
    call stp_put
    jmp  stp_show
stp_say_zone:
    mov  dword [rel stp_text_len], 0
    call stp_put
    call stp_put_zone
    lea  rsi, [rel stp_s_kbd_sep]
    call stp_put
    movzx eax, byte [rel input_layout_id]
    imul eax, eax, INPUT_LAYOUT_TAG_SLOT
    lea  rsi, [rel input_layout_tags]
    add  rsi, rax
    call stp_put
stp_show:
    mov  edi, [rel stp_ids + STP_W_STATUS*4]
    lea  rsi, [rel stp_text]
    jmp  wgt_set_text

; stp_put(RSI cstr): append to stp_text, at most STP_TEXT_MAX bytes in all.
stp_put:
    lea  rdx, [rel stp_text]
    mov  ecx, [rel stp_text_len]
.copy:
    cmp  ecx, STP_TEXT_MAX
    jae  .end
    mov  al, [rsi]
    test al, al
    jz   .end
    mov  [rdx + rcx], al
    inc  rsi
    inc  ecx
    jmp  .copy
.end:
    mov  byte [rdx + rcx], 0
    mov  [rel stp_text_len], ecx
    ret

; stp_put_zone: append the zone in force - its pinned name, or
; "fixed UTC+HH:MM" from clock_tz_min (|minutes| <= 840, TZSET's clamp).
stp_put_zone:
    movzx eax, byte [rel clock_tz_zone]
    dec  eax
    cmp  eax, CLOCK_ZONE_COUNT
    jae  .fixed
    imul eax, eax, CLOCK_ZONE_NAME_SLOT
    lea  rsi, [rel clock_zone_names]
    add  rsi, rax
    jmp  stp_put
.fixed:
    lea  rsi, [rel stp_s_fixed]
    call stp_put
    mov  eax, [rel clock_tz_min]
    lea  rsi, [rel stp_s_plus]
    test eax, eax
    jns  .sign
    neg  eax
    lea  rsi, [rel stp_s_minus]
.sign:
    cmp  eax, 840
    jbe  .bounded
    mov  eax, 840
.bounded:
    push rax
    call stp_put
    pop  rax
    xor  edx, edx
    mov  ecx, 60
    div  ecx                            ; EAX hours (<= 14), EDX minutes
    push rdx
    call stp_put_2d
    lea  rsi, [rel stp_s_colon]
    call stp_put
    pop  rax
    jmp  stp_put_2d

; stp_put_2d(EAX 0..99): append two decimal digits.
stp_put_2d:
    xor  edx, edx
    mov  ecx, 10
    div  ecx
    add  al, '0'
    add  dl, '0'
    lea  rsi, [rel stp_digits]
    mov  [rsi], al
    mov  [rsi + 1], dl
    mov  byte [rsi + 2], 0
    jmp  stp_put

; Status wording stays within the label's 31 bytes with the longest zone name
; and the layout tag ("Unchanged: America/New_York; FR" is 31).
; SETTINGSPREFS_COMMAND_BEGIN
; Public cached UI state only. No lazy Show, local-login authority snapshot,
; Apply/Reset, picker event, storage IO or pending authority is exposed.
settings_prefs_declare:
    lea  rdi, [rel str_verb_settingsprefs]
    lea  rsi, [rel cmd_verb_settingsprefs]
    xor  edx, edx
    mov  ecx, ARGT_TEXT
    xor  r8, r8
    xor  r9, r9
    call command_register_verb
    ret

cmd_verb_settingsprefs:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rdi
    mov  r12, rsi
    call settings_prefs_reply_retire
    mov  rax, [rbx + REQ_ARG]
    test rax, rax
    jz   .report
    cmp  byte [rax], 0
    jne  .bad
.report:
    call settings_prefs_reply
    mov  qword [r12 + RSP_CODE], CMDE_OK
    mov  qword [r12 + RSP_VAL], 0
    jmp  .out
.bad:
    mov  qword [r12 + RSP_CODE], CMDE_BADARG
.out:
    add  rsp, 8
    pop  r12
    pop  rbx
    ret

settings_prefs_reply_retire:
    mov  byte [rel gui_out_ready], 0
    mov  byte [rel gui_out_buf], 0
    jmp  gui_out_reset

; Cached live form and an extant (including minimized) window, before any
; widget pointer arithmetic. Closed/stale/uninitialized slots are unavailable.
settings_prefs_read_live:
    xor  eax, eax
    cmp  byte [rel stp_live], 1
    jne  .out
    mov  ecx, [rel stp_slot]
    cmp  ecx, WM_MAX
    jae  .out
    lea  rdx, [rel wm_state]
    cmp  dword [rdx + rcx*4], WM_VISIBLE
    je   .yes
    cmp  dword [rdx + rcx*4], WM_MIN
    jne  .out
.yes:
    mov  eax, 1
.out:
    ret

; EDI native widget id, RSI expected form-local id. Return a bounded current
; draft row or UINT32_MAX. The slot is bounded before wgt_slot_ptr, then its
; original listview type, window owner and bounded id are checked. No getter
; hook, selection action, HUMAN generation or pending authority is invoked.
settings_prefs_read_row:
    push rbx
    push r12
    sub  rsp, 8
    mov  r12, rsi
    cmp  edi, WGT_MAX
    jae  .bad
    cmp  edi, [rel wgt_count]
    jae  .bad
    call wgt_slot_ptr
    mov  rbx, rax
    mov  ecx, [rel wgt_listview_type]
    test ecx, ecx
    js   .bad
    inc  ecx
    cmp  [rbx + WGI_TYPE], ecx
    jne  .bad
    mov  eax, [rel stp_slot]
    cmp  [rbx + WGI_WIN], eax
    jne  .bad
    mov  rdx, [rbx + WGI_ID]
    test rdx, rdx
    jz   .bad
    xor  ecx, ecx
.id:
    mov  al, [r12 + rcx]
    cmp  al, [rdx + rcx]
    jne  .bad
    test al, al
    jz   .row
    inc  ecx
    cmp  ecx, 5
    jb   .id
    jmp  .bad
.row:
    mov  eax, [rbx + WGI_SEL_LO]
    cmp  eax, 3                         ; all three native Settings lists: 0..3
    jbe  .out
.bad:
    mov  eax, -1
.out:
    add  rsp, 8
    pop  r12
    pop  rbx
    ret

settings_prefs_reply:
    push rbx
    push r12
    sub  rsp, 8
    call settings_prefs_read_live
    mov  r12d, eax
    lea  rdi, [rel str_stpr_live]
    call gui_out_str
    mov  edi, r12d
    call gui_out_dec
    lea  rdi, [rel str_stpr_page]
    call gui_out_str
    mov  edi, -1
    test r12d, r12d
    jz   .page
    movzx edi, byte [rel stp_page]
    cmp  edi, STP_PAGES
    jb   .page
    mov  edi, -1
.page:
    call gui_out_dec
    lea  rdi, [rel str_stpr_pending]
    call gui_out_str
    xor  edi, edi
    test r12d, r12d
    jz   .pending
    movzx edi, byte [rel stp_pending]
.pending:
    call gui_out_dec
    lea  rdi, [rel str_stpr_zone]
    call gui_out_str
    mov  eax, -1
    test r12d, r12d
    jz   .zone
    mov  edi, [rel stp_ids + STP_W_ZONE*4]
    lea  rsi, [rel str_stpr_id_zone]
    call settings_prefs_read_row
.zone:
    mov  edi, eax
    call gui_out_dec
    lea  rdi, [rel str_stpr_kbd]
    call gui_out_str
    mov  eax, -1
    test r12d, r12d
    jz   .kbd
    mov  edi, [rel stp_ids + STP_W_KBD*4]
    lea  rsi, [rel str_stpr_id_kbd]
    call settings_prefs_read_row
.kbd:
    mov  edi, eax
    call gui_out_dec
    lea  rdi, [rel str_stpr_lang]
    call gui_out_str
    mov  eax, -1
    test r12d, r12d
    jz   .lang
    mov  edi, [rel stp_ids + STP_W_LANG*4]
    lea  rsi, [rel str_stpr_id_lang]
    call settings_prefs_read_row
.lang:
    mov  edi, eax
    call gui_out_dec
    mov  byte [rel gui_out_ready], 1
    add  rsp, 8
    pop  r12
    pop  rbx
    ret

str_verb_settingsprefs: db "SETTINGSPREFS", 0
str_stpr_live: db " SETTINGSPREFS live=", 0
str_stpr_page: db " page=", 0
str_stpr_pending: db " pending=", 0
str_stpr_zone: db " zone_row=", 0
str_stpr_kbd: db " kbd_row=", 0
str_stpr_lang: db " lang_row=", 0
str_stpr_id_zone: db "zone", 0
str_stpr_id_kbd: db "kbd", 0
str_stpr_id_lang: db "lang", 0
; SETTINGSPREFS_COMMAND_END

stp_s_current:     db "Current: ", 0
stp_s_saved:       db "Saved: ", 0
stp_s_unchanged:   db "Unchanged: ", 0
stp_s_not_saved:   db "Applied until restart only", 0
stp_s_save_failed: db "Applied; saving failed", 0
stp_s_data_saved: db "Saved on DATA; locale next boot", 0
stp_s_data_pending: db "Applied; DATA unavailable", 0
stp_s_data_failed: db "Applied; DATA save failed", 0
stp_s_data_uncertain: db "DATA uncertain; restart needed", 0
stp_s_refused:     db "Refused: outside zone rules", 0
stp_s_choose:      db "Choose a time zone first", 0
stp_s_not_owner:   db "Only the owner can change this", 0
stp_s_kbd_refused: db "Layout needs text entry", 0
stp_s_kbd_failed:  db "Layout not changed", 0
stp_s_kbd_repick:  db "Select the layout again", 0
stp_s_lang_saved:  db "Saved; applies after restart", 0
stp_s_lang_not_saved: db "Language not saved", 0
stp_s_lang_refused: db "Language refused", 0
stp_s_lang_failed: db "Language not changed", 0
stp_s_lang_repick: db "Select the language again", 0
stp_s_wallpaper_refused: db "Wallpapers could not open", 0
stp_s_apps_refused: db "Close a window to open Apps", 0
stp_s_about_refused: db "About could not open", 0
stp_lang_tags:     db "en", "es", "fr", "de" ; row i = lang_prefs ordinal i (lang_prefs_tags order)
stp_s_kbd_sep:     db "; ", 0
stp_s_fixed:       db "fixed UTC", 0
stp_s_plus:        db "+", 0
stp_s_minus:       db "-", 0
stp_s_colon:       db ":", 0

; T5-14.C4a: which pages show each paged control (bit n = page n), in
; declaration order 0..STP_W_PAGED-1. The status line also shows on System
; (the zone in force, read there by the Start search producer) and on Apps (an
; Apps/About refusal is said there).
stp_page_mask:
    dw STP_PG_SYSTEM                    ; facts
    dw STP_PG_TIME                      ; Preferences heading
    dw STP_PG_SYSTEM | STP_PG_APPS | STP_PG_TIME | STP_PG_PERSONAL ; status line
    dw STP_PG_TIME                      ; zone
    dw STP_PG_TIME                      ; Apply
    dw STP_PG_TIME                      ; Cancel
    dw STP_PG_TIME                      ; Reset
    dw STP_PG_TIME                      ; keyboard layout
    dw STP_PG_TIME                      ; language
    dw STP_PG_APPS                      ; Apps
    dw STP_PG_SYSTEM | STP_PG_UPDATES   ; Updates: Update now (U7: on the first page too)
    dw STP_PG_SYSTEM                    ; device name
    dw STP_PG_SYSTEM                    ; About
    times STP_PAGES dw STP_PG_ALL       ; the sidebar
    dw STP_PG_ALL                       ; page title
    dw STP_PG_LATER                     ; Coming later
    dw STP_PG_NETWORK                   ; Terminal network (AV)
%if ($ - stp_page_mask) != STP_W_PAGED * 2
%error "stp_page_mask: one row per paged Settings control"
%endif

%macro STP_PAGE_NAME 1
%%name: db %1, 0
    times STP_PAGE_NAME_SZ - ($ - %%name) db 0
%endmacro
stp_page_names:                         ; section 21.2.6; the sidebar's own labels in settings.frm
    STP_PAGE_NAME "System"
    STP_PAGE_NAME "Devices"
    STP_PAGE_NAME "Network"
    STP_PAGE_NAME "Personalization"
    STP_PAGE_NAME "Apps"
    STP_PAGE_NAME "Accounts and sign-in"
    STP_PAGE_NAME "AI"
    STP_PAGE_NAME "Time and language"
    STP_PAGE_NAME "Accessibility"
    STP_PAGE_NAME "Privacy and security"
    STP_PAGE_NAME "Files"
    STP_PAGE_NAME "Updates and recovery"
%if ($ - stp_page_names) != STP_PAGES * STP_PAGE_NAME_SZ
%error "stp_page_names: one name per page"
%endif

align 8, db 0
stp_search_catalog:
    dd 0, 13
    dd stp_search_name_0_0-stp_search_catalog, stp_search_name_0_1-stp_search_catalog, stp_search_name_0_2-stp_search_catalog, stp_search_name_0_3-stp_search_catalog, stp_search_name_0_4-stp_search_catalog, stp_search_name_0_5-stp_search_catalog
    dd 1, 14
    dd stp_search_name_1_0-stp_search_catalog, stp_search_name_1_1-stp_search_catalog, stp_search_name_1_2-stp_search_catalog, stp_search_name_1_3-stp_search_catalog, stp_search_name_1_4-stp_search_catalog, stp_search_name_1_5-stp_search_catalog
    dd 2, 15
    dd stp_search_name_2_0-stp_search_catalog, stp_search_name_2_1-stp_search_catalog, stp_search_name_2_2-stp_search_catalog, stp_search_name_2_3-stp_search_catalog, stp_search_name_2_4-stp_search_catalog, stp_search_name_2_5-stp_search_catalog
    dd 3, 16
    dd stp_search_name_3_0-stp_search_catalog, stp_search_name_3_1-stp_search_catalog, stp_search_name_3_2-stp_search_catalog, stp_search_name_3_3-stp_search_catalog, stp_search_name_3_4-stp_search_catalog, stp_search_name_3_5-stp_search_catalog
    dd 4, 17
    dd stp_search_name_4_0-stp_search_catalog, stp_search_name_4_1-stp_search_catalog, stp_search_name_4_2-stp_search_catalog, stp_search_name_4_3-stp_search_catalog, stp_search_name_4_4-stp_search_catalog, stp_search_name_4_5-stp_search_catalog
    dd 5, 18
    dd stp_search_name_5_0-stp_search_catalog, stp_search_name_5_1-stp_search_catalog, stp_search_name_5_2-stp_search_catalog, stp_search_name_5_3-stp_search_catalog, stp_search_name_5_4-stp_search_catalog, stp_search_name_5_5-stp_search_catalog
    dd 6, 19
    dd stp_search_name_6_0-stp_search_catalog, stp_search_name_6_1-stp_search_catalog, stp_search_name_6_2-stp_search_catalog, stp_search_name_6_3-stp_search_catalog, stp_search_name_6_4-stp_search_catalog, stp_search_name_6_5-stp_search_catalog
    dd 7, 20
    dd stp_search_name_7_0-stp_search_catalog, stp_search_name_7_1-stp_search_catalog, stp_search_name_7_2-stp_search_catalog, stp_search_name_7_3-stp_search_catalog, stp_search_name_7_4-stp_search_catalog, stp_search_name_7_5-stp_search_catalog
    dd 8, 21
    dd stp_search_name_8_0-stp_search_catalog, stp_search_name_8_1-stp_search_catalog, stp_search_name_8_2-stp_search_catalog, stp_search_name_8_3-stp_search_catalog, stp_search_name_8_4-stp_search_catalog, stp_search_name_8_5-stp_search_catalog
    dd 9, 22
    dd stp_search_name_9_0-stp_search_catalog, stp_search_name_9_1-stp_search_catalog, stp_search_name_9_2-stp_search_catalog, stp_search_name_9_3-stp_search_catalog, stp_search_name_9_4-stp_search_catalog, stp_search_name_9_5-stp_search_catalog
    dd 10, 23
    dd stp_search_name_10_0-stp_search_catalog, stp_search_name_10_1-stp_search_catalog, stp_search_name_10_2-stp_search_catalog, stp_search_name_10_3-stp_search_catalog, stp_search_name_10_4-stp_search_catalog, stp_search_name_10_5-stp_search_catalog
    dd 11, 24
    dd stp_search_name_11_0-stp_search_catalog, stp_search_name_11_1-stp_search_catalog, stp_search_name_11_2-stp_search_catalog, stp_search_name_11_3-stp_search_catalog, stp_search_name_11_4-stp_search_catalog, stp_search_name_11_5-stp_search_catalog
    dd 0, 0
    dd stp_search_name_12_0-stp_search_catalog, stp_search_name_12_1-stp_search_catalog, stp_search_name_12_2-stp_search_catalog, stp_search_name_12_3-stp_search_catalog, stp_search_name_12_4-stp_search_catalog, stp_search_name_12_5-stp_search_catalog
    dd 7, 1
    dd stp_search_name_13_0-stp_search_catalog, stp_search_name_13_1-stp_search_catalog, stp_search_name_13_2-stp_search_catalog, stp_search_name_13_3-stp_search_catalog, stp_search_name_13_4-stp_search_catalog, stp_search_name_13_5-stp_search_catalog
    dd 7, 2
    dd stp_search_name_14_0-stp_search_catalog, stp_search_name_14_1-stp_search_catalog, stp_search_name_14_2-stp_search_catalog, stp_search_name_14_3-stp_search_catalog, stp_search_name_14_4-stp_search_catalog, stp_search_name_14_5-stp_search_catalog
    dd 7, 3
    dd stp_search_name_15_0-stp_search_catalog, stp_search_name_15_1-stp_search_catalog, stp_search_name_15_2-stp_search_catalog, stp_search_name_15_3-stp_search_catalog, stp_search_name_15_4-stp_search_catalog, stp_search_name_15_5-stp_search_catalog
    dd 7, 4
    dd stp_search_name_16_0-stp_search_catalog, stp_search_name_16_1-stp_search_catalog, stp_search_name_16_2-stp_search_catalog, stp_search_name_16_3-stp_search_catalog, stp_search_name_16_4-stp_search_catalog, stp_search_name_16_5-stp_search_catalog
    dd 7, 5
    dd stp_search_name_17_0-stp_search_catalog, stp_search_name_17_1-stp_search_catalog, stp_search_name_17_2-stp_search_catalog, stp_search_name_17_3-stp_search_catalog, stp_search_name_17_4-stp_search_catalog, stp_search_name_17_5-stp_search_catalog
    dd 7, 6
    dd stp_search_name_18_0-stp_search_catalog, stp_search_name_18_1-stp_search_catalog, stp_search_name_18_2-stp_search_catalog, stp_search_name_18_3-stp_search_catalog, stp_search_name_18_4-stp_search_catalog, stp_search_name_18_5-stp_search_catalog
    dd 7, 7
    dd stp_search_name_19_0-stp_search_catalog, stp_search_name_19_1-stp_search_catalog, stp_search_name_19_2-stp_search_catalog, stp_search_name_19_3-stp_search_catalog, stp_search_name_19_4-stp_search_catalog, stp_search_name_19_5-stp_search_catalog
    dd 7, 8
    dd stp_search_name_20_0-stp_search_catalog, stp_search_name_20_1-stp_search_catalog, stp_search_name_20_2-stp_search_catalog, stp_search_name_20_3-stp_search_catalog, stp_search_name_20_4-stp_search_catalog, stp_search_name_20_5-stp_search_catalog
    dd 4, 9
    dd stp_search_name_21_0-stp_search_catalog, stp_search_name_21_1-stp_search_catalog, stp_search_name_21_2-stp_search_catalog, stp_search_name_21_3-stp_search_catalog, stp_search_name_21_4-stp_search_catalog, stp_search_name_21_5-stp_search_catalog
    dd 11, 10
    dd stp_search_name_22_0-stp_search_catalog, stp_search_name_22_1-stp_search_catalog, stp_search_name_22_2-stp_search_catalog, stp_search_name_22_3-stp_search_catalog, stp_search_name_22_4-stp_search_catalog, stp_search_name_22_5-stp_search_catalog
    dd 0, 11
    dd stp_search_name_23_0-stp_search_catalog, stp_search_name_23_1-stp_search_catalog, stp_search_name_23_2-stp_search_catalog, stp_search_name_23_3-stp_search_catalog, stp_search_name_23_4-stp_search_catalog, stp_search_name_23_5-stp_search_catalog
    dd 0, 12
    dd stp_search_name_24_0-stp_search_catalog, stp_search_name_24_1-stp_search_catalog, stp_search_name_24_2-stp_search_catalog, stp_search_name_24_3-stp_search_catalog, stp_search_name_24_4-stp_search_catalog, stp_search_name_24_5-stp_search_catalog
    dd 2, 27
    dd stp_search_name_25_0-stp_search_catalog, stp_search_name_25_1-stp_search_catalog, stp_search_name_25_2-stp_search_catalog, stp_search_name_25_3-stp_search_catalog, stp_search_name_25_4-stp_search_catalog, stp_search_name_25_5-stp_search_catalog
    dd 11, 28
    dd stp_search_name_26_0-stp_search_catalog, stp_search_name_26_1-stp_search_catalog, stp_search_name_26_2-stp_search_catalog, stp_search_name_26_3-stp_search_catalog, stp_search_name_26_4-stp_search_catalog, stp_search_name_26_5-stp_search_catalog
    dd 0, 29
    dd stp_search_name_27_0-stp_search_catalog, stp_search_name_27_1-stp_search_catalog, stp_search_name_27_2-stp_search_catalog, stp_search_name_27_3-stp_search_catalog, stp_search_name_27_4-stp_search_catalog, stp_search_name_27_5-stp_search_catalog
    dd 1, 26
    dd stp_search_name_28_0-stp_search_catalog, stp_search_name_28_1-stp_search_catalog, stp_search_name_28_2-stp_search_catalog, stp_search_name_28_3-stp_search_catalog, stp_search_name_28_4-stp_search_catalog, stp_search_name_28_5-stp_search_catalog
%if ($-stp_search_catalog) != STP_SEARCH_ITEMS * STP_SEARCH_ITEM_SZ
%error "search catalog count"
%endif
stp_search_name_0_0: db "System", 0
stp_search_name_0_1: db "Sistema", 0
stp_search_name_0_2: db "Système", 0
stp_search_name_0_3: db "System", 0
stp_search_name_0_4: db "システム", 0
stp_search_name_0_5: db "系统", 0
stp_search_name_1_0: db "Devices", 0
stp_search_name_1_1: db "Dispositivos", 0
stp_search_name_1_2: db "Périphériques", 0
stp_search_name_1_3: db "Geräte", 0
stp_search_name_1_4: db "デバイス", 0
stp_search_name_1_5: db "设备", 0
stp_search_name_2_0: db "Network", 0
stp_search_name_2_1: db "Red", 0
stp_search_name_2_2: db "Réseau", 0
stp_search_name_2_3: db "Netzwerk", 0
stp_search_name_2_4: db "ネットワーク", 0
stp_search_name_2_5: db "网络", 0
stp_search_name_3_0: db "Personalization", 0
stp_search_name_3_1: db "Personalización", 0
stp_search_name_3_2: db "Personnalisation", 0
stp_search_name_3_3: db "Personalisierung", 0
stp_search_name_3_4: db "個人用設定", 0
stp_search_name_3_5: db "个性化", 0
stp_search_name_4_0: db "Apps", 0
stp_search_name_4_1: db "Aplicaciones", 0
stp_search_name_4_2: db "Applications", 0
stp_search_name_4_3: db "Apps", 0
stp_search_name_4_4: db "アプリ", 0
stp_search_name_4_5: db "应用", 0
stp_search_name_5_0: db "Accounts and sign-in", 0
stp_search_name_5_1: db "Cuentas e inicio de sesión", 0
stp_search_name_5_2: db "Comptes et connexion", 0
stp_search_name_5_3: db "Konten und Anmeldung", 0
stp_search_name_5_4: db "アカウントとサインイン", 0
stp_search_name_5_5: db "帐户和登录", 0
stp_search_name_6_0: db "AI", 0
stp_search_name_6_1: db "IA", 0
stp_search_name_6_2: db "IA", 0
stp_search_name_6_3: db "KI", 0
stp_search_name_6_4: db "人工知能", 0
stp_search_name_6_5: db "人工智能", 0
stp_search_name_7_0: db "Time and language", 0
stp_search_name_7_1: db "Hora e idioma", 0
stp_search_name_7_2: db "Heure et langue", 0
stp_search_name_7_3: db "Zeit und Sprache", 0
stp_search_name_7_4: db "時刻と言語", 0
stp_search_name_7_5: db "时间和语言", 0
stp_search_name_8_0: db "Accessibility", 0
stp_search_name_8_1: db "Accesibilidad", 0
stp_search_name_8_2: db "Accessibilité", 0
stp_search_name_8_3: db "Barrierefreiheit", 0
stp_search_name_8_4: db "アクセシビリティ", 0
stp_search_name_8_5: db "辅助功能", 0
stp_search_name_9_0: db "Privacy and security", 0
stp_search_name_9_1: db "Privacidad y seguridad", 0
stp_search_name_9_2: db "Confidentialité et sécurité", 0
stp_search_name_9_3: db "Datenschutz und Sicherheit", 0
stp_search_name_9_4: db "プライバシーとセキュリティ", 0
stp_search_name_9_5: db "隐私和安全性", 0
stp_search_name_10_0: db "Files", 0
stp_search_name_10_1: db "Archivos", 0
stp_search_name_10_2: db "Fichiers", 0
stp_search_name_10_3: db "Dateien", 0
stp_search_name_10_4: db "ファイル", 0
stp_search_name_10_5: db "文件", 0
stp_search_name_11_0: db "Updates and recovery", 0
stp_search_name_11_1: db "Actualizaciones y recuperación", 0
stp_search_name_11_2: db "Mises à jour et récupération", 0
stp_search_name_11_3: db "Updates und Wiederherstellung", 0
stp_search_name_11_4: db "更新と回復", 0
stp_search_name_11_5: db "更新和恢复", 0
stp_search_name_12_0: db "Machine facts", 0
stp_search_name_12_1: db "Información del equipo", 0
stp_search_name_12_2: db "Informations sur la machine", 0
stp_search_name_12_3: db "Geräteinformationen", 0
stp_search_name_12_4: db "デバイス情報", 0
stp_search_name_12_5: db "设备信息", 0
stp_search_name_13_0: db "Preferences", 0
stp_search_name_13_1: db "Preferencias", 0
stp_search_name_13_2: db "Préférences", 0
stp_search_name_13_3: db "Einstellungen", 0
stp_search_name_13_4: db "基本設定", 0
stp_search_name_13_5: db "首选项", 0
stp_search_name_14_0: db "Time zone status", 0
stp_search_name_14_1: db "Estado de zona horaria", 0
stp_search_name_14_2: db "État du fuseau horaire", 0
stp_search_name_14_3: db "Zeitzonenstatus", 0
stp_search_name_14_4: db "タイムゾーンの状態", 0
stp_search_name_14_5: db "时区状态", 0
stp_search_name_15_0: db "Time zone", 0
stp_search_name_15_1: db "Zona horaria", 0
stp_search_name_15_2: db "Fuseau horaire", 0
stp_search_name_15_3: db "Zeitzone", 0
stp_search_name_15_4: db "タイムゾーン", 0
stp_search_name_15_5: db "时区", 0
stp_search_name_16_0: db "Apply", 0
stp_search_name_16_1: db "Aplicar", 0
stp_search_name_16_2: db "Appliquer", 0
stp_search_name_16_3: db "Übernehmen", 0
stp_search_name_16_4: db "適用", 0
stp_search_name_16_5: db "应用设置", 0
stp_search_name_17_0: db "Cancel", 0
stp_search_name_17_1: db "Cancelar", 0
stp_search_name_17_2: db "Annuler", 0
stp_search_name_17_3: db "Abbrechen", 0
stp_search_name_17_4: db "キャンセル", 0
stp_search_name_17_5: db "取消", 0
stp_search_name_18_0: db "Reset", 0
stp_search_name_18_1: db "Restablecer", 0
stp_search_name_18_2: db "Réinitialiser", 0
stp_search_name_18_3: db "Zurücksetzen", 0
stp_search_name_18_4: db "リセット", 0
stp_search_name_18_5: db "重置", 0
stp_search_name_19_0: db "Keyboard layout", 0
stp_search_name_19_1: db "Distribución del teclado", 0
stp_search_name_19_2: db "Disposition du clavier", 0
stp_search_name_19_3: db "Tastaturbelegung", 0
stp_search_name_19_4: db "キーボードレイアウト", 0
stp_search_name_19_5: db "键盘布局", 0
stp_search_name_20_0: db "Display language", 0
stp_search_name_20_1: db "Idioma de visualización", 0
stp_search_name_20_2: db "Langue d’affichage", 0
stp_search_name_20_3: db "Anzeigesprache", 0
stp_search_name_20_4: db "表示言語", 0
stp_search_name_20_5: db "显示语言", 0
stp_search_name_21_0: db "Apps", 0
stp_search_name_21_1: db "Aplicaciones", 0
stp_search_name_21_2: db "Applications", 0
stp_search_name_21_3: db "Apps", 0
stp_search_name_21_4: db "アプリ", 0
stp_search_name_21_5: db "应用", 0
stp_search_name_22_0: db "Update now", 0
stp_search_name_22_1: db "Actualizar ahora", 0
stp_search_name_22_2: db "Mettre à jour maintenant", 0
stp_search_name_22_3: db "Jetzt aktualisieren", 0
stp_search_name_22_4: db "今すぐ更新", 0
stp_search_name_22_5: db "立即更新", 0
stp_search_name_23_0: db "Device name", 0
stp_search_name_23_1: db "Nombre del dispositivo", 0
stp_search_name_23_2: db "Nom de l’appareil", 0
stp_search_name_23_3: db "Gerätename", 0
stp_search_name_23_4: db "デバイス名", 0
stp_search_name_23_5: db "设备名称", 0
stp_search_name_24_0: db "About", 0
stp_search_name_24_1: db "Acerca de", 0
stp_search_name_24_2: db "À propos", 0
stp_search_name_24_3: db "Info", 0
stp_search_name_24_4: db "バージョン情報", 0
stp_search_name_24_5: db "关于", 0
stp_search_name_25_0: db "Terminal network", 0
stp_search_name_25_1: db "Red de terminal", 0
stp_search_name_25_2: db "Réseau du terminal", 0
stp_search_name_25_3: db "Terminal-Netzwerk", 0
stp_search_name_25_4: db "ターミナルネットワーク", 0
stp_search_name_25_5: db "终端网络", 0
stp_search_name_26_0: db "Update ready", 0
stp_search_name_26_1: db "Actualización lista", 0
stp_search_name_26_2: db "Mise à jour prête", 0
stp_search_name_26_3: db "Update bereit", 0
stp_search_name_26_4: db "更新の準備完了", 0
stp_search_name_26_5: db "更新已就绪", 0
stp_search_name_27_0: db "Search settings", 0
stp_search_name_27_1: db "Buscar en configuración", 0
stp_search_name_27_2: db "Rechercher dans les paramètres", 0
stp_search_name_27_3: db "Einstellungen suchen", 0
stp_search_name_27_4: db "設定の検索", 0
stp_search_name_27_5: db "搜索设置", 0
stp_search_name_28_0: db "Coming later",0
stp_search_name_28_1: db "Próximamente",0
stp_search_name_28_2: db "À venir",0
stp_search_name_28_3: db "Demnächst",0
stp_search_name_28_4: db "今後追加予定",0
stp_search_name_28_5: db "即将推出",0
stp_search_empty: db 0
stp_search_found: db "Search results",0
stp_search_none: db "No matching settings",0

%include "core/abi/wdata.inc"
%macro WDATA_gui_settings_prefs 0
align 4, db 0
stp_ids:          times STP_W_COUNT dd -1
stp_slot:         dd -1
stp_text_len:     dd 0
stp_live:         db 0
stp_pending:      db 0
align 8, db 0
stp_pending_pid:  dq 0                  ; the clicking login's PID; 0 = none
stp_pending_authority: dq 0             ; and its authority token; 0 = none
stp_digits:       times 4 db 0
stp_text:         times STP_TEXT_MAX + 1 db 0
align 8, db 0
stp_kbd_pick_seq: dq 0                  ; L2-F3: the kit's change counter at the HUMAN's pick
stp_kbd_pick_row: dd -1                 ; and the row picked; -1 = none
stp_lang_pick_row: dd -1                ; RCQ-38 L3: the language list's pin, as the layout's
stp_lang_pick_seq: dq 0
stp_lang_reset:   db 0                  ; set only by the tick's Reset, spent by stp_lang_apply
stp_page:         db STP_PAGE_SYSTEM    ; T5-14.C4a: the page shown
stp_search_count: dd 0
stp_search_offset: dd 0
stp_search_dirty: db 0
stp_search_choice: db 0
stp_search_matches: times STP_SEARCH_ITEMS db 0
stp_search_cache: times 256 db 0
stp_page_new:     db 0                  ; a sidebar press's page, for the tick
%endmacro
WDATA_DEFER WDATA_gui_settings_prefs
