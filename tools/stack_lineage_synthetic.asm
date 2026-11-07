option casemap:none

EXTERN stack_lineage_stop:PROC

PUBLIC synthetic_case

.code

; The caller's ordinary return is replaced with another valid call return inside
; the same unwind region. CET's shadow entry is deliberately left alone. The C
; stop routine breaks before this function executes RET, so the fixture exposes
; an active mismatch without trying to survive or reuse it.
synthetic_inner PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, synthetic_forged_return
    mov qword ptr [rsp + 28h], rax
    mov rcx, 6000h
    call stack_lineage_stop
    add rsp, 28h
    ret
synthetic_inner ENDP

synthetic_decoy PROC FRAME
    .endprolog
    xor eax, eax
    ret
synthetic_decoy ENDP

synthetic_case PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call synthetic_inner
synthetic_original_return:
    add rsp, 28h
    ret

    ; Never executed in the observation arm. It gives the forged return a real,
    ; uniquely decodable CALL immediately before it without leaving this
    ; function's typed unwind region.
    call synthetic_decoy
synthetic_forged_return::
    add rsp, 28h
    ret
synthetic_case ENDP

END
