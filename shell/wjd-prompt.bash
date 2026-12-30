# wjd password — opt-in Bash prompt integration.
#
# Add this line to ~/.bashrc (or source a saved copy):
#   eval "$(wjd shell-init bash)"
#
# While a wjd session is unlocked, the prompt shows the remaining time as
# "[wjd 4m12s]". It disappears when the session expires or is locked.
# The snippet emits no ANSI colors (NO_COLOR-safe), never prints vault paths
# or secrets, and never prompts for a password.

if command -v wjd >/dev/null 2>&1; then
    _wjd_prompt_update() {
        local remaining=""
        # Reading only the small session file is fast; guard with a timeout
        # when available so a stalled filesystem cannot freeze the prompt.
        if command -v timeout >/dev/null 2>&1; then
            remaining="$(timeout 1 wjd session-ttl 2>/dev/null)" || remaining=""
        else
            remaining="$(wjd session-ttl 2>/dev/null)" || remaining=""
        fi
        case "$remaining" in
            ''|*[!0-9]*)
                WJD_PROMPT_TTL=""
                return 0
                ;;
        esac
        if [ "$remaining" -le 0 ] 2>/dev/null; then
            WJD_PROMPT_TTL=""
            return 0
        fi
        local minutes=$((remaining / 60))
        local seconds=$((remaining % 60))
        if [ "$minutes" -gt 0 ]; then
            printf -v WJD_PROMPT_TTL ' [wjd %dm%02ds]' "$minutes" "$seconds"
        else
            printf -v WJD_PROMPT_TTL ' [wjd %ds]' "$seconds"
        fi
        return 0
    }

    _wjd_decl="$(declare -p PROMPT_COMMAND 2>/dev/null || true)"
    case "$_wjd_decl" in
        "declare -a"*)
            _wjd_found=0
            for _wjd_entry in "${PROMPT_COMMAND[@]}"; do
                if [ "$_wjd_entry" = "_wjd_prompt_update" ]; then
                    _wjd_found=1
                fi
            done
            if [ "$_wjd_found" -eq 0 ]; then
                PROMPT_COMMAND=("_wjd_prompt_update" "${PROMPT_COMMAND[@]}")
            fi
            ;;
        *)
            case ";${PROMPT_COMMAND:-};" in
                *";_wjd_prompt_update;"*) ;;
                *) PROMPT_COMMAND="_wjd_prompt_update${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
            esac
            ;;
    esac
    unset _wjd_decl _wjd_found _wjd_entry

    WJD_PROMPT_TTL="${WJD_PROMPT_TTL:-}"
    case "${PS1:-}" in
        *'${WJD_PROMPT_TTL}'*|*'$WJD_PROMPT_TTL'*) ;;
        *) PS1="${PS1:-}\${WJD_PROMPT_TTL}" ;;
    esac
fi
