# Argus shell capture for interactive zsh. Source it from ~/.zshrc:
#   source /path/to/argus/integration/zsh/argus.zsh
# Each command line is recorded with its directory, exit status and duration through
# `argus capture zsh`, which redacts secrets before anything is stored and always exits 0.
# The capture runs in the background and is disowned, so the prompt never waits for it.

zmodload zsh/datetime
typeset -g _argus_cmd="" _argus_start=0 _argus_seq=0
typeset -g _argus_session="zsh-$$-${EPOCHSECONDS}"

_argus_preexec() {
  _argus_cmd=$1
  _argus_start=$EPOCHREALTIME
}

_argus_precmd() {
  local rc=$?
  [[ -n $_argus_cmd ]] || return 0
  local ms=$(( (EPOCHREALTIME - _argus_start) * 1000 ))
  (( _argus_seq++ ))
  "${ARGUS_BIN:-argus}" capture zsh --event command --cmd "$_argus_cmd" --cwd "$PWD" \
    --exit $rc --duration-ms ${ms%.*} --seq $_argus_seq --session "$_argus_session" \
    </dev/null >/dev/null 2>&1 &!
  _argus_cmd=""
}

autoload -Uz add-zsh-hook
add-zsh-hook preexec _argus_preexec
add-zsh-hook precmd _argus_precmd
